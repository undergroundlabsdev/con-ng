/* SPDX-License-Identifier: GPL-2.0-only */
/* paneld: see paneld.h. The model is console/cmd/con-consoled/panel.go. */
#include "paneld.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "gojson.h"
#include "logq.h"
#include "safefile.h"

/* ---- the loop ---- */

/* What the LEDs show for the system itself. */
static enum leds_pattern system_pattern(const struct panel_info *in, int64_t now, int64_t start,
					bool *seen, int64_t *down)
{
	if (in->in.busy) {
		*down = -1;
		return LEDS_STARTING;
	}
	if (in->service) {
		*seen = true;
		*down = -1;
		return LEDS_NORMAL;
	}
	if (*down < 0)
		*down = now;
	if (*seen)
		return now - *down < PANEL_DOWN_MS ? LEDS_NORMAL : LEDS_FAILED;
	return now - start < PANEL_START_MS ? LEDS_STARTING : LEDS_FAILED;
}

void panel_run(const struct panel_hooks *h)
{
	struct erase e;
	struct panel_info in = {0};
	erase_init(&e);
	int64_t start = h->now(h->arg), looked = 0, down = -1;
	bool seen = false, first = true, running = false, held = false;
	for (;;) {
		int64_t now = h->now(h->arg);
		if (running) {
			int r = h->outcome(h->arg);
			if (r != 0) {
				running = false;
				if (r > 0)
					erase_done(&e, now);
				else
					erase_failed(&e, now, NULL);
				h->event(h->arg, &e.ev[0]);
			}
		}
		/* Turned off, or a flash write begun, at the last moment still counts. */
		if (first || now - looked >= (erase_show(&e, now) == ERASE_SHOW_LETGO ? PANEL_INFO_SOON_MS : PANEL_INFO_MS)) {
			h->info(h->arg, &in);
			looked = now;
			first = false;
		}
		bool due = erase_step(&e, now, h->button(h->arg), &in.in);
		if ((e.stable == 1) != held) {
			held = !held;
			h->held(h->arg, held);
		}
		enum leds_pattern p = LEDS_STARTING;
		switch (erase_show(&e, now)) {
		case ERASE_SHOW_NONE:
			p = system_pattern(&in, now, start, &seen, &down);
			break;
		case ERASE_SHOW_ARMED:
			p = LEDS_ARMED;
			break;
		case ERASE_SHOW_HOLD:
			p = LEDS_HOLD;
			break;
		case ERASE_SHOW_LETGO:
			p = LEDS_LETGO;
			break;
		case ERASE_SHOW_RESET:
			p = LEDS_STARTING;
			break;
		case ERASE_SHOW_FAILED:
			p = LEDS_FAILED;
			break;
		}
		h->leds(h->arg, p, now);
		for (int i = 0; i < e.nev; i++)
			h->event(h->arg, &e.ev[i]);
		if (due) {
			char why[256] = "";
			if (h->reset(h->arg, why, sizeof why) == 0) {
				running = true;
			} else {
				erase_failed(&e, now, why[0] != '\0' ? why : NULL);
				h->event(h->arg, &e.ev[0]);
			}
		}
		if (!h->wait(h->arg)) {
			h->leds(h->arg, LEDS_STARTING, now);
			return;
		}
	}
}

/* ---- what it says ---- */

static void log_text(const char *text)
{
	logq_printf("con-consoled panel: %s", text);
}

/* The banner's state for an event; NULL: the banner is not the event's. */
static const char *state_of(enum erase_kind k)
{
	switch (k) {
	case ERASE_ARMED:
		return "armed";
	case ERASE_HELD:
	case ERASE_COUNTDOWN:
		return "holding";
	case ERASE_CANCELLED:
		return "cancelled";
	case ERASE_REFUSED:
		return "refused";
	case ERASE_LETGO:
		return "release";
	case ERASE_STARTED:
		return "running";
	case ERASE_DONE:
		return "done";
	case ERASE_FAILED:
		return "failed";
	default:
		return NULL;
	}
}

static void say_console(const char *path, const char *text)
{
	int fd = open(path, O_WRONLY | O_APPEND | O_NOCTTY | O_NONBLOCK | O_CLOEXEC);
	if (fd < 0)
		return;
	char line[256];
	int n = snprintf(line, sizeof line, "panel: %s\n", text);
	if (write(fd, line, (size_t)n) < 0) {
		/* lost: the console cannot take it now */
	}
	close(fd);
}

static void say_status(const char *path, const struct erase_event *ev, const char *state)
{
	struct buf b = {0};
	char at[32] = "", err[512] = "";
	time_t t = time(NULL);
	struct tm tm;
	if (gmtime_r(&t, &tm) != NULL)
		strftime(at, sizeof at, "%Y-%m-%dT%H:%M:%SZ", &tm);
	buf_addf(&b, "{\"action\":\"factory reset\",\"state\":\"%s\",\"text\":", state);
	gj_quote(&b, ev->text, strlen(ev->text));
	if (ev->left != 0)
		buf_addf(&b, ",\"left\":%d", ev->left);
	buf_addf(&b, ",\"at\":\"%s\"}\n", at);
	if (!b.oom && safefile_write(path, b.p, b.len, 0644, 0, err, sizeof err) != 0)
		logq_printf("con-consoled panel: the web UI's banner: %s", err);
	buf_free(&b);
}

#define RECORD_LINE 400

/* An event's line of the activity record in what; false: it has none. An unsteady button has
 * one: somebody should look at it. */
static bool record_line(const struct erase_event *ev, char what[RECORD_LINE])
{
	if (ev->kind != ERASE_UNSTEADY &&
	    (state_of(ev->kind) == NULL || ev->kind == ERASE_COUNTDOWN || ev->kind == ERASE_DONE))
		return false;
	if (ev->kind == ERASE_STARTED)
		snprintf(what, RECORD_LINE, "factory reset started from the Erase button (con-reset -y): %s", ev->text);
	else
		snprintf(what, RECORD_LINE, PANEL_LINE "%s", ev->text);
	return true;
}

void panel_say(const struct panel_opts *o, const struct erase_event *ev)
{
	if (ev->kind != ERASE_DISARMED)
		say_console(o->console, ev->text);
	if (ev->kind != ERASE_COUNTDOWN)
		log_text(ev->text);
	const char *state = state_of(ev->kind);
	if (ev->kind == ERASE_DISARMED)
		unlink(o->status);
	char what[RECORD_LINE];
	if (o->record != NULL && record_line(ev, what))
		o->record(o->state, "", "panel", what);
	if (state != NULL)
		say_status(o->status, ev, state);
}

/* ---- the unit ---- */

int panel_settings(const char *path, struct panelcfg *c, bool *known, char *err, size_t errlen)
{
	struct panelcfg got;
	int rc = panelcfg_load(path, &got, err, errlen);
	if (rc != 0 && errno != 0 && *known)
		return -1; /* not read: as it was */
	*c = got;
	*known = *known || rc == 0;
	return rc;
}

/* From the kernel's list, not by trying: a con-flash that starts at that moment would find
 * the lock taken. (The reset itself takes it: unit_reset.) */
bool panel_flash_busy(const char *lock)
{
	struct stat st;
	if (lstat(lock, &st) != 0)
		return false;
	FILE *f = fopen("/proc/locks", "re");
	if (f == NULL)
		return false;
	char line[256];
	bool busy = false;
	while (!busy && fgets(line, sizeof line, f) != NULL) {
		unsigned major = 0, minor = 0;
		unsigned long long ino = 0;
		busy = sscanf(line, "%*d: FLOCK %*s %*s %*d %x:%x:%llu", &major, &minor, &ino) == 3 &&
		       ino == (unsigned long long)st.st_ino && major == major(st.st_dev) &&
		       minor == minor(st.st_dev);
	}
	fclose(f);
	return busy;
}

/* A line of /proc/net/unix with the path, whose flags have the kernel's SO_ACCEPTCON. */
bool panel_listening(const char *unix_list, const char *socket)
{
	FILE *f = fopen(unix_list, "re");
	if (f == NULL)
		return false;
	char line[512];
	bool found = false;
	size_t want = strlen(socket);
	while (!found && fgets(line, sizeof line, f) != NULL) {
		unsigned flags = 0;
		int path = 0;
		line[strcspn(line, "\n")] = '\0';
		if (sscanf(line, "%*s %*s %*s %x %*s %*s %*s %n", &flags, &path) != 1 || path == 0)
			continue;
		found = (flags & 0x10000) != 0 && strlen(line + path) == want && strcmp(line + path, socket) == 0;
	}
	fclose(f);
	return found;
}

struct unit {
	const struct panel_opts *o;
	int fd;             /* the button's; -1: not open */
	int64_t tried;      /* the last try to open it */
	bool said_button;   /* why it cannot be read has been said */
	char said_cfg[512]; /* what is wrong with the settings, as last said */
	struct leds leds;
	pid_t child;
	struct panelcfg cfg;
	bool known;         /* cfg has been read once */
	pid_t writer;       /* writes lines of the record; 0: none does */
	int nlines;         /* waiting for the next one */
	char lines[ERASE_EVENTS * 4][RECORD_LINE];
};

#define REOPEN_MS 10000

static int64_t mono(void *arg)
{
	(void)arg;
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int unit_button(void *arg)
{
	struct unit *u = arg;
	char err[PATH_MAX] = "";
	if (u->o->button != NULL)
		return u->o->button();
	if (u->fd < 0) {
		int64_t now = mono(NULL);
		if (u->tried != 0 && now - u->tried < REOPEN_MS)
			return -1;
		u->tried = now;
		u->fd = button_open(u->o->chips, PANELHW_LABEL, u->o->line, err, sizeof err);
		if (u->fd < 0) {
			if (!u->said_button)
				logq_printf("con-consoled panel: the Erase button: %s", err);
			u->said_button = true;
			return -1;
		}
	}
	int v = button_read(u->fd);
	if (v < 0) {
		if (!u->said_button)
			logq_printf("con-consoled panel: the Erase button: %s", safefile_errstr(errno));
		u->said_button = true;
		close(u->fd);
		u->fd = -1;
		return -1;
	}
	u->said_button = false;
	return v;
}

static void write_lines(struct unit *u)
{
	for (int i = 0; i < u->nlines; i++)
		u->o->record(u->o->state, "", "panel", u->lines[i]);
}

/* The lines waiting go to the record, by a program of their own, one at a time (their order). */
static void pump(struct unit *u)
{
	if (u->writer > 0 && waitpid(u->writer, NULL, WNOHANG) == 0)
		return;
	u->writer = 0;
	if (u->nlines == 0)
		return;
	pid_t pid = fork();
	if (pid == 0) {
		write_lines(u);
		_exit(0);
	}
	if (pid > 0)
		u->writer = pid;
	else
		write_lines(u);
	u->nlines = 0;
}

/* All of them written: before a reset (which empties the record) and at the end. */
static void drain(struct unit *u)
{
	if (u->writer > 0)
		while (waitpid(u->writer, NULL, 0) < 0 && errno == EINTR)
			;
	u->writer = 0;
	write_lines(u);
	u->nlines = 0;
}

static void unit_held(void *arg, bool held)
{
	const char *path = ((struct unit *)arg)->o->held;
	if (!held) {
		unlink(path);
		return;
	}
	int fd = open(path, O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0644);
	if (fd >= 0)
		close(fd);
}

static void unit_info(void *arg, struct panel_info *i)
{
	struct unit *u = arg;
	char path[PATH_MAX], err[512] = "";
	pump(u);
	safefile_join(path, sizeof path, u->o->state, PANELCFG_FILE);
	if (panel_settings(path, &u->cfg, &u->known, err, sizeof err) == 0)
		err[0] = '\0';
	else if (strcmp(err, u->said_cfg) != 0)
		logq_printf("con-consoled panel: the front panel's settings: %s; the factory reset is %s", err,
			u->cfg.factory_reset ? "allowed" : "not allowed, as before");
	snprintf(u->said_cfg, sizeof u->said_cfg, "%s", err);
	i->in.off = !u->cfg.factory_reset;
	i->in.busy = panel_flash_busy(u->o->lock);
	i->service = panel_listening(u->o->unix_list, u->o->socket);
}

static void unit_leds(void *arg, enum leds_pattern p, int64_t now)
{
	struct unit *u = arg;
	char err[PATH_MAX] = "";
	if (leds_show(&u->leds, p, now, err, sizeof err) != 0)
		logq_printf("con-consoled panel: the LEDs: %s", err);
}

static void unit_event(void *arg, const struct erase_event *ev)
{
	struct unit *u = arg;
	struct panel_opts o = *u->o;
	o.record = NULL;
	panel_say(&o, ev);
	if (u->o->record == NULL)
		return;
	pump(u); /* makes room */
	if (u->nlines < (int)(sizeof u->lines / sizeof u->lines[0]) && record_line(ev, u->lines[u->nlines]))
		u->nlines++;
	pump(u);
}

/* con-reset -y, in a session of its own (it stops the service around it, and init stops this
 * program), holding con-flash's lock. */
static int unit_reset(void *arg, char *why, size_t len)
{
	struct unit *u = arg;
	drain(u);
	int lock = open(u->o->lock, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
	if (lock < 0 || fchmod(lock, 0600) != 0) { /* (root's alone: whoever can open it can hold it) */
		snprintf(why, len, "con-flash's lock: %s", safefile_errstr(errno));
		if (lock >= 0)
			close(lock);
		return -1;
	}
	if (flock(lock, LOCK_EX | LOCK_NB) != 0) {
		snprintf(why, len, "the flash is being written");
		close(lock);
		return -1;
	}
	pid_t pid = fork();
	if (pid < 0) {
		snprintf(why, len, "con-reset not started: %s", safefile_errstr(errno));
		close(lock);
		return -1;
	}
	if (pid == 0) {
		signal(SIGPIPE, SIG_DFL);
		signal(SIGTERM, SIG_DFL);
		signal(SIGINT, SIG_DFL);
		setsid();
		int null = open("/dev/null", O_RDONLY);
		if (null > 0)
			dup2(null, 0);
		dup2(2, 1);
		char fd[12];
		if (lock != PANEL_LOCK_FD && dup2(lock, PANEL_LOCK_FD) == PANEL_LOCK_FD)
			lock = PANEL_LOCK_FD;
		else
			fcntl(lock, F_SETFD, 0);
		snprintf(fd, sizeof fd, "%d", lock);
		setenv("CON_NG_FLASH_LOCK_FD", fd, 1);
		setenv("CON_NG_RESET_FROM", "panel", 1);
		execl(u->o->reset, u->o->reset, "-y", (char *)NULL);
		fprintf(stderr, "con-consoled panel: %s: %s\n", u->o->reset, safefile_errstr(errno));
		_exit(127);
	}
	close(lock); /* the child's now */
	u->child = pid;
	return 0;
}

static int unit_outcome(void *arg)
{
	struct unit *u = arg;
	int st = 0;
	pid_t r = waitpid(u->child, &st, WNOHANG);
	if (r == 0 || (r < 0 && errno == EINTR))
		return 0;
	return r == u->child && WIFEXITED(st) && WEXITSTATUS(st) == 0 ? 1 : -1;
}

static volatile sig_atomic_t stop;

static void on_signal(int sig)
{
	(void)sig;
	stop = 1;
}

static bool unit_wait(void *arg)
{
	(void)arg;
	const struct timespec ts = {.tv_nsec = ERASE_SAMPLE_MS * 1000000L};
	logq_tick();
	if (!stop)
		nanosleep(&ts, NULL);
	return !stop;
}

int panel_main(const struct panel_opts *given)
{
	struct panel_opts o = *given;
	logq_stderr("panel", "", false);
#define OR(f, v) o.f = o.f != NULL ? o.f : (v)
	OR(console, "/dev/console");
	OR(status, PANEL_STATUS);
	OR(held, PANEL_HELD);
	OR(leds, PANELHW_LEDS);
	OR(chips, PANELHW_CHIPS);
	OR(reset, "/usr/sbin/con-reset");
	OR(lock, "/run/con-ng/con-flash.lock");
	OR(socket, "/run/con-ng/console/attach.sock");
	OR(unix_list, "/proc/net/unix");
#undef OR
	if (o.line < 0)
		o.line = PANELHW_LINE;
	struct sigaction sa;
	memset(&sa, 0, sizeof sa);
	sa.sa_handler = on_signal;
	sigaction(SIGTERM, &sa, NULL);
	sigaction(SIGINT, &sa, NULL);
	sa.sa_handler = SIG_IGN;
	sigaction(SIGPIPE, &sa, NULL);
	stop = 0;
	/* Ahead of a busy unit's other work: a sample missed for a second ends a hold. */
	setpriority(PRIO_PROCESS, 0, -5);
	/* What a run before this one said is not so any more. */
	unlink(o.status);
	unlink(o.held);
	struct unit u = {.o = &o, .fd = -1, .leds = {.dir = o.leds}};
	const struct panel_hooks h = {
		.arg = &u,
		.button = unit_button,
		.info = unit_info,
		.held = unit_held,
		.leds = unit_leds,
		.event = unit_event,
		.reset = unit_reset,
		.outcome = unit_outcome,
		.wait = unit_wait,
		.now = mono,
	};
	panel_run(&h);
	drain(&u);
	unlink(o.held);
	if (u.fd >= 0)
		close(u.fd);
	logq_end(1000);
	return 0;
}
