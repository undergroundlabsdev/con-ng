/* SPDX-License-Identifier: GPL-2.0-only */
/* sysport: see sysport.h. */
#include "sysport.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

#include "sysask.h"
#include "sysproc.h"
#include "telnet.h"

#define SAID_MAX 8192   /* the most kept of the client's standard error */
#define CLIENT_NICE 5 /* a device that floods must not keep the service from the serial ports */
#define LINGER_MS 3000L /* a client still running once its terminal has closed */
#define IDLE_MS (24 * 3600 * 1000L) /* the timer for it, until then: does nothing */

/* ---- what the client says ---- */

/* s cut to at most 300 bytes, not in the middle of a character. */
static void keep(char out[301], const char *s)
{
	size_t n = strlen(s);
	if (n > 300)
		for (n = 300; n > 0 && ((unsigned char)s[n] & 0xc0) == 0x80; n--)
			;
	memcpy(out, s, n);
	out[n] = '\0';
}

static bool starts(const char *s, const char *with)
{
	return strncmp(s, with, strlen(with)) == 0;
}

static bool ends(const char *s, size_t n, const char *with)
{
	size_t k = strlen(with);
	return n >= k && memcmp(s + n - k, with, k) == 0;
}

/* A line of the functions that LogVerbose names (sysalgo.c) without its tag, "FILE:FUNCTION():LINE
 * (bin=NAME, pid=N): ", and whether the function is the login's; any other line as it is. */
static const char *untag(const char *line, bool *login)
{
	static const char fail[] = "packet.c:sshpkt_vfatal():", in[] = "sshconnect2.c:ssh_userauth2():", digits[] = "0123456789";
	const char *p = starts(line, fail) ? line + sizeof fail - 1 : starts(line, in) ? line + sizeof in - 1 : NULL;
	*login = false;
	if (p == NULL)
		return line;
	p += strspn(p, digits);
	if (!starts(p, " (bin=") || (p = strstr(p, ", pid=")) == NULL)
		return line;
	p += 6;
	p += strspn(p, digits);
	if (!starts(p, "): "))
		return line;
	*login = starts(line, in);
	return p + 3;
}

/* What is added of a key of another type: the types in the system's list that the unit knows, each
 * once, by the unit's own names and never as the system's text. */
static void note_types(struct sysmsg *m, const char *list)
{
	static const char *const known[] = {"ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "ssh-rsa"};
	bool had[sizeof known / sizeof known[0]] = {false};
	size_t n = (size_t)snprintf(m->note, sizeof m->note, " (its type too");
	list += strspn(list, " ");
	for (bool any = false; *list != '\0';) {
		char alg[64];
		size_t len = strcspn(list, ",");
		if (len < sizeof alg) {
			memcpy(alg, list, len);
			alg[len] = '\0';
			for (size_t i = 0; i < sizeof known / sizeof known[0]; i++) {
				if (had[i] || strcmp(sys_key_type(alg), known[i]) != 0)
					continue;
				had[i] = true; /* (all five fit) */
				n += (size_t)snprintf(m->note + n, sizeof m->note - n, "%s%s", any ? ", " : ": it now offers ", known[i]);
				any = true;
			}
		}
		list += len;
		list += *list == ',';
	}
	snprintf(m->note + n, sizeof m->note - n, ")");
}

static void take(struct sysmsg *m, const char *line)
{
	bool login;
	line = untag(line, &login);
	if (login) {
		m->login |= starts(line, "Authenticated to ");
		return;
	}
	if (line[0] == '\0' || m->server)
		return;
	if (m->login) { /* the system's own text may be in it, whatever it looks like: kept, but it decides nothing */
		keep(m->last, line);
		m->after = true;
		return;
	}
	if (starts(line, "** "))
		return;
	if (starts(line, "command-line line ")) {
		/* the unit's own fault, never the reason told; kept for the service's log */
		if (m->own[0] == '\0')
			keep(m->own, line);
		if (m->fatal[0] == '\0' && strstr(line, ": Unsupported option ") == NULL)
			keep(m->fatal, line);
		return;
	}
	if (strcmp(line, "@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @") == 0)
		m->banner = true;
	else if (strcmp(line, "Host key verification failed.") == 0)
		m->verdict = true;
	/* Lines that carry the system's text: "Unable to negotiate with HOST port P: no matching
	 * host key type found. Their offer: ..." is the client's verdict up to the system's list. */
	const char *offer = strstr(line, " Their offer:");
	if (offer != NULL && starts(line, "Unable to negotiate with ") &&
	    ends(line, (size_t)(offer - line), ": no matching host key type found.")) {
		m->key_type = true;
		note_types(m, offer + sizeof " Their offer:" - 1);
	}
	if (offer != NULL || starts(line, "Received disconnect from ") || starts(line, "Disconnected from ") ||
	    strstr(line, ": Permission denied (") != NULL)
		m->server = true;
	keep(m->last, line);
}

void sysmsg_parse(struct sysmsg *m, const char *s, size_t len)
{
	const char *end = s + len;
	while (s < end) {
		const char *nl = memchr(s, '\n', (size_t)(end - s)), *stop = nl != NULL ? nl : end;
		struct buf raw = {0};
		for (const char *p = s; p < stop; p++)
			if ((unsigned char)*p >= 0x20 && *p != 0x7f)
				buf_add(&raw, p, 1);
		while (raw.len > 0 && raw.p[raw.len - 1] == ' ')
			raw.p[--raw.len] = '\0';
		const char *text = buf_str(&raw);
		text += strspn(text, " ");
		size_t n;
		char *clean = gj_utf8_clean(text, strlen(text), &n);
		if (clean != NULL)
			take(m, clean);
		free(clean);
		buf_free(&raw);
		s = nl != NULL ? nl + 1 : end;
	}
}

bool sysmsg_changed(const struct sysmsg *m)
{
	return (m->banner && m->verdict) || m->key_type;
}

#define REASON_LOST "the connection was lost"
#define REASON_ENDED "the session ended"
#define REASON_NO_ANSWER "no answer from the system"

const char *sysmsg_reason(const char *line)
{
	static const struct {
		const char *client, *reason;
	} none[] = {
		{": no matching key exchange method found.", "the system and the unit share no key exchange"},
		{": no matching host key type found.", "the system and the unit share no host key"},
		{": no matching cipher found.", "the system and the unit share no cipher"},
		{": no matching MAC found.", "the system and the unit share no MAC"},
	};
	size_t n = strlen(line);
	if (strstr(line, ": Permission denied (") != NULL)
		return SYSPORT_REFUSED;
	if (starts(line, "ssh: connect to host ") || starts(line, "ssh: Could not resolve hostname "))
		return REASON_NO_ANSWER;
	if (starts(line, "Unable to negotiate with ")) {
		const char *offer = strstr(line, " Their offer:");
		for (size_t i = 0; i < sizeof none / sizeof none[0]; i++)
			if (ends(line, offer != NULL ? (size_t)(offer - line) : n, none[i].client))
				return none[i].reason;
	} else if (starts(line, "Connection closed by ") || starts(line, "Connection reset by ") ||
		   starts(line, "Timeout, server ") || ends(line, n, ": Broken pipe")) {
		return REASON_LOST;
	}
	return REASON_ENDED;
}

/* ---- the client ---- */

struct sysport {
	struct sysport_spec s; /* def and creds are the caller's: NULL here */
	int n;
	char label[SYSLABEL_LEN];
	struct sysfiles files;
	struct sysproc *proc;
	int pty;            /* its master side */
	struct sysask ask;  /* the askpass socket */
	bool telnet;        /* the client is telnet_main */
	bool connected, heard; /* its session is open; the system has sent something */
	size_t said;        /* how much of the client's messages counts: up to the session's beginning */
	bool gone, closing; /* the caller no longer uses the terminal; and closed it itself */
	int64_t linger;
	char *reason;       /* why the unit ends it */
	bool exited;
	struct sysmsg msg;
	int status;
};

int sysport_write_private(const char *path, const char *data)
{
	if (unlink(path) != 0 && errno != ENOENT)
		return -1;
	int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
	if (fd < 0)
		return -1;
	size_t n = strlen(data);
	ssize_t w = write(fd, data, n);
	int e = w < 0 ? errno : ENOSPC;
	close(fd);
	if (w == (ssize_t)n)
		return 0;
	errno = e;
	return -1;
}

static void event(struct sysport *p, const char *text, bool unit_only)
{
	/* (the lines about the system are the unit's own words) */
	struct sysmark m = {.system = unit_only ? 0 : p->n, .safe = unit_only ? NULL : "", .unit_only = unit_only};
	if (p->s.event != NULL)
		p->s.event(p->s.arg, text, &m);
}

/* What Linux gives a new terminal, for UTF-8 (Go's loginModes). */
static void login_modes(struct termios *t)
{
	t->c_iflag = ICRNL | IXON | IUTF8;
	t->c_oflag = OPOST | ONLCR;
	t->c_cflag = CS8 | CREAD;
	t->c_lflag = ISIG | ICANON | IEXTEN | ECHO | ECHOE | ECHOK | ECHOCTL | ECHOKE;
	cfsetispeed(t, B38400);
	cfsetospeed(t, B38400);
	memset(t->c_cc, 0, sizeof t->c_cc);
	t->c_cc[VINTR] = 'C' & 0x1f;
	t->c_cc[VQUIT] = '\\' & 0x1f;
	t->c_cc[VERASE] = 0x7f;
	t->c_cc[VKILL] = 'U' & 0x1f;
	t->c_cc[VEOF] = 'D' & 0x1f;
	t->c_cc[VSTART] = 'Q' & 0x1f;
	t->c_cc[VSTOP] = 'S' & 0x1f;
	t->c_cc[VSUSP] = 'Z' & 0x1f;
	t->c_cc[VREPRINT] = 'R' & 0x1f;
	t->c_cc[VDISCARD] = 'O' & 0x1f;
	t->c_cc[VWERASE] = 'W' & 0x1f;
	t->c_cc[VLNEXT] = 'V' & 0x1f;
	t->c_cc[VMIN] = 1;
}

/* A pseudo-terminal, 80 by 24: its master side, and its other side raw for Telnet's client (nothing
 * typed is echoed), as a person's login terminal is for SSH's. That one hands these modes on to the
 * system's terminal as the session begins, and only then makes its own side raw: raw from the start,
 * the system would echo nothing that is typed, take no Enter for a line's end and no Ctrl-C (but for
 * programs that set the terminal themselves, as bash does). Until then nothing may be typed on it:
 * sysport_ready. */
static int open_pty(bool raw, int *master, int *slave)
{
	char name[64];
	struct termios t;
	struct winsize ws = {.ws_row = 24, .ws_col = 80};
	*master = posix_openpt(O_RDWR | O_NOCTTY | O_CLOEXEC | O_NONBLOCK);
	if (*master < 0 || unlockpt(*master) != 0 || ptsname_r(*master, name, sizeof name) != 0)
		return -1;
	*slave = open(name, O_RDWR | O_NOCTTY | O_CLOEXEC);
	if (*slave < 0 || tcgetattr(*slave, &t) != 0)
		return -1;
	if (raw)
		cfmakeraw(&t);
	else
		login_modes(&t);
	return tcsetattr(*slave, TCSANOW, &t) != 0 || ioctl(*slave, TIOCSWINSZ, &ws) != 0 ? -1 : 0;
}

/* Everything p made is undone; the client is ended and waited for if it still runs. */
static void undo(struct sysport *p)
{
	if (p->proc != NULL)
		sysproc_destroy(p->proc);
	loop_timer_cancel(p->s.l, p->linger);
	sysask_close(&p->ask);
	unlink(p->files.known);
	unlink(p->files.key);
	if (p->pty >= 0)
		close(p->pty);
	free(p->reason);
	free(p);
}

void sysport_destroy(struct sysport *p)
{
	undo(p);
}

/* The client has ended and its terminal is no longer used: say why, and go. */
static void finish(struct sysport *p)
{
	struct buf line = {0};
	enum sysport_end how = SYSPORT_END_FAILED;
	const char *text, *raw = "", *note = "";
	bool changed = false;
	if (p->closing) {
		how = (p->telnet ? p->heard : p->connected) ? SYSPORT_END_CONNECTED : SYSPORT_END_UNIT;
		buf_addf(&line, "system %s connection closed: ended by the unit", p->label);
		event(p, buf_str(&line), false);
		buf_free(&line);
		p->s.ended(p->s.arg, how, NULL);
		undo(p);
		return;
	}
	int code = p->telnet && WIFEXITED(p->status) ? WEXITSTATUS(p->status) : 0;
	if (p->reason != NULL) {
		text = p->reason;
		how = SYSPORT_END_UNIT;
	} else if (p->telnet) {
		static const char *const ends[] = {REASON_ENDED, REASON_NO_ANSWER, REASON_LOST, TELNET_NEGOTIATING};
		int k = code & ~TELNET_HEARD;
		text = WIFEXITED(p->status) && k < (int)(sizeof ends / sizeof ends[0]) ? ends[k] : REASON_LOST;
		raw = p->msg.last;
	} else {
		changed = sysmsg_changed(&p->msg);
		if (p->msg.own[0] != '\0' && p->s.log != NULL) {
			buf_addf(&line, "system %s: the SSH client said of its options: %s", p->label, p->msg.own);
			p->s.log(p->s.arg, buf_str(&line));
			buf_free(&line);
		}
		if (changed) {
			text = SYSPORT_KEY_CHANGED;
			note = p->msg.note;
			how = SYSPORT_END_CHANGED;
		} else if (p->msg.last[0] != '\0' && !p->msg.after) {
			raw = p->msg.last;
			text = sysmsg_reason(raw);
			if (strcmp(text, SYSPORT_REFUSED) == 0)
				how = SYSPORT_END_REFUSED;
		} else if (p->msg.fatal[0] != '\0') {
			text = SYSPORT_OWN_OPTIONS;
		} else {
			raw = p->msg.last; /* said after the login, perhaps by the system: it decides nothing */
			text = WIFEXITED(p->status) && WEXITSTATUS(p->status) == 255 ? REASON_LOST : REASON_ENDED;
		}
		if (!changed && how != SYSPORT_END_REFUSED && p->ask.asked && !p->connected && !p->msg.login) {
			text = SYSPORT_DROPPED; /* many devices hang up on a wrong password, and say nothing of it */
			how = SYSPORT_END_DROPPED;
		}
	}
	if (p->telnet ? p->heard || (code & TELNET_HEARD) != 0 : p->connected) /* (killed, it has no code) */
		how = SYSPORT_END_CONNECTED;
	if (changed)
		buf_addf(&line, "system %s refused: the host key has changed", p->label);
	else
		buf_addf(&line, "system %s connection closed: %s", p->label, text);
	event(p, buf_str(&line), false);
	buf_free(&line);
	if (raw[0] != '\0') { /* it names the host and the user, and may carry the system's text */
		buf_addf(&line, "system %s: the %s client said: %s", p->label, p->telnet ? "Telnet" : "SSH", raw);
		event(p, buf_str(&line), true);
		buf_free(&line);
	}
	buf_addf(&line, "%s%s%s", changed ? "" : SYSPORT_CLOSED, text, note);
	p->s.ended(p->s.arg, how, buf_str(&line));
	buf_free(&line);
	undo(p);
}

static void on_linger(struct loop *l, void *arg);

static void begun(struct sysport *p);

/* The Telnet client says when it has connected, and at the end why it ended. */
static void on_wrote(struct sysproc *proc, void *arg)
{
	if (starts(buf_str(sysproc_output(proc)), TELNET_CONNECTED))
		begun(arg);
}

static void telnet_said(struct sysport *p, const char *s)
{
	size_t n = 0;
	if (starts(s, TELNET_CONNECTED)) {
		begun(p); /* told together with its end */
		s += sizeof TELNET_CONNECTED - 1;
	}
	for (; *s != '\0' && *s != '\n' && n < sizeof p->msg.last - 1; s++)
		if (*s >= 0x20 && *s < 0x7f)
			p->msg.last[n++] = *s;
	p->msg.last[n] = '\0';
}

static void on_exit_(struct sysproc *proc, void *arg)
{
	struct sysport *p = arg;
	struct buf *said = sysproc_output(proc);
	size_t n = p->connected ? p->said : said->len;
	p->status = sysproc_status(proc);
	if (p->telnet) /* its own words: one line, why it ended */
		telnet_said(p, buf_str(said));
	else
		sysmsg_parse(&p->msg, buf_str(said), n);
	p->proc = NULL; /* it frees itself */
	p->exited = true;
	/* the key and the password's socket are of no more use, whatever is still to be read */
	sysask_close(&p->ask);
	unlink(p->files.known);
	unlink(p->files.key);
	if (p->gone)
		finish(p);
}

struct sysport *sysport_start(const struct sysport_spec *s, int *fd)
{
	static unsigned opens; /* each client started has files of its own */
	struct sysport *p = calloc(1, sizeof *p);
	int slave = -1, e;
	struct sysargs args = {0};
	char err[300], ask_env[300], helper_env[300], *known = NULL;
	bool password, key;
	if (p == NULL)
		return NULL;
	p->s = *s;
	p->s.def = NULL;
	p->s.creds = NULL;
	p->n = s->def->n;
	p->pty = -1;
	sys_label(p->n, p->label);
	sys_files(&p->files, s->run, p->n, ++opens);
	sysask_init(&p->ask, s->l, p->files.ask);
	/* made before either client: no end asks for memory */
	if ((p->linger = loop_timer(s->l, IDLE_MS, true, on_linger, p)) < 0)
		goto fail;
	if ((p->telnet = sysdef_telnet(s->def))) {
		char port[12];
		char *env[] = {"PATH=/usr/bin:/bin", NULL};
		char *argv[] = {"con-consoled", "telnet", s->def->host, port, NULL};
		snprintf(port, sizeof port, "%d", s->def->tcp_port);
		if (open_pty(true, &p->pty, &slave) != 0)
			goto fail;
		const struct sysproc_spec spec = {.path = s->self, .argv = argv, .envp = env, .in = slave, .out = slave,
						  .err = SYSPROC_KEEP, .tty = true, .max_out = SAID_MAX, .ended = on_exit_,
						  .wrote = on_wrote, .nice = CLIENT_NICE, .arg = p};
		if ((p->proc = sysproc_start(s->l, &spec)) == NULL)
			goto fail;
		close(slave);
		*fd = p->pty;
		return p;
	}
	password = s->creds->password[0] != '\0';
	key = s->creds->key[0] != '\0';
	if (asprintf(&known, SYS_ALIAS " %s\n", p->n, s->def->host_key) < 0)
		known = NULL;
	errno = EINVAL;
	if (known == NULL ||
	    sys_command(s->def, &p->files, key ? s->creds->key_type : "", password, &args, err, sizeof err) != 0 ||
	    sysport_write_private(p->files.known, known) != 0 ||
	    (key && sysport_write_private(p->files.key, s->creds->key) != 0) ||
	    (password && sysask_open(&p->ask, s->creds->password) != 0) ||
	    open_pty(false, &p->pty, &slave) != 0)
		goto fail;
	snprintf(ask_env, sizeof ask_env, "CON_NG_ASKPASS=%s", p->files.ask);
	snprintf(helper_env, sizeof helper_env, "SSH_ASKPASS=%s", s->askpass);
	char *env[] = {"PATH=/usr/bin:/bin", "TERM=xterm", helper_env, "SSH_ASKPASS_REQUIRE=force", ask_env,
		       "DISPLAY=none", NULL};
	const struct sysproc_spec spec = {.path = s->client, .argv = args.v, .envp = env, .in = slave, .out = slave,
					  .err = SYSPROC_KEEP, .tty = true, .max_out = SAID_MAX, .ended = on_exit_,
					  .nice = CLIENT_NICE, .arg = p};
	if ((p->proc = sysproc_start(s->l, &spec)) == NULL)
		goto fail;
	p->ask.client = sysproc_pid(p->proc);
	close(slave);
	sysargs_free(&args);
	free(known);
	*fd = p->pty;
	return p;
fail:
	e = errno;
	if (slave >= 0)
		close(slave);
	sysargs_free(&args);
	free(known);
	undo(p);
	errno = e;
	return NULL;
}

static void begun(struct sysport *p)
{
	if (p->connected)
		return;
	/* From now on the client's standard error may carry the system's own: only what it had
	 * said by now counts, whole lines of it. */
	if (p->proc != NULL) {
		struct buf *said = sysproc_read(p->proc);
		const char *nl = said->len > 0 ? memrchr(said->p, '\n', said->len) : NULL;
		p->said = nl != NULL ? (size_t)(nl - said->p) + 1 : 0;
	}
	p->connected = true;
	char text[96];
	snprintf(text, sizeof text, "system %s connected%s", p->label, p->telnet ? " by Telnet: not encrypted" : "");
	event(p, text, false);
}

void sysport_began(struct sysport *p)
{
	p->heard = true;
	begun(p);
}

bool sysport_ready(const struct sysport *p)
{
	struct termios t; /* (the master side answers for the other one) */
	return p->telnet || p->pty < 0 || tcgetattr(p->pty, &t) != 0 || (t.c_lflag & ICANON) == 0;
}

const char *sysport_greeting(const struct sysport *p)
{
	return p->telnet ? TELNET_NOTICE : NULL;
}

int sysport_break(struct sysport *p)
{
	if (!p->telnet || !p->connected || p->proc == NULL || p->exited)
		return -1;
	return kill(sysproc_pid(p->proc), TELNET_BREAK_SIGNAL);
}

bool sysport_connected(const struct sysport *p)
{
	return p->connected;
}

bool sysport_password_asked(const struct sysport *p)
{
	return p->ask.asked;
}

/* The terminal is no longer used: a client that has ended is told of (from a timer: never while the
 * caller is in the middle of something), one still running is ended. */
static void on_linger(struct loop *l, void *arg)
{
	struct sysport *p = arg;
	(void)l;
	if (p->gone && p->exited)
		finish(p);
	else if (p->gone && p->proc != NULL)
		sysproc_stop(p->proc, SYSPORT_KILL_AFTER_MS);
}

static void gone(struct sysport *p, bool closing)
{
	if (p->gone)
		return;
	p->gone = true;
	p->closing = closing;
	if (closing && !p->exited)
		sysproc_stop(p->proc, SYSPORT_KILL_AFTER_MS);
	else /* (the timer is there since the start: without memory too, the place becomes free) */
		loop_timer_in(p->s.l, p->linger, p->exited ? 0 : LINGER_MS);
}

void sysport_gone(struct sysport *p)
{
	gone(p, false);
}

void sysport_close(struct sysport *p)
{
	gone(p, true);
}

void sysport_end(struct sysport *p, const char *reason)
{
	if (p->reason == NULL)
		p->reason = strdup(reason);
	if (p->proc != NULL)
		sysproc_stop(p->proc, SYSPORT_KILL_AFTER_MS);
}
