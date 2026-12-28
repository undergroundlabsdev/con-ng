/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * con-uplink: the unit's end of its links to mothership, as console/cmd/con-uplink, with its
 * commands and texts; in C for the Opengear (docs/superpowers/specs/
 * 2026-12-23-opengear-mothership-link-design.md).
 *
 *   con-uplink -state DIR [-status PATH] [-mothership-socket PATH] [-uplink-socket PATH] [-ports PATTERN]
 *              [-first N] [-user NAME]                                run the links
 *   con-uplink -state DIR join ADDRESS NAME CODE|- FINGERPRINT [--internet]
 *   con-uplink -state DIR address HOST[:PORT]
 *   con-uplink -state DIR internet on|off
 *   con-uplink -state DIR leave
 *   con-uplink -state DIR [-status PATH] status [--json]
 *   con-uplink pushed-new | pushed-open     helpers of the console service, for the users that
 *                                           mothership gives the unit (pushbox.h)
 *
 * -user is an account of this program's own (uplink): it faces the network, and whoever takes
 * it over has what that account has, the enrolment and the console service's mothership
 * socket, and no more. The program has no other group and no capability by then, and may have
 * little memory and few processes. Started by root it does nothing before it is that account.
 *
 * -ports and -first are con-consoled's: how many ports the unit says it has. -uplink-socket
 * is taken and does nothing: this unit's service asks mothership nothing.
 */
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <syslog.h>
#include <termios.h>
#include <unistd.h>

#include "enrol.h"
#include "logq.h"
#include "loop.h"
#include "pushbox.h"
#include "modest.h"
#include "msgs.h"
#include "run.h"
#include "safefile.h"

#define COMMANDS "join ADDRESS NAME CODE|- FINGERPRINT [--internet] | internet on|off | address HOST[:PORT] | leave | status [--json]"
#define CODE_MAX 1024
#define PORTS_MAX 48

__attribute__((format(printf, 3, 4))) static int fail(char *err, size_t errlen, const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(err, errlen, fmt, ap);
	va_end(ap);
	return -1;
}

/* ---- the account ---- */

static int become(const char *name, char *err, size_t errlen)
{
	errno = 0;
	const struct passwd *p = getpwnam(name);
	if (p == NULL)
		return fail(err, errlen, "-user %s: user: unknown user %s", name, name);
	uid_t uid = p->pw_uid;
	gid_t gid = p->pw_gid;
	if (geteuid() == uid && getegid() == gid && getuid() == uid)
		return prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0
			       ? 0 : fail(err, errlen, "becoming %s: no_new_privs: %s", name, safefile_errstr(errno));
	if (geteuid() == 0 && uid != 0) {
		modest(&MODEST_LIMITS);
		modest_apart();
	}
	/* its own group and no other, whatever the group file says */
	if (setgroups(1, &gid) != 0)
		return fail(err, errlen, "becoming %s: groups: %s", name, safefile_errstr(errno));
	if (setgid(gid) != 0)
		return fail(err, errlen, "becoming %s: group: %s", name, safefile_errstr(errno));
	if (setuid(uid) != 0)
		return fail(err, errlen, "becoming %s: %s", name, safefile_errstr(errno));
	if (geteuid() != uid || getuid() != uid)
		return fail(err, errlen, "becoming %s: still uid %u", name, (unsigned)geteuid());
	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
		return fail(err, errlen, "becoming %s: no_new_privs: %s", name, safefile_errstr(errno));
	return 0;
}

/* ---- the join code ---- */

static struct termios was;

static void echo_again(int sig)
{
	(void)sig;
	tcsetattr(0, TCSANOW, &was);
	if (write(2, "\n", 1) < 0)
		_exit(130);
	_exit(130);
}

/* The first line of standard input, without the spaces around it; a terminal is asked for it
 * and does not echo it. */
static int read_code(char out[CODE_MAX + 1], char *err, size_t errlen)
{
	static const int sigs[] = {SIGINT, SIGTERM, SIGHUP};
	bool tty = tcgetattr(0, &was) == 0;
	if (tty) {
		struct termios quiet = was;
		fputs("join code: ", stderr);
		quiet.c_lflag &= ~(tcflag_t)ECHO;
		quiet.c_lflag |= ICANON;
		for (int i = 0; i < 3; i++)
			signal(sigs[i], echo_again);
		if (tcsetattr(0, TCSANOW, &quiet) != 0)
			return fail(err, errlen, "the terminal: %s", safefile_errstr(errno));
	}
	size_t n = 0;
	int e = 0;
	while (n < CODE_MAX) {
		ssize_t k = read(0, out + n, 1);
		if (k < 0 && errno == EINTR)
			continue;
		if (k < 0)
			e = errno;
		if (k <= 0 || out[n] == '\n')
			break;
		n++;
	}
	if (tty) {
		tcsetattr(0, TCSANOW, &was);
		for (int i = 0; i < 3; i++)
			signal(sigs[i], SIG_DFL);
		fputc('\n', stderr);
	}
	if (e != 0)
		return fail(err, errlen, "the join code on standard input: %s", safefile_errstr(e));
	while (n > 0 && strchr(" \t\r\v\f", out[n - 1]) != NULL)
		n--;
	out[n] = '\0';
	size_t lead = strspn(out, " \t\r\v\f");
	memmove(out, out + lead, n - lead + 1);
	return out[0] != '\0' ? 0 : fail(err, errlen, "no join code on standard input");
}

/* ---- status ---- */

static int show_status(const char *state, const char *path, bool json, char *err, size_t errlen)
{
	static const char *const names[] = {"configured", "ca_fingerprint", "links"};
	struct enrolment *en;
	struct status s = {.name = "", .id = "", .fingerprint = "", .db_hash = "", .expires = LNK_NO_TIME};
	char fp[80], theirs[80] = "", *b = NULL, ignore[300];
	size_t n;
	struct js v[3];
	bool configured = false;
	int rc = enrol_load(state, &en, err, errlen);
	if (rc < 0)
		return -1;
	if (rc == 0) {
		tlsx_fingerprint(en->ca, fp);
		s = (struct status){.configured = true, .internet = en->joined.internet, .name = en->joined.name,
				    .id = en->joined.id, .fingerprint = fp, .db_hash = "", .expires = tlsx_until(en->leaf)};
		if (en->db != NULL) {
			s.db_version = en->db->version;
			s.db_generation = en->db->generation;
			s.db_hash = en->db->hash;
		}
		if (en->tags != NULL) {
			s.tags_version = en->tags->version;
			s.tags_hash = en->tags->hash;
		}
		/* the links' states are a running con-uplink's, in its status file */
		if (safefile_read(path, (size_t)64 << 10, &b, &n, ignore, sizeof ignore) == 0 &&
		    js_object(b, n, names, v, 3) == 0 && js_bool(v[0], &configured) == 0 && configured &&
		    js_str(v[1], theirs, sizeof theirs) == 0 && strcmp(theirs, fp) == 0 && v[2].s != NULL && v[2].s[0] == '[')
			s.raw_links = v[2];
	}
	struct buf out = {0};
	if (json) {
		msg_status(&out, &s);
		buf_adds(&out, "\n");
	} else {
		msg_status_text(&out, &s);
	}
	fputs(buf_str(&out), stdout);
	buf_free(&out);
	free(b);
	enrol_free(en);
	return 0;
}

/* ---- running ---- */

struct ports {
	const char *pattern;
	int first;
};

static int count_ports(void *arg)
{
	const struct ports *p = arg;
	const char *d = strstr(p->pattern, "%d");
	char path[4096];
	struct stat st;
	int n = 0;
	for (; d != NULL && n < PORTS_MAX; n++) {
		snprintf(path, sizeof path, "%.*s%d%s", (int)(d - p->pattern), p->pattern, p->first + n, d + 2);
		if (stat(path, &st) != 0)
			break;
	}
	return n;
}

static struct loop *volatile running;
static volatile sig_atomic_t stopping;

static void on_signal(int sig)
{
	(void)sig;
	int e = errno;
	stopping = 1;
	if (running != NULL)
		loop_wake(running);
	errno = e;
}

static void on_wake(struct loop *l, void *arg)
{
	(void)arg;
	if (stopping)
		loop_stop(l);
}

static void to_syslog(const char *line)
{
	logq_line(line);
	if (isatty(2) != 0)
		fprintf(stderr, "uplink: %s\n", line);
}

static int serve(const struct run_cfg *cfg, char *err, size_t errlen)
{
	struct loop *l = loop_new(NULL);
	if (l == NULL || loop_on_wake(l, on_wake, NULL) != 0)
		return fail(err, errlen, "%s", safefile_errstr(errno));
	logq_syslog("uplink", LOG_DAEMON | LOG_INFO);
	struct sigaction sa = {.sa_handler = on_signal};
	running = l;
	sigaction(SIGTERM, &sa, NULL);
	sigaction(SIGINT, &sa, NULL);
	struct run *r = run_new(l, cfg, err, errlen);
	int rc = r == NULL ? -1 : 0;
	if (r != NULL && !stopping && loop_run(l) != 0)
		rc = fail(err, errlen, "poll: %s", safefile_errstr(errno));
	run_free(r);
	running = NULL;
	loop_free(l);
	logq_end(1000);
	return rc;
}

/* ---- the command line ---- */

static int command(int argc, char **argv, char *err, size_t errlen)
{
	const char *state = "", *user = "", *first = "1";
	struct ports ports = {.pattern = "/dev/ttyS%d"};
	struct run_cfg cfg = {.status = "/run/con-ng/uplink/uplink.json", .socket = "/run/con-ng/mothership/mothership.sock",
			      .asks_mode = 0666, .db_mode = 0644, /* the service is another account; the directories let in no other */
			      .root = "/", .copies = "/run/con-ng", .ports = count_ports, .arg = &ports, .log = to_syslog};
	const struct {
		const char *name;
		const char **to;
	} flags[] = {{"state", &state},	  {"status", &cfg.status},   {"mothership-socket", &cfg.socket}, {"uplink-socket", &cfg.asks},
		     {"user", &user}, {"ports", &ports.pattern}, {"first", &first}};
	int i = 1;
	for (; i < argc && argv[i][0] == '-' && argv[i][1] != '\0'; i++) {
		const char *name = argv[i] + 1 + (argv[i][1] == '-');
		size_t n = strcspn(name, "=");
		if (n == 0 && name[0] == '\0') { /* "--" */
			i++;
			break;
		}
		size_t k = 0;
		while (k < sizeof flags / sizeof flags[0] && (strlen(flags[k].name) != n || strncmp(flags[k].name, name, n) != 0))
			k++;
		if (k == sizeof flags / sizeof flags[0])
			return fail(err, errlen, "flag provided but not defined: -%.*s\nusage: con-uplink -state DIR [-status PATH] "
						 "[-mothership-socket PATH] [-ports PATTERN] [-first N] [-user NAME] [" COMMANDS "]", (int)n, name);
		if (name[n] == '=')
			*flags[k].to = name + n + 1;
		else if (i + 1 < argc)
			*flags[k].to = argv[++i];
		else
			return fail(err, errlen, "flag needs an argument: -%s", name);
	}
	argc -= i;
	argv += i;
	if (state[0] == '\0')
		return fail(err, errlen, "-state DIR is needed");
	if (go_atoi(first, &ports.first) != 0)
		return fail(err, errlen, "-first %s: not a number", first);
	cfg.dir = state;
	if (user[0] != '\0' && become(user, err, errlen) != 0)
		return -1;
	if (argc == 0)
		return serve(&cfg, err, errlen);
	if (strcmp(argv[0], "join") == 0 && (argc == 5 || (argc == 6 && strcmp(argv[5], "--internet") == 0))) {
		char code[CODE_MAX + 1];
		bool typed = strcmp(argv[3], "-") == 0;
		if (typed && read_code(code, err, errlen) != 0)
			return -1;
		int rc = enrol_join(state, argv[1], argv[2], typed ? code : argv[3], argv[4], argc == 6, err, errlen);
		explicit_bzero(code, sizeof code);
		if (rc == 0)
			printf("joined the mothership at %s as %s%s\n", argv[1], argv[2], argc == 6 ? ", over the Internet" : "");
		return rc;
	}
	if (strcmp(argv[0], "internet") == 0 && argc == 2 && (strcmp(argv[1], "on") == 0 || strcmp(argv[1], "off") == 0)) {
		if (enrol_internet(state, strcmp(argv[1], "on") == 0, err, errlen) != 0)
			return -1;
		printf("over the Internet: %s (the links are made again within 10 s)\n", argv[1]);
		return 0;
	}
	if (strcmp(argv[0], "address") == 0 && argc == 2) {
		char a[LNK_ADDR_MAX];
		if (enrol_address(state, argv[1], a, err, errlen) != 0)
			return -1;
		printf("mothership's address: %s (the link is made again within 10 s)\n", a);
		return 0;
	}
	if (strcmp(argv[0], "leave") == 0 && argc == 1) {
		if (enrol_leave(state, err, errlen) != 0)
			return -1;
		puts("left mothership: its address, CA, this unit's key and certificate removed");
		return 0;
	}
	if (strcmp(argv[0], "status") == 0 && (argc == 1 || (argc == 2 && strcmp(argv[1], "--json") == 0)))
		return show_status(state, cfg.status, argc == 2, err, errlen);
	return fail(err, errlen, "usage: con-uplink -state DIR [" COMMANDS "]");
}

/* pushed-new and pushed-open, which need no state and no account but the caller's; whoever asked
 * gets no answer after so many seconds. */
#define HELPER_S 30

static void too_long(int sig)
{
	(void)sig;
	_exit(1);
}

static bool helper(int argc, char **argv, int *rc, char *err, size_t errlen)
{
	bool new = argc == 2 && strcmp(argv[1], "pushed-new") == 0;
	if (!new && (argc != 2 || strcmp(argv[1], "pushed-open") != 0))
		return false;
	signal(SIGALRM, too_long);
	alarm(HELPER_S);
	*rc = new ? pushbox_help_new(1, err, errlen) : pushbox_help_open(0, 1, err, errlen);
	return true;
}

int main(int argc, char **argv)
{
	char err[1400] = "";
	int rc;
	signal(SIGPIPE, SIG_IGN);
	/* a private key is in this process: no core file, no other process of the account reads it */
	prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
	if (!helper(argc, argv, &rc, err, sizeof err))
		rc = command(argc, argv, err, sizeof err);
	if (rc == 0)
		return fflush(stdout) == 0 ? 0 : 1;
	fflush(stdout);
	fprintf(stderr, "con-uplink: %s\n", err);
	return 1;
}
