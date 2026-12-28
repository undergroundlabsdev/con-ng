/* SPDX-License-Identifier: GPL-2.0-only */
/* consoled: see consoled.h. The model is console/cmd/con-consoled (Go): main.go's main,
 * command, passwd and listeners, notice.go, rootpw.go; and Go's flag package. */
#include "consoled.h"

#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <pwd.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#include "aaacfg.h"
#include "accounts.h"
#include "audit.h"
#include "certcmd.h"
#include "crypt6.h"
#include "cryptocfg.h"
#include "gojson.h"
#ifndef CON_NG_NO_LDAP
#include "ldapaccounts.h"
#endif
#include "logq.h"
#include "mpolicy.h"
#include "msetting.h"
#include "msockd.h"
#include "netcfg.h"
#include "netcmd.h"
#include "notice.h"
#include "offbox.h"
#include "panelcfg.h"
#include "paneld.h"
#include "portcfg.h"
#include "recoverycfg.h"
#include "recoverycmd.h"
#include "fwhelper.h"
#include "refuse.h"
#include "restorepick.h"
#include "safefile.h"
#include "sealing.h"
#include "service.h"
#include "settings.h"
#include "sysfetch.h"
#include "systems.h"
#include "telnet.h"
#include "usbdef.h"
#include "pushkeep.h"
#include "web_mship.h"
#include "users.h"
#include "userscmd.h"
#include "web_recovery.h"

/* What the flags set (Go's config, less what this program does not have). */
struct cfg {
	const char *state;
	const char *ports;         /* e.g. /dev/ttyS%d */
	int first;                 /* the device number of port 1 */
	const char *attach_socket;
	const char *ended;
	const char *pam_socket;
	const char *mothership_socket;
	const char *uplink_user, *uplink_state, *uplink_status;
	const char *web_socket;
	const char *web_files;
	const char *proxy_dir;
	const char *user;
	const char *logs;
	int logs_max;
	const char *accounts_base;
	const char *accounts_out;
	const char *pushed; /* the users that mothership gave, as the service keeps them (pushed.h) */
	const char *refused;
	const char *root_hash;
	const char *group;
	const char *usb_root;      /* the adapters are looked for in its sys and dev (tests); "": / */
	int panel_line;
	bool root_is_user;
};

static const char usage_text[] =
	"usage: con-consoled -state DIR -ports PATTERN [-first N] [-attach-socket PATH] [-ended FILE] [-pam-socket PATH] [-mothership-socket PATH] [-uplink-user NAME] [-uplink-state DIR] [-uplink-status PATH] [-web-socket PATH] [-web-files DIR] [-proxy-dir DIR] [-user NAME] [-logs DIR] [-logs-max MB]\n"
	"       con-consoled -state DIR [-accounts-out DIR] (passwd USER | keys USER | role USER admin|user | deluser USER | password-policy [KEY NUMBER ...] | accounts)\n";

static void usage(void)
{
	fputs(usage_text, stderr);
}

/* ---- Go's flag package ---- */

enum ftype { F_STRING, F_INT, F_BOOL };

struct flagdef {
	const char *name;
	enum ftype type;
	void *p;
};

/* strconv.ParseBool */
static int parse_bool(const char *s, bool *out)
{
	static const char *const yes[] = {"1", "t", "T", "TRUE", "true", "True"};
	static const char *const no[] = {"0", "f", "F", "FALSE", "false", "False"};
	for (size_t i = 0; i < 6; i++) {
		if (strcmp(s, yes[i]) == 0) {
			*out = true;
			return 0;
		}
		if (strcmp(s, no[i]) == 0) {
			*out = false;
			return 0;
		}
	}
	return -1;
}

static char lower(char c)
{
	return (char)(c | ('x' - 'X'));
}

/* strconv's underscoreOK. */
static bool underscore_ok(const char *s)
{
	char saw = '^';
	size_t i = 0, n = strlen(s);
	if (n >= 1 && (s[0] == '-' || s[0] == '+')) {
		s++;
		n--;
	}
	bool hex = false;
	if (n >= 2 && s[0] == '0' && (lower(s[1]) == 'b' || lower(s[1]) == 'o' || lower(s[1]) == 'x')) {
		i = 2;
		saw = '0';
		hex = lower(s[1]) == 'x';
	}
	for (; i < n; i++) {
		if ((s[i] >= '0' && s[i] <= '9') || (hex && lower(s[i]) >= 'a' && lower(s[i]) <= 'f')) {
			saw = '0';
			continue;
		}
		if (s[i] == '_') {
			if (saw != '0')
				return false;
			saw = '_';
			continue;
		}
		if (saw == '_')
			return false;
		saw = '!';
	}
	return saw != '_';
}

/* strconv.ParseInt(s, 0, 32) (Go's int on the SLC's ARM): 0 and *out, -1 for "parse error"
 * (a syntax error), -2 for "value out of range". */
static int parse_int(const char *s0, int *out)
{
	const char *s = s0;
	bool neg = false;
	if (*s == '\0')
		return -1;
	if (*s == '+' || *s == '-') {
		neg = *s == '-';
		s++;
	}
	/* ParseUint(s, 0, 32) */
	const char *u0 = s;
	if (*s == '\0')
		return -1;
	unsigned base = 10;
	if (s[0] == '0') {
		size_t n = strlen(s);
		if (n >= 3 && lower(s[1]) == 'b') {
			base = 2;
			s += 2;
		} else if (n >= 3 && lower(s[1]) == 'o') {
			base = 8;
			s += 2;
		} else if (n >= 3 && lower(s[1]) == 'x') {
			base = 16;
			s += 2;
		} else {
			base = 8;
			s += 1;
		}
	}
	const uint64_t max = UINT32_MAX;
	uint64_t v = 0;
	bool underscores = false;
	for (; *s; s++) {
		unsigned d;
		char c = *s;
		if (c == '_') {
			underscores = true;
			continue;
		} else if (c >= '0' && c <= '9') {
			d = (unsigned)(c - '0');
		} else if (lower(c) >= 'a' && lower(c) <= 'z') {
			d = (unsigned)(lower(c) - 'a' + 10);
		} else {
			return -1;
		}
		if (d >= base)
			return -1;
		v = v * base + d;
		if (v > max)
			return -2;
	}
	if (underscores && !underscore_ok(u0))
		return -1;
	if ((!neg && v > INT32_MAX) || (neg && v > (uint64_t)INT32_MAX + 1))
		return -2;
	*out = neg ? (int)(0 - (int64_t)v) : (int)v;
	return 0;
}

/* f.failf: the text on stderr, then the usage. */
__attribute__((format(printf, 1, 2)))
static int flag_fail(const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fputc('\n', stderr);
	usage();
	return 2;
}

/* Go's quoted %q of a word from the command line. */
static const char *quoted(const char *s, struct buf *b)
{
	go_quote_bytes(b, s, strlen(s));
	return buf_str(b);
}

/* FlagSet.Parse with ExitOnError: 0 and *next the first word that is not a flag; 1 for -h or
 * -help (the usage printed: exit 0); 2 for a mistake (the text and the usage printed). */
static int parse_flags(const struct flagdef *defs, size_t ndefs, int argc, char **argv,
		       int *next)
{
	int i = 1;
	while (i < argc) {
		const char *s = argv[i];
		if (strlen(s) < 2 || s[0] != '-')
			break;
		int minuses = 1;
		if (s[1] == '-') {
			minuses++;
			if (s[2] == '\0') {
				i++;
				break;
			}
		}
		const char *name = s + minuses;
		if (name[0] == '\0' || name[0] == '-' || name[0] == '=')
			return flag_fail("bad flag syntax: %s", s);
		i++;
		const char *eq = strchr(name + 1, '=');
		size_t nlen = eq ? (size_t)(eq - name) : strlen(name);
		const char *value = eq ? eq + 1 : NULL;
		const struct flagdef *f = NULL;
		for (size_t k = 0; k < ndefs; k++)
			if (strlen(defs[k].name) == nlen && strncmp(defs[k].name, name, nlen) == 0)
				f = &defs[k];
		if (f == NULL) {
			if ((nlen == 4 && strncmp(name, "help", 4) == 0) || (nlen == 1 && name[0] == 'h')) {
				usage();
				return 1;
			}
			return flag_fail("flag provided but not defined: -%.*s", (int)nlen, name);
		}
		if (f->type == F_BOOL) {
			if (value != NULL) {
				if (parse_bool(value, f->p) != 0) {
					struct buf b = {0};
					int rc = flag_fail("invalid boolean value %s for -%s: parse error",
							   quoted(value, &b), f->name);
					buf_free(&b);
					return rc;
				}
			} else {
				*(bool *)f->p = true;
			}
			continue;
		}
		if (value == NULL) {
			if (i == argc)
				return flag_fail("flag needs an argument: -%s", f->name);
			value = argv[i++];
		}
		if (f->type == F_STRING) {
			*(const char **)f->p = value;
		} else {
			int rc = parse_int(value, f->p);
			if (rc != 0) {
				struct buf b = {0};
				rc = flag_fail("invalid value %s for flag -%s: %s", quoted(value, &b), f->name,
					       rc == -1 ? "parse error" : "value out of range");
				buf_free(&b);
				return rc;
			}
		}
	}
	*next = i;
	return 0;
}

/* ---- the commands ---- */

__attribute__((format(printf, 3, 4)))
static int fail(char *err, size_t errlen, const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(err, errlen, fmt, ap);
	va_end(ap);
	return -1;
}

static int open_store(const struct cfg *c, struct store *s, char *err, size_t errlen)
{
	char path[PATH_MAX];
	struct store_opts o = {.root_is_user = c->root_is_user, .refused = c->refused};
	safefile_join(path, sizeof path, c->state, "users.json");
	return store_open(s, path, &o, err, errlen);
}

/* One line from stdin up to '\n' (kept), read a byte at a time so that nothing after it is
 * taken from a terminal. 0, or 1 at the end with nothing read, or -1 with errno. */
static int read_line(struct buf *b)
{
	for (;;) {
		char c;
		ssize_t r = read(0, &c, 1);
		if (r < 0 && errno == EINTR)
			continue;
		if (r < 0)
			return b->len ? 0 : -1;
		if (r == 0)
			return b->len ? 0 : 1;
		buf_add(b, &c, 1);
		if (c == '\n' || b->oom)
			return 0;
	}
}

/* strings.TrimRight(line, "\r\n") */
static void trim_crlf(struct buf *b)
{
	while (b->len > 0 && (b->p[b->len - 1] == '\r' || b->p[b->len - 1] == '\n'))
		b->len--;
	if (b->p != NULL)
		b->p[b->len] = '\0';
}

/* readHidden: the prompt on stderr, the terminal's echo off while a line is read, then a
 * newline. */
static int read_hidden(const char *prompt, struct buf *b, char *err, size_t errlen)
{
	struct termios old, quiet;
	if (tcgetattr(0, &old) != 0)
		return fail(err, errlen, "%s", safefile_errstr(errno));
	quiet = old;
	quiet.c_lflag &= ~(tcflag_t)ECHO;
	fputs(prompt, stderr);
	if (tcsetattr(0, TCSANOW, &quiet) != 0)
		return fail(err, errlen, "%s", safefile_errstr(errno));
	int rc = read_line(b);
	int e = errno;
	tcsetattr(0, TCSANOW, &old);
	fputc('\n', stderr);
	if (rc == 1)
		return fail(err, errlen, "EOF");
	if (rc < 0)
		return fail(err, errlen, "read /dev/stdin: %s", safefile_errstr(e));
	trim_crlf(b);
	return 0;
}

static int cmd_passwd(const struct cfg *c, const char *name, char *err, size_t errlen)
{
	struct store s;
	if (service_check_state(c->state, err, errlen) != 0 || open_store(c, &s, err, errlen) != 0)
		return -1;
	bool exists = store_find(&s, name) != NULL;
	const char *role = NULL;
	if (!exists) {
		int n;
		store_users(&s, &n);
		role = n == 0 ? "admin" : "user";
		/* the Opengear's root is never an ordinary user (ruling R13) */
		if (c->root_is_user && strcmp(name, "root") == 0)
			role = "admin";
	}
	if (exists)
		fprintf(stderr, "new password for %s\n", name);
	else if (users_valid_name(name) && ((c->root_is_user && strcmp(name, "root") == 0) || !users_reserved_name(name)))
		fprintf(stderr, "%s is new: %s\n", name,
			strcmp(role, "admin") != 0 ? "an ordinary user with all serial ports (change: con-users ports)"
			: strcmp(name, "root") == 0 ? "an administrator" : "an administrator (the first user)");
	struct buf pw = {0}, again = {0};
	int rc = -1;
	struct termios tio;
	if (tcgetattr(0, &tio) == 0) {
		char prompt[128];
		snprintf(prompt, sizeof prompt, "New password for %s: ", name);
		if (read_hidden(prompt, &pw, err, errlen) != 0 ||
		    read_hidden("Again: ", &again, err, errlen) != 0)
			goto out;
		if (pw.len != again.len || (pw.len && memcmp(pw.p, again.p, pw.len) != 0)) {
			fail(err, errlen, "the two do not match");
			goto out;
		}
	} else {
		int r = read_line(&pw);
		if (r != 0) {
			fail(err, errlen, "no password given");
			goto out;
		}
		trim_crlf(&pw);
	}
	if (pw.oom) {
		fail(err, errlen, "cannot allocate memory");
		goto out;
	}
	const char *p = pw.len ? pw.p : "";
	if (exists || !users_valid_name(name)) {
		/* the name's text first, as Go's SetPassword */
		if (users_valid_name(name) && memchr(p, '\0', pw.len) != NULL) {
			fail(err, errlen, "the password holds a NUL byte");
			goto out;
		}
		rc = store_set_password(&s, name, p, false, err, errlen);
	} else if (memchr(p, '\0', pw.len) != NULL) {
		fail(err, errlen, "the password holds a NUL byte");
	} else if (*p == '\0') {
		fail(err, errlen, "the password is empty");
	} else if (strlen(p) > CRYPT6_MAX_PASSWORD) {
		fail(err, errlen, "the password is too long");
	} else {
		rc = store_create(&s, name, p, role, NULL, 0, NULL, 0, false, err, errlen);
	}
	if (rc == 0)
		fprintf(stderr, "password set for %s\n", name);
out:
	if (pw.p)
		explicit_bzero(pw.p, pw.cap);
	if (again.p)
		explicit_bzero(again.p, again.cap);
	buf_free(&pw);
	buf_free(&again);
	store_close(&s);
	return rc;
}

/* bufio.Scanner (ScanLines) over stdin: the next line in *line (its CR dropped), 1 at the
 * end, -1 with Go's text: "bufio.Scanner: token too long" for a line Scanner's 64 KiB buffer
 * cannot hold with its newline. */
struct scanner {
	char buf[65536];
	size_t start, end;
	bool eof;
};

static int scan(struct scanner *sc, const char **line, size_t *n, char *err, size_t errlen)
{
	for (;;) {
		char *nl = memchr(sc->buf + sc->start, '\n', sc->end - sc->start);
		if (nl != NULL) {
			*line = sc->buf + sc->start;
			*n = (size_t)(nl - *line);
			sc->start = (size_t)(nl - sc->buf) + 1;
			if (*n > 0 && (*line)[*n - 1] == '\r')
				(*n)--;
			return 0;
		}
		if (sc->eof) {
			if (sc->end == sc->start)
				return 1;
			*line = sc->buf + sc->start;
			*n = sc->end - sc->start;
			sc->start = sc->end;
			if (*n > 0 && (*line)[*n - 1] == '\r')
				(*n)--;
			return 0;
		}
		if (sc->start > 0) {
			memmove(sc->buf, sc->buf + sc->start, sc->end - sc->start);
			sc->end -= sc->start;
			sc->start = 0;
		}
		if (sc->end == sizeof sc->buf)
			return fail(err, errlen, "bufio.Scanner: token too long");
		ssize_t r = read(0, sc->buf + sc->end, sizeof sc->buf - sc->end);
		if (r < 0 && errno == EINTR)
			continue;
		if (r < 0)
			return fail(err, errlen, "read /dev/stdin: %s", safefile_errstr(errno));
		if (r == 0)
			sc->eof = true;
		sc->end += (size_t)r;
	}
}

/* strings.TrimSpace (Unicode's white space; an invalid byte is not space). */
static void trim_space(const char *s, size_t n, size_t *from, size_t *to)
{
	size_t a = 0, last = 0;
	while (a < n) {
		size_t sz;
		if (!go_is_space(go_utf8_rune((const unsigned char *)s + a, n - a, &sz)))
			break;
		a += sz;
	}
	last = a;
	for (size_t i = a; i < n;) {
		size_t sz;
		int32_t r = go_utf8_rune((const unsigned char *)s + i, n - i, &sz);
		i += sz;
		if (!go_is_space(r))
			last = i;
	}
	*from = a;
	*to = last;
}

/* 0, 1 when none was typed at the keyboard and nothing changed, or -1. */
static int cmd_keys(const struct cfg *c, const char *name, bool off, char *err, size_t errlen)
{
	struct store s;
	if (open_store(c, &s, err, errlen) != 0)
		return -1;
	struct scanner *sc = calloc(1, sizeof *sc);
	char **keys = NULL;
	int nkeys = 0, rc = -1;
	const struct user *u = store_find(&s, name);
	bool typed = !off && isatty(0) != 0;
	if (sc == NULL) {
		fail(err, errlen, "cannot allocate memory");
		goto out;
	}
	if (u == NULL) {
		struct buf q = {0};
		go_quote_bytes(&q, name, strlen(name));
		fail(err, errlen, "no user %s", buf_str(&q));
		buf_free(&q);
		goto out;
	}
	if (typed) {
		char how[80];
		snprintf(how, sizeof how, "con-users keys %s off", name);
		userscmd_ask_keys(stderr, name, u->nkeys, how);
	}
	while (!off) {
		const char *line = NULL;
		size_t n = 0, a = 0, b = 0;
		int r = scan(sc, &line, &n, err, errlen);
		if (r < 0)
			goto out;
		if (r == 1)
			break;
		trim_space(line, n, &a, &b);
		if (a == b || line[a] == '#')
			continue;
		char **nk = realloc(keys, (size_t)(nkeys + 1) * sizeof *nk);
		char *k = malloc(b - a + 1);
		if (nk == NULL || k == NULL) {
			if (nk)
				keys = nk;
			free(k);
			fail(err, errlen, "cannot allocate memory");
			goto out;
		}
		keys = nk;
		memcpy(k, line + a, b - a);
		k[b - a] = '\0';
		/* A NUL byte is a control character to Go's CleanKey: keep it one here, not the
		 * end of the line. */
		for (size_t i = 0; i < b - a; i++)
			if (k[i] == '\0')
				k[i] = '\x01';
		keys[nkeys++] = k;
	}
	if (typed && nkeys == 0) {
		fputs(USERSCMD_NO_KEY, stderr);
		rc = 1;
	} else if (store_set_keys(&s, name, (const char *const *)keys, nkeys, err, errlen) == 0) {
		fprintf(stderr, "%d key(s) set for %s\n", nkeys, name);
		rc = 0;
	}
out:
	for (int i = 0; i < nkeys; i++)
		free(keys[i]);
	free(keys);
	free(sc);
	store_close(&s);
	return rc;
}

static int cmd_deluser(const struct cfg *c, const char *name, char *err, size_t errlen)
{
	struct store s;
	if (open_store(c, &s, err, errlen) != 0)
		return -1;
	int rc = store_delete(&s, name, err, errlen);
	if (rc == 0)
		fprintf(stderr, "user %s removed\n", name);
	struct pushed_list l;
	if (rc == 0 && c->pushed[0] != '\0' && pushed_load(&l, c->pushed, NULL, NULL, NULL, 0) > 0) {
		if (pushed_find(&l, name) != NULL) {
			struct buf b = {0};
			users_also_pushed_text(&b, l.from, name);
			fprintf(stderr, "%s\n", buf_str(&b));
			buf_free(&b);
		}
		pushed_free(&l);
	}
	store_close(&s);
	return rc;
}

static int cmd_role(const struct cfg *c, const char *name, const char *role, char *err,
		    size_t errlen)
{
	struct store s;
	if (open_store(c, &s, err, errlen) != 0)
		return -1;
	int rc = store_set_role(&s, name, role, err, errlen);
	if (rc == 0)
		fprintf(stderr, "%s is now %s\n", name,
			strcmp(role, "admin") == 0 ? "an administrator" : "an ordinary user");
	store_close(&s);
	return rc;
}

/* The device account the accounts are written with (Go's recoveryAccount): none unless scp
 * and sftp are on. A setting that cannot be read, or a user who has the account's name (one
 * made before it was reserved), leaves it out and says why; the users are written anyway.
 * true: r is to be freed once dev has been used. */
static bool recovery_account(const struct cfg *c, const struct user *users, int n,
			     struct recoverycfg *r, struct accounts_recovery *dev)
{
	char path[PATH_MAX], e[1024];
	safefile_join(path, sizeof path, c->state, RECOVERY_FILE);
	if (recoverycfg_load(path, r, e, sizeof e) != 0) {
		fprintf(stderr, "no recovery account: %s\n", e);
		return false;
	}
	for (int i = 0; r->sftp && i < n; i++)
		if (strcmp(users[i].name, ACCOUNTS_RECOVERY) == 0) {
			fprintf(stderr, "no recovery account: a user is named \"recovery\" (delete that user)\n");
			r->sftp = false;
		}
	if (!r->sftp) {
		recoverycfg_free(r);
		return false;
	}
	*dev = (struct accounts_recovery){r->hash, (const char *const *)r->keys, r->nkeys};
	return true;
}

static void say_left_out(void *arg, const char *name)
{
	(void)arg;
	char text[USERS_LEFT_OUT_LEN];
	users_left_out_text(name, text, sizeof text);
	fprintf(stderr, "%s\n", text);
}

static void say_left_out_pushed(void *arg, const char *name, const char *why)
{
	(void)arg;
	struct buf q = {0};
	go_quote(&q, name, strlen(name));
	fprintf(stderr, "the user %s from mothership is left out of the system accounts: %s\n", buf_str(&q), why);
	buf_free(&q);
}

/* The users written out as the system accounts (after each command that changes them):
 * root's hash first (its note on stderr), then the accounts; with no readable store, the
 * accounts with no users. */
static int write_accounts(const struct cfg *c, char *err, size_t errlen)
{
	if (c->accounts_out[0] == '\0')
		return 0;
	struct store s;
	char serr[1024];
	bool have = open_store(c, &s, serr, sizeof serr) == 0;
	const struct user *users = NULL;
	int n = 0;
	bool store_root = false;
	if (have) {
		users = store_users(&s, &n);
		for (int i = 0; i < n; i++)
			store_root |= c->root_is_user && strcmp(users[i].name, "root") == 0 &&
				      users[i].uid == 0;
	}
	/* The Opengear's root takes the store's password: root's own file is not needed. */
	char *rh = NULL;
	if (c->root_hash[0] != '\0' && !store_root) {
		char note[2048];
		rh = accounts_root_hash(c->root_hash, note, sizeof note);
		if (note[0] != '\0')
			fprintf(stderr, "%s\n", note);
		if (rh == NULL) {
			if (have)
				store_close(&s);
			return fail(err, errlen, "cannot allocate memory");
		}
	}
	/* The service's account is in the recovery store's group (the store's files are its). */
	struct accounts_opts o = {.root_hash = rh, .root_is_user = c->root_is_user,
				  .store_member = "consoled", .left_out = say_left_out};
	char werr[1024];
	int rc;
	if (!have) {
		if (accounts_write(c->accounts_base, c->accounts_out, c->group, NULL, 0, &o, werr,
				   sizeof werr) != 0)
			fail(err, errlen, "%s\n%s", serr, werr);
		else
			fail(err, errlen, "%s (written out with no users)", serr);
		rc = -1;
	} else {
		o.ssh_passwords = store_ssh_passwords(&s);
		o.store = &s;
		users = store_users(&s, &n);
		struct recoverycfg r;
		struct accounts_recovery dev;
		bool have_r = recovery_account(c, users, n, &r, &dev);
		if (have_r)
			o.recovery = &dev;
		/* The serial console takes root's shadow line at its word: never the factory
		 * password's hash there, also when nothing says that it must be changed (con-users
		 * takes any password). */
		for (int i = 0; store_root && i < n; i++)
			if (users[i].uid == 0 && !users[i].must_change &&
			    store_maybe_factory(&s, users[i].hash)) {
				o.root_closed = true;
				fprintf(stderr, "root's password is the factory one, or its hash cannot be checked: "
						"root cannot log in at the serial console until it has another\n");
			}
		struct pushed_list given;
		/* the switch is looked at too: turned off while the service does not run, its list may be there */
		struct pushsw sw;
		int have_p = c->pushed[0] == '\0' || !pushsw_joined(c->state) ? 0 : pushsw_load(c->state, &sw, werr, sizeof werr);
		if (have_p == 1) {
			pushsw_free(&sw);
			have_p = pushed_load(&given, c->pushed, say_left_out_pushed, NULL, werr, sizeof werr);
		}
		if (have_p < 0) /* the unit's own are written all the same */
			fprintf(stderr, "the users from mothership: %s; none of them can log in by SSH\n", werr);
		if (have_p > 0) {
			o.pushed = &given;
			o.left_out_pushed = say_left_out_pushed;
		}
#ifndef CON_NG_NO_LDAP
		/* /run/con-ng/console beside /run/con-ng/accounts: every command that writes the accounts so
		 * finds the service's file by itself */
		char at[PATH_MAX], why[2048];
		struct ldapaccounts dir;
		snprintf(at, sizeof at, "%s", c->accounts_out);
		for (size_t k = strlen(at); k > 1 && at[k - 1] == '/';)
			at[--k] = '\0';
		char *last = strrchr(at, '/');
		snprintf(last != NULL ? last + 1 : at, last != NULL ? sizeof at - (size_t)(last + 1 - at) : sizeof at, "console/" LDAPFILE_NAME);
		ldapaccounts_make(&dir, users, n, have_p > 0 ? &given : NULL, c->state, at, why, sizeof why);
		if (why[0] != '\0')
			fprintf(stderr, "SSH keys from LDAP: %s\n", why);
		if (dir.users != NULL)
			users = dir.users;
#endif
		rc = accounts_write(c->accounts_base, c->accounts_out, c->group, users, n, &o, werr,
				    sizeof werr);
#ifndef CON_NG_NO_LDAP
		ldapaccounts_free(&dir);
#endif
		if (have_p > 0)
			pushed_free(&given);
		if (have_r)
			recoverycfg_free(&r);
		if (rc != 0)
			fail(err, errlen, "the system accounts were not written: %s", werr);
		store_close(&s);
	}
	free(rh);
	return rc;
}

static int count_substr(const char *s, const char *sub)
{
	int n = 0;
	for (const char *p = s; (p = strstr(p, sub)) != NULL; p += strlen(sub))
		n++;
	return n;
}

static int cmd_listeners(const struct cfg *c, const char *conf, const char *gate, char *err,
			 size_t errlen)
{
	if (count_substr(c->ports, "%d") != 1)
		return fail(err, errlen, "listeners: say where the ports are with -ports PATTERN");
	char path[PATH_MAX];
	safefile_join(path, sizeof path, c->state, "ports.json");
	int nports = service_count_ports(c->ports, c->first);
	struct portcfg *cfgs = calloc(PORTCFG_MAX_PORTS, sizeof *cfgs);
	if (cfgs == NULL)
		return fail(err, errlen, "cannot allocate memory");
	int got = portcfg_load(path, nports, cfgs, err, errlen);
	int rc = -1;
	if (got >= 0) {
		/* the ports there are: settings kept for others are not listened for */
		/* the systems' definitions alone (nothing of their secrets); those that cannot be
		 * read are none, and the serial ports' listeners are made all the same */
		struct sysdef *defs = NULL;
		int ndefs = 0;
		char why[600];
		if (sysdefs_load(c->state, &defs, &ndefs, why, sizeof why) != 0) {
			fprintf(stderr, "listeners: the defined systems: %s; no SSH to them\n", why);
			defs = NULL;
			ndefs = 0;
		}
		struct usbdef *usb = NULL; /* the USB consoles', likewise */
		int nusb = 0;
		if (usbdefs_load(c->state, &usb, &nusb, why, sizeof why) != 0) {
			fprintf(stderr, "listeners: the USB consoles: %s; no SSH to them\n", why);
			usb = NULL;
			nusb = 0;
		}
		rc = write_listeners_all(conf, gate, cfgs, nports, usb, nusb, defs, ndefs, stderr, err, errlen);
		usbdefs_free(usb, nusb);
		sysdefs_free(defs, ndefs);
		portcfg_free(cfgs, got);
	}
	free(cfgs);
	return rc;
}

/* give_back: a file root made in the service's directory becomes the directory owner's, as
 * S70console makes every file there at start: only a plain file with one name (never through
 * a link, never a hard link the service's account made to another file), and only when root
 * owns it. Nothing to do when not run as root. */
static void give_back(const char *dir, const char *path)
{
	struct stat d, st;
	if (geteuid() != 0 || stat(dir, &d) != 0 || d.st_uid == 0)
		return;
	if (lstat(path, &st) != 0 || !S_ISREG(st.st_mode) || st.st_nlink != 1 || st.st_uid != 0)
		return;
	if (lchown(path, d.st_uid, d.st_gid) != 0)
		return; /* the line is written all the same; the service's next one may be dropped */
}

/* What a switch needs besides (Go's needsAdmin). */
static const char *needs(enum msetting w)
{
	return w == MSET_USB ? ", as far as ports allows" : ", if admin is on too";
}

/* What a value of take-updates means (Go's updatesText). */
static const char *updates_text(const char *v)
{
	return strcmp(v, "on") == 0 ? "mothership may update this unit, if updates is on too" : strcmp(v, "once") == 0 ? "mothership may bring one update of con-ng, if updates is on too; then it is off" : "mothership may not update this unit";
}

/* The settings beside the policy, as policy shows its keys (Go's policyCommand, showSystems). */
static void show_settings(const struct msetting_at *at)
{
	char v[MSET_VALUE + 8], why[1300];
	for (int i = 0; i < MSET_COUNT; i++) {
		const struct msetting_kind *k = &msettings[i];
		int rc = msetting_now(at, (enum msetting)i, v, why, sizeof why);
		if (rc > 0)
			printf("NOT SAVED: %s\n", why);
		if (k->what == NULL && rc < 0)
			printf("%s none (the setting's file is damaged (%s): no system is offered until it is set again)\n", k->key, why);
		else if (k->what == NULL)
			printf("%s %s\n", k->key, v[0] != '\0' ? strcat(v, " (set)") : "none (not set: the default)");
		else if (k->three && rc < 0)
			printf("%s off (the setting's file is damaged: %s)\n", k->key, why);
		else if (k->three)
			printf("%s %s (%s)\n", k->key, v, updates_text(v));
		else if (rc < 0)
			printf("%s off (the switch's file is damaged: %s)\n", k->key, why);
		else if (strcmp(v, "on") == 0)
			printf("%s on (mothership may %s%s)\n", k->key, k->what, needs((enum msetting)i));
		else
			printf("%s off (mothership may not %s)\n", k->key, k->what);
	}
}

static int set_setting(const struct cfg *c, const struct msetting_at *at, enum msetting w, const char *arg, char *err,
		       size_t errlen)
{
	const struct msetting_kind *k = &msettings[w];
	bool sw = k->what != NULL, on = strcmp(arg, "on") == 0;
	const char *value = !sw && strcmp(arg, "default") == 0 ? "" : arg;
	char line[200], who[96];
	if (sw && !k->three && !on && strcmp(arg, "off") != 0)
		return fail(err, errlen, "usage: con-mothership policy %s on|off", k->key);
	int rc = msetting_set(at, w, value, err, errlen);
	if (rc < 0)
		return errno == EACCES && geteuid() != 0
			       ? fail(err, errlen, "the policy is root's to read and set: run it with doas (doas con-mothership policy)")
			       : -1;
	snprintf(line, sizeof line, "mothership policy%s: %s %s (con-mothership)", rc > 0 ? " (NOT SAVED)" : "", k->key,
		 value[0] != '\0' ? value : "(default: none)");
	audit_line(c->state, AUDIT_ADMIN, users_by_doas(who), "", line);
	if (rc != 0)
		return -1;
	if (k->three) {
		fprintf(stderr, "%s %s: %s\n", k->key, value, updates_text(value));
		if (strcmp(value, "off") != 0)
			fputs("While this is on, whoever controls mothership can replace all software on this unit, and so gets everything on it: passwords, keys and all ports.\n", stderr);
		return 0;
	}
	if (sw) {
		fprintf(stderr, "mothership may %s: %s%s\n", k->what, value, on ? needs(w) : "");
		return 0;
	}
	fprintf(stderr, "mothership policy: systems %s (con-uplink sends it within 10 s to a mothership that knows systems)\n",
		value[0] != '\0' ? value : "the default (none)");
	if (value[0] != '\0' && strcmp(value, "none") != 0)
		fputs("From \"watch\" on, a person on mothership who opens a system makes this unit log in to it with the saved login. Mothership never gets the password or key.\n", stderr);
	return 0;
}

static const char *users_level(enum pushsw_level l)
{
	return l == PUSHSW_OFF ? "off" : l == PUSHSW_ORDINARY ? "ordinary users only" : "administrators too";
}

/* The switch for people from mothership, as policy shows its keys (Go's showUsers). */
static void show_users(const struct cfg *c)
{
	struct pushsw s;
	char why[1200], key[PUSHSW_SHORT];
	int rc = pushsw_load(c->state, &s, why, sizeof why);
	if (rc < 0) {
		printf("users off (the switch's file is damaged: %s)\n", why);
	} else if (rc == 0) {
		fputs("users off (people from mothership may not log in on this unit)\n", stdout);
	} else {
		pushsw_short(&s, key);
		printf("users %s (people from mothership may log in on this unit: %s; this unit's key: %s)\n", pushsw_word(s.level),
			users_level(s.level), key);
		pushsw_free(&s);
	}
}

/* From here on as the account whose the settings are: the files are the service's. */
static int as_service(const char *dir, char *err, size_t errlen)
{
	struct stat st;
	if (geteuid() != 0)
		return 0;
	if (stat(dir, &st) != 0)
		return fail(err, errlen, "stat %s: %s", dir, safefile_errstr(errno));
	if (st.st_uid != 0 && (setgroups(1, &st.st_gid) != 0 || setgid(st.st_gid) != 0 || setuid(st.st_uid) != 0))
		return fail(err, errlen, "cannot go on as the owner of %s: %s", dir, safefile_errstr(errno));
	return 0;
}

#define FULL_CONTROL "At \"administrators\", whoever controls mothership has full control of this unit: every administrator there of this unit's branch is root here, and can read the password hashes of all people in the list. Removing one of them there does not undo what he set up here."

/* policy users off|ordinary|administrators [FINGERPRINT] (Go's usersCommand): to turn it on, the
 * fingerprint of the mothership's CA is shown and asked about, or given; the certificate stored is the one
 * with that fingerprint. */
static int cmd_users(const struct cfg *c, int argc, char **argv, char *err, size_t errlen)
{
	int level = argc >= 1 && argc <= 2 ? pushsw_level(argv[0]) : -1;
	char ca_path[PATH_MAX], print[PUSHSW_PRINT], line[100], who[96], why[1200], key[PUSHSW_SHORT];
	const char *given = argc == 2 ? argv[1] : "";
	struct store st;
	struct pushsw s;
	if (level < 0)
		return fail(err, errlen, "usage: con-mothership policy users off|ordinary|administrators [FINGERPRINT]");
	users_by_doas(who);
	if (as_service(c->state, err, errlen) != 0)
		return -1;
	if (open_store(c, &st, err, errlen) != 0)
		return errno == EACCES ? fail(err, errlen, "the policy is root's to read and set: run it with doas (doas con-mothership policy)") : -1;
	bool was = pushsw_load(c->state, &s, why, sizeof why) == 1, own = level != PUSHSW_OFF && pushkeep_own_admin(&st);
	if (was)
		pushsw_free(&s);
	store_close(&st);
	safefile_join(ca_path, sizeof ca_path, c->uplink_status[0] != '\0' ? c->uplink_status : WEB_MSHIP_STATUS, "../" PUSHSW_CA);
	if (level == PUSHSW_ADMINS)
		fputs(FULL_CONTROL "\n", stderr);
	size_t n = 0;
	unsigned char *ca = level != PUSHSW_OFF && !was && *given == '\0' && pushsw_joined(c->state) ? pushsw_ca(ca_path, &n) : NULL;
	if (ca != NULL) {
		pushsw_ca_print(ca, n, print);
		free(ca);
		if (!isatty(0))
			return fail(err, errlen, "give the fingerprint of the mothership's CA, in full, as mothership shows it (there is no terminal to ask on)");
		if (!own)
			return fail(err, errlen, "%s", PUSHKEEP_NO_ADMIN);
		fprintf(stderr, "The CA of the mothership this unit has joined has the fingerprint\n  %s\nIs this mothership's? (yes/no) ", print);
		if (fgets(line, sizeof line, stdin) == NULL)
			line[0] = '\0';
		line[strcspn(line, " \t\r\n")] = '\0';
		if (strcmp(line, "yes") != 0)
			return fail(err, errlen, "nothing was changed");
		given = print;
	}
	if (pushkeep_switch(c->state, NULL, ca_path, own, (enum pushsw_level)level, given, err, errlen) != 0)
		return -1;
	snprintf(line, sizeof line, "mothership policy: users %s (con-mothership)", pushsw_word((enum pushsw_level)level));
	audit_line(c->state, AUDIT_ADMIN, who, "", line);
	fprintf(stderr, "people from mothership may log in on this unit: %s\n", users_level((enum pushsw_level)level));
	if (!was && pushsw_load(c->state, &s, why, sizeof why) == 1) {
		pushsw_short(&s, key);
		fprintf(stderr, "This unit's key has the fingerprint\n  %s\nAn administrator of mothership has to accept it there: compare it.\n", key);
		pushsw_free(&s);
	}
	return 0;
}

/* policy [KEY VALUE] (con-mothership policy): the unit's policy for mothership shown, or one
 * value set ("default" unsets it), as console/cmd/con-consoled/policy.go. The file is the
 * service account's (mpolicy_save): con-uplink asks the service at its next look (10 s) and
 * tells mothership. */
static int cmd_policy(const struct cfg *c, int argc, char **argv, char *err, size_t errlen)
{
	static const char usage_policy[] =
		"usage: con-mothership policy [KEY VALUE]: ports none|watch|use|manage|default, shell|updates|restore|admin off|on|default, systems none|watch|use|manage|default, restart|usb on|off, take-updates off|once|on, users off|ordinary|administrators [FINGERPRINT]";
	char path[PATH_MAX], lerr[1200] = "";
	struct mpolicy p;
	if (argc >= 1 && strcmp(argv[0], "users") == 0)
		return cmd_users(c, argc - 1, argv + 1, err, errlen);
	safefile_join(path, sizeof path, c->state, MPOLICY_FILE);
	/* the running service's directory for its mothership socket: root's word reaches it there
	 * even when nothing can be saved (mpolicy.h) */
	char held[PATH_MAX];
	const char *sock = c->mothership_socket[0] != '\0' ? c->mothership_socket : NULL, *slash = sock != NULL ? strrchr(sock, '/') : NULL;
	if (slash != NULL)
		snprintf(held, sizeof held, "%.*s/" MPOLICY_HELD, (int)(slash - sock), sock);
	else
		safefile_join(held, sizeof held, c->state, MPOLICY_HELD);
	char held_dir[PATH_MAX], leave[PATH_MAX];
	snprintf(held_dir, sizeof held_dir, "%s", held);
	*strrchr(held_dir, '/') = '\0';
	safefile_join(leave, sizeof leave, held_dir, MSOCK_LEAVING);
	const struct msetting_at at = {.dir = c->state, .held = held_dir, .leaving = leave};
	int rc = mpolicy_now(path, held, &p, lerr, sizeof lerr);
	if (rc != 0 && errno == EACCES && geteuid() != 0)
		return fail(err, errlen, "the policy is root's to read and set: run it with doas (doas con-mothership policy)");
	if (argc == 0) {
		if (rc > 0)
			printf("NOT SAVED: %s\n", lerr);
		else if (rc < 0)
			printf("the policy's file is damaged (%s): nothing is allowed until it is set again\n", lerr);
		struct mpolicy in = mpolicy_effective(&p, false);
		for (int k = 0; k < MPOLICY_KEYS; k++)
			printf("%s %s %s\n", mpolicy_keys[k], in.v[k],
				p.v[k][0] != '\0' ? "(set)"
				: strcmp(mpolicy_keys[k], "shell") == 0
					? "(not set: the default; off while this unit reaches mothership over the Internet)"
					: "(not set: the default)");
		show_settings(&at);
		show_users(c);
		return 0;
	}
	for (int w = 0; argc == 2 && w < MSET_COUNT; w++)
		if (strcmp(argv[0], msettings[w].key) == 0)
			return set_setting(c, &at, (enum msetting)w, argv[1], err, errlen);
	if (argc != 2)
		return fail(err, errlen, "%s", usage_policy);
	const char *value = strcmp(argv[1], "default") == 0 ? "" : argv[1];
	rc = mpolicy_change_key(path, held, argv[0], value, err, errlen);
	if (rc >= 0) { /* as the web UI's (web_mship.c); 1: in force, not saved */
		char ignore[1200];
		struct buf w = {0};
		mpolicy_now(path, held, &p, ignore, sizeof ignore);
		buf_addf(&w, "mothership policy%s: ", rc > 0 ? " (NOT SAVED)" : "");
		mpolicy_words(&w, &p);
		buf_adds(&w, " (con-mothership)");
		char who[96]; /* as the SLC's */
		audit_line(c->state, AUDIT_ADMIN, users_by_doas(who), "", buf_str(&w));
		buf_free(&w);
	}
	if (rc != 0)
		return -1;
	fprintf(stderr, "mothership policy: %s %s (con-uplink sends it within 10 s)\n", argv[0],
		value[0] != '\0' ? value : "the default");
	return 0;
}

/* joined (con-mothership join, S70console): the service's own record that the unit has joined
 * a mothership (msockd.h); the directory's owner's from the first moment. */
static int cmd_joined(const struct cfg *c, char *err, size_t errlen)
{
	char path[PATH_MAX];
	struct stat st;
	if (stat(c->state, &st) != 0)
		return fail(err, errlen, "stat %s: %s", c->state, safefile_errstr(errno));
	safefile_join(path, sizeof path, c->state, MSOCK_JOINED);
	bool root = geteuid() == 0;
	if (safefile_write_as(path, "joined\n", 7, 0600, 1, root ? st.st_uid : (uid_t)-1, root ? st.st_gid : (gid_t)-1, err, errlen) != 0)
		return -1;
	const struct msetting_at at = {.dir = c->state};
	msetting_forget(&at); /* (they are off already: the record is new) */
	return pushsw_forget(c->state, false, err, errlen); /* people from the one before do not count here */
}

/* One line in the activity log of the state dir, from a program run by root: a file this
 * makes (the first line, or one after a rotation) is given to the directory's owner. */
int audit_line(const char *dir, enum audit_kind k, const char *who, const char *from, const char *what)
{
	static const char *const names[] = {"audit.log", "audit.log.1", "audit.log" AUDIT_KEEP,
					    "audit.log" AUDIT_KEEP ".1"};
	char path[PATH_MAX];
	safefile_join(path, sizeof path, dir, names[0]);
	struct audit *a = audit_open(path, AUDIT_CAP);
	if (a == NULL)
		return -1;
	audit_record(a, k, who, from, "%s", what);
	audit_close(a);
	for (size_t i = 0; i < sizeof names / sizeof names[0]; i++) {
		safefile_join(path, sizeof path, dir, names[i]);
		give_back(dir, path);
	}
	return 0;
}

/* con-consoled panel's lines (paneld.h). */
static void panel_record(const char *state, const char *who, const char *from, const char *what)
{
	/* presses of the button may come in any number, from anyone who stands there */
	enum audit_kind k = strncmp(what, PANEL_LINE, sizeof PANEL_LINE - 1) == 0 ? AUDIT_EVENT : AUDIT_RESET;
	audit_line(state, k, who, from, what);
}

/* panel-settings [factory-reset on|off]: con-panel, root's way to see and set what the Erase
 * button is allowed (panelcfg.h), as Go's panelCommand with the one setting that means
 * something here; the file's other one (reset_users) is kept as it is. */
static int cmd_panel_settings(const struct cfg *c, int argc, char **argv, char *err, size_t errlen)
{
	char path[PATH_MAX], why[1024] = "";
	struct panelcfg p;
	safefile_join(path, sizeof path, c->state, PANELCFG_FILE);
	int bad = panelcfg_load(path, &p, why, sizeof why); /* damaged: the defaults, until set again */
	if (argc == 0) {
		if (bad != 0)
			printf("the settings' file could not be read (%s): the factory reset is allowed until it is set again\n", why);
		printf(p.factory_reset ? "factory-reset on (the Erase button's factory reset is allowed)\n"
						: "factory-reset off (the Erase button's factory reset is turned off)\n");
		return 0;
	}
	char q[256];
	if (argc != 2)
		return fail(err, errlen, "usage: con-panel [factory-reset on|off]");
	if (strcmp(argv[1], "on") != 0 && strcmp(argv[1], "off") != 0)
		return fail(err, errlen, "%s: on or off", go_quotes(argv[1], q, sizeof q));
	if (strcmp(argv[0], "factory-reset") != 0)
		return fail(err, errlen, "%s: factory-reset is this unit's one setting", go_quotes(argv[0], q, sizeof q));
	/* Held from the read to the write: the web UI's change or a restore meanwhile is kept. */
	int lock = safefile_lock(path, PANELCFG_LOCK_MS, err, errlen);
	if (lock == -1)
		return -1;
	panelcfg_load(path, &p, why, sizeof why);
	p.factory_reset = strcmp(argv[1], "on") == 0;
	int rc = panelcfg_save(path, &p, err, errlen);
	if (rc == 0)
		give_back(c->state, path);
	safefile_unlock(lock);
	if (rc != 0)
		return -1;
	struct buf w = {0};
	buf_adds(&w, "front panel settings: ");
	panelcfg_words(&w, &p);
	buf_adds(&w, " (con-panel)");
	audit_line(c->state, AUDIT_ADMIN, "root", "", buf_str(&w));
	buf_free(&w);
	fprintf(stderr, "front panel: factory reset %s (the Erase button takes it within 2 s)\n",
		p.factory_reset ? "allowed" : "not allowed");
	return 0;
}

/* audit WHO FROM WHAT: one line in the activity log (STATE/audit.log), for root's commands
 * that act outside the service (con-flash). The service writes the same file. */
static int cmd_audit(const struct cfg *c, const char *who, const char *from, const char *what,
		     char *err, size_t errlen)
{
	/* S10settings' ALERT may come at every boot */
	enum audit_kind k = strncmp(what, "ALERT ", 6) == 0 ? AUDIT_EVENT : AUDIT_ADMIN;
	if (audit_line(c->state, k, who, from, what) != 0)
		return fail(err, errlen, "cannot allocate memory");
	return 0;
}

/* A list file, made whole and renamed into place, for everyone to read (names only). */
static int put_list(const char *path, const struct buf *b, char *err, size_t errlen)
{
	char tmp[PATH_MAX];
	snprintf(tmp, sizeof tmp, "%s.new", path);
	unlink(tmp);
	int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
	if (fd < 0)
		return fail(err, errlen, "%s: %s", tmp, safefile_errstr(errno));
	bool ok = fchmod(fd, 0644) == 0 &&
		  (b->len == 0 || write(fd, b->p, b->len) == (ssize_t)b->len);
	if (close(fd) != 0 || !ok || rename(tmp, path) != 0) {
		int e = errno;
		unlink(tmp);
		return fail(err, errlen, "%s: %s", path, safefile_errstr(e));
	}
	return 0;
}

/* The rights on the USB consoles of a state directory; none if they cannot be read. */
struct usb_rights {
	struct usbdef *defs;
	int n;
};

static void grants_of(void *arg, struct user *u, int n)
{
	const struct usb_rights *r = arg;
	for (int i = 0; i < n; i++)
		for (int k = 0; k < r->n; k++)
			u[i].usb[r->defs[k].n - USB_FIRST] = (unsigned char)usbdef_level(&r->defs[k], u[i].name, u[i].uid);
}

static void with_rights(struct store *s, struct usb_rights *r, const char *dir)
{
	char why[1024];
	if (usbdefs_load(dir, &r->defs, &r->n, why, sizeof why) != 0)
		r->n = 0;
	s->opts.grants = grants_of;
	s->opts.grants_arg = r;
	store_regrant(s);
}

/* refuse OUT [DIR]: the logins refused (refuse.h) while it is open which accounts are the newer
 * ones, STATE's or those in DIR/users.json (without DIR, or if they cannot be read: not at
 * hand), written to OUT; said on standard output: "refused: NAMES" and "let in: NAMES". */
static int cmd_refuse(const struct cfg *c, const char *out, const char *dir, char *err, size_t errlen)
{
	struct store now, kept;
	if (open_store(c, &now, err, errlen) != 0)
		return -1;
	struct cfg other = *c;
	char why[1024];
	bool have = false;
	if (dir != NULL) {
		other.state = dir;
		have = open_store(&other, &kept, why, sizeof why) == 0;
		int n = 0;
		if (have)
			store_users(&kept, &n);
		if (have && n == 0) { /* no users.json there: nothing is known */
			store_close(&kept);
			have = false;
		}
	}
	struct usb_rights here = {0}, there = {0};
	with_rights(&now, &here, c->state);
	if (have)
		with_rights(&kept, &there, dir);
	struct buf refused = {0}, let_in = {0};
	refuse_list(&now, have ? &kept : NULL, &refused, &let_in);
	int rc = refused.oom || let_in.oom ? fail(err, errlen, "cannot allocate memory")
					   : put_list(out, &refused, err, errlen);
	if (rc == 0)
		for (int i = 0; i < 2; i++) {
			struct buf *b = i == 0 ? &refused : &let_in;
			for (size_t k = 0; k < b->len; k++)
				if (b->p[k] == '\n')
					b->p[k] = ' ';
			if (b->len > 0)
				printf("%s: %.*s\n", i == 0 ? "refused" : "let in", (int)b->len - 1, b->p);
		}
	buf_free(&refused);
	buf_free(&let_in);
	if (have)
		store_close(&kept);
	store_close(&now);
	usbdefs_free(here.defs, here.n);
	usbdefs_free(there.defs, there.n);
	return rc;
}

static void say_note(void *arg, const char *note)
{
	(void)arg;
	printf("%s\n", note);
}

/* settings-keep DIR here|elsewhere [CHOICE...]: the copy of the settings in DIR, which is to take the state's place,
 * made to leave the state's systems and USB consoles as they are but for the choices (restorepick_copy; con-usb).
 * "here": the copy is this same unit's. The notes on standard output. */
static int cmd_settings_keep(const struct cfg *c, int argc, char **argv, char *err, size_t errlen)
{
	unsigned chosen = 0;
	bool here = argc >= 2 && strcmp(argv[1], "here") == 0;
	if (argc < 2 || (!here && strcmp(argv[1], "elsewhere") != 0))
		return fail(err, errlen, "settings-keep DIR here|elsewhere [CHOICE...]");
	for (int i = 2; i < argc; i++) {
		int k = 0;
		while (k < PICK_N && strcmp(argv[i], pick_words[k]) != 0)
			k++;
		if (k == PICK_N)
			return fail(err, errlen, "\"%s\": what else is restored is systems-settings, systems-rights, usb-settings, usb-rights", argv[i]);
		chosen |= 1u << k;
	}
	struct picked p;
	int rc = restorepick_copy(c->state, argv[0], chosen, here, c->root_is_user, &p, err, errlen);
	if (rc == 0 && picked_notes(&p, say_note, NULL) != 0)
		rc = fail(err, errlen, "cannot allocate memory");
	picked_free(&p);
	return rc;
}

static void lost_line(void *arg, const char *what)
{
	*(bool *)arg = true;
	printf("%s\n", what);
}

/* reform, which root's key-form runs as the service's account, whether or not the service runs: the
 * stored logins in the form wanted (sealing.h). What this unit cannot open stays as it is, a line for
 * each on standard output, and *lost. */
static int cmd_reform(const struct cfg *c, bool *lost, char *err, size_t errlen)
{
	const struct systems_opts so = {.dir = c->state};
	struct systems *s = systems_open(&so, err, errlen);
	bool one = false;
	int rc = s == NULL ? -1 : systems_reform(s, lost_line, lost, err, errlen);
	systems_free(s);
	if (rc != 0 || offbox_reform(c->state, &one, err, errlen) != 0)
		return -1;
	if (one)
		lost_line(lost, "the off-box backup's login");
	if (aaacfg_reform(c->state, &one, err, errlen) != 0)
		return -1;
	if (one)
		lost_line(lost, "the shared secret of the login servers");
	int r = settings_reform_client(c->state, err, errlen);
	if (r == 1)
		lost_line(lost, "the private key for the login servers");
	return r < 0 ? -1 : 0;
}

/* strconv.Atoi: 0, or -1. */
static int atoi_go(const char *s, int64_t *out)
{
	const char *d = s + (*s == '+' || *s == '-');
	if (*d == '\0' || strspn(d, "0123456789") != strlen(d))
		return -1;
	errno = 0;
	*out = strtoll(s, NULL, 10);
	return errno != 0 || *out < INT32_MIN || *out > INT32_MAX ? -1 : 0;
}

/* password-policy [KEY NUMBER ...]: Go's passwordPolicy: the policy shown, or the settings
 * named changed and the others left as they are. */
static int cmd_password_policy(const struct cfg *c, int argc, char **argv, char *err, size_t errlen)
{
	struct store s;
	struct store_draft d = {0};
	struct pwpolicy p;
	struct buf text = {0};
	int rc = -1;
	if (open_store(c, &s, err, errlen) != 0)
		return -1;
	for (int again = 1; again == 1;) { /* (again: the file was written by another meanwhile) */
		bool set;
		if (store_draft_begin(&s, &d, err, errlen) != 0)
			goto out;
		set = store_policy(&d.d, &p);
		if (argc == 0) {
			pwpolicy_text(&text, &p);
			printf("password policy: %s%s\n", buf_str(&text),
				set ? "" : " (none set: the web UI's own rule, and none for con-users)");
			rc = 0;
			goto out;
		}
		if (argc % 2 != 0) {
			fail(err, errlen, "password-policy: each of min-length, classes, max-age and history is followed by its number");
			goto out;
		}
		for (int i = 0; i < argc; i += 2) {
			static const char *const keys[] = {"min-length", "classes", "max-age", "history"};
			int64_t *const to[] = {&p.min_length, &p.classes, &p.max_age_days, &p.history};
			struct buf q = {0};
			int64_t n;
			int k = 0;
			if (atoi_go(argv[i + 1], &n) != 0) {
				go_quote_bytes(&q, argv[i + 1], strlen(argv[i + 1]));
				fail(err, errlen, "password-policy: %s: %s is not a number", argv[i], buf_str(&q));
				buf_free(&q);
				goto out;
			}
			while (k < 4 && strcmp(argv[i], keys[k]) != 0)
				k++;
			if (k == 4) {
				go_quote_bytes(&q, argv[i], strlen(argv[i]));
				fail(err, errlen, "password-policy: unknown setting %s (min-length, classes, max-age, history)",
				     buf_str(&q));
				buf_free(&q);
				goto out;
			}
			*to[k] = n;
		}
		if (store_set_policy(&d.d, &p, err, errlen) != 0 || (again = store_draft_write(&d, err, errlen)) < 0)
			goto out;
	}
	pwpolicy_text(&text, &p);
	fprintf(stderr, "password policy: %s\n", buf_str(&text));
	rc = 0;
out:
	store_draft_end(&s, &d, false);
	buf_free(&text);
	store_close(&s);
	return rc;
}

/* command: one of the commands; 0, or -1 with the text in err. */
static int command(const struct cfg *c, int argc, char **argv, char *err, size_t errlen)
{
	if (service_check_state(c->state, err, errlen) != 0)
		return -1;
	int rc;
	if (argc == 2 && strcmp(argv[0], "passwd") == 0) {
		rc = cmd_passwd(c, argv[1], err, errlen);
	} else if ((argc == 2 || (argc == 3 && strcmp(argv[2], "off") == 0)) && strcmp(argv[0], "keys") == 0) {
		if ((rc = cmd_keys(c, argv[1], argc == 3, err, errlen)) == 1)
			return 0;
	} else if (userscmd_is(argc, argv)) {
		struct store s;
		if (open_store(c, &s, err, errlen) != 0)
			return -1;
		rc = userscmd(c->state, &s, argc, argv, stdout, stderr, err, errlen);
		store_close(&s);
		if (rc == 1)
			return 0;
	} else if (argc == 2 && strcmp(argv[0], "deluser") == 0) {
		rc = cmd_deluser(c, argv[1], err, errlen);
	} else if (argc == 2 && strcmp(argv[0], "notice-copy") == 0) {
		return notice_copy(c->state, argv[1], err, errlen);
	} else if (argc == 3 && strcmp(argv[0], "listeners") == 0) {
		return cmd_listeners(c, argv[1], argv[2], err, errlen);
	} else if (argc == 3 && strcmp(argv[0], "network-files") == 0) {
		return netcfg_files(argv[1], argv[2], err, errlen);
	} else if (argc >= 1 && strcmp(argv[0], "net") == 0) {
		static struct webd_ctx ctx;
		ctx.state_dir = c->state;
		ctx.offers = SERVICE_OFFERS;
		return netcmd(&ctx, argc - 1, argv + 1, stdout, stderr, err, errlen);
	} else if (argc == 2 && strcmp(argv[0], "crypto-sshd") == 0) {
		return cryptocfg_sshd_file(c->state, argv[1], stderr, err, errlen);
	} else if (argc >= 1 && strcmp(argv[0], "crypto") == 0) {
		return cryptocfg_command(c->state, argc - 1, argv + 1, stdout, stderr, err, errlen);
	} else if (argc == 4 && strcmp(argv[0], "audit") == 0) {
		return cmd_audit(c, argv[1], argv[2], argv[3], err, errlen);
	} else if (argc == 1 && strcmp(argv[0], "joined") == 0) {
		return cmd_joined(c, err, errlen);
	} else if (argc >= 1 && strcmp(argv[0], "policy") == 0) {
		return cmd_policy(c, argc - 1, argv + 1, err, errlen);
	} else if (argc >= 1 && strcmp(argv[0], "panel-settings") == 0) {
		return cmd_panel_settings(c, argc - 1, argv + 1, err, errlen);
	} else if ((argc == 2 || argc == 3) && strcmp(argv[0], "refuse") == 0) {
		return cmd_refuse(c, argv[1], argc == 3 ? argv[2] : NULL, err, errlen);
	} else if (argc >= 1 && strcmp(argv[0], "settings-keep") == 0) {
		return cmd_settings_keep(c, argc - 1, argv + 1, err, errlen);
	} else if (argc == 2 && strcmp(argv[0], "crypto-lighttpd") == 0) {
		return cryptocfg_lighttpd_file(c->state, argv[1], stderr, err, errlen);
	} else if (argc >= 1 && strcmp(argv[0], "tftp") == 0) {
		if (recovery_tftp(c->state, WEB_RECOVERY_DIR, argc - 1, argv + 1, stdin, stdout, stderr, err,
				  errlen) != 0)
			return -1;
		rc = 0; /* the device account, perhaps */
	} else if (argc == 1 && strcmp(argv[0], "recovery-env") == 0) {
		return recovery_env(c->state, stdout, err, errlen);
	} else if (argc == 1 && strcmp(argv[0], "recovery-record") == 0) {
		return recovery_record(c->state, stdin, err, errlen);
	} else if (argc >= 1 && strcmp(argv[0], "cert") == 0) {
		if (argc == 2 && strcmp(argv[1], "install") == 0)
			return cert_install(c->state, 0, time(NULL), NULL, stderr, err, errlen);
		if (argc == 2 && strcmp(argv[1], "show") == 0)
			return cert_show(c->state, time(NULL), stdout, err, errlen);
		return fail(err, errlen, "usage: con-cert show | install (the private key and the full chain, PEM, on standard input)");
	} else if (argc == 3 && strcmp(argv[0], "role") == 0) {
		rc = cmd_role(c, argv[1], argv[2], err, errlen);
	} else if (argc >= 1 && strcmp(argv[0], "password-policy") == 0) {
		rc = cmd_password_policy(c, argc - 1, argv + 1, err, errlen);
#ifndef CON_NG_NO_LDAP
	} else if (argc == 1 && strcmp(argv[0], "ldap-gone") == 0) {
		char sock[PATH_MAX];
		if (c->pam_socket[0] != '\0')
			snprintf(sock, sizeof sock, "%s", c->pam_socket);
		else
			safefile_join(sock, sizeof sock, c->state, "pam.sock");
		return ldapaccounts_gone(sock, stderr, err, errlen);
#endif
	} else if (argc == 1 && strcmp(argv[0], "accounts") == 0) {
		if (c->accounts_out[0] == '\0')
			return fail(err, errlen, "accounts: say where with -accounts-out DIR");
		rc = 0;
	} else {
		struct buf words = {0}, q = {0};
		for (int i = 0; i < argc; i++) {
			if (i > 0)
				buf_adds(&words, " ");
			buf_adds(&words, argv[i]);
		}
		go_quote_bytes(&q, words.len ? words.p : "", words.len);
		fail(err, errlen, "unknown command %s (list, passwd USER, ports USER all|none|1-4,9, keys USER [off], role USER admin|user, deluser USER, login-servers [off], ssh-passwords [on|off], password-policy [KEY NUMBER ...], accounts)",
		     buf_str(&q));
		buf_free(&words);
		buf_free(&q);
		return -1;
	}
	if (rc != 0)
		return -1;
	return write_accounts(c, err, errlen);
}

/* The unit's command that a person ran, for its errors (Go's commandOf). */
static const char *command_of(const char *verb)
{
	static const char *const of[][2] = {{"net", "con-net"}, {"tftp", "con-tftp"}, {"cert", "con-cert"}, {"crypto", "con-crypto"},
		{"policy", "con-mothership"}, {"panel-settings", "con-panel"}, {"passwd", "con-users"}, {"keys", "con-users"},
		{"role", "con-users"}, {"deluser", "con-users"}, {"password-policy", "con-users"}, {"list", "con-users"},
		{"ports", "con-users"}, {"login-servers", "con-users"}, {"ssh-passwords", "con-users"}};
	for (size_t i = 0; i < sizeof of / sizeof of[0]; i++)
		if (strcmp(verb, of[i][0]) == 0)
			return of[i][1];
	return "con-consoled";
}

int con_consoled_main(int argc, char **argv)
{
	/* "con-consoled probe HOST PORT": the service runs it (sysfetch.h) to ask a system what
	 * it offers; it needs nothing of the unit's */
	if (argc == 4 && strcmp(argv[1], "probe") == 0)
		return sysprobe_main(argv[2], argv[3]);
#if TELNET_HERE
	/* "con-consoled telnet HOST PORT": a system's Telnet session (telnet.h) */
	if (argc == 4 && strcmp(argv[1], "telnet") == 0)
		return telnet_main(argv[2], argv[3]);
#endif
	/* "con-consoled update-helper": console-sync runs it, as root, for the web page's firmware
	 * update (fwhelper.h); "update-helper RUN CON-FLASH", for whoever calls: the tests */
	if ((argc == 2 || argc == 4) && strcmp(argv[1], "update-helper") == 0) {
		struct fwhelper h = fwhelper_unit;
		const struct passwd *p = getpwnam("consoled");
		char err[600] = "there is no account consoled";
		if (argc == 4) {
			h.run = argv[2];
			h.flash = argv[3];
			h.uid = getuid();
		} else if (p != NULL) {
			h.uid = p->pw_uid;
		}
		if ((p != NULL || argc == 4) && fwhelper(&h, err, sizeof err) == 0)
			return 0;
		fprintf(stderr, "update: %s\n", err);
		return 1;
	}
	struct cfg c = {
		.state = "",
		.ports = "",
		.attach_socket = "",
		.ended = "",
		.pam_socket = "",
		.mothership_socket = "",
		.uplink_user = "",
		.uplink_state = "",
		.uplink_status = "",
		.web_socket = "",
		.web_files = SERVICE_WEB_FILES,
		.proxy_dir = "",
		.user = "",
		.logs = "",
		.logs_max = 512,
		.accounts_base = ACCOUNTS_BASE_DEFAULT,
		.accounts_out = "",
		.pushed = PUSHED_FILE,
		.refused = USERS_REFUSED_DEFAULT,
		.root_hash = ACCOUNTS_ROOT_HASH_DEFAULT,
		.group = "console",
		.usb_root = "",
		.panel_line = PANELHW_LINE,
		/* the Opengear's program: root is a user (ruling R22); -root-is-user=false is the
		 * SLC's store, for the tests against the Go code */
		.root_is_user = true,
	};
	const struct flagdef defs[] = {
		{"state", F_STRING, &c.state},
		{"ports", F_STRING, &c.ports},
		{"first", F_INT, &c.first},
		{"attach-socket", F_STRING, &c.attach_socket},
		{"ended", F_STRING, &c.ended},
		{"pam-socket", F_STRING, &c.pam_socket},
		{"mothership-socket", F_STRING, &c.mothership_socket},
		{"uplink-user", F_STRING, &c.uplink_user},
		{"uplink-state", F_STRING, &c.uplink_state},
		{"uplink-status", F_STRING, &c.uplink_status},
		{"web-socket", F_STRING, &c.web_socket},
		{"web-files", F_STRING, &c.web_files},
		{"proxy-dir", F_STRING, &c.proxy_dir},
		{"user", F_STRING, &c.user},
		{"logs", F_STRING, &c.logs},
		{"logs-max", F_INT, &c.logs_max},
		{"accounts-base", F_STRING, &c.accounts_base},
		{"accounts-out", F_STRING, &c.accounts_out},
		{"pushed", F_STRING, &c.pushed},
		{"refused", F_STRING, &c.refused},
		{"root-hash", F_STRING, &c.root_hash},
		{"group", F_STRING, &c.group},
		{"usb-root", F_STRING, &c.usb_root},
		{"panel-line", F_INT, &c.panel_line},
		{"root-is-user", F_BOOL, &c.root_is_user},
	};
	int next = argc;
	int rc = parse_flags(defs, sizeof defs / sizeof defs[0], argc, argv, &next);
	if (rc == 1)
		return 0;
	if (rc != 0)
		return 2;
	if (next == argc - 1 && strcmp(argv[next], "panel") == 0) {
		/* The LEDs and the button work whatever has become of the state. */
		struct panel_opts po = {.state = c.state[0] != '\0' ? c.state : "/var/lib/con-ng/console",
					.line = c.panel_line, .record = panel_record};
		return panel_main(&po);
	}
	if (c.state[0] == '\0') {
		usage();
		return 2;
	}
	users_set_accounts_base(c.accounts_base);
	if (next < argc) {
		char err[4096];
		if (argc - next == 1 && strcmp(argv[next], "reform") == 0) {
			bool lost = false;
			if (!sealing_not_whole(err, sizeof err) && service_check_state(c.state, err, sizeof err) == 0 && cmd_reform(&c, &lost, err, sizeof err) == 0)
				return lost ? 3 : 0;
			fprintf(stderr, "con-consoled: %s\n", err);
			return 1;
		}
		if (command(&c, argc - next, argv + next, err, sizeof err) != 0) {
			fprintf(stderr, "%s: %s\n", command_of(argv[next]), err);
			return 1;
		}
		return 0;
	}
	char usb_sys[PATH_MAX], usb_dev[PATH_MAX];
	safefile_join(usb_sys, sizeof usb_sys, c.usb_root, "sys");
	safefile_join(usb_dev, sizeof usb_dev, c.usb_root, "dev");
	struct service_cfg sc = {
		.usb_sys = c.usb_root[0] != '\0' ? usb_sys : NULL,
		.usb_dev = c.usb_root[0] != '\0' ? usb_dev : NULL,
		.state = c.state,
		.ports = c.ports,
		.first = c.first,
		.attach_socket = c.attach_socket,
		.ended = c.ended,
		.pam_socket = c.pam_socket,
		.mothership_socket = c.mothership_socket,
		.uplink_user = c.uplink_user,
		.uplink_state = c.uplink_state,
		.uplink_status = c.uplink_status,
		.pushed = c.pushed,
		.web_socket = c.web_socket,
		.web_files = c.web_files,
		.proxy_dir = c.proxy_dir,
		.user = c.user,
		.logs = c.logs,
		.logs_max = c.logs_max,
		.root_is_user = c.root_is_user,
		.refused = c.refused,
	};
	char err[4096];
	if (service_run(&sc, err, sizeof err) != 0) {
		logq_stamp(false);
		logq_printf("%s", err);
		logq_end(1000);
		return 1;
	}
	return 0;
}
