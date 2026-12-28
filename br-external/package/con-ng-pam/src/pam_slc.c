// SPDX-License-Identifier: GPL-2.0-only
/*
 * pam_slc: SSH's passwords on the con-ng unit, decided by the console service.
 *
 * The SSH server (port 22 and the device ports, UsePAM yes) asks here; this module asks the
 * console service on its root-only socket ("USER\0PASSWORD\0RHOST\0", answered "OK\n" or
 * "NO\n"). The service checks the password with the outside password check (TACACS+ or
 * RADIUS) when one is set, else with the unit's own passwords; it refuses a user whose
 * password must still be changed, and holds off too many wrong tries.
 *
 * If the service cannot be reached (it is starting, or has stopped), the account's own
 * password hash decides only while no outside check is set: else whoever waits for a restart
 * of the service, or causes one, would get in with a password the servers no longer take. The
 * module reads the saved setting itself (aaa.json, beside the socket). With a check set, or
 * with a setting that cannot be read or understood, it tries the socket again, for WAIT_MS in
 * all for one connection, and then the answer is no. Keys and the serial console (pam.d/login)
 * do not ask here. The recovery store's device account has no part in the outside check: its
 * own hash decides, as before.
 *
 * What the service holds a login to then holds here too: wrong tries are counted for each
 * address (tries.h), and a password that has expired is refused. con-consoled accounts writes
 * the day it expires (days since 1970) into the last field of the account's line in shadow,
 * which nothing else reads: the serial console, the way in, takes an expired password as before.
 *
 * Account: nothing to do but for the recovery store's device account, when the account line
 * has recovery=PATH: see recovery.h. Session and credentials: nothing (the SSH server checks
 * AllowGroups and the rest itself); changing a password here is refused (the web UI does that).
 *
 * Arguments: socket=PATH (default /var/lib/con-ng/console/pam.sock); recovery=PATH;
 * tries=PATH (default TRIES_FILE).
 */
#define PAM_SM_AUTH
#define PAM_SM_ACCOUNT
#define PAM_SM_SESSION
#define PAM_SM_PASSWORD

#include <crypt.h>
#include <errno.h>
#include <fcntl.h>
#include <pwd.h>
#include <shadow.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

#include <security/pam_ext.h>
#include <security/pam_modules.h>

#include "recovery.h"
#include "tries.h"

#define DEFAULT_SOCKET "/var/lib/con-ng/console/pam.sock"
#define MAX_FIELD 400

/* With an outside check set: how long one connection waits for the service in all (it starts
 * again 5 s after it ended), over all its tries, and the pause between two. With what the
 * service then takes (27 s on the Opengear, 90 s on the SLC at the most) it is less than sshd's
 * LoginGraceTime there (45 s, 120 s). */
#define WAIT_MS 10000
#define PAUSE_MS 250
#define SEND_MS 5000
#define WAITED "con-ng-pam-waited"

#define SETTING "aaa.json"          /* the outside check's setting, beside the socket */
#define USERS "users.json"          /* there whenever the settings are */
#define SETTING_MAX (64 * 1024)     /* it is under 2 KiB */
#define RECOVERY_UID 1990           /* the device account's (con-consoled accounts) */

/* setting_off says whether the setting's text switches the outside check off: one JSON object
 * with a top-level "mode", and every one of them "off", "" or null. (Both services have always
 * written one.) Names are compared as Go's JSON reader does (case does not matter, a later one
 * wins). A text that is cut, or has no such mode, is not off. The rest is not checked: other
 * damage beside a mode that says off is passed over, where a service that finds it at its start
 * takes the own passwords too. */
static int setting_off(const char *s, size_t n)
{
	size_t i = 0, b, len, v;
	int depth = 0, name = 0, seen = 0, off = 1;

#define BLANK(c) ((c) == ' ' || (c) == '\t' || (c) == '\r' || (c) == '\n')
	while (i < n && BLANK(s[i]))
		i++;
	if (i >= n || s[i] != '{')
		return 0;
	for (; i < n; i++) {
		switch (s[i]) {
		case '{':
		case '[':
			depth++;
			name = depth == 1;
			continue;
		case '}':
		case ']':
			if (--depth > 0)
				continue;
			for (i++; i < n; i++)
				if (!BLANK(s[i]))
					return 0;
			return seen && off;
		case ',':
			name = depth == 1;
			continue;
		case '"':
			break;
		default:
			continue;
		}
		for (b = ++i; i < n && s[i] != '"'; i++)
			if (s[i] == '\\')
				i++;
		if (i >= n)
			return 0;
		if (!name)
			continue;
		name = 0;
		len = i - b;
		if (memchr(s + b, '\\', len))
			return 0; /* could be any name; the services write none so */
		if (len != 4 || strncasecmp(s + b, "mode", 4) != 0)
			continue;
		seen = 1;
		for (v = i + 1; v < n && (BLANK(s[v]) || s[v] == ':'); v++)
			;
		if (n - v >= 5 && memcmp(s + v, "\"off\"", 5) == 0)
			v += 5;
		else if (n - v >= 2 && memcmp(s + v, "\"\"", 2) == 0)
			v += 2;
		else if (n - v >= 4 && memcmp(s + v, "null", 4) == 0)
			v += 4;
		else
			off = 0;
		if (v >= n || !(BLANK(s[v]) || s[v] == ',' || s[v] == '}'))
			off = 0;
	}
	return 0; /* cut short */
#undef BLANK
}

/* beside puts dir's (the socket's folder) file name into out. */
static int beside(char *out, size_t size, const char *sock, const char *name)
{
	const char *slash = strrchr(sock, '/');
	size_t dir = slash ? (size_t)(slash - sock) + 1 : 0;

	if (dir + strlen(name) >= size)
		return -1;
	memcpy(out, sock, dir);
	strcpy(out + dir, name);
	return 0;
}

/* no_outside_check returns 1 when the saved settings surely have no outside check. The
 * folder is the service's account's, which can put anything there: no link is followed,
 * nothing but a plain file of a bounded size is read, and a pipe does not hold sshd up. The
 * file has the servers' shared secret: it is wiped here, and nothing of it is logged. */
static int no_outside_check(const char *sock)
{
	char path[256], *buf;
	struct stat st;
	size_t n = 0;
	ssize_t got = 0;
	int fd, off = 0;

	if (beside(path, sizeof(path), sock, SETTING) < 0)
		return 0;
	fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);
	if (fd < 0) {
		if (errno != ENOENT)
			return 0;
		/* None was ever set. But a factory reset, or a copy of the settings put in place,
		 * empties the folder with the old accounts still in force: then nothing is known. (They
		 * remove USERS first.) */
		return beside(path, sizeof(path), sock, USERS) == 0 && lstat(path, &st) == 0;
	}
	if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size <= SETTING_MAX &&
	    (buf = malloc(SETTING_MAX + 1)) != NULL) {
		while (n <= SETTING_MAX && (got = read(fd, buf + n, SETTING_MAX + 1 - n)) != 0) {
			if (got > 0)
				n += (size_t)got;
			else if (errno != EINTR)
				break;
		}
		if (got == 0 && n <= SETTING_MAX)
			off = setting_off(buf, n);
		explicit_bzero(buf, SETTING_MAX + 1);
		free(buf);
	}
	close(fd);
	return off;
}

static long long now_ms(void)
{
	struct timespec t;

	clock_gettime(CLOCK_MONOTONIC, &t);
	return (long long)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

/* ask returns 1 (yes), 0 (no) or -1 (the service could not be asked, which took at most
 * twice send_ms). */
static int ask(const char *path, const char *user, const char *pw, const char *rhost, long send_ms)
{
	struct sockaddr_un sa;
	char req[3 * MAX_FIELD + 3];
	char reply[8];
	size_t lu = strlen(user), lp = strlen(pw), lr = strlen(rhost), n = 0;
	ssize_t got;
	int fd, r = -1;
	/* every login server silent, each its longest time, and then the unit's own password */
	struct timeval rcv = {90, 0}, snd = {send_ms / 1000, send_ms % 1000 * 1000};

	if (lu > MAX_FIELD || lp > MAX_FIELD || lr > MAX_FIELD || strlen(path) >= sizeof(sa.sun_path))
		return 0;
	memcpy(req + n, user, lu + 1);
	n += lu + 1;
	memcpy(req + n, pw, lp + 1);
	n += lp + 1;
	memcpy(req + n, rhost, lr + 1);
	n += lr + 1;

	fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (fd < 0)
		goto out;
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &rcv, sizeof(rcv));
	setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &snd, sizeof(snd));
	memset(&sa, 0, sizeof(sa));
	sa.sun_family = AF_UNIX;
	strcpy(sa.sun_path, path);
	if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0)
		goto out;
	if (send(fd, req, n, MSG_NOSIGNAL) != (ssize_t)n)
		goto out;
	got = read(fd, reply, sizeof(reply) - 1);
	if (got <= 0) {
		r = 0; /* asked, and no answer: a no, not the fallback */
		goto out;
	}
	reply[got] = 0;
	r = strcmp(reply, "OK\n") == 0;
out:
	explicit_bzero(req, sizeof(req));
	if (fd >= 0)
		close(fd);
	return r;
}

/* expired says whether the password's last day in sp is over. */
static int expired(const struct spwd *sp)
{
	const long day = (long)sp->sp_flag; /* -1: none */

	return day > 0 && time(NULL) / 86400 >= day;
}

/* local decides with the account's own hash (the service is not there to ask): 1 right, 0 not;
 * *old: right, but it has expired. */
static int local(const char *user, const char *pw, int *old)
{
	struct spwd *sp = getspnam(user);
	const char *h;
	size_t i, a, b;
	unsigned char d = 0;

	if (!sp || !sp->sp_pwdp || sp->sp_pwdp[0] != '$')
		return 0; /* no hash, "*" or "!": no password logs in */
	h = crypt(pw, sp->sp_pwdp);
	if (!h)
		return 0;
	a = strlen(h);
	b = strlen(sp->sp_pwdp);
	if (a != b)
		return 0;
	for (i = 0; i < a; i++)
		d |= (unsigned char)h[i] ^ (unsigned char)sp->sp_pwdp[i];
	*old = d == 0 && expired(sp);
	return d == 0;
}

/* own: the account's own password, with what the service would hold it to. */
static int own(pam_handle_t *pamh, const char *tries, const char *user, const char *pw, const char *rhost)
{
	const struct timespec slow = {3, 0}, moment = {0, 250000000};
	const long long end = now_ms() + TRIES_CHECK * 1000;
	long long now;
	int old = 0, may;

	do { /* many logins at the same moment: this one waits for the checks before it */
		now = now_ms() / 1000;
		may = tries_take(tries, rhost, now);
	} while (may == TRIES_BUSY && now_ms() < end && nanosleep(&moment, NULL) == 0);
	if (may == 0 || may == TRIES_BUSY) {
		pam_syslog(pamh, LOG_WARNING, "held off: too many wrong tries from %s", rhost);
		return 0;
	}
	/* Not a no: a full /run must not keep administrators out. But slowly. */
	if (may < 0) {
		pam_syslog(pamh, LOG_WARNING, "wrong tries cannot be counted (%s): each takes 3 s", tries);
		nanosleep(&slow, NULL);
	}
	if (!local(user, pw, &old)) {
		if (may > 0)
			tries_keep(tries, rhost, now);
		return 0;
	}
	if (may > 0)
		tries_give(tries, rhost, now);
	if (old)
		pam_syslog(pamh, LOG_WARNING, "%s's password has expired: it must be changed in the web UI first", user);
	return !old;
}

/* device_account: user is the recovery store's device account, not a person of that name. */
static int device_account(const char *user)
{
	struct passwd *p = strcmp(user, RECOVERY_USER) == 0 ? getpwnam(user) : NULL;

	return p && p->pw_uid == RECOVERY_UID;
}

static void free_waited(pam_handle_t *pamh, void *data, int status)
{
	(void)pamh; (void)status;
	free(data);
}

/* waited is what this connection has waited for the service so far, in ms: sshd keeps one
 * handle for all the tries of a connection. NULL: no memory. */
static long *waited(pam_handle_t *pamh)
{
	const void *old = NULL;
	long *w;

	if (pam_get_data(pamh, WAITED, &old) == PAM_SUCCESS && old)
		return (long *)old;
	w = calloc(1, sizeof(*w));
	if (w && pam_set_data(pamh, WAITED, w, free_waited) != PAM_SUCCESS) {
		free(w);
		w = NULL;
	}
	return w;
}

/* decide: the service's answer, or what holds without it (see the top). */
static int decide(pam_handle_t *pamh, const char *path, const char *tries, const char *user,
		  const char *pw, const char *rhost)
{
	const struct timespec pause = {0, PAUSE_MS * 1000000L};
	const long long start = now_ms();
	long *w = waited(pamh), before = w ? *w : WAIT_MS, left;
	/* what an earlier try has waited leaves less for a service that is there but stuck */
	int r = ask(path, user, pw, rhost, before < WAIT_MS - SEND_MS ? SEND_MS : PAUSE_MS);

	if (r >= 0)
		return r;
	if (device_account(user) || no_outside_check(path)) {
		pam_syslog(pamh, LOG_WARNING, "the console service did not answer: %s's own password decides", user);
		return own(pamh, tries, user, pw, rhost);
	}
	while ((left = WAIT_MS - before - (long)(now_ms() - start)) > 0) {
		nanosleep(&pause, NULL);
		r = ask(path, user, pw, rhost, left < SEND_MS ? left : SEND_MS);
		if (r >= 0)
			break;
	}
	if (w)
		*w = before + (long)(now_ms() - start);
	if (r >= 0)
		return r;
	pam_syslog(pamh, LOG_WARNING, "the console service did not answer, and an outside password check is set "
		   "(or its setting cannot be read): %s's password is refused; keys and the serial console still work", user);
	return 0;
}

PAM_EXTERN int pam_sm_authenticate(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
	const char *user = NULL, *pw = NULL, *path = DEFAULT_SOCKET, *tries = TRIES_FILE;
	const void *rh = NULL;
	int i, r;

	(void)flags;
	for (i = 0; i < argc; i++) {
		if (strncmp(argv[i], "socket=", 7) == 0)
			path = argv[i] + 7;
		else if (strncmp(argv[i], "tries=", 6) == 0)
			tries = argv[i] + 6;
	}
	if (pam_get_user(pamh, &user, NULL) != PAM_SUCCESS || !user || !*user)
		return PAM_USER_UNKNOWN;
	if (pam_get_authtok(pamh, PAM_AUTHTOK, &pw, NULL) != PAM_SUCCESS || !pw)
		return PAM_AUTH_ERR;
	pam_get_item(pamh, PAM_RHOST, &rh);
	r = decide(pamh, path, tries, user, pw, rh ? (const char *)rh : "");
	return r == 1 ? PAM_SUCCESS : PAM_AUTH_ERR;
}

PAM_EXTERN int pam_sm_setcred(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
	(void)pamh; (void)flags; (void)argc; (void)argv;
	return PAM_SUCCESS;
}

PAM_EXTERN int pam_sm_acct_mgmt(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
	const char *user = NULL, *path = NULL;
	char why[200];
	int i;

	(void)flags;
	for (i = 0; i < argc; i++)
		if (strncmp(argv[i], "recovery=", 9) == 0)
			path = argv[i] + 9;
	if (!path)
		return PAM_SUCCESS;
	if (pam_get_item(pamh, PAM_USER, (const void **)&user) != PAM_SUCCESS || !user)
		return PAM_PERM_DENIED;
	if (strcmp(user, RECOVERY_USER) != 0 || recovery_gate(path, why, sizeof(why)) == 0)
		return PAM_SUCCESS;
	pam_syslog(pamh, LOG_WARNING, "a login of %s refused: %s", user, why);
	return PAM_PERM_DENIED;
}

PAM_EXTERN int pam_sm_open_session(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
	(void)pamh; (void)flags; (void)argc; (void)argv;
	return PAM_SUCCESS;
}

PAM_EXTERN int pam_sm_close_session(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
	(void)pamh; (void)flags; (void)argc; (void)argv;
	return PAM_SUCCESS;
}

PAM_EXTERN int pam_sm_chauthtok(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
	(void)pamh; (void)flags; (void)argc; (void)argv;
	return PAM_AUTHTOK_ERR;
}
