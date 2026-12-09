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
 * password hash decides, as it did before this module: SSH passwords keep working.
 *
 * Account, session and credentials: nothing to do (the SSH server checks AllowGroups and
 * the rest itself); changing a password here is refused (the web UI does that).
 *
 * Arguments: socket=PATH (default /var/lib/con-ng/console/pam.sock).
 */
#define PAM_SM_AUTH
#define PAM_SM_ACCOUNT
#define PAM_SM_SESSION
#define PAM_SM_PASSWORD

#include <crypt.h>
#include <errno.h>
#include <shadow.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <syslog.h>
#include <unistd.h>

#include <security/pam_ext.h>
#include <security/pam_modules.h>

#define DEFAULT_SOCKET "/var/lib/con-ng/console/pam.sock"
#define MAX_FIELD 400

/* ask returns 1 (yes), 0 (no) or -1 (the service could not be asked). */
static int ask(const char *path, const char *user, const char *pw, const char *rhost)
{
	struct sockaddr_un sa;
	char req[3 * MAX_FIELD + 3];
	char reply[8];
	size_t lu = strlen(user), lp = strlen(pw), lr = strlen(rhost), n = 0;
	ssize_t got;
	int fd, r = -1;
	struct timeval rcv = {30, 0}, snd = {5, 0};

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
	if (write(fd, req, n) != (ssize_t)n)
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

/* local decides with the account's own hash (the service is not there to ask). */
static int local(const char *user, const char *pw)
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
	return d == 0;
}

PAM_EXTERN int pam_sm_authenticate(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
	const char *user = NULL, *pw = NULL, *path = DEFAULT_SOCKET;
	const void *rh = NULL;
	int i, r;

	(void)flags;
	for (i = 0; i < argc; i++)
		if (strncmp(argv[i], "socket=", 7) == 0)
			path = argv[i] + 7;
	if (pam_get_user(pamh, &user, NULL) != PAM_SUCCESS || !user || !*user)
		return PAM_USER_UNKNOWN;
	if (pam_get_authtok(pamh, PAM_AUTHTOK, &pw, NULL) != PAM_SUCCESS || !pw)
		return PAM_AUTH_ERR;
	pam_get_item(pamh, PAM_RHOST, &rh);
	r = ask(path, user, pw, rh ? (const char *)rh : "");
	if (r < 0) {
		pam_syslog(pamh, LOG_WARNING, "the console service did not answer: %s's own password decides", user);
		r = local(user, pw);
	}
	return r == 1 ? PAM_SUCCESS : PAM_AUTH_ERR;
}

PAM_EXTERN int pam_sm_setcred(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
	(void)pamh; (void)flags; (void)argc; (void)argv;
	return PAM_SUCCESS;
}

PAM_EXTERN int pam_sm_acct_mgmt(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
	(void)pamh; (void)flags; (void)argc; (void)argv;
	return PAM_SUCCESS;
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
