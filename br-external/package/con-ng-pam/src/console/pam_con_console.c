// SPDX-License-Identifier: GPL-2.0-only
/*
 * pam_con_console: tells the console service of the serial console's logins, so that they are
 * in the unit's activity record (pam.d/login; BusyBox login with LOGIN_SESSION_AS_CHILD, which
 * calls PAM again when the shell has ended).
 *
 * It decides nothing: the unit's own passwords do (pam_unix), with the service or without it,
 * and both its lines are "optional". The service is told on its root-only PAM socket, as a
 * question without a user, "\0EVENT\0NAME\0" with EVENT console-accepted, console-refused or
 * console-logout; no password. A service that is not there costs nothing, one that does not
 * answer WAIT_MS; the line is then not kept for later, and the system log says so.
 *
 * Argument: socket=PATH (default /var/lib/con-ng/console/pam.sock).
 */
#define PAM_SM_AUTH
#define PAM_SM_SESSION

#include <errno.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <syslog.h>
#include <unistd.h>

#include <security/pam_ext.h>
#include <security/pam_modules.h>

#define DEFAULT_SOCKET "/var/lib/con-ng/console/pam.sock"
#define MAX_FIELD 400 /* the service's */
#define WAIT_MS 500   /* for its answer: the lines stay in order */
#define STATE "pam_con_console"

struct state {
	int opened; /* the session was: the try was not refused */
	const char *path;
};

/* send_event: 0 when the service has recorded it, -1 when it was not there to be told, 1 when
 * it was told and has not answered. */
static int send_event(const char *path, const char *event, const char *name)
{
	struct sockaddr_un sa = {.sun_family = AF_UNIX};
	char req[1 + 32 + MAX_FIELD + 2], reply[8];
	size_t le = strlen(event), ln = strlen(name), n = 0;
	struct pollfd p;
	struct stat st;
	int fd, r = -1;

	if (ln > MAX_FIELD) {
		name = "?";
		ln = 1;
	}
	/* The socket's folder is the service's account's: nothing but a socket, and no link. */
	if (strlen(path) >= sizeof sa.sun_path || le > 32 || lstat(path, &st) != 0 || !S_ISSOCK(st.st_mode))
		return -1;
	strcpy(sa.sun_path, path);
	req[n++] = 0;
	memcpy(req + n, event, le + 1);
	n += le + 1;
	memcpy(req + n, name, ln + 1);
	n += ln + 1;
	/* never blocking: a service with no room for one more is not waited for */
	fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
	if (fd < 0)
		return -1;
	if (connect(fd, (struct sockaddr *)&sa, sizeof sa) == 0 && send(fd, req, n, MSG_NOSIGNAL) == (ssize_t)n) {
		p.fd = fd;
		p.events = POLLIN;
		r = poll(&p, 1, WAIT_MS) == 1 && recv(fd, reply, sizeof reply, 0) == 3 && memcmp(reply, "OK\n", 3) == 0 ? 0 : 1;
	}
	close(fd);
	return r;
}

static void tell(pam_handle_t *pamh, const char *path, const char *event, int refused)
{
	const void *user = NULL;
	int r;

	if (pam_get_item(pamh, PAM_USER, &user) != PAM_SUCCESS || !user)
		return;
	r = send_event(path, event, user);
	/* A refused name is not repeated: it may be a password typed by mistake. */
	if (r != 0)
		pam_syslog(pamh, LOG_WARNING, "the console service %s: the serial console's %s%s%s %s",
			   r < 0 ? "is not there" : "did not answer", event + strlen("console-"),
			   refused ? " login" : " of ", refused ? "" : (const char *)user,
			   r < 0 ? "is not in the activity record" : "may not be in the activity record");
}

/* At pam_end: a try that never got its session was refused. */
static void ended(pam_handle_t *pamh, void *data, int status)
{
	struct state *s = data;

	if (!(status & PAM_DATA_REPLACE) && !s->opened)
		tell(pamh, s->path, "console-refused", 1);
	free(s);
}

PAM_EXTERN int pam_sm_authenticate(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
	struct state *s = calloc(1, sizeof *s);
	int i;

	(void)flags;
	if (!s)
		return PAM_IGNORE;
	s->path = DEFAULT_SOCKET;
	for (i = 0; i < argc; i++)
		if (strncmp(argv[i], "socket=", 7) == 0)
			s->path = argv[i] + 7;
	if (pam_set_data(pamh, STATE, s, ended) != PAM_SUCCESS)
		free(s);
	return PAM_IGNORE;
}

PAM_EXTERN int pam_sm_setcred(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
	(void)pamh; (void)flags; (void)argc; (void)argv;
	return PAM_IGNORE;
}

PAM_EXTERN int pam_sm_open_session(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
	const void *d = NULL;
	struct state *s;

	(void)flags; (void)argc; (void)argv;
	if (pam_get_data(pamh, STATE, &d) == PAM_SUCCESS && d) {
		s = (struct state *)d;
		s->opened = 1;
		tell(pamh, s->path, "console-accepted", 0);
	}
	return PAM_IGNORE;
}

PAM_EXTERN int pam_sm_close_session(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
	const void *d = NULL;
	const struct state *s;

	(void)flags; (void)argc; (void)argv;
	/* BusyBox closes a session after a refused try too: only one that was opened ends */
	if (pam_get_data(pamh, STATE, &d) == PAM_SUCCESS && d) {
		s = d;
		if (s->opened)
			tell(pamh, s->path, "console-logout", 0);
	}
	return PAM_IGNORE;
}
