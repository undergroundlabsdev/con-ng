/* SPDX-License-Identifier: GPL-2.0-only */
/* unixsock: unixsock_test.go's cases, with Go's texts. */
#include "t.h"

#define TFIX_DIR "unixsock"
#include "tfix.h"

#include <sys/socket.h>
#include <sys/un.h>

#include "unixsock.h"

static int dial(const char *path)
{
	int fd = socket(AF_UNIX, SOCK_STREAM, 0);
	struct sockaddr_un sa = {.sun_family = AF_UNIX};
	snprintf(sa.sun_path, sizeof sa.sun_path, "%s", path);
	if (fd >= 0 && connect(fd, (struct sockaddr *)&sa, sizeof sa) != 0) {
		close(fd);
		return -1;
	}
	return fd;
}

TEST(listen_as_go)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	const char *p = path_in(d, "a.sock");
	char err[512] = "";
	static const mode_t modes[] = {0600, 0660};
	for (int i = 0; i < 2; i++) {
		int l = unixsock_listen(p, modes[i], err, sizeof err);
		CHECK_STR(err, "");
		REQUIRE(l >= 0);
		struct stat st;
		CHECK(stat(p, &st) == 0 && S_ISSOCK(st.st_mode) && (st.st_mode & 0777) == modes[i]);
		CHECK((fcntl(l, F_GETFL) & O_NONBLOCK) && (fcntl(l, F_GETFD) & FD_CLOEXEC));
		unixsock_close(l, p);
	}
	/* the umask is the process's again */
	mode_t um = umask(0);
	umask(um);
	CHECK_INT(um, 077);

	/* a second service must not take a live socket away */
	int l = unixsock_listen(p, 0600, err, sizeof err);
	REQUIRE(l >= 0);
	char want[600];
	snprintf(want, sizeof want, "%s is in use: is the service already running?", p);
	CHECK_INT(unixsock_listen(p, 0600, err, sizeof err), -1);
	CHECK_STR(err, want);
	int c = dial(p);
	CHECK(c >= 0); /* still the first one's */
	if (c >= 0)
		close(c);
	unixsock_close(l, p);
	struct stat st;
	CHECK(lstat(p, &st) != 0 && errno == ENOENT);

	/* a file left by a service that died is replaced */
	int dead = socket(AF_UNIX, SOCK_STREAM, 0);
	struct sockaddr_un sa = {.sun_family = AF_UNIX};
	snprintf(sa.sun_path, sizeof sa.sun_path, "%s", p);
	REQUIRE(bind(dead, (struct sockaddr *)&sa, sizeof sa) == 0 && listen(dead, 1) == 0);
	close(dead);
	err[0] = '\0';
	l = unixsock_listen(p, 0600, err, sizeof err);
	CHECK_STR(err, "");
	CHECK(l >= 0);
	if (l >= 0)
		unixsock_close(l, p);

	/* a path longer than a socket's name can be */
	char longp[400];
	snprintf(longp, sizeof longp, "%s/%0120d/a.sock", d, 0);
	snprintf(want, sizeof want,
		 "the socket's path is too long (%zu bytes; a socket's name can have 107): %s",
		 strlen(longp), longp);
	CHECK_INT(unixsock_listen(longp, 0600, err, sizeof err), -1);
	CHECK_STR(err, want);
	/* 107 bytes is not too long (the error is bind's: the directory is not there) */
	char p107[200];
	int k = snprintf(p107, sizeof p107, "%s/", d);
	memset(p107 + k, 'q', 107 - (size_t)k - 2);
	snprintf(p107 + 105, sizeof p107 - 105, "/s");
	CHECK_INT(strlen(p107), 107);
	CHECK_INT(unixsock_listen(p107, 0600, err, sizeof err), -1);
	snprintf(want, sizeof want, "listen unix %s: bind: no such file or directory", p107);
	CHECK_STR(err, want);

	/* something that is not a socket is never removed */
	put(p, "precious", 8, 0600);
	CHECK_INT(unixsock_listen(p, 0600, err, sizeof err), -1);
	snprintf(want, sizeof want, "%s exists and is not a socket", p);
	CHECK_STR(err, want);
	CHECK(same_bytes(p, "precious", 8, "precious"));
	unlink(p);
	REQUIRE(symlink("/nonexistent", p) == 0);
	CHECK_INT(unixsock_listen(p, 0600, err, sizeof err), -1);
	CHECK_STR(err, want);
}

/* Both ends see this process's user id; a pipe has none. */
TEST(peer_uid_as_go)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	const char *p = path_in(d, "p.sock");
	char err[256];
	int l = unixsock_listen(p, 0600, err, sizeof err);
	REQUIRE(l >= 0);
	int c = dial(p);
	REQUIRE(c >= 0);
	int s = accept(l, NULL, NULL);
	REQUIRE(s >= 0);
	uid_t u = 12345;
	CHECK_INT(unixsock_peer_uid(c, &u), 0);
	CHECK_INT(u, geteuid());
	u = 12345;
	CHECK_INT(unixsock_peer_uid(s, &u), 0);
	CHECK_INT(u, geteuid());
	int pp[2];
	REQUIRE(pipe(pp) == 0);
	CHECK_INT(unixsock_peer_uid(pp[0], &u), -1);
	close(pp[0]);
	close(pp[1]);
	close(c);
	close(s);
	unixsock_close(l, p);
}
