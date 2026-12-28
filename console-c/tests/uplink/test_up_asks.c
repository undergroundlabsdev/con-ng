/* SPDX-License-Identifier: GPL-2.0-only */
/* asks: what the Go tests of the uplink socket (test_uplink_rig.sh) do not reach: who is
 * answered, its permissions, one that says nothing, one that never takes its answer. */
#include "t.h"

#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include "asks.h"
#include "gojson.h"
#include "unixsock.h"

static uid_t peer; /* the account at the other end, (uid_t)-1: the real one */
int __real_unixsock_peer_uid(int fd, uid_t *uid);
int __wrap_unixsock_peer_uid(int fd, uid_t *uid);
int __wrap_unixsock_peer_uid(int fd, uid_t *uid)
{
	int rc = __real_unixsock_peer_uid(fd, uid);
	if (peer != (uid_t)-1)
		*uid = peer;
	return rc;
}

static struct buf logs;
static int asked;
static struct ask_tags last;
static struct loop *l;
static struct asks *a;
static char dir[64], path[100], service[100];

static void say(const char *line)
{
	buf_adds(&logs, line);
	buf_adds(&logs, "\n");
}

static void on_ask(void *arg, const struct ask_tags *t)
{
	(void)arg;
	asked++;
	last = *t;
}

static void up(void)
{
	char err[300];
	strcpy(dir, "/tmp/test_up_asks.XXXXXX");
	REQUIRE(mkdtemp(dir) != NULL);
	snprintf(path, sizeof path, "%s/uplink.sock", dir);
	snprintf(service, sizeof service, "%s/service.sock", dir);
	peer = (uid_t)-1;
	asked = 0;
	l = loop_new(NULL);
	a = asks_new(l, path, 0666, service, on_ask, NULL, say, err, sizeof err);
	REQUIRE(a != NULL);
}

static void down(void)
{
	asks_free(a);
	CHECK(access(path, F_OK) != 0);
	loop_free(l);
	unlink(service);
	CHECK_INT(rmdir(dir), 0);
	buf_free(&logs);
	memset(&logs, 0, sizeof logs);
}

static int cli(const char *line)
{
	struct sockaddr_un sa = {.sun_family = AF_UNIX};
	int fd = socket(AF_UNIX, SOCK_STREAM, 0);
	strcpy(sa.sun_path, path);
	CHECK_INT(connect(fd, (struct sockaddr *)&sa, sizeof sa), 0);
	CHECK(send(fd, line, strlen(line), MSG_NOSIGNAL) == (ssize_t)strlen(line));
	return fd;
}

static void turn(int n)
{
	while (n-- > 0)
		loop_once(l, 2);
}

/* What fd got by now; "END" at its end, "-" when nothing came. */
static const char *got(int fd)
{
	static char b[600];
	turn(10);
	ssize_t n = recv(fd, b, sizeof b - 1, MSG_DONTWAIT);
	if (n <= 0)
		return n == 0 || errno == ECONNRESET ? "END" : "-";
	b[n] = '\0';
	return b;
}

#define TAGS5 "{\"op\":\"set-port-tags\",\"port\":5,\"tags\":[7,9],\"user\":\"alice\"}\n"

TEST(one_at_a_time)
{
	struct stat st;
	up();
	CHECK(stat(path, &st) == 0 && (st.st_mode & 0777) == 0666);
	int one = cli(TAGS5), two = cli("{\"op\":\"set-port-tags\",\"port\":6,\"tags\":null,\"user\":\"bob\"}\n");
	CHECK_STR(got(one), "-");
	CHECK_INT(asked, 1);
	CHECK(last.port == 5 && last.n == 2 && last.tags[0] == 7 && last.tags[1] == 9 && strcmp(last.user, "alice") == 0);
	asks_answer(a, "no <such> tag");
	CHECK_STR(got(one), "{\"ok\":false,\"error\":\"no \\u003csuch\\u003e tag\"}\n");
	CHECK_STR(got(one), "END");
	CHECK_INT(asked, 2);
	CHECK(last.port == 6 && last.n == 0);
	close(two); /* gone while the primary is asked: its answer goes nowhere */
	turn(5);
	asks_answer(a, NULL);
	asks_answer(a, NULL); /* of nobody */
	int three = cli(TAGS5);
	turn(5);
	asks_answer(a, NULL);
	CHECK_STR(got(three), "{\"ok\":true}\n");
	close(one);
	close(three);
	down();
}

TEST(only_the_service_is_answered)
{
	char err[300];
	up();
	peer = geteuid() + 1;
	int fd = cli(TAGS5);
	CHECK_STR(got(fd), "END");
	close(fd);
	/* the account that owns the service's socket: ours, played */
	int s = unixsock_listen(service, 0600, err, sizeof err);
	CHECK(s >= 0);
	fd = cli(TAGS5);
	CHECK_STR(got(fd), "END"); /* another than its owner's */
	close(fd);
	CHECK_INT(asked, 0);
	peer = (uid_t)-1;
	fd = cli(TAGS5);
	CHECK_STR(got(fd), "-");
	CHECK_INT(asked, 1);
	close(fd);
	close(s);
	down();
}

TEST(a_given_up_one_is_not_sent)
{
	up();
	int fd = cli(TAGS5);
	close(fd);
	turn(10);
	CHECK_INT(asked, 0);
	CHECK(strstr(buf_str(&logs), "the tags of port 5 asked for alice: given up by the console service before it was sent\n") != NULL);
	down();
}

TEST(bad_lines)
{
	static const struct {
		const char *line, *want;
	} t[] = {
		{"[]\n", "not a request: it is no object"},
		{"{\"op\":5}\n", "not a request: the field \\\"op\\\" is not known, or of another type"},
		{"{\"op\":\"set-port-tags\",\"tags\":[-1]}\n", "not a request: a tag is not an id"},
		{"{\"op\":\"set-port-tags\",\"tags\":[65536]}\n", "not a request: a tag is not an id"},
		{"{\"op\":\"set-port-tags\",\"port\":5,\"user\":\"\"}\n", "the user is not a name the unit gives"},
		{"\n", "not a request: "},
	};
	up();
	for (size_t i = 0; i < sizeof t / sizeof t[0]; i++) {
		int fd = cli(t[i].line);
		const char *g = got(fd);
		if (!CHECK(strncmp(g, "{\"ok\":false,\"error\":\"", 21) == 0 && strncmp(g + 21, t[i].want, strlen(t[i].want)) == 0))
			fprintf(stderr, "  %s  %s\n", t[i].line, g);
		close(fd);
	}
	/* its end without a line; half a line, then nothing: the next waits its time at most */
	int fd = cli("{\"op\"");
	CHECK_STR(got(fd), "-");
	shutdown(fd, SHUT_WR);
	CHECK_STR(got(fd), "{\"ok\":false,\"error\":\"no request\"}\n");
	close(fd);
	fd = cli("{");
	for (int i = 0; i < 700 && strcmp(got(fd), "{\"ok\":false,\"error\":\"no request\"}\n") != 0; i++)
		CHECK(i < 600);
	close(fd);
	CHECK_INT(asked, 0);
	down();
}

