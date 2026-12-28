/* SPDX-License-Identifier: GPL-2.0-only */
/* con-recovery's other parts: the web's requests, the rounds, the partition, the limits. */
#include "t.h"

#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <sys/socket.h>

#include "part.h"
#include "round.h"
#include "rstore.h"
#include "serve.h"
#include "webfile.h"

static const char *top;
static char dir[4200];

static char *at(const char *n)
{
	static char p[8][8800];
	static int k;
	k = (k + 1) % 8;
	snprintf(p[k], sizeof p[k], "%s/%s", dir, n);
	return p[k];
}

static void setup(void)
{
	top = t_tmpdir();
	snprintf(dir, sizeof dir, "%s/files", top);
	mkdir(dir, 0700);
}

static void put(const char *name, const char *text)
{
	int fd = open(at(name), O_WRONLY | O_CREAT | O_TRUNC, 0600);
	REQUIRE(fd >= 0 && write(fd, text, strlen(text)) == (ssize_t)strlen(text));
	close(fd);
}

static char *slurp(const char *path)
{
	static char b[4][20000];
	static int k;
	k = (k + 1) % 4;
	int fd = open(path, O_RDONLY);
	ssize_t n = fd < 0 ? 0 : read(fd, b[k], sizeof b[k] - 1);
	if (fd >= 0)
		close(fd);
	b[k][n < 0 ? 0 : n] = '\0';
	return b[k];
}

/* ---- web ---- */

static char ans[300000], told[1000];

static const char *con_says; /* what "=ask" is answered with (NULL: go); with "!", said at once */
static int feed_wait_ms;     /* before each piece */

/* webfile with the body: the first early bytes on fd 3, the rest on the connection, piece
 * bytes at a time; then the connection's end. Its answer in ans, what it told in told. */
static void web(const char *op, const char *a, const char *b, const char *body, size_t n, size_t early,
		size_t piece)
{
	int s[2], e[2], r[2], st = -1;
	REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, s) == 0 && pipe(e) == 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, r) == 0);
	pid_t p = fork();
	if (p == 0) {
		dup2(s[1], 0);
		dup2(r[1], 1);
		dup2(e[0], 13);
		for (int f = 3; f < 13; f++)
			close(f);
		dup2(13, 3);
		close(13);
		char *av[] = {dir, (char *)(uintptr_t)op, (char *)(uintptr_t)a, (char *)(uintptr_t)b, NULL};
		_exit(webfile(a == NULL ? 2 : b == NULL ? 3 : 4, av));
	}
	close(s[1]);
	close(e[0]);
	close(r[1]);
	signal(SIGPIPE, SIG_IGN);
	REQUIRE(write(e[1], body, early) == (ssize_t)early);
	close(e[1]);
	pid_t feed = fork();
	if (feed == 0) {
		for (size_t i = early; i < n; i += piece, usleep((useconds_t)feed_wait_ms * 1000))
			if (send(s[0], body + i, n - i < piece ? n - i : piece, MSG_NOSIGNAL) <= 0)
				break;
		shutdown(s[0], SHUT_WR);
		_exit(0);
	}
	/* con-consoled's part: what is told kept, "=ask" answered */
	int back[2];
	REQUIRE(pipe(back) == 0);
	pid_t con = fork();
	if (con == 0) {
		static char l[1000];
		size_t n = 0;
		close(s[0]);
		if (con_says != NULL && strncmp(con_says, "!", 1) == 0)
			(void)!write(r[0], con_says + 1, strlen(con_says) - 1);
		for (ssize_t g; (g = read(r[0], l + n, sizeof l - 1 - n)) > 0;) {
			n += (size_t)g;
			char *q = strstr(l, "=ask\n");
			if (q == NULL)
				continue;
			memmove(q, q + 5, strlen(q + 5) + 1);
			n -= 5;
			(void)!write(r[0], con_says != NULL ? con_says : "go\n", con_says != NULL ? strlen(con_says) : 3);
		}
		(void)!write(back[1], l, n);
		_exit(0);
	}
	close(back[1]);
	size_t k = 0;
	for (ssize_t g; k < sizeof ans - 1 && (g = read(s[0], ans + k, sizeof ans - 1 - k)) > 0;)
		k += (size_t)g;
	ans[k] = '\0';
	close(s[0]);
	waitpid(feed, NULL, 0);
	waitpid(p, &st, 0);
	close(r[0]);
	ssize_t g = read(back[0], told, sizeof told - 1);
	told[g < 0 ? 0 : g] = '\0';
	close(back[0]);
	waitpid(con, NULL, 0);
	CHECK(WIFEXITED(st));
}

static bool answered(int status, const char *body)
{
	char h[40];
	snprintf(h, sizeof h, "HTTP/1.1 %d ", status);
	const char *b = strstr(ans, "\r\n\r\n");
	if (strncmp(ans, h, strlen(h)) == 0 && b != NULL && (body == NULL || strcmp(b + 4, body) == 0))
		return true;
	fprintf(stderr, "answered: %.600s\n", ans);
	return false;
}

static int entries(void)
{
	char c[4400];
	snprintf(c, sizeof c, "ls -A '%s' | wc -l", dir);
	FILE *f = popen(c, "r");
	int n = -1;
	if (fscanf(f, "%d", &n) != 1)
		n = -1;
	pclose(f);
	return n;
}

#define CT "multipart/form-data; boundary=XyZ"
#define PART "Content-Disposition: form-data; name=\"file\"; filename=\"a.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n"

static void upload(const char *ct, const char *body, size_t n, size_t early, size_t piece)
{
	char l[30];
	snprintf(l, sizeof l, "%zu", n);
	web("put", l, ct, body, n, early, piece);
}
#define UP(b) upload(CT, b, sizeof(b) - 1, 0, 7)

TEST(web_lists_and_gives)
{
	setup();
	web("list", NULL, NULL, "", 0, 0, 1);
	CHECK(answered(200, "[]\n"));
	put("b", "hello");
	put("a", "");
	put(".tmp-1", "x");
	struct timespec t[2] = {{1700000000, 0}, {1700000000, 120000000}};
	utimensat(AT_FDCWD, at("b"), t, 0);
	t[1].tv_nsec = 0;
	utimensat(AT_FDCWD, at("a"), t, 0);
	web("list", NULL, NULL, "", 0, 0, 1);
	CHECK(answered(200, "[{\"name\":\"a\",\"size\":0,\"mod\":\"2023-11-14T22:13:20Z\"},"
			    "{\"name\":\"b\",\"size\":5,\"mod\":\"2023-11-14T22:13:20.12Z\"}]\n"));
	web("get", "b", NULL, "", 0, 0, 1);
	CHECK(answered(200, "hello"));
	CHECK(strstr(ans, "Content-Length: 5\r\n") && strstr(ans, "Content-Disposition: attachment; filename=\"b\"\r\n"));
	web("head", "b", NULL, "", 0, 0, 1);
	CHECK(answered(200, "") && strstr(ans, "Content-Length: 5\r\n"));
	web("get", "gone", NULL, "", 0, 0, 1);
	CHECK(answered(404, "{\"error\":\"no such file\"}\n"));
	web("get", "../files/b", NULL, "", 0, 0, 1);
	CHECK(answered(400, "{\"error\":\"" RSTORE_NAME_TEXT "\"}\n"));
	web("rm", "../x\"", NULL, "", 0, 0, 1);
	CHECK(answered(400, "{\"error\":\"\\\"../x\\\"\\\" is not a file of the store\"}\n"));
	web("rm", "b", NULL, "", 0, 0, 1);
	CHECK(answered(204, ""));
	CHECK_STR(told, "deleted b\n");
	web("rm", "b", NULL, "", 0, 0, 1);
	CHECK(answered(404, "{\"error\":\"no such file\"}\n"));
	mkdir(at("d"), 0700);
	web("rm", "d", NULL, "", 0, 0, 1);
	CHECK(answered(404, NULL) && access(at("d"), F_OK) == 0);
	snprintf(dir, sizeof dir, "%s/none", top);
	web("list", NULL, NULL, "", 0, 0, 1);
	CHECK(answered(409, NULL));
}

TEST(web_uploads)
{
	static const char ok[] = "--XyZ\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nx\r\n--XyZ\r\n" PART
				 "he\r\n--XyZnot\r\n--Xy\r\r\nllo\r\n--XyZ--\r\n";
	static const char want[] = "he\r\n--XyZnot\r\n--Xy\r\r\nllo";
	setup();
	const size_t n = sizeof ok - 1;
	for (size_t piece = 1; piece < 40; piece += 3)
		for (size_t early = 0; early <= n; early += 41) {
			upload(CT, ok, n, early, piece);
			if (!CHECK(answered(201, "{\"name\":\"a.bin\",\"size\":24}\n")) ||
			    !CHECK(strcmp(slurp(at("a.bin")), want) == 0) || !CHECK(entries() == 1))
				return;
		}
	CHECK_STR(told, "uploaded a.bin (24 bytes)\n");
	upload("multipart/form-data; charset=x; boundary=\"XyZ\"", ok, n, n, 1);
	CHECK(answered(201, NULL));
	UP("--XyZ\r\n" PART "\r\n--XyZ--\r\n"); /* an empty file */
	CHECK(answered(201, "{\"name\":\"a.bin\",\"size\":0}\n"));
	UP("--XyZ\r\nContent-Disposition: form-data; name=\"n\"\r\n\r\n\r\n--XyZ\r\n" PART "1\r\n--XyZ--\r\n");
	CHECK(answered(201, "{\"name\":\"a.bin\",\"size\":1}\n"));
	/* large, through every edge of the buffer */
	static char big[200000];
	size_t k = (size_t)sprintf(big, "--XyZ\r\n" PART);
	size_t from = k;
	for (; k < sizeof big - 20; k++)
		big[k] = "\r\n--Xy"[k % 6];
	size_t len = k - from;
	k += (size_t)sprintf(big + k, "\r\n--XyZ--\r\n");
	upload(CT, big, k, 5000, 1777);
	CHECK(answered(201, NULL));
	struct stat st;
	CHECK(stat(at("a.bin"), &st) == 0 && (size_t)st.st_size == len);
	web("get", "a.bin", NULL, "", 0, 0, 1);
	const char *b = strstr(ans, "\r\n\r\n");
	CHECK(b != NULL && memcmp(b + 4, big + from, len) == 0);
}

TEST(web_uploads_refused)
{
	setup();
	UP("--XyZ\r\nContent-Disposition: form-data; name=\"file\"; filename=\"../x\"\r\n\r\n1\r\n--XyZ--\r\n");
	CHECK(answered(400, "{\"error\":\"" RSTORE_NAME_TEXT "\"}\n"));
	UP("--XyZ\r\nContent-Disposition: form-data; name=\"file\"\r\n\r\n1\r\n--XyZ--\r\n");
	CHECK(answered(400, NULL));
	UP("--XyZ\r\nContent-Disposition: form-data; name=\"other\"\r\n\r\n1\r\n--XyZ--\r\n");
	CHECK(answered(400, "{\"error\":\"not an upload this takes: no part named \\\"file\\\"\"}\n"));
	UP("--XyZ\r\n" PART "cut off");
	CHECK(answered(400, "{\"error\":\"not an upload this takes: unexpected EOF\"}\n"));
	UP("--XyZ\r\n" PART "cut off\r\n--XyZ");
	CHECK(answered(400, NULL));
	UP("nothing of the kind");
	CHECK(answered(400, NULL));
	UP("");
	CHECK(answered(400, NULL));
	upload("text/plain", "x", 1, 0, 1);
	CHECK(answered(400, "{\"error\":\"not an upload this takes: request Content-Type isn't multipart/form-data\"}\n"));
	upload("multipart/form-data", "x", 1, 0, 1);
	CHECK(answered(400, NULL));
	web("put", "9000000000000000", CT, "x", 1, 0, 1);
	CHECK(answered(507, "{\"error\":\"the store is full\"}\n"));
	CHECK_STR(told, "");
	/* the browser goes away: less than was said comes */
	web("put", "500", CT, "--XyZ\r\n" PART "abc", 100, 0, 9);
	CHECK(answered(400, NULL));
	CHECK_INT(entries(), 0);
}

/* con-consoled's word: asked before the file is kept, and heard while it comes. */
TEST(web_upload_not_kept)
{
	static const char ok[] = "--XyZ\r\n" PART "hello\r\n--XyZ--\r\n";
	const size_t n = sizeof ok - 1;
	setup();
	con_says = "no 401 not logged in\n";
	upload(CT, ok, n, 0, 7);
	CHECK(answered(401, "{\"error\":\"not logged in\"}\n"));
	CHECK_STR(told, "");
	con_says = "!no 403 no more\n";
	upload(CT, ok, n, 0, 7);
	CHECK(answered(403, "{\"error\":\"no more\"}\n"));
	con_says = NULL;
	CHECK_INT(entries(), 0);
	/* too slow in all: 40 ms a piece never idles, but its time is over */
	struct webfile_times was = webfile_times;
	webfile_times.floor_ms = 300;
	webfile_times.idle_ms = 5000;
	feed_wait_ms = 40;
	upload(CT, ok, n, 0, 3);
	CHECK(answered(408, "{\"error\":\"" WEBFILE_SLOW_TEXT "\"}\n"));
	/* slow, and says so */
	webfile_times.floor_ms = 60000;
	webfile_times.look_ms = 200;
	upload(CT, ok, n, 0, 3);
	CHECK(answered(201, NULL));
	CHECK_STR(told, "=slow\nuploaded a.bin (5 bytes)\n");
	/* idle */
	webfile_times = was;
	webfile_times.idle_ms = 100;
	feed_wait_ms = 400;
	upload(CT, ok, n, 0, 50);
	CHECK(answered(408, NULL));
	webfile_times = was;
	feed_wait_ms = 0;
	CHECK_INT(entries(), 1);
}

/* Bodies changed at random: an answer each time, and nothing left behind. */
TEST(web_fuzz)
{
	static const char ok[] = "--XyZ\r\n" PART "hello\r\n--XyZ--\r\n";
	unsigned s = 3;
	const char *many = getenv("T_FUZZ");
	int rounds = many != NULL ? atoi(many) : 150;
	setup();
#define RND ((unsigned)(s = s * 1103515245u + 12345u) >> 16)
	for (int i = 0; i < rounds; i++) {
		char b[sizeof ok];
		memcpy(b, ok, sizeof ok);
		unsigned c = RND % 6;
		while (c-- > 0) {
			unsigned where = RND, what = RND;
			b[where % (sizeof ok - 1)] = "\r\n-;=\"\\\0 X"[what % 10];
		}
		unsigned early = RND, cut = RND;
		size_t n = cut % 4 == 0 ? cut / 4 % sizeof ok : sizeof ok - 1;
		upload(CT, b, n, early % (n + 1), 30);
		if (!CHECK(strncmp(ans, "HTTP/1.1 ", 9) == 0))
			return;
		CHECK(system("true") == 0);
	}
	char c[4400];
	snprintf(c, sizeof c, "ls -A '%s' | grep -q '^.tmp-'", dir);
	CHECK(system(c) != 0);
}

/* ---- rounds ---- */

static char rec[20000], lg[20000];

static void round_at(long now, bool all)
{
	char s[4300], u[4300];
	snprintf(s, sizeof s, "%s/state", top);
	snprintf(u, sizeof u, "%s/usage", top);
	FILE *r = fmemopen(rec, sizeof rec, "w"), *l = fmemopen(lg, sizeof lg, "w");
	rec[0] = lg[0] = '\0';
	CHECK_INT(recovery_round(dir, s, u, all, now, r, l), 0);
	fclose(r);
	fclose(l);
}

TEST(rounds_tell)
{
	setup();
	put("old", "1");
	round_at(600, false);
	CHECK_STR(rec, ""); /* what is there at first is no news */
	long long a, b, c;
	char u[4300];
	snprintf(u, sizeof u, "%s/usage", top);
	CHECK(sscanf(slurp(u), "%lld %lld %lld", &a, &b, &c) == 3 && c > 0);
	put("new", "12");
	round_at(602, false);
	CHECK_STR(rec, ""); /* perhaps still being written */
	round_at(604, false);
	CHECK_STR(rec, "device or TFTP: new file new (2 bytes)\n");
	round_at(606, false);
	CHECK_STR(rec, "");
	struct stat st;
	CHECK(stat(at("new"), &st) == 0 && (st.st_mode & 07777) == 0664);
	put("new", "123");
	round_at(608, false);
	round_at(610, false);
	CHECK_STR(rec, "device or TFTP: changed file new (3 bytes)\n");
	unlink(at("old"));
	round_at(612, false);
	round_at(614, false);
	CHECK_STR(rec, "device or TFTP: removed file old\n");
	put("last", "");
	round_at(616, true);
	CHECK_STR(rec, "device or TFTP: new file last (0 bytes)\n");
}

TEST(rounds_sweep)
{
	setup();
	round_at(6000, false);
	put("a b", "x");
	put(".hid", "x");
	put("nl\nx", "x");
	put(".tmp-1", "x");
	REQUIRE(symlink("/etc/passwd", at("ln")) == 0 && mkfifo(at("ff"), 0600) == 0);
	mkdir(at("empty"), 0700);
	mkdir(at("full"), 0700);
	put("full/x", "");
	round_at(6002, false);
	CHECK(strstr(rec, "removed \"a b\": not a valid store name\n") != NULL);
	CHECK(strstr(rec, "removed \".hid\": not a valid store name\n") != NULL);
	CHECK(strstr(rec, "removed \"nl?x\": not a valid store name\n") != NULL);
	CHECK(strstr(rec, "removed \"ln\": not a regular file\n") != NULL);
	CHECK(strstr(rec, "removed \"ff\": not a regular file\n") != NULL);
	CHECK(strstr(rec, "removed \"empty\": not a regular file\n") != NULL);
	CHECK(strstr(lg, "the folder \"full\" is not empty: left in place") != NULL);
	CHECK_INT(entries(), 2);
	CHECK(access("/etc/passwd", F_OK) == 0);
	round_at(6004, false);
	CHECK_STR(lg, ""); /* once */
	round_at(6002 + ROUND_STALE - 1, false);
	CHECK(access(at(".tmp-1"), F_OK) == 0);
	put(".tmp-1", "xy"); /* a writer at work */
	round_at(6002 + ROUND_STALE, false);
	CHECK(access(at(".tmp-1"), F_OK) == 0);
	round_at(6002 + 2 * ROUND_STALE, false);
	CHECK(access(at(".tmp-1"), F_OK) != 0);
}

TEST(rounds_limit)
{
	setup();
	round_at(60, false);
	for (int i = 0; i < 25; i++) {
		char n[20];
		snprintf(n, sizeof n, "f%02d", i);
		put(n, "");
	}
	round_at(62, false);
	round_at(64, false);
	int n = 0;
	for (char *s = rec; (s = strchr(s, '\n')) != NULL; s++)
		n++;
	CHECK_INT(n, 10);
	round_at(66, false);
	CHECK_STR(rec, "");
	round_at(120, false);
	CHECK_STR(rec, "15 more changes in the store not listed\n");
}

/* ---- the partition ---- */

static void table(int fd, const unsigned e[4][3], bool sig)
{
	unsigned char t[512] = {0};
	for (int i = 0; i < 4; i++) {
		t[446 + 16 * i + 4] = (unsigned char)e[i][0];
		for (int k = 0; k < 4; k++) {
			t[446 + 16 * i + 8 + k] = (unsigned char)(e[i][1] >> 8 * k);
			t[446 + 16 * i + 12 + k] = (unsigned char)(e[i][2] >> 8 * k);
		}
	}
	if (sig)
		memcpy(t + 510, "\x55\xaa", 2);
	REQUIRE(pwrite(fd, t, 512, 0) == 512);
}

TEST(partition)
{
	char p[4200], why[200], b[512], a[512];
	snprintf(p, sizeof p, "%s/drive", t_tmpdir());
	int fd = open(p, O_RDWR | O_CREAT, 0600);
	const off_t third = (off_t)PART3_START * 512;
	REQUIRE(ftruncate(fd, third + (off_t)PART3_SIZE * 512) == 0); /* sparse */
	REQUIRE(PART3_START == PART2_START + PART2_SIZE);
	unsigned e[4][3] = {{0x83, PART1_START, PART1_SIZE}, {0x83, PART2_START, PART2_SIZE}};
	static const char *const other = "the drive's partitions are not as con-usb prepare makes them";
	table(fd, e, false);
	CHECK(part_make(p, why, sizeof why) == -1);
	CHECK_STR(why, other);
	e[1][2]--;
	table(fd, e, true);
	CHECK(part_make(p, why, sizeof why) == -1);
	CHECK_STR(why, other);
	e[1][2]++;
	e[3][0] = 0x83;
	table(fd, e, true);
	CHECK(part_make(p, why, sizeof why) == -1);
	CHECK_STR(why, other);
	e[3][0] = 0;
	e[2][0] = 0x0b;
	e[2][1] = 9445376;
	e[2][2] = 100;
	table(fd, e, true);
	REQUIRE(pwrite(fd, "old", 3, third) == 3);
	CHECK(part_make(p, why, sizeof why) == -1);
	CHECK_STR(why, "the drive has a third partition that is not con-ng's");
	REQUIRE(pread(fd, b, 3, third) == 3 && memcmp(b, "old", 3) == 0);
	memset(e[2], 0, sizeof e[2]);
	table(fd, e, true);
	REQUIRE(pread(fd, b, 512, 0) == 512);
	CHECK_INT(part_make(p, why, sizeof why), 1);
	REQUIRE(pread(fd, a, 512, 0) == 512);
	CHECK(memcmp(a, b, 478) == 0 && memcmp(a + 494, b + 494, 18) == 0); /* only the third's place */
	REQUIRE(pread(fd, b, 3, third) == 3 && memcmp(b, "\0\0\0", 3) == 0);
	REQUIRE(pwrite(fd, "fs", 2, third) == 2);
	CHECK_INT(part_make(p, why, sizeof why), 0); /* there: nothing written */
	REQUIRE(pread(fd, b, 2, third) == 2 && memcmp(b, "fs", 2) == 0);
	memset(e[2], 0, sizeof e[2]);
	table(fd, e, true);
	REQUIRE(ftruncate(fd, third + 1000000) == 0);
	CHECK(part_make(p, why, sizeof why) == -1);
	CHECK_STR(why, "the drive has no room for the store");
	close(fd);
}

TEST(rates)
{
	struct rate r = {.minute = -1, .most = 3};
	int left;
	for (int i = 0; i < 5; i++)
		CHECK(rate_ok(&r, 60 + i, &left) == (i < 3) && left == 0);
	CHECK(rate_ok(&r, 125, &left) && left == 2);
	CHECK(rate_ok(&r, 126, &left) && left == 0);
}
