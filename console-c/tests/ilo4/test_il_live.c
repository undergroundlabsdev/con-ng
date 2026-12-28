/* SPDX-License-Identifier: GPL-2.0-only */
/* The iLO 4 session over real connections with ilo4_standin.py, without TLS. The stand-in is on
 * 127.0.0.1 and is told to end when the test does. */
#include <arpa/inet.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <time.h>

#include "ilo4.h"
#include "t.h"

#define STANDIN "tests/ilo4/ilo4_standin.py"

static ilo4 S;
static int fd[2] = {-1, -1}, port;
static bool opening[2], closed[2];
static char st[500];
static size_t picture;

static uint32_t now(void)
{
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return (uint32_t)(t.tv_sec * 1000 + t.tv_nsec / 1000000);
}

static int rnd(void *u, uint8_t *d, size_t n)
{
	(void)u;
	int f = open("/dev/urandom", O_RDONLY);
	ssize_t r = read(f, d, n);
	close(f);
	return r == (ssize_t)n ? 0 : -1;
}

/* The program: it only writes down what is to be done, and sends. */
static void emit(void *u, const ilo4_action *a)
{
	struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = htons((uint16_t)port), .sin_addr = {htonl(INADDR_LOOPBACK)}};
	(void)u;
	switch (a->type) {
	case ILO4_ACT_OPEN:
		fd[a->conn] = socket(AF_INET, SOCK_STREAM, 0);
		CHECK_INT(connect(fd[a->conn], (struct sockaddr *)&to, sizeof to), 0);
		opening[a->conn] = true;
		break;
	case ILO4_ACT_SEND:
		CHECK(fd[a->conn] >= 0 && send(fd[a->conn], a->data, a->len, MSG_NOSIGNAL) == (ssize_t)a->len);
		break;
	case ILO4_ACT_CLOSE:
		close(fd[a->conn]);
		fd[a->conn] = -1;
		opening[a->conn] = false;
		closed[a->conn] = true;
		break;
	case ILO4_ACT_BROWSER:
		picture += a->len;
		break;
	case ILO4_ACT_STATE:
		strcat(strcat(strcat(st, "["), a->text), "]");
	}
}

/* One session with the stand-in: what is said, and what it says at the end. */
static void live(const char *option, const char *password, bool seize, const char *want_st, const char *want_end)
{
	int in[2], out[2];
	char b[4096], line[300] = "";
	ilo4_cfg c = {.host = "ilo.example.com", .user = "alice", .origin = "https://ilo.example.com", .random = rnd};
	uint32_t ahead = 0;
	bool hurry = strcmp(option, "silent") == 0 || strcmp(option, "nologout") == 0 || strncmp(option, "slow", 4) == 0;
	bool typed = false;
	if (access("/usr/bin/python3", X_OK) != 0 || access(STANDIN, R_OK) != 0)
		t_skip("no python3, or not in console-c");
	REQUIRE(pipe(in) == 0 && pipe(out) == 0);
	pid_t p = fork();
	if (p == 0) {
		dup2(in[0], 0);
		dup2(out[1], 1);
		close(in[1]);
		execl("/usr/bin/python3", "python3", STANDIN, option, (char *)NULL);
		_exit(127);
	}
	close(in[0]);
	close(out[1]);
	FILE *f = fdopen(out[0], "r");
	REQUIRE(fgets(line, sizeof line, f) != NULL && sscanf(line, "PORT %d", &port) == 1);
	strcpy(c.password, password);
	c.https_port = port;
	c.seize = seize;
	st[0] = '\0';
	picture = 0;
	REQUIRE(ilo4_init(&S, &c, emit, NULL) == 0);
	ilo4_start(&S, now());
	while (!S.dead) {
		struct pollfd pf[2] = {{fd[0], POLLIN, 0}, {fd[1], POLLIN, 0}};
		bool did = false;
		for (int i = 0; i < 2; i++) {
			ilo4_ev e = {.conn = i};
			if (closed[i]) {
				closed[i] = false;
				e.type = ILO4_EV_CLOSED;
			} else if (opening[i]) {
				opening[i] = false;
				e.type = ILO4_EV_OPEN;
			} else {
				continue;
			}
			ilo4_event(&S, &e);
			did = true;
		}
		if (did)
			continue;
		if (poll(pf, 2, 700) == 0 && hurry)
			ahead += 6000; /* nothing comes: the time runs faster */
		for (int i = 0; i < 2; i++) {
			if (pf[i].revents == 0 || fd[i] != pf[i].fd)
				continue;
			ssize_t n = recv(fd[i], b, sizeof b, 0);
			ilo4_ev e = {.type = ILO4_EV_BYTES, .conn = i, .data = (uint8_t *)b, .len = n > 0 ? (size_t)n : 0};
			if (n <= 0) {
				close(fd[i]);
				fd[i] = -1;
				e.type = ILO4_EV_CLOSED;
			}
			ilo4_event(&S, &e);
		}
		ilo4_event(&S, &(ilo4_ev){.type = ILO4_EV_TIME, .time_ms = now() + ahead});
		if (!typed && strstr(st, "[ready]") != NULL) {
			static const uint8_t msg[4][9] = {{1, 2, 4}, {2, 1, 0, 1, 0, 0xff, 1, 1, 0}, {3}, {4}};
			static const uint8_t len[4] = {8, 9, 1, 1};
			typed = true;
			for (int i = 0; i < 4; i++)
				ilo4_event(&S, &(ilo4_ev){.type = ILO4_EV_BROWSER, .data = msg[i], .len = len[i]});
		}
		if (typed && picture >= 7 + 4 * 300 + 10 + 10 + 2 + 2)
			ilo4_event(&S, &(ilo4_ev){.type = ILO4_EV_END});
	}
	CHECK_STR(st, want_st);
	CHECK(!typed || picture == 7 + 4 * 300 + 24);
	close(in[1]);
	REQUIRE(fgets(line, sizeof line, f) != NULL);
	line[strcspn(line, "\n")] = '\0';
	CHECK_STR(line, want_end);
	fclose(f);
	waitpid(p, NULL, 0);
}

TEST(plain) { live("-", "secret", false, "[ready][ended]", "SESSIONS 0"); }
TEST(closes_after_each_answer) { live("close", "secret", false, "[ready][ended]", "SESSIONS 0"); }
TEST(hidden_key) { live("key", "secret", false, "[ready][ended]", "SESSIONS 0"); }
TEST(seized) { live("status=S", "secret", true, "[ready][ended]", "SESSIONS 0"); }
TEST(too_many) { live("status=X", "secret", false, "[too many sessions][ended]", "SESSIONS 0"); }
TEST(not_licensed) { live("status=W", "secret", false, "[not licensed][ready][ended]", "SESSIONS 0"); }
TEST(wrong_password) { live("-", "wrong", false, "[login refused][ended]", "SESSIONS 0"); }
TEST(no_websocket) { live("nows", "secret", false, "[protocol error: websocket][ended]", "SESSIONS 0"); }
TEST(cipher) { live("cipher", "secret", false, "[protocol error: cipher][ended]", "SESSIONS 0"); }
TEST(silent) { live("silent", "secret", false, "[slow to answer: settings][timed out][ended]", "SESSIONS 0"); }
TEST(slow) { live("slow=1", "secret", false, "[slow to answer: login][slow to answer: settings][slow to answer: console][ready][ended]", "SESSIONS 0"); }
TEST(no_answer_to_the_logout) { live("nologout", "secret", false, "[ready][ended, session may be left]", "SESSIONS 1"); }
