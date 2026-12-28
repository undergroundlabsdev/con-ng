/* SPDX-License-Identifier: GPL-2.0-only */
/* The login's guard (guard.h): the keys and the pages are the Go service's (fixtures/guard,
 * made by tools/opengear/fixture-gen/guard.sh), and a proof is good for what it is for alone. */
#include "t.h"

#define TFIX_DIR "guard"
#include "tfix.h"

#include "guard.h"
#include "http.h"

static struct guard *fixed(void)
{
	unsigned char s[GUARD_SECRET];
	for (int i = 0; i < GUARD_SECRET; i++)
		s[i] = (unsigned char)i;
	return guard_with(s);
}

static void same_as(const char *name, struct buf *got)
{
	size_t n;
	char *want = slurp(fixture(name), &n);
	REQUIRE(want != NULL);
	CHECK_STR(buf_str(got), want);
	free(want);
	buf_free(got);
}

TEST(as_go)
{
	struct guard *g = fixed();
	size_t n;
	char *keys = slurp(fixture("keys.txt"), &n);
	REQUIRE(g != NULL && keys != NULL);
	int seen = 0;
	for (char *s = keys, *e; (e = strchr(s, '\n')) != NULL; s = e + 1, seen++) {
		*e = '\0';
		s[GUARD_KEY_LEN] = '\0';
		char got[GUARD_KEY_LEN + 1];
		guard_key(g, s + GUARD_KEY_LEN + 1, got);
		CHECK_STR(got, s);
	}
	CHECK_INT(seen, 7);
	free(keys);
	struct buf b = {0};
	guard_loader(&b, "0123456789abcdef");
	same_as("loader.html", &b);
	char key[GUARD_KEY_LEN + 1];
	guard_key(g, "a", key);
	guard_hand(&b, "0123456789abcdef", key, "/password");
	same_as("hand.html", &b);
	guard_free(g);
}

/* A request through guard_look; seen: the address and the query it leaves. */
static char seen[4096];
static bool look(struct guard *g, const char *method, const char *target, const char *token,
		 const char *lines, int64_t now)
{
	static char req[HTTP_HEADER_MAX];
	static struct http_req r;
	size_t head;
	int n = snprintf(req, sizeof req, "%s %s HTTP/1.1\r\nHost: h\r\n%s\r\n", method, target, lines);
	CHECK_INT(http_parse_head(req, (size_t)n, &r, &head), 0);
	bool ok = guard_look(g, &r, token, now);
	snprintf(seen, sizeof seen, "%.2000s %.2000s", r.target, r.query);
	return ok;
}

TEST(proofs)
{
	struct guard *g = fixed(), *other = guard_new();
	REQUIRE(g != NULL && other != NULL);
	char me[GUARD_KEY_LEN + 1], you[GUARD_KEY_LEN + 1], they[GUARD_KEY_LEN + 1], l[300];
	guard_key(g, "me", me);
	guard_key(g, "you", you);
	guard_key(other, "me", they);
	CHECK(strcmp(me, they) != 0);
	CHECK(!look(g, "GET", "/x", "me", "", 0));
#define WITH(...) (snprintf(l, sizeof l, __VA_ARGS__), l)
	CHECK(look(g, "GET", "/x", "me", WITH("X-Con-Ng-Key: %s\r\n", me), 0));
	CHECK(!look(g, "GET", "/x", NULL, l, 0));
	CHECK(!look(g, "GET", "/x", "", l, 0));
	CHECK(!look(g, "GET", "/x", "you", l, 0));
	CHECK(!look(g, "GET", "/x", "me", WITH("X-Con-Ng-Key: %s\r\n", you), 0));
	CHECK(!look(g, "GET", "/x", "me", WITH("X-Con-Ng-Key: %s\r\n", they), 0));
	CHECK(!look(g, "GET", "/x", "me", WITH("X-Con-Ng-Key: %.95s\r\n", me), 0));
	CHECK(!look(g, "GET", "/x", "me", WITH("X-Con-Ng-Key: %s0\r\n", me), 0));
	CHECK(!look(g, "GET", "/x", "me", WITH("X-Con-Ng-Key: me\r\n"), 0));
	CHECK(look(g, "GET", "/x", "me", WITH("Sec-WebSocket-Protocol: con-ng, key.%s\r\n", me), 0));
	CHECK(look(g, "GET", "/x", "me", WITH("Sec-WebSocket-Protocol: con-ng\r\nSec-WebSocket-Protocol: key.%s \r\n", me), 0));
	CHECK(!look(g, "GET", "/x", "me", WITH("Sec-WebSocket-Protocol: con-ng, key.%s\r\n", you), 0));
	CHECK(!look(g, "GET", "/x", "me", WITH("Sec-WebSocket-Protocol: con-ng, %s\r\n", me), 0));
	CHECK(!look(g, "GET", "/x", "me", WITH("Sec-WebSocket-Protocol: ,, ,key.\r\n"), 0));
	guard_free(g);
	guard_free(other);
}

/* The address with the ticket at its end. */
static const char *with(const char *target, const char *id)
{
	static char t[4300]; // (the units' compiler counts what can come)
	snprintf(t, sizeof t, "%s%cticket=%s", target, strchr(target, '?') != NULL ? '&' : '?', id);
	return t;
}

TEST(tickets)
{
	struct guard *g = fixed();
	REQUIRE(g != NULL);
	char id[65], l[200];
	int64_t t = 1000;
	CHECK_INT(guard_ticket(g, "me", "me", "GET", "/port/3?a=1", t, id), 0);
	CHECK(look(g, "GET", with("/port/3?a=1", id), "me", "", t));
	CHECK_STR(seen, "/port/3?a=1 a=1");
	CHECK(!look(g, "GET", with("/port/3?a=1", id), "me", "", t));
	CHECK_STR(seen, "/port/3?a=1 a=1");
	/* for its session, method and address alone, and used up by whatever it came with */
	static const char *const bad[][3] = {{"you", "GET", "/a"}, {NULL, "GET", "/a"}, {"me", "POST", "/a"},
					     {"me", "GET", "/b"}, {"me", "GET", "/a?x"}, {"me", "GET", "/%62"}};
	for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
		CHECK_INT(guard_ticket(g, "me", "me", "GET", "/a", t, id), 0);
		CHECK(!look(g, bad[i][1], with(bad[i][2], id), bad[i][0], "", t));
		CHECK(!look(g, "GET", with("/a", id), "me", "", t));
		CHECK_STR(seen, "/a ");
	}
	char key[GUARD_KEY_LEN + 1];
	guard_key(g, "me", key);
	snprintf(l, sizeof l, "X-Con-Ng-Key: %s\r\n", key);
	CHECK_INT(guard_ticket(g, "me", "me", "GET", "/a", t, id), 0);
	CHECK(look(g, "GET", with("/a", id), "me", l, t));
	CHECK(!look(g, "GET", with("/a", id), "me", "", t));
	/* its time */
	CHECK_INT(guard_ticket(g, "me", "me", "GET", "/a", t, id), 0);
	CHECK(look(g, "GET", with("/a", id), "me", "", t + GUARD_TICKET_MS - 1));
	CHECK_INT(guard_ticket(g, "me", "me", "GET", "/a", t, id), 0);
	CHECK(!look(g, "GET", with("/a", id), "me", "", t + GUARD_TICKET_MS));
	/* what is none is left where it is */
	char up[65];
	for (int i = 0; i < 65; i++)
		up[i] = (char)(id[i] >= 'a' ? id[i] - 32 : id[i]);
	up[0] = 'A';
	CHECK(!look(g, "GET", with("/a", up), "me", "", t));
	CHECK(strstr(seen, "ticket=A") != NULL);
	CHECK(!look(g, "GET", with("/a", id + 1), "me", "", t));
	CHECK(strstr(seen, "ticket=") != NULL);
	snprintf(l, sizeof l, "/a?xticket=%s", id);
	CHECK(!look(g, "GET", l, "me", "", t));
	CHECK(strstr(seen, "xticket=") != NULL);
	guard_free(g);
}

TEST(ticket_room)
{
	struct guard *g = fixed();
	REQUIRE(g != NULL);
	static char id[GUARD_TICKETS + 1][65], you[65];
	int64_t t = 1000;
	CHECK_INT(guard_ticket(g, "you", "you", "GET", "/a", t, you), 0);
	for (int i = 0; i <= GUARD_PER_SESSION; i++)
		CHECK_INT(guard_ticket(g, "me", "me", "GET", "/a", ++t, id[i]), 0);
	for (int i = 0; i <= GUARD_PER_SESSION; i++)
		CHECK_INT(look(g, "GET", with("/a", id[i]), "me", "", t), i > 0);
	CHECK(look(g, "GET", with("/a", you), "you", "", t));
	char who[16];
	for (int i = 0; i <= GUARD_TICKETS; i++) {
		snprintf(who, sizeof who, "%d", i);
		CHECK_INT(guard_ticket(g, who, who, "GET", "/a", ++t, id[i]), 0);
	}
	for (int i = 0; i <= GUARD_TICKETS; i++) {
		snprintf(who, sizeof who, "%d", i);
		CHECK_INT(look(g, "GET", with("/a", id[i]), who, "", t), i > 0);
	}
	guard_free(g);
}

/* Who has many logins pushes out tickets of their own when the table is full, nobody else's. */
TEST(ticket_room_by_user)
{
	struct guard *g = fixed();
	REQUIRE(g != NULL);
	char amy[65], last[65], cy[65], who[16];
	int64_t t = 1000;
	CHECK_INT(guard_ticket(g, "amy's", "amy", "GET", "/a", t, amy), 0);
	for (int i = 0; i < 3 * GUARD_TICKETS; i++) {
		snprintf(who, sizeof who, "%d", i);
		CHECK_INT(guard_ticket(g, who, "bob", "GET", "/a", ++t, last), 0);
	}
	CHECK_INT(guard_ticket(g, "cy's", "cy", "GET", "/a", t, cy), 0);
	CHECK(look(g, "GET", with("/a", amy), "amy's", "", t));
	CHECK(look(g, "GET", with("/a", last), who, "", t));
	CHECK(look(g, "GET", with("/a", cy), "cy's", "", t));
	guard_free(g);
}

/* lighttpd may write an address another way: its escapes do not count. */
TEST(ticket_escapes)
{
	struct guard *g = fixed();
	REQUIRE(g != NULL);
	static char many[GUARD_TARGET_MAX + 1], more[3 * GUARD_TARGET_MAX + 100];
	memset(many, '|', GUARD_TARGET_MAX);
	many[0] = more[0] = '/';
	for (int i = 1; i < GUARD_TARGET_MAX; i++)
		memcpy(more + 3 * i - 2, "%7C", 4);
	const char *const t[][2] = {{"/a|b?x=%2b%7e'(", "/a%7Cb?x=%2B~%27("}, {"/%41?%zz%", "/A?%zz%"}, {many, more}};
	char id[65];
	static char at[3 * GUARD_TARGET_MAX + 200];
	for (size_t i = 0; i < sizeof t / sizeof t[0]; i++) {
		size_t n = strlen(t[i][1]);
		char sep = strchr(t[i][1], '?') != NULL ? '&' : '?';
		CHECK_INT(guard_ticket(g, "me", "me", "GET", t[i][0], 1, id), 0);
		snprintf(at, sizeof at, "%s%cticket=%s", t[i][1], sep, id);
		CHECK(look(g, "GET", at, "me", "", 1));
		CHECK_INT(guard_ticket(g, "me", "me", "GET", t[i][0], 1, id), 0);
		snprintf(at + n, sizeof at - n, "x%cticket=%s", sep, id);
		CHECK(!look(g, "GET", at, "me", "", 1));
		snprintf(at + n, sizeof at - n, "%cticket=%s", sep, id);
		CHECK(!look(g, "GET", at, "me", "", 1));
	}
	guard_free(g);
}

TEST(asked_for)
{
	struct guard *g = fixed();
	REQUIRE(g != NULL);
	static char l[GUARD_TARGET_MAX + 100];
	char id[65];
#define ASK(s) guard_ask(g, "me", "amy", s, strlen(s), 1000, id)
	CHECK_INT(ASK("{\"method\":\"GET\",\"target\":\"/port/3\"}"), 0);
	CHECK(look(g, "GET", with("/port/3", id), "me", "", 1000));
	static const char *const bad[] = {"", "x", "[]", "{}", "{\"method\":\"GET\"}", "{\"method\":\"PUT\",\"target\":\"/\"}",
					  "{\"method\":\"GET\",\"target\":\"port\"}", "{\"method\":\"GET\",\"target\":\"/a b\"}",
					  "{\"method\":\"GET\",\"target\":\"/#x\"}", "{\"method\":\"GET\",\"target\":\"/\\u0001\"}",
					  "{\"method\":1,\"target\":2}"};
	for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++)
		CHECK_INT(ASK(bad[i]), -1);
	int n = snprintf(l, sizeof l, "{\"method\":\"GET\",\"target\":\"/");
	memset(l + n, 'a', GUARD_TARGET_MAX - 1);
	memcpy(l + n + GUARD_TARGET_MAX - 1, "\"}", 3);
	CHECK_INT(ASK(l), 0);
	memcpy(l + n + GUARD_TARGET_MAX - 1, "a\"}", 4);
	CHECK_INT(ASK(l), -1);
	guard_free(g);
}
