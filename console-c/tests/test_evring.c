/* SPDX-License-Identifier: GPL-2.0-only */
/* evring: the event ring against console/internal/events (fixtures/mship/events.txt). */
#include "t.h"

#define TFIX_DIR "mship"
#include "tfix.h"

#include "evring.h"

TEST(events_as_go)
{
	char *all = slurp(fixture("events.txt"), NULL);
	REQUIRE(all != NULL);
	struct evring *r = evring_new(4);
	REQUIRE(r != NULL);
	int n = 0;
	for (char *save, *line = strtok_r(all, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
		char *f[8], *p = line;
		for (int i = 0; i < 8; i++) {
			f[i] = p;
			p = strchr(p, '\t');
			if (p != NULL)
				*p++ = '\0';
		}
		char *user = unhex_alloc(f[1], NULL), *from = unhex_alloc(f[2], NULL),
		     *text = unhex_alloc(f[4], NULL);
		evring_add(r, 1800000000, f[0], atoi(f[3]), user, from, text);
		uint64_t first, next, pos = evring_follow(r, "", 0, &first, &next);
		CHECK_INT(first, atoi(f[5]));
		CHECK_INT(next, atoi(f[6]));
		struct buf last = {0};
		int rc;
		do {
			size_t was = last.len;
			rc = evring_next(r, &pos, &last, LEVEL_NONE, false);
			if (rc == 1 && was > 0) {
				memmove(last.p, last.p + was, last.len - was);
				last.len -= was;
				last.p[last.len] = '\0';
			}
		} while (rc == 1);
		CHECK_INT(rc, 0);
		char want[1024];
		snprintf(want, sizeof want, "%s\n", f[7]);
		CHECK_STR(buf_str(&last), want);
		buf_free(&last);
		free(user);
		free(from);
		free(text);
		n++;
	}
	CHECK_INT(n, 6);
	evring_free(r);
	free(all);
}

/* What a mothership is given of each event, by how far it may see the systems (Go's forMothership). */
TEST(events_by_their_marks)
{
	static const struct {
		int port;
		const char *text;
		struct audit_mark m;
		const char *want[4]; /* at none, watch, use, manage */
	} rows[] = {
		{0, "plain line", {0}, {"plain line", "plain line", "plain line", "plain line"}},
		{101, "from the device", {0}, {NULL, NULL, NULL, "from the device"}},
		{0, "with a host", {.system = 101}, {NULL, NULL, NULL, "with a host"}},
		{0, "with a host", {.system = 101, .safe = "without"}, {NULL, "without", "without", "with a host"}},
		{0, "own words", {.system = 116, .safe = ""}, {NULL, "own words", "own words", "own words"}},
		{0, "amy NET-A", {.plain = "amy"}, {"amy", "amy NET-A", "amy NET-A", "amy NET-A"}},
	};
	for (size_t i = 0; i < sizeof rows / sizeof rows[0]; i++) {
		struct evring *r = evring_new(4);
		REQUIRE(r != NULL);
		evring_add_marked(r, 0, "activity", rows[i].port, "u", NULL, rows[i].text, &rows[i].m);
		evring_add(r, 0, "alert", 3, NULL, NULL, "last");
		for (int lv = LEVEL_NONE; lv <= LEVEL_MANAGE; lv++) {
			uint64_t pos = 1;
			struct buf b = {0};
			char want[100];
			if (rows[i].want[lv] != NULL) {
				CHECK_INT(evring_next(r, &pos, &b, (enum level)lv, false), 1);
				CHECK_INT(pos, 2);
				snprintf(want, sizeof want, "\"text\":\"%s\"}\n", rows[i].want[lv]);
				CHECK(b.len > strlen(want) && strcmp(b.p + b.len - strlen(want), want) == 0 && b.p[0] == '{');
				buf_free(&b);
			}
			CHECK_INT(evring_next(r, &pos, &b, (enum level)lv, false), 1); /* a withheld one is passed over */
			CHECK_INT(pos, 3);
			CHECK(strncmp(buf_str(&b), "{\"seq\":2,", 9) == 0 && strchr(buf_str(&b), '\n') == b.p + b.len - 1);
			CHECK_INT(evring_next(r, &pos, &b, (enum level)lv, false), 0);
			buf_free(&b);
		}
		evring_free(r);
	}
	struct evring *r = evring_new(4);
	evring_ack(r, 101, "bob", 2);
	uint64_t pos = 1;
	struct buf b = {0};
	CHECK_INT(evring_next(r, &pos, &b, LEVEL_WATCH, false), 1);
	CHECK(strstr(buf_str(&b), "\"port\":101,\"user\":\"bob\",\"text\":\"acknowledged 2 alerts\",\"count\":2}") != NULL);
	pos = 1;
	CHECK_INT(evring_next(r, &pos, &b, LEVEL_NONE, false), 0);
	buf_free(&b);
	evring_free(r);
}

/* The bytes of an event as it is kept. A full ring of systems' events, each with an address and a line
 * of its own for those who see less, stays about what a full ring of a port's was (evring.h: 100 KB). */
TEST(memory_of_a_full_ring)
{
	static const struct {
		const char *name, *text;
		struct audit_mark m;
		int port;
		size_t most;
	} c[] = {
		{"a port's", "terminal on port 48 ended: the person closed it", {0}, 48, 100 << 10},
		{"a system's", "terminal on NET-A ended: the person closed it", {.system = 101, .safe = "terminal on NET-A ended"}, 101, 180 << 10},
		{"of the unit alone", "system NET-A changed: host switch-with-a-long-name.example, user admin", {.system = 101}, 0, 110 << 10},
	};
	for (size_t i = 0; i < sizeof c / sizeof c[0]; i++) {
		size_t bytes = 0;
		struct evring *r = evring_new(EVRING_SIZE);
		REQUIRE(r != NULL);
		for (int k = 0; k < 3 * EVRING_SIZE; k++)
			evring_add_marked(r, 1800000000, "session", c[i].port, "a-person", "192.0.2.10", c[i].text, &c[i].m);
		uint64_t first, next, pos = evring_follow(r, "", 0, &first, &next);
		CHECK_INT(next - first, EVRING_SIZE);
		struct buf b = {0};
		while (evring_next(r, &pos, &b, LEVEL_MANAGE, false) == 1)
			;
		bytes = b.len + (size_t)EVRING_SIZE * 3; /* the two bytes before each line, its NUL */
		buf_free(&b);
		b = (struct buf){0};
		pos = first;
		if (c[i].m.safe != NULL)
			while (evring_next(r, &pos, &b, LEVEL_USE, false) == 1)
				;
		bytes += b.len + EVRING_SIZE * (16 + sizeof(char *)); /* the allocator's part and the slot */
		buf_free(&b);
		fprintf(stderr, "  a full ring, %s events: %zu bytes\n", c[i].name, bytes);
		CHECK(bytes <= c[i].most);
		evring_free(r);
	}
}

/* One of a USB console's goes with its id, to a mothership that is shown them, and only as somebody said it may. */
TEST(events_of_a_usb_console)
{
#define ID "0123456789abcdef0123456789abcdef"
	const struct audit_mark whole = {.usb = 201, .safe = ""}, part = {.usb = 201, .safe = "USB-1 unplugged"}, other = {.usb = 202, .safe = ""};
	const struct audit_mark alert = {.safe = ""};
	static const char *const want[] = {
		"\"port\":201,\"text\":\"terminal on USB-1\",\"usb\":\"" ID "\"}\n",
		"\"port\":201,\"text\":\"USB-1 unplugged\",\"usb\":\"" ID "\"}\n",
		"\"port\":201,\"text\":\"%LINK-DOWN\",\"usb\":\"" ID "\"}\n",
		"\"port\":201,\"user\":\"bob\",\"text\":\"acknowledged 2 alerts\",\"count\":2,\"usb\":\"" ID "\"}\n"};
	struct evring *r = evring_new(8);
	struct buf b = {0};
	uint64_t pos = 1;
	REQUIRE(r != NULL);
	evring_add_marked(r, 0, "activity", 201, NULL, NULL, "before its id", &whole);
	evring_usb(r, 201, ID);
	evring_add(r, 0, "alert", 201, NULL, NULL, "nobody decided");
	evring_add_marked(r, 0, "activity", 201, NULL, NULL, "terminal on USB-1", &whole);
	evring_add_marked(r, 0, "activity", 201, NULL, NULL, "USB-1 unplugged: serial number SECRET", &part);
	evring_add_marked(r, 0, "alert", 201, NULL, NULL, "%LINK-DOWN", &alert);
	evring_ack(r, 201, "bob", 2);
	evring_add_marked(r, 0, "activity", 202, NULL, NULL, "no id", &other);
	for (size_t i = 0; i < sizeof want / sizeof want[0]; i++) {
		CHECK_INT(evring_next(r, &pos, &b, LEVEL_NONE, true), 1);
		CHECK(b.len > strlen(want[i]) && strcmp(b.p + b.len - strlen(want[i]), want[i]) == 0);
	}
	CHECK_INT(evring_next(r, &pos, &b, LEVEL_MANAGE, true), 0);
	CHECK(strstr(buf_str(&b), "SECRET") == NULL);
	pos = 1;
	CHECK_INT(evring_next(r, &pos, &b, LEVEL_MANAGE, false), 0);
	evring_usb(r, 201, "");
	evring_add_marked(r, 0, "activity", 201, NULL, NULL, "forgotten", &whole);
	CHECK_INT(evring_next(r, &pos, &b, LEVEL_NONE, true), 0);
	buf_free(&b);
	evring_free(r);
}

/* None is kept without a mark and an id. */
TEST(no_event_of_a_usb_console_by_itself)
{
	struct evring *r = evring_new(4);
	REQUIRE(r != NULL);
	evring_add(r, 0, "alert", 201, NULL, NULL, "port error: x");
	evring_ack(r, 216, "bob", 2);
	uint64_t first, next;
	evring_follow(r, "", 0, &first, &next);
	CHECK_INT(next, 1);
	evring_add(r, 0, "alert", 48, NULL, NULL, "y");
	evring_follow(r, "", 0, &first, &next);
	CHECK_INT(next, 2);
	evring_free(r);
}

static void count(void *arg)
{
	++*(int *)arg;
}

TEST(follow_and_cut)
{
	struct evring *r = evring_new(3);
	int told = 0;
	evring_on_add(r, count, &told);
	uint64_t first, next;
	CHECK_INT(strlen(evring_run(r)), 16);
	CHECK_INT(evring_follow(r, evring_run(r), 1, &first, &next), 1);
	uint64_t slow = 1;
	for (int i = 0; i < 4; i++)
		evring_add(r, 0, "activity", 0, NULL, NULL, "x");
	CHECK_INT(told, 4);
	struct buf b = {0};
	CHECK_INT(evring_next(r, &slow, &b, LEVEL_NONE, false), -1); /* 1 is gone: 2, 3, 4 are held */
	CHECK_INT(evring_follow(r, evring_run(r), 4, &first, &next), 4);
	CHECK_INT(evring_follow(r, evring_run(r), 5, &first, &next), 5);
	CHECK_INT(evring_follow(r, evring_run(r), 6, &first, &next), 2);
	CHECK_INT(evring_follow(r, "0123456789abcdef", 4, &first, &next), 2);
	buf_free(&b);
	evring_free(r);
}
