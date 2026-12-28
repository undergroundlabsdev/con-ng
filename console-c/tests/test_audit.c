/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * audit: the activity log, as console/internal/audit (contracts §8): audit_test.go's cases
 * (TestRecordAndRead's lines, TestRotation) and Go's clean, rune by rune.
 */
#include "t.h"

#include <ctype.h>

#define TFIX_DIR "audit"
#include "tfix.h"

#include "audit.h"
#include "gojson.h"
#include "srckey.h"

/* 2026-12-03 09:15:00 UTC, as audit_test.go's clock. */
static time_t fixed(void *arg)
{
	(void)arg;
	return (time_t)1796289300;
}

static const char *cleaned(const char *s)
{
	static char out[4][512];
	static int next;
	char *o = out[next++ % 4];
	struct buf b = {0};
	audit_clean(&b, s);
	snprintf(o, sizeof out[0], "%s", buf_str(&b));
	buf_free(&b);
	return o;
}

TEST(record_as_go)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	const char *p = path_in(d, "audit.log");
	struct audit *a = audit_open(p, 400);
	REQUIRE(a != NULL);
	audit_set_clock(a, fixed, NULL);
	audit_record(a, AUDIT_ADMIN, "admin", "198.51.100.249", "login");
	audit_record(a, AUDIT_ADMIN, "bob", "198.51.100.107", "login refused: %s", "wrong password");
	audit_record(a, AUDIT_ADMIN, "admin", "", "port %d set: name \"rtr-a\"\nsecond line", 3);
	audit_record(a, AUDIT_ADMIN, NULL, NULL, "the service started: %d ports on %s", 4, "/dev/ttyS%d");
	audit_record(a, AUDIT_ADMIN, "-", "-", "x");
	audit_close(a);
	static const char want[] =
		"2026-12-03 09:15:00 admin 198.51.100.249 login\n"
		"2026-12-03 09:15:00 bob 198.51.100.107 login refused: wrong password\n"
		"2026-12-03 09:15:00 admin - port 3 set: name \"rtr-a\" second line\n"
		"2026-12-03 09:15:00 - - the service started: 4 ports on /dev/ttyS%d\n"
		"2026-12-03 09:15:00 - - x\n";
	CHECK(same_bytes(p, want, sizeof want - 1, "want"));
	struct stat st;
	CHECK(stat(p, &st) == 0 && (st.st_mode & 07777) == 0600);
}

/* A NULL audit records nothing (Go's nil *Audit). */
static bool is_alice(void *arg, const char *who)
{
	(void)arg;
	return strcmp(who, "alice") == 0;
}

/* A person from mothership is marked in the unit's own record. */
TEST(people_from_mothership_marked)
{
	const char *p = path_in(t_tmpdir(), "audit.log");
	struct audit *a = audit_open(p, 4000);
	REQUIRE(a != NULL);
	audit_set_clock(a, fixed, NULL);
	audit_set_pushed(a, is_alice, NULL);
	audit_record(a, AUDIT_ADMIN, "alice", "198.51.100.249", "login");
	audit_record(a, AUDIT_ADMIN, "bob", "198.51.100.107", "login");
	audit_close(a);
	static const char want[] = "2026-12-03 09:15:00 alice (from mothership) 198.51.100.249 login\n"
				   "2026-12-03 09:15:00 bob 198.51.100.107 login\n";
	CHECK(same_bytes(p, want, sizeof want - 1, "want"));
}

TEST(null_audit)
{
	audit_record(NULL, AUDIT_ADMIN, "a", "b", "c");
	audit_close(NULL);
}

/* Go's clean: controls to spaces, white space collapsed (unicode.IsSpace), ends trimmed,
 * invalid UTF-8 as U+FFFD. */
TEST(clean_as_go)
{
	CHECK_STR(cleaned("alice\nbob"), "alice bob");
	CHECK_STR(cleaned("  a \t\r\n b  "), "a b");
	CHECK_STR(cleaned("a\x01\x1f\x7f" "b"), "a b");
	CHECK_STR(cleaned(""), "");
	CHECK_STR(cleaned(" \t "), "");
	/* U+0085 and U+00A0 are white space to Go; U+200B is not */
	CHECK_STR(cleaned("a\xc2\x85\xc2\xa0" "b"), "a b");
	CHECK_STR(cleaned("a\xe2\x80\x8b" "b"), "a\xe2\x80\x8b" "b");
	CHECK_STR(cleaned("a\xe3\x80\x80" "b\xe2\x80\xa8" "c"), "a b c");
	/* C1 controls other than U+0085 stay */
	CHECK_STR(cleaned("a\xc2\x80" "b"), "a\xc2\x80" "b");
	/* invalid bytes: U+FFFD each */
	CHECK_STR(cleaned("a\xff" "b\xc0\x80"), "a\xef\xbf\xbd" "b\xef\xbf\xbd\xef\xbf\xbd");
	CHECK_STR(cleaned("\xe2\x82"), "\xef\xbf\xbd\xef\xbf\xbd");
}

/* A who with a newline is one line; an empty who after cleaning is "-". */
TEST(fields_cleaned_in_the_line)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	const char *p = path_in(d, "audit.log");
	struct audit *a = audit_open(p, AUDIT_CAP);
	REQUIRE(a != NULL);
	audit_set_clock(a, fixed, NULL);
	audit_record(a, AUDIT_ADMIN, "eve\nroot", " \n", "a\tb\n");
	audit_close(a);
	static const char want[] = "2026-12-03 09:15:00 eve root - a b\n";
	CHECK(same_bytes(p, want, sizeof want - 1, "want"));
}

/* A field from a request is cut, between characters; the line stays one line. */
TEST(long_fields_cut)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	const char *p = path_in(d, "audit.log");
	struct audit *a = audit_open(p, AUDIT_CAP);
	REQUIRE(a != NULL);
	audit_set_clock(a, fixed, NULL);
	static char x[40000], y[4000];
	memset(x, 'x', sizeof x - 1);
	for (int i = 0; i < 1300; i++)
		memcpy(y + 3 * i, "\xe2\x82\xac", 3);
	audit_record(a, AUDIT_ADMIN, x, x, "%s", x);
	audit_record(a, AUDIT_ADMIN, "a", "", "%s", y);
	audit_record(a, AUDIT_ADMIN, "a", "", "%.*s", AUDIT_WHAT_MAX, x); /* just fits */
	audit_close(a);
	struct buf want = {0};
	buf_addf(&want, "2026-12-03 09:15:00 %.*s... %.*s... %.*s...\n", AUDIT_WHO_MAX - 3, x, AUDIT_FROM_MAX - 3, x,
		 AUDIT_WHAT_MAX - 3, x);
	buf_addf(&want, "2026-12-03 09:15:00 a - %.*s...\n", (AUDIT_WHAT_MAX - 3) / 3 * 3, y);
	buf_addf(&want, "2026-12-03 09:15:00 a - %.*s\n", AUDIT_WHAT_MAX, x);
	CHECK(same_bytes(p, want.p, want.len, "want"));
	buf_free(&want);
}

/* Past the cap the file becomes audit.log.1 (the one before dropped): exactly when the file
 * and the next line would pass it. */
TEST(rotation_at_the_cap)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	const char *p = path_in(d, "audit.log");
	const char *p1 = path_in(d, "audit.log.1");
	/* "2026-12-03 09:15:00 admin - " is 28 bytes; with 30 x and \n a line is 59 */
	struct audit *a = audit_open(p, 3 * 59);
	REQUIRE(a != NULL);
	audit_set_clock(a, fixed, NULL);
	char x[31];
	memset(x, 'x', 30);
	x[30] = '\0';
	struct stat st;
	for (int i = 0; i < 3; i++)
		audit_record(a, AUDIT_ADMIN, "admin", "", "%s", x);
	CHECK(stat(p, &st) == 0 && st.st_size == 3 * 59); /* 177 is not over 177 */
	CHECK(stat(p1, &st) != 0 && errno == ENOENT);
	audit_record(a, AUDIT_ADMIN, "admin", "", "%s", x);
	CHECK(stat(p, &st) == 0 && st.st_size == 59);
	CHECK(stat(p1, &st) == 0 && st.st_size == 3 * 59);
	/* audit_test.go's TestRotation: 20 lines in a 200-byte log */
	audit_close(a);
	unlink(p);
	unlink(p1);
	a = audit_open(p, 200);
	REQUIRE(a != NULL);
	for (int i = 0; i < 20; i++)
		audit_record(a, AUDIT_ADMIN, "admin", "", "%s", x);
	CHECK(stat(p, &st) == 0 && st.st_size <= 200);
	CHECK(stat(p1, &st) == 0 && st.st_size <= 200 && st.st_size >= 3 * 59);
	audit_close(a);
}

/* A symbolic link at the path is not followed, and the file it names is untouched. */
TEST(symlink_not_followed)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	const char *p = path_in(d, "audit.log");
	const char *other = path_in(d, "other");
	put(other, "precious", 8, 0600);
	REQUIRE(symlink(other, p) == 0);
	struct audit *a = audit_open(p, AUDIT_CAP);
	REQUIRE(a != NULL);
	audit_record(a, AUDIT_ADMIN, "eve", "", "x");
	audit_close(a);
	CHECK(same_bytes(other, "precious", 8, "precious"));
}

static void tap(void *arg, const char *who, const char *from, const char *what, const struct audit_mark *m)
{
	struct buf *b = arg;
	buf_addf(b, "[%s|%s|%s]", who, from, what);
	if (m->usb != 0)
		buf_addf(b, "%d", m->usb);
	if (m->system != 0 || m->safe != NULL || m->plain != NULL)
		buf_addf(b, "{%d;%s;%s}", m->system, m->safe != NULL ? m->safe : "-", m->plain != NULL ? m->plain : "-");
}

/* A line about a defined system goes to the tap with its mark; one about a USB console only where its
 * text may leave the unit, and one that never does not at all. */
TEST(the_tap_has_the_marks)
{
	const char *d = t_tmpdir();
	struct audit *a = audit_open(path_in(d, "audit.log"), 4000);
	REQUIRE(a != NULL);
	struct buf got = {0}, log = {0};
	audit_set_tap(a, tap, &got);
	audit_port(a, 3, "bob", "", "terminal on port 3");
	audit_port(a, 101, "bob", "", "terminal on NET-A");
	audit_port(a, 116, "bob", "", "ssh session on NET-P");
	audit_told(a, AUDIT_ADMIN, "user amy created: user", "bob", NULL, "user amy created: user, systems %s", "NET-A use");
	audit_change(a, true, 101, "bob", "", "port NET-A set");
	audit_tags(a, false, 101, "bob", "", "NET-A tags set");
	audit_ended(a, 101, "bob", "", "eve", "disconnected eve from NET-A");
	audit_ended(a, 101, "bob", "", "bob", "disconnected bob from NET-A");
	audit_log_stop(a, 101, "the log of system NET-A stopped for today");
	audit_port_safe(a, 102, "", "bob", "", "opened");
	audit_port_safe(a, 102, "s", "bob", "", "opened by x");
	audit_port_safe(a, 4, NULL, "bob", "", "x on port 4");
	audit_about(a, AUDIT_ADMIN, 103, "NET-C defined", "bob", "", "NET-C defined, host");
	audit_about(a, AUDIT_ADMIN, 0, NULL, "bob", "", "a key was made");
	audit_only(a, AUDIT_ADMIN, "bob", "", "system NET-A defined");
	audit_only(a, AUDIT_EVENT, "-", "", "ALERT: NET-A");
	audit_port(a, 201, "bob", "", "terminal on USB-1");
	audit_change(a, true, 216, "bob", "", "USB-16 settings");
	audit_change(a, false, 201, "bob", "", "USB-1 settings");
	audit_ended(a, 201, "bob", "", "eve", "disconnected eve from USB-1");
	audit_port_only(a, 3, "bob", "", "acknowledged");
	CHECK_STR(buf_str(&got),
		  "[bob||terminal on port 3]"
		  "[bob||terminal on NET-A]{101;-;-}"
		  "[bob||ssh session on NET-P]{116;-;-}"
		  "[bob||user amy created: user, systems NET-A use]{0;-;user amy created: user}"
		  "[bob||port NET-A set]{101;-;-}"
		  "[bob||NET-A tags set]{101;-;-}"
		  "[bob||disconnected eve from NET-A]{101;;-}"
		  "[bob||disconnected bob from NET-A]{101;;-}"
		  "[||the log of system NET-A stopped for today]{101;-;-}"
		  "[bob||opened]{102;;-}[bob||opened by x]{102;s;-}[bob||x on port 4]"
		  "[bob||NET-C defined, host]{103;NET-C defined;-}"
		  "[bob||disconnected eve from USB-1]201{0;;-}");
	audit_tail(audit_file(a), 30, "NET-", &log);
	CHECK(strstr(buf_str(&log), "terminal on NET-A") != NULL && strstr(buf_str(&log), "on NET-P") != NULL &&
	      strstr(buf_str(&log), "systems NET-A use") != NULL);
	buf_free(&got);
	buf_free(&log);
	audit_close(a);
}

/* The tap has each line's fields as the log has them, "-" as nothing. */
TEST(tap_as_go)
{
	const char *d = t_tmpdir();
	struct audit *a = audit_open(path_in(d, "audit.log"), 400);
	REQUIRE(a != NULL);
	struct buf got = {0};
	audit_set_tap(a, tap, &got);
	audit_record(a, AUDIT_ADMIN, "bob", "192.0.2.7", "a\tb  c%d", 1);
	audit_record(a, AUDIT_ADMIN, "-", NULL, "x");
	audit_set_tap(a, NULL, NULL);
	audit_record(a, AUDIT_ADMIN, "bob", "", "not told");
	CHECK_STR(buf_str(&got), "[bob|192.0.2.7|a b c1][||x]");
	buf_free(&got);
	audit_close(a);
}

/* ---- the kept file ---- */

static int64_t ms;

static int64_t clk(void *arg)
{
	(void)arg;
	return ms;
}

/* A second a line. */
static time_t wall(void *arg)
{
	(void)arg;
	ms += 1000;
	return 1796289300 + (time_t)(ms / 1000);
}

static struct audit *kept_open(char path[2100], size_t cap)
{
	const char *d = t_tmpdir();
	if (d == NULL)
		return NULL;
	snprintf(path, 2100, "%s/audit.log", d);
	ms = 0;
	struct audit *a = audit_open(path, cap);
	audit_set_clock(a, wall, NULL);
	audit_set_ticks(a, clk, NULL);
	return a;
}

static const char *more(const char *path, const char *s)
{
	static char out[4][2200];
	static int next;
	char *o = out[next++ % 4];
	snprintf(o, sizeof out[0], "%s%s", path, s);
	return o;
}

static char *tail(const char *path, const char *q)
{
	struct buf b = {0};
	audit_tail(path, 1 << 20, q, &b);
	char *s = strdup(b.len > 0 ? buf_str(&b) : "");
	buf_free(&b);
	return s;
}

static int times(const char *s, const char *what)
{
	int n = 0;
	for (; (s = strstr(s, what)) != NULL; s++)
		n++;
	return n;
}

/* What the count lines in s say in all. */
static int counted(const char *s)
{
	int sum = 0;
	while ((s = strstr(s, " not kept one by one in the last ")) != NULL) {
		s = strstr(s, " h:") + 3;
		for (int n, used; sscanf(s, " %d%n", &n, &used) == 1;) {
			sum += n;
			s += used;
			s += strcspn(s, ",\n");
			if (*s++ != ',')
				break;
		}
	}
	return sum;
}

/* Sessions and alerts without end push no login out, and the reader gives one log: each line
 * once, in the order written. */
TEST(events_push_no_login_out)
{
	char path[2100];
	struct audit *a = kept_open(path, 3000);
	REQUIRE(a != NULL);
	for (int i = 0; i < 8; i++) {
		audit_record(a, AUDIT_ADMIN, "admin", "192.0.2.1", "web login %d", i);
		for (int k = 0; k < 100; k++) {
			audit_port(a, 2, "bob", "", "ssh session on port 2");
			CHECK(audit_low(a, "-", "", "ALERT port 1 (x): y"));
			audit_event(a, "-", "", "something");
		}
	}
	audit_close(a);
	char *s = tail(path, "WEB LOGIN");
	CHECK_INT(times(s, "\n"), 8);
	CHECK(times(s, "web login 0\n") == 1 && times(s, "web login 7\n") == 1);
	free(s);
	s = tail(path, NULL);
	char last[20] = "";
	for (const char *l = s; *l != '\0'; l = strchr(l, '\n') + 1) {
		if (!CHECK(memcmp(l, last, 19) > 0))
			break;
		memcpy(last, l, 19);
	}
	/* an image without the kept file shows its own two: the newest lines, of all kinds */
	char *old = slurp(path, NULL);
	REQUIRE(old != NULL);
	CHECK(strlen(old) <= strlen(s) && strcmp(s + strlen(s) - strlen(old), old) == 0);
	CHECK(strstr(old, "ssh session") != NULL);
	free(old);
	free(s);
	struct stat st;
	long all = 0;
	const char *names[] = {"", ".1", ".keep", ".keep.1"};
	for (int i = 0; i < 4; i++)
		if (stat(more(path, names[i]), &st) == 0)
			all += (long)st.st_size;
	CHECK(all <= 4 * 3000);
	CHECK(stat(more(path, ".keep"), &st) == 0 && (st.st_mode & 07777) == 0600);
}

/* Go's TestTailPutsTogether. */
TEST(put_together)
{
	static const struct {
		const char *one, *log, *keep, *want;
	} t[] = {
		{"a\nb\n", "c\n", "", "a\nb\nc\n"},
		{"", "", "x\ny\n", "x\ny\n"},
		{"", "c\nx3\nd\n", "x1\nx2\nx3\n", "x1\nx2\nc\nx3\nd\n"},
		{"", "c\nd\n", "x1\nx2\n", "x1\nx2\nc\nd\n"},
		{"x1\nc\n", "x3\nd\n", "x1\nx2\nx3\n", "x1\nx2\nc\nx3\nd\n"},
		{"", "x\nc\nx\n", "x\nx\nx\n", "x\nx\nc\nx\n"},
		{"2026 a\n", "1970 b\n1970 c\n", "2026 z\n2026 a\n1970 c\n", "2026 z\n2026 a\n1970 b\n1970 c\n"},
	};
	const char *d = t_tmpdir();
	REQUIRE(d);
	char path[2100];
	snprintf(path, sizeof path, "%s/audit.log", d);
	for (size_t i = 0; i < sizeof t / sizeof t[0]; i++) {
		put(more(path, ".1"), t[i].one, strlen(t[i].one), 0600);
		put(path, t[i].log, strlen(t[i].log), 0600);
		put(more(path, ".keep"), t[i].keep, strlen(t[i].keep), 0600);
		char *s = tail(path, NULL);
		CHECK_STR(s, t[i].want);
		free(s);
	}
}

/* What the kept file's limits leave out is still the tap's: they are about what stays, not
 * about what happened. The counts are not. */
TEST(the_tap_and_the_limits)
{
	const char *d = t_tmpdir();
	struct audit *a = audit_open(path_in(d, "audit.log"), AUDIT_CAP);
	REQUIRE(a != NULL);
	struct buf got = {0};
	audit_set_tap(a, tap, &got);
	for (int i = 0; i < AUDIT_CHANGES_EACH + 3; i++)
		audit_change(a, false, 5, "bob", "", "port 5 set");
	for (int i = 0; i < 40; i++)
		audit_refused(a, "eve", "", "192.0.2.7", "login refused");
	char *s = slurp(more(audit_file(a), ".keep"), NULL);
	REQUIRE(s != NULL);
	CHECK_INT(times(s, "bob - port 5 set"), AUDIT_CHANGES_EACH);
	CHECK(times(s, "eve - login refused") < 40);
	free(s);
	CHECK_INT(times(buf_str(&got), "[bob||port 5 set]"), AUDIT_CHANGES_EACH + 3);
	CHECK_INT(times(buf_str(&got), "[eve||login refused]"), 40);
	CHECK_INT(times(buf_str(&got), "["), AUDIT_CHANGES_EACH + 3 + 40);
	buf_free(&got);
	audit_close(a);
}

/* A flood of refusals pushes no accepted login out; it is told in numbers, by address, after a
 * day and at the stop. */
TEST(refused_limited)
{
	char path[2100];
	struct audit *a = kept_open(path, AUDIT_CAP);
	REQUIRE(a != NULL);
	audit_record(a, AUDIT_ADMIN, "admin", "192.0.2.1", "web login (x)");
	const int n = 5000;
	for (int i = 0; i < n; i++) {
		audit_refused(a, "?", "192.0.2.7", "192.0.2.7", "web login refused");
		char from[40];
		snprintf(from, sizeof from, "2001:db8:%x::%x", i % 64, i);
		audit_refused(a, "root", "", from, "SSH password from %s refused (y)", from);
	}
	char *s = tail(path, NULL);
	CHECK(strstr(s, " admin 192.0.2.1 web login (x)\n") != NULL);
	free(s);
	s = slurp(more(path, ".keep"), NULL);
	REQUIRE(s != NULL);
	int one = times(s, " refused") - times(s, " so far, ");
	CHECK(one > 10 && strlen(s) <= AUDIT_REFUSED_DAY + 400);
	free(s);
	ms += AUDIT_DAY_MS;
	audit_event(a, "bob", "", "x");
	s = tail(path, "not kept one by one in the last");
	CHECK_INT(times(s, "\n"), 1);
	CHECK(strstr(s, " - - refused logins not kept one by one in the last ") != NULL && strstr(s, " others\n") != NULL);
	CHECK_INT(counted(s), 2 * n - one);
	free(s);
	/* the next day's, at the stop */
	for (int i = 0; i < 1000; i++)
		audit_refused(a, "?", "192.0.2.9", "192.0.2.9", "web login refused");
	audit_close(a);
	s = tail(path, "not kept one by one in the last");
	CHECK_INT(times(s, "\n"), 2);
	CHECK(strstr(s, " from 192.0.2.9\n") != NULL);
	free(s);
}

/* Go's srckey.Of. */
TEST(sources)
{
	static const char *const t[][2] = {
		{"192.0.2.7", "192.0.2.7"},
		{"::ffff:192.0.2.7", "192.0.2.7"},
		{"2001:db8:1:2:3:4:5:6", "2001:db8:1:2::/64"},
		{"2001:db8:1:2::9", "2001:db8:1:2::/64"},
		{"::1", "::/64"},
		{"fe80::1%eth0", "fe80::/64%eth0"},
		{"", ""},
		{"a.example", "a.example"},
		{"fe80::1%", "fe80::1%"},
	};
	for (size_t i = 0; i < sizeof t / sizeof t[0]; i++) {
		char buf[64];
		CHECK_STR(srckey_of(t[i][0], buf, sizeof buf), t[i][1]);
	}
	char small[8];
	CHECK_STR(srckey_of("2001:db8:1:2::9", small, sizeof small), "2001:db8:1:2::9");
}

/* A program that logs in all day does not fill the kept file: its logins are counted, by user. The
 * first login of another user is kept, and so are a few from sources the user is new at. */
TEST(logins_limited)
{
	char path[2100];
	struct audit *a = kept_open(path, AUDIT_CAP);
	REQUIRE(a != NULL);
	const int n = 1440;
	for (int i = 0; i < n; i++)
		audit_login(a, false, "poll", "192.0.2.7", "192.0.2.7", "web login (x)");
	audit_login(a, false, "poll", "192.0.2.8", "192.0.2.8", "web login (x)");
	audit_login(a, false, "bob", "192.0.2.7", "192.0.2.7", "web login (x)");
	char *s = slurp(more(path, ".keep"), NULL);
	REQUIRE(s != NULL);
	CHECK_INT(times(s, " poll 192.0.2.7 web login"), AUDIT_LOGINS_ANY);
	CHECK_INT(times(s, " poll 192.0.2.8 web login"), 1);
	CHECK_INT(times(s, " bob "), 1);
	free(s);
	ms += AUDIT_DAY_MS;
	audit_event(a, "-", "", "x");
	s = tail(path, "in the last");
	char want[200];
	snprintf(want, sizeof want, " h: %d by poll\n", n - AUDIT_LOGINS_ANY);
	CHECK(strstr(s, want) != NULL);
	free(s);
	audit_close(a);
}

/* The count is told while it goes on: at the first line past a limit, then after 1, 2, 4 and 8 h
 * more, so that a cut of the power does not hide it. */
TEST(counts_so_far)
{
	char path[2100], from[40], got[200] = "";
	struct audit *a = kept_open(path, AUDIT_CAP);
	REQUIRE(a != NULL);
	int64_t start = ms;
	for (int m = 0; m < 24 * 60; m++) {
		ms = start + m * 60000;
		snprintf(from, sizeof from, "192.0.2.%d", m % 65);
		audit_login(a, false, "poll", "", from, "x");
	}
	char *s = slurp(more(path, ".keep"), NULL);
	REQUIRE(s != NULL);
	int h, c;
	for (const char *q = s; (q = strstr(q, " - - logins not kept one by one so far, in ")) != NULL; q++)
		if (CHECK(sscanf(q, " - - logins not kept one by one so far, in %d h: %d, the last by poll from 192", &h, &c) == 2))
			snprintf(got + strlen(got), sizeof got - strlen(got), " %d:%d", h, c);
	CHECK_STR(got, " 1:1 2:61 4:181 8:421 16:901");
	int n = times(s, "so far");
	free(s);
	audit_event(a, "-", "", "x");
	s = slurp(more(path, ".keep"), NULL);
	CHECK_INT(times(s, "so far"), n); /* nothing was left out since */
	free(s);
	audit_close(a);
}

/* Users without a right, with 65 addresses each and three terminals a login, push neither
 * another's login nor an administrator's change out, and what they did is told. Nor do they
 * use up the administrators' share. */
TEST(many_addresses_push_nothing_out)
{
	static const char *const users[] = {"bob", "eve"};
	for (int nu = 1; nu <= 2; nu++) {
		char path[2100], from[40];
		struct audit *a = kept_open(path, AUDIT_CAP);
		REQUIRE(a != NULL);
		for (int i = 0; i < 4; i++)
			unlink(more(path, (const char *const[]){"", ".1", ".keep", ".keep.1"}[i]));
		audit_record(a, AUDIT_ADMIN, "admin", "192.0.2.1", "user carol created");
		audit_login(a, false, "carol", "192.0.2.2", "192.0.2.2", "web login (x)");
		for (int i = 0; i < 1800; i++)
			for (int u = 0; u < nu; u++) {
				snprintf(from, sizeof from, "198.51.100.%d", i % 65);
				audit_login(a, false, users[u], from, from, "web login (the unit's own password)");
				for (int k = 0; k < 3; k++)
					audit_port(a, 1, users[u], from, "terminal on port 1");
			}
		audit_login(a, true, "admin", "192.0.2.1", "192.0.2.1", "web login (y)");
		char *s = tail(path, NULL);
		CHECK(strstr(s, "user carol created\n") != NULL && strstr(s, " carol 192.0.2.2 web login") != NULL);
		CHECK(strstr(s, " - - logins not kept one by one so far, in ") != NULL);
		free(s);
		s = slurp(more(path, ".keep"), NULL);
		REQUIRE(s != NULL);
		CHECK(strstr(s, " admin 192.0.2.1 web login (y)\n") != NULL);
		for (int u = 0; u < nu; u++) {
			char w[20];
			snprintf(w, sizeof w, " %s 198", users[u]);
			CHECK(times(s, w) >= 1 && times(s, w) <= AUDIT_LOGINS_EACH);
		}
		free(s);
		audit_close(a);
	}
}

/* The stops of systems' logs are kept, whatever user brought them about, twice in 24 h for a
 * system (one before midnight, one after). */
TEST(log_stops_kept)
{
	char path[2100], w[60];
	struct audit *a = kept_open(path, AUDIT_CAP);
	REQUIRE(a != NULL);
	for (int i = 0; i < 5; i++)
		for (int n = 101; n <= 116; n++)
			audit_log_stop(a, n, "the log of system %d stopped for today: more than 128 MiB came; "
				       "sessions open: bob (web) %d", n, i);
	char *s = slurp(more(path, ".keep"), NULL);
	REQUIRE(s != NULL);
	for (int n = 101; n <= 113; n++) {
		snprintf(w, sizeof w, " - - the log of system %d stopped", n);
		CHECK(times(s, w) >= 1 && times(s, w) <= AUDIT_STOPS_EACH);
	}
	CHECK(strstr(s, " - - logs that stopped not kept one by one so far, in 1 h: 1, the last of NET-") != NULL);
	free(s);
	audit_close(a);
}

/* Changes of ports: eight a day for each user and port, and a bound for all. */
TEST(changes_limited)
{
	char path[2100];
	struct audit *a = kept_open(path, AUDIT_CAP);
	REQUIRE(a != NULL);
	for (int i = 0; i < 100; i++)
		audit_tags(a, false, 5, "bob", "", "port 5 tags set through mothership: none");
	audit_change(a, false, 6, "bob", "", "port 6 set");
	audit_change(a, false, 5, "eve", "", "port 5 set");
	char *s = slurp(more(path, ".keep"), NULL);
	REQUIRE(s != NULL);
	CHECK_INT(times(s, "bob - port 5 "), AUDIT_CHANGES_EACH);
	CHECK(strstr(s, "bob - port 6 set") != NULL && strstr(s, "eve - port 5 set") != NULL);
	free(s);
	int given = 102;
	for (int p = 1; p <= 48; p++)
		for (int u = 0; u < 3; u++, given++) {
			char who[8];
			snprintf(who, sizeof who, "u%d", u);
			audit_change(a, false, p, who, "", "%0300d", p);
		}
	s = slurp(more(path, ".keep"), NULL);
	REQUIRE(s != NULL);
	CHECK(strlen(s) <= AUDIT_CHANGES_DAY + 200);
	int one = times(s, "\n") - times(s, " so far, ");
	free(s);
	audit_close(a);
	s = tail(path, "not kept one by one in the last");
	CHECK(strstr(s, " - - changes of ports not kept one by one in the last 1 h: 92 by bob on port 5, 1 by u") != NULL);
	CHECK(strstr(s, " others\n") != NULL);
	CHECK_INT(counted(s), given - one);
	free(s);
	s = tail(path, "tags set");
	CHECK_INT(times(s, "\n"), 100);
	free(s);
}

/* The files of a unit before this version: still shown, set aside at the next line. */
TEST(upgrade_keeps_the_files)
{
	char path[2100];
	struct audit *a = kept_open(path, AUDIT_CAP);
	REQUIRE(a != NULL);
	struct buf was = {0};
	while (was.len < (256 << 10) - 40)
		buf_adds(&was, "2026-12-01 10:00:00 a - old\n");
	put(path, was.p, was.len, 0600);
	audit_record(a, AUDIT_ADMIN, "a", "", "new");
	audit_close(a);
	char *s = tail(path, NULL);
	CHECK(strncmp(s, was.p, was.len) == 0 && times(s, " a - new\n") == 1);
	free(s);
	buf_free(&was);
}

/* Every kind has a limit in the kept file, or a place among the exceptions; and those that have
 * none are these. */
TEST(every_kind_has_a_limit)
{
	for (int k = 0; k < AUDIT_KINDS; k++) {
		const struct audit_rule *r = audit_rule((enum audit_kind)k);
		bool limited = r->name != NULL && r->bytes > 0 && r->slots > 0;
		CHECK_INT(limited + (r->free != NULL) + r->never, 1);
		CHECK((r->free != NULL) == (k == AUDIT_ADMIN || k == AUDIT_RESET || k == AUDIT_RESTORE));
	}
	CHECK(AUDIT_OTHER == 0); /* what is forgotten has a limit */
}

static void of_kind(struct audit *a, int k, const char *who)
{
	switch (k) {
	case AUDIT_REFUSED: audit_refused(a, who, "", "", "x"); return;
	case AUDIT_CHANGE: audit_change(a, false, 1, who, "", "x"); return;
	case AUDIT_LOGIN: audit_login(a, false, who, "", "", "x"); return;
	case AUDIT_ADMIN_LOGIN: audit_login(a, true, who, "", "", "x"); return;
	default: audit_record(a, (enum audit_kind)k, who, "", "x");
	}
}

/* Whatever the kind with a limit, a user without rights pushes nothing out, and leaves room for
 * the first line of others; and all together do not pass the kind's share. */
TEST(limits_by_user)
{
	for (int k = 0; k < AUDIT_KINDS; k++) {
		const struct audit_rule *r = audit_rule((enum audit_kind)k);
		if (r->name == NULL || k == AUDIT_LOG_STOP) /* that one is no user's: log_stops_kept */
			continue;
		char path[2100], who[16];
		struct audit *a = kept_open(path, AUDIT_CAP);
		REQUIRE(a != NULL);
		unlink(path);
		unlink(more(path, ".keep"));
		audit_record(a, AUDIT_ADMIN, "admin", "", "user bob created");
		for (int i = 0; i < 3000; i++)
			of_kind(a, k, "bob");
		of_kind(a, k, "eve");
		for (int i = 0; i < 200; i++) { /* more users than are kept apart */
			snprintf(who, sizeof who, "v%d", i);
			of_kind(a, k, who);
		}
		char *s = slurp(more(path, ".keep"), NULL);
		REQUIRE(s != NULL);
		int n = times(s, " bob - x\n");
		CHECK(n >= 1 && (r->each == 0 || (unsigned)n <= r->each));
		CHECK(strstr(s, "user bob created") != NULL && times(s, " eve - x\n") == 1);
		CHECK((size_t)times(s, " - x\n") * strlen("2026-12-03 09:15:00 v - x\n") <= r->bytes);
		free(s);
		audit_close(a);
	}
}

/* A week in which every account does all it can, all day, leaves the administrators' changes of
 * the week. */
TEST(a_week_stays)
{
	char path[2100], who[40], from[64];
	struct audit *a = kept_open(path, AUDIT_CAP);
	REQUIRE(a != NULL);
	int64_t start = ms;
	int changes = 0;
	for (int i = 0; i < 7 * 24 * 2; i++) { /* every half hour */
		ms = start + i * (int64_t)1800000;
		if (i % 3 == 0) {
			audit_record(a, AUDIT_ADMIN, "administrator", "192.0.2.1",
				     "user a-new-colleague changed: use 1-8, manage none, %d keys", i);
			changes++;
		}
		for (int u = 0; u < 40; u++) {
			snprintf(who, sizeof who, "account-number-%d", u);
			snprintf(from, sizeof from, "2001:db8:1234:%x::1", i * 7 + u);
			const char *what = "SSH password from 2001:db8:1234:5678::1 accepted (the unit's own password)";
			audit_refused(a, who, from, from, "%s", what);
			audit_login(a, false, who, from, from, "%s", what);
			audit_login(a, true, who, from, from, "%s", what);
			audit_change(a, false, u + 1, who, from, "%s", what);
			audit_record(a, AUDIT_OTHER, who, from, "%s", what);
			audit_record(a, AUDIT_OWN_PASSWORD, who, from, "%s", what);
			audit_log_stop(a, 101 + u % 16, "the log of system NET-A stopped: more than 128 MiB came; open: %s", who);
		}
	}
	audit_close(a);
	char *s = tail(path, "a-new-colleague");
	CHECK_INT(times(s, "\n"), changes);
	free(s);
}

/* An administrator's changes of ports leave the others' room, and are kept whatever they took. */
TEST(administrators_changes_apart)
{
	char path[2100];
	struct audit *a = kept_open(path, AUDIT_CAP);
	REQUIRE(a != NULL);
	for (int p = 1; p <= 48; p++)
		audit_change(a, false, p, "bob", "", "%0300d", p);
	for (int i = 0; i < 40; i++)
		audit_change(a, true, 5, "admin", "", "port 5 set");
	audit_tags(a, true, 5, "admin", "", "port 5 tags set");
	audit_change(a, false, 5, "eve", "", "port 5 set");
	char *s = slurp(more(path, ".keep"), NULL);
	REQUIRE(s != NULL);
	CHECK_INT(times(s, " admin - port 5 set"), 40);
	CHECK_INT(times(s, " admin - port 5 tags set"), 1);
	CHECK_INT(times(s, " eve - port 5 set"), 1);
	free(s);
	audit_close(a);
}

static bool in(const char *const *v, size_t n, const char *s)
{
	for (size_t i = 0; i < n; i++)
		if (strcmp(v[i], s) == 0)
			return true;
	return false;
}

/* Every call that adds a line to the kept file names its kind, and one without a limit is only
 * in a function an administrator, root or a restore gets to. What has a new place fails here
 * until it is looked at. (Without the sources beside the tests, as under qemu: nothing to do.) */
TEST(every_call_has_its_kind)
{
	static const char *const may[] = { /* file, function: the web's are saves of WEB_SAVE_ADMIN */
#define MAY(f, fn) f " " fn
		MAY("consoled.c", "cmd_policy"),
		MAY("consoled.c", "cmd_panel_settings"), MAY("web_crypto.c", "crypto_kept"),
		MAY("web_admin.c", "create_kept"),     MAY("web_admin.c", "change_kept"),
		MAY("web_admin.c", "delete_kept"),     MAY("web_admin.c", "ssh_kept"),
		MAY("web_admin.c", "notice_kept"),     MAY("web_net.c", "net_kept"),
		MAY("web_net.c", "confirm_kept"),      MAY("web_settings.c", "restore_done"), MAY("web_settings.c", "note_recorded"),
		MAY("web_aaa.c", "record_changed"),    MAY("web_aaa.c", "put_kept"),
		MAY("web_aaa.c", "post_ldap"),
		MAY("web_panel.c", "panel_kept"),      MAY("web_systems.c", "record_changed"),
		MAY("web_usb.c", "change_kept"),       MAY("web_policy.c", "policy_kept"),
		MAY("web_snapshots.c", "automation_kept"), MAY("web_ups.c", "change_kept"),
		MAY("web_ups.c", "stop_ups"),          MAY("web_ups.c", "allow_ups"), MAY("web_power.c", "about"),
		MAY("web_offbox.c", "change_kept"),    MAY("web_power.c", "post_power"),
		MAY("web_power.c", "hold_start"),
		MAY("web_update.c", "put_update"),     MAY("web_update.c", "on_word"), MAY("web_update.c", "ended"),
		MAY("service.c", "on_store_audit"),    MAY("web_recovery.c", "rec_kept"),
		MAY("web_mship.c", "job_over"),        MAY("netcmd.c", "record"),
		MAY("web_mship.c", "leave_by_root"),   MAY("web_mship.c", "policy_record"),
		MAY("web_mship.c", "setting_record"),  MAY("consoled.c", "set_setting"),
		MAY("userscmd.c", "record"),           MAY("web_mship.c", "users_done"),      MAY("consoled.c", "cmd_users"),
		MAY("mupdate.c", "here_over"), /* DELETE /api/mothership/update: an administrator's */
	};
	static const char *const passes[] = { /* those that work the kind out, in k */
		MAY("consoled.c", "audit_line"), MAY("consoled.c", "cmd_audit"), MAY("consoled.c", "panel_record"),
		MAY("service.c", "on_store_audit"), MAY("recoverycmd.c", "recorded"), MAY("recoverycmd.c", "recovery_record"),
	};
	/* the functions that add a line, each with its place in the kept file decided */
	static const char *const adds[] = {"audit_record", "audit_line", "audit_event", "audit_login", "audit_refused",
					   "audit_change", "audit_tags", "audit_low", "audit_port", "audit_ended", "audit_log_stop",
					   "audit_told", "audit_only", "audit_port_only", "audit_port_safe", "audit_about"};
	static const char *const others[] = {"audit_open", "audit_close", "audit_set_saver", "audit_sync", "audit_view",
					     "audit_file", "audit_set_clock", "audit_set_ticks", "audit_clean",
					     "audit_tail", "audit_rule", "audit_set_tap", "audit_set_pushed", "audit_safe" /* sysmgr.c's own */};
	DIR *d = opendir("src");
	if (d == NULL)
		return;
	int calls = 0;
	for (struct dirent *e; (e = readdir(d)) != NULL;) {
		size_t l = strlen(e->d_name);
		if (l < 3 || strcmp(e->d_name + l - 2, ".c") != 0 || strcmp(e->d_name, "audit.c") == 0)
			continue;
		char *s = slurp(path_in("src", e->d_name), NULL);
		if (!CHECK(s != NULL))
			continue;
		char fn[80] = "?";
		for (char *at = s; *at != '\0';) {
			char *nl = strchrnul(at, '\n');
			if (isalpha((unsigned char)*at)) { /* a function begins */
				char *par = memchr(at, '(', (size_t)(nl - at)), *b = par;
				while (b != NULL && b > at && (isalnum((unsigned char)b[-1]) || b[-1] == '_'))
					b--;
				if (par != NULL && par > b)
					snprintf(fn, sizeof fn, "%.*s", (int)(par - b), b);
			}
			char where[200];
			snprintf(where, sizeof where, "%s %s", e->d_name, fn);
			for (char *c = at; *at == '\t' && (c = memmem(c, (size_t)(nl - c), "audit_", 6)) != NULL;) {
				char name[60], *start = c;
				size_t w = strspn(c, "abcdefghijklmnopqrstuvwxyz_");
				c += w;
				if (*c != '(' || isalnum((unsigned char)start[-1]) || start[-1] == '_' || start[-1] == '>')
					continue; /* no call, or of another function's */
				snprintf(name, sizeof name, "%.*s", (int)w, start);
				if (!in(others, sizeof others / sizeof others[0], name) &&
				    !CHECK(in(adds, sizeof adds / sizeof adds[0], name)))
					printf("  %s calls %s(), which this test does not know. If it adds a line, decide in "
					       "audit.c's record() whether the kept file takes it, by its kind; then add the "
					       "name to adds[] here (to others[] if it adds none).\n", where, name);
				bool only = strcmp(name, "audit_only") == 0 || strcmp(name, "audit_told") == 0 ||
					    strcmp(name, "audit_about") == 0; /* these may name AUDIT_EVENT */
				if (!only && strcmp(name, "audit_record") != 0 && strcmp(name, "audit_line") != 0)
					continue;
				calls++;
				char *k = strchr(c, ',');
				k = k != NULL ? k + 1 + strspn(k + 1, " \t\n") : c;
				bool freely = strncmp(k, "AUDIT_ADMIN,", 12) == 0 || strncmp(k, "AUDIT_RESET,", 12) == 0 ||
					      strncmp(k, "AUDIT_RESTORE,", 14) == 0;
				bool known = freely || strncmp(k, "AUDIT_OTHER,", 12) == 0 ||
					     (only && strncmp(k, "AUDIT_EVENT,", 12) == 0) ||
					     strncmp(k, "AUDIT_OWN_PASSWORD,", 19) == 0 ||
					     (strncmp(k, "k,", 2) == 0 && in(passes, sizeof passes / sizeof passes[0], where));
				if (!CHECK(known))
					printf("  %s: name the line's kind as %s's second argument: AUDIT_ADMIN for what only "
					       "an administrator or root changes, AUDIT_OTHER (a few a day for each user) if in "
					       "doubt. For what may come in any number (sessions, alerts, a device's doing) call "
					       "audit_port or audit_event instead. See enum audit_kind in audit.h.\n", where, name);
				if (!CHECK(!freely || in(may, sizeof may / sizeof may[0], where)))
					printf("  %s adds lines without a limit to the kept file. If only an administrator, root "
					       "or a restore gets there, add MAY(\"%s\", \"%s\") to may[] here; if not, use "
					       "AUDIT_OTHER or audit_event.\n", where, e->d_name, fn);
			}
			at = *nl != '\0' ? nl + 1 : nl;
		}
		free(s);
	}
	closedir(d);
	CHECK(calls >= 11);
}

/* Full files whose kept lines the log no longer has: all are shown. (The time is printed: each
 * line of the log is looked at once, not once for each kept line.) */
TEST(full_files)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	char path[2100];
	snprintf(path, sizeof path, "%s/audit.log", d);
	static char big[AUDIT_CAP + 100];
	int n = 0;
	const char *names[] = {".keep.1", ".keep", ".1", ""};
	for (int f = 0; f < 4; f++) {
		size_t len = 0, cap = AUDIT_CAP;
		while (len + 60 < cap)
			len += (size_t)sprintf(big + len, "2026-12-03 09:15:00 bob - port %06d set\n", n++);
		put(more(path, names[f]), big, len, 0600);
	}
	struct timespec t0, t1;
	clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &t0);
	char *s = tail(path, NULL);
	clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &t1);
	CHECK_INT(times(s, "\n"), n);
	long us = (t1.tv_sec - t0.tv_sec) * 1000000 + (t1.tv_nsec - t0.tv_nsec) / 1000;
	printf("  %d lines read in %ld us\n", n, us);
	free(s);
}

/* Whether the last lines could be written is said at the end, with a saver or without. */
TEST(says_what_is_not_written)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	char path[2100];
	snprintf(path, sizeof path, "%s/audit.log", d);
	struct audit *a = audit_open(path, AUDIT_CAP);
	REQUIRE(a != NULL);
	audit_record(a, AUDIT_ADMIN, "bob", "", "one");
	CHECK(!audit_close(a));
	CHECK(!audit_close(NULL));
	CHECK_INT(unlink(path), 0);
	CHECK_INT(mkdir(path, 0700), 0);
	a = audit_open(path, AUDIT_CAP);
	REQUIRE(a != NULL);
	audit_record(a, AUDIT_ADMIN, "bob", "", "two");
	CHECK(audit_close(a));
	a = audit_open(path, AUDIT_CAP);
	REQUIRE(a != NULL);
	audit_record(a, AUDIT_ADMIN, "bob", "", "three");
	CHECK_INT(rmdir(path), 0);
	audit_record(a, AUDIT_ADMIN, "bob", "", "four"); /* a later one was */
	CHECK(!audit_close(a));
}
