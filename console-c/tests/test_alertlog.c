/* SPDX-License-Identifier: GPL-2.0-only */
/* alertlog: how many alerts reach the activity log, that none goes unsaid, and the most bytes
 * an hour. */
#include "t.h"

#include <pthread.h>
#include <sys/stat.h>

#include "alertlog.h"
#include "alerts.h"
#include "loop.h"
#include "safefile.h"
#include "saver.h"

static int64_t ms;
static struct audit *au;
static struct alertlog *g;
static char path[2100];

static int64_t clk(void *arg)
{
	(void)arg;
	return ms;
}

static time_t wall(void *arg)
{
	(void)arg;
	return 1796289300 + (time_t)(ms / 1000);
}

static int up(size_t cap)
{
	const char *d = t_tmpdir();
	if (d == NULL)
		return -1;
	snprintf(path, sizeof path, "%s/audit.log", d);
	ms = 5000;
	au = audit_open(path, cap);
	audit_set_clock(au, wall, NULL);
	g = alertlog_new(au, 48, clk, NULL);
	return g != NULL ? 0 : -1;
}

/* The log, without its lines' "DATE TIME - - ". */
static const char *logged(void)
{
	static struct buf b, out;
	buf_free(&b);
	buf_free(&out);
	audit_tail(path, 100000, NULL, &b);
	for (const char *s = buf_str(&b); s != NULL && *s != '\0';) {
		const char *e = strchr(s, '\n');
		if (CHECK(e != NULL && e - s > 24 && memcmp(s + 19, " - - ", 5) == 0))
			buf_add(&out, s + 24, (size_t)(e + 1 - s - 24));
		s = e + 1;
	}
	return out.len > 0 ? buf_str(&out) : "";
}

static void down(void)
{
	alertlog_free(g);
	audit_close(au);
}

/* The notes stand before the text, which is the device's. */
#define PORT_FULL "[more from this port within the hour: only counted] "
#define UNIT_FULL "[more from any port recorded in this hour: only counted] "

TEST(a_ports_first)
{
	REQUIRE(up(AUDIT_CAP) == 0);
	for (int i = 1; i <= 10; i++) {
		char t[32];
		snprintf(t, sizeof t, "the device sent: %d", i);
		alertlog_alert(g, 3, "core", t);
	}
	alertlog_alert(g, 4, "port 4", "port error: EOF");
	alertlog_count(g, 40); /* the queue was full */
	const char *first = "ALERT port 3 (core): the device sent: 1\n"
			    "ALERT port 3 (core): the device sent: 2\n"
			    "ALERT port 3 (core): " PORT_FULL "the device sent: 3\n"
			    "ALERT port 4 (port 4): port error: EOF\n";
	CHECK_STR(logged(), first);
	ms += ALERTLOG_HOUR_MS - 1;
	alertlog_tick(g);
	CHECK_STR(logged(), first);
	ms += 1;
	alertlog_tick(g);
	alertlog_tick(g);
	char want[1000];
	snprintf(want, sizeof want, "%s%s", first,
		 "ALERT not recorded one by one in the last 60 min: 7 from port 3, 1 from port 40\n");
	CHECK_STR(logged(), want);
	/* the next hour begins with its first alert, long after or not */
	ms += 5 * ALERTLOG_HOUR_MS;
	alertlog_tick(g);
	CHECK_STR(logged(), want);
	alertlog_alert(g, 3, "core", "again");
	size_t n = strlen(want);
	snprintf(want + n, sizeof want - n, "ALERT port 3 (core): again\n");
	CHECK_STR(logged(), want);
	down();
	CHECK_STR(logged(), want); /* nothing counted: nothing said at the stop */
}

/* The defined systems' beside the ports', by their names. */
TEST(systems)
{
	REQUIRE(up(AUDIT_CAP) == 0);
	for (int i = 0; i < 5; i++)
		alertlog_alert(g, 101, "core-sw", "the device sent: x");
	alertlog_alert(g, 48, "port 48", "y");
	alertlog_count(g, 116);
	alertlog_count(g, 117);
	alertlog_count(g, 216);
	alertlog_count(g, 100);
	alertlog_alert(g, 49, "z", "z");
	ms += ALERTLOG_HOUR_MS;
	alertlog_tick(g);
	CHECK_STR(logged(), "ALERT NET-A (core-sw): the device sent: x\n"
			    "ALERT NET-A (core-sw): the device sent: x\n"
			    "ALERT NET-A (core-sw): " PORT_FULL "the device sent: x\n"
			    "ALERT port 48 (port 48): y\n"
			    "ALERT not recorded one by one in the last 60 min: 2 from NET-A, 1 from NET-P, 1 from USB-16\n");
	down();
}

/* The hour over and no tick yet: the next alert closes it first. */
TEST(an_alert_ends_the_hour)
{
	REQUIRE(up(AUDIT_CAP) == 0);
	for (int i = 0; i < 5; i++)
		alertlog_alert(g, 1, "a", "x");
	ms += ALERTLOG_HOUR_MS;
	alertlog_alert(g, 1, "a", "y");
	CHECK_STR(logged(), "ALERT port 1 (a): x\nALERT port 1 (a): x\nALERT port 1 (a): " PORT_FULL "x\n"
			    "ALERT not recorded one by one in the last 60 min: 2 from port 1\n"
			    "ALERT port 1 (a): y\n");
	down();
}

static int lines_of(const char *s, const char *what)
{
	int n = 0;
	for (const char *e = s; (e = strstr(e, what)) != NULL; e++)
		n++;
	return n;
}

/* The unit's limit holds back a port's second and third, never its first: in an outage every
 * port is named. */
TEST(the_unit)
{
	REQUIRE(up(AUDIT_CAP) == 0);
	for (int p = 1; p <= 48; p++)
		for (int k = 0; k < 3; k++)
			alertlog_alert(g, p, "l", "x");
	const char *s = logged();
	CHECK_INT(lines_of(s, "\n"), ALERTLOG_LINES);
	for (int p = 1; p <= 48; p++) {
		char t[40];
		snprintf(t, sizeof t, "ALERT port %d (l): ", p);
		CHECK_INT(lines_of(s, t), p <= 8 ? 3 : 1);
	}
	CHECK_INT(lines_of(s, UNIT_FULL), 1);
	CHECK(strstr(s, "ALERT port 8 (l): " UNIT_FULL "x\n") != NULL);
	CHECK_INT(lines_of(s, PORT_FULL), 7 + 40);
	CHECK(strstr(s, "ALERT port 48 (l): " PORT_FULL "x\n") != NULL);
	/* the stop, after 12 minutes: every alert is a line or in the numbers */
	ms += 12 * 60000 - 1;
	alertlog_free(g);
	g = NULL;
	s = strstr(logged(), "ALERT not recorded one by one in the last 12 min: 2 from port 9, 2 from port 10, ");
	REQUIRE(s != NULL);
	int sum = 0, n, p;
	for (const char *e = strchr(s, ':') + 1; sscanf(e, " %d from port %d", &n, &p) == 2; e++) {
		sum += n;
		if ((e = strchr(e, ',')) == NULL)
			break;
	}
	CHECK_INT(sum, 3 * 48 - ALERTLOG_LINES);
	down();
}

/* The limit reached by ports with one line each: they get no second, the others their first. */
TEST(the_unit_one_each)
{
	REQUIRE(up(AUDIT_CAP) == 0);
	for (int k = 0; k < 3; k++)
		for (int p = 1; p <= 48; p++)
			alertlog_alert(g, p, "l", "x");
	const char *s = logged();
	CHECK_INT(lines_of(s, "\n"), 48);
	CHECK(strstr(s, "ALERT port 24 (l): " UNIT_FULL "x\n") != NULL);
	CHECK_INT(lines_of(s, PORT_FULL), 24);
	down();
	CHECK(strstr(logged(), " min: 2 from port 1, ") != NULL);
}

/* 48 ports that alert without a pause for ten hours, each port as often as alerts lets it (16
 * texts a minute), with the longest label and a line of bytes that are no UTF-8 (three bytes
 * each in the log). */
TEST(worst_hour)
{
	REQUIRE(up((size_t)64 << 20) == 0);
	char label[48], text[17 + ALERTS_QUOTE + 4] = "the device sent: ";
	for (int hostile = 0; hostile < 2; hostile++) {
		memset(label, 'L', 47);
		label[47] = '\0';
		memset(text + 17, hostile ? 0xff : 'x', ALERTS_QUOTE);
		memcpy(text + 17 + ALERTS_QUOTE, "...", 4);
		struct stat was = {0}, st;
		(void)stat(path, &was);
		for (int m = 0; m < 600; m++, ms += 60000) {
			for (int p = 48; p >= 1; p--) /* port by port: the most lines */
				for (int k = 0; k < 16; k++)
					alertlog_alert(g, p, label, text);
			alertlog_tick(g);
		}
		REQUIRE(stat(path, &st) == 0);
		long hour = (long)(st.st_size - was.st_size) / 10;
		printf("     %s: %ld bytes an hour; %d KiB hold %.1f hours\n", hostile ? "no UTF-8" : "plain text", hour,
		       (int)(AUDIT_CAP >> 10), (double)AUDIT_CAP / (double)hour);
		CHECK(hour <= (hostile ? 50000 : 25000));
	}
	down();
}

/* ---- a flash that stands still ---- */

static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
static bool stopped, at_it;

static void step(void *arg, const char *what, const char *p)
{
	(void)arg;
	(void)p;
	if (strcmp(what, "audit") != 0)
		return;
	pthread_mutex_lock(&mu);
	at_it = true;
	pthread_cond_broadcast(&cv);
	while (stopped)
		pthread_cond_wait(&cv, &mu);
	pthread_mutex_unlock(&mu);
}

static struct loop *l;
static struct saver *sv;

/* From now on the lines wait: the flash stands still in the write of the first. */
static int stall(void)
{
	l = loop_new(NULL);
	sv = saver_new(l);
	if (sv == NULL)
		return -1;
	safefile_set_step(step, NULL);
	audit_set_saver(au, sv);
	pthread_mutex_lock(&mu);
	stopped = true;
	at_it = false;
	pthread_mutex_unlock(&mu);
	audit_record(au, AUDIT_ADMIN, "-", "", "first");
	pthread_mutex_lock(&mu);
	while (!at_it)
		pthread_cond_wait(&cv, &mu);
	pthread_mutex_unlock(&mu);
	return 0;
}

static void flash_works(void)
{
	pthread_mutex_lock(&mu);
	stopped = false;
	pthread_cond_broadcast(&cv);
	pthread_mutex_unlock(&mu);
}

/* The service's stop, in its order (service.c): the log without the saver, then the count. */
static void stop(void)
{
	audit_set_saver(au, NULL);
	alertlog_free(g);
	g = NULL;
	safefile_set_step(NULL, NULL);
}

/* What the numbers say in all. */
static int counted(const char *s)
{
	int sum = 0, n, p;
	while ((s = strstr(s, "ALERT not recorded one by one")) != NULL) {
		s = strstr(s, " min: ") + 5;
		while (sscanf(s, " %d from port %d", &n, &p) == 2) {
			sum += n;
			s += strcspn(s, ",\n");
			if (*s++ != ',')
				break;
		}
	}
	return sum;
}

/* 48 ports, three alerts each of the longest lines: those that do not fit are counted, a
 * login after them is kept, nothing is lost. Once the flash works, a port whose alerts did
 * not fit has its first one recorded. */
TEST(stall_keeps_logins)
{
	REQUIRE(up(AUDIT_CAP) == 0);
	REQUIRE(stall() == 0);
	char label[48], text[17 + ALERTS_QUOTE + 4] = "the device sent: ";
	memset(label, 'L', 47);
	label[47] = '\0';
	memset(text + 17, 0xff, ALERTS_QUOTE);
	memcpy(text + 17 + ALERTS_QUOTE, "...", 4);
	for (int p = 1; p <= 48; p++)
		for (int k = 0; k < 3; k++)
			alertlog_alert(g, p, label, text);
	for (int i = 0; i < 50; i++)
		audit_record(au, AUDIT_ADMIN, "-", "", "web login %d", i);
	flash_works();
	audit_sync(au);
	const char *s = logged();
	CHECK_INT(lines_of(s, "web login "), 50);
	CHECK_INT(lines_of(s, "were lost"), 0);
	int lines = lines_of(s, "ALERT port ");
	CHECK(lines > 20 && lines < ALERTLOG_LINES);
	CHECK(strstr(s, "ALERT port 48 (") == NULL);
	alertlog_alert(g, 48, "last", "after it");
	audit_sync(au);
	CHECK(strstr(logged(), "ALERT port 48 (last): ") != NULL);
	stop();
	CHECK_INT(counted(logged()), 48 * 3 - lines);
	down();
	saver_free(sv);
	loop_free(l);
}

static void *later(void *arg)
{
	(void)arg;
	usleep(100000);
	flash_works();
	return NULL;
}

/* The service stops while the log's room is full: the count is in the log. */
TEST(stop_when_full)
{
	REQUIRE(up(AUDIT_CAP) == 0);
	REQUIRE(stall() == 0);
	for (int k = 0; k < 9; k++)
		alertlog_alert(g, 7, "core", "x");
	int given = (int)(AUDIT_WAITING / 30);
	for (int i = 0; i < given; i++)
		audit_record(au, AUDIT_ADMIN, "-", "", "line %d", i);
	alertlog_alert(g, 8, "edge", "y"); /* no room at all */
	pthread_t th;
	REQUIRE(pthread_create(&th, NULL, later, NULL) == 0);
	stop();
	pthread_join(th, NULL);
	const char *s = logged();
	int lost = 0;
	const char *e = strstr(s, " activity lines were lost");
	REQUIRE(e != NULL);
	while (e > s && e[-1] != '\n')
		e--;
	lost = atoi(e);
	CHECK_INT(lines_of(s, "\nline ") + lost, given); /* the alerts are not among the lost */
	CHECK(strstr(e, "\nALERT not recorded one by one in the last 1 min: 6 from port 7, 1 from port 8\n") != NULL ||
	      strstr(e, "\nALERT not recorded one by one in the last 0 min: 6 from port 7, 1 from port 8\n") != NULL);
	down();
	saver_free(sv);
	loop_free(l);
}
