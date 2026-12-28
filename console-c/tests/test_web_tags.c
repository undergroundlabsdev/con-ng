/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * web_tags and tags: Go's handler's answers (tests/fixtures/web/tags.txt), then the vectors
 * of console/internal/web/tags_test.go on this rig (six ports), con-uplink played by a
 * thread on a socket in the test's directory.
 */
#include "t.h"

#define TFIX_DIR "web"
#include "tfix.h"
#include "tweb.h"

#include "tapi.h"

#include <pthread.h>

static struct tapi r;
static struct resp p;

/* {"db":BASE64,"sig":""} in the state directory. */
static void store(const char *name, const char *doc)
{
	static const char abc[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
	size_t n = strlen(doc);
	struct buf b = {0};
	buf_adds(&b, "{\"db\":\"");
	for (size_t i = 0; i < n; i += 3) {
		unsigned v = (unsigned)(unsigned char)doc[i] << 16;
		if (i + 1 < n)
			v |= (unsigned)(unsigned char)doc[i + 1] << 8;
		if (i + 2 < n)
			v |= (unsigned char)doc[i + 2];
		char q[4] = {abc[v >> 18], abc[v >> 12 & 63], i + 1 < n ? abc[v >> 6 & 63] : '=',
			     i + 2 < n ? abc[v & 63] : '='};
		buf_add(&b, q, 4);
	}
	buf_adds(&b, "\",\"sig\":\"\"}");
	tapi_put_db(path_in(r.dir, name), b.p, b.len);
	buf_free(&b);
}

#define LIST "{\"version\":3,\"generation\":1,\"tag_list\":[" \
	"{\"id\":7,\"name\":\"firewall\",\"color\":\"#c0392b\",\"comment\":\"the edge\"}," \
	"{\"id\":9,\"name\":\"dmz\",\"color\":\"#F1C40F\",\"comment\":\"\"}," \
	"{\"id\":11,\"name\":\"<b>bold</b>\",\"color\":\"red;background:url(x)\",\"comment\":\"\"}]}"
#define UNIT "{\"version\":8,\"generation\":1,\"device\":\"dev-1\",\"motherships\":[],\"tags\":[],\"ports\":{}," \
	"\"port_tags\":{\"5\":[7,9,11,404,7],\"17\":[7],\"49\":[7],\"x\":[7],\"06\":[7]}}"

static void enrol(void)
{
	put(path_in(r.dir, "mothership.json"), "{}", 2, 0600);
}

static void store_both(void)
{
	store("mothership-db.json", UNIT);
	store("mothership-tags.json", LIST);
}

static bool has(const char *s)
{
	return strstr(tapi_body(&p), s) != NULL;
}

/* The tags member of port n in /api/ports ("" when it has none). */
static const char *on_port(int n)
{
	static char out[200];
	char want[24];
	tapi_tags(&r);
	tapi_ask(&r, "GET", "/api/ports", "admin", NULL, NULL, &p);
	snprintf(want, sizeof want, "{\"n\":%d,", n);
	const char *s = strstr(tapi_body(&p), want);
	const char *e = s != NULL ? strstr(s, "\"device\":") : NULL;
	const char *t = e != NULL ? strstr(e, "},\"tags\":") : NULL;
	const char *next = e != NULL ? strstr(e, "{\"n\":") : NULL;
	if (t == NULL || (next != NULL && t > next))
		return "";
	snprintf(out, sizeof out, "%.*s", (int)(strcspn(t + 9, "]") + 1), t + 9);
	return out;
}

TEST(as_go)
{
	REQUIRE(tapi_up(&r) == 0);
	r.ctx.uplink_socket = path_in(r.dir, "nobody.sock");
	int asks;
	tapi_replay(&r, "tags.txt", &asks);
	CHECK(asks > 100);
	tapi_down(&r);
}

/* Go's TestTagsNothingWhileNotEnrolled. */
TEST(nothing_while_not_enrolled)
{
	REQUIRE(tapi_up(&r) == 0);
	store_both();
	CHECK_STR(on_port(5), "");
	CHECK(hval(&p, "Tags-Version") == NULL);
	CHECK(!has("\"tags\""));
	tapi_ask(&r, "GET", "/port/5", "admin", NULL, NULL, &p);
	CHECK(!has("tagchip") && !has("firewall"));
	tapi_ask(&r, "GET", "/", "admin", NULL, NULL, &p);
	CHECK_INT(p.status, 200);
	CHECK(!has("data-tab=\"tags\""));
	tapi_down(&r);
}

/* Go's TestTagsShownWhileEnrolled. */
TEST(shown_while_enrolled)
{
	REQUIRE(tapi_up(&r) == 0);
	enrol();
	CHECK_STR(on_port(5), "[]");
	CHECK_STR(hval(&p, "Tags-Version"), "0");
	store_both();
	CHECK_STR(on_port(5), "[11,9,7]");
	CHECK_STR(hval(&p, "Tags-Version"), "1.3");
	CHECK_STR(on_port(1), "[]");
	CHECK_STR(on_port(6), "[]");
	tapi_ask(&r, "GET", "/port/5", "admin", NULL, NULL, &p);
	CHECK(has("class=\"tagchip\" style=\"background:#c0392b;color:#ffffff\" title=\"the edge\">firewall</span>"));
	CHECK(has(">&lt;b&gt;bold&lt;/b&gt;</span>"));
	CHECK(has("background:#f1c40f;color:#000000"));
	tapi_ask(&r, "GET", "/port/1", "admin", NULL, NULL, &p);
	CHECK_INT(p.status, 200);
	CHECK(!has("tagchip"));
	tapi_ask(&r, "GET", "/", "admin", NULL, NULL, &p);
	CHECK(has("data-tab=\"tags\""));
	store("mothership-db.json", "{\"port_tags\":{\"5\":[9]}}");
	CHECK_STR(on_port(5), "[9]");
	store("mothership-tags.json", "{\"version\":4,\"generation\":1,\"tag_list\":[{\"id\":9,\"name\":\"dmz-2\"}]}");
	CHECK_STR(on_port(5), "[9]");
	CHECK_STR(hval(&p, "Tags-Version"), "1.4");
	unlink(path_in(r.dir, "mothership-tags.json"));
	CHECK_STR(on_port(5), "[]");
	CHECK_STR(hval(&p, "Tags-Version"), "0");
	unlink(path_in(r.dir, "mothership.json"));
	CHECK_STR(on_port(5), "");
	tapi_down(&r);
}

/* Without waiting for the thread: the page polling gets them all the same. */
TEST(a_poll_later)
{
	REQUIRE(tapi_up(&r) == 0);
	enrol();
	store_both();
	int polls = 0;
	const char *v = "0";
	while (strcmp(v, "1.3") != 0 && polls++ < 200) {
		tapi_ask(&r, "GET", "/api/ports", "admin", NULL, NULL, &p);
		v = hval(&p, "Tags-Version");
		REQUIRE(v != NULL);
		CHECK(strcmp(v, "0") == 0 || strcmp(v, "1.3") == 0);
	}
	CHECK_STR(v, "1.3");
	tapi_down(&r);
}

/* Go's TestTagsDatabaseDamaged; and the unit's alone damaged keeps the list. */
TEST(damaged)
{
	REQUIRE(tapi_up(&r) == 0);
	enrol();
	size_t big = TAGS_FILE_MAX + 1;
	char *blank = malloc(big);
	memset(blank, ' ', big);
	const struct {
		const char *s;
		size_t n;
	} bad[] = {{"not json", 8}, {"{\"db\":\"bm90IGpzb24=\",\"sig\":\"\"}", 31}, {blank, big}};
	static const char *const files[] = {"mothership-db.json", "mothership-tags.json"};
	for (int f = 0; f < 2; f++)
		for (int i = 0; i < 3; i++) {
			store_both();
			CHECK_STR(on_port(5), "[11,9,7]");
			tapi_put_db(path_in(r.dir, files[f]), bad[i].s, bad[i].n);
			CHECK_STR(on_port(5), "[]");
			CHECK_STR(hval(&p, "Tags-Version"), f == 0 ? "1.3" : "0");
		}
	free(blank);
	static const char *const units[] = {"{\"port_tags\":{\"5\":7}}", "{\"port_tags\":{\"5\":[70000]}}",
					    "{\"port_tags\":[]}", "{\"port_tags\":{\"5\":[7]}", "{\"port_tags\":{\"5\":[7]},}"};
	for (int i = 0; i < 5; i++) {
		store_both();
		CHECK_STR(on_port(5), "[11,9,7]");
		store("mothership-db.json", units[i]);
		CHECK_STR(on_port(5), "[]");
	}
	store("mothership-db.json", "{\"x\":[[{\"a\":{}}],{}],\"Port_Tags\":{\"5\":[null,9],\"1\":null}}");
	CHECK_STR(on_port(5), "[9]");
	tapi_down(&r);
}

/* ---- con-uplink ---- */

struct uplink {
	int fd;
	pthread_t t;
	pthread_mutex_t mu;
	const char *answer; /* "" closes without one */
	struct buf lines;
	bool leave; /* the unit leaves before the answer */
	bool mute;  /* no answer until the other end closes */
};

static void *uplink_run(void *arg)
{
	struct uplink *u = arg;
	for (;;) {
		int c = accept(u->fd, NULL, NULL);
		if (c < 0)
			return NULL;
		char b[8192];
		size_t n = 0;
		ssize_t k;
		while (n < sizeof b && (n == 0 || b[n - 1] != '\n') && (k = read(c, b + n, sizeof b - n)) > 0)
			n += (size_t)k;
		pthread_mutex_lock(&u->mu);
		buf_add(&u->lines, b, n);
		const char *a = u->answer;
		bool mute = u->mute;
		if (u->leave)
			unlink(path_in(r.dir, "mothership.json"));
		pthread_mutex_unlock(&u->mu);
		if (mute)
			(void)!read(c, b, 1);
		else
			(void)!send(c, a, strlen(a), MSG_NOSIGNAL);
		close(c);
	}
}

static void uplink_up(struct uplink *u, const char *answer)
{
	static char path[2300];
	char err[300];
	memset(u, 0, sizeof *u);
	pthread_mutex_init(&u->mu, NULL);
	u->answer = answer;
	snprintf(path, sizeof path, "%s/up.sock", r.dir);
	u->fd = socket(AF_UNIX, SOCK_STREAM, 0);
	struct sockaddr_un sa = {.sun_family = AF_UNIX};
	snprintf(sa.sun_path, sizeof sa.sun_path, "%.107s", path);
	CHECK(bind(u->fd, (struct sockaddr *)&sa, sizeof sa) == 0 && listen(u->fd, 8) == 0);
	(void)err;
	r.ctx.uplink_socket = path;
	CHECK(pthread_create(&u->t, NULL, uplink_run, u) == 0);
}

static void uplink_down(struct uplink *u)
{
	shutdown(u->fd, SHUT_RDWR);
	pthread_join(u->t, NULL);
	close(u->fd);
	buf_free(&u->lines);
}

static void say(struct uplink *u, const char *answer)
{
	pthread_mutex_lock(&u->mu);
	u->answer = answer;
	pthread_mutex_unlock(&u->mu);
}

static void change(const char *body)
{
	tapi_tags(&r);
	tapi_ask(&r, "POST", "/api/ports/5/tags", "admin", "ok", body, &p);
}

/* Go's TestSetPortTagsThroughTheUplink. */
TEST(set_through_the_uplink)
{
	REQUIRE(tapi_up(&r) == 0);
	enrol();
	store_both();
	struct uplink u;
	uplink_up(&u, "{\"ok\":true}\n");
	change("{\"tags\":[9,7]}");
	CHECK_INT(p.status, 200);
	CHECK_STR(tapi_body(&p), "{\"message\":\"mothership took the change: the port's tags change when the unit "
				 "receives its new database, within seconds\"}\n");
	CHECK_STR(buf_str(&u.lines), "{\"op\":\"set-port-tags\",\"port\":5,\"tags\":[9,7],\"user\":\"admin\"}\n");
	char *a = tapi_audit_text(&r);
	CHECK(strstr(a, "admin 203.0.113.5 port 5 tags set through mothership: dmz, firewall\n") != NULL ||
	      strstr(a, "port 5 tags set through mothership: dmz, firewall\n") != NULL);
	free(a);
	CHECK_STR(on_port(5), "[11,9,7]");
	buf_free(&u.lines);
	change("{\"tags\":[]}");
	CHECK_INT(p.status, 200);
	CHECK_STR(buf_str(&u.lines), "{\"op\":\"set-port-tags\",\"port\":5,\"tags\":[],\"user\":\"admin\"}\n");
	say(&u, "{\"ok\":false,\"error\":\"A port carries at most 8 tags (9 were given).\"}\n");
	change("{\"tags\":[1,2,3,4,5,6,7,8,9]}");
	CHECK_INT(p.status, 400);
	CHECK_STR(tapi_body(&p), "{\"error\":\"A port carries at most 8 tags (9 were given).\"}\n");
	say(&u, "{\"ok\":false}\n");
	change("{\"tags\":[7]}");
	CHECK_INT(p.status, 400);
	CHECK_STR(tapi_body(&p), "{\"error\":\"mothership did not take the change\"}\n");
	static const char *const none[] = {"{\"ok\":false,\"error\":\"mothership cannot be reached\"}\n", "",
					   "{\"ok\":true}", "nonsense\n", "{\"ok\":1}\n", "\n"};
	for (int i = 0; i < 6; i++) {
		say(&u, none[i]);
		change("{\"tags\":[7]}");
		CHECK_INT(p.status, 503);
		CHECK_STR(tapi_body(&p), "{\"error\":\"mothership cannot be reached\"}\n");
	}
	a = tapi_audit_text(&r);
	int n = 0;
	for (const char *s = a; (s = strstr(s, "tags set through mothership")) != NULL; s++)
		n++;
	CHECK_INT(n, 2);
	CHECK(strstr(a, "port 5 tags set through mothership: none\n") != NULL);
	free(a);
	uplink_down(&u);
	tapi_down(&r);
}

/* Go's TestSetPortTagsUnitLeavesMeanwhile. */
/* A tag named again and again: once to mothership, once in the record. */
TEST(repeats_left_out)
{
	REQUIRE(tapi_up(&r) == 0);
	enrol();
	store_both();
	struct uplink u;
	uplink_up(&u, "{\"ok\":true}\n");
	struct buf body = {0};
	buf_adds(&body, "{\"tags\":[9");
	for (int i = 0; i < 480; i++)
		buf_adds(&body, i % 2 ? ",9" : ",7");
	buf_adds(&body, "]}");
	change(buf_str(&body));
	buf_free(&body);
	CHECK_INT(p.status, 200);
	CHECK_STR(buf_str(&u.lines), "{\"op\":\"set-port-tags\",\"port\":5,\"tags\":[9,7],\"user\":\"admin\"}\n");
	char *a = tapi_audit_text(&r);
	CHECK(strstr(a, "port 5 tags set through mothership: dmz, firewall\n") != NULL);
	free(a);
	uplink_down(&u);
	tapi_down(&r);
}

TEST(leaves_meanwhile)
{
	REQUIRE(tapi_up(&r) == 0);
	enrol();
	store_both();
	struct uplink u;
	uplink_up(&u, "{\"ok\":true}\n");
	u.leave = true;
	change("{\"tags\":[9,7]}");
	CHECK_INT(p.status, 200);
	char *a = tapi_audit_text(&r);
	CHECK(strstr(a, "port 5 tags set through mothership: #9, #7\n") != NULL);
	free(a);
	uplink_down(&u);
	tapi_down(&r);
}

/* Go's TestSetPortTagsBusy; and the service stopping with a change on its way. */
TEST(one_at_a_time)
{
	REQUIRE(tapi_up(&r) == 0);
	enrol();
	struct uplink u;
	uplink_up(&u, "");
	u.mute = true;
	struct buf req = {0};
	buf_addf(&req, "POST /api/ports/5/tags HTTP/1.1\r\nHost: " TAPI_HOST "\r\nCookie: " WEB_COOKIE "=%s\r\n"
		 TAPI_ORIGIN "Content-Length: 12\r\n\r\n{\"tags\":[7]}", tapi_login(&r, "admin"));
	struct cli c;
	cli_open(&r.w, &c);
	cli_send(&c, req.p, req.len);
	CLI_UNTIL(&r.w, &c, r.ctx.tag_ask != NULL);
	CHECK(r.ctx.tag_ask != NULL);
	CHECK_INT(webd_held(&r.ctx, WEB_HOLD_JOB), 1); /* counted with all that wait */
	change("{\"tags\":[9]}");
	CHECK_INT(p.status, 503);
	CHECK_STR(tapi_body(&p), "{\"error\":\"busy: another tag change is on its way to mothership; try again in a moment\"}\n");
	tapi_down(&r);
	CHECK(r.ctx.tag_ask == NULL);
	cli_close(&c);
	buf_free(&req);
	uplink_down(&u);
}

static void list_of(struct buf *b, int n, int len)
{
	buf_adds(b, "{\"version\":3,\"generation\":1,\"tag_list\":[");
	for (int i = 1; i <= n; i++) {
		buf_addf(b, "%s{\"id\":%d,\"name\":\"%04d\",\"color\":\"#c0392b\",\"comment\":\"", i > 1 ? "," : "", i, i);
		for (int k = 0; k < len; k++)
			buf_adds(b, "&");
		buf_adds(b, "\"}");
	}
	buf_adds(b, "]}");
}

/* con-uplink's files are a stranger's: no link is followed, no file with another name read,
 * no pipe waited for; and what they can cost is bounded. */
TEST(con_uplinks_files_are_not_trusted)
{
	REQUIRE(tapi_up(&r) == 0);
	enrol();
	store_both();
	store("secret.json", LIST);
	char list[2300], secret[2300];
	snprintf(list, sizeof list, "%s/mothership-tags.json", r.dir);
	snprintf(secret, sizeof secret, "%s/secret.json", r.dir);
	for (int i = 0; i < 3; i++) {
		store("mothership-tags.json", LIST);
		CHECK_STR(on_port(5), "[11,9,7]");
		unlink(list);
		CHECK_INT(i == 0 ? symlink(secret, list) : i == 1 ? link(secret, list) : mkfifo(list, 0600), 0);
		CHECK_STR(on_port(5), "[]");
		unlink(list);
	}
	struct buf b = {0};
	list_of(&b, 1025, 1); /* more tags than a mothership has */
	store("mothership-tags.json", buf_str(&b));
	buf_free(&b);
	CHECK_STR(on_port(5), "[]");
	CHECK_STR(hval(&p, "Tags-Version"), "0");
	tapi_down(&r);
}

/* Enrolled is the service's own record, not con-uplink's mothership.json; and not while the
 * unit is leaving. */
TEST(enrolled_by_the_services_record)
{
	REQUIRE(tapi_up(&r) == 0);
	char on[2300], mark[2300];
	snprintf(on, sizeof on, "%s/mothership-joined", r.dir);
	snprintf(mark, sizeof mark, "%s/leaving", r.dir);
	tags_free(r.ctx.tags);
	r.ctx.tags = tags_new(r.dir, on, mark);
	store_both();
	enrol();
	CHECK_STR(on_port(5), "");
	put(on, "joined\n", 7, 0600);
	CHECK_STR(on_port(5), "[11,9,7]");
	put(mark, "", 0, 0600);
	CHECK_STR(on_port(5), "");
	change("{\"tags\":[9]}");
	CHECK_INT(p.status, 404);
	tapi_down(&r);
}

/* What listens at con-uplink's path is of another account than con-uplink's (a link to another
 * service's socket, say): told nothing. */
TEST(only_con_uplink_is_asked)
{
	REQUIRE(tapi_up(&r) == 0);
	enrol();
	store_both();
	struct uplink u;
	uplink_up(&u, "{\"ok\":true}\n");
	r.ctx.uplink_other = true;
	r.ctx.uplink_uid = geteuid() + 1;
	change("{\"tags\":[9]}");
	CHECK_INT(p.status, 503);
	pthread_mutex_lock(&u.mu); /* its thread sees the connection end */
	CHECK(u.lines.len == 0);
	pthread_mutex_unlock(&u.mu);
	r.ctx.uplink_uid = geteuid();
	change("{\"tags\":[9]}");
	CHECK_INT(p.status, 200);
	uplink_down(&u);
	tapi_down(&r);
}

/* Go's TestTagsAtTheLimitsSmallPorts, at this make's limit; and one large table on its way out at a time. */
TEST(at_the_limits)
{
	REQUIRE(tapi_up(&r) == 0);
	enrol();
	struct buf b = {0};
	/* 1024 tags of 110 bytes, as ordinary ones are: they fit in the file's limit. (Each "&"
	 * is six bytes in the answer.) */
	list_of(&b, 1024, 40);
	store("mothership-tags.json", buf_str(&b));
	buf_free(&b);
	buf_adds(&b, "{\"port_tags\":{");
	for (int n = 1; n <= 48; n++)
		buf_addf(&b, "%s\"%d\":[1009,1010,1011,1012,1013,1014,1015,1016]", n > 1 ? "," : "", n);
	buf_adds(&b, "}}");
	store("mothership-db.json", buf_str(&b));
	buf_free(&b);
	CHECK_STR(on_port(6), "[1009,1010,1011,1012,1013,1014,1015,1016]");
	CHECK(p.body_len < 6 * 1024);
	/* a reader that stops: the next is told to come again, and gets it once that has gone */
	buf_addf(&b, "GET /api/tags HTTP/1.1\r\nHost: h\r\nCookie: " WEB_COOKIE "=%s\r\n\r\n", tapi_login(&r, "admin"));
	struct cli c, d;
	cli_open(&r.w, &c);
	cli_send(&c, b.p, b.len);
	for (int i = 0; i < 20; i++)
		loop_once(r.l, 2);
	tapi_ask(&r, "GET", "/api/tags", "admin", NULL, NULL, &p);
	CHECK_INT(p.status, 429);
	CLI_UNTIL(&r.w, &c, c.eof);
	CHECK(c.got.len > 1024 * 6 * 40);
	CHECK(c.got.len > 20 && strcmp(buf_str(&c.got) + c.got.len - 20, "}],\"version\":\"1.3\"}\n") == 0);
	cli_close(&c);
	cli_open(&r.w, &d);
	cli_send(&d, b.p, b.len);
	CLI_UNTIL(&r.w, &d, d.eof);
	CHECK(strncmp(buf_str(&d.got), "HTTP/1.1 200", 12) == 0);
	cli_close(&d);
	buf_free(&b);
	tapi_down(&r);
}
