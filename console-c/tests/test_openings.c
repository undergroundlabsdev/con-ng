/* SPDX-License-Identifier: GPL-2.0-only */
/* test_openings: the systems' openings and the line to the two programs (Go's
 * internal/proxy/openings_test.go, the same cases and texts), against made-up programs in the test's own
 * loop: they take what they are told, and say what a test has them say. */
#include "t.h"

#include <stdbool.h>
#include <sys/socket.h>
#include <sys/un.h>

#include "openings.h"
#include "proxyctl.h"
#include "sysproc.h"
#include "unixsock.h"

#define SHA "abababababababababababababababababababababababababababababababababababababababababababababababab"
#define OTHER "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
#define CONNS 8

struct world;
struct conn {
	struct world *w;
	int fd;
	bool front;
	struct buf in;
};

struct world {
	struct loop *l;
	int64_t ahead; /* ms */
	struct openings *m;
	struct systems *s;
	char dir[600], mem[700];
	int ls[2];
	struct conn conn[CONNS];
	int nconns; /* ever */
	struct conn *front;
	struct buf opens, closes, tls, list, probes, record, alerts;
	int nopens, ncloses, ntls, nalerts;
	const char *refuse, *offer;
	bool mute, noclose, hold;
	char *held[8];
	int nheld;
	const char *gone_user, *gone_why;
	char stamp[40];
	bool taken;
	/* the last click's */
	int answers;
	enum open_how how;
	char text[400];
	bool left;
};

static const struct operson ann = {"ann", "s-ann", "h", 0}, bob = {"bob", "s-bob", "h", 0};

static int clock_now(void *arg, clockid_t id, struct timespec *ts)
{
	const struct world *w = arg;
	int rc = clock_gettime(id, ts);
	ts->tv_sec += w->ahead / 1000;
	return rc;
}

/* ---- the programs ---- */

static const char *str_of(const struct gj *o, const char *name)
{
	for (const struct gj *m = o->child; m != NULL; m = m->next)
		if (strcmp(m->key, name) == 0)
			return m->s != NULL ? m->s : "";
	return "";
}

static void front_says(struct world *w, const char *line)
{
	if (!CHECK(w->front != NULL))
		return;
	CHECK(send(w->front->fd, line, strlen(line), MSG_NOSIGNAL) == (ssize_t)strlen(line));
	CHECK(send(w->front->fd, "\n", 1, MSG_NOSIGNAL) == 1);
}

static void heard(struct conn *c, char *line)
{
	struct world *w = c->w;
	struct gj *o = NULL;
	char err[200], a[2000] = "";
	if (!CHECK_INT(gj_parse(line, strlen(line), &o, err, sizeof err), 0)) {
		fprintf(stderr, "  %s: %s\n", err, line);
		return;
	}
	const char *op = str_of(o, "op"), *req = str_of(o, "req"), *id = str_of(o, "id");
	/* what it said without its number */
	const char *rest = strncmp(line, "{\"req\":", 7) == 0 ? strchr(line, ',') + 1 : line + 1;
	if (strcmp(op, "systems") == 0) {
		CHECK(!c->front);
		buf_free(&w->list);
		w->list = (struct buf){0};
		buf_adds(&w->list, rest);
		snprintf(a, sizeof a, "{\"ok\":true,\"ssl3\":true,\"req\":%s}\n", req);
	} else if (strcmp(op, "probe") == 0) {
		buf_addf(&w->probes, "%s\n", rest);
		snprintf(a, sizeof a, "{\"req\":%s,%s\n", req, w->offer + 1);
	} else if (strcmp(op, "tls") == 0) {
		w->ntls++;
		buf_addf(&w->tls, "%s\n", rest);
		snprintf(a, sizeof a, "{\"tls\":true,\"req\":%s}\n", req);
	} else if (strcmp(op, "open") == 0) {
		char in[24];
		w->nopens++;
		buf_addf(&w->opens, "%s\n", rest);
		snprintf(in, sizeof in, "{\"n\":%s,", str_of(o, "n"));
		CHECK(strstr(buf_str(&w->list), in) != NULL); /* the dialler had been told of it */
		if (w->refuse != NULL)
			snprintf(a, sizeof a, "{\"error\":\"%s\",\"id\":%s,\"req\":%s}\n", w->refuse, id, req);
		else
			snprintf(a, sizeof a, "{\"ok\":%s,\"req\":%s}\n", id, req);
		if (w->hold && CHECK(w->nheld < 8))
			w->held[w->nheld++] = strdup(a);
		if (w->hold || w->mute)
			a[0] = '\0';
	} else if (strcmp(op, "close") == 0) {
		w->ncloses++;
		buf_addf(&w->closes, "%s ", id);
		if (!w->noclose)
			snprintf(a, sizeof a, "{\"closed\":%s,\"open\":0,\"all\":7,\"in\":100,\"out\":2000}\n", id);
	} else {
		CHECK_STR(op, "one of these");
	}
	if (a[0] != '\0') /* (an asker that was given up has gone) */
		CHECK(send(c->fd, a, strlen(a), MSG_NOSIGNAL) > 0 || strcmp(op, "probe") == 0);
	gj_free(o);
}

static void drop(struct conn *c)
{
	loop_del_fd(c->w->l, c->fd);
	close(c->fd);
	buf_free(&c->in);
	if (c->w->front == c)
		c->w->front = NULL;
	*c = (struct conn){.fd = -1};
}

static void on_said(struct loop *l, int fd, short ev, void *arg)
{
	struct conn *c = arg;
	(void)l;
	(void)ev;
	char *room = buf_room(&c->in, 8192), *nl;
	ssize_t k = recv(fd, room, 8192, MSG_DONTWAIT);
	if (k <= 0) {
		drop(c);
		return;
	}
	buf_commit(&c->in, (size_t)k);
	while (c->in.len > 0 && (nl = memchr(c->in.p, '\n', c->in.len)) != NULL) {
		size_t n = (size_t)(nl - c->in.p) + 1;
		*nl = '\0';
		heard(c, c->in.p);
		memmove(c->in.p, c->in.p + n, c->in.len - n + 1);
		c->in.len -= n;
	}
}

static void on_conn(struct loop *l, int fd, short ev, void *arg)
{
	struct world *w = arg;
	(void)ev;
	int s = accept(fd, NULL, NULL);
	struct conn *c = w->conn;
	while (c < w->conn + CONNS && c->w != NULL)
		c++;
	if (!CHECK(s >= 0 && c < w->conn + CONNS))
		return;
	*c = (struct conn){.w = w, .fd = s, .front = fd == w->ls[1]};
	w->nconns++;
	if (c->front)
		w->front = c;
	loop_add_fd(l, s, POLLIN, on_said, c);
}

static void programs_start(struct world *w)
{
	char path[700], err[300];
	for (int i = 0; i < 2; i++) {
		snprintf(path, sizeof path, "%s/%s", w->dir, i == 0 ? "dev.sock" : "front.sock");
		w->ls[i] = unixsock_listen(path, 0600, err, sizeof err);
		if (CHECK(w->ls[i] >= 0))
			loop_add_fd(w->l, w->ls[i], POLLIN, on_conn, w);
	}
}

static void programs_stop(struct world *w)
{
	char path[700];
	for (int i = 0; i < 2; i++) {
		if (w->ls[i] < 0)
			continue;
		snprintf(path, sizeof path, "%s/%s", w->dir, i == 0 ? "dev.sock" : "front.sock");
		loop_del_fd(w->l, w->ls[i]);
		unixsock_close(w->ls[i], path);
		w->ls[i] = -1;
	}
	for (int i = 0; i < CONNS; i++)
		if (w->conn[i].w != NULL)
			drop(&w->conn[i]);
}

static void release(struct world *w, int n)
{
	for (int i = 0; i < n && CHECK(w->nheld > 0); i++) {
		w->held[0][strlen(w->held[0]) - 1] = '\0';
		front_says(w, w->held[0]);
		free(w->held[0]);
		memmove(w->held, w->held + 1, (size_t)--w->nheld * sizeof w->held[0]);
	}
}

/* ---- the unit ---- */

static const char *holds(void *arg, const struct operson *who, int n)
{
	const struct world *w = arg;
	(void)n;
	return w->gone_user != NULL && strcmp(who->user, w->gone_user) == 0 ? w->gone_why : NULL;
}

static void tls_stamp(void *arg, char *out, size_t len)
{
	snprintf(out, len, "%s", ((struct world *)arg)->stamp);
}

static int tls_members(void *arg, struct buf *b, char *err, size_t errlen)
{
	const struct world *w = arg;
	CHECK(b->secret);
	if (strcmp(w->stamp, "bad") == 0) {
		snprintf(err, errlen, "no key");
		return -1;
	}
	buf_addf(b, "\"cert\":\"C\",\"key\":\"K\",\"groups\":\"P-384\",\"aes128\":%s,\"tls12\":false", w->stamp[0] == 'a' ? "true" : "false");
	return 0;
}

static void on_audit(void *arg, const char *by, const char *from, const char *text, int n)
{
	CHECK(n >= 103);
	buf_addf(&((struct world *)arg)->record, "%s|%s|%s\n", by, from, text);
}

static void on_alert(void *arg, int n, const char *text)
{
	struct world *w = arg;
	w->nalerts++;
	buf_addf(&w->alerts, "%d: %s\n", n, text);
}

static void store_audit(void *arg, const char *by, const char *text, const struct sysmark *m)
{
	(void)arg, (void)by, (void)text, (void)m;
}

static void on_taken(void *arg, int n, int port, char who[SYSTEMS_WHO_LEN])
{
	(void)n, (void)port;
	if (((struct world *)arg)->taken)
		snprintf(who, SYSTEMS_WHO_LEN, "port 5");
}

static bool accept_cert(struct world *w, int n, const char *sha)
{
	const struct sysdef *d = systems_def(w->s, n);
	const struct sysplace at = {d->protocol, d->host, d->tcp_port};
	struct syscert c = {.sha384 = (char *)(uintptr_t)sha, .tls = "1.2", .at = "2026-12-24", .until = "", .via = ""};
	char err[300] = "";
	struct syschange *ch = systems_accept_cert_begin(w->s, n, &at, sha != NULL ? &c : NULL, "root", err, sizeof err);
	int rc = ch != NULL ? systems_change_write(ch, err, sizeof err) : -1;
	if (ch != NULL)
		rc = systems_change_end(ch, rc, err, sizeof err);
	CHECK_STR(err, "");
	return CHECK_INT(rc, 0);
}

static void define(struct world *w, int n, const char *protocol)
{
	struct sysdef d;
	char err[300] = "", name[24];
	sysdef_init(&d);
	d.n = n;
	snprintf(name, sizeof name, "x%d", n);
	sysdef_text(&d.name, name);
	sysdef_text(&d.host, "192.0.2.50");
	sysdef_text(&d.protocol, protocol);
	sysdef_text(&d.present, strncmp(protocol, "web", 3) == 0 ? "both" : "");
	d.tcp_port = 443;
	d.ssh_port = 3000 + n;
	d.ssh_off = true;
	CHECK_INT(systems_set(w->s, &d, "root", err, sizeof err), 0);
	CHECK_STR(err, "");
	sysdef_free(&d);
	if (strstr(protocol, "tls") != NULL && n != 110)
		accept_cert(w, n, SHA);
}

static void free_mem(struct world *w, long kb)
{
	FILE *f = fopen(w->mem, "w");
	if (CHECK(f != NULL)) {
		fprintf(f, "MemTotal: 1 kB\nMemAvailable:   %ld kB\n", kb);
		fclose(f);
	}
}

static void turn(struct world *w, int n)
{
	for (int i = 0; i < n; i++)
		loop_once(w->l, 3);
}

static long start_ms = 1; /* how long the programs are waited for */
static struct buf said;	  /* the log's lines */

static void on_log(const char *line)
{
	buf_addf(&said, "%s\n", line);
}

static struct world *begin(int most, int most_systems)
{
	struct world *w = calloc(1, sizeof *w);
	char err[300];
	w->l = loop_new(&(struct loop_clock){clock_now, w});
	w->ls[0] = w->ls[1] = -1;
	snprintf(w->dir, sizeof w->dir, "%.500s", t_tmpdir());
	snprintf(w->mem, sizeof w->mem, "%s/meminfo", w->dir);
	snprintf(w->stamp, sizeof w->stamp, "a1");
	sysproc_meminfo = w->mem;
	free_mem(w, 20000);
	for (const char *const *f = (const char *const[]){SYSTEMS_FILE, SYSTEMS_KEYS_FILE, SYSTEMS_SECRETS_FILE, NULL}; *f != NULL; f++) {
		char p[700];
		snprintf(p, sizeof p, "%s/%s", w->dir, *f);
		unlink(p); /* another world's of the same test */
	}
	w->s = systems_open(&(struct systems_opts){.dir = w->dir, .l = w->l, .audit = store_audit}, err, sizeof err);
	systems_set_taken(w->s, on_taken, w);
	programs_start(w);
	w->m = openings_new(&(struct openings_opts){.l = w->l, .dir = w->dir, .systems = w->s, .arg = w, .holds = holds,
		.tls_stamp = tls_stamp, .tls = tls_members, .audit = on_audit, .alert = on_alert, .log = on_log, .start_ms = start_ms, .most = most, .most_systems = most_systems});
	define(w, 103, "web-oldtls");
	return w;
}

static void over(struct world *w)
{
	openings_free(w->m);
	programs_stop(w);
	systems_free(w->s);
	loop_free(w->l);
	struct buf *b[] = {&w->opens, &w->closes, &w->tls, &w->list, &w->probes, &w->record, &w->alerts};
	for (size_t i = 0; i < sizeof b / sizeof b[0]; i++)
		buf_free(b[i]);
	while (w->nheld > 0)
		free(w->held[--w->nheld]);
	free(w);
}

/* ---- clicks ---- */

static void answered(void *arg, enum open_how how, const char *text)
{
	struct world *w = arg;
	w->answers++;
	w->how = how;
	snprintf(w->text, sizeof w->text, "%s", text != NULL ? text : "");
}

static bool has_left(const void *arg)
{
	return ((const struct world *)arg)->left;
}

/* A click without waiting for its answer; "" if it is on its way. */
static const char *click(struct world *w, const struct operson *p, int n, const char *addr)
{
	w->text[0] = '\0';
	w->answers = 0;
	w->how = openings_open(w->m, p, n, addr, answered, has_left, w, w->text, sizeof w->text);
	CHECK_INT(w->answers, 0); /* never from inside the call */
	return w->text;
}

/* A click and its answer: "" for open. */
static const char *opens(struct world *w, const struct operson *p, int n, const char *addr)
{
	click(w, p, n, addr);
	if (w->how != OPEN_OK)
		return w->text;
	for (int i = 0; i < 1000 && w->answers == 0; i++)
		turn(w, 1);
	CHECK_INT(w->answers, 1);
	return w->text;
}

static const char *state(struct world *w, const struct operson *p, int n)
{
	static char out[4][2000];
	static int k;
	struct buf b = {0};
	k = (k + 1) % 4;
	openings_state(w->m, p, n, &b);
	snprintf(out[k], sizeof out[k], "%s", buf_str(&b));
	buf_free(&b);
	struct gj *o = NULL;
	char err[200];
	CHECK_INT(gj_parse(out[k], strlen(out[k]), &o, err, sizeof err), 0);
	gj_free(o);
	return out[k];
}

static bool is_open(struct world *w, const struct operson *p, int n)
{
	bool open = strstr(state(w, p, n), "{\"open\":true") != NULL;
	CHECK_INT(openings_mine(w->m, p, n), open);
	return open;
}

static int count(const char *s, const char *what)
{
	int n = 0;
	for (; (s = strstr(s, what)) != NULL; s++)
		n++;
	return n;
}

static const char *record(struct world *w)
{
	return buf_str(&w->record);
}

#define HAS(s, what) \
	do { \
		if (!CHECK(strstr(s, what) != NULL)) \
			fprintf(stderr, "  no \"%s\" in\n%s\n", what, s); \
	} while (0)

TEST(open_and_close)
{
	struct world *w = begin(0, 0);
	CHECK_STR(opens(w, &ann, 103, "::ffff:192.0.2.7"), "");
	CHECK_STR(buf_str(&w->list), "\"op\":\"systems\",\"list\":[{\"n\":103,\"host\":\"192.0.2.50\",\"port\":443,\"tls\":\"old\",\"ver\":\"1.2\",\"sha384\":\"" SHA "\"}]}");
	CHECK_STR(buf_str(&w->tls), "\"op\":\"tls\",\"cert\":\"C\",\"key\":\"K\",\"groups\":\"P-384\",\"aes128\":true,\"tls12\":false}\n");
	CHECK_STR(buf_str(&w->opens), "\"op\":\"open\",\"id\":1,\"n\":103,\"who\":1,\"port\":3103,\"addrs\":[\"192.0.2.7\"],\"for_s\":3600}\n");
	front_says(w, "{\"conn\":1,\"open\":2,\"all\":3,\"in\":10,\"out\":20}");
	turn(w, 5);
	w->ahead += 600000;
	HAS(state(w, &ann, 103), "{\"open\":true,\"port\":3103,\"web\":true,\"present\":\"both\",\"until_s\":");
	HAS(state(w, &ann, 103), "\"addresses\":[\"192.0.2.7\"],\"connections\":2,\"all\":3,\"in\":10,\"out\":20,\"refused\":[],\"failure\":\"\",\"failure_s\":0,\"others\":0}");
	CHECK_STR(state(w, &bob, 103), "{\"open\":false,\"port\":3103,\"web\":true,\"present\":\"both\",\"until_s\":0,\"addresses\":[],\"connections\":0,\"all\":0,\"in\":0,\"out\":0,\"refused\":[],\"failure\":\"\",\"failure_s\":0,\"others\":1}");
	/* longer: the same opening */
	CHECK_STR(opens(w, &ann, 103, "192.0.2.7"), "");
	CHECK_INT(count(buf_str(&w->opens), "\"id\":1,"), 2);
	CHECK_INT(count(buf_str(&w->opens), "\"for_s\":3600}"), 2);
	CHECK(!openings_close(w->m, &bob, 103, false));
	CHECK(openings_close(w->m, &ann, 103, false));
	CHECK(!is_open(w, &ann, 103));
	turn(w, 5);
	CHECK_STR(record(w), "ann|192.0.2.7|system NET-C opened for 192.0.2.7: TCP port 3103, 60 minutes\n"
			     "ann|192.0.2.7|system NET-C stays open for 60 minutes from now\n"
			     "-||system NET-C closed for ann: closed by ann; 7 connections, 100 bytes in, 2000 bytes out\n");
	HAS(state(w, &ann, 103), "\"failure\":\"closed by ann\"");
	over(w);
}

/* Each person's opening of each system counts, with a connection or without, from the front's answer to its end. */
TEST(count_of_openings)
{
	struct world *w = begin(0, 0);
	define(w, 104, "web-tcp");
	CHECK_INT(openings_count(NULL), 0);
	CHECK_INT(openings_count(w->m), 0);
	opens(w, &ann, 103, "192.0.2.7");
	CHECK_INT(openings_count(w->m), 1);
	opens(w, &ann, 103, "192.0.2.7"); /* longer */
	CHECK_INT(openings_count(w->m), 1);
	opens(w, &bob, 103, "192.0.2.8"); /* two people, one system */
	CHECK_INT(openings_count(w->m), 2);
	w->hold = true;
	click(w, &bob, 104, "192.0.2.8");
	turn(w, 8);
	CHECK_INT(openings_count(w->m), 2); /* not open yet */
	release(w, 1);
	turn(w, 8);
	CHECK_INT(openings_count(w->m), 3);
	w->noclose = true;
	CHECK(openings_close(w->m, &bob, 104, false));
	CHECK_INT(openings_count(w->m), 2); /* being closed */
	over(w);
}

static void e_time(struct world *w) { w->ahead += 3600000; }
static void e_front_time(struct world *w) { front_says(w, "{\"closed\":1,\"open\":0,\"all\":1,\"in\":1,\"out\":1}"); }
static void e_logout(struct world *w) { openings_session_ended(w->m, "s-ann", "logged out"); }
static void e_right(struct world *w) { w->gone_user = "ann", w->gone_why = "no right"; }
static void e_bob(struct world *w) { CHECK(openings_close(w->m, &bob, 103, true)); }
static void e_removed(struct world *w)
{
	char err[300];
	CHECK_INT(systems_remove(w->s, 103, "root", NULL, err, sizeof err), 0);
}
static void e_changed(struct world *w)
{
	struct sysdef d;
	char err[300];
	sysdef_copy(&d, systems_def(w->s, 103));
	sysdef_text(&d.host, "192.0.2.51");
	CHECK_INT(systems_set(w->s, &d, "root", err, sizeof err), 0);
	sysdef_free(&d);
	openings_changed(w->m, 103);
}
static void e_cert(struct world *w) { accept_cert(w, 103, NULL); }
static void e_other(struct world *w) { accept_cert(w, 103, OTHER); }
static void e_program(struct world *w) { programs_stop(w); }

TEST(ends)
{
	static const struct { const char *why; void (*fn)(struct world *w); } c[] = {
		{"the time is up", e_time}, {"the time is up", e_front_time}, {"logged out", e_logout}, {"no right", e_right},
		{"closed by bob", e_bob}, {"the system was removed", e_removed}, {"the system was changed", e_changed},
		{"the system was changed", e_cert}, {"the system was changed", e_other}, {"the connection program ended and is started again", e_program},
	};
	for (size_t i = 0; i < sizeof c / sizeof c[0]; i++) {
		struct world *w = begin(0, 0);
		char want[200];
		CHECK_STR(opens(w, &ann, 103, "192.0.2.7"), "");
		c[i].fn(w);
		for (int k = 0; k < 600 && strstr(record(w), "closed for") == NULL; k++)
			turn(w, 1);
		snprintf(want, sizeof want, "-||system NET-C closed for ann: %s;", c[i].why);
		HAS(record(w), want);
		CHECK_INT(count(record(w), "closed for"), 1);
		CHECK(!is_open(w, &ann, 103));
		HAS(state(w, &ann, 103), c[i].why);
		over(w);
	}
	/* the service stops */
	struct world *w = begin(0, 0);
	CHECK_STR(opens(w, &ann, 103, "192.0.2.7"), "");
	openings_free(w->m);
	w->m = NULL;
	HAS(record(w), "closed for ann: con-ng's service stops;");
	over(w);
}

/* A new name or time, another login's end: it goes on. */
TEST(goes_on)
{
	struct world *w = begin(0, 0);
	struct sysdef d;
	char err[300];
	opens(w, &ann, 103, "192.0.2.7");
	opens(w, &bob, 103, "192.0.2.8");
	sysdef_copy(&d, systems_def(w->s, 103));
	sysdef_text(&d.name, "y");
	sysdef_text(&d.present, "port");
	d.open_min = 30;
	CHECK_INT(systems_set(w->s, &d, "root", err, sizeof err), 0);
	sysdef_free(&d);
	openings_changed(w->m, 103);
	openings_session_ended(w->m, "s-bob", "logged out");
	w->ahead += 2000;
	turn(w, 20);
	CHECK(is_open(w, &ann, 103) && !is_open(w, &bob, 103));
	over(w);
}

TEST(addresses)
{
	struct world *w = begin(0, 0);
	char a[20];
	openings_seen(w->m, "s-ann", "192.0.2.8"); /* nothing is open */
	opens(w, &ann, 103, "192.0.2.7");
	openings_seen(w->m, "s-ann", "192.0.2.7");
	openings_seen(w->m, "s-bob", "192.0.2.8");
	openings_seen(w->m, "s-ann", "-");
	turn(w, 5);
	CHECK_INT(w->nopens, 1);
	for (int i = 11; i <= 14; i++) {
		snprintf(a, sizeof a, "192.0.2.%d", i);
		openings_seen(w->m, "s-ann", a);
		turn(w, 5);
	}
	CHECK_INT(w->nopens, 5);
	HAS(buf_str(&w->opens), "\"addrs\":[\"192.0.2.14\",\"192.0.2.13\",\"192.0.2.12\",\"192.0.2.11\"]");
	HAS(record(w), "ann|192.0.2.11|system NET-C is open for one more address, 192.0.2.11: the login's");
	HAS(record(w), "192.0.2.14: the login's");
	over(w);
}

static const char *allows(struct world *w, const struct operson *p, const char *addr)
{
	w->text[0] = '\0';
	w->answers = 0;
	w->how = openings_allow(w->m, p, 103, addr, answered, has_left, w, w->text, sizeof w->text);
	for (int i = 0; w->how == OPEN_OK && i < 1000 && w->answers == 0; i++)
		turn(w, 1);
	return w->text;
}

TEST(allow)
{
	struct world *w = begin(0, 0);
	static const char never[] = "no connection from this address was refused lately";
	CHECK_STR(allows(w, &ann, "2001:db8::7"), OPENINGS_NONE);
	CHECK_INT(w->how, OPEN_NOT);
	opens(w, &ann, 103, "192.0.2.7");
	CHECK_STR(allows(w, &ann, "2001:db8::7"), never);
	front_says(w, "{\"refused\":\"2001:db8::7\",\"n\":103}");
	turn(w, 5);
	HAS(state(w, &ann, 103), "\"refused\":[{\"address\":\"2001:db8::7\",\"ago_s\":0}]");
	HAS(state(w, &bob, 103), "\"refused\":[]");
	CHECK_STR(allows(w, &bob, "2001:db8::7"), OPENINGS_NONE);
	CHECK_STR(allows(w, &ann, "2001:DB8:0::7"), "");
	HAS(record(w), "ann|2001:db8::7|system NET-C is open for one more address, 2001:db8::7: allowed by ann");
	HAS(state(w, &ann, 103), "\"addresses\":[\"2001:db8::7\",\"192.0.2.7\"]");
	HAS(state(w, &ann, 103), "\"refused\":[]");
	front_says(w, "{\"refused\":\"192.0.2.9\",\"n\":103}");
	front_says(w, "{\"refused\":\"192.0.2.10\",\"n\":103}");
	front_says(w, "{\"refused\":\"no address\",\"n\":103}");
	front_says(w, "{\"refused\":\"192.0.2.10\",\"n\":3}");
	turn(w, 5);
	CHECK_INT(count(state(w, &ann, 103), "\"ago_s\""), 2);
	w->ahead += 121000;
	CHECK_STR(allows(w, &ann, "192.0.2.9"), never);
	front_says(w, "{\"refused\":\"192.0.2.11\",\"n\":103}");
	turn(w, 5);
	HAS(record(w), "-||system NET-C: a connection from 192.0.2.11 was refused, and 2 before it");
	CHECK_INT(count(record(w), "was refused"), 2);
	over(w);
}

TEST(another_certificate)
{
	struct world *w = begin(0, 0);
	opens(w, &ann, 103, "192.0.2.7");
	opens(w, &bob, 103, "192.0.2.8");
	front_says(w, "{\"failed\":1,\"code\":\"cert\",\"why\":\"another\",\"sha384\":\"" OTHER "\"}");
	turn(w, 8);
	CHECK(!is_open(w, &ann, 103) && !is_open(w, &bob, 103));
	CHECK_INT(w->ncloses, 2);
	CHECK_STR(opens(w, &ann, 103, "192.0.2.7"), OPENINGS_CHANGED);
	CHECK_STR(buf_str(&w->alerts), "103: the device shows another certificate: SHA-384 " OTHER "\n");
	CHECK_STR(openings_another(w->m, 103), OTHER);
	/* looked at again: still the other one; then the accepted one */
	openings_looked(w->m, 103, OTHER);
	CHECK_STR(openings_another(w->m, 103), OTHER);
	openings_looked(w->m, 103, SHA);
	CHECK_STR(opens(w, &ann, 103, "192.0.2.7"), "");
	/* or the other one is accepted */
	front_says(w, "{\"failed\":3,\"code\":\"cert\",\"why\":\"another\",\"sha384\":\"" OTHER "\"}");
	turn(w, 8);
	CHECK(!is_open(w, &ann, 103));
	accept_cert(w, 103, OTHER);
	openings_changed(w->m, 103);
	CHECK_STR(opens(w, &ann, 103, "192.0.2.7"), "");
	over(w);
}

/* Whatever is wrong with the certificate closes the system, once told for each change. */
TEST(certificate_unreadable)
{
	static const char *const bad[] = {"", "xy", "gggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggg", SHA};
	for (int i = 0; i < 4; i++) {
		struct world *w = begin(0, 0);
		char line[300];
		opens(w, &ann, 103, "192.0.2.7");
		opens(w, &bob, 103, "192.0.2.8");
		for (int id = 1; id <= 2; id++) {
			snprintf(line, sizeof line, "{\"failed\":%d,\"code\":\"cert\",\"why\":\"not readable\",\"sha384\":\"%s\"}", id, bad[i]);
			front_says(w, line);
		}
		turn(w, 8);
		CHECK(!is_open(w, &ann, 103) && !is_open(w, &bob, 103));
		CHECK_STR(opens(w, &ann, 103, "192.0.2.7"), OPENINGS_CHANGED);
		CHECK_STR(buf_str(&w->alerts), "103: the device shows another certificate, and con-ng cannot read it\n");
		CHECK_STR(openings_another(w->m, 103), "unreadable");
		openings_looked(w->m, 103, SHA);
		CHECK_STR(opens(w, &ann, 103, "192.0.2.7"), "");
		over(w);
	}
}

TEST(failures)
{
	struct world *w = begin(0, 0);
	opens(w, &ann, 103, "192.0.2.7");
	front_says(w, "{\"failed\":1,\"code\":\"busy\",\"why\":\"x\"}");
	turn(w, 5);
	HAS(state(w, &ann, 103), "\"failure\":\"all connections of NET-C are in use\"");
	front_says(w, "{\"failed\":1,\"code\":\"device\",\"why\":\"no route\"}");
	front_says(w, "{\"failed\":1,\"code\":\"device\",\"why\":\"refused\"}");
	turn(w, 5);
	HAS(state(w, &ann, 103), "\"failure\":\"NET-C does not answer: refused\"");
	CHECK(is_open(w, &ann, 103));
	CHECK_INT(count(record(w), "does not answer"), 1);
	front_says(w, "{\"failed\":1,\"code\":\"old\",\"why\":\"no common version\"}");
	turn(w, 5);
	HAS(state(w, &ann, 103), "\"failure\":\"NET-C: no common version\"");
	over(w);
}

TEST(refusals)
{
	struct world *w = begin(0, 0);
	define(w, 110, "tls"); /* no certificate accepted yet */
	CHECK(opens(w, &ann, 110, "192.0.2.7")[0] != '\0');
	CHECK_INT(w->how, OPEN_REFUSED);
	CHECK_STR(opens(w, &ann, 105, "192.0.2.7"), "this system has no port to open");
	/* the unit's limits: two systems, four openings */
	define(w, 104, "web-tcp");
	define(w, 105, "web-tcp");
	CHECK_STR(opens(w, &ann, 103, "192.0.2.7"), "");
	CHECK_STR(opens(w, &ann, 104, "192.0.2.7"), "");
	CHECK_STR(opens(w, &bob, 105, "192.0.2.7"), "too many are open: close one first");
	CHECK_INT(w->how, OPEN_FULL);
	CHECK_STR(opens(w, &bob, 103, "192.0.2.7"), "");
	CHECK_STR(opens(w, &bob, 104, "192.0.2.7"), "");
	CHECK_STR(opens(w, &(struct operson){"cat", "c", "h", 0}, 104, "192.0.2.7"), "too many are open: close one first");
	/* the front counts a person's connections over all that the person has open */
	CHECK_INT(count(buf_str(&w->opens), "\"who\":1,"), 2);
	CHECK_INT(count(buf_str(&w->opens), "\"who\":3,"), 2);
	over(w);

	w = begin(16, 8); /* four of a person's, over the logins */
	for (int n = 104; n <= 107; n++)
		define(w, n, "web-tcp");
	const struct operson again = {"ann", "other", "h", 0};
	for (int n = 103; n <= 106; n++)
		CHECK_STR(opens(w, n % 2 ? &ann : &again, n, "192.0.2.7"), "");
	CHECK_STR(opens(w, &again, 107, "192.0.2.7"), "too many are open: close one first");
	over(w);

	w = begin(0, 0);
	for (int i = 0; i < OPENINGS_CLICKS; i++)
		CHECK_STR(opens(w, &ann, 103, "192.0.2.7"), "");
	CHECK_STR(opens(w, &ann, 103, "192.0.2.7"), "too many clicks: wait a minute");
	CHECK_INT(w->how, OPEN_OFTEN);
	CHECK_STR(opens(w, &bob, 103, "192.0.2.7"), "");
	w->ahead += 60000;
	CHECK_STR(opens(w, &ann, 103, "192.0.2.7"), "");
	over(w);

	w = begin(0, 0);
	free_mem(w, OPENINGS_FREE_KB - 1);
	CHECK_STR(opens(w, &ann, 103, "192.0.2.7"), "the unit has too little memory for this now: try again later");
	CHECK_INT(w->how, OPEN_FULL);
	free_mem(w, OPENINGS_FREE_KB);
	w->refuse = "TCP port 3103 cannot be opened: Address in use";
	CHECK_STR(opens(w, &ann, 103, "192.0.2.7"), w->refuse);
	CHECK(!is_open(w, &ann, 103));
	CHECK_STR(record(w), "");
	w->refuse = NULL;
	w->taken = true;
	CHECK_STR(opens(w, &ann, 103, "192.0.2.7"), "TCP port 3103 is used by port 5");
	w->taken = false;
	programs_stop(w);
	CHECK_STR(opens(w, &ann, 103, "192.0.2.7"), PROXY_GONE);
	programs_start(w);
	CHECK_STR(opens(w, &ann, 103, "192.0.2.7"), "");
	over(w);
}

/* A front that says nothing: the click is refused after a while, and the late answer is nobody's. */
TEST(late_answers)
{
	struct world *w = begin(0, 0);
	define(w, 104, "web-tcp");
	opens(w, &ann, 103, "192.0.2.7");
	w->hold = true;
	click(w, &bob, 104, "192.0.2.8");
	turn(w, 8);
	CHECK_INT(w->nheld, 1);
	w->ahead += PROXY_ANSWER_MS + 1000;
	turn(w, 5);
	CHECK_STR(w->text, PROXY_SLOW);
	CHECK_STR(buf_str(&w->closes), "2 "); /* taken back at the front */
	w->refuse = "the port is in use";
	click(w, &bob, 104, "192.0.2.8");
	turn(w, 8);
	CHECK_INT(w->nheld, 2);
	release(w, 1); /* the first one's "ok" is not the second one's */
	turn(w, 5);
	CHECK_INT(w->answers, 0);
	release(w, 1);
	turn(w, 5);
	CHECK_STR(w->text, "the port is in use");
	CHECK(is_open(w, &ann, 103) && !is_open(w, &bob, 104));
	CHECK(strstr(record(w), "closed") == NULL);
	over(w);
}

/* A click for more time while the front ends the opening by its time: the front makes it anew, and nobody
 * here knows of it. However that click ends, the front is told to close it. */
TEST(more_time_too_late)
{
	for (int how = 0; how < 3; how++) {
		struct world *w = begin(0, 0);
		opens(w, &ann, 103, "192.0.2.7");
		w->hold = true;
		click(w, &ann, 103, "192.0.2.7");
		turn(w, 8);
		CHECK_INT(w->nheld, 1);
		front_says(w, "{\"closed\":1,\"open\":0,\"all\":1,\"in\":1,\"out\":1}");
		turn(w, 8);
		CHECK(!is_open(w, &ann, 103));
		if (how == 0)
			openings_forget(w->m, w); /* the browser has gone */
		else if (how == 1)
			w->ahead += PROXY_ANSWER_MS + 1000;
		else
			release(w, 1);
		turn(w, 8);
		CHECK_STR(buf_str(&w->closes), "1 ");
		CHECK_INT(w->answers, how == 0 ? 0 : 1);
		over(w);
	}
}

TEST(close_without_answer)
{
	struct world *w = begin(0, 0);
	w->noclose = true;
	opens(w, &ann, 103, "192.0.2.7");
	openings_close(w->m, &ann, 103, false);
	CHECK(!is_open(w, &ann, 103));
	turn(w, 5);
	CHECK(strstr(record(w), "closed by") == NULL);
	w->ahead += 4000;
	turn(w, 5);
	HAS(record(w), "closed for ann: closed by ann;");
	over(w);
}

TEST(settings)
{
	struct world *w = begin(0, 0);
	snprintf(w->stamp, sizeof w->stamp, "bad");
	CHECK_STR(opens(w, &ann, 103, "192.0.2.7"), "the unit's certificate: no key");
	w->stamp[0] = '\0';
	CHECK_STR(opens(w, &ann, 103, "192.0.2.7"), "the unit's certificate: it cannot be read");
	snprintf(w->stamp, sizeof w->stamp, "a1");
	CHECK_STR(opens(w, &ann, 103, "192.0.2.7"), "");
	w->ahead += 1000;
	turn(w, 5);
	CHECK_INT(w->ntls, 1);
	snprintf(w->stamp, sizeof w->stamp, "b1");
	w->ahead += 1000;
	turn(w, 5);
	CHECK_INT(w->ntls, 2);
	HAS(buf_str(&w->tls), "\"aes128\":false");
	snprintf(w->stamp, sizeof w->stamp, "bad"); /* what is there stays */
	w->ahead += 1000;
	turn(w, 5);
	CHECK(is_open(w, &ann, 103));
	CHECK_STR(opens(w, &bob, 103, "192.0.2.8"), "");
	over(w);
}

static char probe_said[500];
static void on_probe(void *arg, const struct openings_offer *o, const char *why)
{
	if (o != NULL)
		snprintf(probe_said, sizeof probe_said, "%s|%s|%s|%s|%s|%s|%s|%s", o->sha384, o->tls, o->cipher, o->subject, o->issuer,
			 o->from, o->until, o->key);
	else
		snprintf(probe_said, sizeof probe_said, "no: %s", why);
	*(bool *)arg = true;
}

TEST(probe)
{
	start_ms = 200; /* (under qemu on a busy machine, 1 ms is over before the first look) */
	struct world *w = begin(0, 0);
	start_ms = 1;
	char err[300];
	bool told = false;
	const struct sysdef *d = systems_def(w->s, 103);
	w->offer = "{\"ok\":true,\"ver\":\"1.0\",\"cipher\":\"AES128-SHA\",\"sha384\":\"" SHA "\",\"subject\":\"CN=x\",\"issuer\":\"CN=y\",\"from\":\"2004-01-01\",\"until\":\"2034-01-01\",\"key\":\"RSA 1024 bits\"}";
	REQUIRE(openings_probe(w->m, d, on_probe, &told, err, sizeof err) != NULL);
	for (int i = 0; i < 500 && !told; i++)
		turn(w, 1);
	CHECK_STR(probe_said, SHA "|1.0|AES128-SHA|CN=x|CN=y|2004-01-01|2034-01-01|RSA 1024 bits");
	CHECK_STR(buf_str(&w->probes), "\"op\":\"probe\",\"host\":\"192.0.2.50\",\"port\":443,\"tls\":\"old\"}\n");
	w->offer = "{\"error\":\"device\",\"text\":\"no answer\"}";
	told = false;
	REQUIRE(openings_probe(w->m, d, on_probe, &told, err, sizeof err) != NULL);
	for (int i = 0; i < 500 && !told; i++)
		turn(w, 1);
	CHECK_STR(probe_said, "no: no answer");
	/* given up */
	told = false;
	struct openings_probe *p = openings_probe(w->m, d, on_probe, &told, err, sizeof err);
	openings_probe_end(p);
	turn(w, 5);
	CHECK(!told);
	programs_stop(w);
	REQUIRE(openings_probe(w->m, d, on_probe, &told, err, sizeof err) != NULL);
	CHECK(!told); /* never from inside the call */
	for (int i = 0; i < 500 && !told; i++)
		turn(w, 1);
	CHECK_STR(probe_said, "no: " PROXY_GONE);
	over(w);
}

static void on_start(struct loop *l, void *arg)
{
	(void)l;
	programs_start(arg);
}

static void on_remove(struct loop *l, void *arg)
{
	struct world *w = arg;
	char err[300];
	(void)l;
	systems_remove(w->s, 103, "root", NULL, err, sizeof err);
	openings_changed(w->m, 103);
}

static void on_logout(struct loop *l, void *arg)
{
	(void)l;
	openings_session_ended(((struct world *)arg)->m, ann.session, "logged out");
}

/* The programs are started a while after the first such system is defined: a click and a look at a device wait. */
TEST(the_start_is_waited_for)
{
	start_ms = 5000;
	struct world *w = begin(0, 0);
	char err[300];
	bool told = false;
	programs_stop(w);
	loop_timer(w->l, 300, false, on_start, w);
	CHECK_STR(opens(w, &ann, 103, "192.0.2.7"), "");
	CHECK(is_open(w, &ann, 103));
	CHECK_INT(w->nopens, 1);
	over(w);

	w = begin(0, 0);
	w->offer = "{\"ok\":true,\"ver\":\"1.2\"}";
	programs_stop(w);
	loop_timer(w->l, 300, false, on_start, w);
	REQUIRE(openings_probe(w->m, systems_def(w->s, 103), on_probe, &told, err, sizeof err) != NULL);
	for (int i = 0; i < 1000 && !told; i++)
		turn(w, 1);
	CHECK_STR(probe_said, "|1.2||||||");
	/* given up while it waits */
	programs_stop(w);
	told = false;
	openings_probe_end(openings_probe(w->m, systems_def(w->s, 103), on_probe, &told, err, sizeof err));
	programs_start(w);
	turn(w, 120);
	CHECK(!told);
	over(w);

	/* defined again while the programs are being ended */
	w = begin(0, 0);
	opens(w, &ann, 103, "192.0.2.7");
	on_remove(w->l, w);
	turn(w, 5);
	HAS(state(w, &ann, 103), "the system was changed");
	define(w, 103, "web-oldtls");
	w->hold = true;
	click(w, &ann, 103, "192.0.2.7");
	for (int i = 0; i < 500 && w->nheld == 0; i++)
		turn(w, 1);
	CHECK_INT(w->nheld, 1);
	programs_stop(w);
	while (w->nheld > 0)
		free(w->held[--w->nheld]);
	w->hold = false;
	loop_timer(w->l, 300, false, on_start, w);
	for (int i = 0; i < 1000 && w->answers == 0; i++)
		turn(w, 1);
	CHECK_STR(w->text, "");
	CHECK_INT(w->how, OPEN_OK);
	CHECK(is_open(w, &ann, 103));
	CHECK(strstr(record(w), "program ended") == NULL);

	/* removed, and logged out, while a click waits */
	openings_close(w->m, &ann, 103, true);
	turn(w, 5);
	programs_stop(w);
	int64_t at = loop_now_ms(w->l);
	loop_timer(w->l, 300, false, on_logout, w);
	CHECK_STR(opens(w, &ann, 103, "192.0.2.7"), "logged out");
	loop_timer(w->l, 300, false, on_remove, w);
	CHECK_STR(opens(w, &bob, 103, "192.0.2.7"), "the system was changed");
	CHECK(loop_now_ms(w->l) - at < 3000);

	/* whoever asked has gone */
	define(w, 103, "web-oldtls");
	click(w, &ann, 103, "192.0.2.7");
	turn(w, 5);
	openings_forget(w->m, w);
	programs_start(w);
	turn(w, 200);
	CHECK_INT(w->answers, 0);
	CHECK(!is_open(w, &ann, 103));
	CHECK_STR(buf_str(&said), "");
	over(w);
}

/* A start that is under way is not said; programs that stay away are, once. */
TEST(missing_programs_are_said)
{
	struct world *w = begin(0, 0);
	programs_stop(w);
	static const struct { int after, start, stop, want; } t[] = {{1, 0, 0, 0}, {28, 0, 0, 0}, {1, 1, 0, 0}, {1, 0, 1, 0},
								     {28, 0, 0, 0}, {3, 0, 0, 1}, {3600, 0, 0, 1}};
	for (size_t i = 0; i < sizeof t / sizeof t[0]; i++) {
		if (t[i].start)
			programs_start(w);
		if (t[i].stop)
			programs_stop(w);
		w->ahead += t[i].after * 1000L;
		turn(w, 10);
		CHECK_INT(count(buf_str(&said), "the systems' ports: " PROXY_GONE "\n"), t[i].want);
	}
	buf_free(&said);
	over(w);
}

/* Nothing is asked of programs that are not needed; and the dialler knows the open systems alone. */
TEST(what_the_programs_know)
{
	struct world *w = begin(0, 0);
	char err[300];
	systems_remove(w->s, 103, "root", NULL, err, sizeof err);
	w->ahead += 1000;
	turn(w, 5);
	CHECK_INT(w->nconns, 0);
	define(w, 103, "web-oldtls");
	define(w, 104, "web-tcp");
	w->ahead += 1000;
	turn(w, 8);
	CHECK_STR(buf_str(&w->list), "\"op\":\"systems\",\"list\":[]}");
	opens(w, &ann, 103, "192.0.2.7");
	CHECK(strstr(buf_str(&w->list), "\"n\":104") == NULL);
	opens(w, &bob, 104, "192.0.2.7");
	HAS(buf_str(&w->list), "{\"n\":104,\"host\":\"192.0.2.50\",\"port\":443,\"tls\":\"none\",\"ver\":\"\",\"sha384\":\"\"}");
	openings_close(w->m, &ann, 103, false);
	w->ahead += 1000;
	turn(w, 8);
	CHECK(strstr(buf_str(&w->list), "\"n\":103") == NULL);
	over(w);
}

/* The login ends, or its right, while the programs have not answered: nothing stays open. */
TEST(login_ends_meanwhile)
{
	for (int i = 0; i < 3; i++) {
		struct world *w = begin(0, 0);
		w->hold = true;
		click(w, &ann, 103, "192.0.2.7");
		if (i < 2) {
			turn(w, 8);
			CHECK_INT(w->nheld, 1);
		} /* else before anything was sent */
		if (i == 1)
			e_right(w);
		else
			e_logout(w);
		turn(w, 5);
		if (i < 2)
			release(w, 1);
		turn(w, 8);
		CHECK_INT(w->answers, 1);
		CHECK_STR(w->text, i == 1 ? "no right" : "logged out");
		CHECK_INT(w->how, OPEN_REFUSED);
		CHECK(i < 2 ? w->ncloses > 0 : w->ncloses == 0);
		CHECK_INT(w->nopens, i < 2);
		CHECK(!is_open(w, &ann, 103));
		over(w);
	}
}

/* A click that nobody waits for any more is taken back, unless another one has opened it too; what the
 * front has open, the service knows, and the logout closes it. */
TEST(clicks_given_up)
{
	struct world *w = begin(0, 0);
	struct world first = {0};
	define(w, 104, "web-tcp");
	opens(w, &ann, 103, "192.0.2.7");
	w->hold = w->left = true;
	click(w, &bob, 104, "192.0.2.8");
	turn(w, 8);
	release(w, 1);
	turn(w, 8);
	CHECK_STR(buf_str(&w->closes), "2 ");
	CHECK(!is_open(w, &bob, 104) && is_open(w, &ann, 103));
	w->left = false;
	/* given up before it was sent, and while it waits for the answer */
	click(w, &bob, 104, "192.0.2.8");
	openings_forget(w->m, w);
	turn(w, 8);
	CHECK_INT(w->nopens, 2);
	CHECK_INT(w->ncloses, 1);
	click(w, &bob, 104, "192.0.2.8");
	turn(w, 8);
	openings_forget(w->m, w);
	turn(w, 8);
	CHECK_INT(w->ncloses, 2);
	release(w, 1);
	turn(w, 8);
	CHECK_INT(w->answers, 0);
	CHECK(!is_open(w, &bob, 104));
	/* two at once: the first is given up, before or after the front has the second */
	for (int late = 0; late < 2; late++) {
		int closes = w->ncloses;
		CHECK_INT(openings_open(w->m, &bob, 104, "192.0.2.8", answered, has_left, &first, w->text, sizeof w->text), OPEN_OK);
		if (late)
			turn(w, 8);
		click(w, &bob, 104, "192.0.2.8");
		if (late)
			turn(w, 8);
		openings_forget(w->m, &first);
		turn(w, 8);
		release(w, w->nheld);
		turn(w, 8);
		CHECK_INT(w->answers, 1);
		CHECK_STR(w->text, "");
		CHECK_INT(first.answers, 0);
		CHECK(is_open(w, &bob, 104));
		CHECK_INT(w->ncloses, closes);
		openings_session_ended(w->m, "s-bob", "logged out");
		turn(w, 8);
		CHECK_INT(w->ncloses, closes + 1);
		CHECK(!is_open(w, &bob, 104));
	}
	CHECK_INT(count(record(w), "opened for 192.0.2.8"), 2);
	over(w);
}

/* A program that sends what is no JSON or too long a line: its line ends, and a click
 * begins a new one. */
TEST(a_bad_program)
{
	struct world *w = begin(0, 0);
	opens(w, &ann, 103, "192.0.2.7");
	front_says(w, "what?");
	turn(w, 5);
	HAS(record(w), "the connection program ended and is started again");
	CHECK_STR(opens(w, &ann, 103, "192.0.2.7"), "");
	char big[5000];
	memset(big, 'x', sizeof big - 1);
	big[sizeof big - 1] = '\0';
	for (int i = 0; i < 9 && w->front != NULL; i++) {
		if (send(w->front->fd, big, strlen(big), MSG_NOSIGNAL) < 0)
			break;
		turn(w, 3);
	}
	turn(w, 8);
	CHECK_INT(count(record(w), "the connection program ended and is started again"), 2);
	CHECK_STR(opens(w, &ann, 103, "192.0.2.7"), "");
	/* days later it is still the same line */
	int was = w->nconns;
	for (int i = 0; i < 3; i++) {
		w->ahead += 86400000LL;
		turn(w, 5);
	}
	CHECK_INT(w->nconns, was);
	over(w);
}

