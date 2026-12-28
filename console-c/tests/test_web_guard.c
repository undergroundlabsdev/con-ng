/* SPDX-License-Identifier: GPL-2.0-only */
/* The login's guard on every route (guard.h; the model is W/guard_test.go): the cookie alone
 * opens nothing, our own pages' ways do. */
#include "t.h"

#define TFIX_DIR "web"
#include "tfix.h"

#include "tweb.h"
#include "tapi.h"

#define TICKET_MAX 2300

/* METHOD target with the cookie, the lines given and nothing else. */
static void ask_with(struct tapi *r, const char *method, const char *target, const char *cookie,
		     const char *lines, const char *body, struct resp *p)
{
	struct buf b = {0};
	buf_addf(&b, "%s %s HTTP/1.1\r\nHost: " TAPI_HOST "\r\nX-Forwarded-For: 192.0.2.66\r\n", method, target);
	if (cookie != NULL)
		buf_addf(&b, "Cookie: " WEB_COOKIE "=%s\r\n", cookie);
	buf_adds(&b, lines);
	if (body != NULL)
		buf_addf(&b, "Content-Length: %zu\r\n", strlen(body));
	buf_addf(&b, "Connection: close\r\n\r\n%s", body != NULL ? body : "");
	tg_alone = true;
	tweb_exchange(&r->w, b.p, b.len, p);
	tg_alone = false;
	buf_free(&b);
}

static const char *key_line(struct tapi *r, const char *token)
{
	static char l[140];
	char key[GUARD_KEY_LEN + 1];
	guard_key(r->ctx.guard, token, key);
	snprintf(l, sizeof l, GUARD_KEY_HEADER ": %s\r\n", key);
	return l;
}

/* The pattern with something in the place of its names. */
static void path_of(const char *pattern, char *out)
{
	for (const char *s = pattern; *s != '\0'; s++) {
		if (*s != '{') {
			*out++ = *s;
			continue;
		}
		if (strncmp(s, "{$}", 3) != 0)
			*out++ = '1';
		s = strchr(s, '}');
	}
	*out = '\0';
}

TEST(cookie_alone_opens_nothing)
{
	struct tapi r;
	REQUIRE(tapi_up(&r) == 0);
	static struct resp p, none;
	const char *admin = tapi_login(&r, "admin"), *bob = tapi_login(&r, "bob");
	char other[140], lines[2][200];
	snprintf(other, sizeof other, "%s", key_line(&r, bob));
	snprintf(lines[0], sizeof lines[0], TAPI_ORIGIN);
	snprintf(lines[1], sizeof lines[1], TAPI_ORIGIN "%s", other);
	int seen = 0;
	for (int i = 0; i < r.ctx.nroutes; i++) {
		const struct web_route *rt = &r.ctx.routes[i];
		if (rt->wrap == WRAP_NONE)
			continue;
		char path[200];
		path_of(rt->pattern, path);
		for (int k = 0; k < 2; k++) {
			ask_with(&r, rt->method, path, admin, lines[k], NULL, &p);
			bool get = strcmp(rt->method, "GET") == 0, ok;
			if (get && (strcmp(path, "/api/settings/backup") == 0 ||
				    strncmp(path, "/api/recovery/files/", 20) == 0 || strstr(path, "/snapshots/") != NULL))
				ok = p.status == 401 && strstr(p.body, "data-guard=\"load\"") != NULL;
			else if (strncmp(path, "/api/", 5) == 0 || strncmp(path, "/ws/", 4) == 0)
				ok = p.status == 401 && strcmp(p.body, "not logged in\n") == 0;
			else if (get)
				ok = p.status == 200 && sent_to(&p) != NULL;
			else
				ok = p.status == 303 && strcmp(sent_to(&p), "/login") == 0;
			if (!CHECK(ok))
				fprintf(stderr, "  %s %s (%d): %d %.80s\n", rt->method, path, k, p.status, p.body);
		}
		seen++;
	}
	CHECK(seen > 60);
	/* the loader page is the same for everybody */
	ask_with(&r, "GET", "/port/1", admin, "", NULL, &p);
	ask_with(&r, "GET", "/port/1", NULL, "", NULL, &none);
	CHECK_STR(p.raw, none.raw);
	/* the key alone, and both */
	ask_with(&r, "GET", "/api/me", NULL, key_line(&r, admin), NULL, &p);
	CHECK_INT(p.status, 401);
	ask_with(&r, "GET", "/api/me", admin, key_line(&r, admin), NULL, &p);
	CHECK_INT(p.status, 200);
	tapi_down(&r);
}

/* A ticket from the service, for the session. */
static const char *ticket(struct tapi *r, const char *token, const char *method, const char *target)
{
	static char t[GUARD_TICKET_LEN + 1];
	static struct resp p;
	char body[TICKET_MAX], lines[200];
	snprintf(body, sizeof body, "{\"method\":\"%s\",\"target\":\"%s\"}", method, target);
	snprintf(lines, sizeof lines, TAPI_ORIGIN "%s", key_line(r, token));
	ask_with(r, "POST", GUARD_TICKET_PATH, token, lines, body, &p);
	CHECK_INT(p.status, 200);
	t[0] = '\0';
	CHECK(sscanf(p.body, "{\"ticket\":\"%64[0-9a-f]\"}", t) == 1);
	return t;
}

TEST(tickets_open_pages)
{
	struct tapi r;
	REQUIRE(tapi_up(&r) == 0);
	static struct resp p;
	const char *admin = tapi_login(&r, "admin");
	char t[200];
	static const char *const paths[] = {"/", "/port/1", "/password", "/api/settings/backup"};
	for (size_t i = 0; i < sizeof paths / sizeof paths[0]; i++) {
		snprintf(t, sizeof t, "%s?ticket=%s", paths[i], ticket(&r, admin, "GET", paths[i]));
		ask_with(&r, "GET", t, admin, "", NULL, &p);
		CHECK_INT(p.status, 200);
		CHECK(strstr(p.body, "data-guard=\"load\"") == NULL);
		ask_with(&r, "GET", t, admin, "", NULL, &p);
		CHECK(strstr(p.body, "data-guard=\"load\"") != NULL);
	}
	/* on from the login page, by a ticket for it alone */
	snprintf(t, sizeof t, "/login?ticket=%s", ticket(&r, admin, "GET", "/login"));
	ask_with(&r, "GET", t, admin, "", NULL, &p);
	CHECK_INT(p.status, 303);
	CHECK_STR(sent_to(&p), "/");
	ask_with(&r, "GET", "/login", admin, "", NULL, &p);
	CHECK_INT(p.status, 200);
	/* a form */
	snprintf(t, sizeof t, "/password?ticket=%s", ticket(&r, admin, "POST", "/password"));
	ask_with(&r, "POST", t, admin, TAPI_ORIGIN "Content-Type: application/x-www-form-urlencoded\r\n",
		 "current=a&new=long+enough+1&again=long+enough+2", &p);
	CHECK_INT(p.status, 400);
	CHECK(strstr(p.body, "are not the same") != NULL);
	/* no ticket for the cookie alone, nor for another port's page, nor for nonsense */
	ask_with(&r, "POST", GUARD_TICKET_PATH, admin, TAPI_ORIGIN, "{\"method\":\"GET\",\"target\":\"/\"}", &p);
	CHECK_INT(p.status, 401);
	snprintf(t, sizeof t, "Origin: https://" TAPI_HOST ":9443\r\n%s", key_line(&r, admin));
	ask_with(&r, "POST", GUARD_TICKET_PATH, admin, t, "{\"method\":\"GET\",\"target\":\"/\"}", &p);
	CHECK_INT(p.status, 403);
	snprintf(t, sizeof t, TAPI_ORIGIN "%s", key_line(&r, admin));
	ask_with(&r, "POST", GUARD_TICKET_PATH, admin, t, "{\"method\":\"PUT\",\"target\":\"/\"}", &p);
	CHECK_INT(p.status, 400);
	CHECK_STR(p.body, "{\"error\":\"no ticket for that address\"}\n");
	tapi_down(&r);
}

TEST(logout_needs_the_key)
{
	struct tapi r;
	REQUIRE(tapi_up(&r) == 0);
	static struct resp p;
	const char *admin = tapi_login(&r, "admin");
	char l[200];
	ask_with(&r, "POST", "/logout", admin, "Origin: https://" TAPI_HOST ":9443\r\n", NULL, &p);
	CHECK(hval(&p, "Set-Cookie") == NULL);
	ask_with(&r, "POST", "/logout", admin, TAPI_ORIGIN, NULL, &p);
	CHECK(strstr(hval(&p, "Set-Cookie"), "Max-Age=0") != NULL);
	CHECK(web_session_user(&r.ctx, admin) != NULL);
	snprintf(l, sizeof l, TAPI_ORIGIN "%s", key_line(&r, admin));
	ask_with(&r, "POST", "/logout", admin, l, NULL, &p);
	CHECK_INT(p.status, 303);
	CHECK(web_session_user(&r.ctx, admin) == NULL);
	tapi_down(&r);
}

TEST(lone_once)
{
	struct sessions *s = sessions_new();
	REQUIRE(s != NULL);
	char t[SESSION_TOKEN_LEN + 1];
	CHECK_INT(sessions_start(s, "admin", "x", 1000, t), 0);
	CHECK(sessions_lone(s, t, 1000 + SESSION_LONE_S - 1) == NULL);
	CHECK_STR(sessions_lone(s, t, 1000 + SESSION_LONE_S), "admin");
	CHECK(sessions_lone(s, t, 1000 + SESSION_LONE_S) == NULL);
	CHECK(sessions_lone(s, "nobody's", 1000) == NULL);
	CHECK_INT(sessions_start(s, "admin", "x", 1000, t), 0);
	CHECK(sessions_lone(s, t, 1001 + SESSION_IDLE_S) == NULL);
	sessions_free(s);
}
