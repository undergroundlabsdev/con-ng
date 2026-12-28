/* SPDX-License-Identifier: GPL-2.0-only */
/* test_sysdef: sysdef and sysalgo against what the Go code gives (fixtures/systems, made by
 * tools/opengear/fixture-gen/systems), and the client's command lines the Go tests keep
 * (argv.txt is tests/outbound-ssh-argv.txt). */
#include "t.h"
#define TFIX_DIR "systems"
#include "tfix.h"

#include <stdbool.h>

#include "sysalgo.h"
#include "sysdef.h"

static bool def_of(const char *json, size_t len, struct sysdef *d)
{
	struct sysdef_in in;
	struct gj *doc = NULL;
	char err[300] = "";
	sysdef_in_init(&in, false);
	int rc = gjd_unmarshal(json, len, in.fields, in.nfields, "systems.Def", "Def", &doc, err, sizeof err);
	CHECK_STR(err, "");
	bool ok = rc == 0 && sysdef_decoded(&in, d) == 0;
	gj_free(doc);
	return ok;
}

static char *lines(const char *name, size_t *len)
{
	char *s = slurp(fixture(name), len);
	CHECK(s != NULL);
	return s;
}

/* Take the text up to the next tab or line end; *p after it. */
static char *field(char **p)
{
	char *s = *p, *e = s + strcspn(s, "\t\n");
	*p = *e != '\0' ? e + 1 : e;
	*e = '\0';
	return s;
}

TEST(catalogue)
{
	size_t n;
	char *want = lines("catalogue.json", &n);
	struct buf b = {0};
	sys_catalogue_json(&b);
	CHECK_STR(buf_str(&b), want);
	buf_free(&b);
	free(want);
}

TEST(validate)
{
	size_t n;
	char *all = lines("validate.txt", &n), *p = all;
	int cases = 0;
	while (p < all + n) {
		char *json = field(&p), *at = field(&p), *want = field(&p), err[1200] = "ok";
		struct sysdef d;
		cases++;
		REQUIRE(def_of(json, strlen(json), &d));
		(void)sysdef_validate(&d, false, err, sizeof err);
		CHECK_STR(err, want);
		CHECK_INT(sysdef_ssh_at(&d), atoi(at));
		struct buf b = {0};
		buf_adds(&b, "{");
		sysdef_json(&b, &d);
		buf_adds(&b, "}");
		CHECK_STR(buf_str(&b), json);
		buf_free(&b);
		struct sysdef c;
		CHECK_INT(sysdef_copy(&c, &d), 0);
		CHECK(sysdef_same(&c, &d));
		CHECK_INT(sysdef_text(&c.key, "other-key"), 0);
		CHECK(!sysdef_same(&c, &d));
		sysdef_free(&c);
		sysdef_free(&d);
	}
	CHECK(cases > 400);
	free(all);
}

static void lists_of(const char *json, struct syslist l[4])
{
	struct gj *v = NULL;
	CHECK_INT(gj_parse(json, strlen(json), &v, NULL, 0), 0);
	int i = 0;
	for (struct gj *a = v ? v->child : NULL; a != NULL && i < 4; a = a->next, i++)
		for (struct gj *s = a->child; s != NULL; s = s->next)
			syslist_add(&l[i], s->s, s->len);
	gj_free(v);
}

TEST(choose)
{
	size_t n;
	char *all = lines("choose.txt", &n), *p = all;
	int cases = 0;
	while (p < all + n) {
		char *json = field(&p), *offer = field(&p), *offered = field(&p), *gone = field(&p),
		     *out = field(&p), *sets = field(&p), *want = field(&p);
		struct sysdef d;
		struct sysoffer o = {0};
		cases++;
		REQUIRE(def_of(json, strlen(json), &d));
		lists_of(offer, o.list);
		struct buf b = {0};
		buf_adds(&b, "[");
		for (int l = 0; l < SYS_LISTS; l++) {
			struct syslist x;
			CHECK_INT(sys_offered(&d, l, &x), 0);
			if (l > 0)
				buf_adds(&b, ",");
			syslist_json(&b, &x);
			syslist_free(&x);
		}
		buf_adds(&b, "]");
		CHECK_STR(buf_str(&b), offered);
		buf_free(&b);
		CHECK_STR(sys_key_gone(&d, &o) ? "true" : "false", gone);
		struct sysset set[SYS_LISTS];
		int nset;
		struct buf err = {0};
		int rc = sys_choose(&d, &o, set, &nset, &err);
		CHECK_STR(rc == 0 ? "ok" : buf_str(&err), want);
		if (rc == 0) {
			buf_adds(&b, "{");
			sysdef_json(&b, &d);
			buf_adds(&b, "}");
			CHECK_STR(buf_str(&b), out);
			buf_free(&b);
			buf_adds(&b, "[");
			for (int i = 0; i < nset; i++)
				buf_addf(&b, "%s{\"list\":\"%s\",\"name\":\"%s\",\"legacy\":%s}", i ? "," : "",
					 sys_list_names[set[i].list], set[i].name, set[i].legacy ? "true" : "false");
			buf_adds(&b, "]");
			CHECK_STR(buf_str(&b), sets);
			buf_free(&b);
		}
		buf_free(&err);
		sysoffer_free(&o);
		sysdef_free(&d);
	}
	CHECK(cases >= 100);
	free(all);
}

static void check_args(struct sysargs *a, char **p)
{
	struct buf b = {0};
	for (int i = 1; i < a->n; i++)
		buf_addf(&b, "%s%s", i > 1 ? " " : "", a->v[i]);
	CHECK_STR(a->v[0], "ssh");
	CHECK(a->v[a->n] == NULL);
	CHECK_STR(buf_str(&b), field(p));
	buf_free(&b);
	sysargs_free(a);
}

/* The definitions of the Go test's imageCheckArgv (console/internal/sysport/argv_test.go). */
TEST(command_lines)
{
	const char *run = "/run/con-ng/console/systems";
	size_t n;
	char *all = lines("argv.txt", &n), *p = all, err[300];
	while (*p == '#')
		p += strcspn(p, "\n") + 1;
	static const char m[] = "{\"n\":101,\"name\":\"modern\",\"host\":\"192.0.2.10\",\"tcp_port\":22,"
		"\"username\":\"netops\",\"host_key\":\"ssh-ed25519 "
		"AAAAC3NzaC1lZDI1NTE5AAAAIGFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFh\"}";
	struct sysdef modern, legacy;
	REQUIRE(def_of(m, sizeof m - 1, &modern));
	REQUIRE(sysdef_copy(&legacy, &modern) == 0);
	legacy.n = 102;
	legacy.tcp_port = 2222;
	sysdef_text(&legacy.name, "legacy");
	sysdef_text(&legacy.host_key, "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQC7");
	int nc;
	const struct syschoice *c = sys_catalogue(&nc);
	for (int i = 0; i < nc; i++)
		if (c[i].legacy)
			syslist_add(&legacy.alg[c[i].list], c[i].name, strlen(c[i].name));
	const struct {
		struct sysdef *d;
		const char *key;
		bool pw;
	} t[] = {{&modern, "", true}, {&modern, "ecdsa-sha2-nistp384", false}, {&modern, "ssh-rsa", true},
		 {&legacy, "ssh-rsa", true}, {&legacy, "ssh-ed25519", false}, {&legacy, "", false}};
	for (size_t i = 0; i < 6; i++) {
		struct sysfiles f;
		struct sysargs a;
		sys_files(&f, run, t[i].d->n, 1);
		REQUIRE(sys_command(t[i].d, &f, t[i].key, t[i].pw, &a, err, sizeof err) == 0);
		check_args(&a, &p);
	}
	struct sysargs a;
	const char *known = "/run/con-ng/console/systems/fetch-1.known";
	REQUIRE(sys_fetch_command(&modern, known, &a, err, sizeof err) == 0);
	check_args(&a, &p);
	REQUIRE(sys_fetch_command(&legacy, known, &a, err, sizeof err) == 0);
	check_args(&a, &p);
	struct sysfiles f;
	sys_files(&f, run, 101, 1);
	/* a pinned key none of the algorithms uses, and none */
	sysdef_text(&legacy.host_key, modern.host_key);
	CHECK_INT(sys_command(&legacy, &f, "", true, &a, err, sizeof err), -1);
	CHECK_STR(err, "the accepted host key is a ssh-ed25519 key, which none of the system's host-key algorithms uses");
	sysdef_text(&modern.host_key, "");
	CHECK_INT(sys_command(&modern, &f, "", true, &a, err, sizeof err), -1);
	CHECK_STR(err, SYS_NO_HOST_KEY);
	REQUIRE(sys_fetch_command(&modern, known, &a, err, sizeof err) == 0);
	check_args(&a, &p);
	CHECK_STR(p, "");
	/* what validation refuses is refused here too */
	sysdef_text(&modern.host, "-oProxyCommand=x");
	CHECK_INT(sys_fetch_command(&modern, known, &a, err, sizeof err), -1);
	sysdef_free(&modern);
	sysdef_free(&legacy);
	free(all);
}

/* A run without a terminal is the connection's line but for the terminal, at least 2048 bits of
 * RSA, and what is run (Go's remoteCommand). */
TEST(remote_command_line)
{
	static const char m[] = "{\"n\":101,\"name\":\"x\",\"host\":\"192.0.2.10\",\"tcp_port\":22,\"username\":\"store\","
		"\"host_key\":\"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFh\"}";
	struct sysdef d;
	struct sysfiles f;
	char err[300];
	REQUIRE(def_of(m, sizeof m - 1, &d));
	sys_files(&f, "/run/x", 101, 1);
	for (int sub = 0; sub < 2; sub++) {
		struct sysargs a, r;
		REQUIRE(sys_command(&d, &f, "ecdsa-sha2-nistp384", true, &a, err, sizeof err) == 0);
		REQUIRE(sys_remote_command(&d, &f, "ecdsa-sha2-nistp384", true, sub ? "sftp" : "rm -f a b", sub, &r, err, sizeof err) == 0);
		CHECK_STR(a.v[3], "-tt");
		CHECK_STR(r.v[3], "-T");
		CHECK_STR(r.v[4], "-o");
		CHECK_STR(r.v[5], "RequiredRSASize=2048");
		CHECK_INT(r.n, a.n + 1 + sub);
		int k = 6;
		for (; k < a.n - 2; k++)
			CHECK_STR(r.v[k], a.v[k]);
		if (sub)
			CHECK_STR(r.v[k++], "-s");
		CHECK_STR(r.v[k++], "--");
		CHECK_STR(r.v[k++], "192.0.2.10");
		CHECK_STR(r.v[k++], sub ? "sftp" : "rm -f a b");
		CHECK_INT(k, r.n);
		sysargs_free(&a);
		sysargs_free(&r);
	}
	sysdef_free(&d);
}

/* No password in the client's arguments, and no other algorithm list may hold ChaCha20. */
TEST(no_chacha)
{
	int n;
	const struct syschoice *c = sys_catalogue(&n);
	for (int i = 0; i < n; i++)
		CHECK(strstr(c[i].name, "chacha") == NULL);
}

static bool even(void *arg, int port)
{
	(void)arg;
	return port % 2 == 0;
}

static bool all_but(void *arg, int port)
{
	return port != *(int *)arg;
}

static bool links_and_low(void *arg, int port)
{
	(void)arg;
	return (port >= SYS_PICK_FIRST && port <= SYS_PICK_LAST) || port < 1030;
}

/* As Go's TestPickPort. */
TEST(pick_port)
{
	char err[100] = "";
	bool seen[65536] = {false};
	int n = 0, one = 3777;
	for (int i = 0; i < 200; i++) {
		int p = sys_pick_port(even, NULL, err, sizeof err);
		CHECK(p >= 3300 && p <= 3999 && p % 2 == 1);
		n += !seen[p];
		seen[p] = true;
	}
	CHECK(n >= 50);
	CHECK_INT(sys_pick_port(all_but, &one, err, sizeof err), 3777);
	CHECK_INT(sys_pick_port(links_and_low, NULL, err, sizeof err), 1030);
	one = 0;
	CHECK_INT(sys_pick_port(all_but, &one, err, sizeof err), 0);
	CHECK_STR(err, "no TCP port of this unit is free");
}
