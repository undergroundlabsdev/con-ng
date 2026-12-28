/* SPDX-License-Identifier: GPL-2.0-only */
/* test_systems: the store of the defined systems. store.txt is a transcript of commands and
 * what the Go store gives for each (tools/opengear/fixture-gen/systems): the C store is run
 * through the same commands and must give the same. The keys are the Go tests' throwaway ones,
 * read by a stand-in ssh-keygen (fake-ssh-keygen). */
#include "t.h"
#define TFIX_DIR "systems"
#include "tfix.h"

#include <regex.h>
#include <stdatomic.h>
#include <fcntl.h>
#include <stdbool.h>
#include <sys/file.h>
#include <unistd.h>

#include "safefile.h"
#include "sysid.h"
#include "sysproc.h"
#include "systems.h"
#include "unitid.h"

struct rig {
	struct loop *l;
	struct saver *saver; /* NULL: saves are made at once */
	char dir[1024], run[1024], keygen[4200];
	struct systems *s;
	struct buf out; /* what the command under way gave */
	bool answered;
	int changes;
	char *free_ports; /* "free": port 5 has all others; NULL: nothing has one */
};

static void on_taken(void *arg, int n, int port, char who[SYSTEMS_WHO_LEN])
{
	struct rig *r = arg;
	char p[12];
	(void)n;
	snprintf(p, sizeof p, " %d ", port);
	if (r->free_ports != NULL && strstr(r->free_ports, p) == NULL)
		snprintf(who, SYSTEMS_WHO_LEN, "port 5");
}

static void on_audit(void *arg, const char *by, const char *text, const struct sysmark *m)
{
	struct rig *r = arg;
	buf_addf(&r->out, "audit %s|%s|%d|%s|%s\n", by, text, m->system, m->safe ? m->safe : "",
		 m->unit_only ? "true" : "false");
}

static void on_changed(void *arg)
{
	((struct rig *)arg)->changes++;
}

static bool rig_up(struct rig *r)
{
	memset(r, 0, sizeof *r);
	r->l = loop_new(NULL);
	const char *d = t_tmpdir();
	char cwd[2048];
	if (r->l == NULL || d == NULL || getcwd(cwd, sizeof cwd) == NULL)
		return false;
	snprintf(r->dir, sizeof r->dir, "%.1000s/state", d);
	snprintf(r->run, sizeof r->run, "%.1000s/run", d);
	const char *f = fixture("fake-ssh-keygen");
	snprintf(r->keygen, sizeof r->keygen, "%s%s%.2000s", f[0] == '/' ? "" : cwd, f[0] == '/' ? "" : "/", f);
	return mkdir(r->dir, 0700) == 0 && mkdir(r->run, 0700) == 0;
}

static bool rig_open(struct rig *r, char *err, size_t errlen)
{
	systems_free(r->s);
	struct systems_opts o = {.dir = r->dir, .l = r->l, .audit = on_audit, .audit_arg = r, .keygen = r->keygen, .run = r->run, .saver = r->saver};
	r->s = systems_open(&o, err, errlen);
	if (r->s != NULL) {
		systems_on_change(r->s, on_changed, r);
		systems_set_taken(r->s, on_taken, r);
	}
	return r->s != NULL;
}

static void rig_down(struct rig *r)
{
	systems_free(r->s);
	buf_free(&r->out);
	free(r->free_ports);
	loop_free(r->l);
}

static void replace_all(struct buf *out, const char *s, const char *what, const char *with)
{
	const char *at;
	while ((at = strstr(s, what)) != NULL) {
		buf_add(out, s, (size_t)(at - s));
		buf_adds(out, with);
		s = at + strlen(what);
	}
	buf_adds(out, s);
}

/* s with the state directory as DIR and every time a key was made as T, at out's end. */
static void masked(struct rig *r, const char *s)
{
	struct buf b = {0};
	replace_all(&b, s, r->dir, "DIR");
	regex_t re;
	regmatch_t m;
	CHECK_INT(regcomp(&re, "\"made\": ?\"[^\"]*\"", REG_EXTENDED), 0);
	const char *p = buf_str(&b);
	struct buf t = {0};
	while (regexec(&re, p, 1, &m, 0) == 0) {
		buf_add(&t, p, (size_t)m.rm_so);
		buf_adds(&t, "\"made\": \"T\"");
		p += m.rm_eo;
	}
	buf_adds(&t, p);
	regfree(&re);
	CHECK_INT(regcomp(&re, "\"id\": \"[0-9a-f]{32}\"", REG_EXTENDED), 0); /* a system's */
	p = buf_str(&t);
	while (regexec(&re, p, 1, &m, 0) == 0) {
		buf_add(&r->out, p, (size_t)m.rm_so);
		buf_adds(&r->out, "\"id\": \"ID\"");
		p += m.rm_eo;
	}
	buf_adds(&r->out, p);
	regfree(&re);
	buf_free(&b);
	buf_free(&t);
}

static void result(struct rig *r, int rc, const char *err)
{
	if (rc < 0)
		buf_adds(&r->out, "error ");
	masked(r, rc < 0 ? err : "ok");
	buf_adds(&r->out, "\n");
}

static void on_import(void *arg, const char *view, const char *err)
{
	struct rig *r = arg;
	r->answered = true;
	result(r, view != NULL ? 0 : -1, err);
	if (view != NULL) {
		masked(r, view);
		buf_adds(&r->out, "\n");
	}
}

static void wait_for(struct rig *r, const bool *done)
{
	for (int i = 0; i < 3000 && !*done; i++)
		loop_once(r->l, 10);
	CHECK(*done);
}

static bool set_json(struct rig *r, const char *json, const char *by, char *err, size_t errlen, int *rc)
{
	struct sysdef_in in;
	struct gj *doc = NULL;
	struct sysdef d;
	sysdef_in_init(&in, false);
	if (gjd_unmarshal(json, strlen(json), in.fields, in.nfields, "systems.Def", "Def", &doc, err, errlen) != 0 ||
	    sysdef_decoded(&in, &d) != 0)
		return false;
	gj_free(doc);
	*rc = systems_set(r->s, &d, by, err, errlen);
	sysdef_free(&d);
	return true;
}

static struct syschange *accepted(struct rig *r, int n, const char *json, char *err, size_t errlen)
{
	struct gjd_str p[3] = {{.s = ""}, {.s = ""}}, c[5];
	struct gjd_int port = {0};
	for (int i = 0; i < 5; i++)
		c[i] = (struct gjd_str){.s = ""};
	const struct gjd_field pf[] = {{"protocol", GJD_STR, &p[0]}, {"host", GJD_STR, &p[1]}, {"tcp_port", GJD_INT, &port}};
	const struct gjd_field cf[] = {{"sha384", GJD_STR, &c[0]}, {"tls", GJD_STR, &c[1]}, {"at", GJD_STR, &c[2]},
				       {"until", GJD_STR, &c[3]}, {"via", GJD_STR, &c[4]}};
	struct gjd_obj po = {.fields = pf, .n = 3, .gotype = "x"}, co = {.fields = cf, .n = 5, .gotype = "x"};
	const struct gjd_field f[] = {{"place", GJD_OBJ, &po}, {"cert", GJD_POBJ, &co}};
	struct gj *doc = NULL;
	CHECK_INT(gjd_unmarshal(json, strlen(json), f, 2, "x", "x", &doc, err, errlen), 0);
	struct sysplace at = {p[0].s, p[1].s, port.v};
	struct syscert cert = {(char *)c[0].s, (char *)c[1].s, (char *)c[2].s, (char *)c[3].s, (char *)c[4].s};
	struct syschange *ch = systems_accept_cert_begin(r->s, n, &at, co.set ? &cert : NULL, "alice", err, errlen);
	gj_free(doc);
	return ch;
}

static void command(struct rig *r, char *line)
{
	char err[2000] = "", *a = line + strcspn(line, " "), *c;
	int rc;
	if (*a != '\0')
		*a++ = '\0';
	c = a + strcspn(a, " ");
	if (*c != '\0')
		*c++ = '\0';
	int n = atoi(a);
	if (strcmp(line, "reset") == 0) {
		const char *const f[] = {SYSTEMS_FILE, SYSTEMS_KEYS_FILE, SYSTEMS_SECRETS_FILE};
		for (int i = 0; i < 3; i++)
			unlink(path_in(r->dir, f[i]));
	} else if (strcmp(line, "write") == 0) {
		char *text = c + strcspn(c, " ");
		*text++ = '\0';
		put(path_in(r->dir, a), text, strlen(text), (mode_t)strtol(c, NULL, 8));
	} else if (strcmp(line, "open") == 0) {
		rc = rig_open(r, err, sizeof err) ? 0 : -1;
		result(r, rc, err);
	} else if (strcmp(line, "set") == 0) {
		CHECK(set_json(r, c, a, err, sizeof err, &rc));
		result(r, rc, err);
	} else if (strcmp(line, "remove") == 0) {
		rc = systems_remove(r->s, n, c, NULL, err, sizeof err);
		result(r, rc, err);
	} else if (strcmp(line, "pw") == 0) {
		rc = systems_set_password(r->s, n, c, err, sizeof err);
		result(r, rc, err);
	} else if (strcmp(line, "pin") == 0) {
		rc = systems_pin(r->s, n, c, err, sizeof err);
		result(r, rc, err);
	} else if (strcmp(line, "import") == 0) {
		char name[300];
		size_t len;
		snprintf(name, sizeof name, "keys/throwaway-test-key-%s", c);
		char *pem = slurp(fixture(name), &len);
		CHECK(pem != NULL);
		r->answered = false;
		if (systems_import_key(r->s, a, pem, len, "alice", NULL, on_import, r, err, sizeof err) != 0)
			result(r, -1, err);
		else
			wait_for(r, &r->answered);
		free(pem);
	} else if (strcmp(line, "free") == 0) {
		free(r->free_ports);
		r->free_ports = NULL;
		if (*a != '\0' && asprintf(&r->free_ports, " %s %s ", a, c) < 0)
			r->free_ports = NULL;
	} else if (strcmp(line, "mend") == 0) {
		rc = systems_mend_ports(r->s, err, sizeof err);
		result(r, rc, err);
	} else if (strcmp(line, "by") == 0) {
		char who[SYSTEMS_WHO_LEN];
		systems_taken_by(r->s, n, atoi(c), who);
		buf_addf(&r->out, "\"%s\"\n", who);
	} else if (strcmp(line, "clash") == 0) {
		rc = systems_ssh_clash(r->s, r->dir, n, atoi(c), err, sizeof err);
		result(r, rc, err);
	} else if (strcmp(line, "ready") == 0) {
		struct sysdef none;
		const struct sysdef *d = systems_def(r->s, n);
		CHECK_INT(sysdef_init(&none), 0);
		if (d == NULL)
			d = &none;
		const char *why = sysdef_proxy_ready(d);
		result(r, why != NULL ? -1 : 0, why);
		buf_addf(&r->out, "%s %s %s %s %d %d\n", sysdef_proxied(d) ? "true" : "false", sysdef_web(d) ? "true" : "false",
			 sysdef_device_tls(d), sysdef_shows(d), sysdef_open_for(d), sysdef_port_at(d));
		sysdef_free(&none);
	} else if (strcmp(line, "accept") == 0) {
		struct syschange *ch = accepted(r, n, c, err, sizeof err);
		rc = ch == NULL ? -1 : systems_change_end(ch, systems_change_write(ch, err, sizeof err), err, sizeof err);
		result(r, rc, err);
	} else if (strcmp(line, "rmkey") == 0) {
		rc = systems_remove_key(r->s, a, "alice", err, sizeof err);
		result(r, rc, err);
	} else if (strcmp(line, "views") == 0) {
		systems_views(r->s, &r->out);
		buf_adds(&r->out, "\n");
	} else if (strcmp(line, "keys") == 0) {
		struct buf b = {0};
		systems_keys(r->s, &b);
		masked(r, buf_str(&b));
		buf_adds(&r->out, "\n");
		buf_free(&b);
	} else if (strcmp(line, "creds") == 0) {
		struct syscreds k;
		rc = systems_credentials(r->s, n, &k, err, sizeof err);
		result(r, rc, err);
		buf_addf(&r->out, "%s %s %s %zu\n", rc > 0 ? "true" : "false", k.password, k.key_type, strlen(k.key));
	} else if (strcmp(line, "gen") == 0) {
		buf_addf(&r->out, "%u\n", systems_password_gen(r->s, n));
	} else if (strcmp(line, "cat") == 0) {
		size_t len;
		char *t = slurp(path_in(r->dir, a), &len);
		if (t == NULL) {
			buf_adds(&r->out, "none\n");
			return;
		}
		struct buf b = {0};
		buf_adds(&b, "| ");
		replace_all(&b, t, "\n", "\n| ");
		buf_adds(&b, "\n");
		masked(r, buf_str(&b));
		buf_free(&b);
		free(t);
		struct stat st;
		CHECK(stat(path_in(r->dir, a), &st) == 0 && (st.st_mode & 0777) == 0600);
	} else {
		CHECK_STR(line, "a known command");
	}
}

TEST(transcript)
{
	struct rig r;
	size_t n;
	REQUIRE(rig_up(&r));
	char *all = slurp(fixture("store.txt"), &n), *p = all;
	REQUIRE(all != NULL);
	int commands = 0;
	while (*p != '\0') {
		REQUIRE(strncmp(p, "> ", 2) == 0);
		char *line = p + 2, *e = strchr(line, '\n'), *next = strstr(e, "\n> ");
		*e = '\0';
		next = next != NULL ? next + 1 : all + n;
		struct buf want = {0};
		buf_add(&want, e + 1, next > e + 1 ? (size_t)(next - e - 1) : 0);
		char *shown = strndup(line, 300), *run = strdup(line);
		buf_free(&r.out);
		r.out = (struct buf){0};
		if (r.out.p != NULL)
			r.out.p[0] = '\0';
		command(&r, run);
		if (strcmp(buf_str(&r.out), buf_str(&want)) != 0) {
			printf("> %s\n", shown);
			CHECK_STR(buf_str(&r.out), buf_str(&want));
		}
		buf_free(&want);
		free(shown);
		free(run);
		p = next;
		commands++;
	}
	CHECK(commands > 150);
	/* nothing is left of the keys ssh-keygen was given */
	DIR *d = opendir(r.run);
	REQUIRE(d != NULL);
	struct dirent *ent;
	while ((ent = readdir(d)) != NULL)
		CHECK(strncmp(ent->d_name, "keygen-", 7) != 0);
	closedir(d);
	free(all);
	rig_down(&r);
}

static const char *job(struct rig *r)
{
	r->out.len = 0;
	systems_key_job(r->s, &r->out);
	return buf_str(&r->out);
}

static void wait_job(struct rig *r)
{
	for (int i = 0; i < 3000 && systems_key_making(r->s); i++)
		loop_once(r->l, 10);
	CHECK(!systems_key_making(r->s));
}

static void flag(struct rig *r, const char *name, bool on)
{
	char p[1200];
	snprintf(p, sizeof p, "%s/%s", r->run, name);
	if (on)
		put(p, "", 0, 0600);
	else
		unlink(p);
}

TEST(made_keys)
{
	static const char *const types[] = {"ecdsa-p384", "ecdsa-p521", "rsa-4096", "rsa-3072", "rsa-2048"};
	struct rig r;
	char err[500], name[40], want[300];
	size_t n;
	REQUIRE(rig_up(&r) && rig_open(&r, err, sizeof err));
	CHECK_STR(job(&r), "null");
	CHECK_INT(systems_cancel_key(r.s, err, sizeof err), -1);
	CHECK_STR(err, "no key is being made");
	for (int i = 0; i < 5; i++) {
		snprintf(name, sizeof name, "k-%s", types[i]);
		REQUIRE(systems_make_key(r.s, name, types[i], "alice", err, sizeof err) == 0);
		CHECK(strstr(job(&r), "\"done\":false}") != NULL);
		if (i == 0) {
			CHECK_INT(systems_make_key(r.s, "other", types[1], "bob", err, sizeof err), -1);
			CHECK_STR(err, SYSTEMS_KEY_BUSY);
		}
		r.changes = 0;
		wait_job(&r);
		CHECK_INT(r.changes, 1);
		CHECK(strstr(job(&r), "\"done\":true}") != NULL);
		/* the command line is the one the Go tests keep (tests/outbound-keygen-argv.txt) */
		char *args = slurp(path_in(r.run, "fake-args"), &n), *env = slurp(path_in(r.run, "fake-env"), &n);
		REQUIRE(args != NULL && env != NULL);
		bool rsa = types[i][0] == 'r';
		snprintf(want, sizeof want, "-q\n-t\n%s\n-b\n%s\n-m\nPKCS8\n-N\n\n-C\n\n-f\n", rsa ? "rsa" : "ecdsa",
			 types[i] + (rsa ? 4 : 7));
		CHECK(strncmp(args, want, strlen(want)) == 0);
		CHECK(strstr(env, "PATH=/usr/bin:/bin\n") != NULL && strstr(env, "HOME") == NULL);
		free(args);
		free(env);
		/* its public line is the .pub's, with its name */
		char pub[200];
		snprintf(pub, sizeof pub, "keys/made/throwaway-test-key-made-%s-%s.pub", rsa ? "rsa" : "ecdsa", types[i] + (rsa ? 4 : 7));
		char *line = slurp(fixture(pub), &n);
		REQUIRE(line != NULL);
		line[strcspn(line, "\n")] = '\0';
		struct buf keys = {0}, l = {0};
		systems_keys(r.s, &keys);
		buf_addf(&l, "%.*s %s\"", (int)(strrchr(line, ' ') == strchr(line, ' ') ? strlen(line) : (size_t)(strrchr(line, ' ') - line)), line, name);
		CHECK(strstr(buf_str(&keys), buf_str(&l)) != NULL);
		buf_free(&keys);
		buf_free(&l);
		free(line);
		CHECK(systems_key_fingerprint(r.s, name)[0] == 'S');
	}
	CHECK_INT(systems_cancel_key(r.s, err, sizeof err), -1);
	CHECK_STR(err, SYSTEMS_KEY_ALREADY_MADE);
	CHECK_INT(systems_make_key(r.s, "x", "ed25519", "a", err, sizeof err), -1);
	CHECK_STR(err, "the type: one of ecdsa-p384, ecdsa-p521, rsa-4096, rsa-3072, rsa-2048");
	CHECK_INT(systems_make_key(r.s, "job", "rsa-2048", "a", err, sizeof err), -1);
	CHECK_STR(err, "the name \"job\" is kept for the key being made");
	/* what goes wrong */
	static const struct { const char *flag, *want; } bad[] = {
		{"fake-fail", "the key was not made: ssh-keygen failed: ssh-keygen: the key could not be saved"},
		{"fake-otherpub", "the key was not made: the public key ssh-keygen wrote is not its private key's"},
		{"fake-nopub", "the key was not made: ssh-keygen wrote no public key"},
		{"fake-ywrong", "the key was not made: ssh-keygen made a ecdsa-sha2-nistp521 key, not ecdsa-sha2-nistp384"},
	};
	for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
		flag(&r, bad[i].flag, true);
		REQUIRE(systems_make_key(r.s, "bad", "ecdsa-p384", "a", err, sizeof err) == 0);
		wait_job(&r);
		snprintf(want, sizeof want, "\"error\":\"%s\"}", bad[i].want);
		CHECK_STR(strstr(job(&r), "\"error\""), want);
		flag(&r, bad[i].flag, false);
		CHECK_STR(systems_key_fingerprint(r.s, "bad"), "");
	}
	/* a lot said on the way does no harm */
	flag(&r, "fake-flood", true);
	REQUIRE(systems_make_key(r.s, "flood", "ecdsa-p384", "a", err, sizeof err) == 0);
	wait_job(&r);
	CHECK(systems_key_fingerprint(r.s, "flood")[0] == 'S');
	flag(&r, "fake-flood", false);
	/* cancelled, in either half of the making */
	for (int half = 0; half < 2; half++) {
		flag(&r, half ? "fake-yhang" : "fake-hang", true);
		REQUIRE(systems_make_key(r.s, "slow", "ecdsa-p384", "a", err, sizeof err) == 0);
		for (int i = 0; i < 100; i++)
			loop_once(r.l, 10);
		CHECK_INT(systems_make_key(r.s, "SLOW", "ecdsa-p384", "a", err, sizeof err), -1);
		CHECK_INT(systems_cancel_key(r.s, err, sizeof err), 0);
		wait_job(&r);
		CHECK_STR(strstr(job(&r), "\"error\""), "\"error\":\"cancelled\"}");
		flag(&r, half ? "fake-yhang" : "fake-hang", false);
	}
	/* the store freed while one runs: nothing left behind */
	flag(&r, "fake-hang", true);
	REQUIRE(systems_make_key(r.s, "slow", "ecdsa-p384", "a", err, sizeof err) == 0);
	loop_once(r.l, 10);
	systems_free(r.s);
	r.s = NULL;
	DIR *d = opendir(r.run);
	struct dirent *ent;
	while (d != NULL && (ent = readdir(d)) != NULL)
		CHECK(strncmp(ent->d_name, "keygen-", 7) != 0);
	if (d != NULL)
		closedir(d);
	rig_down(&r);
}

TEST(too_long)
{
	struct rig r;
	char err[500];
	REQUIRE(rig_up(&r));
	struct systems_opts o = {.dir = r.dir, .l = r.l, .keygen = r.keygen, .run = r.run, .keygen_ms = 200};
	REQUIRE((r.s = systems_open(&o, err, sizeof err)) != NULL);
	flag(&r, "fake-hang", true);
	REQUIRE(systems_make_key(r.s, "slow", "rsa-4096", "a", err, sizeof err) == 0);
	wait_job(&r);
	CHECK_STR(strstr(job(&r), "\"error\""), "\"error\":\"" SYSTEMS_KEY_TOO_LONG "\"}");
	rig_down(&r);
}

/* The number of keys, the key being made holding its place; and a key's file never kept. */
static int may_rc;

static int may(void *arg, char *err, size_t errlen)
{
	(void)arg;
	snprintf(err, errlen, "not any more");
	return may_rc;
}

TEST(sixteen_keys)
{
	struct rig r;
	char err[500], name[40];
	size_t len;
	REQUIRE(rig_up(&r));
	/* 15 public halves (a restored list) */
	struct buf b = {0};
	buf_adds(&b, "{\"keys\":[");
	for (int i = 0; i < 15; i++)
		buf_addf(&b, "%s{\"name\":\"r%02d\",\"type\":\"imported\",\"public\":\"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFh r%02d\","
			 "\"fingerprint\":\"SHA256:TGIk2D1DFZBKmjWssB2+Qdiona/OUK1TSuWAAHMK+n0\",\"made\":\"2026-12-13T10:00:00Z\",\"by\":\"a\"}", i ? "," : "", i, i);
	buf_adds(&b, "]}");
	put(path_in(r.dir, SYSTEMS_KEYS_FILE), b.p, b.len, 0600);
	buf_free(&b);
	REQUIRE(rig_open(&r, err, sizeof err));
	flag(&r, "fake-hang", true);
	REQUIRE(systems_make_key(r.s, "new", "rsa-2048", "a", err, sizeof err) == 0);
	char *pem = slurp(fixture("keys/throwaway-test-key-ed25519-pkcs8.pem"), &len);
	REQUIRE(pem != NULL);
	CHECK_INT(systems_import_key(r.s, "one-more", pem, len, "a", NULL, on_import, &r, err, sizeof err), -1);
	CHECK_STR(err, "the unit has 16 keys already: remove one first");
	CHECK_INT(systems_import_key(r.s, "NEW", pem, len, "a", NULL, on_import, &r, err, sizeof err), -1);
	CHECK_STR(err, "a key new is being made");
	/* one of the public halves replaced by the whole key */
	r.answered = false;
	CHECK_INT(systems_import_key(r.s, "R03", pem, len, "a", NULL, on_import, &r, err, sizeof err), 0);
	CHECK_INT(systems_import_key(r.s, "R04", pem, len, "a", NULL, on_import, &r, err, sizeof err), -1);
	CHECK_STR(err, "another key is being read: try again in a moment");
	wait_for(&r, &r.answered);
	CHECK(systems_key_fingerprint(r.s, "r03")[0] == 'S');
	/* too little memory: said, and nothing started */
	const char *was = sysproc_meminfo;
	sysproc_meminfo = "/nonexistent";
	snprintf(name, sizeof name, "R05");
	char *other = slurp(fixture("keys/throwaway-test-key-ed25519-openssh"), &len);
	CHECK_INT(systems_import_key(r.s, name, other, len, "a", NULL, on_import, &r, err, sizeof err), -1);
	CHECK_STR(err, SYSPROC_NO_ROOM);
	sysproc_meminfo = was;
	/* the asker's right looked at just before it is written: without it nothing is kept */
	r.answered = false;
	may_rc = -1;
	CHECK_INT(systems_import_key(r.s, name, other, len, "a", may, on_import, &r, err, sizeof err), 0);
	r.out.len = 0;
	wait_for(&r, &r.answered);
	CHECK_STR(buf_str(&r.out), "error not any more\n");
	CHECK_STR(systems_key_fingerprint(r.s, name), "");
	may_rc = 0;
	r.answered = false;
	CHECK_INT(systems_import_key(r.s, name, other, len, "a", may, on_import, &r, err, sizeof err), 0);
	wait_for(&r, &r.answered);
	CHECK(systems_key_fingerprint(r.s, name)[0] == 'S');
	/* the store freed first: its asker is told */
	r.answered = false;
	CHECK_INT(systems_remove_key(r.s, name, "a", err, sizeof err), 0);
	CHECK_INT(systems_import_key(r.s, name, other, len, "a", may, on_import, &r, err, sizeof err), 0);
	r.out.len = 0;
	systems_free(r.s);
	r.s = NULL;
	CHECK_STR(buf_str(&r.out), "error the unit's service is stopping\n");
	free(other);
	free(pem);
	rig_down(&r);
}

/* A key pasted into a system's own form before the key store is not carried over: said, and
 * taken out of the file (a ruling: no build of this service ever wrote one). */
TEST(pasted_key_dropped)
{
	struct rig r;
	char err[500];
	size_t n;
	REQUIRE(rig_up(&r));
	static const char defs[] = "{\"systems\":[{\"n\":101,\"name\":\"a\",\"host\":\"h\",\"tcp_port\":22,\"username\":\"u\"}]}";
	static const char sec[] = "{\"systems\":{\"101\":{\"password\":\"pw\",\"key\":\"PASTED\",\"host\":\"h\",\"tcp_port\":22,\"username\":\"u\"}}}";
	put(path_in(r.dir, SYSTEMS_FILE), defs, sizeof defs - 1, 0600);
	put(path_in(r.dir, SYSTEMS_SECRETS_FILE), sec, sizeof sec - 1, 0600);
	REQUIRE(rig_open(&r, err, sizeof err));
	CHECK_STR(buf_str(&r.out), "audit -|system NET-A's saved key was not moved to the keys, and is removed: paste it again under Keys|0||true\n");
	struct syscreds c;
	CHECK_INT(systems_credentials(r.s, 101, &c, err, sizeof err), 1);
	CHECK_STR(c.password, "pw");
	CHECK_STR(c.key, "");
	char *s = slurp(path_in(r.dir, SYSTEMS_SECRETS_FILE), &n);
	REQUIRE(s != NULL);
	CHECK(strstr(s, "PASTED") == NULL && strstr(s, "\"pw\"") != NULL);
	free(s);
	rig_down(&r);
}

/* A change that cannot be written changes nothing. */
TEST(cannot_write)
{
	struct rig r;
	char err[500];
	int rc = 0;
	REQUIRE(rig_up(&r) && rig_open(&r, err, sizeof err));
	const char *one = "{\"n\":101,\"name\":\"a\",\"host\":\"h\",\"tcp_port\":22,\"username\":\"u\"}";
	const char *two = "{\"n\":101,\"name\":\"b\",\"host\":\"h2\",\"tcp_port\":22,\"username\":\"u\"}";
	REQUIRE(set_json(&r, one, "a", err, sizeof err, &rc) && rc == 0);
	REQUIRE(systems_set_password(r.s, 101, "pw", err, sizeof err) == 0);
	struct buf before = {0}, after = {0};
	systems_views(r.s, &before);
	char away[1200];
	snprintf(away, sizeof away, "%s.away", r.dir);
	REQUIRE(rename(r.dir, away) == 0); /* no directory to write in */
	r.changes = 0;
	CHECK(set_json(&r, two, "a", err, sizeof err, &rc) && rc == -1);
	CHECK_INT(systems_set_password(r.s, 101, "other", err, sizeof err), -1);
	CHECK_INT(systems_pin(r.s, 101, "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQC7", err, sizeof err), -1);
	bool gone = true;
	CHECK_INT(systems_remove(r.s, 101, "a", &gone, err, sizeof err), -1);
	CHECK(!gone);
	CHECK_INT(r.changes, 0);
	systems_views(r.s, &after);
	CHECK_STR(buf_str(&after), buf_str(&before));
	struct syscreds c;
	CHECK_INT(systems_credentials(r.s, 101, &c, err, sizeof err), 1);
	CHECK_STR(c.password, "pw");
	REQUIRE(rename(away, r.dir) == 0);
	buf_free(&before);
	buf_free(&after);
	rig_down(&r);
}

static const char *bad_file; /* a write of this one fails: its folder's name is given away */
static char bad_dir[1200];

static void step(void *arg, const char *what, const char *path)
{
	struct rig *r = arg;
	/* the first file is there: from now on nothing can be written */
	if (strcmp(what, "create") == 0 && strstr(path, ".systems-secrets.json") == NULL && bad_file != NULL)
		bad_file = "next";
	else if (strcmp(what, "create") == 0 && bad_file != NULL && strcmp(bad_file, "next") == 0) {
		snprintf(bad_dir, sizeof bad_dir, "%s.away", r->dir);
		rename(r->dir, bad_dir);
		bad_file = NULL;
	}
}

/* The definition written and the secrets after it not: the change is made, and what was lost
 * is said. */
TEST(second_file_fails)
{
	struct rig r;
	char err[500];
	int rc = 0;
	struct syscreds c;
	REQUIRE(rig_up(&r) && rig_open(&r, err, sizeof err));
	const char *one = "{\"n\":101,\"name\":\"a\",\"host\":\"h\",\"tcp_port\":22,\"username\":\"u\"}";
	const char *moved = "{\"n\":101,\"name\":\"a\",\"host\":\"h2\",\"tcp_port\":22,\"username\":\"u\"}";
	REQUIRE(set_json(&r, one, "a", err, sizeof err, &rc) && rc == 0);
	REQUIRE(systems_set_password(r.s, 101, "pw", err, sizeof err) == 0);
	for (int k = 0; k < 2; k++) {
		r.changes = 0;
		buf_free(&r.out);
		r.out = (struct buf){0};
		bad_file = "";
		safefile_set_step(step, &r);
		if (k == 0) {
			CHECK(set_json(&r, moved, "a", err, sizeof err, &rc) && rc == -1);
			CHECK(strncmp(err, "system NET-A changed, but its password could not be kept: ", 58) == 0);
			CHECK_STR(systems_def(r.s, 101)->host, "h2");
			CHECK_INT(systems_credentials(r.s, 101, &c, err, sizeof err), 0);
			CHECK(strstr(buf_str(&r.out), "system NET-A changed: a, h2, u") != NULL);
		} else {
			bool gone = false;
			CHECK_INT(systems_remove(r.s, 101, "a", &gone, err, sizeof err), -1);
			CHECK(gone && systems_def(r.s, 101) == NULL);
			CHECK(strncmp(err, "system NET-A removed, but its secrets file was not written again: ", 66) == 0);
			CHECK_STR(buf_str(&r.out), "");
		}
		CHECK_INT(r.changes, 1);
		CHECK(bad_file == NULL);
		safefile_set_step(NULL, NULL);
		REQUIRE(rename(bad_dir, r.dir) == 0);
		REQUIRE(systems_def(r.s, 101) == NULL || systems_set_password(r.s, 101, "pw", err, sizeof err) == 0);
	}
	rig_down(&r);
}

static int free_steps, held_steps;

static void is_held(void *arg, const char *what, const char *path)
{
	(void)what;
	int fd = open(((struct rig *)arg)->dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (strstr(path, "system") != NULL)
		*(flock(fd, LOCK_SH | LOCK_NB) == 0 ? &free_steps : &held_steps) += 1;
	close(fd);
}

/* The folder is held over all the files of a change: who looks at them meanwhile (a copy of the
 * settings) waits, and never finds some from before it and some from after. */
TEST(files_of_one_moment)
{
	struct rig r;
	char err[500];
	int rc = 0;
	REQUIRE(rig_up(&r) && rig_open(&r, err, sizeof err));
	REQUIRE(set_json(&r, "{\"n\":101,\"name\":\"a\",\"host\":\"h\",\"tcp_port\":22,\"username\":\"u\"}", "a", err, sizeof err, &rc) && rc == 0);
	REQUIRE(systems_set_password(r.s, 101, "pw", err, sizeof err) == 0);
	safefile_set_step(is_held, &r);
	REQUIRE(set_json(&r, "{\"n\":101,\"name\":\"a\",\"host\":\"h2\",\"tcp_port\":22,\"username\":\"u\"}", "a", err, sizeof err, &rc) && rc == 0);
	safefile_set_step(NULL, NULL);
	CHECK(held_steps >= 2);
	CHECK_INT(free_steps, 0);
	int fd = open(r.dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	CHECK(fd >= 0 && flock(fd, LOCK_EX | LOCK_NB) == 0); /* and let go */
	close(fd);
	rig_down(&r);
}

static atomic_bool stopped;
static atomic_int reached;

static void stand_still(void *arg, const char *what, const char *path)
{
	(void)arg;
	(void)path;
	if (strcmp(what, "create") != 0)
		return;
	atomic_fetch_add(&reached, 1);
	while (atomic_load(&stopped))
		usleep(1000);
}

/* A key's save while the flash stands still: the loop goes on, the key is there only once it is
 * written, and it can no longer be cancelled. */
TEST(key_saved_beside_the_loop)
{
	struct rig r;
	char err[500];
	REQUIRE(rig_up(&r));
	r.saver = saver_new(r.l);
	REQUIRE(r.saver != NULL && rig_open(&r, err, sizeof err));
	atomic_store(&stopped, true);
	atomic_store(&reached, 0);
	safefile_set_step(stand_still, NULL);
	REQUIRE(systems_make_key(r.s, "k", "ecdsa-p384", "alice", err, sizeof err) == 0);
	for (int i = 0; i < 3000 && atomic_load(&reached) == 0; i++)
		loop_once(r.l, 10);
	CHECK_INT(atomic_load(&reached), 1);
	for (int i = 0; i < 5; i++)
		loop_once(r.l, 10);
	CHECK(systems_key_making(r.s));
	CHECK_STR(systems_key_fingerprint(r.s, "k"), "");
	CHECK_INT(systems_cancel_key(r.s, err, sizeof err), -1);
	CHECK_STR(err, SYSTEMS_KEY_ALREADY_MADE);
	CHECK_INT(systems_make_key(r.s, "k2", "ecdsa-p384", "alice", err, sizeof err), -1);
	CHECK_STR(err, SYSTEMS_KEY_BUSY);
	atomic_store(&stopped, false);
	wait_job(&r);
	CHECK(systems_key_fingerprint(r.s, "k")[0] == 'S');
	/* and one whose save is in hand when the store ends is on the flash */
	atomic_store(&reached, 0);
	atomic_store(&stopped, true);
	REQUIRE(systems_make_key(r.s, "k3", "ecdsa-p384", "alice", err, sizeof err) == 0);
	for (int i = 0; i < 3000 && atomic_load(&reached) == 0; i++)
		loop_once(r.l, 10);
	atomic_store(&stopped, false);
	systems_free(r.s);
	r.s = NULL;
	safefile_set_step(NULL, NULL);
	size_t n;
	char *f = slurp(path_in(r.dir, SYSTEMS_KEYS_FILE), &n);
	CHECK(f != NULL && strstr(f, "\"k3\"") != NULL);
	free(f);
	saver_free(r.saver);
	rig_down(&r);
}

TEST(broken_and_clash)
{
	struct rig r;
	char err[500];
	int rc = 0;
	REQUIRE(rig_up(&r));
	static const char defs[] = "{\"systems\":[{\"n\":105,\"name\":\"a\",\"host\":\"h\",\"tcp_port\":22,\"username\":\"u\"}]}";
	put(path_in(r.dir, SYSTEMS_FILE), defs, sizeof defs - 1, 0600);
	put(path_in(r.dir, SYSTEMS_SECRETS_FILE), "x", 1, 0600);
	CHECK(!rig_open(&r, err, sizeof err));
	struct systems_opts o = {.dir = r.dir, .l = r.l};
	REQUIRE((r.s = systems_broken(&o, err)) != NULL);
	CHECK(strstr(systems_err(r.s), "not the systems' secrets as the service writes them") != NULL);
	CHECK_INT(systems_count(r.s), 0);
	CHECK(set_json(&r, "{\"n\":101,\"name\":\"a\"}", "a", err, sizeof err, &rc) && rc == -1);
	CHECK(strncmp(err, "the defined systems could not be loaded, and cannot be changed: ", 64) == 0);
	CHECK_INT(systems_set_password(r.s, 105, "x", err, sizeof err), -1);
	CHECK_INT(systems_pin(r.s, 105, "", err, sizeof err), -1);
	CHECK_INT(systems_remove(r.s, 105, "a", NULL, err, sizeof err), -1);
	CHECK_INT(systems_make_key(r.s, "k", "rsa-2048", "a", err, sizeof err), -1);
	CHECK_INT(systems_remove_key(r.s, "k", "a", err, sizeof err), -1);
	/* the serial ports' check goes by the file then */
	CHECK_INT(systems_ssh_clash(r.s, r.dir, 2, 3105, err, sizeof err), -1);
	CHECK_STR(err, "SSH to port 2 and NET-E would both be on TCP port 3105");
	CHECK_INT(systems_ssh_clash(r.s, r.dir, 2, 3002, err, sizeof err), 0);
	CHECK_INT(systems_ssh_clash(NULL, r.dir, 2, 0, err, sizeof err), 0);
	/* what a restore checks */
	struct sysdef *d;
	int n;
	CHECK_INT(sysdefs_parse("systems.json", defs, sizeof defs - 1, &d, &n, err, sizeof err), 0);
	CHECK_INT(n, 1);
	sysdefs_free(d, n);
	CHECK_INT(sysdefs_parse("systems.json", "{", 1, &d, &n, err, sizeof err), -1);
	CHECK_STR(err, "systems.json: unexpected end of JSON input");
	CHECK_INT(syskeys_check("system-keys.json", "{}", 2, err, sizeof err), 0);
	CHECK_INT(syskeys_check("system-keys.json", "[]", 2, err, sizeof err), -1);
	rig_down(&r);
}

/* ---- the permanent ids (Go's id_test.go) ---- */

struct ids {
	char id[4][SYSID_LEN]; /* of 101 to 104, "" for no system */
};

static struct ids ids_of(const struct systems *s)
{
	struct ids out = {0};
	for (int i = 0; i < 4; i++) {
		const struct sysdef *d = systems_def(s, 101 + i);
		if (d == NULL)
			continue;
		CHECK(sysid_valid(d->id));
		for (int k = 0; k < i; k++)
			CHECK(strcmp(out.id[k], d->id) != 0);
		snprintf(out.id[i], SYSID_LEN, "%s", d->id);
	}
	return out;
}

static bool same_id(const struct ids *a, const struct ids *b, int n)
{
	return a->id[n - 101][0] != '\0' && strcmp(a->id[n - 101], b->id[n - 101]) == 0;
}

static void set_ok(struct rig *r, const char *json)
{
	char err[500] = "";
	int rc = -1;
	CHECK(set_json(r, json, "admin", err, sizeof err, &rc) && rc == 0);
	CHECK_STR(err, "");
}

#define SYS_A "{\"n\":101,\"name\":\"a\",\"host\":\"a.example\",\"tcp_port\":22,\"username\":\"u\",\"ssh_off\":true}"
#define SYS_B "{\"n\":102,\"name\":\"b\",\"host\":\"b.example\",\"tcp_port\":22,\"username\":\"u\",\"ssh_off\":true}"
#define SYS_C "{\"n\":103,\"name\":\"c\",\"host\":\"c.example\",\"tcp_port\":23,\"ssh_off\":true,\"protocol\":\"telnet\"}"

static struct ids three(struct rig *r)
{
	char err[500];
	CHECK(rig_up(r));
	CHECK_INT(unitid_ensure(r->dir, err, sizeof err), 0);
	if (!rig_open(r, err, sizeof err)) {
		CHECK_STR(err, "opened");
		exit(1);
	}
	set_ok(r, SYS_A);
	set_ok(r, SYS_B);
	set_ok(r, SYS_C);
	return ids_of(r->s);
}

static char *text_of(struct rig *r, const char *file)
{
	size_t len;
	char *t = slurp(path_in(r->dir, file), &len);
	return t != NULL ? t : strdup("");
}

static void put_text(struct rig *r, const char *file, const char *t)
{
	put(path_in(r->dir, file), t, strlen(t), 0600);
}

/* The file as a con-ng from before the ids and the protocols writes it, with what replaced by with. */
static void older(struct rig *r, const char *what, const char *with)
{
	char *t = text_of(r, SYSTEMS_FILE), *p;
	static const char *const drop[] = {",\n      \"id\": \"", ",\n      \"protocol\": \""};
	for (int i = 0; i < 2; i++)
		while ((p = strstr(t, drop[i])) != NULL) {
			char *end = strchr(p + strlen(drop[i]), '"') + 1;
			memmove(p, end, strlen(end) + 1);
		}
	struct buf b = {0};
	replace_all(&b, t, what, with);
	put_text(r, SYSTEMS_FILE, buf_str(&b));
	buf_free(&b);
	free(t);
}

static struct ids again(struct rig *r)
{
	char err[500] = "";
	if (!rig_open(r, err, sizeof err))
		CHECK_STR(err, "opened");
	return r->s != NULL ? ids_of(r->s) : (struct ids){0};
}

TEST(ids_kept)
{
	struct rig r;
	struct ids was = three(&r), now;
	struct stat a, b;
	older(&r, "\"name\": \"a\"", "\"name\": \"renamed\"");
	now = again(&r);
	CHECK(same_id(&was, &now, 101) && same_id(&was, &now, 102) && same_id(&was, &now, 103));
	CHECK(stat(path_in(r.dir, SYSTEMS_FILE), &a) == 0);
	now = again(&r); /* nothing is written twice */
	CHECK(stat(path_in(r.dir, SYSTEMS_FILE), &b) == 0 && a.st_ino == b.st_ino);
	older(&r, "b.example", "other.example");
	now = again(&r);
	CHECK(same_id(&was, &now, 101) && !same_id(&was, &now, 102) && same_id(&was, &now, 103));
	was = now;
	set_ok(&r, "{\"n\":101,\"name\":\"a\",\"host\":\"moved.example\",\"tcp_port\":22,\"username\":\"u\",\"ssh_off\":true}");
	older(&r, "none", "none");
	now = again(&r);
	CHECK(same_id(&was, &now, 101) && same_id(&was, &now, 102) && same_id(&was, &now, 103));
	/* in no answer of the unit's own */
	struct buf v = {0};
	systems_views(r.s, &v);
	CHECK(strstr(buf_str(&v), now.id[0]) == NULL && strstr(buf_str(&v), "\"id\"") == NULL);
	buf_free(&v);
	rig_down(&r);
}

TEST(ids_not_given_twice)
{
	struct rig r;
	char err[500];
	struct ids was = three(&r), now;
	char *kept = text_of(&r, SYSTEMS_IDS_FILE), *t;
	CHECK_INT(systems_remove(r.s, 102, "admin", NULL, err, sizeof err), 0);
	t = text_of(&r, SYSTEMS_IDS_FILE);
	CHECK(strstr(kept, was.id[1]) != NULL && strstr(t, was.id[1]) == NULL);
	free(t);
	set_ok(&r, SYS_B);
	put_text(&r, SYSTEMS_IDS_FILE, kept); /* power lost between the two */
	now = again(&r);
	CHECK(same_id(&was, &now, 101) && !same_id(&was, &now, 102) && same_id(&was, &now, 103));
	free(kept);
	rig_down(&r);
}

static int said;
static char said_last[600];
static void on_log(const char *line)
{
	said++;
	snprintf(said_last, sizeof said_last, "%s", line);
}

TEST(ids_damaged)
{
	struct rig r;
	char err[500];
	struct ids was = three(&r), now;
	char *good = text_of(&r, SYSTEMS_IDS_FILE), *defs = text_of(&r, SYSTEMS_FILE), *t;
	struct stat st;
	CHECK(strstr(good, "example") == NULL);
	CHECK(stat(path_in(r.dir, SYSTEMS_IDS_FILE), &st) == 0 && (st.st_mode & 0777) == 0600);
	struct buf twice = {0};
	replace_all(&twice, good, was.id[1], was.id[0]);
	const char *const bad[] = {"", "{\"systems\":[{", "[]", "{\"systems\":3}", "{\"systems\":[3]}", buf_str(&twice)};
	for (size_t i = 0; i < sizeof bad / sizeof *bad; i++) {
		put_text(&r, SYSTEMS_IDS_FILE, bad[i]);
		now = again(&r);
		CHECK(same_id(&was, &now, 101) && same_id(&was, &now, 102) && same_id(&was, &now, 103));
		t = text_of(&r, SYSTEMS_IDS_FILE);
		CHECK_STR(t, good);
		free(t);
	}
	buf_free(&twice);
	/* ids that cannot be used in the definitions */
	const char *const ids[] = {"x", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", was.id[0]};
	for (int i = 0; i < 3; i++) {
		struct buf b = {0}, want = {0};
		replace_all(&b, defs, was.id[1], ids[i]);
		put_text(&r, SYSTEMS_FILE, buf_str(&b));
		unlink(path_in(r.dir, SYSTEMS_IDS_FILE));
		systems_free(r.s);
		struct systems_opts o = {.dir = r.dir, .l = r.l, .log = on_log};
		said = 0;
		r.s = systems_open(&o, err, sizeof err);
		REQUIRE(r.s != NULL);
		now = ids_of(r.s);
		CHECK(same_id(&was, &now, 101) && !same_id(&was, &now, 102) && same_id(&was, &now, 103));
		CHECK_INT(said, 1);
		CHECK_STR(said_last, "system NET-B had an id that cannot be used, and has a new one: a mothership takes it for another system");
		replace_all(&want, defs, was.id[1], now.id[1]);
		t = text_of(&r, SYSTEMS_FILE);
		CHECK_STR(t, buf_str(&want));
		free(t);
		buf_free(&b);
		buf_free(&want);
	}
	free(good);
	free(defs);
	rig_down(&r);
}

TEST(ids_restored)
{
	struct rig r;
	char err[500] = "", to[1200];
	struct ids was = three(&r), now;
	char *defs = text_of(&r, SYSTEMS_FILE);
	snprintf(to, sizeof to, "%s/restore", r.dir);
	CHECK_INT(mkdir(to, 0700), 0);
	struct buf b = {0};
	replace_all(&b, defs, was.id[0], "abababababababababababababababab"); /* another id, the same system */
	put(path_in(to, SYSTEMS_FILE), buf_str(&b), b.len, 0600);
	CHECK_INT(systems_restored_ids(r.dir, to, err, sizeof err), 0);
	size_t len;
	char *t = slurp(path_in(to, SYSTEMS_FILE), &len);
	CHECK_STR(t, defs);
	free(t);
	buf_free(&b);
	/* one from before the ids */
	older(&r, "none", "none");
	t = text_of(&r, SYSTEMS_FILE);
	put(path_in(to, SYSTEMS_FILE), t, strlen(t), 0600);
	free(t);
	CHECK_INT(systems_restored_ids(r.dir, to, err, sizeof err), 0);
	t = slurp(path_in(to, SYSTEMS_FILE), &len);
	put_text(&r, SYSTEMS_FILE, t);
	free(t);
	now = again(&r);
	CHECK(same_id(&was, &now, 101) && same_id(&was, &now, 102) && same_id(&was, &now, 103));
	free(defs);
	rig_down(&r);
}

/* The mark is Go's (TestIDsMark). */
TEST(ids_mark)
{
	struct sysdef d;
	char m[SYSID_MARK_LEN];
	REQUIRE(sysdef_init(&d) == 0);
	d.n = 101;
	d.tcp_port = 22;
	sysdef_text(&d.host, "a.example");
	sysid_mark("0123456789abcdef0123456789abcdef", &d, m);
	CHECK_STR(m, "37c8ab6a6d85c314c52251498fd078241f4c64bd61eb352d238334c6df7923089a769ff6fde337875d2429ece99681b0");
	sysdef_free(&d);
}
