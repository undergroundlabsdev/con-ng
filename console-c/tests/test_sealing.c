/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * sealing: the stored logins encrypted with the unit's master key, by the real con-key ($CON_KEY)
 * and con-aaa-tls ($CON_AAA: make check). fixtures/sealed/state is one state folder in either form,
 * made by the Go service (console/cmd/con-consoled/reform_shared_test.go): what this service makes
 * of it is what that one does, byte for byte.
 */
#include "t.h"

#define TFIX_DIR "sealed"
#include "tfix.h"

#include <dirent.h>
#include <limits.h>

#include "aaacfg.h"
#include "consoled.h"
#include "offbox.h"
#include "sealing.h"
#include "settings.h"
#include "sshkey.h"
#include "systems.h"

static char run_dir[1024], state[1024];

static void form(const char *word)
{
	char s[40];
	snprintf(s, sizeof s, "%s\n\n", word);
	put(path_in(run_dir, "key/form"), s, strlen(s), 0600);
}

/* The unit whose key is the byte b (0: none), as Go's masterkeytest.New. */
static void unit(int b, const char *word)
{
	char k[40];
	memset(k, b, sizeof k);
	k[0] = 0;
	k[1] = 1;
	unlink(path_in(run_dir, "key/settings"));
	put(path_in(run_dir, "key/state"), "", 0, 0644); /* con-key load has been here */
	if (b != 0)
		put(path_in(run_dir, "key/settings"), k, sizeof k, 0600);
	form(word);
}

static bool up(int b, const char *word)
{
	if (getenv("CON_KEY") == NULL || getenv("CON_AAA") == NULL) {
		t_skip("no con-key to start");
		return false;
	}
	const char *d = t_tmpdir();
	snprintf(run_dir, sizeof run_dir, "%.900s/run", d);
	snprintf(state, sizeof state, "%.900s/state", d);
	if (mkdir(run_dir, 0755) != 0 || mkdir(path_in(run_dir, "key"), 0755) != 0 || mkdir(state, 0700) != 0)
		abort();
	setenv("CON_NG_RUN", run_dir, 1);
	unit(b, word);
	return true;
}

static void take(const char *which)
{
	char from[PATH_MAX], cmd[3 * PATH_MAX];
	snprintf(from, sizeof from, "state/%s", which);
	snprintf(cmd, sizeof cmd, "rm -rf '%s' && cp -r '%s' '%s' && chmod 700 '%s' && chmod 600 '%s'/*", state, fixture(from), state, state, state);
	if (!CHECK_INT(system(cmd), 0))
		abort();
}

/* con-consoled reform, as key-form runs it: its exit status; what it printed in said. */
static char said[4000];

static int reform(void)
{
	char out[1100];
	snprintf(out, sizeof out, "%s/out", run_dir);
	fflush(NULL);
	pid_t pid = fork();
	if (pid == 0) {
		int o = open(out, O_WRONLY | O_CREAT | O_TRUNC, 0600);
		dup2(o, 1);
		char *argv[] = {"con-consoled", "-state", state, "reform", NULL};
		int rc = con_consoled_main(4, argv);
		fflush(NULL);
		_exit(rc);
	}
	int st = 0;
	waitpid(pid, &st, 0);
	char *s = slurp(out, NULL);
	snprintf(said, sizeof said, "%s", s != NULL ? s : "");
	free(s);
	return WIFEXITED(st) ? WEXITSTATUS(st) : 128;
}

static int count(const char *dir)
{
	int n = 0;
	DIR *d = opendir(dir);
	for (struct dirent *e; d != NULL && (e = readdir(d)) != NULL;)
		n += e->d_name[0] != '.';
	if (d != NULL)
		closedir(d);
	return n;
}

/* The state folder is the fixture's in clear. */
static void is_clear(void)
{
	char dir[3000];
	snprintf(dir, sizeof dir, "%s", fixture("state/clear"));
	CHECK_INT(count(state), count(dir));
	DIR *d = opendir(dir);
	REQUIRE(d != NULL);
	for (struct dirent *e; (e = readdir(d)) != NULL;) {
		if (e->d_name[0] == '.')
			continue;
		char *want = slurp(path_in(dir, e->d_name), NULL), *got = slurp(path_in(state, e->d_name), NULL);
		if (!CHECK_STR(got != NULL ? got : "(none)", want))
			fprintf(stderr, "  %s\n", e->d_name);
		free(want);
		free(got);
	}
	closedir(d);
}

static void nowhere(const char *text)
{
	DIR *d = opendir(state);
	REQUIRE(d != NULL);
	for (struct dirent *e; (e = readdir(d)) != NULL;) {
		if (e->d_name[0] == '.')
			continue;
		char *got = slurp(path_in(state, e->d_name), NULL);
		if (got != NULL && !CHECK(strstr(got, text) == NULL))
			fprintf(stderr, "  %s holds %s\n", e->d_name, text);
		free(got);
	}
	closedir(d);
}

static const char *const secrets[] = {"fixture password", "fixture key", "fixture secret", "PRIVATE KEY"};

static void is_sealed(void)
{
	for (size_t i = 0; i < sizeof secrets / sizeof *secrets; i++)
		nowhere(secrets[i]);
	CHECK(access(path_in(state, SYSTEMS_SEALED_FILE), F_OK) == 0);
	CHECK(access(path_in(state, OFFBOX_SEALED_FILE), F_OK) == 0);
}

TEST(seal_and_open)
{
	if (!up(1, "sealed"))
		return;
	struct sealing s = {0}, o = {0};
	const char *const bind[] = {"a", "", "b c", NULL}, *const other[] = {"a", "", "b", NULL};
	enum sealing_why why;
	size_t n;
	for (int i = 0; i < 3; i++) { /* a conversation with one con-key */
		static const char text[] = "x\0y\n\xff";
		char *v = sealing_seal(&s, "k", bind, text, sizeof text - 1);
		REQUIRE(v != NULL);
		char *b = sealing_open(&o, "k", bind, v, &n, &why);
		CHECK(b != NULL && n == sizeof text - 1 && memcmp(b, text, n) == 0);
		CHECK_INT(why, SEALING_OK);
		free(b);
		CHECK(sealing_open(&o, "k", other, v, &n, &why) == NULL);
		CHECK_INT(why, SEALING_DAMAGED);
		CHECK(sealing_open(&o, "l", bind, v, &n, &why) == NULL);
		CHECK(sealing_open(&o, "k", bind, "con-ng:1:x\ny", &n, &why) == NULL);
		if (i == 2) {
			sealing_end(&o);
			unit(2, "sealed");
			CHECK(sealing_open(&o, "k", bind, v, &n, &why) == NULL);
			CHECK_INT(why, SEALING_OTHER_KEY);
			sealing_end(&o);
			unit(0, "sealed");
			CHECK(sealing_open(&o, "k", bind, v, &n, &why) == NULL);
			CHECK_INT(why, SEALING_NO_KEY);
			sealing_end(&s);
			CHECK(sealing_seal(&s, "k", bind, "x", 1) == NULL);
		}
		free(v);
	}
	sealing_end(&s);
	sealing_end(&o);
	setenv("CON_KEY", "/nonexistent", 1);
	unit(1, "sealed");
	CHECK(sealing_seal(&s, "k", bind, "x", 1) == NULL);
	CHECK(sealing_open(&o, "k", bind, "con-ng:1:x", &n, &why) == NULL);
	CHECK_INT(why, SEALING_FAILED);
}

/* A folder as the Go service left it, either form, and back. */
TEST(as_go)
{
	if (!up(1, "clear"))
		return;
	take("sealed");
	CHECK_INT(reform(), 0);
	is_clear();
	for (int i = 0; i < 2; i++) {
		form("sealed");
		CHECK_INT(reform(), 0);
		CHECK_STR(said, "");
		is_sealed();
		CHECK_INT(reform(), 0);
		is_sealed();
		form("clear");
		CHECK_INT(reform(), 0);
		is_clear();
	}
}

/* The service's own stores use the sealed values, and write in the form wanted. */
TEST(stores)
{
	if (!up(1, "sealed"))
		return;
	take("sealed");
	char err[1024] = "";
	const struct systems_opts so = {.dir = state};
	struct systems *s = systems_open(&so, err, sizeof err);
	REQUIRE(s != NULL);
	struct syscreds c;
	CHECK(systems_credentials(s, 101, &c, err, sizeof err) >= 0);
	CHECK_STR(c.password, "fixture password <1> \"\xc3\xa4\"");
	CHECK(strstr(c.key, "PRIVATE KEY") != NULL);
	CHECK_INT(systems_set_password(s, 101, "another password", err, sizeof err), 0);
	nowhere("another password");
	nowhere("PRIVATE KEY");
	form("clear");
	CHECK_INT(systems_set_password(s, 101, "a third password", err, sizeof err), 0);
	systems_free(s);
	CHECK(access(path_in(state, SYSTEMS_SEALED_FILE), F_OK) != 0);
	char *t = slurp(path_in(state, SYSTEMS_SECRETS_FILE), NULL);
	CHECK(t != NULL && strstr(t, "a third password") != NULL && strstr(t, "PRIVATE KEY") != NULL);
	free(t);
	struct aaacfg a;
	for (int i = 0; i < 2; i++) {
		CHECK_INT(aaacfg_load(path_in(state, AAA_FILE), &a, err, sizeof err), 0);
		CHECK_STR(a.secret, "fixture secret & <3>");
		CHECK(!aaacfg_lost(&a));
	}
	aaacfg_wipe(&a);
}

/* What another unit's key sealed is never taken for "none": it is said, kept, and asked for again;
 * nothing of it is used. */
TEST(lost)
{
	if (!up(1, "clear"))
		return;
	take("sealed");
	for (int k = 0; k < 2; k++) {
		unit(k == 0 ? 2 : 0, "clear");
		CHECK_INT(reform(), 3);
		CHECK_STR(said, "the password of NET-A (core-switch)\nthe key LAB\nthe off-box backup's login\n"
				"the shared secret of the login servers\nthe private key for the login servers\n");
		is_sealed();
	}
	unit(2, "sealed");
	CHECK_INT(reform(), 3);
	char err[1024] = "";
	const struct systems_opts so = {.dir = state};
	struct systems *s = systems_open(&so, err, sizeof err);
	REQUIRE(s != NULL);
	struct syscreds c;
	struct buf b = {0};
	CHECK_INT(systems_credentials(s, 101, &c, err, sizeof err), -1);
	CHECK(strstr(err, SYSTEMS_LOGIN_LOST) != NULL);
	systems_view(s, 101, &b);
	CHECK(strstr(buf_str(&b), "\"password_set\":false") != NULL && strstr(buf_str(&b), "\"login_lost\":\"it was encrypted by another unit") != NULL);
	buf_free(&b);
	CHECK_INT(systems_set_password(s, 101, "entered again", err, sizeof err), 0);
	CHECK_INT(systems_credentials(s, 101, &c, err, sizeof err), -1); /* its key, still */
	systems_free(s);
	struct aaacfg a;
	CHECK_INT(aaacfg_load(path_in(state, AAA_FILE), &a, err, sizeof err), 0);
	CHECK(aaacfg_lost(&a) && a.secret[0] == '\0');
	CHECK_INT(aaacfg_save(path_in(state, AAA_FILE), &a, err, sizeof err), 0);
	aaacfg_wipe(&a);
	/* the unit whose key it is reads all but what was entered on the other */
	unit(1, "clear");
	CHECK_INT(reform(), 3);
	CHECK_STR(said, "the password of NET-A (core-switch)\n");
	char *t = slurp(path_in(state, SYSTEMS_SECRETS_FILE), NULL); /* one that is lost keeps no other sealed */
	CHECK(t != NULL && strstr(t, "PRIVATE KEY") != NULL);
	free(t);
	CHECK_INT(aaacfg_load(path_in(state, AAA_FILE), &a, err, sizeof err), 0);
	CHECK_STR(a.secret, "fixture secret & <3>");
}

/* A system that was not unpacked whole reads the logins, and writes no store: whatever form is wanted. */
TEST(not_whole)
{
	static const char *const has[] = {"sealed", "clear"}, *const wants[] = {"clear", "sealed"};
	if (!up(1, "clear"))
		return;
	for (int i = 0; i < 2; i++) {
		char err[1024] = "", cmd[3 * PATH_MAX], from[64];
		form(wants[i]);
		take(has[i]);
		snprintf(cmd, sizeof cmd, "echo cut > '%s/not-whole'", run_dir);
		CHECK_INT(system(cmd), 0);
		CHECK_INT(reform(), 1);
		const struct systems_opts so = {.dir = state};
		struct systems *s = systems_open(&so, err, sizeof err);
		REQUIRE(s != NULL);
		struct syscreds c;
		CHECK(systems_credentials(s, 101, &c, err, sizeof err) >= 0);
		CHECK_STR(c.password, "fixture password <1> \"\xc3\xa4\"");
		CHECK_INT(systems_set_password(s, 101, "another password", err, sizeof err), -1);
		CHECK(strstr(err, "not unpacked whole") != NULL);
		systems_free(s);
		struct aaacfg a;
		CHECK_INT(aaacfg_load(path_in(state, AAA_FILE), &a, err, sizeof err), 0);
		CHECK_STR(a.secret, "fixture secret & <3>");
		CHECK_INT(aaacfg_save(path_in(state, AAA_FILE), &a, err, sizeof err), -1);
		aaacfg_wipe(&a);
		bool lost;
		CHECK_INT(offbox_reform(state, &lost, err, sizeof err), i == 0 ? -1 : 0); /* (clear: as it is) */
		CHECK(!lost);
		snprintf(from, sizeof from, "state/%s", has[i]);
		snprintf(cmd, sizeof cmd, "diff -r '%s' '%s'", fixture(from), state);
		CHECK_INT(system(cmd), 0);
		snprintf(cmd, sizeof cmd, "%s/not-whole", run_dir);
		CHECK_INT(unlink(cmd), 0);
	}
}

/* An image that does not know the sealed files wrote a login in clear: that is the later one. */
TEST(clear_is_later)
{
	if (!up(1, "sealed"))
		return;
	take("sealed");
	char *t = slurp(fixture("state/clear/systems-secrets.json"), NULL);
	char *at = strstr(t, "password \\u003c1");
	REQUIRE(at != NULL);
	memcpy(at, "PASSWORD", 8);
	put(path_in(state, SYSTEMS_SECRETS_FILE), t, strlen(t), 0600);
	free(t);
	CHECK_INT(reform(), 0);
	is_sealed();
	nowhere("PASSWORD");
	form("clear");
	CHECK_INT(reform(), 0);
	t = slurp(path_in(state, SYSTEMS_SECRETS_FILE), NULL);
	CHECK(t != NULL && strstr(t, "fixture PASSWORD \\u003c1") != NULL);
	free(t);
}

/* con-key that does not start: nothing is written, and nothing is lost. */
TEST(cannot_seal)
{
	if (!up(1, "sealed"))
		return;
	take("clear");
	setenv("CON_KEY", "/nonexistent", 1);
	CHECK_INT(reform(), 1);
	is_clear();
}

/* A failure that passes (con-key does not start, the key's file cannot be read, con-key load has not
 * been here yet) is no lost login: the check's setting is then not known, never "lost" (which lets
 * the unit's own passwords count), and nothing is reported as lost or written. */
TEST(passing_failure)
{
	if (!up(1, "clear"))
		return;
	const char *key = getenv("CON_KEY");
	char was[1100];
	snprintf(was, sizeof was, "%s", key);
	for (int i = 0; i < 3; i++) {
		unit(1, "clear");
		take("sealed");
		if (i == 0) {
			setenv("CON_KEY", "/nonexistent", 1);
		} else {
			setenv("CON_KEY", was, 1);
			unlink(path_in(run_dir, "key/settings"));
			if (i == 1)
				CHECK_INT(mkdir(path_in(run_dir, "key/settings"), 0700), 0);
			else
				unlink(path_in(run_dir, "key/state"));
		}
		struct aaacfg a;
		char err[1024] = "";
		sealing_pause_ms = 0;
		CHECK_INT(aaacfg_load(path_in(state, AAA_FILE), &a, err, sizeof err), AAACFG_UNREAD);
		CHECK(a.secret[0] == '\0' && !aaacfg_lost(&a));
		CHECK_INT(aaacfg_save(path_in(state, AAA_FILE), &a, err, sizeof err), -1);
		aaacfg_wipe(&a);
		CHECK_INT(reform(), 1);
		CHECK_STR(said, "");
		CHECK_INT(settings_reform_client(state, err, sizeof err), -1);
		is_sealed();
		char cmd[3 * PATH_MAX];
		snprintf(cmd, sizeof cmd, "diff -r '%s' '%s'", fixture("state/sealed"), state);
		CHECK_INT(system(cmd), 0);
		if (i == 1)
			rmdir(path_in(run_dir, "key/settings"));
	}
	setenv("CON_KEY", was, 1);
}

/* A login is saved for the way it is sent by, too: another protocol's record is not used,
 * nor one of a login with a domain (screens). */
TEST(protocol)
{
	static const char *const more[] = {"\"protocol\": \"vnc\", ", "\"domain\": \"LAB\", "};
	if (!up(1, "sealed"))
		return;
	for (int i = 0; i < 2; i++) {
		take("sealed");
		char err[1024] = "", *t = slurp(path_in(state, SYSTEMS_SEALED_FILE), NULL), *at = strstr(t, "\"tcp_port\"");
		REQUIRE(at != NULL);
		struct buf b = {0};
		buf_add(&b, t, (size_t)(at - t));
		buf_adds(&b, more[i]);
		buf_adds(&b, at);
		put(path_in(state, SYSTEMS_SEALED_FILE), b.p, b.len, 0600);
		buf_free(&b);
		free(t);
		const struct systems_opts so = {.dir = state};
		struct systems *s = systems_open(&so, err, sizeof err);
		REQUIRE(s != NULL);
		systems_view(s, 101, &b);
		CHECK(strstr(buf_str(&b), "\"password_set\":false") != NULL && strstr(buf_str(&b), "login_lost") == NULL);
		buf_free(&b);
		systems_free(s);
	}
}

static char told[2000];

static void tells(void *arg, const char *by, const char *text, const struct sysmark *m)
{
	(void)arg;
	(void)m;
	size_t n = strlen(told);
	snprintf(told + n, sizeof told - n, "%s: %s\n", by, text);
}

/* A password that cannot be read, and is of no use for the system as it is now, goes with a line in
 * the record; the page then asks for one. */
TEST(lost_dropped)
{
	if (!up(1, "sealed"))
		return;
	for (int i = 0; i < 2; i++) {
		char err[1024] = "";
		take("sealed");
		unit(2, "sealed");
		told[0] = '\0';
		const struct systems_opts so = {.dir = state, .audit = tells};
		struct systems *s = systems_open(&so, err, sizeof err);
		REQUIRE(s != NULL);
		struct sysdef d;
		REQUIRE(sysdef_copy(&d, systems_def(s, 101)) == 0);
		sysdef_text(&d.key, "");
		CHECK_INT(systems_set(s, &d, "anna", err, sizeof err), 0);
		CHECK(strstr(told, "could not be read") == NULL);
		if (i == 0) {
			sysdef_text(&d.host, "192.0.2.77");
			CHECK_INT(systems_set(s, &d, "anna", err, sizeof err), 0);
			CHECK(strstr(told, "anna: system NET-A: its saved password, which could not be read, is removed: "
					   "its address or user name was changed\n") != NULL);
		} else {
			CHECK_INT(systems_pin(s, 101, "", err, sizeof err), 0);
			CHECK(strstr(told, "-: system NET-A: its saved password, which could not be read, is removed: "
					   "another host key was accepted\n") != NULL);
		}
		struct buf b = {0};
		systems_view(s, 101, &b);
		CHECK(strstr(buf_str(&b), "\"needs_credentials\":true") != NULL && strstr(buf_str(&b), "login_lost") == NULL);
		buf_free(&b);
		sysdef_free(&d);
		systems_free(s);
		char *t = slurp(path_in(state, SYSTEMS_SEALED_FILE), NULL);
		CHECK(t == NULL || strstr(t, "\"password\"") == NULL);
		free(t);
	}
}

static void view_is(struct systems *s, bool needs)
{
	struct buf b = {0};
	systems_view(s, 101, &b);
	const char *v = buf_str(&b);
	if (!CHECK(strstr(v, "\"password_set\":false") != NULL && strstr(v, "login_lost") == NULL &&
		   strstr(v, needs ? "\"needs_credentials\":true" : "\"needs_credentials\":false") != NULL))
		fprintf(stderr, "  %s\n", v);
	buf_free(&b);
}

/* System 101 by Telnet, or as it is in the fixture without its key. */
static void set_by(struct systems *s, const struct sysdef *ssh, bool telnet, int want)
{
	struct sysdef d;
	char err[1024] = "";
	REQUIRE(sysdef_copy(&d, ssh) == 0);
	sysdef_text(&d.key, "");
	if (telnet) {
		sysdef_text(&d.protocol, "telnet");
		sysdef_text(&d.username, "");
		d.tcp_port = 23;
	}
	if (!CHECK_INT(systems_set(s, &d, "anna", err, sizeof err), want))
		fprintf(stderr, "  %s\n", err);
	sysdef_free(&d);
}

static bool in_file(const char *text)
{
	char *t = slurp(path_in(state, SYSTEMS_SEALED_FILE), NULL);
	bool is = t != NULL && strstr(t, text) != NULL;
	free(t);
	return is;
}

/* A system people log in to by hand has nothing sealed, nothing lost and nothing to enter again,
 * and back at SSH it does not have its old password, whether that could be read or not. As Go's
 * TestSealedTelnet. */
TEST(telnet)
{
	if (!up(1, "sealed"))
		return;
	for (int k = 0; k < 3; k++) {
		char err[1024] = "";
		take("sealed");
		unit(k, "sealed");
		told[0] = '\0';
		const struct systems_opts so = {.dir = state, .audit = tells};
		struct systems *s = systems_open(&so, err, sizeof err);
		REQUIRE(s != NULL);
		struct sysdef ssh;
		REQUIRE(sysdef_copy(&ssh, systems_def(s, 101)) == 0);
		set_by(s, &ssh, true, 0);
		view_is(s, false);
		CHECK(strstr(told, "saved password") != NULL && strstr(told, "could not be read") == NULL);
		CHECK(!in_file("\"password\""));
		systems_free(s);
		/* a record made for Telnet, and one of its SSH time, are of no use for it */
		for (int j = 0; j < 2; j++) {
			struct buf b = {0};
			buf_addf(&b, "{\"systems\":{\"101\":{\"password\":\"con-ng:1:0009000000000000:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==\","
				     "%s\"host\":\"%s\",\"tcp_port\":%d,\"username\":\"%s\",\"host_key_fingerprint\":\"none\"}}}",
				 j ? "" : "\"protocol\":\"telnet\",", ssh.host, j ? ssh.tcp_port : 23, j ? ssh.username : "");
			char *was = slurp(path_in(state, SYSTEMS_SEALED_FILE), NULL);
			put(path_in(state, SYSTEMS_SEALED_FILE), b.p, b.len, 0600);
			buf_free(&b);
			reform();
			CHECK(strstr(said, "NET-A") == NULL);
			s = systems_open(&so, err, sizeof err);
			REQUIRE(s != NULL);
			view_is(s, false);
			systems_free(s);
			if (was != NULL)
				put(path_in(state, SYSTEMS_SEALED_FILE), was, strlen(was), 0600);
			else
				unlink(path_in(state, SYSTEMS_SEALED_FILE));
			free(was);
		}
		s = systems_open(&so, err, sizeof err);
		REQUIRE(s != NULL);
		set_by(s, &ssh, false, 0);
		view_is(s, true);
		systems_free(s);
		unit(1, "sealed");
		s = systems_open(&so, err, sizeof err);
		REQUIRE(s != NULL);
		view_is(s, true);
		systems_free(s);
		sysdef_free(&ssh);
	}
}

/* The password could not be removed when the system became a Telnet one: back at SSH it is not
 * there again. */
TEST(telnet_not_removed)
{
	if (!up(1, "sealed"))
		return;
	char err[1024] = "", at[1200], away[1210];
	take("sealed");
	const struct systems_opts so = {.dir = state};
	struct systems *s = systems_open(&so, err, sizeof err);
	REQUIRE(s != NULL);
	struct sysdef ssh;
	REQUIRE(sysdef_copy(&ssh, systems_def(s, 101)) == 0);
	sysdef_text(&ssh.key, "");
	/* no accepted host key: nothing else would tell the old record from a new one */
	CHECK_INT(systems_pin(s, 101, "", err, sizeof err), 0);
	CHECK_INT(systems_set_password(s, 101, "old-PW", err, sizeof err), 0);
	snprintf(at, sizeof at, "%s", path_in(state, SYSTEMS_SEALED_FILE));
	snprintf(away, sizeof away, "%s.away", at);
	REQUIRE(rename(at, away) == 0 && mkdir(at, 0700) == 0);
	set_by(s, &ssh, true, -1);
	REQUIRE(rmdir(at) == 0 && rename(away, at) == 0);
	set_by(s, &ssh, false, 0);
	systems_free(s);
	s = systems_open(&so, err, sizeof err);
	REQUIRE(s != NULL);
	view_is(s, true);
	systems_free(s);
	sysdef_free(&ssh);
}
