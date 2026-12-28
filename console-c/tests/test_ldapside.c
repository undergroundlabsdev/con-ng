/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * ldapside, and LDAP in aaa: the background and the logins together with taaa.h's helper, as the service
 * runs them; the rules of ldapd itself are compared with Go's by ldaptwin_test.go. And what Go's tables
 * say of ages, settings and of who always logs in with the unit's own password.
 */
#include "../aaa/tests/ldaptab.h"
#define TFIX_DIR "aaa"
#include "tfix.h"
#include "taaa.h"
#include "tldap.h"
#include "tpushed.h"

#include <signal.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <time.h>

#include "../aaa/ldapfilter.h"

void *__real_malloc(size_t n);
void *__wrap_malloc(size_t n);
static _Thread_local size_t no_room_for; /* a size there is no memory for; 0: none */
static _Thread_local int but_for; /* after so many */

void *__wrap_malloc(size_t n)
{
	return n != 0 && n == no_room_for && but_for-- <= 0 ? NULL : __real_malloc(n);
}

TEST(ages)
{
	int rows = 0;
	for (const struct gj *r = tab_rows(TAB("age.json")); r != NULL; r = r->next, rows++) {
		bool good;
		const int64_t age = ldapkept_age(tab_int(r, "confirmed"), tab_int(r, "ran"), tab_int(r, "now"), (int)tab_int(r, "hours"), &good);
		if (!(CHECK_INT(age, tab_int(r, "age")) & CHECK_INT(good, tab_get(r, "good")->type == GJ_TRUE)))
			fprintf(stderr, "  %s\n", tab_str(r, "what"));
	}
	CHECK(rows >= 8);
}

/* Go's LDAPPreset with ldapFor's account, as a request's JSON; then the row's changes. */
static void a_setting(struct buf *b, const struct gj *r)
{
	static const char *const names[] = {"kind", "encryption", "account", "password", "base", "filter", "group", "key_field"};
	const char *kind = tab_str(r, "kind"), *v[8] = {kind, "ldaps", "cn=reader,dc=example,dc=com", "secret", "dc=example,dc=com",
		"(&(objectClass=inetOrgPerson)(uid={user}))", "", "sshPublicKey"};
	if (strcmp(kind, "ad") == 0)
		v[5] = "(&(objectCategory=person)(objectClass=user)(sAMAccountName={user}))";
	if (strcmp(kind, "ipa") == 0) {
		v[5] = "(&(objectClass=posixAccount)(uid={user}))";
		v[7] = "ipaSshPubKey";
	}
	long long hours = 24;
	bool keys = false;
	char *big[8] = {0};
	const struct gj *set = tab_get(r, "set"), *lng = tab_get(r, "long");
	for (int i = 0; i < 8; i++) {
		if (set != NULL && tab_get(set, names[i]) != NULL)
			v[i] = tab_str(set, names[i]);
		if (lng != NULL && tab_get(lng, names[i]) != NULL) {
			const size_t n = (size_t)tab_int(lng, names[i]);
			big[i] = calloc(1, n + 1);
			memset(big[i], 'a', n);
			v[i] = big[i];
		}
	}
	if (set != NULL && tab_get(set, "keep_hours") != NULL)
		hours = tab_int(set, "keep_hours");
	if (set != NULL && tab_get(set, "keys") != NULL)
		keys = tab_get(set, "keys")->type == GJ_TRUE;
	buf_addf(b, "{\"mode\":\"ldap\",\"servers\":[\"a:636\"],\"ldap\":{\"keep_hours\":%lld,\"keys\":%s", hours, keys ? "true" : "false");
	for (int i = 0; i < 8; i++) {
		buf_addf(b, ",\"%s\":", names[i]);
		gj_quote(b, v[i], strlen(v[i]));
		free(big[i]);
	}
	buf_adds(b, "}}");
}

TEST(settings)
{
	int rows = 0;
	for (const struct gj *r = tab_rows(TAB("config.json")); r != NULL; r = r->next, rows++) {
		struct buf b = {0};
		struct aaacfg_in in;
		struct aaacfg c;
		struct gjd_field f[AAACFG_NFIELDS];
		struct gj *doc = NULL;
		char err[1024] = "";
		a_setting(&b, r);
		aaacfg_fields(&in, f);
		CHECK_INT(gjd_request(buf_str(&b), b.len, 65536, f, AAACFG_NFIELDS, "aaa.Config", "Config", &doc, err, sizeof err), 0);
		const int rc = aaacfg_check(&in, NULL, &c, NULL, err, sizeof err);
		if (!(CHECK_INT(rc == 0, tab_get(r, "ok") != NULL) & CHECK_STR(rc == 0 ? "" : err, tab_str(r, "error"))))
			fprintf(stderr, "  %s\n", tab_str(r, "what"));
		gjd_free(f, AAACFG_NFIELDS);
		gj_free(doc);
		aaacfg_wipe(&c);
		buf_free(&b);
	}
	CHECK(rows >= 25);
}

struct rig {
	struct loop *l;
	struct aaa *a;
	struct ldapside *s;
	struct store st;
	char dir[2048], run[2100], keys[2200];
};

static char notes[8192], alerts[8192];

static void note(void *arg, const char *text)
{
	(void)arg;
	snprintf(notes + strlen(notes), sizeof notes - strlen(notes), "%s\n", text);
}

static void alert(void *arg, const char *text)
{
	(void)arg;
	snprintf(alerts + strlen(alerts), sizeof alerts - strlen(alerts), "%s\n", text);
}

static void user(struct rig *r, const char *name, const char *pw, const char *role, bool must)
{
	char err[256] = "";
	if (!CHECK_INT(store_create(&r->st, name, pw, role, NULL, 0, NULL, 0, must, err, sizeof err), 0))
		fprintf(stderr, "  %s\n", err);
}

static int uid_of(struct rig *r, const char *name)
{
	const struct user *u = store_find(&r->st, name);
	return u != NULL ? (int)u->uid : -1;
}

static void side(struct rig *r)
{
	const struct ldapside_opts o = {.l = r->l, .aaa = r->a, .store = &r->st, .state = r->dir, .run = r->run,
					.helpers = taaa_dir, .note = note, .alert = alert};
	r->s = ldapside_new(&o);
}

/* The first round comes some time in the first minute; this asks for it now. */
static bool fetches(void *arg)
{
	char err[256];
	return ldapd_fetch(ldapside_d(((struct rig *)arg)->s), "", err, sizeof err) == 0;
}

/* The unit with ann (administrator) and bob; the setting comes from own (NULL: nobody chosen). */
static int up(struct rig *r, const char *own)
{
	char err[512];
	memset(r, 0, sizeof *r);
	notes[0] = alerts[0] = '\0';
	snprintf(r->dir, sizeof r->dir, "%s", t_tmpdir());
	snprintf(r->run, sizeof r->run, "%s/run", r->dir);
	snprintf(r->keys, sizeof r->keys, "%s/" LDAPFILE_NAME, r->run);
	mkdir(r->run, 0700);
	static const struct store_opts opts = {.root_is_user = false};
	if (store_open(&r->st, path_in(r->dir, "users.json"), &opts, err, sizeof err) != 0)
		return -1;
	user(r, "ann", "ann's password", "admin", false);
	user(r, "bob", "bob's password", "user", false);
	taaa_up();
	tldap_up();
	tldap_set(r->dir, own, own != NULL ? uid_of(r, own) : 0);
	r->l = loop_new(NULL);
	r->a = aaa_new(r->l, r->dir, taaa_dir, NULL);
	return r->l != NULL && r->a != NULL ? 0 : -1;
}

static void down(struct rig *r)
{
	aaa_free(r->a);
	ldapside_free(r->s);
	store_close(&r->st);
	loop_free(r->l);
}

struct verdict {
	int calls;
	enum aaa_verdict v;
	char how[1200];
};

static void done(void *arg, enum aaa_verdict v, const char *how)
{
	struct verdict *d = arg;
	d->calls++;
	d->v = v;
	snprintf(d->how, sizeof d->how, "%s", how);
}

/* Until ok says so, 20 s at most. */
static bool until(struct rig *r, bool (*ok)(void *arg), void *arg)
{
	for (int i = 0; i < 1000; i++) {
		if (ok(arg))
			return true;
		loop_once(r->l, 20);
	}
	return false;
}

static bool called(void *arg)
{
	return ((struct verdict *)arg)->calls > 0;
}

static bool rounds_done(void *arg)
{
	(void)arg;
	return tldap_count("rounds") > 0;
}

static void fetch_now(struct rig *r)
{
	CHECK(until(r, rounds_done, NULL)); /* a server is looked at first */
	CHECK(until(r, fetches, r));
}

static struct verdict login(struct rig *r, const char *name, const char *pw)
{
	struct verdict d = {0};
	const char *how = "";
	const int rc = aaa_login(r->a, AAA_SSH, store_find(&r->st, name), name, pw, "10.0.0.5", done, &d, &how, NULL);
	if (rc == 1) {
		CHECK_INT(d.calls, 0);
		CHECK(until(r, called, &d));
	} else {
		done(&d, rc == 0 ? AAA_OWN : AAA_NO, how);
	}
	return d;
}

static bool has_text(const char *path, const char *want)
{
	char *s = slurp(path, NULL);
	const bool is = s != NULL && strstr(s, want) != NULL;
	free(s);
	return is;
}

static bool keys_there(void *arg)
{
	return has_text(((struct rig *)arg)->keys, KEY_A) && has_text(((struct rig *)arg)->keys, KEY_B);
}

static bool bob_lost(void *arg)
{
	return !has_text(((struct rig *)arg)->keys, KEY_B);
}

/* The background fetches the keys by itself; a login that the directory turns away says why; and
 * without an answer the unit's own password decides, unless the directory last shut him out. */
TEST(background_and_logins)
{
	struct rig r;
	REQUIRE(up(&r, NULL) == 0);
	tldap_round((const struct tldap_says[]){{"ok", KEY_A}, {"ok", KEY_B}}, 2);
	side(&r);
	REQUIRE(r.s != NULL);
	fetch_now(&r);
	CHECK(until(&r, keys_there, &r));
	struct stat st;
	CHECK(stat(r.keys, &st) == 0 && (st.st_mode & 07777) == 0600);

	tldap_login('Y', "ok", KEY_A, "");
	struct verdict d = login(&r, "ann", "directory's");
	CHECK_INT(d.v, AAA_YES);
	CHECK(strstr(d.how, "192.0.2.9:636") != NULL);
	CHECK(tldap_count("logins") == 1);

	tldap_login('N', "password", NULL, "wrong password");
	d = login(&r, "ann", "x");
	CHECK_INT(d.v, AAA_NO);
	/* an answer that makes no sense is a refusal, never the unit's own password */
	put(path_in(taaa_dir, "login"), "rubbish", 7, 0600);
	CHECK_INT(login(&r, "ann", "ann's password").v, AAA_BUSY);

	tldap_login('N', "disabled", NULL, "");
	d = login(&r, "bob", "x");
	CHECK_INT(d.v, AAA_NO);
	CHECK(until(&r, bob_lost, &r)); /* his key at once */
	CHECK(has_text(r.keys, KEY_A));

	tldap_login('U', NULL, NULL, "");
	d = login(&r, "bob", "bob's password");
	CHECK_INT(d.v, AAA_NO); /* shut out, whoever answers */
	d = login(&r, "ann", "ann's password");
	CHECK_INT(d.v, AAA_OWN);

	down(&r);
	CHECK(has_text(path_in(r.dir, LDAPKEPT_FILE), KEY_A)); /* learned, and written at the end */
	CHECK(!has_text(path_in(r.dir, LDAPKEPT_FILE), KEY_B));
}

static bool keys_gone(void *arg)
{
	return access(((struct rig *)arg)->keys, F_OK) != 0 || !has_text(((struct rig *)arg)->keys, "ssh-");
}

static bool kept_b(void *arg)
{
	return has_text(path_in(((struct rig *)arg)->dir, LDAPKEPT_FILE), KEY_B);
}

static bool kept_b_gone(void *arg)
{
	return !kept_b(arg);
}

static bool said_unwritten(void *arg)
{
	(void)arg;
	return strstr(notes, "what is kept for an outage could not be written") != NULL;
}

/* No room on the flash: what was kept before stays whole, it is said once, and written when there is room. */
TEST(no_room_for_the_file)
{
	struct rig r;
	struct rlimit was, small;
	REQUIRE(up(&r, NULL) == 0);
	tldap_round((const struct tldap_says[]){{"ok", KEY_A}, {"ok", KEY_B}}, 2);
	side(&r);
	fetch_now(&r);
	CHECK(until(&r, kept_b, &r));
	char *before = slurp(path_in(r.dir, LDAPKEPT_FILE), NULL);
	tldap_login('N', "disabled", NULL, "");
	signal(SIGXFSZ, SIG_IGN);
	REQUIRE(getrlimit(RLIMIT_FSIZE, &was) == 0);
	small = was;
	small.rlim_cur = 100;
	REQUIRE(setrlimit(RLIMIT_FSIZE, &small) == 0);
	CHECK_INT(login(&r, "bob", "x").v, AAA_NO);
	CHECK(until(&r, said_unwritten, NULL));
	for (int i = 0; i < 5; i++) {
		ldapd_wake(ldapside_d(r.s));
		loop_once(r.l, 50);
	}
	char *now = slurp(path_in(r.dir, LDAPKEPT_FILE), NULL);
	CHECK(before != NULL && now != NULL && strcmp(before, now) == 0);
	const char *first = strstr(notes, "could not be written");
	CHECK(first != NULL && strstr(first + 1, "could not be written") == NULL);
	free(before);
	free(now);
	REQUIRE(setrlimit(RLIMIT_FSIZE, &was) == 0);
	ldapd_wake(ldapside_d(r.s));
	CHECK(until(&r, kept_b_gone, &r));
	CHECK(until(&r, bob_lost, &r));
	down(&r);
}

/* Switched off: nobody's keys are left for sshd, and nothing is kept. */
TEST(switched_off)
{
	struct rig r;
	REQUIRE(up(&r, NULL) == 0);
	tldap_round((const struct tldap_says[]){{"ok", KEY_A}, {"ok", KEY_B}}, 2);
	side(&r);
	fetch_now(&r);
	CHECK(until(&r, keys_there, &r));
	const struct aaacfg off = {0};
	taaa_set(r.dir, "{\"mode\":\"off\"}");
	aaa_saved(r.a, &off);
	ldapside_look(r.s);
	CHECK(until(&r, keys_gone, &r));
	CHECK_INT(login(&r, "ann", "ann's password").v, AAA_OWN);
	down(&r);
	CHECK(!has_text(path_in(r.dir, LDAPKEPT_FILE), "ssh-"));
}

/* Who is chosen is never asked about, neither at a login nor in the background. */
TEST(chosen_one)
{
	struct rig r;
	REQUIRE(up(&r, "ann") == 0);
	tldap_round((const struct tldap_says[]){{"ok", KEY_B}}, 1); /* one person: bob */
	side(&r);
	fetch_now(&r);
	for (int i = 0; i < 500 && !has_text(r.keys, KEY_B); i++)
		loop_once(r.l, 20);
	CHECK(has_text(r.keys, KEY_B) && !has_text(r.keys, "ann"));
	struct verdict d = login(&r, "ann", "x");
	CHECK_INT(d.v, AAA_OWN);
	CHECK_STR(d.how, AAA_HOW_ALWAYS);
	CHECK_INT(tldap_count("logins"), 0);

	/* no administrator any more: the choice does not hold, and an alert says so once */
	char err[256];
	user(&r, "eva", "eva's password", "admin", false);
	CHECK_INT(store_set_role(&r.st, "ann", "user", err, sizeof err), 0);
	ldapside_look(r.s);
	ldapside_look(r.s);
	CHECK_STR(alerts, "ann does not log in by the unit's own password always any more: no longer an administrator. Choose an administrator again (Login servers)\n");
	tldap_login('N', "password", NULL, "");
	CHECK_INT(login(&r, "ann", "ann's password").v, AAA_NO);
	CHECK_INT(tldap_count("logins"), 1);
	down(&r);
}

static int64_t tnow(void)
{
	return 1798200000;
}

static int64_t trun(void)
{
	return 1000;
}

/* The unit's key: what key/state says of it. */
static void unit_key(struct rig *r, const char *state)
{
	mkdir(path_in(r->run, "key"), 0755);
	put(path_in(r->run, "key/state"), state, strlen(state), 0644);
	setenv("CON_NG_RUN", r->run, 1);
}

static bool said_missing(void *arg)
{
	(void)arg;
	return strstr(alerts, "the search account's password is missing") != NULL;
}

/* The setting with its search password sealed, by a key nobody has: the plain one's text, the caller's. */
static char *seal_it(struct rig *r)
{
	char *plain = slurp(path_in(r->dir, AAA_FILE), NULL), *at = plain != NULL ? strstr(plain, "\"password\":\"dirpass\"") : NULL;
	if (!CHECK(at != NULL))
		return plain;
	struct buf b = {0};
	buf_add(&b, plain, (size_t)(at - plain));
	buf_adds(&b, "\"password_sealed\":\"con-ng:1:0001010101010101:AAAA\"");
	buf_adds(&b, at + strlen("\"password\":\"dirpass\""));
	taaa_set(r->dir, buf_str(&b));
	buf_free(&b);
	return plain;
}

/* A start while the chip with the unit's key cannot be read: the search password is there, but not to be
 * opened. No password is taken, and the keys kept go on (Go's LDAPSetting; TestLDAPUnitsKeyUnsure). */
TEST(start_without_the_units_key)
{
	struct rig r;
	REQUIRE(up(&r, NULL) == 0);
	tldap_round((const struct tldap_says[]){{"ok", KEY_A}, {"ok", KEY_B}}, 2);
	side(&r);
	fetch_now(&r);
	CHECK(until(&r, keys_there, &r));
	aaa_free(r.a);
	ldapside_free(r.s);
	remove(r.keys);
	alerts[0] = '\0';

	unit_key(&r, "unusable the chip does not answer\n");
	char *plain = seal_it(&r);
	r.a = aaa_new(r.l, r.dir, taaa_dir, NULL);
	side(&r);
	CHECK(until(&r, said_missing, NULL));
	CHECK(keys_there(&r));
	struct verdict d = login(&r, "ann", "ann's password");
	CHECK_INT(d.v, AAA_NO);
	CHECK_STR(d.how, AAA_HOW_UNREAD);

	taaa_set(r.dir, plain); /* it can be read again */
	free(plain);
	ldapside_look(r.s);
	tldap_login('Y', "ok", KEY_A, "");
	CHECK_INT(login(&r, "ann", "directory's").v, AAA_YES);
	CHECK(keys_there(&r));
	down(&r);
	unsetenv("CON_NG_RUN");
}

/* Somebody new logs in while a question of the background's is under way: that the directory shuts him out
 * is kept all the same. */
TEST(new_user_during_a_round)
{
	struct rig r;
	REQUIRE(up(&r, NULL) == 0);
	static const char wait[] = "[ $1 = ldap-round ] && while [ -e $d/hold-round ]; do sleep 0.02; done\n";
	size_t len;
	char *script = slurp(path_in(taaa_dir, "script"), &len);
	struct buf b = {0};
	buf_adds(&b, wait);
	buf_add(&b, script, len);
	put(path_in(taaa_dir, "script"), buf_str(&b), b.len, 0600);
	buf_free(&b);
	free(script);
	put(path_in(taaa_dir, "hold-round"), "", 0, 0600);
	tldap_round((const struct tldap_says[]){{"ok", KEY_A}, {"ok", KEY_B}}, 2);
	side(&r);
	remove(path_in(taaa_dir, "asked"));
	for (int i = 0; i < 1000 && access(path_in(taaa_dir, "asked"), F_OK) != 0; i++) /* the background asks */
		loop_once(r.l, 20);
	user(&r, "eva", "eva's password", "user", false);
	ldapside_look(r.s);
	tldap_login('N', "disabled", NULL, "");
	CHECK_INT(login(&r, "eva", "x").v, AAA_NO);
	tldap_login('U', NULL, NULL, "");
	CHECK_INT(login(&r, "eva", "eva's password").v, AAA_NO);
	remove(path_in(taaa_dir, "hold-round"));
	down(&r);
}

/* The same while con-key does not answer at all: at the first look that may be over in a moment; at the
 * next the keys kept go on, an alert says why, and still no password is taken. */
TEST(start_while_con_key_fails)
{
	struct rig r;
	REQUIRE(up(&r, NULL) == 0);
	tldap_round((const struct tldap_says[]){{"ok", KEY_A}, {"ok", KEY_B}}, 2);
	side(&r);
	fetch_now(&r);
	CHECK(until(&r, keys_there, &r));
	aaa_free(r.a);
	ldapside_free(r.s);
	remove(r.keys);
	alerts[0] = '\0';
	setenv("CON_NG_RUN", r.run, 1); /* (no key, and no word of one) */
	setenv("CON_KEY", "/bin/false", 1);
	char *plain = seal_it(&r);
	r.a = aaa_new(r.l, r.dir, taaa_dir, NULL);
	side(&r);
	CHECK_STR(alerts, "");
	ldapside_look(r.s);
	CHECK_STR(alerts, ""); /* (users were saved, a moment later) */
	aaa_pending_ms = 0;
	ldapside_look(r.s);
	CHECK(until(&r, keys_there, &r));
	CHECK(strstr(alerts, "the outside password check's setting cannot be used: the saved password of the search account cannot be read") != NULL);
	for (int i = 0; i < 2; i++) {
		struct verdict d = login(&r, "ann", "ann's password");
		CHECK_INT(d.v, AAA_NO);
		CHECK_STR(d.how, AAA_HOW_UNREAD);
		ldapside_look(r.s);
	}
	CHECK(keys_there(&r));
	taaa_set(r.dir, plain);
	free(plain);
	ldapside_look(r.s);
	tldap_login('Y', "ok", KEY_A, "");
	CHECK_INT(login(&r, "ann", "directory's").v, AAA_YES);
	CHECK(keys_there(&r));
	down(&r);
	aaa_pending_ms = 10000;
	unsetenv("CON_NG_RUN");
	unsetenv("CON_KEY");
}

/* A refusal of the search account outlasts a start at which its password cannot be read: once it can be, in
 * the same run or the next, it is not sent before its time (TestLDAPRefusalWithoutThePassword). */
TEST(refusal_without_the_password)
{
	struct rig r;
	char err[1024], path[2300];
	struct ldapkept k;
	REQUIRE(up(&r, NULL) == 0);
	snprintf(path, sizeof path, "%s/" LDAPKEPT_FILE, r.dir);
	static const char refused[] = "refused-wrong";
	tldap_login('U', NULL, NULL, "");
	uint8_t out[1024];
	struct wire_out w = {.p = out, .cap = sizeof out};
	out[0] = 'U';
	w.len = 1;
	tldap_put(&w, "");
	tldap_put(&w, "");
	wire_putn(&w, 700);
	wire_putn(&w, 1);
	tldap_put(&w, "192.0.2.9:636");
	tldap_put(&w, refused);
	tldap_put(&w, "wrong password");
	put(path_in(taaa_dir, "login"), (char *)out, w.len, 0600);
	wire_putn(&w, 0);
	put(path_in(taaa_dir, "nobody"), (char *)out, w.len, 0600); /* the look at the server, whichever comes first */
	side(&r);
	(void)login(&r, "ann", "x");
	down(&r);
	CHECK(has_text(path, refused));

	unit_key(&r, "unusable the chip does not answer\n");
	char *plain = seal_it(&r);
	alerts[0] = '\0';
	r.l = loop_new(NULL);
	static const struct store_opts opts = {.root_is_user = false};
	REQUIRE(store_open(&r.st, path_in(r.dir, "users.json"), &opts, err, sizeof err) == 0);
	r.a = aaa_new(r.l, r.dir, taaa_dir, NULL);
	side(&r);
	CHECK(until(&r, said_missing, NULL));
	taaa_set(r.dir, plain);
	free(plain);
	tldap_login('Y', "ok", KEY_A, "");
	ldapside_look(r.s);
	const int asked = tldap_count("logins");
	CHECK_INT(login(&r, "ann", "ann's password").v, AAA_OWN);
	CHECK_INT(tldap_count("logins"), asked);
	down(&r);
	CHECK(has_text(path, refused));

	/* (and not that of another setting) */
	CHECK_INT(ldapkept_open(&k, path, tnow, trun, err, sizeof err), 0);
	const struct kept_refusal none = {.word = SW_MISSING, .mark = "of another setting"};
	ldapkept_refuse(&k, &none);
	CHECK(!k.has_refusal);
	ldapkept_free(&k);
	unsetenv("CON_NG_RUN");
}

/* Made outside the web pages (con-users), so that the background does not know him before its next look: that
 * the directory shuts him out is kept at once. */
TEST(user_the_background_does_not_know)
{
	struct rig r;
	REQUIRE(up(&r, NULL) == 0);
	tldap_round((const struct tldap_says[]){{"ok", KEY_A}, {"ok", KEY_B}}, 2);
	side(&r);
	fetch_now(&r);
	CHECK(until(&r, keys_there, &r));
	user(&r, "eva", "eva's password", "user", false);
	tldap_login('N', "disabled", NULL, "");
	CHECK_INT(login(&r, "eva", "x").v, AAA_NO);
	tldap_login('U', NULL, NULL, "");
	CHECK_INT(login(&r, "eva", "eva's password").v, AAA_NO);
	CHECK_INT(login(&r, "ann", "ann's password").v, AAA_OWN);
	down(&r);
}

/* No memory for a new setting, or no CA for it: nobody is asked about by the one before. */
TEST(new_setting_not_taken)
{
	struct rig r;
	struct aaacfg c;
	char err[1024];
	REQUIRE(up(&r, NULL) == 0);
	tldap_round(NULL, 0); /* the server works: one that is away is not asked about a login */
	tldap_login('Y', "ok", KEY_A, "");
	side(&r);
	CHECK_INT(login(&r, "ann", "directory's").v, AAA_YES);
	CHECK_INT(aaacfg_load(path_in(r.dir, AAA_FILE), &c, err, sizeof err), 0);
	strcpy(c.ldap.base, "dc=another");
	aaacfg_ca_sum(TLDAP_CA2, strlen(TLDAP_CA2), c.ldap.ca);
	c.secret[0] = 'D';
	REQUIRE(aaacfg_save(path_in(r.dir, AAA_FILE), &c, err, sizeof err) == 0);
	remove(path_in(r.dir, AAA_CA_FILE));
	aaa_saved(r.a, &c);
	CHECK_INT(login(&r, "ann", "directory's").v, AAA_NO);
	CHECK_INT(tldap_count("logins"), 1);
	put(path_in(r.dir, AAA_CA_FILE), TLDAP_CA2, strlen(TLDAP_CA2), 0600);
	int refused = 0;
	for (int left = 0;; left++) { /* until there is room for all that takes so much */
		no_room_for = strlen(TLDAP_CA2) + 1;
		but_for = left;
		aaa_saved(r.a, &c);
		but_for = left;
		const struct verdict d = login(&r, "ann", "directory's");
		no_room_for = 0;
		if (tldap_count("logins") != 1 || !CHECK(left < 9)) {
			CHECK_INT(d.v, AAA_YES);
			break;
		}
		refused++;
		if (!CHECK(d.v != AAA_YES && d.v != AAA_OWN))
			fprintf(stderr, "  %d: %s\n", left, d.how);
	}
	CHECK(refused >= 1);
	size_t len = 0;
	char *q = slurp(path_in(taaa_dir, "asked-ldap-login"), &len); /* (a look at the server may have come after it) */
	CHECK(q != NULL && memmem(q, len, "dc=another", 10) != NULL);
	free(q);
	aaacfg_wipe(&c);
	down(&r);
}

/* Those that mothership gave: their keys too, by their permanent id; while the list is not open they stay, and
 * go when it is and they are not in it. */
TEST(mothership_people)
{
	struct rig r;
	REQUIRE(up(&r, "ann") == 0);
	tldap_round((const struct tldap_says[]){{"ok", KEY_A}, {"ok", KEY_B}}, 2);
	tpushed_one(&r.st, "gus", 7, '5', "");
	side(&r);
	fetch_now(&r);
	CHECK(until(&r, keys_there, &r)); /* bob first, as the unit's own */
	CHECK(has_text(r.keys, "\"name\":\"gus\",\"id\":\"id:55555555555555555555555555555555\",\"keys\":[\"" KEY_B));
	tldap_login('Y', "ok", KEY_B, "");
	const struct user *u = store_lookup(&r.st, "gus");
	struct verdict d = {0};
	const char *how = "";
	REQUIRE(u != NULL);
	CHECK_INT(aaa_login(r.a, AAA_SSH, u, "gus", "directory's", "10.0.0.5", done, &d, &how, NULL), 1);
	CHECK(until(&r, called, &d));
	CHECK_INT(d.v, AAA_YES);
	aaa_free(r.a);
	ldapside_free(r.s);

	char places[] = "central", none[] = "";
	struct pushed_list l = {.from = places, .text = none, .len = 1, .most = tpushed_most, .not_open = true};
	CHECK_INT(store_set_pushed(&r.st, &l), 0);
	remove(r.keys);
	r.a = aaa_new(r.l, r.dir, taaa_dir, NULL);
	side(&r);
	CHECK(until(&r, keys_there, &r));
	l.not_open = false;
	CHECK_INT(store_set_pushed(&r.st, &l), 0);
	ldapside_look(r.s);
	CHECK(until(&r, bob_lost, &r)); /* (KEY_B is gus's here) */
	CHECK(has_text(r.keys, KEY_A) && !has_text(r.keys, "gus"));
	down(&r);
}

/* A damaged setting is as none (Go's rule), and there is an alert. */
TEST(damaged_setting)
{
	struct rig r;
	REQUIRE(up(&r, NULL) == 0);
	taaa_set(r.dir, "{\"mode\":\"ldap\",");
	aaa_free(r.a);
	r.a = aaa_new(r.l, r.dir, taaa_dir, NULL);
	side(&r);
	CHECK(strstr(alerts, "the outside password check's setting cannot be used: ") == alerts);
	CHECK_INT(login(&r, "ann", "ann's password").v, AAA_OWN);
	CHECK_INT(tldap_count("rounds") + tldap_count("logins"), 0);
	down(&r);
}

/* Go's testdata/own.json, for the directory. */
TEST(always_own)
{
	int rows = 0;
	for (const struct gj *t = tab_rows("../console/internal/aaa/testdata/own.json"); t != NULL; t = t->next, rows++) {
		struct rig r;
		REQUIRE(up(&r, NULL) == 0);
		tldap_round(NULL, 0); /* the server works: one that is away is not asked about a login */
		user(&r, "eva", "eva's password", "admin", false);
		char err[256];
		if (tab_get(t, "change") != NULL)
			CHECK_INT(store_set_password(&r.st, "ann", "ann's password", true, err, sizeof err), 0);
		if (tab_get(t, "role") != NULL)
			CHECK_INT(store_set_role(&r.st, "ann", tab_str(t, "role"), err, sizeof err), 0);
		const char *own = tab_str(t, "name"), *server = tab_str(t, "server");
		const int uid = uid_of(&r, own);
		const int want = strcmp(tab_str(t, "uid"), "same") == 0 ? uid : 4999;
		tldap_set(r.dir, own[0] != '\0' ? own : NULL, want);
		aaa_free(r.a);
		r.a = aaa_new(r.l, r.dir, taaa_dir, NULL);
		tldap_login(strcmp(server, "yes") == 0 ? 'Y' : strcmp(server, "no") == 0 ? 'N' : 'U',
			    strcmp(server, "yes") == 0 ? "ok" : "password", NULL, "");
		side(&r);
		const struct verdict d = login(&r, "ann", strcmp(tab_str(t, "typed"), "factory") == 0 ? "default" : "typed");
		const bool always = d.v == AAA_OWN && strcmp(d.how, AAA_HOW_ALWAYS) == 0;
		bool ok = CHECK_INT(always, tab_get(t, "own") != NULL);
		ok &= CHECK_INT(tldap_count("logins") > 0, tab_get(t, "asked") != NULL);
		if (!always)
			ok &= CHECK_INT(d.v, strcmp(server, "yes") == 0 ? AAA_YES : strcmp(server, "no") == 0 ? AAA_NO : AAA_OWN);
		ok &= CHECK_STR(aaa_own_void(own, want, store_find(&r.st, own)), tab_str(t, "void"));
		if (!ok)
			fprintf(stderr, "  %s: %s\n", tab_str(t, "what"), d.how);
		down(&r);
		remove(path_in(taaa_dir, "logins"));
		remove(path_in(r.dir, "users.json"));
		remove(path_in(r.dir, LDAPKEPT_FILE));
	}
	CHECK(rows >= 13);
}
