/* SPDX-License-Identifier: GPL-2.0-only */
/* refuse: whose logins are refused while two versions of the accounts are open, and that the
 * store and the system accounts keep to it. */
#include "t.h"

#include <sys/stat.h>

#include "accounts.h"
#include "refuse.h"
#include "users.h"

static char *in(const char *d, const char *n)
{
	static char b[4][4300];
	static int i;
	char *p = b[i++ % 4];
	snprintf(p, 4300, "%s/%s", d, n);
	return p;
}

static void put(const char *path, const char *text, mode_t mode)
{
	FILE *f = fopen(path, "w");
	REQUIRE(f != NULL);
	fputs(text, f);
	fclose(f);
	REQUIRE(chmod(path, mode) == 0);
}

#define U(name, hash, role, uid) "{\"name\":\"" name "\",\"hash\":\"" hash "\",\"role\":\"" role "\",\"uid\":" uid "}"
#define ROOT(hash) "{\"name\":\"root\",\"hash\":\"" hash "\",\"role\":\"admin\"}"

/* The list for two files; "REFUSED|LET_IN" with blanks for line ends. */
static const char *list(const char *now, const char *kept)
{
	static char out[512];
	const char *d = t_tmpdir();
	struct store a, b;
	char err[512];
	struct store_opts o = {.root_is_user = true};
	struct buf r = {0}, l = {0};
	put(in(d, "a.json"), now, 0600);
	if (!CHECK(store_open(&a, in(d, "a.json"), &o, err, sizeof err) == 0))
		return "?";
	if (kept != NULL) {
		put(in(d, "b.json"), kept, 0600);
		if (!CHECK(store_open(&b, in(d, "b.json"), &o, err, sizeof err) == 0))
		return "?";
	}
	refuse_list(&a, kept != NULL ? &b : NULL, &r, &l);
	snprintf(out, sizeof out, "%s|%s", buf_str(&r), buf_str(&l));
	for (char *p = out; *p; p++)
		if (*p == '\n')
			*p = ' ';
	buf_free(&r);
	buf_free(&l);
	store_close(&a);
	if (kept != NULL)
		store_close(&b);
	return out;
}

TEST(only_the_changed_ones)
{
	/* amy was removed on the copy, bob's password changed, cat is as before */
	CHECK_STR(list("{\"users\":[" ROOT("r") "," U("amy", "h", "admin", "2000") "," U("bob", "h", "user", "2001") "," U("cat", "h", "user", "2002") "]}",
		       "{\"users\":[" ROOT("r") "," U("bob", "new", "user", "2001") "," U("cat", "h", "user", "2002") "]}"),
		  "amy bob |");
	/* a role taken away, a port taken away, a key taken away */
	CHECK_STR(list("{\"users\":[" ROOT("r") "," U("amy", "h", "admin", "2000") ",{\"name\":\"bob\",\"hash\":\"h\",\"role\":\"user\",\"uid\":2001,\"ports\":[1,2]}]}",
		       "{\"users\":[" ROOT("r") "," U("amy", "h", "user", "2000") ",{\"name\":\"bob\",\"hash\":\"h\",\"role\":\"user\",\"uid\":2001,\"ports\":[1]}]}"),
		  "amy bob |");
	CHECK_STR(list("{\"users\":[" ROOT("r") "]}", "{\"users\":[" ROOT("r") "," U("new", "h", "user", "2000") "]}"), "|");
}

/* A difference in anything the file keeps of a user counts; the same written otherwise (the
 * order of its members, the systems' order) does not. */
TEST(any_difference_counts)
{
#define BOB(rest) "{\"users\":[" ROOT("r") ",{\"name\":\"bob\",\"hash\":\"h\"" rest "}]}"
#define FULL ",\"role\":\"user\",\"uid\":2001,\"keys\":[\"k1\",\"k2\"],\"ports\":[1],\"watch\":[2],\"manage\":[3],\"systems\":{\"101\":\"manage\",\"102\":\"use\"}"
	static const struct {
		const char *kept;
		bool same;
	} c[] = {
		{BOB(FULL), true},
		{BOB(",\"systems\":{\"102\":\"use\",\"101\":\"manage\"},\"manage\":[3],\"watch\":[2],\"ports\":[1],\"keys\":[\"k1\",\"k2\"],\"uid\":2001,\"role\":\"user\""), true},
		/* the systems: one taken away, all, a lower level, another system, one more */
		{BOB(",\"role\":\"user\",\"uid\":2001,\"keys\":[\"k1\",\"k2\"],\"ports\":[1],\"watch\":[2],\"manage\":[3],\"systems\":{\"102\":\"use\"}"), false},
		{BOB(",\"role\":\"user\",\"uid\":2001,\"keys\":[\"k1\",\"k2\"],\"ports\":[1],\"watch\":[2],\"manage\":[3]"), false},
		{BOB(",\"role\":\"user\",\"uid\":2001,\"keys\":[\"k1\",\"k2\"],\"ports\":[1],\"watch\":[2],\"manage\":[3],\"systems\":{\"101\":\"watch\",\"102\":\"use\"}"), false},
		{BOB(",\"role\":\"user\",\"uid\":2001,\"keys\":[\"k1\",\"k2\"],\"ports\":[1],\"watch\":[2],\"manage\":[3],\"systems\":{\"103\":\"manage\",\"102\":\"use\"}"), false},
		{BOB(",\"role\":\"user\",\"uid\":2001,\"keys\":[\"k1\",\"k2\"],\"ports\":[1],\"watch\":[2],\"manage\":[3],\"systems\":{\"101\":\"manage\",\"102\":\"use\",\"103\":\"use\"}"), false},
		/* the rest, one by one */
		{BOB(",\"must_change\":true" FULL), false},
		{BOB(",\"role\":\"admin\",\"uid\":2001,\"keys\":[\"k1\",\"k2\"],\"ports\":[1],\"watch\":[2],\"manage\":[3],\"systems\":{\"101\":\"manage\",\"102\":\"use\"}"), false},
		{BOB(",\"role\":\"user\",\"uid\":2002,\"keys\":[\"k1\",\"k2\"],\"ports\":[1],\"watch\":[2],\"manage\":[3],\"systems\":{\"101\":\"manage\",\"102\":\"use\"}"), false},
		{BOB(",\"role\":\"user\",\"uid\":2001,\"keys\":[\"k1\"],\"ports\":[1],\"watch\":[2],\"manage\":[3],\"systems\":{\"101\":\"manage\",\"102\":\"use\"}"), false},
		{BOB(",\"role\":\"user\",\"uid\":2001,\"keys\":[\"k1\",\"k2\"],\"watch\":[2],\"manage\":[3],\"systems\":{\"101\":\"manage\",\"102\":\"use\"}"), false},
		{BOB(",\"role\":\"user\",\"uid\":2001,\"keys\":[\"k1\",\"k2\"],\"ports\":[1],\"manage\":[3],\"systems\":{\"101\":\"manage\",\"102\":\"use\"}"), false},
		{BOB(",\"role\":\"user\",\"uid\":2001,\"keys\":[\"k1\",\"k2\"],\"ports\":[1],\"watch\":[2],\"systems\":{\"101\":\"manage\",\"102\":\"use\"}"), false},
	};
	for (size_t i = 0; i < sizeof c / sizeof c[0]; i++)
		if (!CHECK_STR(list(BOB(FULL), c[i].kept), c[i].same ? "|" : "bob |"))
			fprintf(stderr, "  case %zu\n", i);
}

static void grant(void *arg, struct user *u, int n)
{
	for (int i = 0; i < n; i++)
		u[i].usb[0] = u[i].uid == 2001 ? *(const unsigned char *)arg : 0;
}

/* The rights on the USB consoles, which are in a file of their own, count too. */
TEST(usb_rights_count)
{
	static const char body[] = "{\"users\":[" ROOT("r") "," U("bob", "h", "user", "2001") "," U("cat", "h", "user", "2002") "]}";
	unsigned char use = LEVEL_USE, watch = LEVEL_WATCH;
	struct store a, b;
	struct store_opts oa = {.root_is_user = true, .grants = grant, .grants_arg = &use}, ob = oa;
	struct buf r = {0}, l = {0};
	char err[512];
	const char *p = in(t_tmpdir(), "a.json");
	ob.grants_arg = &watch;
	put(p, body, 0600);
	REQUIRE(store_open(&a, p, &oa, err, sizeof err) == 0 && store_open(&b, p, &ob, err, sizeof err) == 0);
	refuse_list(&a, &b, &r, &l);
	CHECK_STR(buf_str(&r), "bob\n");
	watch = LEVEL_USE;
	store_regrant(&b);
	r.len = 0;
	refuse_list(&a, &b, &r, &l);
	CHECK_INT(r.len, 0);
	buf_free(&r);
	buf_free(&l);
	store_close(&a);
	store_close(&b);
}

/* One who has the name of one of the unit's own accounts has the web UI only, and is not the
 * administrator who may log in, so a changed one is let in as well. */
TEST(one_left_out_does_not_count)
{
	static const char now[] = "{\"users\":[" U("lighttpd", "h", "admin", "2000") "," U("amy", "h", "admin", "2001") "," U("bob", "h", "user", "2002") "]}",
			  kept[] = "{\"users\":[" U("lighttpd", "h", "admin", "2000") "," U("amy", "new", "admin", "2001") "," U("bob", "new", "user", "2002") "]}";
	const char *d = t_tmpdir();
	REQUIRE(d);
	put(in(d, "passwd"), "root:x:0:0::/:/bin/sh\nlighttpd:x:103:103::/:/bin/false\n", 0644);
	CHECK_STR(list(now, kept), "amy bob |");
	users_set_accounts_base(d);
	CHECK_STR(list(now, kept), "bob |amy ");
	users_set_accounts_base(NULL);
}

TEST(an_administrator_is_always_left)
{
	/* root is never refused, whoever else is the same in both (nobody may know that one's
	 * password); it logs in with the password of the accounts in use */
	CHECK_STR(list("{\"users\":[" ROOT("old") "," U("amy", "h", "admin", "2000") "," U("carol", "h", "admin", "2003") "]}",
		       "{\"users\":[" ROOT("new") "," U("amy", "new", "admin", "2000") "," U("carol", "h", "admin", "2003") "]}"),
		  "amy |root ");
	CHECK_STR(list("{\"users\":[" ROOT("old") "," U("amy", "h", "admin", "2000") "]}",
		       "{\"users\":[" ROOT("new") "]}"), "amy |root ");
	/* no root: an administrator who is the same, else every administrator */
	CHECK_STR(list("{\"users\":[" U("amy", "h", "admin", "2000") "," U("bob", "h", "admin", "2001") "]}",
		       "{\"users\":[" U("amy", "h", "admin", "2000") "]}"), "bob |");
	CHECK_STR(list("{\"users\":[" U("amy", "h", "admin", "2000") "," U("bob", "h", "admin", "2001") "," U("cat", "h", "user", "2002") "]}",
		       "{\"users\":[" ROOT("new") "]}"), "cat |amy bob ");
}

TEST(without_the_copy)
{
	CHECK_STR(list("{\"users\":[" ROOT("r") "," U("amy", "h", "admin", "2000") "," U("bob", "h", "user", "2001") "]}", NULL),
		  "amy bob |root ");
	CHECK_STR(list("{\"users\":[" U("amy", "h", "admin", "2000") "," U("bob", "h", "user", "2001") "]}", NULL),
		  "bob |amy ");
	CHECK_STR(list("{\"users\":[]}", NULL), "|");
}

TEST(the_store_keeps_to_it)
{
	const char *d = t_tmpdir();
	struct store s;
	char err[512];
	char list_path[4300];
	snprintf(list_path, sizeof list_path, "%s", in(d, "refused"));
	struct store_opts o = {.root_is_user = true, .refused = list_path};
	REQUIRE(store_open(&s, in(d, "u.json"), &o, err, sizeof err) == 0);
	REQUIRE(store_create(&s, "root", "pw", "admin", NULL, 0, NULL, 0, false, err, sizeof err) == 0);
	REQUIRE(store_create(&s, "amy", "pw", "user", NULL, 0, NULL, 0, false, err, sizeof err) == 0);
	CHECK_INT(store_check(&s, "amy", "pw"), 1);
	put(in(d, "refused"), "amy\n", 0644);
	CHECK(store_lookup(&s, "amy") == NULL);
	CHECK(store_by_uid(&s, 2000) == NULL);
	CHECK_INT(store_check(&s, "amy", "pw"), 0);
	CHECK_INT(store_check(&s, "root", "pw"), 1);
	CHECK(store_find(&s, "amy") != NULL);
	/* a name in the list is that name only */
	put(in(d, "refused"), "am\nmy\namyx\n", 0644);
	CHECK(store_lookup(&s, "amy") != NULL);
	put(in(d, "refused"), "amy\n", 0644);
	/* a change keeps the user in the file, and refused */
	CHECK_INT(store_set_password(&s, "amy", "pw2", false, err, sizeof err), 0);
	CHECK(store_lookup(&s, "amy") == NULL);
	int n;
	store_users(&s, &n);
	CHECK_INT(n, 2);
	/* a list that cannot be read: root alone */
	REQUIRE(unlink(in(d, "refused")) == 0);
	REQUIRE(mkdir(in(d, "refused"), 0755) == 0);
	CHECK(store_lookup(&s, "amy") == NULL);
	CHECK(store_lookup(&s, "root") != NULL);
	/* decided: the list is gone */
	REQUIRE(rmdir(in(d, "refused")) == 0);
	CHECK_INT(store_check(&s, "amy", "pw2"), 1);
	store_close(&s);
}

/* The day a password expires is in the last field of its line in shadow, root's too (Go's
 * TestExpiryTable and TestWriteLastDay); a clock that is not set changes nothing. */
static int64_t clock_at;
static int64_t at(void)
{
	return clock_at;
}

TEST(the_day_a_password_expires)
{
	const char *d = t_tmpdir();
	char err[512], got[2048] = "";
	REQUIRE(mkdir(in(d, "base"), 0755) == 0 && mkdir(in(d, "out"), 0755) == 0);
	put(in(d, "base/passwd"), "root:x:0:0:root:/root:/bin/sh\n", 0644);
	put(in(d, "base/shadow"), "root:*:::::::\nbin:*:::::::\n", 0600);
	put(in(d, "base/group"), "root:x:0:\nwheel:x:10:root\nconsole:x:101:\n", 0644);
	put(in(d, "u.json"),
	    "{\"policy\":{\"min_length\":8,\"classes\":1,\"max_age_days\":30,\"history\":0,\"expiry_since\":1728000001},"
	    "\"users\":[{\"name\":\"amy\",\"hash\":\"$6$a\",\"role\":\"admin\",\"uid\":2000,\"password_set\":1814400000},"
	    "{\"name\":\"new\",\"hash\":\"$6$n\",\"role\":\"user\",\"uid\":2001,\"must_change\":true},"
	    "{\"name\":\"root\",\"hash\":\"$6$r\",\"role\":\"admin\",\"uid\":0,\"password_set\":100}]}", 0600);
	struct store_opts so = {.root_is_user = true, .now = at};
	for (int i = 0; i < 2; i++) {
		struct store s;
		int n;
		clock_at = i ? 1814500000 : 100;
		if (!CHECK(store_open(&s, in(d, "u.json"), &so, err, sizeof err) == 0)) {
			fprintf(stderr, "%s\n", err);
			return;
		}
		struct accounts_opts o = {.root_is_user = true, .store = &s};
		const struct user *u = store_users(&s, &n);
		if (!CHECK(accounts_write(in(d, "base"), in(d, "out"), "console", u, n, &o, err, sizeof err) == 0))
			fprintf(stderr, "%s\n", err);
		store_close(&s);
		FILE *f = fopen(in(d, "out/shadow"), "r");
		REQUIRE(f != NULL);
		got[fread(got, 1, sizeof got - 1, f)] = '\0';
		fclose(f);
		CHECK_STR(got, "root:$6$r:::::::20031\nbin:*:::::::\namy:$6$a::0:99999:7:::21030\nnew:*::0:99999:7:::\n");
	}
}

TEST(the_system_accounts_keep_to_it)
{
	const char *d = t_tmpdir();
	char err[512], got[2048] = "";
	REQUIRE(mkdir(in(d, "base"), 0755) == 0 && mkdir(in(d, "out"), 0755) == 0);
	put(in(d, "base/passwd"), "root:x:0:0:root:/root:/bin/sh\n", 0644);
	put(in(d, "base/shadow"), "root:*:::::::\n", 0600);
	put(in(d, "base/group"), "root:x:0:\nwheel:x:10:root\nconsole:x:101:\n", 0644);
	char *key[1] = {(char *)"ssh-ed25519 AAAA"};
	struct user u = {.name = "amy", .hash = "$6$secret", .role = ROLE_ADMIN, .uid = 2000,
			 .keys = key, .nkeys = 1};
	struct accounts_opts o = {.root_is_user = true};
	for (int i = 0; i < 2; i++) {
		u.refused = i == 1;
		if (!CHECK(accounts_write(in(d, "base"), in(d, "out"), "console", &u, 1, &o, err, sizeof err) == 0))
			fprintf(stderr, "%s\n", err);
		FILE *f = fopen(in(d, "out/shadow"), "r");
		REQUIRE(f != NULL);
		got[fread(got, 1, sizeof got - 1, f)] = '\0';
		fclose(f);
		CHECK((strstr(got, "amy:$6$secret:") != NULL) == (i == 0));
		CHECK((strstr(got, "amy:*:") != NULL) == (i == 1));
		CHECK((access(in(d, "out/keys/amy"), F_OK) == 0) == (i == 0));
		f = fopen(in(d, "out/group"), "r");
		REQUIRE(f != NULL);
		got[fread(got, 1, sizeof got - 1, f)] = '\0';
		fclose(f);
		CHECK((strstr(got, ",amy") != NULL) == (i == 0));
	}
}
