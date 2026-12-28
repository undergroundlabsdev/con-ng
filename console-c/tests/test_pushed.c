/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * pushed: the users that mothership gives, with the Go code's own answers (tests/fixtures/pushed:
 * lists.json and unit.json, made by go test ./internal/pushed -run Vectors -update).
 */
#include "t.h"

#define TFIX_DIR "pushed"
#include "tfix.h"

#include <malloc.h>
#include <sys/stat.h>

#include "accounts.h"
#include "cJSON.h"
#include "crypt6.h"
#include "gojson.h"
#include "pushed.h"
#include "refuse.h"
#include "session.h"
#include "users.h"

#define KEY "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

T_FN cJSON *json(const char *name)
{
	size_t n;
	char *d = slurp(fixture(name), &n);
	cJSON *j = d != NULL ? cJSON_Parse(d) : NULL;
	free(d);
	CHECK(j != NULL);
	return j;
}

T_FN const char *str(const cJSON *o, const char *name)
{
	const cJSON *v = cJSON_GetObjectItemCaseSensitive(o, name);
	return cJSON_IsString(v) ? v->valuestring : "";
}

T_FN int num(const cJSON *o, const char *name)
{
	const cJSON *v = cJSON_GetObjectItemCaseSensitive(o, name);
	return cJSON_IsNumber(v) ? v->valueint : 0;
}

struct said {
	char line[300][256];
	int n;
};

T_FN void say(void *arg, const char *name, const char *why)
{
	struct said *s = arg;
	if (s->n < 300)
		snprintf(s->line[s->n++], sizeof s->line[0], "%s: %s", name, why);
}

T_FN void same_said(const struct said *s, const cJSON *want)
{
	CHECK_INT(s->n, cJSON_GetArraySize(want));
	for (int i = 0; i < s->n && i < cJSON_GetArraySize(want); i++)
		CHECK_STR(s->line[i], cJSON_GetArrayItem(want, i)->valuestring);
}

TEST(lists)
{
	static struct said s;
	cJSON *all = json("lists.json"), *c;
	cJSON_ArrayForEach(c, all) {
		struct pushed_list l;
		char err[256] = "";
		const char *data = str(c, "Data");
		int users = num(c, "Users"), bytes = num(c, "Bytes");
		s.n = 0;
		int rc = pushed_read(&l, data, strlen(data), users ? users : PUSHED_USERS_MAX, bytes ? (size_t)bytes : PUSHED_BYTES_MAX, say, &s, err, sizeof err);
		CHECK_STR(err, str(c, "Error"));
		CHECK_INT(rc, *str(c, "Error") ? -1 : 0);
		same_said(&s, cJSON_GetObjectItem(c, "Left"));
		CHECK_STR(rc == 0 ? l.from : "", str(c, "From"));
		CHECK_STR(rc == 0 ? l.made : "", str(c, "Made"));
		const cJSON *used = cJSON_GetObjectItem(c, "Used"), *w;
		CHECK_INT(l.n, cJSON_GetArraySize(used));
		int i = 0;
		cJSON_ArrayForEach(w, used) {
			static const char *const levels[] = {"viewer", "operator", "manager", "admin"};
			if (i >= l.n)
				break;
			const struct pushed_user *u = &l.u[i++];
			char id[PUSHED_ID_LEN + 1];
			pushed_id(u, id);
			CHECK_STR(id, str(w, "id"));
			CHECK_INT(u->number, num(w, "n"));
			CHECK_STR(pushed_name(&l, u), str(w, "name"));
			CHECK_STR(levels[u->level], str(w, "level"));
			CHECK_STR(pushed_hash(&l, u), str(w, "hash"));
			const cJSON *keys = cJSON_GetObjectItem(w, "keys");
			CHECK_INT(u->nkeys, cJSON_GetArraySize(keys));
			for (int k = 0; k < u->nkeys && k < cJSON_GetArraySize(keys); k++)
				CHECK_STR(pushed_key(&l, u, k), cJSON_GetArrayItem(keys, k)->valuestring);
		}
		if (t_failed)
			fprintf(stderr, "  (%s)\n", str(c, "Name"));
		pushed_free(&l);
	}
	cJSON_Delete(all);
}

/* The list of unit.json, read, kept and read again. */
T_FN void load_unit(const cJSON *c, struct pushed_list *l)
{
	char err[256] = "";
	const char *path = path_in(t_tmpdir(), "kept.json"), *data = str(c, "Data");
	struct pushed_list first;
	REQUIRE(pushed_read(&first, data, strlen(data), PUSHED_USERS_MAX, PUSHED_BYTES_MAX, NULL, NULL, err, sizeof err) == 0);
	CHECK_STR(first.made, "2026-12-25T20:00:00Z");
	CHECK_INT((int)strlen(first.hash), 96);
	first.admins = cJSON_IsTrue(cJSON_GetObjectItem(c, "Admins"));
	memset(&first.at, 0, sizeof first.at);
	for (int i = 0; i < 48; i++)
		strcat(first.at.key, "0a");
	for (int i = 0; i < 16; i++)
		strcat(first.at.run, "b7");
	first.at.generation = 3;
	first.at.epoch = 2;
	first.at.position = UINT64_C(1) << 60;
	first.at.stored = true;
	const struct pushed_at at = first.at;
	CHECK_INT(pushed_write(path, &first, err, sizeof err), 0);
	pushed_free(&first);
	struct stat st;
	CHECK(stat(path, &st) == 0 && (st.st_mode & 07777) == 0600);
	CHECK(same_bytes(path, str(c, "Kept"), strlen(str(c, "Kept")), "Go's"));
	CHECK_INT(pushed_load(l, path, NULL, NULL, err, sizeof err), 1);
	CHECK_STR(err, "");
	CHECK_STR(l->at.key, at.key);
	CHECK_STR(l->at.run, at.run);
	CHECK(l->at.generation == 3 && l->at.epoch == 2 && l->at.position == at.position && l->at.stored);
}

TEST(accounts_as_go)
{
	static struct said s;
	cJSON *c = json("unit.json"), *k;
	struct pushed_list l;
	struct store st;
	char err[512] = "", base[512], out[512];
	load_unit(c, &l);
	snprintf(base, sizeof base, "%s", path_in(t_tmpdir(), "base"));
	snprintf(out, sizeof out, "%s", path_in(t_tmpdir(), "out"));
	mkdir(base, 0755);
	put(path_in(base, "passwd"), str(c, "Passwd"), strlen(str(c, "Passwd")), 0600);
	put(path_in(base, "group"), str(c, "Group"), strlen(str(c, "Group")), 0600);
	put(path_in(base, "shadow"), str(c, "Shadow"), strlen(str(c, "Shadow")), 0600);
	const char *own = path_in(t_tmpdir(), "users.json");
	put(own, str(c, "Own"), strlen(str(c, "Own")), 0600);
	REQUIRE(store_open(&st, own, NULL, err, sizeof err) == 0);
	int n;
	const struct user *users = store_users(&st, &n);
	struct accounts_opts o = {.ssh_passwords = true, .store = &st, .pushed = &l, .left_out_pushed = say, .left_out_arg = &s};
	s.n = 0;
	CHECK_INT(accounts_write(base, out, "console", users, n, &o, err, sizeof err), 0);
	CHECK_STR(err, "");
	same_said(&s, cJSON_GetObjectItem(c, "Left"));
	CHECK(same_bytes(path_in(out, "passwd"), str(c, "OutPasswd"), strlen(str(c, "OutPasswd")), "Go's"));
	CHECK(same_bytes(path_in(out, "group"), str(c, "OutGroup"), strlen(str(c, "OutGroup")), "Go's"));
	CHECK(same_bytes(path_in(out, "shadow"), str(c, "OutShadow"), strlen(str(c, "OutShadow")), "Go's"));
	char keys[600];
	snprintf(keys, sizeof keys, "%s/keys", out);
	int files = 0;
	cJSON_ArrayForEach(k, cJSON_GetObjectItem(c, "OutKeys")) {
		CHECK(same_bytes(path_in(keys, k->string), k->valuestring, strlen(k->valuestring), "Go's"));
		files++;
	}
	DIR *d = opendir(keys);
	for (struct dirent *e; d != NULL && (e = readdir(d)) != NULL;)
		files -= e->d_name[0] != '.';
	if (d != NULL)
		closedir(d);
	CHECK_INT(files, 0);

	/* nobody is let in while it is not known which accounts are the newer ones */
	store_close(&st);
	const char *refused = path_in(t_tmpdir(), "refused");
	mkdir(refused, 0755); /* there, and not readable as a file */
	struct store_opts so = {.refused = refused};
	REQUIRE(store_open(&st, path_in(t_tmpdir(), "users.json"), &so, err, sizeof err) == 0);
	users = store_users(&st, &n);
	CHECK_INT(accounts_write(base, out, "console", users, n, &o, err, sizeof err), 0);
	char *text = slurp(path_in(out, "shadow"), NULL);
	CHECK(text != NULL && strstr(text, "\nzoe:*:") != NULL && strstr(text, "\nroot2:*:") != NULL && strstr(text, "$6$") == NULL);
	free(text);
	text = slurp(path_in(out, "group"), NULL);
	CHECK(text != NULL && strstr(text, "root2") == NULL);
	free(text);
	CHECK(access(path_in(keys, "zoe"), F_OK) != 0);
	CHECK_INT(store_set_pushed(&st, &l), 0);
	CHECK(store_lookup(&st, "zoe") == NULL && store_by_uid(&st, 10300) == NULL);
	rmdir(refused);
	CHECK(store_lookup(&st, "zoe") != NULL && store_by_uid(&st, 10300) != NULL);
	put(refused, "zoe\n", 4, 0600);
	CHECK(store_lookup(&st, "zoe") == NULL && store_lookup(&st, "mgr") != NULL);
	store_close(&st);
	pushed_free(&l);
	cJSON_Delete(c);
}

static int most_ports, most_systems;

T_FN void most(void *arg, int *ports, int *systems)
{
	(void)arg;
	*ports = most_ports;
	*systems = most_systems;
}

T_FN int level_of(const char *name)
{
	int l = LEVEL_NONE;
	while (l < LEVEL_MANAGE && strcmp(level_name((enum level)l), name) != 0)
		l++;
	return l;
}

/* A list of n users, each with a password and a key of its own; with the names "p0" and so on. */
T_FN void make_list(struct pushed_list *l, int n, const char *level)
{
	struct buf b = {0};
	char err[256] = "";
	buf_adds(&b, "{\"mothership\":\"central\",\"made\":\"x\",\"hash\":\"");
	for (int i = 0; i < 96; i++)
		buf_adds(&b, "a");
	buf_adds(&b, "\",\"users\":[");
	for (int i = 0; i < n; i++) {
		buf_addf(&b, "%s{\"id\":\"%032x\",\"n\":%d,\"name\":\"p%d-somebody\",\"level\":\"%s\",\"hash\":\"$6$rounds=2500$abcdefghijklmnop$", i ? "," : "", i + 1, i + 1, i, level);
		for (int k = 0; k < 86; k++)
			buf_adds(&b, "x");
		buf_adds(&b, "\",\"keys\":[\"" KEY "\"]}");
	}
	buf_adds(&b, "]}");
	CHECK_INT(pushed_read(l, buf_str(&b), b.len, PUSHED_USERS_MAX, PUSHED_BYTES_MAX, NULL, NULL, err, sizeof err), 0);
	CHECK_STR(err, "");
	CHECK_INT(l->n, n);
	buf_free(&b);
}

T_FN void open_with(struct store *s, const char *const *names, int n, bool root)
{
	char err[256] = "";
	struct store_opts o = {.root_is_user = root};
	char path[4096];
	snprintf(path, sizeof path, "%s", path_in(t_tmpdir(), "u.json"));
	unlink(path);
	REQUIRE(store_open(s, path, &o, err, sizeof err) == 0);
	for (int i = 0; i < n; i++)
		CHECK_INT(store_create(s, names[i], "a local password", i == 0 ? "admin" : "user", NULL, 0, NULL, 0, false, err, sizeof err), 0);
	CHECK_STR(err, "");
}

TEST(rights_as_go)
{
	cJSON *c = json("unit.json"), *r;
	struct store s;
	open_with(&s, NULL, 0, true);
	int n = 0;
	cJSON_ArrayForEach(r, cJSON_GetObjectItem(c, "Rights")) {
		struct pushed_list l;
		make_list(&l, 1, str(r, "Level"));
		l.admins = cJSON_IsTrue(cJSON_GetObjectItem(r, "Admins"));
		l.most = most;
		most_ports = level_of(str(r, "Ports"));
		most_systems = level_of(str(r, "Systems"));
		CHECK_INT(store_set_pushed(&s, &l), 0);
		pushed_free(&l);
		const struct user *u = store_lookup(&s, "p0-somebody");
		REQUIRE(u != NULL);
		CHECK(!u->use_all);
		CHECK_STR(role_name(u->role), str(r, "Role"));
		for (int p = 1; p <= USERS_MAX_PORTS; p += USERS_MAX_PORTS - 1)
			CHECK_STR(level_name(user_access(u, p)), str(r, "Port"));
		CHECK_STR(level_name(user_access(u, SYS_FIRST)), str(r, "System"));
		CHECK_STR(level_name(user_access(u, SYS_LAST)), str(r, "System"));
		CHECK_STR(level_name(user_access(u, USB_FIRST)), str(r, "USB"));
		n++;
	}
	CHECK_INT(n, 128);
	/* a setting that is lowered holds at the next lookup */
	struct pushed_list l;
	make_list(&l, 1, "operator");
	l.most = most;
	most_ports = most_systems = LEVEL_MANAGE;
	store_set_pushed(&s, &l);
	CHECK_INT(user_access(store_lookup(&s, "p0-somebody"), 1), LEVEL_USE);
	most_ports = LEVEL_WATCH;
	CHECK_INT(user_access(store_lookup(&s, "p0-somebody"), 1), LEVEL_WATCH);
	l.most = NULL;
	store_set_pushed(&s, &l);
	CHECK_INT(user_access(store_lookup(&s, "p0-somebody"), 1), LEVEL_NONE);
	pushed_free(&l);
	store_close(&s);
	cJSON_Delete(c);
}

TEST(local_wins)
{
	struct store s;
	static const char *const names[] = {"root", "p1-somebody"};
	char err[256] = "";
	open_with(&s, names, 2, true);
	struct pushed_list l;
	make_list(&l, 3, "admin");
	l.admins = true;
	int before;
	store_users(&s, &before);
	CHECK_INT(store_pushed_state(&s), PUSHED_OFF);
	CHECK_INT(store_set_pushed(&s, &l), 0);
	CHECK_INT(store_pushed_state(&s), PUSHED_OPEN);
	const struct user *u = store_lookup(&s, "p1-somebody");
	CHECK(u != NULL && u->uid >= USERS_FIRST_UID && u->uid < PUSHED_UID && u->pushed_id[0] == '\0' && u->role == ROLE_USER);
	CHECK_INT(store_check(&s, "p1-somebody", "a local password"), 1);
	CHECK(store_by_uid(&s, PUSHED_UID + 2) == NULL);
	/* whatever manages users knows the unit's own only */
	int after;
	store_users(&s, &after);
	CHECK_INT(after, before);
	CHECK(store_find(&s, "p0-somebody") == NULL);
	CHECK_INT(store_delete(&s, "p0-somebody", err, sizeof err), -1);
	CHECK_INT(store_set_role(&s, "p0-somebody", "user", err, sizeof err), -1);
	CHECK_INT(store_delete(&s, "root", err, sizeof err), -1);
	struct store_draft d = {0};
	CHECK_INT(store_draft_begin(&s, &d, err, sizeof err), 0);
	CHECK(store_lookup(&d.d, "p0-somebody") == NULL);
	store_draft_end(&s, &d, false);
	/* and after it is gone the other counts */
	CHECK_STR(store_also_pushed(&s, "p1-somebody"), "central");
	CHECK(store_also_pushed(&s, "nobody-here") == NULL);
	CHECK_INT(store_delete(&s, "p1-somebody", err, sizeof err), 0);
	u = store_lookup(&s, "p1-somebody");
	CHECK(u != NULL && u->uid == PUSHED_UID + 2 && u->role == ROLE_ADMIN && u->nkeys == 0);
	CHECK(store_by_uid(&s, PUSHED_UID + 2) != NULL);
	CHECK_INT(store_check(&s, "p1-somebody", "a local password"), 0);
	size_t n;
	char *file = slurp(path_in(t_tmpdir(), "u.json"), &n);
	CHECK(file != NULL && strstr(file, "central") == NULL && strstr(file, "p0-") == NULL);
	free(file);
	/* mothership's have no end of a password here */
	struct pwpolicy pol = PWPOLICY_DEFAULT;
	pol.max_age_days = 1;
	CHECK_INT(store_set_policy(&s, &pol, err, sizeof err), 0);
	CHECK_INT((int)store_expires(&s, store_lookup(&s, "p0-somebody")), 0);
	l.not_open = true;
	store_set_pushed(&s, &l);
	CHECK_INT(store_pushed_state(&s), PUSHED_NOT_OPEN);
	CHECK(store_lookup(&s, "p0-somebody") == NULL && store_by_uid(&s, PUSHED_UID + 1) == NULL);
	/* the root of the unit stays the unit's, whatever a list says */
	store_set_pushed(&s, NULL);
	CHECK(store_lookup(&s, "p0-somebody") == NULL);
	pushed_free(&l);
	store_close(&s);
}

TEST(a_person_not_a_name)
{
	struct store s;
	static const char *const names[] = {"root"};
	open_with(&s, names, 1, true);
	struct pushed_list l;
	make_list(&l, 2, "operator");
	l.u[0].hash = l.u[1].hash = 0; /* neither has a password */
	store_set_pushed(&s, &l);
	/* without a hash nothing lets in, nor what the decoy is of */
	CHECK_INT(store_check(&s, "p0-somebody", "decoy"), 0);
	CHECK_INT(store_check(&s, "p0-somebody", ""), 0);
	struct sessions *t = sessions_new();
	char stamp[USERS_STAMP_LEN], tok[SESSION_TOKEN_LEN + 1];
	users_stamp(store_lookup(&s, "p0-somebody"), stamp);
	CHECK_INT(sessions_start(t, "p0-somebody", stamp, 100, tok), 0);
	CHECK(sessions_user(t, tok, &s, 101) != NULL);
	store_set_pushed(&s, &l); /* the same list again */
	CHECK(sessions_user(t, tok, &s, 102) != NULL);
	unsigned uid = store_lookup(&s, "p0-somebody")->uid;
	char id[PUSHED_ID_LEN + 1];
	pushed_id(&l.u[0], id);
	CHECK(users_same(store_lookup(&s, "p0-somebody"), uid, id));
	l.u[0].id[3] ^= 1; /* the same name and number: somebody else */
	store_set_pushed(&s, &l);
	CHECK(!users_same(store_lookup(&s, "p0-somebody"), uid, id));
	CHECK(sessions_user(t, tok, &s, 103) == NULL);
	/* the longest stamp there is */
	pushed_free(&l);
	make_list(&l, 1, "viewer");
	store_set_pushed(&s, &l);
	users_stamp(store_lookup(&s, "p0-somebody"), stamp);
	CHECK_INT((int)strlen(stamp), 32 + 1 + 119 - 1);
	CHECK_INT(sessions_start(t, "p0-somebody", stamp, 100, tok), 0);
	CHECK(sessions_user(t, tok, &s, 101) != NULL);
	char how[100];
	users_how(store_lookup(&s, "p0-somebody"), "the unit's own password (no RADIUS server answered)", how, sizeof how);
	CHECK_STR(how, "the password from mothership (no RADIUS server answered)");
	users_how(store_lookup(&s, "p0-somebody"), "RADIUS server a", how, sizeof how);
	CHECK_STR(how, "RADIUS server a");
	users_how(store_lookup(&s, "root"), "the unit's own password", how, sizeof how);
	CHECK_STR(how, "the unit's own password");
	sessions_free(t);
	pushed_free(&l);
	store_close(&s);
}

TEST(files_that_are_not_right)
{
	struct pushed_list l;
	char err[600] = "";
	const char *path = path_in(t_tmpdir(), "none.json");
	CHECK_INT(pushed_load(&l, path, NULL, NULL, err, sizeof err), 0);
	static const char *const bad[] = {"", "{", "null", "[]", "{\"mothership\":\"m\"}", "{\"mothership\":\"m\",\"users\":{}}", "{\"mothership\":\"m\",\"users\":[],\"more\":1}"};
	for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
		put(path, bad[i], strlen(bad[i]), 0600);
		CHECK_INT(pushed_load(&l, path, NULL, NULL, err, sizeof err), -1);
		CHECK(l.u == NULL && l.text == NULL && l.from == NULL);
	}
	unlink(path);
	CHECK_INT(symlink("/etc/passwd", path), 0);
	CHECK_INT(pushed_load(&l, path, NULL, NULL, err, sizeof err), -1);
}

/* What the service holds: no more than the design allows (section 10). */
TEST(memory)
{
	static const struct {
		int users;
		size_t most;
	} want[] = {{10, 4 << 10}, {50, 18 << 10}, {200, 70 << 10}};
	for (int i = 0; i < 3; i++) {
		struct pushed_list l, kept;
		make_list(&l, want[i].users, "operator");
		CHECK_INT(pushed_copy(&kept, &l), 0);
		CHECK_INT(kept.u[0].nkeys, 0);
		CHECK(memmem(kept.text, kept.len, "ssh-", 4) == NULL);
		printf("  %d users: %zu bytes in the service, %zu with a key each\n", want[i].users, pushed_size(&kept), pushed_size(&l));
		CHECK(pushed_size(&kept) <= want[i].most);
		pushed_free(&l);
		pushed_free(&kept);
	}
}
