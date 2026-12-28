/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * pushkeep: the keeper of the users that mothership gives, with the cases of
 * console/internal/pushkeep/keep_test.go. This program is the helper too, in con-uplink's place: its blocks
 * are not encrypted, only laid out as the real ones are (what con-uplink checks is tested with
 * tests/fixtures/pushed/blocks.json, and both together in tests/pushed_users_e2e.py).
 */
#include "t.h"

#define TFIX_DIR "pushed"
#include "tfix.h"

#include <inttypes.h>
#include <poll.h>

#include "cJSON.h"
#include "loop.h"
#include "mpolicy.h"
#include "msetting.h"
#include "msockd.h"
#include "pushkeep.h"
#include "safefile.h"
#include "sealing.h"
#include "users.h"

#include "tpush.h"

/* ---- the unit ---- */

struct unit {
	struct loop *l;
	struct store s;
	struct pushkeep *k;
	struct pushkeep_cfg c;
	char state[1024], run[1200], ca[1200], self[2100];
	unsigned char cert; /* the first byte of the CA's certificate */
	char print[PUSHSW_PRINT];
	char said[40000];
	int alerts;
	const char *why; /* of the last done */
	char text[700];
	int done;
	bool no; /* allowed says so */
	int ports, systems;
};

static void most(void *arg, int *ports, int *systems)
{
	const struct unit *u = arg;
	*ports = u->ports;
	*systems = u->systems;
}

static void on_record(void *arg, const char *text)
{
	struct unit *u = arg;
	strcat(strcat(strcat(u->said, "record: "), text), "\n");
}

static void on_alert(void *arg, const char *text, const char *detail)
{
	struct unit *u = arg;
	u->alerts++;
	strcat(strcat(strcat(strcat(strcat(u->said, "alert: "), text), ": "), detail), "\n");
}

static void on_done(void *arg, const char *err)
{
	struct unit *u = arg;
	u->done++;
	u->why = err != NULL ? u->text : NULL;
	snprintf(u->text, sizeof u->text, "%s", err != NULL ? err : "");
}

static const char *at(const struct unit *u, const char *name)
{
	static char p[4][1200];
	static int i;
	i = (i + 1) % 4;
	snprintf(p[i], sizeof p[i], "%s/%s", u->state, name);
	return p[i];
}

static void join(struct unit *u, unsigned char cert)
{
	char der[200];
	memset(der, cert, sizeof der);
	put(at(u, MSOCK_JOINED), "joined\n", 7, 0600);
	put(u->ca, der, sizeof der, 0644);
	pushsw_ca_print((unsigned char *)der, sizeof der, u->print);
	u->cert = cert;
}

static void turns(struct unit *u, long ms)
{
	for (int64_t end = loop_now_ms(u->l) + ms; loop_now_ms(u->l) < end;)
		loop_once(u->l, 10);
}

/* Until nothing is on its way: the thread has looked twice since. */
static void settle(struct unit *u)
{
	turns(u, 120);
}

/* The unit's master key is the byte b (0: it has none), as test_sealing.c has it; -1: its file cannot be
 * read just now. */
static void master_key(int b)
{
	char p[1200], k[40];
	snprintf(p, sizeof p, "%s/key", getenv("CON_NG_RUN"));
	mkdir(p, 0755);
	snprintf(p, sizeof p, "%s/key/state", getenv("CON_NG_RUN"));
	put(p, "", 0, 0644);
	snprintf(p, sizeof p, "%s/key/settings", getenv("CON_NG_RUN"));
	unlink(p);
	rmdir(p);
	memset(k, b, sizeof k);
	k[0] = 0;
	k[1] = 1;
	if (b < 0)
		mkdir(p, 0700);
	else if (b != 0)
		put(p, k, sizeof k, 0600);
}

static void begin(struct unit *u)
{
	char err[600] = "";
	const struct store_opts so = {.root_is_user = true};
	if (u->k != NULL) {
		pushkeep_free(u->k);
		store_close(&u->s);
	}
	CHECK_INT(store_open(&u->s, at(u, "users.json"), &so, err, sizeof err), 0);
	u->c.store = &u->s;
	u->k = pushkeep_new(&u->c);
	REQUIRE(u->k != NULL);
}

static struct unit *unit(const char *dir)
{
	struct unit *u = calloc(1, sizeof *u);
	char err[600] = "", p[1100];
	snprintf(p, sizeof p, "%s/run", dir);
	mkdir(p, 0700);
	setenv("CON_NG_RUN", p, 1);
	master_key(0);
	snprintf(u->run, sizeof u->run, "%s/pushed/users.json", p);
	snprintf(u->ca, sizeof u->ca, "%s/" PUSHSW_CA, p);
	snprintf(u->state, sizeof u->state, "%s/state", dir);
	mkdir(u->state, 0700);
	snprintf(u->self, sizeof u->self, "%s", tpush_self());
	u->l = loop_new(NULL);
	u->ports = u->systems = LEVEL_MANAGE;
	u->c = (struct pushkeep_cfg){.state = u->state, .run = u->run, .helper = u->self, .ca = u->ca, .l = u->l, .most = most,
				     .record = on_record, .alert = on_alert, .arg = u, .every_ms = 1, .look_ms = 20};
	join(u, 0x30);
	struct store s;
	const struct store_opts so = {.root_is_user = true};
	CHECK_INT(store_open(&s, at(u, "users.json"), &so, err, sizeof err), 0);
	CHECK_INT(store_create(&s, "root1", "a password of mine", "admin", NULL, 0, NULL, 0, false, err, sizeof err), 0);
	CHECK_STR(err, "");
	store_close(&s);
	begin(u);
	settle(u);
	return u;
}

static void end(struct unit *u)
{
	pushkeep_free(u->k);
	store_close(&u->s);
	loop_free(u->l);
	free(u);
}

/* A start of the unit: nothing is left in /run. */
static void restart(struct unit *u)
{
	pushkeep_free(u->k);
	store_close(&u->s);
	u->k = NULL;
	unlink(u->run);
	begin(u);
	settle(u);
}

static void await(struct unit *u)
{
	for (int i = 0; i < 3000 && u->done == 0; i++)
		loop_once(u->l, 10);
	CHECK_INT(u->done, 1);
	u->done = 0;
}

static bool allowed(void *arg)
{
	return !((struct unit *)arg)->no;
}

static const char *set(struct unit *u, enum pushsw_level level, const char *print)
{
	pushkeep_set(u->k, level, print, allowed, on_done, u);
	await(u);
	return u->why;
}

static void on(struct unit *u, enum pushsw_level level)
{
	const char *why = set(u, level, u->print);
	CHECK_STR(why != NULL ? why : "", "");
}

static unsigned char *block(const struct unit *u, uint64_t position, size_t pad, size_t *len, const char *const *who)
{
	return tpush_block(u->cert, position, pad, len, who);
}

#define PEOPLE(...) (const char *const[]){__VA_ARGS__, NULL}

/* The answer, "ok" for none. */
static const char *give(struct unit *u, unsigned char *b, size_t len)
{
	if (!pushkeep_take(u->k, b, len, on_done, u)) {
		free(b);
		return "busy";
	}
	await(u);
	return u->why != NULL ? u->why : "ok";
}

static const char *list(struct unit *u, uint64_t position, const char *const *who)
{
	size_t n;
	unsigned char *b = block(u, position, 0, &n, who);
	return give(u, b, n);
}

/* Who of these can log in now, in the store and in the file for the system's accounts. */
static void who_line(struct unit *u, const char *want, int line)
{
	static const char *const names[] = {"alice", "bob", "carol", "eve"};
	char got[100] = "", file[100] = "", err[600] = "";
	struct pushed_list l;
	int rc = pushed_load(&l, u->run, NULL, NULL, err, sizeof err);
	for (int i = 0; i < 4; i++) {
		if (store_lookup(&u->s, names[i]) != NULL)
			strcat(strcat(got, names[i]), " ");
		if (rc > 0 && pushed_find(&l, names[i]) != NULL)
			strcat(strcat(file, names[i]), " ");
	}
	if (rc > 0)
		pushed_free(&l);
	t_check_str(got, want, __FILE__, line, "log in", "want");
	t_check_str(file, want, __FILE__, line, "in memory", "want");
}
#define WHO(want) who_line(u, want, __LINE__)

static cJSON *state(struct unit *u)
{
	static cJSON *was;
	struct buf b = {0};
	pushkeep_json(u->k, &b);
	cJSON_Delete(was);
	was = cJSON_Parse(buf_str(&b));
	buf_free(&b);
	if (was == NULL)
		abort();
	return cJSON_GetObjectItem(was, "state");
}

static const char *word(const cJSON *o, const char *name)
{
	const cJSON *v = cJSON_GetObjectItem(o, name);
	return cJSON_IsString(v) ? v->valuestring : cJSON_IsTrue(v) ? "true" : cJSON_IsFalse(v) ? "false" : "";
}

/* What mothership is told: the member of "have" as text, "" for none. */
static const char *have(struct unit *u, const char *name)
{
	static char out[200];
	char mark[PUSHKEEP_MARK];
	struct buf b = {0};
	pushkeep_told(u->k, &b, mark);
	cJSON *j = cJSON_Parse(buf_str(&b));
	const cJSON *v = name[0] == '.' ? cJSON_GetObjectItem(j, name + 1) : cJSON_GetObjectItem(cJSON_GetObjectItem(j, "have"), name);
	out[0] = '\0';
	if (cJSON_IsNumber(v))
		snprintf(out, sizeof out, "%.0f", v->valuedouble);
	else if (v != NULL)
		snprintf(out, sizeof out, "%.150s", cJSON_IsBool(v) ? (cJSON_IsTrue(v) ? "true" : "false") : cJSON_GetStringValue(v));
	cJSON_Delete(j);
	buf_free(&b);
	return out;
}

static bool there(const char *p)
{
	struct stat st;
	return lstat(p, &st) == 0;
}

static void gone_line(struct unit *u, int line)
{
	t_check(!there(at(u, PUSHSW_FILE)) && !there(at(u, PUSHSW_BOX)) && !there(u->run), __FILE__, line, "its files are gone");
	t_check_int(store_pushed_state(&u->s), PUSHED_OFF, __FILE__, line, "state", "off");
	t_check_str(word(state(u), "level"), "off", __FILE__, line, "level", "off");
	t_check_str(have(u, ".on"), "false", __FILE__, line, "on", "false");
	who_line(u, "", line);
}
#define GONE() gone_line(u, __LINE__)

TEST(the_switch)
{
	struct unit *u = unit(t_tmpdir());
	size_t n;
	GONE();
	unsigned char *b = block(u, 1, 0, &n, NULL);
	CHECK_STR(give(u, b, n), PUSHKEEP_OFF);
	static const char no[] = "the fingerprint is not that of the mothership this unit has joined: nothing was changed";
	CHECK_STR(set(u, PUSHSW_ORDINARY, ""), no);
	CHECK_STR(set(u, PUSHSW_ORDINARY, "12"), no);
	GONE();
	u->no = true; /* his right has gone meanwhile */
	CHECK_STR(set(u, PUSHSW_ORDINARY, u->print), "");
	GONE();
	u->no = false;
	char typed[PUSHSW_PRINT];
	snprintf(typed, sizeof typed, "%s", u->print);
	for (char *p = typed; *p != '\0'; p++)
		*p = *p == ':' ? ' ' : (char)(*p >= 'a' && *p <= 'f' ? *p - 32 : *p);
	CHECK(set(u, PUSHSW_ORDINARY, typed) == NULL);
	CHECK_STR(word(state(u), "level"), "ordinary");
	char key[200];
	snprintf(key, sizeof key, "%s", have(u, ".key"));
	CHECK(key[0] != '\0');
	CHECK_STR(have(u, "hash"), "");
	CHECK_STR(have(u, ".users"), "200");
	CHECK_STR(have(u, ".bytes"), "131072");
	CHECK_STR(list(u, 5, PEOPLE("alice admin")), "ok");
	CHECK_INT(store_lookup(&u->s, "alice")->role, ROLE_USER);
	CHECK(set(u, PUSHSW_ADMINS, "") == NULL); /* the same pair and list */
	CHECK_INT(store_lookup(&u->s, "alice")->role, ROLE_ADMIN);
	CHECK_STR(have(u, ".key"), key);
	struct pushed_list l;
	char err[200];
	CHECK_INT(pushed_load(&l, u->run, NULL, NULL, err, sizeof err), 1);
	CHECK(l.admins);
	pushed_free(&l);
	CHECK(set(u, PUSHSW_OFF, "") == NULL);
	GONE();
	on(u, PUSHSW_ORDINARY);
	CHECK(strcmp(have(u, ".key"), key) != 0);
	WHO("");
	end(u);
}

TEST(it_needs_an_administrator_of_its_own)
{
	struct unit *u = unit(t_tmpdir());
	char err[600] = "";
	CHECK_INT(store_create(&u->s, "keeper", "a password of mine", "admin", NULL, 0, NULL, 0, false, err, sizeof err), 0);
	CHECK_INT(store_set_password(&u->s, "root1", "default", false, err, sizeof err), 0);
	CHECK_INT(store_delete(&u->s, "keeper", err, sizeof err), 0);
	CHECK_STR(set(u, PUSHSW_ORDINARY, u->print), PUSHKEEP_NO_ADMIN);
	CHECK_INT(store_create(&u->s, "bob", "somebody ordinary", "user", NULL, 0, NULL, 0, false, err, sizeof err), 0);
	CHECK_STR(set(u, PUSHSW_ORDINARY, u->print), PUSHKEEP_NO_ADMIN);
	CHECK_INT(store_set_password(&u->s, "root1", "one of my own", false, err, sizeof err), 0);
	CHECK_STR(err, "");
	on(u, PUSHSW_ORDINARY);
	CHECK_INT(u->alerts, 0);
	/* the users reset by an older con-ng in the other bank: the switch stays, with an alert */
	CHECK_INT(store_set_password(&u->s, "root1", "default", false, err, sizeof err), 0);
	restart(u);
	turns(u, 1000);
	CHECK_STR(word(state(u), "level"), "ordinary");
	CHECK_INT(u->alerts, 1);
	CHECK(strstr(u->said, "factory password") != NULL);
	end(u);
}

TEST(not_joined)
{
	struct unit *u = unit(t_tmpdir());
	unlink(at(u, MSOCK_JOINED));
	CHECK_STR(set(u, PUSHSW_ORDINARY, u->print), MSET_NO_MOTHERSHIP);
	GONE();
	end(u);
}

TEST(lists_are_taken)
{
	struct unit *u = unit(t_tmpdir());
	size_t n, k;
	on(u, PUSHSW_ORDINARY);
	unsigned char *one = block(u, 10, 0, &n, PEOPLE("alice operator", "bob viewer")), *copy = malloc(n);
	memcpy(copy, one, n);
	CHECK_STR(give(u, one, n), "ok");
	WHO("alice bob ");
	CHECK_STR(have(u, "position"), "10");
	CHECK_STR(have(u, "run"), "01000000000000000000000000000000");
	CHECK(same_bytes(at(u, PUSHSW_BOX), (char *)copy, n, "the stored block"));
	struct stat a, b;
	stat(at(u, PUSHSW_BOX), &a);
	one = malloc(n);
	memcpy(one, copy, n);
	CHECK_STR(give(u, one, n), "ok"); /* the same again: nothing is written */
	stat(at(u, PUSHSW_BOX), &b);
	CHECK(a.st_ino == b.st_ino);
	CHECK_STR(list(u, 11, PEOPLE("bob viewer")), "ok");
	WHO("bob ");
	CHECK(strstr(u->said, "record: user list 11 from mothership central: 1 users (0 new, 1 removed)\n") != NULL);
	CHECK_STR(give(u, copy, n), "older than the list in use");
	unsigned char *bad = block(u, 12, 0, &k, PEOPLE("alice viewer"));
	bad[GOOD + 1] ^= 1; /* another CA's */
	CHECK_STR(give(u, bad, k), "bad signature");
	CHECK_STR(give(u, calloc(1, 100), 100), "not a list of users: its length");
	CHECK_STR(give(u, calloc(1, 7000), 7000), "not a list of users that this version knows");
	WHO("bob ");
	restart(u);
	WHO("bob ");
	CHECK_STR(have(u, "position"), "11");
	CHECK_STR(list(u, 10, PEOPLE("alice viewer")), "older than the list in use");
	CHECK_STR(list(u, 13, NULL), "ok"); /* a list with nobody is a list */
	WHO("");
	CHECK_INT(store_pushed_state(&u->s), PUSHED_OPEN);
	end(u);
}

/* A cut at each step, then a start with nothing in memory and no network. */
TEST(cut_while_taking)
{
	struct unit *u = unit(t_tmpdir());
	size_t n;
	on(u, PUSHSW_ORDINARY);
	CHECK_STR(list(u, 10, PEOPLE("alice operator")), "ok");
	unsigned char *next = block(u, 11, 0, &n, PEOPLE("bob viewer"));
	put(at(u, ".pushed-users.box-123"), (char *)next, 900, 0600);
	restart(u);
	WHO("alice ");
	put(at(u, PUSHSW_BOX), (char *)next, n, 0600);
	restart(u);
	WHO("bob ");
	CHECK_STR(give(u, next, n), "ok"); /* the answer was not given: it comes again */
	u->c.helper = "/nonexistent"; /* the service alone starts again: at once, without the helper */
	begin(u);
	WHO("bob ");
	settle(u);
	WHO("bob ");
	CHECK_STR(have(u, "position"), "11");
	end(u);
}

TEST(the_storage_is_full)
{
	struct unit *u = unit(t_tmpdir());
	size_t n;
	char *kept;
	on(u, PUSHSW_ORDINARY);
	CHECK_STR(list(u, 10, PEOPLE("alice operator", "bob viewer")), "ok");
	kept = slurp(at(u, PUSHSW_BOX), &n);
#define FULL() (unlink(at(u, PUSHSW_BOX)), mkdir(at(u, PUSHSW_BOX), 0700), mkdir(at(u, PUSHSW_BOX "/x"), 0700))
#define ROOM() (rmdir(at(u, PUSHSW_BOX "/x")), rmdir(at(u, PUSHSW_BOX)), put(at(u, PUSHSW_BOX), kept, n, 0600))
	FULL();
	CHECK_STR(list(u, 12, PEOPLE("bob viewer")), PUSHKEEP_NOT_STORED);
	WHO("bob ");
	CHECK_STR(word(cJSON_GetObjectItem(state(u), "list"), "stored"), "false");
	CHECK_STR(have(u, "hash"), "");
	CHECK_STR(list(u, 11, PEOPLE("alice viewer")), "older than the list in use");
	CHECK_STR(list(u, 12, PEOPLE("alice viewer")), "older than the list in use"); /* its header, another content */
	begin(u);
	WHO("bob ");
	ROOM();
	begin(u);
	settle(u);
	char zeros[97];
	memset(zeros, '0', 96);
	zeros[96] = '\0';
	CHECK_STR(have(u, "position"), "10");
	CHECK_STR(have(u, "hash"), zeros);
	CHECK_STR(list(u, 12, PEOPLE("bob viewer")), "ok");
	CHECK_STR(have(u, "position"), "12");
	CHECK_STR(word(cJSON_GetObjectItem(state(u), "list"), "stored"), "true");
	FULL();
	CHECK_STR(list(u, 20, PEOPLE("alice viewer")), PUSHKEEP_NOT_STORED);
	ROOM();
	restart(u); /* the former one counts, which is what the state said */
	WHO("alice bob ");
	free(kept);
	end(u);
}

TEST(the_unit_has_left)
{
	for (int how = 0; how < 6; how++) {
		char dir[1100];
		snprintf(dir, sizeof dir, "%s/%d", t_tmpdir(), how);
		mkdir(dir, 0700);
		struct unit *u = unit(dir);
		char err[600];
		on(u, PUSHSW_ORDINARY);
		CHECK_STR(list(u, 10, PEOPLE("alice operator")), "ok");
		if (how % 3 == 0)
			pushsw_forget(u->state, false, err, sizeof err);
		else if (how % 3 == 1)
			unlink(at(u, MSOCK_JOINED)); /* an older con-ng's leave */
		else
			unlink(at(u, PUSHSW_FILE)); /* con-reset users */
		if (how >= 3)
			begin(u);
		settle(u);
		GONE();
		CHECK(there(at(u, "users.json")));
		end(u);
	}
}

TEST(another_ca)
{
	struct unit *u = unit(t_tmpdir());
	static const char other[] = "this unit has another mothership's certificate than the one its users come from";
	on(u, PUSHSW_ORDINARY);
	CHECK_STR(list(u, 10, PEOPLE("alice operator")), "ok");
	join(u, 0x31);
	for (int i = 0; i < 2; i++) { /* while it runs, and after a start */
		settle(u);
		WHO("alice ");
		CHECK_STR(word(state(u), "other_ca"), "true");
		CHECK_INT(u->alerts, 1);
		CHECK_STR(list(u, 11, PEOPLE("bob viewer")), other);
		CHECK_STR(set(u, PUSHSW_ADMINS, u->print), "it is on for another mothership: turn it off first");
		WHO("alice ");
		u->alerts = 0;
		restart(u);
	}
	join(u, 0x30); /* the former back */
	settle(u);
	CHECK_STR(list(u, 12, PEOPLE("bob viewer")), "ok");
	WHO("bob ");
	end(u);
}

TEST(a_damaged_block)
{
	struct unit *u = unit(t_tmpdir());
	size_t n;
	on(u, PUSHSW_ORDINARY);
	CHECK_STR(list(u, 10, PEOPLE("alice operator")), "ok");
	char *b = slurp(at(u, PUSHSW_BOX), &n);
	b[GOOD] = 0;
	put(at(u, PUSHSW_BOX), b, n, 0600);
	restart(u);
	WHO("");
	CHECK_STR(word(state(u), "unreadable"), "bad signature");
	CHECK_INT(u->alerts, 1);
	CHECK_STR(have(u, "hash"), "");
	CHECK(store_lookup(&u->s, "root1") != NULL);
	b[GOOD] = 1;
	CHECK_STR(give(u, (unsigned char *)b, n), "ok");
	WHO("alice ");
	CHECK_STR(word(state(u), "unreadable"), "");
	end(u);
}

TEST(a_damaged_switch)
{
	struct unit *u = unit(t_tmpdir());
	on(u, PUSHSW_ORDINARY);
	CHECK_STR(list(u, 10, PEOPLE("alice operator")), "ok");
	put(at(u, PUSHSW_FILE), "{", 1, 0600);
	settle(u);
	WHO("");
	CHECK_STR(word(state(u), "level"), "off");
	CHECK(word(state(u), "damaged")[0] != '\0');
	CHECK_INT(u->alerts, 1);
	on(u, PUSHSW_ORDINARY);
	CHECK_STR(word(state(u), "damaged"), "");
	end(u);
}

static void script(struct unit *u, const char *text)
{
	static char p[1200], s[300];
	snprintf(p, sizeof p, "%s", at(u, "helper"));
	int n = snprintf(s, sizeof s, "#!/bin/sh\n%s\n", text);
	put(p, s, (size_t)n, 0700);
	chmod(p, 0700);
}

TEST(a_bad_helper)
{
	struct unit *u = unit(t_tmpdir());
	on(u, PUSHSW_ORDINARY);
	CHECK_STR(list(u, 10, PEOPLE("alice operator")), "ok");
	char prog[1200];
	snprintf(prog, sizeof prog, "%s", at(u, "helper"));
	u->c.helper = prog;
	u->c.helper_ms = 1500;
	script(u, "true");
	begin(u);
	static const char *const what[] = {"exec /bin/sleep 20", "exit 1", "echo what", "true"};
	for (int i = 0; i < 4; i++) {
		script(u, what[i]);
		int64_t start = loop_now_ms(u->l);
		CHECK(strncmp(list(u, 11, NULL), "not checked", 11) == 0);
		CHECK(loop_now_ms(u->l) - start < 8000);
	}
	script(u, "echo ok; exec /bin/cat /dev/zero");
	CHECK(strstr(list(u, 11, NULL), "more than 131072 bytes") != NULL);
	script(u, "printf 'refused: bad signature\\n'");
	CHECK_STR(list(u, 11, NULL), "bad signature");
	WHO("alice ");
	end(u);
}

/* The longest list this unit takes, one byte more, and another make's longest. */
TEST(the_limits)
{
	struct unit *u = unit(t_tmpdir());
	size_t n;
	on(u, PUSHSW_ORDINARY);
	free(block(u, 1, 0, &n, PEOPLE("alice operator")));
	const size_t pad = PUSHED_BYTES_MAX - (n - OVERHEAD);
	unsigned char *b = block(u, 1, pad, &n, PEOPLE("alice operator"));
	CHECK_INT(n, PUSHKEEP_BLOCK_MAX);
	CHECK_STR(give(u, b, n), "ok");
	WHO("alice ");
	b = block(u, 2, pad + 1, &n, PEOPLE("alice operator"));
	CHECK(strstr(give(u, b, n), "more than 131072 bytes") != NULL);
	b = block(u, 2, pad + ((size_t)384 << 10), &n, PEOPLE("alice operator"));
	CHECK(strstr(give(u, b, n), "more than 131072 bytes") != NULL);
	WHO("alice ");
	restart(u);
	WHO("alice ");
	end(u);
}

/* Two quickly after each other: the second waits, a third has no place; whoever goes is not told. */
TEST(one_waits)
{
	struct unit *u = unit(t_tmpdir());
	size_t n;
	on(u, PUSHSW_ORDINARY);
	u->c.every_ms = 700;
	begin(u);
	settle(u);
	CHECK_STR(list(u, 1, PEOPLE("alice operator")), "ok");
	int64_t start = loop_now_ms(u->l);
	unsigned char *b = block(u, 2, 0, &n, NULL);
	CHECK(pushkeep_take(u->k, b, n, on_done, u));
	CHECK(pushkeep_room(u->k, 0) && !pushkeep_room(u->k, 1));
	b = block(u, 3, 0, &n, PEOPLE("bob viewer"));
	int gone = 0;
	CHECK(pushkeep_take(u->k, b, n, on_done, &gone));
	CHECK(!pushkeep_room(u->k, 0));
	b = block(u, 4, 0, &n, NULL);
	CHECK(!pushkeep_take(u->k, b, n, on_done, u));
	free(b);
	pushkeep_drop(u->k, &gone);
	int64_t longest = 0;
	while (u->done == 0) {
		int64_t t = loop_now_ms(u->l);
		loop_once(u->l, 10);
		if (loop_now_ms(u->l) - t > longest)
			longest = loop_now_ms(u->l) - t;
	}
	u->done = 0;
	CHECK(u->why == NULL);
	CHECK(loop_now_ms(u->l) - start >= 400);
	CHECK(longest < 200); /* the loop carries the ports */
	turns(u, 200);
	WHO("");
	CHECK(pushkeep_room(u->k, 1));
	CHECK_STR(have(u, "position"), "2");
	end(u);
}

/* The service ends while one waits: who gave it is told, and nothing is left. */
TEST(the_service_ends)
{
	struct unit *u = unit(t_tmpdir());
	size_t n;
	on(u, PUSHSW_ORDINARY);
	u->c.every_ms = 60000;
	begin(u);
	CHECK_STR(list(u, 1, PEOPLE("alice operator")), "ok");
	unsigned char *b = block(u, 2, 0, &n, NULL);
	CHECK(pushkeep_take(u->k, b, n, on_done, u));
	pushkeep_set(u->k, PUSHSW_ADMINS, "", allowed, on_done, u);
	end(u);
}

TEST(the_master_key)
{
	if (getenv("CON_KEY") == NULL) {
		t_skip("no con-key to start");
		return;
	}
	struct unit *u = unit(t_tmpdir());
	char key[200], *f;
	sealing_pause_ms = 0;
	on(u, PUSHSW_ORDINARY);
	CHECK_STR(list(u, 10, PEOPLE("alice operator")), "ok");
	snprintf(key, sizeof key, "%s", have(u, ".key"));
	CHECK_STR(word(state(u), "sealed"), "");
	master_key(7);
	turns(u, 2000);
	CHECK_STR(word(state(u), "sealed"), "true");
	CHECK_STR(have(u, ".key"), key);
	f = slurp(at(u, PUSHSW_FILE), NULL);
	CHECK(f != NULL && strstr(f, "con-ng:1:") != NULL);
	free(f);
	restart(u);
	turns(u, 2000);
	WHO("alice ");
	CHECK_STR(list(u, 11, PEOPLE("alice operator", "bob viewer")), "ok");
	master_key(-1); /* not to be read now: nothing is lost, and a new list comes again later */
	turns(u, 1000);
	CHECK(strncmp(list(u, 12, NULL), "not checked", 11) == 0);
	WHO("alice bob ");
	CHECK_STR(have(u, ".key"), key);
	CHECK_INT(u->alerts, 0);
	master_key(9); /* lost: a new pair, which waits; the list in use goes on until the next start */
	turns(u, 3000);
	CHECK(strcmp(have(u, ".key"), key) != 0);
	CHECK_STR(have(u, "hash"), "");
	CHECK_INT(u->alerts, 1);
	WHO("alice bob ");
	restart(u);
	turns(u, 2000);
	WHO("");
	CHECK_STR(list(u, 3, PEOPLE("alice operator")), "ok"); /* a new key: nothing to compare with */
	WHO("alice ");
	end(u);
}

TEST(the_ceiling)
{
	struct unit *u = unit(t_tmpdir());
	on(u, PUSHSW_ADMINS);
	CHECK_STR(list(u, 1, PEOPLE("alice manager")), "ok");
	u->ports = LEVEL_WATCH;
	u->systems = LEVEL_NONE;
	const struct user *a = store_lookup(&u->s, "alice");
	CHECK_INT(user_access(a, 1), LEVEL_WATCH);
	CHECK_INT(user_access(a, 101), LEVEL_NONE);
	u->ports = LEVEL_NONE;
	u->systems = LEVEL_MANAGE;
	a = store_lookup(&u->s, "alice");
	CHECK_INT(user_access(a, 1), LEVEL_NONE);
	CHECK_INT(user_access(a, 101), LEVEL_USE);
	end(u);
}

TEST(the_state)
{
	struct unit *u = unit(t_tmpdir());
	char err[600] = "";
	CHECK_INT(store_create(&u->s, "dora", "a password of hers", "user", NULL, 0, NULL, 0, false, err, sizeof err), 0);
	on(u, PUSHSW_ORDINARY);
	CHECK_STR(list(u, 1, PEOPLE("dora admin", "bob viewer", "-carol viewer")), "ok");
	const cJSON *l = cJSON_GetObjectItem(state(u), "list");
	CHECK_INT(cJSON_GetObjectItem(l, "users")->valueint, 3);
	CHECK_INT(cJSON_GetObjectItem(l, "server")->valueint, 1);
	CHECK_INT(cJSON_GetArraySize(cJSON_GetObjectItem(l, "own")), 1);
	CHECK_STR(cJSON_GetArrayItem(cJSON_GetObjectItem(l, "own"), 0)->valuestring, "dora");
	CHECK_STR(word(l, "from"), "central");
	CHECK_STR(word(l, "made"), "2026-12-25T20:00:00Z");
	CHECK(!store_from_mothership(&u->s, "dora"));
	CHECK(store_from_mothership(&u->s, "bob"));
	CHECK(!store_from_mothership(&u->s, "nobody"));
	CHECK(strstr(u->said, "$6$") == NULL && strstr(u->said, "bob") == NULL);
	end(u);
}
