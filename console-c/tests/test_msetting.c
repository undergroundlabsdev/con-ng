/* SPDX-License-Identifier: GPL-2.0-only */
/* msetting: the settings beside the policy (console/internal/mpolicy's systems_test.go and
 * switch_test.go), and what holds while the flash is full. */
#include "t.h"

#define TFIX_DIR "mship"
#include "tfix.h"

#include <sys/stat.h>

#include "msetting.h"
#include "msockd.h"

static char dir[2100], ram[2200], mark[2200], err[1300];
static struct msetting_at at;

static void fresh(void)
{
	snprintf(dir, sizeof dir, "%s", t_tmpdir());
	snprintf(ram, sizeof ram, "%s/ram", dir);
	snprintf(mark, sizeof mark, "%s/leaving", dir);
	mkdir(ram, 0700);
	unlink(mark);
	unlink(path_in(dir, MSOCK_JOINED));
	for (int i = 0; i < MSET_COUNT; i++) {
		char h[100];
		snprintf(h, sizeof h, "%s.held", msettings[i].file);
		unlink(path_in(dir, msettings[i].file));
		unlink(path_in(ram, h));
	}
	at = (struct msetting_at){.dir = dir, .held = ram, .leaving = mark};
	err[0] = '\0';
}

static const char *now_is(enum msetting w)
{
	static char v[MSET_VALUE];
	msetting_now(&at, w, v, err, sizeof err);
	return v;
}

static void join(void)
{
	put(path_in(dir, MSOCK_JOINED), "joined\n", 7, 0600);
}

TEST(systems_kept)
{
	static const char *const vals[] = {"none", "watch", "use", "manage"};
	fresh();
	CHECK_STR(now_is(MSET_SYSTEMS), "");
	CHECK_INT(msetting_systems(&at), LEVEL_NONE);
	for (int i = 0; i < 4; i++) {
		CHECK_INT(msetting_set(&at, MSET_SYSTEMS, vals[i], err, sizeof err), 0);
		CHECK_STR(now_is(MSET_SYSTEMS), vals[i]);
		CHECK_INT(msetting_systems(&at), LEVEL_NONE + i);
	}
	char *s = slurp(path_in(dir, "mothership-systems.json"), NULL);
	CHECK_STR(s, "{\n  \"systems\": \"manage\"\n}\n");
	free(s);
	CHECK_INT(msetting_set(&at, MSET_SYSTEMS, "all", err, sizeof err), -1);
	CHECK_STR(err, "systems: \"all\" is not one of none, watch, use, manage");
	CHECK_STR(now_is(MSET_SYSTEMS), "manage");
	CHECK_INT(msetting_set(&at, MSET_SYSTEMS, "", err, sizeof err), 0);
	CHECK_INT(msetting_systems(&at), LEVEL_NONE);
	static const char *const bad[] = {"", "{", "{\"systems\":\"all\"}", "{\"systems\":1}", "{\"systems\":\"use\",\"x\":1}",
					  "{\"systems\":\"use\"} {}", "{\"systems\":\"use\\u0000\"}"};
	for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
		put(path_in(dir, "mothership-systems.json"), bad[i], strlen(bad[i]), 0600);
		char v[MSET_VALUE];
		CHECK_INT(msetting_now(&at, MSET_SYSTEMS, v, err, sizeof err), -1);
		CHECK_STR(v, "none");
		CHECK_INT(msetting_systems(&at), LEVEL_NONE);
	}
}

/* On only for the joining it was turned on in: not before one, after a leave, after another join
 * (an older con-ng's, which knows no switch, too), nor by a file from elsewhere. */
TEST(a_switch_is_for_one_mothership)
{
	fresh();
	CHECK(!msetting_on(&at, MSET_RESTART));
	CHECK_INT(msetting_set(&at, MSET_RESTART, "on", err, sizeof err), -1);
	CHECK_STR(err, MSET_NO_MOTHERSHIP);
	CHECK_INT(msetting_set(&at, MSET_RESTART, "off", err, sizeof err), 0);
	join();
	CHECK_INT(msetting_set(&at, MSET_RESTART, "on", err, sizeof err), 0);
	CHECK(msetting_on(&at, MSET_RESTART));
	char *had = slurp(path_in(dir, "mothership-restart.json"), NULL);
	CHECK(had != NULL && strncmp(had, "{\"restart\":true,\"for\":\"", 23) == 0);
	/* turned on again: the same joining */
	CHECK_INT(msetting_set(&at, MSET_RESTART, "on", err, sizeof err), 0);
	char *again = slurp(path_in(dir, "mothership-restart.json"), NULL);
	CHECK_STR(again, had);
	join();
	CHECK(!msetting_on(&at, MSET_RESTART));
	CHECK_STR(now_is(MSET_RESTART), "off");
	CHECK_INT(msetting_set(&at, MSET_RESTART, "on", err, sizeof err), 0);
	put(path_in(dir, "mothership-restart.json"), had, strlen(had), 0600);
	CHECK(!msetting_on(&at, MSET_RESTART));
	free(had);
	free(again);
	/* a file with no joining named is on for none, with a record that names none either */
	join();
	static const char *const off[] = {"{\"restart\":true,\"for\":\"\"}", "{\"restart\":false,\"for\":\"\"}", "{\"restart\":true,\"for\":\"joined\"}"};
	for (size_t i = 0; i < 3; i++) {
		put(path_in(dir, "mothership-restart.json"), off[i], strlen(off[i]), 0600);
		CHECK_STR(now_is(MSET_RESTART), "off");
	}
	static const char *const bad[] = {"{}", "{\"restart\":true}", "{", "{\"restart\":\"on\",\"for\":\"x\"}", "{\"for\":\"x\"}"};
	for (size_t i = 0; i < 5; i++) {
		char v[MSET_VALUE];
		put(path_in(dir, "mothership-restart.json"), bad[i], strlen(bad[i]), 0600);
		CHECK_INT(msetting_now(&at, MSET_RESTART, v, err, sizeof err), -1);
		CHECK_STR(v, "off");
	}
	/* while the unit leaves, none is turned on */
	join();
	put(mark, "", 0, 0600);
	CHECK_INT(msetting_set(&at, MSET_RESTART, "on", err, sizeof err), -1);
	CHECK_STR(err, MSET_NO_MOTHERSHIP);
	unlink(mark);
	CHECK_INT(msetting_set(&at, MSET_RESTART, "on", err, sizeof err), 0);
	CHECK_INT(msetting_set(&at, MSET_SYSTEMS, "use", err, sizeof err), 0);
	msetting_forget(&at);
	CHECK(!msetting_on(&at, MSET_RESTART) && access(path_in(dir, "mothership-restart.json"), F_OK) != 0);
	CHECK_STR(now_is(MSET_SYSTEMS), "use"); /* the unit's, not the joining's */
}

/* The flash cannot be written (its folder is gone from where it was): what is lowered holds, also
 * for a service started anew; what is raised does not. */
TEST(lowered_while_the_flash_is_full)
{
	fresh();
	join();
	CHECK_INT(msetting_set(&at, MSET_SYSTEMS, "use", err, sizeof err), 0);
	if (geteuid() == 0) {
		t_skip("root writes everywhere");
		return;
	}
	CHECK_INT(chmod(dir, 0500), 0);
	CHECK_INT(msetting_set(&at, MSET_SYSTEMS, "manage", err, sizeof err), -1);
	CHECK_INT(msetting_systems(&at), LEVEL_USE);
	CHECK(!msetting_waits(&at));
	CHECK_INT(msetting_set(&at, MSET_SYSTEMS, "none", err, sizeof err), 1);
	CHECK(strstr(err, "NOT SAVED") != NULL && strstr(err, "in force now") != NULL);
	CHECK_INT(msetting_systems(&at), LEVEL_NONE);
	const struct msetting_at anew = {.dir = dir, .held = ram};
	CHECK_INT(msetting_systems(&anew), LEVEL_NONE);
	CHECK(msetting_waits(&anew));
	CHECK_INT(msetting_retry(&anew, err, sizeof err), -1);
	CHECK_INT(chmod(dir, 0700), 0);
	CHECK_INT(msetting_retry(&anew, err, sizeof err), 1);
	CHECK_INT(msetting_retry(&anew, err, sizeof err), 0);
	const struct msetting_at flash = {.dir = dir};
	CHECK_INT(msetting_systems(&flash), LEVEL_NONE);
}

/* A change on its way: what it lowers is in force at once, and is as before when it is not made. */
TEST(held_and_let_go)
{
	struct msetting_held was, two;
	fresh();
	join();
	CHECK_INT(msetting_set(&at, MSET_SYSTEMS, "manage", err, sizeof err), 0);
	CHECK_INT(msetting_set(&at, MSET_RESTART, "on", err, sizeof err), 0);
	msetting_hold(&at, MSET_SYSTEMS, "watch", &was);
	CHECK(was.ours && msetting_systems(&at) == LEVEL_WATCH);
	msetting_hold(&at, MSET_SYSTEMS, "none", &two);
	CHECK(two.ours && two.had && msetting_systems(&at) == LEVEL_NONE);
	msetting_unhold(&at, MSET_SYSTEMS, &two);
	CHECK_INT(msetting_systems(&at), LEVEL_WATCH);
	msetting_unhold(&at, MSET_SYSTEMS, &was);
	CHECK_INT(msetting_systems(&at), LEVEL_MANAGE);
	msetting_hold(&at, MSET_RESTART, "off", &was);
	CHECK(was.ours && !msetting_on(&at, MSET_RESTART));
	CHECK_INT(msetting_retry(&at, err, sizeof err), 1); /* the service's timer */
	CHECK(!msetting_on(&at, MSET_RESTART) && !msetting_waits(&at));
	msetting_hold(&at, MSET_RESTART, "on", &was); /* it raises nothing */
	CHECK(!was.ours && !msetting_on(&at, MSET_RESTART));
}
