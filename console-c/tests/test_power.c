/* SPDX-License-Identifier: GPL-2.0-only */
/* power: a mothership's restart, as console/internal/power (power_test.go) has it: the uptime it
 * needs, con-power's answers, none at all, and what stands in the way. */
#include "t.h"
#define TFIX_DIR "web"
#include "tfix.h"

#include <sys/stat.h>
#include <unistd.h>

#include "power.h"

static char dir[300], request[400];
static time_t clock_at;
static int told;

static time_t now(void)
{
	return clock_at;
}

static void about(void *arg)
{
	(void)arg;
	told++;
}

static const char *an_update(void *arg)
{
	(void)arg;
	return "an update is under way";
}

static const char *in(const char *name)
{
	static char p[400];
	snprintf(p, sizeof p, "%s/%s", dir, name);
	return p;
}

static void say(const char *name, const char *text)
{
	put(in(name), text, strlen(text), 0600);
}

static struct power up(const char *uptime)
{
	snprintf(dir, sizeof dir, "%s", t_tmpdir());
	snprintf(request, sizeof request, "%s/console/power.request", dir);
	mkdir(in("proc"), 0755);
	mkdir(in("console"), 0700);
	unlink(request);
	unlink(in("power.answer"));
	unlink(in("power-now"));
	unlink(in("proc/uptime"));
	if (uptime[0] != '\0')
		say("proc/uptime", uptime);
	clock_at = 1000;
	told = 0;
	return (struct power){.run = dir, .sys_root = dir, .now = now};
}

TEST(from_mothership)
{
	static const struct {
		const char *up, *answer;
		bool goes;
		const char *want; /* "": it goes down */
		bool asked;
	} c[] = {
		{"600.00 1.0\n", "ok", true, "", true},
		{"599.99 1.0\n", "ok", true, POWER_TOO_SOON, false},
		{"", "ok", true, POWER_NO_UPTIME, false},
		{"x 1\n", "ok", true, POWER_NO_UPTIME, false},
		{"-700.0 1\n", "ok", true, POWER_NO_UPTIME, false},
		{"990.5 1.0\n", "no an image is being written", false, "an image is being written", true},
		{"990.5 1.0\n", "ok", false, POWER_NOT_DONE, true},
	};
	for (size_t i = 0; i < sizeof c / sizeof c[0]; i++) {
		struct power p = up(c[i].up);
		char id[17] = "", err[600] = "", t[200];
		int rc = power_from_mothership(&p, "mary", about, NULL, id, err, sizeof err);
		CHECK_INT(told, c[i].asked);
		CHECK_INT(access(request, F_OK) == 0, c[i].asked);
		if (rc == 0) {
			CHECK_INT(power_look(&p, id, err, sizeof err), 0); /* no answer yet */
			if (c[i].goes)
				say("power-now", "restart\n");
			snprintf(t, sizeof t, "%s %s\n", id, c[i].answer);
			say("power.answer", t);
			CHECK_INT(power_look(&p, id, err, sizeof err), c[i].want[0] == '\0' ? 1 : -1);
		}
		CHECK_INT(rc == 0, c[i].asked);
		CHECK_STR(err, c[i].want);
	}
}

/* Nobody takes the request up: after the wait it is taken back, and said. */
TEST(no_answer)
{
	struct power p = up("990.5 1.0\n");
	char id[17] = "", other[17] = "", err[600] = "";
	REQUIRE(power_from_mothership(&p, "mary", NULL, NULL, id, err, sizeof err) == 0);
	/* meanwhile nobody else's request crosses it */
	CHECK_INT(power_ask(&p, true, "bob", "192.0.2.1", NULL, NULL, err, sizeof err), 1);
	CHECK_STR(err, POWER_UNDER_WAY);
	CHECK_INT(power_from_mothership(&p, "ann", NULL, NULL, other, err, sizeof err), 1);
	clock_at += POWER_WAIT_S;
	CHECK_INT(power_look(&p, id, err, sizeof err), 0);
	clock_at++;
	CHECK_INT(power_look(&p, id, err, sizeof err), -1);
	CHECK_STR(err, POWER_NO_ANSWER);
	CHECK(access(request, F_OK) != 0);
	/* root's half has it: nobody can say, until there is an answer after all */
	REQUIRE(power_from_mothership(&p, "ann", NULL, NULL, other, err, sizeof err) == 0);
	unlink(request);
	clock_at += POWER_WAIT_S + 1;
	CHECK_INT(power_look(&p, other, err, sizeof err), -1);
	CHECK_STR(err, POWER_UNKNOWN);
	char late[100];
	snprintf(late, sizeof late, "%s no a card is being written\n", other);
	say("power.answer", late);
	CHECK_INT(power_look(&p, other, err, sizeof err), -1);
	CHECK_STR(err, "a card is being written");
	/* another has asked since: the first one's answer is not the second's */
	REQUIRE(power_from_mothership(&p, "ann", NULL, NULL, other, err, sizeof err) == 0);
	CHECK_INT(power_look(&p, id, err, sizeof err), -1);
	CHECK_STR(err, POWER_NOT_DONE);
	CHECK_INT(power_look(&p, other, err, sizeof err), 0);
}

static const char *on_battery(void *arg)
{
	(void)arg;
	return "the unit's UPS is on battery";
}

/* On battery a mothership restarts nothing; a person at the unit does, and the UPS's shutdown goes. */
TEST(battery)
{
	struct power p = up("990.5 1.0\n");
	char id[17] = "", err[600] = "";
	p.battery = on_battery;
	CHECK_INT(power_from_mothership(&p, "mary", about, NULL, id, err, sizeof err), -1);
	CHECK_STR(err, "the unit's UPS is on battery");
	CHECK(told == 0 && access(request, F_OK) != 0);
	CHECK_INT(power_ask(&p, false, "bob", "192.0.2.1", NULL, NULL, err, sizeof err), 0);
	p = up("990.5 1.0\n");
	p.battery = on_battery;
	CHECK_INT(power_for_ups(&p, false, err, sizeof err), 0);
}

/* The UPS's shutdown: con-power's words for it, through the same request, looks and refusals. */
TEST(for_the_ups)
{
	char id[17] = "", err[600] = "", got[200], want[200];
	const char *action;
	for (int again = 0; again < 2; again++) {
		struct power p = up("30.5 1.0\n"); /* (no least time up: a power cut does not wait) */
		REQUIRE(power_for_ups(&p, again, err, sizeof err) == 0);
		FILE *f = fopen(request, "r");
		REQUIRE(f != NULL && fgets(got, sizeof got, f) != NULL);
		fclose(f);
		snprintf(want, sizeof want, "%s shutdown-ups%s 30 - -\n", p.id, again ? "-again" : "");
		CHECK_STR(got, want);
		CHECK_INT(power_state(&p, &action), POWER_ASKED);
		CHECK_STR(action, "shutdown");
		/* and a mothership's restart does not cross it, nor it a mothership's */
		p = up("990.5 1.0\n");
		REQUIRE(power_for_ups(&p, again, err, sizeof err) == 0);
		CHECK_INT(power_from_mothership(&p, "mary", NULL, NULL, id, err, sizeof err), 1);
		CHECK_STR(err, POWER_UNDER_WAY);
		p = up("990.5 1.0\n");
		REQUIRE(power_from_mothership(&p, "mary", NULL, NULL, id, err, sizeof err) == 0);
		CHECK_INT(power_for_ups(&p, again, err, sizeof err), 1);
		CHECK_STR(err, POWER_UNDER_WAY);
		p = up("990.5 1.0\n");
		p.blocked = an_update;
		CHECK_INT(power_for_ups(&p, again, err, sizeof err), 1);
		CHECK_STR(err, "an update is under way");
	}
}

TEST(blocked)
{
	struct power p = up("990.5 1.0\n");
	char id[17] = "", err[600] = "";
	p.blocked = an_update;
	CHECK(power_from_mothership(&p, "mary", about, NULL, id, err, sizeof err) != 0);
	CHECK_STR(err, "an update is under way");
	CHECK(told == 0 && access(request, F_OK) != 0);
}
