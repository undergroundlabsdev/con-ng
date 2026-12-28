/* SPDX-License-Identifier: GPL-2.0-only */
/* con-consoled -state DIR panel-settings: con-panel, as panelcmd_test.go for the one setting
 * the Opengear has. */
#include "consoled.h"

#include <fcntl.h>
#include <stdbool.h>

#include "t.h"


#include "panelcfg.h"
#include "safefile.h"
#include <time.h>

static char said[4096];

/* The program with -state DIR panel-settings A B: its exit status, what it said in said. */
static int panel(const char *a, const char *b)
{
	const char *d = t_tmpdir();
	char out[4400];
	snprintf(out, sizeof out, "%s/../%s.out", d, strrchr(d, '/') + 1);
	pid_t pid = fork();
	if (pid == 0) {
		dup2(open(out, O_WRONLY | O_CREAT | O_TRUNC | O_APPEND, 0600), 2);
		dup2(2, 1);
		char *argv[] = {"con-consoled", "-state", (char *)d, "panel-settings", (char *)a, (char *)b, NULL};
		int rc = con_consoled_main(a == NULL ? 4 : b == NULL ? 5 : 6, argv);
		fflush(stdout);
		_exit(rc);
	}
	int st = -1;
	CHECK(waitpid(pid, &st, 0) == pid && WIFEXITED(st));
	FILE *f = fopen(out, "r");
	said[0] = '\0';
	if (f != NULL) {
		said[fread(said, 1, sizeof said - 1, f)] = '\0';
		fclose(f);
	}
	unlink(out);
	return WEXITSTATUS(st);
}

static bool allowed(bool *users)
{
	struct panelcfg c;
	char p[4400], err[512];
	snprintf(p, sizeof p, "%s/front-panel.json", t_tmpdir());
	CHECK_INT(panelcfg_load(p, &c, err, sizeof err), 0);
	*users = c.reset_users;
	return c.factory_reset;
}

TEST(shown_and_set)
{
	bool users;
	CHECK_INT(panel(NULL, NULL), 0);
	CHECK_STR(said, "factory-reset on (the Erase button's factory reset is allowed)\n");
	CHECK_INT(panel("factory-reset", "off"), 0);
	CHECK_STR(said, "front panel: factory reset not allowed (the Erase button takes it within 2 s)\n");
	CHECK(!allowed(&users) && users);
	CHECK_INT(panel(NULL, NULL), 0);
	CHECK_STR(said, "factory-reset off (the Erase button's factory reset is turned off)\n");
	char p[4400], line[512] = "";
	snprintf(p, sizeof p, "%s/audit.log", t_tmpdir());
	FILE *f = fopen(p, "r");
	REQUIRE(f != NULL);
	CHECK(fgets(line, sizeof line, f) != NULL);
	CHECK(strstr(line, " root - front panel settings: factory reset not allowed, reset users allowed (con-panel)\n") != NULL);
	fclose(f);
	/* refused: nothing changes */
	CHECK_INT(panel("factory-reset", "no"), 1);
	CHECK_STR(said, "con-panel: \"no\": on or off\n");
	CHECK_INT(panel("reset-users", "off"), 1);
	CHECK_STR(said, "con-panel: \"reset-users\": factory-reset is this unit's one setting\n");
	CHECK_INT(panel("factory-reset", NULL), 1);
	CHECK_STR(said, "con-panel: usage: con-panel [factory-reset on|off]\n");
	CHECK(!allowed(&users) && users);
	/* damaged: allowed, said, and set again */
	snprintf(p, sizeof p, "%s/front-panel.json", t_tmpdir());
	f = fopen(p, "w");
	REQUIRE(f != NULL);
	fputs("{\"factory_reset\":false", f);
	fclose(f);
	CHECK_INT(panel(NULL, NULL), 0);
	CHECK(strstr(said, "could not be read (") != NULL && strstr(said, "factory-reset on ") != NULL);
	CHECK_INT(panel("factory-reset", "on"), 0);
	CHECK(allowed(&users) && users);
}

/* A change made meanwhile (the web UI's, a restore) is not written over: con-panel waits while
 * the settings' folder is held, and reads the file only then. */
TEST(held_from_the_read_to_the_write)
{
	const char *d = t_tmpdir();
	char p[4400], err[512] = "";
	snprintf(p, sizeof p, "%s/front-panel.json", d);
	int lock = safefile_lock(p, 0, err, sizeof err);
	REQUIRE(lock >= 0);
	pid_t pid = fork();
	if (pid == 0) {
		close(lock);
		_exit(panel("factory-reset", "off"));
	}
	struct timespec ts = {.tv_nsec = 500000000};
	nanosleep(&ts, NULL);
	struct panelcfg c = {.factory_reset = true, .reset_users = false};
	CHECK(access(p, F_OK) != 0);
	CHECK_INT(panelcfg_save(p, &c, err, sizeof err), 0);
	safefile_unlock(lock);
	int st = -1;
	CHECK(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);
	bool users = true;
	CHECK(!allowed(&users) && !users);
}
