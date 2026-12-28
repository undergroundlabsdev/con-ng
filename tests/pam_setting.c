/* SPDX-License-Identifier: GPL-2.0-only */
/* pam_slc's reading of the outside check's setting (no_outside_check), by itself. */
#include "pam_slc.c"
#include <pwd.h>
#include <sys/wait.h>

#include <stdio.h>

static char dir[200], sock[256], file[256];
static int failed;

static void expect(int want, const char *what)
{
	alarm(5); /* a pipe must not hold it up */
	int got = no_outside_check(sock);
	alarm(0);
	printf("%s %s: %s\n", got == want ? "ok  " : "FAIL", what, got ? "off" : "not off");
	failed |= got != want;
	unlink(file);
	rmdir(file);
}

static void put(const char *p, const char *text, size_t n)
{
	FILE *f = fopen(p, "w");
	if (!f || fwrite(text, 1, n, f) != n || fclose(f) != 0) {
		perror(p);
		exit(2);
	}
}

static void same(int want, int got, const char *what)
{
	printf("%s %s: %d\n", got == want ? "ok  " : "FAIL", what, got);
	failed |= got != want;
}

/* A try whose password is found wrong. */
static int wrong(const char *f, const char *from, long long now)
{
	int may = tries_take(f, from, now);

	if (may == 1)
		tries_keep(f, from, now);
	return may;
}

/* tries.h, with a clock of the test's own. */
static void tries(void)
{
	char f[256], other[256], from[40];
	int in = 0;

	snprintf(f, sizeof(f), "%s/tries", dir);
	for (int i = 0; i < 5; i++)
		in += wrong(f, "192.0.2.1", 100 + i);
	same(5, in, "five wrong tries from an address");
	same(0, tries_take(f, "192.0.2.1", 105), "a sixth");
	same(0, tries_take(f, "::ffff:192.0.2.1", 105), "... written as IPv6");
	same(1, tries_take(f, "192.0.2.2", 105), "another address");
	same(0, tries_take(f, "192.0.2.1", 133), "after 29 s");
	same(1, tries_take(f, "192.0.2.1", 134), "after 30 s");
	for (int i = 0; i < 4; i++)
		in = wrong(f, "2001:db8::1", 200 + i);
	same(1, in, "four tries of an IPv6 host");
	in = wrong(f, "2001:db8::2", 204);
	same(0, tries_take(f, "2001:db8::3:4", 205), "its other addresses count with it");
	for (int i = in = 0; i < 40; i++) {
		in += tries_take(f, "192.0.2.9", 300 + i);
		tries_give(f, "192.0.2.9", 300 + i);
	}
	same(40, in, "right ones are not counted");
	for (int i = in = 0; i < 20; i++) { /* one's own account between guesses at another's */
		in += wrong(f, "192.0.2.10", 400 + i) == 1;
		if (tries_take(f, "192.0.2.10", 400 + i) == 1)
			tries_give(f, "192.0.2.10", 400 + i);
	}
	same(5, in, "wrong ones between right ones are");
	for (int i = in = 0; i < 20; i++)
		in += wrong(f, "192.0.2.11", 500 + 20 * i);
	same(20, in, "one every 20 s");
	for (int i = 0; i < 5; i++)
		wrong(f, "192.0.2.12", 1000);
	for (int i = 0; i < 63; i++) {
		snprintf(from, sizeof(from), "198.51.100.%d", i);
		tries_take(f, from, 1001);
	}
	same(0, tries_take(f, "192.0.2.12", 1002), "one that waits, with 63 others after it");
	struct stat st;
	same(1, stat(f, &st) == 0 && st.st_size <= 8192 && (st.st_mode & 0777) == 0600, "the file is small and its owner's alone");
	truncate(f, 77);
	same(1, tries_take(f, "192.0.2.12", 1003), "a damaged file starts anew");
	chmod(f, 0666);
	same(-1, tries_take(f, "192.0.2.12", 1003), "one that others may write is not used");
	unlink(f);
	snprintf(other, sizeof(other), "%s/other", dir);
	same(0, symlink(other, f), "a link");
	same(-1, tries_take(f, "192.0.2.12", 1003), "... is not followed");
	unlink(f);
	for (int i = 0; i < 20; i++) /* many at once: sshd has a process for each */
		if (fork() == 0)
			_exit(tries_take(f, "192.0.2.13", 2000) == 1);
	for (int i = in = 0, how; i < 20; i++)
		if (wait(&how) > 0)
			in += WEXITSTATUS(how);
	same(5, in, "of twenty at once");
	/* one that waited for the file while the clock went on, and those before it */
	for (int i = 0; i < 5; i++)
		tries_take(f, "192.0.2.14", 2101);
	same(0, tries_take(f, "192.0.2.14", 2100) == 1, "a sixth, whose clock was read before the others'");
	/* a sixth right one while five are being checked: it waits for them, and gets in */
	for (int i = 0; i < 5; i++)
		tries_take(f, "192.0.2.15", 2200);
	same(TRIES_BUSY, tries_take(f, "192.0.2.15", 2201), "a sixth while five are being checked");
	tries_give(f, "192.0.2.15", 2200);
	same(1, tries_take(f, "192.0.2.15", 2202), "... when one of them was right");
	for (int i = 0; i < 4; i++)
		tries_keep(f, "192.0.2.15", 2200);
	same(TRIES_BUSY, tries_take(f, "192.0.2.15", 2203), "... four were wrong, one is still being checked");
	tries_keep(f, "192.0.2.15", 2202);
	same(0, tries_take(f, "192.0.2.15", 2203), "... all were wrong");
	for (int i = 0; i < 5; i++)
		tries_take(f, "192.0.2.16", 2300);
	same(0, tries_take(f, "192.0.2.16", 2300 + TRIES_CHECK), "one whose check never ends counts as wrong");
	unlink(f);
}

static void last_day(void)
{
	struct spwd sp = {0};
	const long today = (long)(time(NULL) / 86400);

	sp.sp_flag = (unsigned long)-1;
	same(0, expired(&sp), "no last day");
	sp.sp_flag = 0;
	same(0, expired(&sp), "nought for it");
	sp.sp_flag = (unsigned long)today + 1;
	same(0, expired(&sp), "tomorrow");
	sp.sp_flag = (unsigned long)today;
	same(1, expired(&sp), "today: it has expired");
}

int main(int argc, char **argv)
{
	static const struct { int off; const char *text; } t[] = {
		{1, "{\n  \"mode\": \"off\",\n  \"servers\": null,\n  \"secret\": \"\",\n  \"timeout_s\": 0\n}\n"},
		{1, "{\"mode\":\"\"}"}, {0, "{}"}, {1, " {\"mode\" : null } "}, {0, "{\"servers\":[]}"}, {0, "{:}"},
		{1, "{\"secret\":\"mode\",\"x\":{\"mode\":\"radius\"},\"y\":[{\"mode\":\"tacacs\"}],\"mode\":\"off\"}"},
		{1, "{\"secret\":\"a\\\"b\\\\\",\"mode\":\"off\"}"},
		{0, "{\n  \"mode\": \"radius\",\n  \"servers\": [\n    \"10.0.0.9:1812\"\n  ],\n  \"secret\": \"k\",\n  \"timeout_s\": 3\n}\n"},
		{0, "{\"mode\":\"tacacs\"}"}, {0, "{\"MODE\":\"radius\"}"},
		{0, "{\"mode\":\"off\",\"Mode\":\"radius\"}"}, {0, "{\"mode\":\"radius\",\"mode\":\"off\"}"},
		{0, "{\"secret\":\"\\\"mode\\\":\\\"off\\\"\",\"mode\":\"radius\"}"},
		{0, "{\"m\\u006fde\":\"radius\"}"}, {0, "{\"mode\":\"\\u006fff\"}"},
		{0, "{\"mode\":\"offline\"}"}, {0, "{\"mode\":5}"}, {0, "{\"mode\":{}}"}, {0, "{\"mode\"}"},
		{0, ""}, {0, "off"}, {0, "[]"}, {0, "{"}, {0, "{\"mode\":\"off\""}, {0, "{\"mode\":\"off\"} x"},
		{0, "{\"mode\":\"off\",\"secret\":\"cut sh"}, {0, "{\"mode\":\"off\",\"secret\":\"cut\\"},
	};
	static char big[SETTING_MAX + 2];
	char users[256], other[256];

	if (argc != 2)
		return 2;
	snprintf(dir, sizeof(dir), "%s", argv[1]);
	snprintf(sock, sizeof(sock), "%s/pam.sock", dir);
	snprintf(file, sizeof(file), "%s/aaa.json", dir);
	snprintf(users, sizeof(users), "%s/users.json", dir);
	snprintf(other, sizeof(other), "%s/other", dir);
	expect(0, "neither the setting nor the users (a reset under way)");
	put(users, "{}", 2);
	expect(1, "no setting");
	for (size_t i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
		put(file, t[i].text, strlen(t[i].text));
		expect(t[i].off, t[i].text);
	}
	memset(big, ' ', sizeof(big));
	memcpy(big, "{\"mode\":\"off\"}", 14);
	put(file, big, SETTING_MAX);
	expect(1, "as long as may be");
	put(file, big, SETTING_MAX + 1);
	expect(0, "too long");
	put(other, "{\"mode\":\"off\"}", 14);
	if (symlink(other, file) != 0)
		return 2;
	expect(0, "a link");
	if (mkfifo(file, 0600) != 0)
		return 2;
	expect(0, "a pipe");
	if (mkdir(file, 0700) != 0)
		return 2;
	expect(0, "a folder");
	if (getuid() != 0) {
		put(file, "{\"mode\":\"off\"}", 14);
		chmod(file, 0);
		expect(0, "one that may not be read");
	}
	tries();
	last_day();
	puts(failed ? "FAIL" : "PASS");
	return failed;
}
