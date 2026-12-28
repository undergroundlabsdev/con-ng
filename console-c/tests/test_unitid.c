/* SPDX-License-Identifier: GPL-2.0-only */
/* unitid: which unit a backup is from. */
#include "t.h"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "unitid.h"

static const char *file(const char *text, size_t len)
{
	static char p[600];
	snprintf(p, sizeof p, "%s/" UNITID_FILE, t_tmpdir());
	if (text != NULL) {
		int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0600);
		CHECK(fd >= 0 && write(fd, text, len) == (ssize_t)len);
		close(fd);
	}
	return p;
}

#define HEX "0123456789abcdef0123456789abcdef"

TEST(only_this_form)
{
	static const char *const bad[] = {"", HEX, HEX "\n\n", HEX "0\n", "0123456789ABCDEF0123456789abcdef\n",
					  "0123456789abcdef0123456789abcde\n", "0123456789abcdef0123456789abcdeg\n", " " HEX "\n"};
	char id[UNITID_LEN];
	CHECK(!unitid_read(t_tmpdir(), id));
	file(HEX "\n", UNITID_LEN);
	CHECK(unitid_read(t_tmpdir(), id));
	CHECK_STR(id, HEX);
	for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
		file(bad[i], strlen(bad[i]));
		CHECK(!unitid_read(t_tmpdir(), id));
		CHECK_STR(id, "");
	}
}

/* Made once; one not in the form is made anew. */
TEST(made_at_the_start)
{
	char a[UNITID_LEN], b[UNITID_LEN], err[300] = "";
	struct stat st;
	CHECK_INT(unitid_ensure(t_tmpdir(), err, sizeof err), 0);
	CHECK(unitid_read(t_tmpdir(), a));
	CHECK(stat(file(NULL, 0), &st) == 0 && (st.st_mode & 07777) == 0600 && st.st_size == UNITID_LEN);
	CHECK_INT(unitid_ensure(t_tmpdir(), err, sizeof err), 0);
	CHECK(unitid_read(t_tmpdir(), b));
	CHECK_STR(b, a);
	file("x\n", 2);
	CHECK_INT(unitid_ensure(t_tmpdir(), err, sizeof err), 0);
	CHECK(unitid_read(t_tmpdir(), b) && strcmp(a, b) != 0);
	CHECK(unitid_ensure("/nowhere/at/all", err, sizeof err) != 0 && err[0] != '\0');
}

TEST(in_a_manifest)
{
	static const struct {
		const char *text;
		bool ok;
	} c[] = {
		{"con-ng settings 1\nhost unit\nmade 2026-12-03T09:15:00Z\nunit " HEX "\nleft out: x\n", true},
		{"con-ng settings 1\nhost unit " HEX "\nmade x\n", false},
		{"con-ng settings 1\nunit " HEX, false},
		{"con-ng settings 1\nunit " HEX "0\n", false},
		{"con-ng settings 1\nunit \n", false},
		{"", false},
	};
	char id[UNITID_LEN];
	for (size_t i = 0; i < sizeof c / sizeof c[0]; i++) {
		CHECK(unitid_in(c[i].text, strlen(c[i].text), id) == c[i].ok);
		CHECK_STR(id, c[i].ok ? HEX : "");
	}
}
