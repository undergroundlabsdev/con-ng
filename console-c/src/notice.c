/* SPDX-License-Identifier: GPL-2.0-only */
/* notice: see notice.h. The model is console/internal/notice and con-consoled's notice.go
 * (Go). */
#include "notice.h"

#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "safefile.h"

const char notice_default[] =
	"NOTICE: This is a private system, for the use of authorized users only.\n"
	"Activity on this system is monitored and recorded. By logging in you consent\n"
	"to this monitoring. Unauthorized access or use is prohibited and may lead to\n"
	"disciplinary action and to civil and criminal penalties.\n";

/* A file longer than this cannot pass notice_check (CRLFs at most halve it): it is not read
 * whole. Go reads up to 16 MiB and refuses it after. */
#define READ_MAX ((size_t)2 * (NOTICE_MAX_LEN + 1))

__attribute__((format(printf, 3, 4)))
static int fail(char *err, size_t errlen, const char *fmt, ...)
{
	if (err != NULL && errlen > 0) {
		va_list ap;
		va_start(ap, fmt);
		vsnprintf(err, errlen, fmt, ap);
		va_end(ap);
	}
	return -1;
}

int notice_check(const char *in, size_t len, char **out, char *err, size_t errlen)
{
	*out = NULL;
	/* strings.ReplaceAll(text, "\r\n", "\n") */
	char *t = malloc(len + 2);
	if (t == NULL)
		return fail(err, errlen, "cannot allocate memory");
	size_t n = 0;
	for (size_t i = 0; i < len; i++) {
		if (in[i] == '\r' && i + 1 < len && in[i + 1] == '\n')
			continue;
		t[n++] = in[i];
	}
	/* without the newline at its end, which a kept notice has beside its NOTICE_MAX_LEN */
	size_t bytes = n > 0 && t[n - 1] == '\n' ? n - 1 : n;
	if (bytes > NOTICE_MAX_LEN) {
		free(t);
		return fail(err, errlen, "the notice is %zu bytes, at most %d", bytes, NOTICE_MAX_LEN);
	}
	for (size_t i = 0; i < n; i++) {
		unsigned char c = (unsigned char)t[i];
		if (c != '\n' && c != '\t' && (c < 0x20 || c > 0x7e)) {
			free(t);
			return fail(err, errlen, "the notice may hold only plain letters, digits, punctuation and spaces (ASCII), tabs and line breaks");
		}
	}
	/* each line's trailing spaces and tabs off (in place: the text only shrinks) */
	size_t w = 0, start = 0;
	for (size_t i = 0; i <= n; i++) {
		if (i == n || t[i] == '\n') {
			size_t e = i;
			while (e > start && (t[e - 1] == ' ' || t[e - 1] == '\t'))
				e--;
			memmove(t + w, t + start, e - start);
			w += e - start;
			if (i < n)
				t[w++] = '\n';
			start = i + 1;
		}
	}
	/* the newlines at the end off; blank: no notice */
	while (w > 0 && t[w - 1] == '\n')
		w--;
	bool blank = true;
	int lines = 1;
	for (size_t i = 0; i < w; i++) {
		if (t[i] != ' ' && t[i] != '\t' && t[i] != '\n')
			blank = false;
		lines += t[i] == '\n';
	}
	if (blank) {
		t[0] = '\0';
		*out = t;
		return 0;
	}
	if (lines > NOTICE_MAX_LINES) {
		free(t);
		return fail(err, errlen, "the notice has %d lines, at most %d", lines, NOTICE_MAX_LINES);
	}
	t[w++] = '\n';
	t[w] = '\0';
	*out = t;
	return 0;
}

char *notice_read(const char *dir)
{
	char path[PATH_MAX];
	safefile_join(path, sizeof path, dir, NOTICE_FILE);
	char *data, *text;
	size_t len;
	if (safefile_read(path, READ_MAX, &data, &len, NULL, 0) != 0)
		return strdup(errno == ENOENT ? notice_default : "");
	int rc = notice_check(data, len, &text, NULL, 0);
	free(data);
	return rc == 0 ? text : strdup("");
}

int notice_write(const char *dir, const char *text, size_t len, char *err, size_t errlen)
{
	char *t, path[PATH_MAX];
	if (notice_check(text, len, &t, err, errlen) != 0)
		return -1;
	safefile_join(path, sizeof path, dir, NOTICE_FILE);
	int rc = safefile_replace(path, ".notice-", t, strlen(t), 0600, SAFEFILE_SYNC_DIR, err,
				  errlen);
	free(t);
	return rc;
}

int notice_ensure(const char *dir, char *err, size_t errlen)
{
	char path[PATH_MAX];
	struct stat st;
	safefile_join(path, sizeof path, dir, NOTICE_FILE);
	if (lstat(path, &st) == 0 || errno != ENOENT)
		return 0;
	return notice_write(dir, notice_default, strlen(notice_default), err, errlen);
}

int notice_copy(const char *dir, const char *out, char *err, size_t errlen)
{
	char path[PATH_MAX];
	char *data, *text = NULL;
	size_t len;
	safefile_join(path, sizeof path, dir, NOTICE_FILE);
	if (safefile_read_alone(path, READ_MAX, &data, &len, NULL, 0) == 0) {
		if (notice_check(data, len, &text, NULL, 0) != 0)
			text = NULL;
		free(data);
	}
	int rc = safefile_replace(out, ".notice-", text ? text : "", text ? strlen(text) : 0, 0644,
				  SAFEFILE_SYNC_DIR, err, errlen);
	free(text);
	return rc;
}
