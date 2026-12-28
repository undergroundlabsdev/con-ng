/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * tfix.h: the tests' helpers for files and the Go code's fixtures. Include it after t.h, with
 * TFIX_DIR defined as the test's directory under the fixtures:
 *
 *   #define TFIX_DIR "users"
 *   #include "tfix.h"
 *
 * The fixtures are found under $T_FIXTURES (default tests/fixtures: run from console-c/). The
 * Go-made ones come from the generators in tools/opengear/fixture-gen (README.md there).
 */
#ifndef CONSOLE_C_TESTS_TFIX_H
#define CONSOLE_C_TESTS_TFIX_H

#include <dirent.h>
#include <fcntl.h>
#include <stdint.h>

#ifndef TFIX_DIR
#error "define TFIX_DIR before including tfix.h"
#endif

/* The path of fixture name (one of the last four calls' results). */
T_FN const char *fixture(const char *name)
{
	static char buf[4][4096];
	static int next;
	char *p = buf[next++ % 4];
	const char *base = getenv("T_FIXTURES");
	snprintf(p, sizeof buf[0], "%s/%s/%s", base && *base ? base : "tests/fixtures", TFIX_DIR,
		 name);
	return p;
}

/* dir/name (one of the last eight calls' results). */
T_FN char *path_in(const char *dir, const char *name)
{
	static char buf[8][4096];
	static int next;
	char *p = buf[next++ % 8];
	snprintf(p, sizeof buf[0], "%s/%s", dir, name);
	return p;
}

/* A whole file (NULL if it cannot be read); *len its length. The caller frees it. */
T_FN char *slurp(const char *path, size_t *len)
{
	FILE *f = fopen(path, "rb");
	if (f == NULL)
		return NULL;
	size_t cap = 4096, n = 0;
	char *s = malloc(cap + 1);
	for (;;) {
		if (n == cap)
			s = realloc(s, (cap *= 2) + 1);
		size_t r = fread(s + n, 1, cap - n, f);
		if (r == 0)
			break;
		n += r;
	}
	fclose(f);
	s[n] = '\0';
	if (len)
		*len = n;
	return s;
}

/* Make path hold data, with mode. */
T_FN void put(const char *path, const char *data, size_t len, mode_t mode)
{
	unlink(path);
	int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, mode);
	CHECK(fd >= 0);
	if (fd < 0)
		return;
	CHECK(write(fd, data, len) == (ssize_t)len);
	fchmod(fd, mode);
	close(fd);
}

/* Put fixture name at to, mode 0600. */
T_FN void copy_fixture(const char *name, const char *to)
{
	size_t n;
	char *d = slurp(fixture(name), &n);
	CHECK(d != NULL);
	if (d)
		put(to, d, n, 0600);
	free(d);
}

/* Whether the file at path holds exactly want (wlen bytes); says where they differ. */
T_FN int same_bytes(const char *path, const char *want, size_t wlen, const char *what)
{
	size_t a;
	char *x = slurp(path, &a);
	int same = x && a == wlen && memcmp(x, want, a) == 0;
	if (!same && x) {
		size_t i = 0;
		while (i < a && i < wlen && x[i] == want[i])
			i++;
		fprintf(stderr, "  %s and %s differ at byte %zu:\n  got  ...%.60s\n  want ...%.60s\n",
			path, what, i, x + (i > 20 ? i - 20 : 0), want + (i > 20 ? i - 20 : 0));
	}
	free(x);
	return same;
}

/* Whether the file at path holds exactly the fixture's bytes (says where they differ). */
T_FN int same_as_fixture(const char *path, const char *name)
{
	size_t b;
	char *y = slurp(fixture(name), &b);
	int same = y && same_bytes(path, y, b, name);
	free(y);
	return same;
}

/* Undo a Go-quoted string (strconv.QuoteToASCII's output) into out; its length, or -1. */
T_FN long unquote(const char *q, char *out, size_t outlen)
{
	size_t n = 0;
	if (*q++ != '"')
		return -1;
	while (*q && *q != '"') {
		unsigned long r;
		int hex = 0, rune = 0;
		if (n + 4 >= outlen)
			return -1;
		if (*q != '\\') {
			out[n++] = *q++;
			continue;
		}
		q++;
		switch (*q++) {
		case 'a': out[n++] = '\a'; continue;
		case 'b': out[n++] = '\b'; continue;
		case 'f': out[n++] = '\f'; continue;
		case 'n': out[n++] = '\n'; continue;
		case 'r': out[n++] = '\r'; continue;
		case 't': out[n++] = '\t'; continue;
		case 'v': out[n++] = '\v'; continue;
		case '\\': out[n++] = '\\'; continue;
		case '"': out[n++] = '"'; continue;
		case 'x': hex = 2; break;
		case 'u': hex = 4; rune = 1; break;
		case 'U': hex = 8; rune = 1; break;
		default: return -1;
		}
		char h[9] = {0};
		memcpy(h, q, (size_t)hex);
		q += hex;
		r = strtoul(h, NULL, 16);
		if (!rune) {
			out[n++] = (char)r;
		} else if (r < 0x80) {
			out[n++] = (char)r;
		} else if (r < 0x800) {
			out[n++] = (char)(0xc0 | r >> 6);
			out[n++] = (char)(0x80 | (r & 0x3f));
		} else if (r < 0x10000) {
			out[n++] = (char)(0xe0 | r >> 12);
			out[n++] = (char)(0x80 | (r >> 6 & 0x3f));
			out[n++] = (char)(0x80 | (r & 0x3f));
		} else {
			out[n++] = (char)(0xf0 | r >> 18);
			out[n++] = (char)(0x80 | (r >> 12 & 0x3f));
			out[n++] = (char)(0x80 | (r >> 6 & 0x3f));
			out[n++] = (char)(0x80 | (r & 0x3f));
		}
	}
	out[n] = '\0';
	return (long)n;
}

/* Replace each "PATH" in s with path. */
T_FN void with_path(const char *s, const char *path, char *out, size_t outlen)
{
	size_t n = 0;
	while (*s && n + 1 < outlen) {
		if (strncmp(s, "PATH", 4) == 0) {
			n += (size_t)snprintf(out + n, outlen - n, "%s", path);
			if (n >= outlen)
				n = outlen - 1;
			s += 4;
		} else {
			out[n++] = *s++;
		}
	}
	out[n] = '\0';
}

/* How many entries dir holds. */
T_FN int nfiles(const char *dir)
{
	DIR *d = opendir(dir);
	int n = 0;
	struct dirent *e;
	while (d && (e = readdir(d)) != NULL)
		n += strcmp(e->d_name, ".") != 0 && strcmp(e->d_name, "..") != 0;
	if (d)
		closedir(d);
	return n;
}

/* The bytes hex stands for (NUL-terminated beyond *len), malloc'd; "-" and "=" are none. NULL
 * for a bad digit. */
T_FN char *unhex_alloc(const char *hex, size_t *len)
{
	size_t n = strcmp(hex, "-") == 0 || strcmp(hex, "=") == 0 ? 0 : strlen(hex);
	char *out = malloc(n / 2 + 1);
	if (out == NULL || n % 2 != 0) {
		free(out);
		return NULL;
	}
	for (size_t i = 0; i < n / 2; i++) {
		unsigned v;
		if (sscanf(hex + 2 * i, "%2x", &v) != 1) {
			free(out);
			return NULL;
		}
		out[i] = (char)v;
	}
	out[n / 2] = '\0';
	if (len != NULL)
		*len = n / 2;
	return out;
}

/* FNV-1a, 64 bits, as 16 hex digits (the Go fixtures' digest of a big result). */
T_FN void fnv64_hex(const void *data, size_t n, char out[17])
{
	uint64_t h = 14695981039346656037ULL;
	const unsigned char *p = data;
	for (size_t i = 0; i < n; i++) {
		h ^= p[i];
		h *= 1099511628211ULL;
	}
	snprintf(out, 17, "%016llx", (unsigned long long)h);
}

/* The bytes of a fixture's SPEC: pieces COUNT*HEX joined by "+" ("-": none), into path. */
T_FN int put_spec(const char *path, const char *spec, mode_t mode)
{
	FILE *f = fopen(path, "w");
	if (f == NULL)
		return -1;
	int rc = 0;
	for (const char *s = strcmp(spec, "-") == 0 ? "" : spec; *s != '\0';) {
		char *end;
		long count = strtol(s, &end, 10);
		if (*end != '*') {
			rc = -1;
			break;
		}
		size_t hl = strcspn(end + 1, "+");
		char *hex = strndup(end + 1, hl);
		size_t n;
		char *bytes = hex != NULL ? unhex_alloc(hex[0] != '\0' ? hex : "-", &n) : NULL;
		free(hex);
		if (bytes == NULL) {
			rc = -1;
			break;
		}
		for (long i = 0; i < count; i++)
			fwrite(bytes, 1, n, f);
		free(bytes);
		s = end + 1 + hl;
		if (*s == '+')
			s++;
	}
	if (fclose(f) != 0)
		rc = -1;
	chmod(path, mode);
	return rc;
}

#endif
