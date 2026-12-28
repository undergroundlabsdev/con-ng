/* SPDX-License-Identifier: GPL-2.0-only */
/* nut: see nut.h. */
#include "nut.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

bool nut_quote(const char *s, char *out, size_t size)
{
	size_t n = 0;
	if (size < 3)
		return false;
	out[n++] = '"';
	for (; *s != '\0'; s++) {
		if (n + 4 > size)
			return false;
		if (*s == '"' || *s == '\\')
			out[n++] = '\\';
		out[n++] = *s;
	}
	out[n++] = '"';
	out[n] = '\0';
	return true;
}

/* What comes behind prefix and a space, or NULL. */
static const char *behind(const char *s, const char *prefix)
{
	size_t n = strlen(prefix);
	return strncmp(s, prefix, n) == 0 && s[n] == ' ' ? s + n + 1 : NULL;
}

bool nut_value(const char *line, const char *name, const char *var, char *out, size_t size)
{
	char q[160];
	const char *s = behind(line, "VAR"), *p;
	size_t n = 0;
	if (s == NULL || size == 0 || !nut_quote(name, q, sizeof q))
		return false;
	if ((p = behind(s, name)) == NULL && (p = behind(s, q)) == NULL)
		return false;
	if ((s = behind(p, var)) == NULL || *s++ != '"')
		return false;
	for (; *s != '\0'; s++) {
		if (*s == '"') {
			out[n] = '\0';
			return s[1] == '\0';
		}
		if (*s == '\\' && s[1] != '\0')
			s++;
		if (n + 1 < size)
			out[n++] = *s;
	}
	return false;
}

int nut_number(const char *s, int most)
{
	char *end;
	if (*s < '0' || *s > '9')
		return -1;
	long n = strtol(s, &end, 10); /* too large a one is LONG_MAX */
	if (*end == '.')
		end += 1 + strspn(end + 1, "0123456789");
	return *end != '\0' || n > most ? -1 : (int)n;
}

void nut_clean(const char *s, char *out, size_t max)
{
	size_t n = 0;
	for (; *s != '\0' && n < max; s++) {
		unsigned char c = (unsigned char)*s;
		if ((c & 0xc0) == 0x80 && n > 0 && s[-1] & 0x80)
			continue; /* one mark for a whole letter */
		out[n++] = c < ' ' || c > '~' ? '?' : (char)c;
	}
	out[n] = '\0';
}

void nut_said(const char *word, char out[NUT_WHY])
{
	static const char *const known[][2] = {
		{"DATA-STALE", "what the server knows of it is old (DATA-STALE)"},
		{"DRIVER-NOT-CONNECTED", "the server has no contact with the UPS (DRIVER-NOT-CONNECTED)"},
		{"UNKNOWN-UPS", "the server knows no UPS of that name (UNKNOWN-UPS)"},
		{"ACCESS-DENIED", "the server refuses it (ACCESS-DENIED)"},
	};
	char w[41];
	for (size_t i = 0; i < sizeof known / sizeof known[0]; i++)
		if (strcmp(word, known[i][0]) == 0) {
			snprintf(out, NUT_WHY, "%s", known[i][1]);
			return;
		}
	nut_clean(word, w, sizeof w - 1);
	snprintf(out, NUT_WHY, "the server answered %s", w);
}

bool nut_ups(const char *line, char *out, size_t size)
{
	const char *s = behind(line, "UPS"), *end = s != NULL ? strstr(s, " \"") : NULL;
	char name[NUT_LINE];
	if (end == NULL)
		return false;
	snprintf(name, sizeof name, "%.*s", (int)(end - s), s);
	nut_clean(name, out, size - 1);
	return true;
}
