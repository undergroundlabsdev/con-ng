/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * nut: the words of a NUT server (upsd), as Go's console/internal/ups/client.go reads and writes
 * them. What a server says is a stranger's.
 */
#ifndef CON_UPS_NUT_H
#define CON_UPS_NUT_H

#include <stdbool.h>
#include <stddef.h>

#define NUT_LINE 512 /* a line of the server's, its end included */
#define NUT_WHY 160

/* s as a word of a command, quoted; false if out is too small. */
bool nut_quote(const char *s, char *out, size_t size);
/* The value of var out of the answer to GET VAR; false: that is no such answer. */
bool nut_value(const char *line, const char *name, const char *var, char *out, size_t size);
/* "97", "97.0" or "1820", whole; -1 for none within 0 to most. */
int nut_number(const char *s, int most);
/* A stranger's text: printable ASCII, max bytes at most; out has max + 1. */
void nut_clean(const char *s, char *out, size_t max);
/* What "ERR WORD" means, in words. */
void nut_said(const char *word, char out[NUT_WHY]);
/* The name out of a line of LIST UPS; false: it is none. */
bool nut_ups(const char *line, char *out, size_t size);

#endif
