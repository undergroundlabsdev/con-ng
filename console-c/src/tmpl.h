/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * tmpl: the five shared page templates (console/internal/web/templates: login.html,
 * password.html, console.html, port.html, open.html) rendered as Go's html/template renders them for
 * the same values (contracts W §3, ruling R4), byte for byte. It knows exactly the
 * constructs those files use:
 *
 *   {{.X}}  {{.}}                     print a value (dot inside {{with}})
 *   {{if A}}  {{if not A}}  {{if eq A "lit"}}  {{else}}  {{end}}
 *   {{with A}}...{{end}}              A truthy: the body with dot = A's value
 *   {{range A}}...{{end}}             A nil or a list of rows (port.html's Tags); in the
 *                                     body .X is the row's field X (inside a {{with}} there,
 *                                     only dot can be printed)
 *
 * where A is .X or "." and X a name ([A-Za-z_][A-Za-z0-9_]*). Anything else in {{ }} (a
 * pipe, a function, a variable, a field of a field, a comment, the trim markers "{{- "
 * and " -}}", {{template}}, {{define}}, {{block}}, {{else if}}) is an error when the
 * template is checked (tmpl_check): a template that grew a construct this does not know
 * fails at load, never quietly at a request.
 *
 * Values are a list of names (Go's map[string]any): a name not in the list is a nil value,
 * as a key absent from Go's map. Truth is Go's: a non-empty string, true, a non-zero
 * integer; nil is false. eq compares a string with the literal (another kind is an error,
 * as Go's "incompatible types for comparison").
 *
 * Escaping is html/template's for the contexts it allows here: text, the RCDATA of
 * <title> and <textarea>, and attribute values in quotes whose attribute is not a URL,
 * style, script (on*) or srcset one (html/template's attrType). In all three, & < > " ' +
 * become &amp; &lt; &gt; &#34; &#39; &#43;, NUL becomes U+FFFD, and every other byte,
 * invalid UTF-8 included, is kept. One more: a value in a quoted URL attribute after its
 * '?' or '#' (the static files' version, src="/static/app.css?v={{.Assets}}") is escaped as
 * html/template's urlescaper: every byte but A-Z a-z 0-9 - . _ ~ as %xx (lower-case hex). A
 * character reference in a URL attribute's text is refused. A value printed anywhere else
 * (a URL attribute before its query, a style attribute, a script, an unquoted attribute, a
 * tag) is an error when checked, except
 * inside a range body, where it is an error when rendered; but for a colour, # and six
 * lower-case hex digits, in a quoted style attribute (port.html's tag chips), which
 * html/template prints as it is. The checker
 * follows the HTML around the actions as html/template does (tags, attributes, quotes,
 * the branches of {{if}} ending in the same context, nudged as Go's join), and refuses
 * what html/template would rewrite: an HTML comment, text inside <script> or <style>.
 *
 * Integers print in decimal, booleans as true and false, nil as nothing (Go's stringify
 * skips an untyped nil).
 */
#ifndef CONSOLE_C_TMPL_H
#define CONSOLE_C_TMPL_H

#include <stdbool.h>
#include <stddef.h>

#include "gojson.h"

/* The most bytes of a template file (the largest, console.html, is about 30 KiB). */
#define TMPL_MAX_FILE ((size_t)256 << 10)

struct tmpl_val {
	const char *name;
	enum { TV_STR, TV_BOOL, TV_INT, TV_NIL, TV_LIST } kind;
	const char *s; /* TV_STR */
	bool b;        /* TV_BOOL */
	long long i;   /* TV_INT */
	size_t n;      /* TV_STR: s's length when it holds a NUL byte; 0: strlen(s) */
	const struct tmpl_row *rows; /* TV_LIST: nrows of them */
	int nrows;
};

/* One of a list's rows: its fields (a name not in them is an error, as in Go's struct). */
struct tmpl_row {
	const struct tmpl_val *v;
	int n;
};

/* Whether src (len bytes) is a template this renderer can render: 0, or -1 with the
 * reason and its line ("line 12: {{.X | html}} is not a construct the pages use"). */
int tmpl_check(const char *src, size_t len, char *err, size_t errlen);

/* Render src with the values v[0 .. nv-1], appended to out. 0, or -1 with the reason in err
 * (what tmpl_check refuses; a range over a value that is neither nil nor a list; eq on a value that is not
 * a string; a field of a value inside {{with}}; dot printed outside {{with}}), out then
 * holding whatever was rendered before the error. */
int tmpl_render(const char *src, size_t len, const struct tmpl_val *v, int nv, struct buf *out,
		char *err, size_t errlen);

/* The five pages, read from a directory and checked once, at start. */
enum tmpl_page { TMPL_LOGIN, TMPL_PASSWORD, TMPL_CONSOLE, TMPL_PORT, TMPL_OPEN, TMPL_PAGES };

struct tmpl_set {
	char *src[TMPL_PAGES];
	size_t len[TMPL_PAGES];
	/* The static files' version (DIR/assets-version, which the image's build writes): every
	 * page is given it as Assets, and names each file with it, /static/app.css?v=VERSION;
	 * lighttpd keeps a request with it for a year (etc/lighttpd/assets.conf). "" without
	 * the file, or when it is not 1 to 64 lower-case hex digits. */
	char assets[65];
};

/* "login.html", "password.html", "console.html", "port.html", "open.html". */
const char *tmpl_file(enum tmpl_page p);

/* Read DIR/login.html and the others (safefile_read, at most TMPL_MAX_FILE each) and check
 * each, and DIR/assets-version if it is there: 0, or -1 with "DIR/NAME: REASON" in err and
 * set holding nothing. */
int tmpl_load(struct tmpl_set *set, const char *dir, char *err, size_t errlen);
void tmpl_free(struct tmpl_set *set);

#endif
