/* SPDX-License-Identifier: GPL-2.0-only */
/* tmpl: see tmpl.h. The models are Go 1.27's text/template (parse, exec: truth, eq, with,
 * range) and html/template (escape.go, transition.go, attr.go, html.go: the contexts and
 * htmlReplacementTable), cut down to what the four shared pages use. */
#include "tmpl.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "safefile.h"

/* ---- the tree ---- */

enum ntype { N_TEXT, N_PRINT, N_IF, N_WITH, N_RANGE };
enum cond { C_TRUTH, C_NOT, C_EQ };

/* An argument: "." or .Name. */
struct arg {
	bool dot;
	const char *name;
	size_t len;
};

struct node {
	enum ntype type;
	int line;
	const char *text; /* N_TEXT: its bytes; others: the action as written, for errors */
	size_t len;
	struct arg a;     /* N_PRINT, N_IF, N_WITH, N_RANGE */
	enum cond cond;   /* N_IF */
	const char *lit;  /* N_IF with C_EQ: the literal, without its quotes */
	size_t lit_len;
	int body, alt;    /* the first node of the body, of the {{else}}; -1 none */
	int next;         /* the next node in the same list; -1 none */
	bool in_range;    /* inside a range body: checked, never rendered */
	bool bad_ctx;     /* N_PRINT: in a context this renderer does not escape for */
	bool not_style;   /* N_PRINT: bad_ctx, and once not a quoted style attribute's */
	bool url_query;   /* N_PRINT: in a URL attribute's query, escaped as html/template's
			   * urlescaper does */
	bool walked;      /* N_PRINT: its context was checked once (url_query set) */
};

struct tree {
	struct node *n;
	int nn, cap;
	const char *src;
	size_t len;
	char *err;
	size_t errlen;
	bool failed;
};

static int fail_at(struct tree *t, int line, const char *fmt, const char *what, size_t wlen)
{
	if (!t->failed && t->err != NULL && t->errlen > 0) {
		int n = snprintf(t->err, t->errlen, "line %d: ", line);
		if (n > 0 && (size_t)n < t->errlen) {
			char tail[320];
			snprintf(tail, sizeof tail, fmt, (int)(wlen > 120 ? 120 : wlen), what);
			snprintf(t->err + n, t->errlen - (size_t)n, "%s", tail);
		}
	}
	t->failed = true;
	return -1;
}

static int new_node(struct tree *t, enum ntype type, int line, const char *text, size_t len)
{
	if (t->nn == t->cap) {
		int cap = t->cap ? t->cap * 2 : 64;
		struct node *n = realloc(t->n, (size_t)cap * sizeof *n);
		if (n == NULL)
			return fail_at(t, line, "%.*s", "out of memory", 13);
		t->n = n;
		t->cap = cap;
	}
	struct node *n = &t->n[t->nn];
	memset(n, 0, sizeof *n);
	n->type = type;
	n->line = line;
	n->text = text;
	n->len = len;
	n->body = n->alt = n->next = -1;
	return t->nn++;
}

/* ---- the actions ---- */

/* An action's words: split on blanks; a word starting with '"' runs to the next '"'. */
#define MAX_WORDS 8
struct words {
	const char *w[MAX_WORDS];
	size_t len[MAX_WORDS];
	int n;
};

static bool is_blank(char c)
{
	return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

static int split(const char *s, size_t len, struct words *out)
{
	out->n = 0;
	size_t i = 0;
	while (i < len) {
		while (i < len && is_blank(s[i]))
			i++;
		if (i == len)
			break;
		if (out->n == MAX_WORDS)
			return -1;
		size_t start = i;
		if (s[i] == '"') {
			i++;
			while (i < len && s[i] != '"')
				i++;
			if (i == len)
				return -1;
			i++;
			if (i < len && !is_blank(s[i]))
				return -1;
		} else {
			while (i < len && !is_blank(s[i]))
				i++;
		}
		out->w[out->n] = s + start;
		out->len[out->n] = i - start;
		out->n++;
	}
	return 0;
}

static bool word_is(const struct words *w, int i, const char *s)
{
	return i < w->n && w->len[i] == strlen(s) && memcmp(w->w[i], s, w->len[i]) == 0;
}

static bool ident_char(char c, bool first)
{
	return c == '_' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
	       (!first && c >= '0' && c <= '9');
}

/* "." or .Name */
static bool parse_arg(const char *s, size_t len, struct arg *a)
{
	if (len == 1 && s[0] == '.') {
		*a = (struct arg){.dot = true};
		return true;
	}
	if (len < 2 || s[0] != '.')
		return false;
	for (size_t i = 1; i < len; i++)
		if (!ident_char(s[i], i == 1))
			return false;
	*a = (struct arg){.name = s + 1, .len = len - 1};
	return true;
}

/* "lit": no backslash, no quote inside (Go's escapes are not used by the pages). */
static bool parse_lit(const char *s, size_t len, const char **lit, size_t *lit_len)
{
	if (len < 2 || s[0] != '"' || s[len - 1] != '"')
		return false;
	for (size_t i = 1; i + 1 < len; i++)
		if (s[i] == '\\' || s[i] == '"')
			return false;
	*lit = s + 1;
	*lit_len = len - 2;
	return true;
}

enum akind { A_PRINT, A_IF, A_WITH, A_RANGE, A_ELSE, A_END, A_BAD };

/* What an action ({{ and }} stripped) is; n's fields filled for the kinds with them. */
static enum akind classify(const char *s, size_t len, struct node *n)
{
	/* the trim markers ("{{- ", " -}}") and comments ("{{" then "/" and "*") */
	if (len == 0 || s[0] == '-' || s[0] == '/' || s[len - 1] == '-')
		return A_BAD;
	struct words w;
	if (split(s, len, &w) != 0 || w.n == 0)
		return A_BAD;
	if (w.n == 1 && parse_arg(w.w[0], w.len[0], &n->a))
		return A_PRINT;
	if (word_is(&w, 0, "else"))
		return w.n == 1 ? A_ELSE : A_BAD;
	if (word_is(&w, 0, "end"))
		return w.n == 1 ? A_END : A_BAD;
	if (word_is(&w, 0, "with") || word_is(&w, 0, "range")) {
		if (w.n != 2 || !parse_arg(w.w[1], w.len[1], &n->a))
			return A_BAD;
		return word_is(&w, 0, "with") ? A_WITH : A_RANGE;
	}
	if (word_is(&w, 0, "if")) {
		if (w.n == 2 && parse_arg(w.w[1], w.len[1], &n->a)) {
			n->cond = C_TRUTH;
			return A_IF;
		}
		if (w.n == 3 && word_is(&w, 1, "not") && parse_arg(w.w[2], w.len[2], &n->a)) {
			n->cond = C_NOT;
			return A_IF;
		}
		if (w.n == 4 && word_is(&w, 1, "eq") && parse_arg(w.w[2], w.len[2], &n->a) &&
		    parse_lit(w.w[3], w.len[3], &n->lit, &n->lit_len)) {
			n->cond = C_EQ;
			return A_IF;
		}
	}
	return A_BAD;
}

/* ---- parsing ---- */

struct lexer {
	const char *src;
	size_t len, pos;
	int line;
};

static int count_lines(const char *s, size_t n)
{
	int k = 0;
	for (size_t i = 0; i < n; i++)
		k += s[i] == '\n';
	return k;
}

/* Parse a list of nodes up to {{else}}, {{end}} or the end; *stop tells which (A_ELSE,
 * A_END, or A_BAD for the end of the text) and *stop_node the action's node index for
 * errors (unused). Returns the list's first node, or -1 if empty; t->failed on error. */
static int parse_list(struct tree *t, struct lexer *lx, enum akind *stop, int *stop_line,
		      const char **stop_text, size_t *stop_len)
{
	int first = -1, last = -1;
	*stop = A_BAD;
	while (lx->pos < lx->len && !t->failed) {
		const char *open = memmem(lx->src + lx->pos, lx->len - lx->pos, "{{", 2);
		size_t tend = open != NULL ? (size_t)(open - lx->src) : lx->len;
		if (tend > lx->pos) {
			int k = new_node(t, N_TEXT, lx->line, lx->src + lx->pos, tend - lx->pos);
			if (k < 0)
				return -1;
			if (last >= 0)
				t->n[last].next = k;
			else
				first = k;
			last = k;
			lx->line += count_lines(lx->src + lx->pos, tend - lx->pos);
			lx->pos = tend;
		}
		if (open == NULL)
			break;
		const char *in = open + 2;
		const char *close = memmem(in, lx->len - (size_t)(in - lx->src), "}}", 2);
		if (close == NULL) {
			fail_at(t, lx->line, "%.*s", "unclosed action", 15);
			return -1;
		}
		const char *atext = open;
		size_t alen = (size_t)(close + 2 - open);
		int aline = lx->line;
		lx->line += count_lines(open, alen);
		lx->pos = (size_t)(close + 2 - lx->src);
		struct node tmp;
		memset(&tmp, 0, sizeof tmp);
		enum akind k = classify(in, (size_t)(close - in), &tmp);
		if (k == A_BAD) {
			fail_at(t, aline, "%.*s is not a construct the pages use", atext, alen);
			return -1;
		}
		if (k == A_ELSE || k == A_END) {
			*stop = k;
			*stop_line = aline;
			*stop_text = atext;
			*stop_len = alen;
			return first;
		}
		enum ntype nt = k == A_PRINT ? N_PRINT : k == A_IF ? N_IF : k == A_WITH ? N_WITH : N_RANGE;
		int idx = new_node(t, nt, aline, atext, alen);
		if (idx < 0)
			return -1;
		t->n[idx].a = tmp.a;
		t->n[idx].cond = tmp.cond;
		t->n[idx].lit = tmp.lit;
		t->n[idx].lit_len = tmp.lit_len;
		if (last >= 0)
			t->n[last].next = idx;
		else
			first = idx;
		last = idx;
		if (nt == N_PRINT)
			continue;
		/* a body, then perhaps {{else}} and its own, then {{end}} */
		enum akind st;
		int sl = 0;
		const char *stx = NULL;
		size_t sln = 0;
		int body = parse_list(t, lx, &st, &sl, &stx, &sln);
		if (t->failed)
			return -1;
		t->n[idx].body = body;
		if (st == A_ELSE) {
			int alt = parse_list(t, lx, &st, &sl, &stx, &sln);
			if (t->failed)
				return -1;
			t->n[idx].alt = alt;
			if (st == A_ELSE) {
				fail_at(t, sl, "%.*s: a second {{else}}", stx, sln);
				return -1;
			}
		}
		if (st != A_END) {
			fail_at(t, aline, "%.*s has no {{end}}", atext, alen);
			return -1;
		}
	}
	return first;
}

static int parse(struct tree *t)
{
	struct lexer lx = {t->src, t->len, 0, 1};
	enum akind st;
	int sl = 0;
	const char *stx = NULL;
	size_t sln = 0;
	int first = parse_list(t, &lx, &st, &sl, &stx, &sln);
	if (t->failed)
		return -1;
	if (st == A_END) {
		fail_at(t, sl, "%.*s ends nothing", stx, sln);
		return -1;
	}
	if (st == A_ELSE) {
		fail_at(t, sl, "%.*s outside {{if}}, {{with}} or {{range}}", stx, sln);
		return -1;
	}
	return first;
}

/* ---- the HTML contexts (html/template's transition.go, cut down) ---- */

enum hstate {
	H_TEXT,        /* between tags */
	H_RCDATA,      /* inside <title> or <textarea> */
	H_RAW,         /* inside <script> or <style>: must stay empty */
	H_TAG,         /* inside a tag, before an attribute's name */
	H_ATTR_NAME,   /* in an attribute's name */
	H_AFTER_NAME,  /* after it, before "=" perhaps */
	H_BEFORE_VALUE,/* after "=" */
	H_ATTR,        /* in an attribute's value */
};

enum helem { E_NONE, E_SCRIPT, E_STYLE, E_TEXTAREA, E_TITLE };

enum hattr { AT_PLAIN, AT_URL, AT_STYLE, AT_OTHER }; /* AT_OTHER: script, srcset, script type */

/* Where in a URL attribute's value (Go's urlPart): nothing yet but blanks, before a '?' or
 * '#', after one. */
enum hurl { U_NONE, U_PRE, U_QUERY };

struct hctx {
	enum hstate st;
	enum helem el;
	enum hattr at;
	char delim;  /* H_ATTR: '"', '\'' or ' ' (unquoted) */
	enum hurl up; /* H_ATTR with AT_URL */
};

static bool hctx_eq(struct hctx a, struct hctx b)
{
	return a.st == b.st && a.el == b.el && a.at == b.at && a.delim == b.delim && a.up == b.up;
}

/* Go's nudge: a context where something must follow, moved on to where it may begin. */
static struct hctx nudge(struct hctx c)
{
	switch (c.st) {
	case H_TAG:
		c.st = H_ATTR_NAME;
		break;
	case H_BEFORE_VALUE:
		c.st = H_ATTR;
		c.delim = ' ';
		break;
	case H_AFTER_NAME:
		c.st = H_ATTR_NAME;
		c.at = AT_PLAIN;
		break;
	default:
		break;
	}
	return c;
}

/* Go's join, without the URL and JS parts the pages never reach: equal, or equal once
 * nudged. (Two branches ending in different parts of a URL, which Go joins as an unknown part,
 * are refused.) */
static bool join(struct hctx a, struct hctx b, struct hctx *out)
{
	if (hctx_eq(a, b)) {
		*out = a;
		return true;
	}
	struct hctx na = nudge(a), nb = nudge(b);
	if (hctx_eq(na, b)) {
		*out = b;
		return true;
	}
	if (hctx_eq(a, nb)) {
		*out = a;
		return true;
	}
	if (hctx_eq(na, nb)) {
		*out = na;
		return true;
	}
	return false;
}

static bool html_space(char c)
{
	return c == ' ' || c == '\t' || c == '\n' || c == '\f' || c == '\r';
}

static bool ascii_alpha(char c)
{
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

static bool name_char(char c)
{
	return ascii_alpha(c) || (c >= '0' && c <= '9') || c == ':' || c == '-';
}

static enum helem element_of(const char *s, size_t n)
{
	static const struct {
		const char *name;
		enum helem el;
	} els[] = {{"script", E_SCRIPT}, {"style", E_STYLE}, {"textarea", E_TEXTAREA}, {"title", E_TITLE}};
	for (size_t i = 0; i < sizeof els / sizeof els[0]; i++)
		if (strlen(els[i].name) == n && strncasecmp(els[i].name, s, n) == 0)
			return els[i].el;
	return E_NONE;
}

static const char *element_name(enum helem e)
{
	switch (e) {
	case E_SCRIPT: return "script";
	case E_STYLE: return "style";
	case E_TEXTAREA: return "textarea";
	case E_TITLE: return "title";
	default: return "";
	}
}

static bool has(const char *s, size_t n, const char *sub)
{
	size_t k = strlen(sub);
	for (size_t i = 0; i + k <= n; i++)
		if (memcmp(s + i, sub, k) == 0)
			return true;
	return false;
}

/* html/template's attrType: whether a value in this attribute is escaped as plain text
 * (contentTypePlain, contentTypeUnsafe, contentTypeHTML) or otherwise. name is lower case. */
static enum hattr attr_kind(const char *name, size_t n, enum helem el)
{
	if (el == E_SCRIPT && n == 4 && memcmp(name, "type", 4) == 0)
		return AT_OTHER; /* attrScriptType */
	if (n >= 5 && memcmp(name, "data-", 5) == 0) {
		name += 5;
		n -= 5;
	} else {
		const char *colon = memchr(name, ':', n);
		if (colon != NULL) {
			if ((size_t)(colon - name) == 5 && memcmp(name, "xmlns", 5) == 0)
				return AT_URL;
			n -= (size_t)(colon + 1 - name);
			name = colon + 1;
		}
	}
	static const char *const urls[] = {"action", "archive", "background", "cite", "classid",
					   "codebase", "data", "formaction", "href", "icon",
					   "longdesc", "manifest", "poster", "profile", "src",
					   "usemap", "xmlns"};
	static const char *const plain_src[] = {"srcdoc", "srclang"}; /* in Go's map, not URLs */
	for (size_t i = 0; i < sizeof urls / sizeof urls[0]; i++)
		if (strlen(urls[i]) == n && memcmp(urls[i], name, n) == 0)
			return AT_URL;
	if (n == 5 && memcmp(name, "style", 5) == 0)
		return AT_STYLE;
	if (n == 6 && memcmp(name, "srcset", 6) == 0)
		return AT_OTHER;
	for (size_t i = 0; i < sizeof plain_src / sizeof plain_src[0]; i++)
		if (strlen(plain_src[i]) == n && memcmp(plain_src[i], name, n) == 0)
			return AT_PLAIN;
	if (n >= 2 && name[0] == 'o' && name[1] == 'n')
		return AT_OTHER;
	if (has(name, n, "src") || has(name, n, "uri") || has(name, n, "url"))
		return AT_URL;
	return AT_PLAIN;
}

/* Go's eatAttrName: up to a blank, '=' or '>'; -1 for a quote or '<' in it. */
static long eat_attr_name(const char *s, size_t n, size_t i)
{
	for (; i < n; i++) {
		char c = s[i];
		if (html_space(c) || c == '=' || c == '>')
			return (long)i;
		if (c == '"' || c == '\'' || c == '<')
			return -1;
	}
	return (long)n;
}

/* The end tag of the element whose content s is in: its offset, or -1. */
static long special_end(const char *s, size_t n, enum helem el)
{
	const char *name = element_name(el);
	size_t k = strlen(name);
	for (size_t i = 0; i + 2 + k <= n; i++) {
		if (s[i] != '<' || s[i + 1] != '/' || strncasecmp(s + i + 2, name, k) != 0)
			continue;
		size_t j = i + 2 + k;
		if (j == n || html_space(s[j]) || s[j] == '>' || s[j] == '/')
			return (long)i;
	}
	return -1;
}

/* The context after the text s (n bytes) in context c; t->failed for what this cannot
 * follow. */
static struct hctx walk_text(struct tree *t, int line, const char *s, size_t n, struct hctx c)
{
	size_t i = 0;
	while (i < n && !t->failed) {
		switch (c.st) {
		case H_TEXT: {
			const char *lt = memchr(s + i, '<', n - i);
			if (lt == NULL)
				return c;
			size_t k = (size_t)(lt - s);
			if (k + 4 <= n && memcmp(s + k, "<!--", 4) == 0) {
				fail_at(t, line + count_lines(s, k), "%.*s", "an HTML comment (html/template would remove it)", 46);
				return c;
			}
			if (k + 1 == n)
				return c;
			size_t j = k + 1;
			bool end = false;
			if (s[j] == '/') {
				if (j + 1 == n)
					return c;
				end = true;
				j++;
			}
			if (!ascii_alpha(s[j])) {
				i = j;
				break;
			}
			size_t name = j;
			while (j < n && name_char(s[j]))
				j++;
			c = (struct hctx){.st = H_TAG, .el = end ? E_NONE : element_of(s + name, j - name)};
			i = j;
			break;
		}
		case H_RCDATA:
		case H_RAW: {
			long e = special_end(s + i, n - i, c.el);
			size_t upto = e < 0 ? n : i + (size_t)e;
			if (c.st == H_RAW && upto > i) {
				char what[96];
				int wl = snprintf(what, sizeof what, "text inside <%s> (html/template would rewrite it)",
						  element_name(c.el));
				fail_at(t, line + count_lines(s, i), "%.*s", what, (size_t)wl);
				return c;
			}
			if (e < 0)
				return c;
			c = (struct hctx){.st = H_TEXT};
			i = upto;
			break;
		}
		case H_TAG: {
			while (i < n && html_space(s[i]))
				i++;
			if (i == n)
				return c;
			if (s[i] == '>') {
				i++;
				enum helem el = c.el;
				c = (struct hctx){.el = el};
				c.st = el == E_SCRIPT || el == E_STYLE ? H_RAW
				       : el == E_TITLE || el == E_TEXTAREA ? H_RCDATA
									  : H_TEXT;
				if (c.st == H_TEXT)
					c.el = E_NONE;
				break;
			}
			long j = eat_attr_name(s, n, i);
			if (j < 0 || (size_t)j == i) {
				fail_at(t, line + count_lines(s, i), "%.*s", "a tag html/template cannot read", 31);
				return c;
			}
			char lower[64];
			size_t ln = (size_t)j - i < sizeof lower ? (size_t)j - i : sizeof lower - 1;
			for (size_t q = 0; q < ln; q++)
				lower[q] = (char)((s[i + q] >= 'A' && s[i + q] <= 'Z') ? s[i + q] + 32 : s[i + q]);
			c.at = attr_kind(lower, ln, c.el);
			c.st = (size_t)j == n ? H_ATTR_NAME : H_AFTER_NAME;
			i = (size_t)j;
			break;
		}
		case H_ATTR_NAME: {
			long j = eat_attr_name(s, n, i);
			if (j < 0) {
				fail_at(t, line + count_lines(s, i), "%.*s", "a tag html/template cannot read", 31);
				return c;
			}
			if ((size_t)j == n)
				return c;
			c.st = H_AFTER_NAME;
			i = (size_t)j;
			break;
		}
		case H_AFTER_NAME:
			while (i < n && html_space(s[i]))
				i++;
			if (i == n)
				return c;
			if (s[i] != '=') {
				c.st = H_TAG;
				c.at = AT_PLAIN;
				break;
			}
			c.st = H_BEFORE_VALUE;
			i++;
			break;
		case H_BEFORE_VALUE:
			while (i < n && html_space(s[i]))
				i++;
			if (i == n)
				return c;
			c.st = H_ATTR;
			if (s[i] == '"' || s[i] == '\'') {
				c.delim = s[i];
				i++;
			} else {
				c.delim = ' ';
			}
			break;
		case H_ATTR: {
			size_t j = i;
			if (c.delim == ' ') {
				while (j < n && !html_space(s[j]) && s[j] != '>')
					j++;
			} else {
				while (j < n && s[j] != c.delim)
					j++;
			}
			if (c.at == AT_URL) {
				/* Go's tURL, on the value's text as written: an entity (which Go would
				 * read decoded) is refused */
				if (memchr(s + i, '&', j - i) != NULL) {
					fail_at(t, line + count_lines(s, i), "%.*s", "a character reference in a URL attribute", 40);
					return c;
				}
				if (memchr(s + i, '?', j - i) != NULL || memchr(s + i, '#', j - i) != NULL) {
					c.up = U_QUERY;
				} else if (c.up == U_NONE) {
					for (size_t q = i; q < j; q++)
						if (!html_space(s[q]))
							c.up = U_PRE;
				}
			}
			if (j == n)
				return c;
			/* a quote is part of the value; a blank or '>' ending an unquoted one is
			 * the tag's */
			i = c.delim == ' ' ? j : j + 1;
			c = (struct hctx){.st = H_TAG, .el = c.el};
			break;
		}
		}
	}
	return c;
}

/* Whether c is a quoted URL attribute's query or fragment (Go's urlPartQueryOrFrag). */
static bool url_query(struct hctx c)
{
	return c.st == H_ATTR && c.delim != ' ' && c.at == AT_URL && c.up == U_QUERY;
}

/* Whether a value printed in context c is escaped as this renderer escapes: as text, or in a
 * quoted attribute that is plain or a URL's query ("/static/app.css?v={{.Assets}}"). */
static bool printable_in(struct hctx c)
{
	return (c.st == H_TEXT && c.el == E_NONE) || c.st == H_RCDATA ||
	       (c.st == H_ATTR && c.delim != ' ' && c.at == AT_PLAIN) || url_query(c);
}

static struct hctx walk_list(struct tree *t, int first, struct hctx c, bool in_range);

static struct hctx walk_branch(struct tree *t, struct node *n, struct hctx c, bool in_range,
			       bool body_in_range)
{
	struct hctx b = walk_list(t, n->body, c, body_in_range);
	struct hctx e = walk_list(t, n->alt, c, in_range);
	if (t->failed)
		return c;
	struct hctx out;
	if (n->type == N_RANGE) {
		/* the body must end where it began (it may run again) */
		struct hctx loop;
		if (!join(c, b, &loop) || !hctx_eq(walk_list(t, n->body, loop, true), b)) {
			fail_at(t, n->line, "the body of %.*s ends in another context than it begins", n->text, n->len);
			return c;
		}
		b = loop;
	}
	if (!join(b, e, &out)) {
		fail_at(t, n->line, "the branches of %.*s end in different contexts", n->text, n->len);
		return c;
	}
	return out;
}

static struct hctx walk_list(struct tree *t, int first, struct hctx c, bool in_range)
{
	for (int k = first; k >= 0 && !t->failed; k = t->n[k].next) {
		struct node *n = &t->n[k];
		n->in_range = n->in_range || in_range;
		switch (n->type) {
		case N_TEXT:
			c = walk_text(t, n->line, n->text, n->len, c);
			break;
		case N_PRINT:
			if (!printable_in(c)) {
				n->bad_ctx = true;
				n->not_style |= !(c.st == H_ATTR && c.delim != ' ' && c.at == AT_STYLE);
				if (!n->in_range) {
					fail_at(t, n->line, "%.*s in a context html/template escapes otherwise (a URL, "
							    "style, script or srcset attribute, an unquoted attribute, a "
							    "tag, a script)", n->text, n->len);
					return c;
				}
			}
			/* one escaping for every walk: a print met in a URL's query and elsewhere
			 * (which Go would escape twice over, or refuse) is refused */
			if (n->walked && n->url_query != url_query(c)) {
				fail_at(t, n->line, "%.*s is both in a URL's query and elsewhere", n->text, n->len);
				return c;
			}
			n->walked = true;
			n->url_query = url_query(c);
			/* a value in an unquoted attribute or a tag would move the context: those
			 * are refused above; in the others the context stays */
			break;
		case N_IF:
		case N_WITH:
			c = walk_branch(t, n, c, in_range, in_range);
			break;
		case N_RANGE:
			c = walk_branch(t, n, c, in_range, true);
			break;
		}
	}
	return c;
}

/* Parse and check: the first node (or -1 for an empty template), t->failed on error. */
static int build(struct tree *t, const char *src, size_t len, char *err, size_t errlen)
{
	memset(t, 0, sizeof *t);
	t->src = src;
	t->len = len;
	t->err = err;
	t->errlen = errlen;
	if (err != NULL && errlen > 0)
		err[0] = '\0';
	int first = parse(t);
	if (t->failed)
		return -1;
	struct hctx c = walk_list(t, first, (struct hctx){.st = H_TEXT}, false);
	if (t->failed)
		return -1;
	if (!(c.st == H_TEXT && c.el == E_NONE)) {
		int line = 1 + count_lines(src, len);
		const char *what = c.st == H_RCDATA || c.st == H_RAW ? "the template ends inside an element's text"
								     : "the template ends inside a tag";
		fail_at(t, line, "%.*s", what, strlen(what));
		return -1;
	}
	return first;
}

int tmpl_check(const char *src, size_t len, char *err, size_t errlen)
{
	struct tree t;
	build(&t, src, len, err, errlen);
	free(t.n);
	return t.failed ? -1 : 0;
}

/* ---- rendering ---- */

/* html/template's htmlReplacementTable: the same in text, RCDATA and quoted attributes. */
static void escape(struct buf *out, const char *s, size_t n)
{
	size_t from = 0;
	for (size_t i = 0; i < n; i++) {
		const char *r;
		switch (s[i]) {
		case '\0': r = "\xef\xbf\xbd"; break;
		case '"': r = "&#34;"; break;
		case '&': r = "&amp;"; break;
		case '\'': r = "&#39;"; break;
		case '+': r = "&#43;"; break;
		case '<': r = "&lt;"; break;
		case '>': r = "&gt;"; break;
		default: continue;
		}
		buf_add(out, s + from, i - from);
		buf_adds(out, r);
		from = i + 1;
	}
	buf_add(out, s + from, n - from);
}

/* html/template's urlescaper (url.go's processURLOnto, not normalizing): every byte but
 * RFC 3986's unreserved ones as %xx, in lower case. Its output needs no attribute escaping. */
static void url_escape(struct buf *out, const char *s, size_t n)
{
	size_t from = 0;
	for (size_t i = 0; i < n; i++) {
		unsigned char c = (unsigned char)s[i];
		if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' ||
		    c == '.' || c == '_' || c == '~')
			continue;
		buf_add(out, s + from, i - from);
		buf_addf(out, "%%%02x", c);
		from = i + 1;
	}
	buf_add(out, s + from, n - from);
}

static const struct tmpl_val nil_val = {.kind = TV_NIL};

struct exec {
	struct tree *t;
	const struct tmpl_val *v;
	int nv;
	struct buf *out;
};

/* The kind of dot in a range's body: rows is its row. */
#define TV_ROW ((int)TV_LIST + 1)

static size_t str_len(const struct tmpl_val *v)
{
	return v->n != 0 ? v->n : (v->s != NULL ? strlen(v->s) : 0);
}

/* The value of n's argument (dot: the value of the innermost {{with}}, or NULL at the
 * top). Nothing is executed: a name is looked up in the values. */
static const struct tmpl_val *arg_value(struct exec *x, const struct node *n, const struct tmpl_val *dot)
{
	if (n->a.dot) {
		if (dot == NULL)
			fail_at(x->t, n->line, "%.*s: dot is the page's values here, not a value", n->text, n->len);
		return dot;
	}
	if (dot != NULL && (int)dot->kind == TV_ROW) {
		for (int i = 0; i < dot->rows->n; i++) {
			const struct tmpl_val *f = &dot->rows->v[i];
			if (strlen(f->name) == n->a.len && memcmp(f->name, n->a.name, n->a.len) == 0)
				return f;
		}
		fail_at(x->t, n->line, "%.*s: the row has no such field", n->text, n->len);
		return NULL;
	}
	if (dot != NULL) {
		char what[64];
		int wl = snprintf(what, sizeof what, "field %.*s of a value", (int)(n->a.len > 32 ? 32 : n->a.len), n->a.name);
		fail_at(x->t, n->line, "%.*s", what, (size_t)wl);
		return NULL;
	}
	for (int i = 0; i < x->nv; i++)
		if (x->v[i].name != NULL && strlen(x->v[i].name) == n->a.len &&
		    memcmp(x->v[i].name, n->a.name, n->a.len) == 0)
			return &x->v[i];
	return &nil_val; /* a key not in Go's map: the zero value */
}

static bool truth(const struct tmpl_val *v)
{
	switch (v->kind) {
	case TV_STR: return str_len(v) > 0;
	case TV_BOOL: return v->b;
	case TV_INT: return v->i != 0;
	case TV_LIST: return v->nrows > 0;
	default: return false;
	}
}

/* "#c0392b": what html/template prints in a style attribute as it is. */
static bool is_color(const struct tmpl_val *v)
{
	if (v->kind != TV_STR || str_len(v) != 7 || v->s[0] != '#')
		return false;
	return strspn(v->s + 1, "0123456789abcdef") == 6;
}

static int exec_list(struct exec *x, int first, const struct tmpl_val *dot)
{
	for (int k = first; k >= 0; k = x->t->n[k].next) {
		const struct node *n = &x->t->n[k];
		if (n->type == N_TEXT) {
			buf_add(x->out, n->text, n->len);
			continue;
		}
		const struct tmpl_val *v = arg_value(x, n, dot);
		if (v == NULL)
			return -1;
		switch (n->type) {
		case N_PRINT:
			/* only in a range body */
			if (n->bad_ctx && (n->not_style || !is_color(v)))
				return fail_at(x->t, n->line, "%.*s in a context html/template escapes otherwise", n->text, n->len);
			switch (v->kind) {
			case TV_STR:
				if (n->url_query)
					url_escape(x->out, v->s != NULL ? v->s : "", str_len(v));
				else
					escape(x->out, v->s != NULL ? v->s : "", str_len(v));
				break;
			case TV_BOOL: buf_adds(x->out, v->b ? "true" : "false"); break;
			case TV_INT: buf_addf(x->out, "%lld", v->i); break;
			case TV_NIL: break;
			default: return fail_at(x->t, n->line, "%.*s: a list or a row cannot be printed", n->text, n->len);
			}
			break;
		case N_IF: {
			bool yes;
			if (n->cond == C_EQ) {
				if (v->kind != TV_STR)
					return fail_at(x->t, n->line, "%.*s: incompatible types for comparison", n->text, n->len);
				size_t sl = str_len(v);
				yes = sl == n->lit_len && memcmp(v->s, n->lit, sl) == 0;
			} else {
				yes = truth(v) != (n->cond == C_NOT);
			}
			if (exec_list(x, yes ? n->body : n->alt, dot) != 0)
				return -1;
			break;
		}
		case N_WITH:
			if (exec_list(x, truth(v) ? n->body : n->alt, truth(v) ? v : dot) != 0)
				return -1;
			break;
		case N_RANGE:
			if (v->kind != TV_NIL && v->kind != TV_LIST)
				return fail_at(x->t, n->line, "%.*s: range over a value that is not nil or a list", n->text, n->len);
			for (int i = 0; v->kind == TV_LIST && i < v->nrows; i++) {
				struct tmpl_val row = {.rows = &v->rows[i]};
				row.kind = TV_ROW;
				if (exec_list(x, n->body, &row) != 0)
					return -1;
			}
			if (!truth(v) && exec_list(x, n->alt, dot) != 0)
				return -1;
			break;
		case N_TEXT:
			break;
		}
	}
	return 0;
}

int tmpl_render(const char *src, size_t len, const struct tmpl_val *v, int nv, struct buf *out,
		char *err, size_t errlen)
{
	struct tree t;
	int first = build(&t, src, len, err, errlen);
	int rc = -1;
	if (!t.failed) {
		struct exec x = {&t, v, nv, out};
		rc = exec_list(&x, first, NULL);
	}
	free(t.n);
	return rc;
}

/* ---- the pages ---- */

const char *tmpl_file(enum tmpl_page p)
{
	static const char *const names[TMPL_PAGES] = {"login.html", "password.html", "console.html",
						      "port.html", "open.html"};
	return p >= 0 && p < TMPL_PAGES ? names[p] : "";
}

void tmpl_free(struct tmpl_set *set)
{
	for (int p = 0; p < TMPL_PAGES; p++) {
		free(set->src[p]);
		set->src[p] = NULL;
		set->len[p] = 0;
	}
}

int tmpl_load(struct tmpl_set *set, const char *dir, char *err, size_t errlen)
{
	memset(set, 0, sizeof *set);
	for (int p = 0; p < TMPL_PAGES; p++) {
		char path[4096], why[512] = "";
		safefile_join(path, sizeof path, dir, tmpl_file((enum tmpl_page)p));
		if (safefile_read(path, TMPL_MAX_FILE, &set->src[p], &set->len[p], why, sizeof why) != 0 ||
		    tmpl_check(set->src[p], set->len[p], why, sizeof why) != 0) {
			if (err != NULL && errlen > 0) {
				/* safefile's texts name the path already */
				if (strncmp(why, path, strlen(path)) == 0)
					snprintf(err, errlen, "%s", why);
				else
					snprintf(err, errlen, "%s: %s", path, why);
			}
			tmpl_free(set);
			return -1;
		}
	}
	char path[4096], why[512], *ver = NULL;
	size_t vlen = 0;
	safefile_join(path, sizeof path, dir, "assets-version");
	if (safefile_read(path, 128, &ver, &vlen, why, sizeof why) == 0) {
		while (vlen > 0 && (ver[vlen - 1] == '\n' || ver[vlen - 1] == '\r'))
			vlen--;
		bool ok = vlen > 0 && vlen < sizeof set->assets;
		for (size_t i = 0; ok && i < vlen; i++)
			ok = (ver[i] >= '0' && ver[i] <= '9') || (ver[i] >= 'a' && ver[i] <= 'f');
		if (ok) {
			memcpy(set->assets, ver, vlen);
			set->assets[vlen] = '\0';
		}
	}
	free(ver);
	return 0;
}
