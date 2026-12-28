/* SPDX-License-Identifier: GPL-2.0-only */
/* ldapfilter: see ldapfilter.h. */
#include "ldapfilter.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

#define AND 0xa0
#define OR 0xa1
#define NOT 0xa2
#define EQUAL 0xa3
#define GREATER 0xa5
#define LESS 0xa6
#define PRESENT 0x87
#define ABOUT 0xa8
#define EXT 0xa9

/* s[at] is the next byte; the text's own NUL ends it (nothing in it is '\0' otherwise). */
struct parser {
	struct ldap_filter *f;
	const char *s;
	int at;
	char *err;
};

__attribute__((format(printf, 2, 3))) static int no(struct parser *p, const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(p->err, LDAP_ERR_MAX, fmt, ap);
	va_end(ap);
	return -1;
}

static bool field_char(char c)
{
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' ||
	       c == '.' || c == ';';
}

static int field_end(const char *s, int at)
{
	while (field_char(s[at]))
		at++;
	return at;
}

bool ldapfield_ok(const char *s, size_t n)
{
	for (size_t i = 0; i < n; i++)
		if (!field_char(s[i]) || s[i] == ';')
			return false;
	return n > 0 && n <= LDAPFIELD_MAX;
}

static int hex_digit(char c)
{
	return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10
	     : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
}

/* One comparison, up to its closing bracket. */
static int item(struct parser *p, struct ldapfilter_node *n, bool ands)
{
	const char *s = p->s;
	if (++p->f->terms > LDAPFILTER_TERMS)
		return no(p, "more than %d comparisons", LDAPFILTER_TERMS);
	int start = p->at, at = field_end(s, start);
	n->name = (short)start;
	n->name_len = (short)(at - start);
	if (s[at] == ':') {
		n->tag = EXT;
		if (strncasecmp(s + at, ":dn:", 4) == 0) {
			n->dn = true;
			at += 3;
		}
		if (strncmp(s + at, ":=", 2) != 0) {
			n->rule = (short)(at + 1);
			at = field_end(s, at + 1);
			n->rule_len = (short)(at - n->rule);
		}
		if (n->name_len == 0 && n->rule_len == 0)
			return no(p, "a field's name was expected at %d", start + 1);
		if (strncmp(s + at, ":=", 2) != 0)
			return no(p, "an =, >=, <=, ~= or := was expected at %d", at + 1);
		at += 2;
	} else if (n->name_len == 0) {
		return no(p, "a field's name was expected at %d", start + 1);
	} else if (s[at] == '=') {
		n->tag = EQUAL;
		at++;
	} else if (s[at] != '\0' && strchr("><~", s[at]) != NULL && s[at + 1] == '=') {
		n->tag = s[at] == '>' ? GREATER : s[at] == '<' ? LESS : ABOUT;
		at += 2;
	} else {
		return no(p, "an =, >=, <=, ~= or := was expected at %d", at + 1);
	}

	/* the value into text at its own place: it only gets shorter */
	start = at;
	char *to = p->f->text + start;
	n->value = (short)start;
	bool stars = false;
	for (; s[at] != '\0' && s[at] != ')'; at++) {
		const char c = s[at];
		if (c == '(')
			return no(p, "a ( in a value is written \\28, at %d", at + 1);
		if ((unsigned char)c < 0x20 || c == 0x7f)
			return no(p, "a control character, at %d", at + 1);
		if (c == '*') {
			stars = true;
		} else if (c == '\\') {
			int hi = hex_digit(s[at + 1]), lo = hi < 0 ? -1 : hex_digit(s[at + 2]);
			if (lo < 0)
				return no(p, "a \\ needs two hexadecimal digits after it, at %d", at + 1);
			*to++ = (char)(hi << 4 | lo);
			at += 2;
		} else {
			*to++ = c;
		}
	}
	p->at = at;
	n->value_len = (short)(to - (p->f->text + start));
	const char *raw = s + start;
	const size_t len = (size_t)(at - start), ulen = sizeof LDAPFILTER_USER - 1;
	if (len == 1 && raw[0] == '*' && n->tag == EQUAL) {
		n->tag = PRESENT;
		return 0;
	}
	if (stars)
		return no(p, "no * inside a value (substrings); a * that is meant is written \\2a");
	if (memmem(raw, len, LDAPFILTER_USER, ulen) == NULL)
		return 0;
	if (len != ulen || n->tag != EQUAL)
		return no(p, "{user} must be the whole value of an =, as in (uid={user})");
	if (!ldapfield_ok(s + n->name, (size_t)n->name_len))
		return no(p, "the field beside {user} must be a name alone, without an option");
	if (!ands)
		return no(p, "above {user} only & may stand, no | and no !");
	if (p->f->field[0] != '\0')
		return no(p, "{user} must be in it once, as in (uid={user})");
	memcpy(p->f->field, s + n->name, (size_t)n->name_len);
	p->f->field[n->name_len] = '\0';
	n->user = true;
	return 0;
}

/* The filter that starts here; at most LDAPFILTER_LEVELS deep. */
static int parse(struct parser *p, int level, bool ands)
{
	if (p->s[p->at] != '(')
		return no(p, "a ( was expected at %d", p->at + 1);
	if (level > LDAPFILTER_LEVELS)
		return no(p, "more than %d levels of brackets", LDAPFILTER_LEVELS);
	/* Never more than NODES: a list or a "not" without a comparison in it does not end well,
	 * and only what is still open can be without one. */
	if (p->f->n == LDAPFILTER_NODES)
		return no(p, "more than %d comparisons", LDAPFILTER_TERMS);
	struct ldapfilter_node *n = &p->f->node[p->f->n++];
	memset(n, 0, sizeof *n);
	const char c = p->s[++p->at];
	if (c == '&' || c == '|' || c == '!') {
		n->tag = c == '&' ? AND : c == '|' ? OR : NOT;
		p->at++;
		do {
			if (parse(p, level + 1, ands && c == '&') != 0)
				return -1;
		} while (c != '!' && p->s[p->at] == '(');
	} else if (item(p, n, ands) != 0) {
		return -1;
	}
	n->end = (short)p->f->n;
	if (p->s[p->at] != ')')
		return no(p, "a ) is missing at %d", p->at + 1);
	p->at++;
	return 0;
}

int ldapfilter_parse(struct ldap_filter *f, const char *s, char err[LDAP_ERR_MAX])
{
	struct parser p = {f, s, 0, err};
	f->n = f->terms = 0;
	f->field[0] = '\0';
	size_t len = strlen(s);
	if (len > LDAPFILTER_MAX)
		return no(&p, "longer than %d bytes", LDAPFILTER_MAX);
	memcpy(f->text, s, len + 1);
	if (parse(&p, 1, true) != 0)
		return -1;
	if (s[p.at] != '\0')
		return no(&p, "nothing may follow the last ), at %d", p.at + 1);
	if (f->field[0] == '\0')
		return no(&p, "{user} must be in it once, as in (uid={user})");
	return 0;
}

static void put(struct ber_out *o, const struct ldap_filter *f, int i, struct bytes name)
{
	const struct ldapfilter_node *n = &f->node[i];
	const char *t = f->text;
	if (n->tag == PRESENT) {
		ber_put(o, PRESENT, t + n->name, (size_t)n->name_len);
		return;
	}
	size_t at = ber_open(o, n->tag);
	switch (n->tag) {
	case AND:
	case OR:
	case NOT:
		for (int k = i + 1; k < n->end; k = f->node[k].end)
			put(o, f, k, name);
		break;
	case EXT:
		if (n->rule_len > 0)
			ber_put(o, 0x81, t + n->rule, (size_t)n->rule_len);
		if (n->name_len > 0)
			ber_put(o, 0x82, t + n->name, (size_t)n->name_len);
		ber_put(o, 0x83, t + n->value, (size_t)n->value_len);
		if (n->dn)
			ber_put(o, 0x84, "\xff", 1);
		break;
	default:
		ber_put(o, 4, t + n->name, (size_t)n->name_len);
		if (n->user)
			ber_put(o, 4, name.p, name.n);
		else
			ber_put(o, 4, t + n->value, (size_t)n->value_len);
	}
	ber_close(o, at);
}

void ldapfilter_put(struct ber_out *o, const struct ldap_filter *f, const struct bytes *names, int n)
{
	if (n == 1) {
		put(o, f, 0, names[0]);
		return;
	}
	size_t at = ber_open(o, OR);
	for (int i = 0; i < n; i++)
		put(o, f, 0, names[i]);
	ber_close(o, at);
}
