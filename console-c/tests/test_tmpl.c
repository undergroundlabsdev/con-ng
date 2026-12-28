/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * tmpl: the shared page templates rendered as Go's html/template renders them (contracts
 * W §3; the plan's Task 4). The pages are the shared files themselves
 * (console/internal/web/templates, found from console-c/ as ../console/internal/web/
 * templates, or under $T_TEMPLATES); what Go made of them is in tests/fixtures/web
 * (tools/opengear/fixture-gen/web).
 */
#include "t.h"

#define TFIX_DIR "web"
#include "tfix.h"

#include <ctype.h>

#include "gojson.h"
#include "tmpl.h"

static const char *template_dir(void)
{
	const char *d = getenv("T_TEMPLATES");
	return d != NULL && *d != '\0' ? d : "../console/internal/web/templates";
}

static int hexval(int c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	return -1;
}

/* One case of cases.txt: NAME TEMPLATE KEY=KIND:VALUE... */
struct tcase {
	char name[64], tmpl[64];
	struct tmpl_val v[16];
	char keys[16][32];
	char *strs[16];
	int nv;
	struct tmpl_row rows[8];
	struct tmpl_val cells[8][4];
	char cell[8][4][2][128]; /* name, text */
};

static int parse_case(char *line, struct tcase *c)
{
	memset(c, 0, sizeof *c);
	char *save = NULL;
	char *w = strtok_r(line, " ", &save);
	if (w == NULL)
		return -1;
	snprintf(c->name, sizeof c->name, "%s", w);
	w = strtok_r(NULL, " ", &save);
	if (w == NULL)
		return -1;
	snprintf(c->tmpl, sizeof c->tmpl, "%s", w);
	while ((w = strtok_r(NULL, " ", &save)) != NULL && c->nv < 16) {
		char *eq = strchr(w, '=');
		if (eq == NULL || eq[1] == '\0' || eq[2] != ':')
			return -1;
		*eq = '\0';
		struct tmpl_val *v = &c->v[c->nv];
		snprintf(c->keys[c->nv], sizeof c->keys[0], "%s", w);
		v->name = c->keys[c->nv];
		const char *val = eq + 3;
		switch (eq[1]) {
		case 's': {
			size_t n = strcmp(val, "-") == 0 ? 0 : strlen(val) / 2;
			char *s = malloc(n + 1);
			for (size_t i = 0; i < n; i++)
				s[i] = (char)(hexval(val[2 * i]) << 4 | hexval(val[2 * i + 1]));
			s[n] = '\0';
			c->strs[c->nv] = s;
			v->kind = TV_STR;
			v->s = s;
			v->n = n;
			break;
		}
		case 'b':
			v->kind = TV_BOOL;
			v->b = strcmp(val, "true") == 0;
			break;
		case 'i':
			v->kind = TV_INT;
			v->i = atoll(val);
			break;
		case 'n':
			v->kind = TV_NIL;
			break;
		case 'l': { /* one list a case */
			v->kind = TV_LIST;
			v->rows = c->rows;
			char *rs = NULL;
			for (char *r = strtok_r((char *)val, ";", &rs); r != NULL; r = strtok_r(NULL, ";", &rs)) {
				int k = v->nrows++, i = 0;
				char *fs = NULL;
				for (char *f = strtok_r(r, ",", &fs); f != NULL && i < 4; f = strtok_r(NULL, ",", &fs), i++) {
					char *name = c->cell[k][i][0], *text = c->cell[k][i][1];
					char *hex = strchr(f, ':') + 1;
					snprintf(name, 128, "%.*s", (int)(hex - f - 1), f);
					for (size_t b = 0; hex[0] != '-' && hex[2 * b] != '\0' && b < 127; b++)
						text[b] = (char)(hexval(hex[2 * b]) << 4 | hexval(hex[2 * b + 1]));
					c->cells[k][i] = (struct tmpl_val){.name = name, .kind = TV_STR, .s = text};
				}
				c->rows[k] = (struct tmpl_row){c->cells[k], i};
			}
			break;
		}
		default:
			return -1;
		}
		c->nv++;
	}
	return 0;
}

static void free_case(struct tcase *c)
{
	for (int i = 0; i < c->nv; i++)
		free(c->strs[i]);
}

/* Every page Go rendered, rendered here: the same bytes. */
TEST(matches_go)
{
	size_t len;
	char *list = slurp(fixture("cases.txt"), &len);
	REQUIRE(list != NULL);
	int ncases = 0;
	char *save = NULL;
	for (char *line = strtok_r(list, "\n", &save); line != NULL;
	     line = strtok_r(NULL, "\n", &save)) {
		struct tcase c;
		REQUIRE(parse_case(line, &c) == 0);
		size_t slen, wlen;
		char *src = slurp(path_in(template_dir(), c.tmpl), &slen);
		char fname[96];
		snprintf(fname, sizeof fname, "%s.html", c.name);
		char *want = slurp(fixture(fname), &wlen);
		CHECK(src != NULL && want != NULL);
		if (src != NULL && want != NULL) {
			char err[256] = "";
			CHECK_INT(tmpl_check(src, slen, err, sizeof err), 0);
			CHECK_STR(err, "");
			struct buf out = {0};
			int rc = tmpl_render(src, slen, c.v, c.nv, &out, err, sizeof err);
			if (!CHECK_INT(rc, 0))
				fprintf(stderr, "%s: %s\n", c.name, err);
			if (out.len != wlen || memcmp(out.p, want, wlen) != 0) {
				size_t i = 0;
				while (i < out.len && i < wlen && out.p[i] == want[i])
					i++;
				fprintf(stderr, "%s: differs from Go's at byte %zu (got %zu bytes, want %zu)\n",
					c.name, i, out.len, wlen);
				t_failed = 1;
			}
			buf_free(&out);
		}
		free(src);
		free(want);
		free_case(&c);
		ncases++;
	}
	CHECK(ncases >= 20);
	free(list);
}

/* What one value becomes in text, in a quoted attribute and in <title>. */
static void check_escape(const char *val, size_t n, const char *want)
{
	static const char *const pages[] = {
		"<p>{{.V}}</p>",
		"<p title=\"{{.V}}\">",
		"<p data-x='{{.V}}'>",
		"<title>{{.V}}</title>",
		"<textarea>{{.V}}</textarea>",
		"<pre>{{with .V}}{{.}}{{end}}</pre>",
	};
	static const char *const pre[] = {"<p>", "<p title=\"", "<p data-x='", "<title>",
					  "<textarea>", "<pre>"};
	static const char *const post[] = {"</p>", "\">", "'>", "</title>", "</textarea>",
					   "</pre>"};
	for (size_t k = 0; k < sizeof pages / sizeof pages[0]; k++) {
		struct tmpl_val v = {.name = "V", .kind = TV_STR, .s = val, .n = n};
		struct buf out = {0};
		char err[256] = "";
		CHECK_INT(tmpl_render(pages[k], strlen(pages[k]), &v, 1, &out, err, sizeof err), 0);
		CHECK_STR(err, "");
		struct buf w = {0};
		buf_adds(&w, pre[k]);
		buf_adds(&w, want);
		buf_adds(&w, post[k]);
		CHECK_STR(buf_str(&out), buf_str(&w));
		buf_free(&out);
		buf_free(&w);
	}
}

TEST(escape_table)
{
	check_escape("&", 0, "&amp;");
	check_escape("<", 0, "&lt;");
	check_escape(">", 0, "&gt;");
	check_escape("\"", 0, "&#34;");
	check_escape("'", 0, "&#39;");
	check_escape("+", 0, "&#43;");
	check_escape("a\0b", 3, "a\xef\xbf\xbd" "b");
	/* kept as they are: the rest of ASCII, UTF-8, invalid UTF-8, controls */
	check_escape("x=1;y/z?#%`\\ \t\n", 0, "x=1;y/z?#%`\\ \t\n");
	check_escape("\xc2\xb7 \xe2\x80\xa6 \xf0\x9f\x91\x81", 0, "\xc2\xb7 \xe2\x80\xa6 \xf0\x9f\x91\x81");
	check_escape("\xff\xc3(\x80", 0, "\xff\xc3(\x80");
	check_escape("\x01\x1f\x7f", 0, "\x01\x1f\x7f");

	/* the other kinds, and truth */
	static const char page[] = "{{.I}} {{.B}} [{{.N}}] [{{.Missing}}] "
				   "{{if .I}}i{{end}}{{if .Z}}z{{else}}!z{{end}}"
				   "{{if not .B}}nb{{else}}b{{end}}{{if .N}}n{{end}}{{if .E}}e{{end}}"
				   "{{if eq .S \"admin\"}}admin{{end}}{{if eq .E \"\"}}empty{{end}}"
				   "{{with .E}}E{{else}}noE{{end}}{{range .N}}never{{else}}none{{end}}";
	struct tmpl_val v[] = {
		{.name = "I", .kind = TV_INT, .i = -42},
		{.name = "Z", .kind = TV_INT, .i = 0},
		{.name = "B", .kind = TV_BOOL, .b = true},
		{.name = "N", .kind = TV_NIL},
		{.name = "E", .kind = TV_STR, .s = ""},
		{.name = "S", .kind = TV_STR, .s = "admin"},
	};
	struct buf out = {0};
	char err[256] = "";
	CHECK_INT(tmpl_render(page, strlen(page), v, 6, &out, err, sizeof err), 0);
	CHECK_STR(err, "");
	CHECK_STR(buf_str(&out), "-42 true [] [] i!zbadminemptynoEnone");
	buf_free(&out);
}

static void check_refused(const char *src, const char *want_in_err)
{
	char err[256] = "";
	int rc = tmpl_check(src, strlen(src), err, sizeof err);
	if (!CHECK_INT(rc, -1) || !CHECK(strstr(err, want_in_err) != NULL))
		fprintf(stderr, "  template %s\n  err %s\n", src, err);
	/* rendering refuses it too, and says the same */
	struct buf out = {0};
	char err2[256] = "";
	CHECK_INT(tmpl_render(src, strlen(src), NULL, 0, &out, err2, sizeof err2), -1);
	CHECK_STR(err2, err);
	buf_free(&out);
}

static void check_render_refused(const char *src, const struct tmpl_val *v, int nv,
				 const char *want_in_err)
{
	char err[256] = "";
	CHECK_INT(tmpl_check(src, strlen(src), err, sizeof err), 0);
	struct buf out = {0};
	int rc = tmpl_render(src, strlen(src), v, nv, &out, err, sizeof err);
	if (!CHECK_INT(rc, -1) || !CHECK(strstr(err, want_in_err) != NULL))
		fprintf(stderr, "  template %s\n  err %s\n", src, err);
	buf_free(&out);
}

TEST(unknown_construct)
{
	check_refused("<p>{{.X.Y}}</p>", "line 1: {{.X.Y}} is not a construct the pages use");
	check_refused("<p>\n\n{{.X | html}}</p>", "line 3: {{.X | html}}");
	check_refused("{{$x := .X}}", "{{$x := .X}}");
	check_refused("{{template \"a\"}}", "{{template \"a\"}}");
	check_refused("{{define \"a\"}}x{{end}}", "{{define \"a\"}}");
	check_refused("{{block \"a\" .}}x{{end}}", "{{block");
	check_refused("{{- .X}}", "{{- .X}}");
	check_refused("{{.X -}}", "{{.X -}}");
	check_refused("{{/* a comment */}}", "{{/* a comment */}}");
	check_refused("{{printf \"%s\" .X}}", "{{printf");
	check_refused("{{X}}", "{{X}}");
	check_refused("{{if .X}}a{{else if .Y}}b{{end}}", "{{else if .Y}}");
	check_refused("{{if eq .X \"a\\\"b\"}}x{{end}}", "{{if eq .X \"a\\\"b\"}}");
	check_refused("{{if eq .X `a`}}x{{end}}", "{{if eq .X `a`}}");
	check_refused("{{if eq .X \"a\" \"b\"}}x{{end}}", "{{if eq .X \"a\" \"b\"}}");
	check_refused("{{if}}x{{end}}", "{{if}}");
	check_refused("{{if .X .Y}}x{{end}}", "{{if .X .Y}}");
	check_refused("{{if not}}x{{end}}", "{{if not}}");
	check_refused("{{with .X}}x{{else}}y{{else}}z{{end}}", "{{else}}");
	check_refused("{{}}", "{{}}");
	check_refused("a {{.X", "unclosed action");
	/* structure */
	check_refused("{{if .X}}never ended", "{{if .X}} has no {{end}}");
	check_refused("{{end}}", "line 1: {{end}} ends nothing");
	check_refused("x{{else}}y", "{{else}} outside");
	/* HTML that html/template would rewrite, or values where it escapes otherwise */
	check_refused("<!-- c --><p></p>", "HTML comment");
	check_refused("<script>var a = 1;</script>", "inside <script>");
	check_refused("<style>p{}</style>", "inside <style>");
	check_refused("<a href=\"{{.X}}\">", "{{.X}} in a context");
	check_refused("<a href=\"/x/{{.X}}\">", "in a context");
	check_refused("<a href=/x?{{.X}}>", "in a context");
	check_refused("<a href=\"/x?a=1&amp;b={{.X}}\">", "a character reference in a URL attribute");
	check_refused("<a href=\"/x{{if .X}}?{{end}}\">", "the branches of {{if .X}} end in different contexts");
	check_refused("<p style=\"color:{{.X}}\">", "in a context");
	check_refused("<p onclick=\"{{.X}}\">", "in a context");
	check_refused("<img data-src=\"{{.X}}\">", "in a context");
	check_refused("<img srcset=\"{{.X}}\">", "in a context");
	check_refused("<p title={{.X}}>", "in a context");
	check_refused("<p {{.X}}>", "in a context");
	check_refused("<script>{{.X}}</script>", "in a context");
	check_refused("<p title=\"{{if .X}}a\"{{end}}>", "the branches of {{if .X}} end in different contexts");
	check_refused("<p title=\"a", "ends inside a tag");

	/* fine: the plain attributes, the nudged join of an attribute added in a branch */
	char err[256] = "";
	static const char ok[] = "<input name=\"{{.X}}\" required{{if not .E}} autofocus{{end}}>"
				 "<span data-ws=\"/ws/port/{{.N}}\" srcdoc=\"{{.X}}\">"
				 "{{range .T}}<i style=\"background:{{.Color}}\"{{with .C}} title=\"{{.}}\"{{end}}>{{.Name}}</i>{{end}}"
				 "<script src=\"/a.js\" defer></script><title>{{.X}}</title>";
	CHECK_INT(tmpl_check(ok, strlen(ok), err, sizeof err), 0);
	CHECK_STR(err, "");

	/* what only rendering can tell */
	struct tmpl_val list = {.name = "T", .kind = TV_STR, .s = "x"};
	check_render_refused("{{range .T}}x{{end}}", &list, 1, "range over a value that is not nil or a list");
	/* a row's fields: a colour alone in a style attribute, nothing else there; no other field,
	 * no field of a value inside a with */
	struct tmpl_val cell[] = {{.name = "C", .kind = TV_STR, .s = "#c0392b"}, {.name = "D", .kind = TV_STR, .s = "#C0392B"}};
	struct tmpl_row row = {cell, 2};
	struct tmpl_val rows = {.name = "T", .kind = TV_LIST, .rows = &row, .nrows = 1};
	check_render_refused("{{range .T}}<i style=\"color:{{.D}}\">{{end}}", &rows, 1, "in a context");
	check_render_refused("{{range .T}}<i onclick=\"{{.C}}\">{{end}}", &rows, 1, "in a context");
	check_render_refused("{{range .T}}<i style={{.C}}>{{end}}", &rows, 1, "in a context");
	check_render_refused("{{range .T}}{{.E}}{{end}}", &rows, 1, "no such field");
	check_render_refused("{{range .T}}{{with .C}}{{.C}}{{end}}{{end}}", &rows, 1, "field C of a value");
	check_render_refused("{{range .T}}{{.}}{{end}}", &rows, 1, "cannot be printed");
	check_render_refused("{{.T}}", &rows, 1, "cannot be printed");
	struct tmpl_val num = {.name = "R", .kind = TV_INT, .i = 1};
	check_render_refused("{{if eq .R \"admin\"}}x{{end}}", &num, 1, "incompatible types for comparison");
	check_render_refused("{{if eq .Missing \"admin\"}}x{{end}}", NULL, 0, "incompatible types for comparison");
	struct tmpl_val s = {.name = "S", .kind = TV_STR, .s = "x"};
	check_render_refused("{{with .S}}{{.Y}}{{end}}", &s, 1, "field Y of a value");
	check_render_refused("<p>{{.}}</p>", NULL, 0, "dot");
}

/* A value in a quoted URL attribute's query or fragment: html/template's urlescaper (every
 * byte but the unreserved ones as %xx, lower case), before the attribute's own escaping,
 * which then has nothing to do. Elsewhere in the page the same value is escaped as text. */
TEST(url_query)
{
	static const char src[] = "<script src=\"/static/a.js?v={{.V}}\"></script>"
				  "<a href=\"/x#{{.V}}\" title=\"{{.V}}\">{{.N}}</a><img src=' /y?n={{.N}}&#39;'>";
	static const char hostile[] = "a<b>c\"d'e&f+g\0h \xc3\xa9-._~/?=%";
	struct tmpl_val v[] = {{.name = "V", .kind = TV_STR, .s = hostile, .n = sizeof hostile - 1},
			       {.name = "N", .kind = TV_INT, .i = 48}};
	char err[256] = "";
	struct buf out = {0};
	/* the reference after the value: refused */
	CHECK_INT(tmpl_check(src, strlen(src), err, sizeof err), -1);
	CHECK(strstr(err, "a character reference in a URL attribute") != NULL);
	static const char src2[] = "<script src=\"/static/a.js?v={{.V}}\"></script>"
				   "<a href=\"/x#{{.V}}\" title=\"{{.V}}\">{{.N}}</a><img src=' /y?n={{.N}}'>";
	CHECK_INT(tmpl_render(src2, strlen(src2), v, 2, &out, err, sizeof err), 0);
	CHECK_STR(err, "");
	CHECK_STR(out.p,
		  "<script src=\"/static/a.js?v=a%3cb%3ec%22d%27e%26f%2bg%00h%20%c3%a9-._~%2f%3f%3d%25\"></script>"
		  "<a href=\"/x#a%3cb%3ec%22d%27e%26f%2bg%00h%20%c3%a9-._~%2f%3f%3d%25\" "
		  "title=\"a&lt;b&gt;c&#34;d&#39;e&amp;f&#43;g\xef\xbf\xbdh \xc3\xa9-._~/?=%\">48</a><img src=' /y?n=48'>");
	buf_free(&out);
	/* an empty or missing value: nothing */
	static const char src3[] = "<link href=\"/static/app.css?v={{.V}}\">";
	CHECK_INT(tmpl_render(src3, strlen(src3), NULL, 0, &out, err, sizeof err), 0);
	CHECK_STR(out.p, "<link href=\"/static/app.css?v=\">");
	buf_free(&out);
}

/* The shared pages pass the check, and load. */
TEST(load_pages)
{
	struct tmpl_set set;
	char err[512] = "";
	CHECK_INT(tmpl_load(&set, template_dir(), err, sizeof err), 0);
	CHECK_STR(err, "");
	for (int p = 0; p < TMPL_PAGES; p++)
		CHECK(set.src[p] != NULL && set.len[p] > 100);
	CHECK_STR(set.assets, ""); /* the repository's templates have no assets-version */
	tmpl_free(&set);

	const char *d = t_tmpdir();
	REQUIRE(d != NULL);
	static const char *const names[] = {"login.html", "password.html", "console.html", "port.html", "open.html"};
	for (int p = 0; p < TMPL_PAGES; p++)
		put(path_in(d, names[p]), "<p>{{.X}}</p>\n", 14, 0644);
	put(path_in(d, "port.html"), "<p>\n{{.X|html}}</p>\n", 20, 0644);
	CHECK_INT(tmpl_load(&set, d, err, sizeof err), -1);
	char want[4400];
	snprintf(want, sizeof want, "%s/port.html: line 2: {{.X|html}} is not a construct the pages use", d);
	CHECK_STR(err, want);
	for (int p = 0; p < TMPL_PAGES; p++)
		CHECK(set.src[p] == NULL);
	unlink(path_in(d, "console.html"));
	CHECK_INT(tmpl_load(&set, d, err, sizeof err), -1);
	CHECK(strstr(err, "console.html") != NULL);

	/* the static files' version, as the image's build writes it; anything else is none */
	put(path_in(d, "console.html"), "<p>{{.X}}</p>\n", 14, 0644);
	put(path_in(d, "port.html"), "<p>{{.X}}</p>\n", 14, 0644);
	static const struct {
		const char *file, *want;
	} vers[] = {{"0123456789abcdef\n", "0123456789abcdef"}, {"0123456789abcdef", "0123456789abcdef"},
		    {"0123456789ABCDEF\n", ""}, {"01234567 89\n", ""}, {"\n", ""}, {"../x\n", ""},
		    {"0123456789012345678901234567890123456789012345678901234567890123\n",
		     "0123456789012345678901234567890123456789012345678901234567890123"},
		    {"01234567890123456789012345678901234567890123456789012345678901234\n", ""}};
	for (size_t i = 0; i < sizeof vers / sizeof vers[0]; i++) {
		put(path_in(d, "assets-version"), vers[i].file, strlen(vers[i].file), 0644);
		CHECK_INT(tmpl_load(&set, d, err, sizeof err), 0);
		CHECK_STR(set.assets, vers[i].want);
		tmpl_free(&set);
	}
	unlink(path_in(d, "assets-version"));
	CHECK_INT(tmpl_load(&set, d, err, sizeof err), 0);
	CHECK_STR(set.assets, "");
	tmpl_free(&set);
}
