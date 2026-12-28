/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * gjdecode: the nested kinds (struct, struct pointer, int, bool) against Go 1.27's
 * encoding/json, whose answers for these bodies were taken from a throwaway program decoding
 * into
 *
 *   type R struct { From string `json:"from"`; To string `json:"to"` }
 *   type I struct { Mode string `json:"mode"`; S *R `json:"srv"` }
 *   type C struct { Name string `json:"name"`; On bool `json:"on"`; N int `json:"n"`;
 *                   E I `json:"e"`; L []string `json:"l"` }
 *
 * with a Decoder (DisallowUnknownFields) and json.Unmarshal. The request layer's other texts
 * are pinned by test_web_admin.c (admin.txt) and the network and crypto routes' tests.
 */
#include "t.h"

#include "gjdecode.h"

struct c {
	struct gjd_str name, mode, from, to;
	struct gjd_bool on;
	struct gjd_int n;
	struct gjd_strs l;
	struct gjd_obj e, srv;
	struct gjd_field rf[2], ef[2], cf[5];
};

static void c_init(struct c *c)
{
	memset(c, 0, sizeof *c);
	c->rf[0] = (struct gjd_field){"from", GJD_STR, &c->from};
	c->rf[1] = (struct gjd_field){"to", GJD_STR, &c->to};
	c->srv = (struct gjd_obj){c->rf, 2, "main.R", false};
	c->ef[0] = (struct gjd_field){"mode", GJD_STR, &c->mode};
	c->ef[1] = (struct gjd_field){"srv", GJD_POBJ, &c->srv};
	c->e = (struct gjd_obj){c->ef, 2, "main.I", false};
	c->cf[0] = (struct gjd_field){"name", GJD_STR, &c->name};
	c->cf[1] = (struct gjd_field){"on", GJD_BOOL, &c->on};
	c->cf[2] = (struct gjd_field){"n", GJD_INT, &c->n};
	c->cf[3] = (struct gjd_field){"e", GJD_OBJ, &c->e};
	c->cf[4] = (struct gjd_field){"l", GJD_STRS, &c->l};
}

/* The request's answer: "" when taken, else "STATUS TEXT". */
static const char *req(struct c *c, const char *body)
{
	static char out[1200];
	char err[1100] = "";
	struct gj *doc = NULL;
	c_init(c);
	int st = gjd_request(body, strlen(body), 16384, c->cf, 5, "main.C", "C", &doc, err,
			     sizeof err);
	if (st == 0)
		out[0] = '\0';
	else
		snprintf(out, sizeof out, "%d %s", st, err);
	gjd_free(c->cf, 5); /* a list made before the error too */
	gj_free(doc);
	return out;
}

TEST(nested_type_errors)
{
	struct c c;
	CHECK_STR(req(&c, "{\"e\":{\"mode\":5}}"),
		  "400 not a request this takes: json: cannot unmarshal number into Go struct field C.e.mode of type string");
	CHECK_STR(req(&c, "{\"E\":{\"MODE\":5}}"),
		  "400 not a request this takes: json: cannot unmarshal number into Go struct field C.E.MODE of type string");
	CHECK_STR(req(&c, "{\"e\":{\"srv\":{\"from\":1}}}"),
		  "400 not a request this takes: json: cannot unmarshal number into Go struct field C.e.srv.from of type string");
	CHECK_STR(req(&c, "{\"e\":{\"srv\":\"x\"}}"),
		  "400 not a request this takes: json: cannot unmarshal string into Go struct field C.e.srv of type main.R");
	CHECK_STR(req(&c, "{\"e\":\"x\"}"),
		  "400 not a request this takes: json: cannot unmarshal string into Go struct field C.e of type main.I");
	CHECK_STR(req(&c, "{\"n\":2.5}"),
		  "400 not a request this takes: json: cannot unmarshal number 2.5 into Go struct field C.n of type int");
	CHECK_STR(req(&c, "{\"n\":3000000000}"),
		  "400 not a request this takes: json: cannot unmarshal number 3000000000 into Go struct field C.n of type int");
	CHECK_STR(req(&c, "{\"n\":\"x\"}"),
		  "400 not a request this takes: json: cannot unmarshal string into Go struct field C.n of type int");
	CHECK_STR(req(&c, "{\"on\":1}"),
		  "400 not a request this takes: json: cannot unmarshal number into Go struct field C.on of type bool");
	CHECK_STR(req(&c, "{\"l\":[1]}"),
		  "400 not a request this takes: json: cannot unmarshal number into C.l.0 of type string");
	CHECK_STR(req(&c, "[1]"),
		  "400 not a request this takes: json: cannot unmarshal array into Go value of type main.C");
}

TEST(nested_unknown_fields)
{
	struct c c;
	CHECK_STR(req(&c, "{\"e\":{\"x\":1}}"), "400 not a request this takes: json: unknown field \"x\"");
	CHECK_STR(req(&c, "{\"e\":{\"srv\":{\"x\":1}}}"),
		  "400 not a request this takes: json: unknown field \"x\"");
	/* json.Unmarshal (a file) ignores them */
	char err[512] = "";
	struct gj *doc = NULL;
	c_init(&c);
	const char *f = "{\"e\":{\"x\":1,\"srv\":{\"y\":2,\"to\":\"b\"}},\"z\":[]}";
	CHECK_INT(gjd_unmarshal(f, strlen(f), c.cf, 5, "main.C", "C", &doc, err, sizeof err), 0);
	CHECK(c.srv.set && c.to.set && strcmp(c.to.s, "b") == 0);
	gj_free(doc);
	gjd_free(c.cf, 5);
	c_init(&c);
	f = "{\"n\":2.5}";
	CHECK_INT(gjd_unmarshal(f, strlen(f), c.cf, 5, "main.C", "C", &doc, err, sizeof err), -1);
	CHECK_STR(err, "json: cannot unmarshal number 2.5 into Go struct field C.n of type int");
	gj_free(doc);
}

TEST(pointer_and_duplicates)
{
	struct c c;
	/* a struct pointer filled again by a second member; null makes it nil, then a new one */
	CHECK_STR(req(&c, "{\"e\":{\"srv\":{\"from\":\"a\"}},\"e\":{\"srv\":{\"to\":\"b\"}}}"), "");
	struct gj *doc = NULL;
	char err[1100];
	const char *b = "{\"e\":{\"srv\":{\"from\":\"a\"}},\"e\":{\"srv\":{\"to\":\"b\"}}}";
	c_init(&c);
	REQUIRE(gjd_request(b, strlen(b), 16384, c.cf, 5, "main.C", "C", &doc, err, sizeof err) == 0);
	CHECK(c.srv.set && strcmp(c.from.s, "a") == 0 && strcmp(c.to.s, "b") == 0);
	gj_free(doc);
	b = "{\"e\":{\"srv\":{\"from\":\"a\"}},\"e\":{\"srv\":null},\"e\":{\"srv\":{\"to\":\"b\"}}}";
	c_init(&c);
	REQUIRE(gjd_request(b, strlen(b), 16384, c.cf, 5, "main.C", "C", &doc, err, sizeof err) == 0);
	CHECK(c.srv.set && !c.from.set && strcmp(c.from.s, "") == 0 && strcmp(c.to.s, "b") == 0);
	gj_free(doc);
	/* a struct value: null leaves it; so do null bool and int */
	b = "{\"e\":{\"mode\":\"m\"},\"e\":null,\"e\":{},\"on\":true,\"on\":null,\"n\":7,\"n\":null}";
	c_init(&c);
	REQUIRE(gjd_request(b, strlen(b), 16384, c.cf, 5, "main.C", "C", &doc, err, sizeof err) == 0);
	CHECK(c.e.set && strcmp(c.mode.s, "m") == 0 && !c.srv.set);
	CHECK(c.on.set && c.on.v);
	CHECK(c.n.set && c.n.v == 7);
	gj_free(doc);
	/* a list is freed by gjd_free */
	b = "{\"l\":[\"x\",\"y\"]}";
	c_init(&c);
	REQUIRE(gjd_request(b, strlen(b), 16384, c.cf, 5, "main.C", "C", &doc, err, sizeof err) == 0);
	CHECK(c.l.set && c.l.n == 2 && strcmp(c.l.v[1], "y") == 0);
	gjd_free(c.cf, 5);
	CHECK(!c.l.set && c.l.v == NULL);
	gj_free(doc);
}

TEST(limit)
{
	struct c c;
	CHECK_STR(req(&c, "{}"), "");
	char err[64];
	struct gj *doc = NULL;
	c_init(&c);
	CHECK_INT(gjd_request("{}  ", 4, 3, c.cf, 5, "main.C", "C", &doc, err, sizeof err), 413);
	CHECK_STR(err, "too large");
	gj_free(doc);
}
