/* SPDX-License-Identifier: GPL-2.0-only */
/* msgs: see msgs.h. */
#include "msgs.h"

#include <string.h>

static void q(struct buf *b, const char *key, const char *s)
{
	buf_adds(b, key);
	gj_quote(b, s, strlen(s));
}

static void q_some(struct buf *b, const char *key, const char *s)
{
	if (s != NULL && s[0] != '\0')
		q(b, key, s);
}

static void raw(struct buf *b, const char *key, struct js v)
{
	if (v.s == NULL)
		return;
	buf_adds(b, key);
	buf_add(b, v.s, v.n);
}

static void bytes(struct buf *b, const char *key, const struct buf *v)
{
	buf_adds(b, key);
	buf_adds(b, "\"");
	lnk_base64(b, (const unsigned char *)v->p, v->len);
	buf_adds(b, "\"");
}

static const char *yes(bool v)
{
	return v ? "true" : "false";
}

void msg_enrol(struct buf *b, const char *code, const char *name, const struct buf *csr)
{
	q(b, "{\"code\":", code);
	q(b, ",\"name\":", name);
	bytes(b, ",\"csr\":", csr);
	buf_adds(b, "}\n");
}

static void policy(struct buf *b, const struct mpolicy *p)
{
	static const char *const sorted[MPOLICY_KEYS] = {"admin", "ports", "restore", "shell", "updates"};
	buf_adds(b, ",\"policy\":{");
	for (int i = 0; i < MPOLICY_KEYS; i++)
		for (int k = 0; k < MPOLICY_KEYS; k++)
			if (strcmp(sorted[i], mpolicy_keys[k]) == 0)
				buf_addf(b, "%s\"%s\":\"%s\"", i > 0 ? "," : "", sorted[i], p->v[k]);
	buf_adds(b, "}");
}

static void can(struct buf *b, unsigned words)
{
	static const char *const word[] = {"restart", "usb", "update", "users"}; /* by CAN_'s bits */
	buf_adds(b, ",\"can\":[\"control\",\"port\",\"manage\",\"db\",\"events\"");
	for (size_t i = 0; i < sizeof word / sizeof word[0]; i++)
		if (words & 1u << i)
			q(b, ",", word[i]);
	buf_adds(b, "]");
}

void msg_hello(struct buf *b, const struct unit *u, const struct mpolicy *p, bool internet, const char *db_hash,
	       const char *tags_hash, unsigned words, const char *systems, const char *takes)
{
	q(b, "{\"id\":0,\"op\":\"hello\",\"hello\":{\"link\":1,\"unit\":{\"model\":", u->model);
	buf_addf(b, ",\"model_id\":0,\"ports\":%d,\"hardware_revision\":0,\"fpga\":\"\"", u->ports);
	q(b, ",\"version\":", u->version);
	q(b, ",\"bank\":0,\"boot_id\":", u->boot_id);
	q(b, ",\"name\":", u->name);
	buf_adds(b, "}");
	can(b, words);
	policy(b, p);
	if (internet)
		buf_adds(b, ",\"internet\":true");
	q_some(b, ",\"db_hash\":", db_hash);
	q_some(b, ",\"tags_hash\":", tags_hash);
	q_some(b, ",\"systems\":", systems);
	q_some(b, ",\"takes\":", takes);
	buf_adds(b, "}}");
}

static void state(struct buf *b, const struct link_state *l, const char *sep, const char *colon)
{
	char t[40];
	buf_addf(b, "\"mothership\"%s", colon);
	gj_quote(b, l->mothership, strlen(l->mothership));
	buf_addf(b, ",%s\"address\"%s", sep, colon);
	gj_quote(b, l->address, strlen(l->address));
	buf_addf(b, ",%s\"connected\"%s%s", sep, colon, yes(l->connected));
	buf_addf(b, ",%s\"since\"%s\"%s\"", sep, colon, lnk_time(l->since, t));
	buf_addf(b, ",%s\"error\"%s", sep, colon);
	gj_quote(b, l->error, strlen(l->error));
}

void msg_health(struct buf *b, const struct health *h, const struct link_state *links, int n)
{
	buf_addf(b, "{\"id\":0,\"op\":\"health\",\"health\":{\"uptime\":%lld,\"mem_available_kb\":%lld",
		 (long long)h->uptime, (long long)h->mem_kb);
	if (h->has_temp) {
		long v = h->milli_c < 0 ? -h->milli_c : h->milli_c;
		buf_addf(b, ",\"temp_c\":%s%ld", h->milli_c < 0 ? "-" : "", v / 1000);
		if (v % 1000 != 0) {
			char f[8];
			snprintf(f, sizeof f, "%03ld", v % 1000);
			for (size_t k = 2; f[k] == '0'; k--)
				f[k] = '\0';
			buf_addf(b, ".%s", f);
		}
	}
	buf_addf(b, ",\"card\":\"%s\",\"log_card\":\"%s\",\"bank\":0,\"links\":[", h->card, h->log_card);
	for (int i = 0; i < n; i++) {
		buf_adds(b, i > 0 ? ",{" : "{");
		state(b, &links[i], "", ":");
		buf_adds(b, "}");
	}
	buf_adds(b, "]}}");
}

void msg_policy(struct buf *b, const struct mpolicy *p, const char *systems)
{
	buf_adds(b, "{\"id\":0,\"op\":\"policy\"");
	policy(b, p);
	q_some(b, ",\"systems\":", systems);
	buf_adds(b, "}");
}

void msg_can(struct buf *b, unsigned words)
{
	buf_adds(b, "{\"id\":0,\"op\":\"can\"");
	can(b, words);
	buf_adds(b, "}");
}

void msg_update_state(struct buf *b, const char *update)
{
	buf_addf(b, "{\"id\":0,\"op\":\"update-state\",\"update\":%s}", update);
}

void msg_renew(struct buf *b, int id, const struct buf *csr)
{
	buf_addf(b, "{\"id\":%d,\"op\":\"renew\"", id);
	bytes(b, ",\"csr\":", csr);
	buf_adds(b, "}");
}

void msg_set_tags(struct buf *b, int id, const char *user, int port, const uint16_t *tags, int n)
{
	buf_addf(b, "{\"id\":%d,\"op\":\"set-port-tags\"", id);
	q(b, ",\"user\":", user);
	buf_addf(b, ",\"port\":%d", port);
	for (int i = 0; i < n; i++)
		buf_addf(b, "%s%u", i == 0 ? ",\"tags\":[" : ",", (unsigned)tags[i]);
	buf_adds(b, n > 0 ? "]}" : "}");
}

void msg_error(struct buf *b, int id, const char *op, const char *error)
{
	buf_addf(b, "{\"id\":%d", id);
	q(b, ",\"op\":", op);
	q(b, ",\"error\":", error);
	buf_adds(b, "}");
}

void msg_answer(struct buf *b, int id, const char *op, const struct msg_answer *a)
{
	buf_addf(b, "{\"id\":%d", id);
	q(b, ",\"op\":", op);
	raw(b, ",\"settings\":", a->settings);
	buf_adds(b, ",\"ok\":true");
	raw(b, ",\"ports\":", a->ports);
	raw(b, ",\"port_info\":", a->port);
	raw(b, ",\"found\":", a->found);
	raw(b, ",\"usb_known\":", a->usb_known);
	raw(b, ",\"update\":", a->update);
	buf_adds(b, "}");
}

void msg_request(struct buf *b, const struct msg_request *r)
{
	q(b, "{\"op\":", r->op);
	q(b, ",\"user\":", r->user != NULL ? r->user : "");
	q(b, ",\"level\":", r->level != NULL ? r->level : "");
	if (r->port != 0)
		buf_addf(b, ",\"port\":%d", r->port);
	if (r->id != 0)
		buf_addf(b, ",\"id\":%llu", (unsigned long long)r->id);
	if (r->seen != 0)
		buf_addf(b, ",\"seen\":%d", r->seen);
	raw(b, ",\"settings\":", r->settings);
	q_some(b, ",\"run\":", r->run);
	if (r->from != 0)
		buf_addf(b, ",\"from\":%llu", (unsigned long long)r->from);
	q_some(b, ",\"kind\":", r->kind);
	q_some(b, ",\"text\":", r->text);
	if (r->systems)
		buf_adds(b, ",\"systems\":true");
	if (r->usb_ok)
		buf_adds(b, ",\"usb_ok\":true");
	q_some(b, ",\"usb\":", r->usb);
	raw(b, ",\"update\":", r->update);
	buf_adds(b, "}");
}

void msg_status(struct buf *b, const struct status *s)
{
	char t[40];
	buf_addf(b, "{\n  \"configured\": %s", yes(s->configured));
	q(b, ",\n  \"name\": ", s->name);
	buf_addf(b, ",\n  \"internet\": %s", yes(s->internet));
	q_some(b, ",\n  \"mothership_id\": ", s->id);
	q(b, ",\n  \"ca_fingerprint\": ", s->fingerprint);
	buf_addf(b, ",\n  \"cert_expires\": \"%s\"", lnk_time(s->expires, t));
	buf_addf(b, ",\n  \"db_version\": %llu,\n  \"db_generation\": %llu", (unsigned long long)s->db_version,
		 (unsigned long long)s->db_generation);
	q_some(b, ",\n  \"db_hash\": ", s->db_hash);
	buf_addf(b, ",\n  \"tags_version\": %llu", (unsigned long long)s->tags_version);
	q_some(b, ",\n  \"tags_hash\": ", s->tags_hash);
	buf_adds(b, ",\n  \"links\": ");
	if (s->raw_links.s != NULL) {
		buf_add(b, s->raw_links.s, s->raw_links.n);
	} else {
		buf_adds(b, "[");
		for (int i = 0; i < s->nlinks; i++) {
			buf_adds(b, i > 0 ? ",\n    {\n      " : "\n    {\n      ");
			state(b, &s->links[i], "\n      ", ": ");
			buf_adds(b, "\n    }");
		}
		buf_adds(b, s->nlinks > 0 ? "\n  ]" : "]");
	}
	buf_adds(b, "\n}");
}

/* A time as lnk_time writes it, for people; false for none. */
static bool when(const char *t, char out[40])
{
	if (strlen(t) < 19 || strncmp(t, "0001-", 5) == 0)
		return false;
	snprintf(out, 40, "%.10s %.8s UTC", t, t + 11);
	return true;
}

/* A text that a terminal may get. */
static void plain(char *s)
{
	for (; *s != '\0'; s++)
		if ((unsigned char)*s < ' ' || *s == 0x7f)
			*s = '?';
}

static int link_text(void *arg, struct js el)
{
	static const char *const names[] = {"mothership", "address", "connected", "since", "error"};
	struct buf *b = arg;
	struct js v[5];
	char ms[300] = "", address[300] = "", since[64] = "", error[600] = "", t[40];
	bool up = false;
	if (js_object(el.s, el.n, names, v, 5) != 0)
		return 0;
	js_str(v[0], ms, sizeof ms);
	js_str(v[1], address, sizeof address);
	js_bool(v[2], &up);
	js_str(v[3], since, sizeof since);
	js_str(v[4], error, sizeof error);
	plain(ms);
	plain(address);
	plain(since);
	plain(error);
	buf_addf(b, "link to %s", ms);
	if (address[0] != '\0' && strcmp(address, ms) != 0)
		buf_addf(b, " (%s)", address);
	buf_adds(b, up ? ": up" : ": down");
	if (when(since, t))
		buf_addf(b, " since %s", t);
	if (!up && error[0] != '\0')
		buf_addf(b, ": %s", error);
	buf_adds(b, "\n");
	return 0;
}

void msg_status_text(struct buf *b, const struct status *s)
{
	char t[40], ends[40];
	if (!s->configured) {
		buf_adds(b, "not joined to a mothership\n");
		return;
	}
	buf_addf(b, "joined as %s%s\n", s->name, s->internet ? ", over the Internet" : "");
	size_t before = b->len;
	if (s->raw_links.s != NULL)
		js_elements(s->raw_links, link_text, b);
	if (b->len == before)
		buf_adds(b, "link: not running (con-uplink has not said anything yet)\n");
	if (s->id != NULL && s->id[0] != '\0')
		buf_addf(b, "mothership's ID: %s\n", s->id);
	buf_addf(b, "this unit's certificate ends: %s\n", when(lnk_time(s->expires, t), ends) ? ends : "unknown");
}
