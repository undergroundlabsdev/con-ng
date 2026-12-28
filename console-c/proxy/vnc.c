/* SPDX-License-Identifier: GPL-2.0-only */
#include "vnc.h"
#include "des.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

static const struct {
	const char *name;
	uint32_t type; /* VeNCrypt's number, or the plain one */
	bool cert, anon;
} SECS[SEC_N] = {
	[SEC_X509_PLAIN] = { "x509-plain", 262, true, false },
	[SEC_X509_VNC] = { "x509-vnc", 261, true, false },
	[SEC_TLS_VNC] = { "tls-vnc", 258, false, true },
	[SEC_VNC] = { "vnc", 2, false, false },
	[SEC_TLS_PLAIN] = { "tls-plain", 259, false, true },
	[SEC_X509_NONE] = { "x509-none", 260, true, false },
	[SEC_TLS_NONE] = { "tls-none", 257, false, true },
	[SEC_NONE] = { "none", 1, false, false },
};

#define T_VENCRYPT 19

/* What the device sends next, and so what is waited for. */
enum { D_VERSION, D_TYPES, D_TYPE33, D_CHALLENGE, D_RESULT, D_REASON, D_VE_VERSION, D_VE_OK, D_VE_TYPES, D_VE_ACK, D_TLS, D_OPEN, D_OVER };
/* And the browser. */
enum { B_VERSION, B_TYPE, B_INIT, B_MESSAGE };

const char *vnc_sec_name(enum vnc_sec s)
{
	return SECS[s].name;
}

int vnc_sec_of(const char *name)
{
	for (int i = 0; i < SEC_N; i++)
		if (strcmp(SECS[i].name, name) == 0)
			return i;
	return -1;
}

bool vnc_sec_cert(enum vnc_sec s)
{
	return SECS[s].cert;
}

bool vnc_sec_anon(enum vnc_sec s)
{
	return SECS[s].anon;
}

static uint32_t get32(const uint8_t *p)
{
	return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

static unsigned get16(const uint8_t *p)
{
	return (unsigned)p[0] << 8 | p[1];
}

static void put32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v >> 24);
	p[1] = (uint8_t)(v >> 16);
	p[2] = (uint8_t)(v >> 8);
	p[3] = (uint8_t)v;
}

__attribute__((format(printf, 3, 4))) static enum vnc_event fail(struct vnc *v, const char *code, const char *fmt, ...)
{
	char text[sizeof v->text]; /* fmt's words may be v->text itself */
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(text, sizeof text, fmt, ap);
	va_end(ap);
	memcpy(v->text, text, sizeof text);
	v->code = code;
	v->state = D_OVER;
	v->to_dev.n = v->to_brw.n = 0; /* nothing half made goes out */
	if (v->login)
		login_wipe(v->login);
	return v->at = VNC_FAILED;
}

static bool put(struct vnc *v, struct vnc_out *o, const void *p, size_t n)
{
	if (n > sizeof o->b - o->n) {
		fail(v, "device", "con-ng could not send all of it");
		return false;
	}
	memcpy(o->b + o->n, p, n);
	o->n += n;
	return true;
}

static enum vnc_event ended(struct vnc *v)
{
	return v->at = v->state == D_OVER && v->at == VNC_FAILED ? VNC_FAILED : VNC_GO_ON;
}

/* A device's words, printable and clipped, after ours. */
static void clean(char *out, size_t max, const uint8_t *p, size_t n)
{
	size_t k = 0;
	for (size_t i = 0; i < n && k + 1 < max; i++)
		out[k++] = p[i] >= 0x20 && p[i] < 0x7f ? (char)p[i] : '?';
	out[k] = 0;
}

static void begin(struct vnc *v, struct login *login)
{
	memset(v, 0, sizeof *v);
	v->login = login;
	v->state = D_VERSION;
}

void vnc_start(struct vnc *v, enum vnc_sec sec, enum access access, bool view_only, struct login *login)
{
	begin(v, login);
	v->sec = sec;
	v->access = access;
	v->view = view_only || access == ACCESS_WATCH;
}

void vnc_start_look(struct vnc *v)
{
	begin(v, NULL);
	v->look = true;
}

/* --- the device's side: the login --- */

static const char *type_name(uint32_t t, bool sub)
{
	if (sub)
		return t == 256 ? "user and password without encryption" : t == 263 || t == 264 ? "SASL inside TLS" : NULL;
	switch (t) {
	case 5: case 13: return "RealVNC's RSA/AES login (RA2)";
	case 6: return "RealVNC's RSA/AES login without encryption (RA2ne)";
	case 16: return "Tight";
	case 17: return "Ultra";
	case 18: return "TLS (Vino's older form)";
	case 20: return "SASL";
	case 21: return "MD5";
	case 22: return "xvp";
	case 30: return "Apple's login";
	case 113: return "UltraVNC's Windows login";
	case 129: return "RealVNC's RSA/AES login with 256 bits";
	case 130: return "RealVNC's RSA/AES login with 256 bits, without encryption";
	}
	return NULL;
}

static void other(struct vnc *v, uint32_t t, bool sub)
{
	char num[24];
	const char *name = type_name(t, sub);
	if (!name) {
		snprintf(num, sizeof num, "type %u", (unsigned)t);
		name = num;
	}
	size_t n = strlen(v->others);
	if (n + strlen(name) + 3 < sizeof v->others)
		snprintf(v->others + n, sizeof v->others - n, "%s%s", n ? ", " : "", name);
}

static int sec_of_type(uint32_t t, bool sub)
{
	for (int i = 0; i < SEC_N; i++)
		if (SECS[i].type == t && (t > 256) == sub)
			return i;
	return -1;
}

static enum vnc_event looked(struct vnc *v)
{
	v->state = D_OVER;
	return v->at = VNC_LOOKED;
}

/* Logged in: the browser is told of a server without a login. */
static enum vnc_event opened(struct vnc *v)
{
	put(v, &v->to_brw, "RFB 003.008\n", 12);
	v->state = D_OPEN;
	return v->at = VNC_OPEN;
}

static enum vnc_event no_way(struct vnc *v)
{
	return fail(v, "weaker", "This device now offers a weaker login. An administrator has to look at it.");
}

/* The way is chosen and both sides know it, TLS is up if it has any: now the login. */
static enum vnc_event log_in(struct vnc *v)
{
	switch (v->sec) {
	case SEC_X509_VNC: case SEC_TLS_VNC: case SEC_VNC:
		v->state = D_CHALLENGE;
		return v->at = VNC_GO_ON;
	case SEC_X509_PLAIN: case SEC_TLS_PLAIN: {
		struct login *l = v->login;
		uint8_t n[8];
		if (l->userlen > 1000 || l->passwordlen > 1000)
			return fail(v, "login", "The user name or the password is too long for this device.");
		put32(n, (uint32_t)l->userlen);
		put32(n + 4, (uint32_t)l->passwordlen);
		put(v, &v->to_dev, n, 8);
		put(v, &v->to_dev, l->user, l->userlen);
		put(v, &v->to_dev, l->password, l->passwordlen);
		break;
	}
	default:
		break;
	}
	login_wipe(v->login);
	/* Without a login there is a result since 3.8 only. */
	if (v->sec == SEC_NONE && v->minor < 8)
		return opened(v);
	v->state = D_RESULT;
	return ended(v);
}

static enum vnc_event types(struct vnc *v, const uint8_t *p, size_t n)
{
	bool vencrypt = false, there = false;
	for (size_t i = 0; i < n; i++) {
		int s = sec_of_type(p[i], false);
		vencrypt |= p[i] == T_VENCRYPT;
		if (s >= 0) {
			v->offers |= 1u << s;
			there |= !v->look && (enum vnc_sec)s == v->sec;
		} else if (p[i] != T_VENCRYPT) {
			other(v, p[i], false);
		}
	}
	bool tls = v->look || SECS[v->sec].cert || SECS[v->sec].anon;
	if (vencrypt && tls) {
		put(v, &v->to_dev, &(uint8_t){ T_VENCRYPT }, 1);
		v->state = D_VE_VERSION;
		return ended(v);
	}
	if (v->look)
		return looked(v);
	if (!there)
		return no_way(v);
	put(v, &v->to_dev, &(uint8_t){ (uint8_t)SECS[v->sec].type }, 1);
	return log_in(v);
}

static enum vnc_event ve_types(struct vnc *v, const uint8_t *p, size_t n)
{
	int first = -1;
	bool there = false;
	for (size_t i = 0; i < n; i++) {
		uint32_t t = get32(p + 4 * i);
		int s = sec_of_type(t, true);
		if (s < 0) {
			other(v, t, true);
			continue;
		}
		v->offers |= 1u << s;
		there |= !v->look && (enum vnc_sec)s == v->sec;
		if (SECS[s].cert && (first < 0 || s < first))
			first = s;
	}
	if (v->look) { /* the certificate is seen in TLS's own start; without one there is nothing more to see */
		if (first < 0)
			return looked(v);
		v->sec = (enum vnc_sec)first;
	} else if (!there) {
		return no_way(v);
	}
	uint8_t t[4];
	put32(t, SECS[v->sec].type);
	put(v, &v->to_dev, t, 4);
	v->state = D_VE_ACK;
	return ended(v);
}

/* How many bytes the state needs, given those that are there. 0: more than could be right. */
static size_t need(const struct vnc *v)
{
	switch (v->state) {
	case D_VERSION: return 12;
	case D_TYPES: return v->have ? 1 + (v->in[0] ? v->in[0] : 4u) : 1;
	case D_TYPE33: return v->have >= 4 && get32(v->in) == 0 ? 8 : 4;
	case D_CHALLENGE: return 16;
	case D_RESULT: return v->have >= 4 && get32(v->in) != 0 && v->minor >= 8 ? 8 : 4;
	case D_REASON: return v->reason;
	case D_VE_VERSION: return 2;
	case D_VE_OK: case D_VE_ACK: return 1;
	case D_VE_TYPES: return v->have ? 1 + 4u * v->in[0] : 1;
	}
	return 0;
}

/* The device says why it does not go on: n bytes of it are taken, the rest is not waited for. */
static enum vnc_event reason(struct vnc *v, uint32_t len)
{
	v->reason = len < 200 ? len : 200;
	v->state = D_REASON;
	return v->reason ? VNC_GO_ON : fail(v, v->code, "%s", v->text);
}

static enum vnc_event step(struct vnc *v)
{
	const uint8_t *p = v->in;
	char said[204];
	switch (v->state) {
	case D_VERSION: {
		if (memcmp(p, "RFB ", 4) != 0 || p[7] != '.' || p[11] != '\n')
			return fail(v, "device", "This is not a VNC server.");
		int major = 0, minor = 0;
		for (int i = 0; i < 3; i++) {
			if (p[4 + i] < '0' || p[4 + i] > '9' || p[8 + i] < '0' || p[8 + i] > '9')
				return fail(v, "device", "This is not a VNC server.");
			major = major * 10 + p[4 + i] - '0';
			minor = minor * 10 + p[8 + i] - '0';
		}
		if (major < 3)
			return fail(v, "device", "This VNC server's version, %d.%d, is too old.", major, minor);
		v->minor = major > 3 || minor >= 8 ? 8 : minor == 7 ? 7 : 3;
		char mine[13];
		snprintf(mine, sizeof mine, "RFB 003.00%d\n", v->minor);
		put(v, &v->to_dev, mine, 12);
		v->state = v->minor == 3 ? D_TYPE33 : D_TYPES;
		return ended(v);
	}
	case D_TYPES:
		if (p[0])
			return types(v, p + 1, p[0]);
		v->code = "device";
		snprintf(v->text, sizeof v->text, "This VNC server refuses the connection.");
		return reason(v, get32(p + 1));
	case D_TYPE33: {
		uint32_t t = get32(p);
		if (t == 0) {
			v->code = "device";
			snprintf(v->text, sizeof v->text, "This VNC server refuses the connection.");
			return reason(v, get32(p + 4));
		}
		int s = sec_of_type(t, false);
		if (s >= 0)
			v->offers |= 1u << s;
		else
			other(v, t, false);
		if (v->look)
			return looked(v);
		return s == (int)v->sec ? log_in(v) : no_way(v); /* the device has chosen: nothing is answered */
	}
	case D_VE_VERSION:
		if (p[0] == 0 && p[1] < 2)
			return fail(v, "device", "This VNC server's TLS (VeNCrypt %d.%d) is too old.", p[0], p[1]);
		put(v, &v->to_dev, (uint8_t[]){ 0, 2 }, 2);
		v->state = D_VE_OK;
		return ended(v);
	case D_VE_OK:
		if (p[0] != 0)
			return fail(v, "device", "This VNC server does not take con-ng's TLS (VeNCrypt 0.2).");
		v->state = D_VE_TYPES;
		return VNC_GO_ON;
	case D_VE_TYPES:
		return ve_types(v, p + 1, p[0]);
	case D_VE_ACK:
		if (p[0] != 1)
			return fail(v, "device", "This VNC server does not start TLS.");
		v->state = D_TLS;
		return v->at = VNC_TLS;
	case D_CHALLENGE: {
		uint8_t answer[16];
		vnc_answer(v->login->password, v->login->passwordlen, p, answer);
		put(v, &v->to_dev, answer, 16);
		login_wipe(v->login);
		v->state = D_RESULT;
		return ended(v);
	}
	case D_RESULT: {
		uint32_t r = get32(p);
		if (r == 0)
			return opened(v);
		v->code = "login";
		snprintf(v->text, sizeof v->text, r == 2 ? "The device refuses the login: too many tries." : "The device refused the login.");
		return v->minor >= 8 ? reason(v, get32(p + 4)) : fail(v, v->code, "%s", v->text);
	}
	case D_REASON: {
		clean(said, sizeof said, p, v->reason);
		return fail(v, v->code, "%.50s The device says: %s", v->text, said);
	}
	}
	return v->at;
}

enum vnc_event vnc_device(struct vnc *v, const uint8_t *p, size_t n)
{
	while (n) {
		if (v->state == D_OVER)
			return v->at;
		if (v->state == D_OPEN) /* nothing comes before the browser's start (vnc_screen) */
			return fail(v, "device", "This device sends something that con-ng does not know.");
		if (v->state == D_TLS) /* in the clear, where TLS begins: somebody on the path */
			return fail(v, "device", "This device sent something before its TLS.");
		size_t want = need(v);
		while (n && v->have < want) {
			v->in[v->have++] = *p++;
			n--;
			want = need(v);
		}
		if (v->have < want)
			break;
		enum vnc_event e = v->at = step(v);
		v->have = 0;
		if (e == VNC_TLS && n)
			return fail(v, "device", "This device sent something before its TLS.");
		if (!n)
			return e;
	}
	return VNC_GO_ON;
}

enum vnc_event vnc_tls_up(struct vnc *v)
{
	if (v->state != D_TLS)
		return v->at;
	if (v->look)
		return looked(v);
	return log_in(v);
}

bool vnc_screen(const struct vnc *v)
{
	return v->state == D_OPEN && v->started;
}

/* --- the browser's side --- */

static enum vnc_event unknown(struct vnc *v)
{
	return fail(v, "browser", "This browser sent something that con-ng does not know.");
}

static bool passes(int32_t e, enum access a)
{
	switch (e) {
	case 0: case 1: case 2: case 5: case 6: case 7: case 16: case 21: case -260:
	case -223: case -224: case -239: case -307: case -308: case 0x574d5664: case -258: case -261:
		return true;
	case -309:
		return a == ACCESS_MANAGE;
	}
	return (e >= -32 && e <= -23) || (e >= -256 && e <= -247);
}

/* The list as the device gets it: what may pass, with the quality that the pictures' time allows.
 * -32 to -23 are the quality 0 to 9, -256 to -247 the compression. */
static void encodings(struct vnc *v)
{
	static const int quality[] = { 9, 3, 1, 0 };
	uint8_t m[4 + 4 * VNC_MAX_ENCODINGS] = { 2, 0 };
	size_t n = 0;
	for (int i = 0; i < v->nenc; i++) {
		int32_t e = v->enc[i];
		if (!passes(e, v->access))
			continue;
		if (v->step && e >= -32 && e <= -23 && e + 32 > quality[v->step])
			e = quality[v->step] - 32;
		if (v->step && e >= -256 && e <= -247 && e + 256 < 6)
			e = 6 - 256;
		put32(m + 4 + 4 * n++, (uint32_t)e);
	}
	m[2] = (uint8_t)(n >> 8);
	m[3] = (uint8_t)n;
	put(v, &v->to_dev, m, 4 + 4 * n);
}

#define SLOW 1000   /* ms: a picture that takes longer is too large */
#define QUICK 500   /* below this it may be better again, */
#define AFTER 10000 /* once that has held for this long */
#define STEPS 3

void vnc_passed(struct vnc *v, int64_t now, bool waited)
{
	/* A device that had nothing to send for a while (a bell, then a picture) starts anew. */
	if (!v->first || (!waited && now - v->last > SLOW / 2))
		v->first = now ? now : 1;
	v->last = now;
}

/* The browser asks for the next picture only when it has drawn the last one. So the time from
 * the first byte to here is that picture's: over the unit's slow way, buffers included. */
static void picture(struct vnc *v, int64_t now)
{
	if (v->first && v->nenc) {
		int64_t took = now - v->first;
		int was = v->step;
		if (took > SLOW) {
			v->step += v->step < STEPS;
			v->slow_until = now + AFTER;
		} else if (took > QUICK) {
			v->slow_until = now + AFTER;
		} else if (v->step && now >= v->slow_until) {
			v->step--;
			v->slow_until = now + AFTER;
		}
		if (was != v->step)
			encodings(v);
	}
	v->first = 0;
}

/* How long the message that has begun is; 0: not known yet, -1: there is none like it. */
static int length(const struct vnc *v)
{
	const uint8_t *b = v->bin;
	size_t n = v->bhave;
	switch (b[0]) {
	case 0: return 20;
	case 2:
		if (n < 4)
			return 0;
		return get16(b + 2) > VNC_MAX_ENCODINGS ? -1 : 4 + 4 * (int)get16(b + 2);
	case 3: return 10;
	case 4: return 8;
	case 5: return 6;
	case 6: return 8;
	case 250: return 4;
	case 251:
		if (n < 8)
			return 0;
		return b[6] != 1 ? -1 : 24;
	case 255:
		if (n < 2)
			return 0;
		return b[1] ? -1 : 12;
	}
	return -1;
}

static enum vnc_event message(struct vnc *v, size_t n, int64_t now)
{
	const uint8_t *b = v->bin;
	switch (b[0]) {
	case 0:
		if (b[4] != 8 && b[4] != 16 && b[4] != 32)
			return unknown(v);
		break;
	case 2:
		v->nenc = (int)get16(b + 2);
		for (int i = 0; i < v->nenc; i++)
			v->enc[i] = (int32_t)get32(b + 4 + 4 * i);
		encodings(v);
		return ended(v);
	case 3:
		picture(v, now);
		break;
	case 4: case 5: case 255:
		v->activity = true;
		if (v->view)
			return VNC_GO_ON;
		break;
	case 6: {
		int32_t len = (int32_t)get32(b + 4);
		uint32_t bytes = len < 0 ? 0u - (uint32_t)len : (uint32_t)len;
		if (bytes > VNC_MAX_CLIP)
			return unknown(v);
		v->skip = bytes;
		return VNC_GO_ON;
	}
	case 250:
		if (b[2] != 1 || b[3] < 2 || b[3] > 4)
			return unknown(v);
		if (v->view || v->access != ACCESS_MANAGE)
			return VNC_GO_ON;
		v->power = b[3];
		v->activity = true;
		break;
	case 251: {
		unsigned w = get16(b + 2), h = get16(b + 4);
		if (!w || !h || w > VNC_MAX_SIDE || h > VNC_MAX_SIDE)
			return unknown(v);
		if (v->view)
			return VNC_GO_ON;
		break;
	}
	}
	put(v, &v->to_dev, b, n);
	return ended(v);
}

static enum vnc_event hello(struct vnc *v)
{
	switch (v->bstate) {
	case B_VERSION:
		if (memcmp(v->bin, "RFB 003.008\n", 12) != 0)
			return unknown(v);
		put(v, &v->to_brw, (uint8_t[]){ 1, 1 }, 2); /* one kind: no login */
		break;
	case B_TYPE:
		if (v->bin[0] != 1)
			return unknown(v);
		put(v, &v->to_brw, (uint8_t[]){ 0, 0, 0, 0 }, 4);
		break;
	case B_INIT: /* whatever it says: we never throw the others out */
		put(v, &v->to_dev, &(uint8_t){ 1 }, 1);
		v->started = true;
		break;
	}
	v->bstate++;
	return ended(v);
}

enum vnc_event vnc_browser(struct vnc *v, const uint8_t *p, size_t n, int64_t now)
{
	static const int hellos[] = { [B_VERSION] = 12, [B_TYPE] = 1, [B_INIT] = 1 };
	if (v->state == D_OVER)
		return v->at;
	if (v->state != D_OPEN || n > VNC_PIECE)
		return unknown(v);
	while (n) {
		if (v->skip) {
			size_t k = n < v->skip ? n : v->skip;
			v->skip -= (uint32_t)k;
			p += k;
			n -= k;
			continue;
		}
		v->bin[v->bhave++] = *p++;
		n--;
		int len = v->bstate < B_MESSAGE ? hellos[v->bstate] : length(v);
		if (len < 0)
			return unknown(v);
		if (!len || v->bhave < (size_t)len)
			continue;
		enum vnc_event e = v->bstate < B_MESSAGE ? hello(v) : message(v, v->bhave, now);
		v->bhave = 0;
		if (e == VNC_FAILED)
			return e;
	}
	return VNC_GO_ON;
}
