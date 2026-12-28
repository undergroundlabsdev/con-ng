/* SPDX-License-Identifier: GPL-2.0-only */
#include "rdp.h"

#include <stdio.h>
#include <string.h>

static const char *const NAMES[RDP_N] = { [RDP_NLA] = "nla", [RDP_NLA_OLD] = "nla-old", [RDP_TLS] = "tls" };

/* What the server may be asked for. */
#define P_TLS 1u
#define P_NLA 2u
#define P_NLA_EARLY 8u /* and says at once whether the account may log in by Remote Desktop */

enum { R_START, R_CONFIRM, R_TLS, R_LOGIN, R_EARLY, R_OPEN, R_OVER };

const char *rdp_sec_name(enum rdp_sec s)
{
	return NAMES[s];
}

int rdp_sec_of(const char *name)
{
	for (int i = 0; i < RDP_N; i++)
		if (strcmp(NAMES[i], name) == 0)
			return i;
	return -1;
}

static void forget(struct rdp *r)
{
	if (r->login)
		login_wipe(r->login);
	credssp_wipe(&r->c);
	wipe(&r->rnd, sizeof r->rnd);
	wipe(r->in, sizeof r->in);
	r->have = 0;
}

static enum vnc_event fail(struct rdp *r, const char *code, const char *text)
{
	r->code = code;
	snprintf(r->text, sizeof r->text, "%s", text);
	r->state = R_OVER;
	r->to_dev.n = r->to_brw.n = 0;
	forget(r);
	return r->at = VNC_FAILED;
}

static void start(struct rdp *r, const struct credssp_random *rnd)
{
	memset(r, 0, sizeof *r);
	r->rnd = *rnd;
}

void rdp_start(struct rdp *r, enum rdp_sec sec, struct login *login, const struct credssp_random *rnd)
{
	start(r, rnd);
	r->sec = sec;
	r->login = login;
}

void rdp_start_look(struct rdp *r, const struct credssp_random *rnd)
{
	start(r, rnd);
	r->look = true;
}

enum vnc_event rdp_begin(struct rdp *r)
{
	uint8_t m[19] = { 3, 0, 0, 19, 14, 0xe0, 0, 0, 0, 0, 0, 1, 0, 8, 0 }; /* no name, no cookie */
	if (r->state != R_START)
		return r->at;
	m[15] = r->sec == RDP_TLS && !r->look ? P_TLS : P_TLS | P_NLA | P_NLA_EARLY;
	memcpy(r->to_dev.b, m, sizeof m);
	r->to_dev.n = sizeof m;
	r->state = R_CONFIRM;
	return r->at = VNC_GO_ON;
}

static enum vnc_event looked(struct rdp *r, enum rdp_sec s)
{
	r->offers = 1u << s;
	r->to_dev.n = 0;
	forget(r);
	r->state = R_OVER;
	return r->at = VNC_LOOKED;
}

static enum vnc_event opened(struct rdp *r)
{
	forget(r);
	memcpy(r->to_brw.b, r->confirm, r->confirmlen);
	r->to_brw.n = r->confirmlen;
	r->state = R_OPEN;
	return r->at = VNC_OPEN;
}

#define OLD_ONLY "This server has only RDP's own old encryption, or no certificate for a better one. con-ng refuses it: anybody on the way can read and change everything in it."
#define WEAKER "This device now offers a weaker login. An administrator has to look at it."

static enum vnc_event confirm(struct rdp *r, const uint8_t *m, size_t n)
{
	bool said = n >= 19 && m[4] >= 14;
	if (m[5] >> 4 != 0xd)
		return fail(r, "device", "This is not a Remote Desktop server.");
	if (!said)
		return fail(r, "refused", OLD_ONLY);
	uint32_t v = (uint32_t)m[18] << 24 | (uint32_t)m[17] << 16 | (uint32_t)m[16] << 8 | m[15];
	if (m[11] == 3) {
		if (v == 5) /* it wants its own login now */
			return fail(r, "weaker", "This device now asks for its own login first (NLA). An administrator has to look at it.");
		return fail(r, "refused", v == 6 ? "This server asks for a smart card or a certificate of the user. con-ng has none." : OLD_ONLY);
	}
	if (m[11] != 2)
		return fail(r, "device", "This is not a Remote Desktop server.");
	if (v == 0)
		return fail(r, "refused", OLD_ONLY);
	if (v != P_TLS && ((v != P_NLA && v != P_NLA_EARLY) || (r->sec == RDP_TLS && !r->look)))
		return fail(r, "device", "This server chose a login that con-ng did not ask for.");
	if (r->look)
		r->sec = v == P_TLS ? RDP_TLS : RDP_NLA;
	else if (v == P_TLS && r->sec != RDP_TLS)
		return fail(r, "weaker", WEAKER);
	r->early = v == P_NLA_EARLY;
	memcpy(r->confirm, m, n);
	r->confirmlen = n;
	r->state = R_TLS;
	return r->at = VNC_TLS;
}

enum vnc_event rdp_tls_up(struct rdp *r, const uint8_t *pub, size_t n)
{
	if (r->state != R_TLS)
		return r->at;
	if (r->sec == RDP_TLS)
		return r->look ? looked(r, RDP_TLS) : opened(r);
	if (!n || n > CREDSSP_KEY)
		return fail(r, "device", "The key in the server's certificate is too long for con-ng's login.");
	credssp_start(&r->c, &r->rnd, pub, n, &r->to_dev);
	r->state = R_LOGIN;
	return r->at = VNC_GO_ON;
}

static enum vnc_event login(struct rdp *r, const uint8_t *m, size_t n)
{
	enum credssp_event e = credssp_message(&r->c, m, n, r->login, &r->to_dev);
	if (e == CREDSSP_KNOWN) { /* no name has been said yet */
		enum rdp_sec is = r->c.version >= 5 ? RDP_NLA : RDP_NLA_OLD;
		if (r->look)
			return looked(r, is);
		if (is == RDP_NLA_OLD && r->sec == RDP_NLA)
			return fail(r, "weaker", WEAKER);
		r->sec = is; /* the better one if the server has been updated */
		e = credssp_login(&r->c, m, n, r->login, &r->to_dev);
	}
	if (e == CREDSSP_FAILED) {
		char text[sizeof r->c.text];
		memcpy(text, r->c.text, sizeof text);
		return fail(r, r->c.code, text);
	}
	if (e != CREDSSP_DONE)
		return r->at = VNC_GO_ON;
	login_wipe(r->login);
	if (!r->early)
		return opened(r);
	r->state = R_EARLY;
	return r->at = VNC_GO_ON;
}

/* How long the message is that has begun; 0: not known yet, -1: none like it. */
static int length(const struct rdp *r)
{
	const uint8_t *p = r->in;
	if (r->state == R_LOGIN)
		return credssp_length(p, r->have);
	if (r->state == R_EARLY)
		return 4;
	if (p[0] != 3)
		return -1;
	if (r->have < 4)
		return 0;
	int n = p[2] << 8 | p[3];
	return n >= 11 && n <= (int)sizeof r->confirm ? n : -1;
}

enum vnc_event rdp_device(struct rdp *r, const uint8_t *p, size_t n)
{
	while (n) {
		if (r->state == R_OVER)
			return r->at;
		if (r->state == R_OPEN || r->state == R_START) /* it speaks only when it is asked */
			return fail(r, "device", "This device sends something that con-ng does not know.");
		if (r->state == R_TLS) /* in the clear, where TLS begins: somebody on the path */
			return fail(r, "device", "This device sent something before its TLS.");
		r->in[r->have++] = *p++;
		n--;
		int len = length(r);
		if (len < 0)
			return fail(r, "device", r->state == R_CONFIRM ? "This is not a Remote Desktop server." : "The server's login could not be read.");
		if (!len || r->have < (size_t)len)
			continue;
		size_t have = r->have;
		r->have = 0;
		if (r->state == R_CONFIRM)
			confirm(r, r->in, have);
		else if (r->state == R_LOGIN)
			login(r, r->in, have);
		else if (r->in[0] | r->in[1] | r->in[2] | r->in[3])
			fail(r, "login", "The device refused the login: this account may not log in by Remote Desktop.");
		else
			opened(r);
		if (n && r->state == R_TLS)
			return fail(r, "device", "This device sent something before its TLS.");
		if (!n)
			return r->at;
	}
	return VNC_GO_ON;
}

enum vnc_event rdp_closed(struct rdp *r)
{
	if (r->state == R_LOGIN && credssp_judging(&r->c)) /* an older Windows says no more than this */
		return fail(r, "login", "The device closed the connection at the login: most likely the user name or the password is wrong.");
	return r->state == R_OVER ? r->at : fail(r, "device", "The device has closed the connection.");
}

bool rdp_screen(const struct rdp *r)
{
	return r->state == R_OPEN;
}

/* --- the browser's side --- */

/* A message's head is whole: its length without the head, and what in it is looked at. -1: none like
 * it; 0: not whole yet. */
static int head(struct rdp *r)
{
	const uint8_t *h = r->head;
	size_t k = r->headlen;
	int n;
	r->events = r->skip = 0;
	r->count = false;
	if (h[0] == 3) { /* TPKT: joining, licence, the pictures' channel */
		if (k < 4)
			return 0;
		n = h[2] << 8 | h[3];
		if (n < 7)
			return -1;
		r->left = (uint32_t)(n - 4);
		return 1;
	}
	if (h[0] & 3) /* else it is keys and mouse, "fast path" */
		return -1;
	if (k < 2 || (h[1] & 0x80 && k < 3))
		return 0;
	n = h[1] & 0x80 ? (h[1] & 0x7f) << 8 | h[2] : h[1];
	if (n <= (int)k)
		return -1;
	r->left = (uint32_t)n - (uint32_t)k;
	if (h[0] & 0xc0) /* sealed by RDP's old encryption: it is not in use */
		return -1;
	r->events = h[0] >> 2 & 15;
	r->count = !r->events;
	return 1;
}

static void key_or_mouse(struct rdp *r, uint8_t b)
{
	static const uint8_t more[8] = { 1, 6, 6, 0, 2, 6, 4, 0 }; /* key, mouse, its other buttons, locks, letter, mouse's way, time */
	if (r->count) {
		r->count = false;
		r->events = b;
	} else if (r->skip) {
		r->skip--;
	} else if (r->events) {
		int kind = b >> 5;
		r->events--;
		r->skip = more[kind];
		if (kind == 7)
			r->events = 0;
		else if (kind != 3 && kind != 6)
			r->activity = true;
	}
}

enum vnc_event rdp_browser(struct rdp *r, const uint8_t *p, size_t n)
{
	if (r->state == R_OVER)
		return r->at;
	if (r->state != R_OPEN || n > sizeof r->to_dev.b - r->to_dev.n)
		return fail(r, "browser", "This browser sent something that con-ng does not know.");
	memcpy(r->to_dev.b + r->to_dev.n, p, n);
	r->to_dev.n += n;
	for (; n; p++, n--) {
		if (r->left) {
			key_or_mouse(r, *p);
			r->left--;
			continue;
		}
		r->head[r->headlen++] = *p;
		int is = head(r);
		if (is < 0)
			return fail(r, "browser", "This browser sent something that con-ng does not know.");
		if (is)
			r->headlen = 0;
	}
	return r->at = VNC_GO_ON;
}
