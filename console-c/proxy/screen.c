/* SPDX-License-Identifier: GPL-2.0-only */
#include "screen.h"
#include "gojson.h"
#include "sandbox.h"

#include <errno.h>
#include <openssl/rand.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

struct screen_times screen_times = { 20000, 30000, 2000, 30000 };

#define TELL_MS 30000 /* a key or the mouse is told to the service so often at most */
#define ANSWERS_MAX (16 * 1024) /* of TLS to the device, not taken: more, and nothing is read from it */
#define JOIN_MS 5 /* a piece below SMALL waits so long for the next ones, until there are JOINED bytes: each */
#define SMALL 1024 /* message costs the service and the browser's encryption as much as a KB does */
#define JOINED 4096
#define WARN_S 300 /* the page asks "Still there?" so long before the end */

struct sc {
	int svc, dev;
	struct vnc v;
	struct rdp r;
	struct talk *t;           /* that of the two which is in use */
	struct login login;
	struct devssl *tls;
	bool tls_on;
	const struct screen_set *set;
	/* to the service: frames */
	uint8_t so[JOINED + 3 + FRAME_MAX + 2048];
	size_t so_at, so_n;
	size_t so_last;           /* where the last frame begins */
	int64_t hold;             /* a small piece waits until then; 0: it does not */
	bool so_waited;
	/* to the device */
	uint8_t dout[4096];
	size_t d_at, d_n;
	/* from the service */
	uint8_t head[3];
	size_t head_n;
	uint32_t left;            /* of the frame that has begun */
	uint8_t word[LOGIN_MAX + 1];
	size_t word_n;
	/* from the device */
	uint8_t din[FRAME_MAX];
	bool dev_closed, had_login, open, had_browser, over, warned;
	int64_t deadline, active, told, full;
};

static int64_t now_ms(void)
{
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

/* A frame for the service; the caller has seen to the room. */
static void frame(struct sc *s, int kind, const void *p, size_t n)
{
	if (s->so_at) {
		memmove(s->so, s->so + s->so_at, s->so_n - s->so_at);
		s->so_n -= s->so_at;
		s->so_at = 0;
	}
	if (n > FRAME_MAX || s->so_n + 3 + n > sizeof s->so)
		return;
	s->hold = 0;
	s->so_last = s->so_n;
	uint8_t *o = s->so + s->so_n;
	o[0] = (uint8_t)kind;
	o[1] = (uint8_t)(n >> 8);
	o[2] = (uint8_t)n;
	if (n)
		memcpy(o + 3, p, n);
	s->so_n += 3 + n;
}

/* The screen's bytes: a small piece waits for the next, and becomes one frame with it. */
static void picture(struct sc *s, const uint8_t *p, size_t n)
{
	uint8_t *o = s->so + s->so_last;
	if (s->hold && s->so_n - s->so_last - 3 + n <= FRAME_MAX) {
		memcpy(s->so + s->so_n, p, n);
		s->so_n += n;
		n = s->so_n - s->so_last - 3;
		o[1] = (uint8_t)(n >> 8);
		o[2] = (uint8_t)n;
		if (n >= JOINED)
			s->hold = 0;
		return;
	}
	bool first = s->so_n == 0;
	frame(s, FRAME_BYTES, p, n);
	if (first && n < SMALL)
		s->hold = now_ms() + JOIN_MS;
}

/* There is room for what the device says next. */
static bool svc_room(const struct sc *s)
{
	return s->so_at == s->so_n || s->hold;
}

static void word(struct sc *s, const char *json)
{
	frame(s, FRAME_WORD, json, strlen(json));
}

static void over(struct sc *s, int kind, const char *text)
{
	if (s->over)
		return;
	s->over = true;
	s->deadline = now_ms() + screen_times.last;
	login_wipe(&s->login);
	frame(s, kind, text, strlen(text));
	if (s->tls_on && !s->dev_closed)
		devssl_close(s->tls);
}

static void failed(struct sc *s, const char *code, const char *text)
{
	if (s->over)
		return;
	if (!s->open) {
		struct buf b = { 0 };
		buf_addf(&b, "{\"error\":\"%s\",\"text\":", code);
		gj_quote(&b, text, strlen(text));
		buf_adds(&b, "}");
		if (!b.oom)
			word(s, buf_str(&b));
		buf_free(&b);
	}
	over(s, FRAME_END, text);
}

/* What the device's language has made is put on its way. */
static void flush(struct sc *s)
{
	struct vnc_out *d = &s->t->to_dev, *b = &s->t->to_brw;
	if (d->n && s->tls_on) {
		if (devssl_write(s->tls, d->b, d->n))
			failed(s, "device", "The connection to the device is broken.");
	} else if (d->n) {
		memmove(s->dout, s->dout + s->d_at, s->d_n - s->d_at);
		s->d_n -= s->d_at;
		s->d_at = 0;
		if (d->n > sizeof s->dout - s->d_n) { /* cannot be: one read of the service's side makes less */
			failed(s, "device", "The device does not take what is sent.");
			return;
		}
		memcpy(s->dout + s->d_n, d->b, d->n);
		s->d_n += d->n;
	}
	wipe(d->b, d->n); /* it may be a login */
	d->n = 0;
	if (b->n)
		frame(s, FRAME_BYTES, b->b, b->n);
	b->n = 0;
}

static void event(struct sc *s, enum vnc_event e)
{
	if (e == VNC_TLS) {
		flush(s); /* nothing, by the protocol: what went before has been answered */
		s->tls_on = true;
		if (devssl_shake(s->tls) < 0)
			failed(s, devssl_code(s->tls), devssl_why(s->tls));
		return;
	}
	if (e == VNC_FAILED) {
		s->t->to_dev.n = 0;
		failed(s, s->t->code, s->t->text);
		return;
	}
	if (e == VNC_OPEN && !s->open) {
		char json[160];
		bool view = !s->set->rdp && s->v.view;
		snprintf(json, sizeof json, "{\"ok\":true,\"sec\":\"%s\",\"tls\":\"%s\",\"view\":%s}", 
			 s->set->rdp ? rdp_sec_name(s->r.sec) : vnc_sec_name(s->set->sec),
			 s->tls_on ? devssl_version(s->tls) : "", view ? "true" : "false");
		word(s, json);
		s->open = true;
		s->active = s->told = now_ms();
		s->deadline = s->active + screen_times.browser;
	}
	flush(s);
	if (s->t->power) {
		static const char *const names[] = { [2] = "shutdown", [3] = "restart", [4] = "reset" };
		char json[40];
		snprintf(json, sizeof json, "{\"power\":\"%s\"}", names[s->t->power]);
		word(s, json);
		s->t->power = 0;
	}
	if (s->t->activity) {
		s->t->activity = false;
		s->active = now_ms();
		if (s->active - s->told >= TELL_MS) { /* so that others see who works and who only left it open */
			s->told = s->active;
			word(s, "{\"active\":true}");
		}
	}
}

/* Bytes that the device said, out of TLS if there is any. */
static void device_said(struct sc *s, const uint8_t *p, size_t n)
{
	if (s->set->rdp) {
		if (rdp_screen(&s->r))
			picture(s, p, n);
		else
			event(s, rdp_device(&s->r, p, n));
		return;
	}
	if (vnc_screen(&s->v)) {
		picture(s, p, n);
		vnc_passed(&s->v, now_ms(), s->so_waited);
		s->so_waited = false;
		return;
	}
	event(s, vnc_device(&s->v, p, n));
}

/* It has closed. Before the screen is open the language may know what that means. */
static void device_gone(struct sc *s)
{
	if (s->open)
		over(s, FRAME_GONE, "");
	else if (s->set->rdp)
		event(s, rdp_closed(&s->r));
	else
		failed(s, "device", "The device has closed the connection.");
}

static bool dev_idle(const struct sc *s)
{
	return s->d_at == s->d_n && !(s->tls_on && devssl_waiting(s->tls));
}

static bool svc_idle(const struct sc *s)
{
	return s->so_at == s->so_n;
}

/* What TLS holds already is read before anything new is. */
static void from_tls(struct sc *s)
{
	while (!s->over && svc_room(s) && devssl_waiting(s->tls) <= ANSWERS_MAX) {
		int up = devssl_shake(s->tls);
		if (up < 0)
			failed(s, devssl_code(s->tls), devssl_why(s->tls));
		if (up <= 0)
			return;
		if (s->t->at == VNC_TLS) {
			uint8_t key[CREDSSP_KEY];
			event(s, s->set->rdp ? rdp_tls_up(&s->r, key, devssl_key(s->tls, key, sizeof key)) : vnc_tls_up(&s->v));
			continue;
		}
		ssize_t n = devssl_read(s->tls, s->din, sizeof s->din);
		if (n > 0) {
			device_said(s, s->din, (size_t)n);
		} else {
			if (n == -1)
				device_gone(s);
			else if (n == -2 && devssl_why(s->tls)[0])
				failed(s, devssl_code(s->tls), devssl_why(s->tls));
			else if (s->dev_closed && !s->open)
				device_gone(s);
			else if (n == -2 || s->dev_closed)
				failed(s, "device", "The connection to the device is broken.");
			return;
		}
	}
}

static void read_device(struct sc *s)
{
	ssize_t n = recv(s->dev, s->din, sizeof s->din, 0);
	if (n < 0 && (errno == EAGAIN || errno == EINTR))
		return;
	if (n <= 0) {
		s->dev_closed = true;
		if (n == 0 && s->tls_on)
			from_tls(s);
		else if (n == 0)
			device_gone(s);
		failed(s, "device", "The connection to the device is broken.");
		return;
	}
	if (!s->tls_on) {
		device_said(s, s->din, (size_t)n);
		return;
	}
	if (devssl_in(s->tls, s->din, (size_t)n))
		failed(s, "device", "con-ng has too little memory.");
	from_tls(s);
}

static void word_came(struct sc *s)
{
	static const char stay[] = "{\"stay\":true}";
	if (s->had_login) {
		if (s->open && s->word_n == sizeof stay - 1 && memcmp(s->word, stay, s->word_n) == 0)
			s->active = now_ms();
		else
			over(s, FRAME_END, "breaks the rules of the stream");
		return;
	}
	s->had_login = true;
	int bad = login_read(&s->login, (const char *)s->word, s->word_n);
	wipe(s->word, sizeof s->word);
	if (bad)
		over(s, FRAME_END, "breaks the rules of the stream");
	else if (s->set->rdp) /* the first word is ours */
		event(s, rdp_begin(&s->r));
}

static void service_said(struct sc *s, uint8_t *p, size_t n)
{
	while (n && !s->over) {
		if (s->head_n < 3) {
			s->head[s->head_n++] = *p++;
			n--;
			if (s->head_n < 3)
				continue;
			s->left = (uint32_t)s->head[1] << 8 | s->head[2];
			s->word_n = 0;
			int k = s->head[0];
			if ((k != FRAME_BYTES && k != FRAME_END && k != FRAME_GONE && k != FRAME_WORD) || s->left > FRAME_MAX ||
			    (k == FRAME_WORD && s->left > LOGIN_MAX) || (k == FRAME_BYTES && !s->open)) {
				over(s, FRAME_END, "breaks the rules of the stream");
				return;
			}
		}
		size_t k = n < s->left ? n : s->left;
		if (s->head[0] == FRAME_BYTES && k) {
			if (k > VNC_PIECE)
				k = VNC_PIECE;
			s->had_browser = true;
			event(s, s->set->rdp ? rdp_browser(&s->r, p, k) : vnc_browser(&s->v, p, k, now_ms()));
		} else if (s->head[0] == FRAME_WORD) {
			memcpy(s->word + s->word_n, p, k);
			s->word_n += k;
		}
		p += k;
		n -= k;
		s->left -= (uint32_t)k;
		if (s->left)
			continue;
		s->head_n = 0;
		if (s->head[0] == FRAME_WORD)
			word_came(s);
		else if (s->head[0] != FRAME_BYTES)
			over(s, FRAME_GONE, ""); /* the browser is gone, or con-ng ends it: the device's side is closed */
	}
}

static void read_service(struct sc *s)
{
	uint8_t p[VNC_PIECE];
	ssize_t n = recv(s->svc, p, sizeof p, 0);
	if (n > 0)
		service_said(s, p, (size_t)n);
	else if (n == 0 || (errno != EAGAIN && errno != EINTR))
		over(s, FRAME_GONE, "");
	wipe(p, sizeof p);
}

static void write_service(struct sc *s)
{
	ssize_t n = send(s->svc, s->so + s->so_at, s->so_n - s->so_at, MSG_NOSIGNAL);
	if (n > 0)
		s->so_at += (size_t)n;
	else if (n < 0 && errno != EAGAIN && errno != EINTR)
		s->so_at = s->so_n; /* nobody is there; the end comes by read_service */
	if (s->so_at == s->so_n)
		s->so_at = s->so_n = 0;
	else
		s->so_waited = true;
}

static void write_device(struct sc *s)
{
	if (s->d_at == s->d_n) {
		s->d_at = 0;
		s->d_n = s->tls_on ? devssl_out(s->tls, s->dout, sizeof s->dout) : 0;
	}
	if (s->d_at == s->d_n)
		return;
	ssize_t n = send(s->dev, s->dout + s->d_at, s->d_n - s->d_at, MSG_NOSIGNAL);
	if (n > 0) {
		wipe(s->dout + s->d_at, (size_t)n);
		s->d_at += (size_t)n;
	} else if (n < 0 && errno != EAGAIN && errno != EINTR) {
		s->d_at = s->d_n; /* read_device says what has become of it */
		s->dev_closed = s->over;
	}
}

/* The next moment that something is due, and what is due now. */
static int64_t clocks(struct sc *s)
{
	int64_t now = now_ms();
	if (s->over)
		return s->deadline;
	if (!s->tls_on || devssl_waiting(s->tls) <= ANSWERS_MAX) {
		s->full = 0;
	} else if (!s->full) {
		s->full = now;
	} else if (now - s->full >= screen_times.stuck) {
		failed(s, "device", "The device does not take what is sent.");
		return s->deadline;
	}
	if (!s->open || !s->had_browser) {
		if (now >= s->deadline)
			failed(s, "device", s->open ? "No browser came for this screen." : "The device did not finish the login in time.");
		return s->deadline;
	}
	int64_t idle = (int64_t)(s->set->idle_s > 0 ? s->set->idle_s : 3600) * 1000;
	int64_t warn = s->active + idle - (idle / 2 < WARN_S * 1000 ? idle / 2 : WARN_S * 1000), end = s->active + idle;
	if (now >= end) {
		failed(s, "idle", "ended: nobody used the keys or the mouse");
		return s->deadline;
	}
	if (s->warned != (now >= warn) && svc_idle(s)) {
		char json[40];
		s->warned = now >= warn;
		snprintf(json, sizeof json, "{\"idle_s\":%d}", s->warned ? (int)((end - now + 999) / 1000) : 0);
		word(s, json);
	}
	return now >= warn ? end : warn;
}

int screen_run(int svc, int dev, const struct screen_set *set, bool sandboxed)
{
	static struct sc s;
	char err[100];
	s = (struct sc){ .svc = svc, .dev = dev, .set = set };
	s.deadline = now_ms() + screen_times.login;
	s.t = set->rdp ? &s.r.talk : &s.v.talk;
	struct credssp_random rnd;
	if (set->rdp && RAND_bytes((unsigned char *)&rnd, sizeof rnd) != 1)
		return 1;
	if (set->rdp || vnc_sec_cert(set->sec) || vnc_sec_anon(set->sec)) {
		struct devssl_set t = set->tls;
		t.anon = !set->rdp && vnc_sec_anon(set->sec);
		t.look = false;
		if (!(s.tls = devssl_new(&t, err, sizeof err)))
			return 1;
	}
	if (sandboxed && sandbox_enter())
		return 1;
	if (set->rdp)
		rdp_start(&s.r, set->rsec, &s.login, &rnd);
	else
		vnc_start(&s.v, set->sec, set->access, set->view, &s.login);
	wipe(&rnd, sizeof rnd);
	for (;;) {
		int64_t next = clocks(&s), now = now_ms();
		bool full = s.full != 0;
		if (full && s.full + screen_times.stuck < next)
			next = s.full + screen_times.stuck;
		if (s.hold && now >= s.hold) { /* what has come meanwhile goes with it */
			if (s.tls_on)
				from_tls(&s);
			if (!s.over && !full && !s.dev_closed && s.hold)
				read_device(&s);
			s.hold = 0;
			continue;
		}
		if (s.hold && s.hold < next)
			next = s.hold;
		if (s.over && ((svc_idle(&s) && (dev_idle(&s) || s.dev_closed)) || now >= s.deadline))
			break;
		struct pollfd p[2] = { { .fd = svc }, { .fd = s.dev_closed ? -1 : dev } };
		/* Neither side is read while the other does not take what there is. Before the login
		 * is here nothing of the device is read. */
		if (!s.over && dev_idle(&s) && s.so_n < 1024)
			p[0].events |= POLLIN;
		if (!svc_idle(&s) && !s.hold)
			p[0].events |= POLLOUT;
		if (!s.over && s.had_login && svc_idle(&s) && !full)
			p[1].events |= POLLIN;
		if (!dev_idle(&s))
			p[1].events |= POLLOUT;
		if (!p[1].events) /* its end is seen when it is read again; until then it would wake us for nothing */
			p[1].fd = -1;
		if (poll(p, 2, next > now ? (int)(next - now < 60000 ? next - now : 60000) : 0) < 0 && errno != EINTR)
			break;
		if (p[0].revents & POLLOUT)
			write_service(&s);
		if (p[1].revents & POLLOUT)
			write_device(&s);
		if (s.over)
			continue;
		if (p[0].revents & POLLIN)
			read_service(&s);
		else if (p[0].revents & (POLLHUP | POLLERR))
			over(&s, FRAME_GONE, "");
		if (!s.over && s.tls_on && svc_idle(&s))
			from_tls(&s);
		if (!s.over && (p[1].events & POLLIN) && (p[1].revents & (POLLIN | POLLHUP | POLLERR)) && svc_idle(&s))
			read_device(&s);
	}
	login_wipe(&s.login);
	return 0;
}

/* --- the look --- */

static void base64(struct buf *b, const uint8_t *p, size_t n)
{
	static const char a[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
	for (size_t i = 0; i < n; i += 3) {
		uint32_t v = (uint32_t)p[i] << 16 | (i + 1 < n ? (uint32_t)p[i + 1] << 8 : 0) | (i + 2 < n ? p[i + 2] : 0);
		char c[4] = { a[v >> 18], a[v >> 12 & 63], i + 1 < n ? a[v >> 6 & 63] : '=', i + 2 < n ? a[v & 63] : '=' };
		buf_add(b, c, 4);
	}
}

#define LOOK_MAX (64 * 1024)

struct look {
	struct talk *t;
	struct vnc v;
	struct rdp r;
	struct devssl *tls;
	bool rdp, on, done;
	const char *code, *text;
};

static bool look_failed(struct look *l, const char *code, const char *text)
{
	l->code = code;
	l->text = text;
	return false;
}

static bool look_event(struct look *l, enum vnc_event e)
{
	if (e == VNC_FAILED)
		return look_failed(l, l->t->code, l->t->text);
	l->done |= e == VNC_LOOKED;
	l->on |= e == VNC_TLS;
	return true;
}

/* What TLS has: its start, and for RDP the first words of the login in it. */
static bool look_tls(struct look *l)
{
	uint8_t p[2048];
	size_t len;
	int up = devssl_shake(l->tls);
	if (!l->rdp && devssl_cert(l->tls, &len)) { /* the certificate is all */
		l->done = true;
		return true;
	}
	if (up < 0)
		return look_failed(l, devssl_code(l->tls), devssl_why(l->tls));
	if (up && l->rdp && l->t->at == VNC_TLS && !look_event(l, rdp_tls_up(&l->r, p, devssl_key(l->tls, p, CREDSSP_KEY))))
		return false;
	while (up && l->rdp && !l->done) {
		ssize_t n = devssl_read(l->tls, p, sizeof p);
		if (n < 0)
			return look_failed(l, "device", devssl_why(l->tls)[0] ? devssl_why(l->tls) : "The device has closed the connection.");
		if (!n)
			break;
		if (!look_event(l, rdp_device(&l->r, p, (size_t)n)))
			return false;
	}
	if (l->t->to_dev.n && up) {
		if (devssl_write(l->tls, l->t->to_dev.b, l->t->to_dev.n))
			return look_failed(l, "device", "The connection to the device is broken.");
		l->t->to_dev.n = 0;
	}
	return true;
}

/* Small, and the device waits for it: no need to wait for room. */
static bool look_send(struct look *l, int dev)
{
	uint8_t p[2048];
	size_t k = l->t->to_dev.n;
	if (k && send(dev, l->t->to_dev.b, k, MSG_NOSIGNAL) != (ssize_t)k)
		return false;
	l->t->to_dev.n = 0;
	while (l->on && (k = devssl_out(l->tls, p, sizeof p)) > 0)
		if (send(dev, p, k, MSG_NOSIGNAL) != (ssize_t)k && !l->done)
			return false;
	return true;
}

int screen_look(int svc, int dev, bool rdp, bool old, bool sandboxed)
{
	static struct look l;
	static uint8_t p[4096];
	struct devssl_set set = { .look = true, .on = rdp, .old = old };
	char err[100];
	int64_t end = now_ms() + screen_times.login;
	size_t had = 0;
	bool go = true;

	l = (struct look){ .rdp = rdp, .t = rdp ? &l.r.talk : &l.v.talk, .code = "device", .text = "The device did not answer in time." };
	if (!(l.tls = devssl_new(&set, err, sizeof err)) || (sandboxed && sandbox_enter()))
		return 1;
	if (rdp) {
		static const struct credssp_random none; /* a look ends before anything is made of it */
		rdp_start_look(&l.r, &none);
		rdp_begin(&l.r);
		go = look_send(&l, dev);
	} else {
		vnc_start_look(&l.v);
	}
	while (go && !l.done) {
		int64_t now = now_ms();
		struct pollfd q = { .fd = dev, .events = POLLIN };
		if (now >= end)
			break;
		if (poll(&q, 1, (int)(end - now)) <= 0)
			continue;
		ssize_t n = recv(dev, p, sizeof p, 0);
		if (n < 0 && (errno == EAGAIN || errno == EINTR))
			continue;
		if (n <= 0 || (had += (size_t)n) > LOOK_MAX) {
			look_failed(&l, "device", n > 0 ? "The device sends too much before its login." : "The device has closed the connection.");
			break;
		}
		if (l.on)
			go = !devssl_in(l.tls, p, (size_t)n);
		else
			go = look_event(&l, rdp ? rdp_device(&l.r, p, (size_t)n) : vnc_device(&l.v, p, (size_t)n));
		if (go && l.on)
			go = look_send(&l, dev) && look_tls(&l);
		if (go)
			go = look_send(&l, dev);
	}
	bool done = l.done;
	struct devssl *tls = l.tls;
	const char *code = l.code, *text = l.text;
	struct buf b = { 0 };
	if (!done) {
		buf_addf(&b, "{\"error\":\"%s\",\"text\":", code);
		gj_quote(&b, text, strlen(text));
		buf_adds(&b, "}\n");
	} else {
		size_t len;
		const uint8_t *der = devssl_cert(tls, &len);
		const char *sep = "";
		buf_adds(&b, "{\"ok\":true,\"sec\":[");
		for (int i = 0; i < (rdp ? (int)RDP_N : (int)SEC_N); i++)
			if (l.t->offers & 1u << i) {
				buf_addf(&b, "%s\"%s\"", sep, rdp ? rdp_sec_name((enum rdp_sec)i) : vnc_sec_name((enum vnc_sec)i));
				sep = ",";
			}
		buf_adds(&b, "],\"others\":");
		gj_quote(&b, l.t->others, strlen(l.t->others));
		buf_adds(&b, ",\"cert\":\"");
		if (der)
			base64(&b, der, len);
		buf_addf(&b, "\",\"ver\":\"%s\"}\n", der ? devssl_version(tls) : "");
	}
	const char *s = buf_str(&b);
	size_t at = 0;
	end = now_ms() + screen_times.last;
	while (!b.oom && at < b.len && now_ms() < end) {
		struct pollfd q = { .fd = svc, .events = POLLOUT };
		poll(&q, 1, 500);
		ssize_t n = send(svc, s + at, b.len - at, MSG_NOSIGNAL);
		if (n > 0)
			at += (size_t)n;
		else if (errno != EAGAIN && errno != EINTR)
			break;
	}
	return 0;
}
