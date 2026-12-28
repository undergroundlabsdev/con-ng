/* SPDX-License-Identifier: GPL-2.0-only */
#include "pump.h"

#include <errno.h>
#include <openssl/err.h>
#include <poll.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <time.h>

#define ROUNDS 4 /* buffers each way before the other connections have their turn */

int64_t now_ms(void)
{
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

void pump_start(struct pump *p, SSL *ssl, int net, int plain, int64_t now)
{
	*p = (struct pump){ .ssl = ssl, .net = net, .plain = plain, .last = now };
}

void pump_free(struct pump *p)
{
	free(p->in);
	free(p->out);
	p->in = p->out = NULL;
}

static void ended(struct pump *p, int64_t now)
{
	if (!p->half)
		p->half = now;
}

/* The plain side is closed as a whole, not only for one direction. */
static bool hung_up(int fd)
{
	struct pollfd f = { .fd = fd };
	return poll(&f, 1, 0) > 0 && (f.revents & (POLLHUP | POLLERR));
}

enum how { WAITS, MOVED, BROKEN };

static enum how inwards(struct pump *p, int64_t now)
{
	if (!p->inlen && !p->net_end) {
		if (!p->in && !(p->in = malloc(PUMP_BUF)))
			return BROKEN;
		ERR_clear_error();
		p->read_wants_out = false;
		int n = SSL_read(p->ssl, p->in, PUMP_BUF);
		if (n <= 0) {
			switch (SSL_get_error(p->ssl, n)) {
			case SSL_ERROR_WANT_WRITE:
				p->read_wants_out = true;
				return WAITS;
			case SSL_ERROR_WANT_READ:
				return WAITS;
			case SSL_ERROR_ZERO_RETURN:
				p->net_end = true;
				ended(p, now);
				break;
			default:
				return BROKEN;
			}
		} else {
			p->inoff = 0;
			p->inlen = (size_t)n;
			p->from_net += (uint64_t)n;
			p->last = now;
		}
	}
	if (p->inlen) {
		ssize_t n = send(p->plain, p->in + p->inoff, p->inlen, MSG_NOSIGNAL | MSG_DONTWAIT);
		if (n < 0)
			return errno == EAGAIN || errno == EINTR ? WAITS : BROKEN;
		p->inoff += (size_t)n;
		p->inlen -= (size_t)n;
		p->last = now;
		return MOVED;
	}
	if (p->net_end && !p->in_done) {
		shutdown(p->plain, SHUT_WR);
		p->in_done = true;
		return MOVED;
	}
	return WAITS;
}

static enum how outwards(struct pump *p, int64_t now)
{
	if (!p->outlen && !p->plain_end) {
		if (!p->out && !(p->out = malloc(PUMP_BUF)))
			return BROKEN;
		ssize_t n = recv(p->plain, p->out, PUMP_BUF, MSG_DONTWAIT);
		if (n < 0)
			return errno == EAGAIN || errno == EINTR ? WAITS : BROKEN;
		if (n == 0) {
			if (!p->in_done && hung_up(p->plain))
				return BROKEN;
			p->plain_end = true;
			ended(p, now);
		} else if (p->drop) {
			return MOVED;
		} else {
			p->outoff = 0;
			p->outlen = (size_t)n;
			p->from_plain += (uint64_t)n;
			p->last = now;
		}
	}
	if (p->outlen) {
		ERR_clear_error();
		p->write_wants_in = false;
		int n = SSL_write(p->ssl, p->out + p->outoff, (int)p->outlen);
		if (n <= 0) {
			int e = SSL_get_error(p->ssl, n);
			if (e == SSL_ERROR_WANT_READ) {
				p->write_wants_in = true;
				return WAITS;
			}
			if (e == SSL_ERROR_WANT_WRITE)
				return WAITS;
			if (!p->net_end)
				return BROKEN;
			/* It said all it had to and is gone: what is still said to it goes nowhere. */
			p->drop = true;
			p->outlen = 0;
			return MOVED;
		}
		p->outoff += (size_t)n;
		p->outlen -= (size_t)n;
		p->last = now;
		return MOVED;
	}
	if (p->plain_end && !p->out_done) {
		if (!p->drop) {
			ERR_clear_error();
			SSL_shutdown(p->ssl);
			shutdown(p->net, SHUT_WR);
		}
		p->out_done = true;
		return MOVED;
	}
	return WAITS;
}

enum pump_state pump_run(struct pump *p, int64_t now)
{
	enum how a = MOVED, b = MOVED;
	for (int i = 0; i < ROUNDS && (a == MOVED || b == MOVED); i++) {
		if ((a = inwards(p, now)) == BROKEN || (b = outwards(p, now)) == BROKEN)
			return PUMP_BROKEN;
		if (p->in_done && p->out_done)
			return PUMP_ENDED;
	}
	if (now >= pump_deadline(p))
		return PUMP_BROKEN;
	if (a == MOVED || b == MOVED)
		return PUMP_MORE;
	/* Nothing to do: an idle connection keeps no buffer. */
	if (!p->inlen) {
		free(p->in);
		p->in = NULL;
	}
	if (!p->outlen) {
		free(p->out);
		p->out = NULL;
	}
	return PUMP_ON;
}

void pump_events(const struct pump *p, short *net, short *plain)
{
	*net = *plain = 0;
	if (!p->inlen && !p->net_end)
		*net |= p->read_wants_out ? POLLIN | POLLOUT : POLLIN;
	if (p->inlen)
		*plain |= POLLOUT;
	if (p->outlen)
		*net |= p->write_wants_in ? POLLIN : POLLOUT;
	else if (!p->plain_end)
		*plain |= POLLIN;
}

int64_t pump_deadline(const struct pump *p)
{
	int64_t idle = p->last + PUMP_IDLE_MS, half = p->half + PUMP_HALF_MS;
	return p->half && half < idle ? half : idle;
}
