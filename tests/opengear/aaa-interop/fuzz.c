/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Random and mutated input for everything the outside password check reads from elsewhere:
 * the RADIUS and TACACS+ answers, a question and an answer between con-consoled and its
 * helpers, the setting's file, certificates and keys. Built with AddressSanitizer and UBSan
 * by ../test_aaa_fuzz.sh; each input is in a heap block of just its size, so that a byte read
 * past its end is found. Besides not crashing, an accepted login must be one: OpenSSL's MD5
 * and HMAC say so, not this code's own.
 *
 * Usage: fuzz SECONDS SEED FOLDER   (FOLDER: seed.pem, and room for the files read)
 */
#include "../../../console-c/src/aaa.c"

#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <time.h>

#include "ask.h"
#include "files.h"
#include "radius.h"
#include "tacacs.h"
#include "tls.h"

static uint64_t rs;
static uint32_t rnd(uint32_t below)
{
	rs ^= rs << 13;
	rs ^= rs >> 7;
	rs ^= rs << 17;
	return (uint32_t)(rs >> 32) % below;
}

#define MUST(x) \
	do { \
		if (!(x)) { \
			fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); \
			abort(); \
		} \
	} while (0)

/* in, changed a little: bits, bytes, runs taken out, doubled or put in, the end cut. */
static uint8_t *mutate(const uint8_t *in, size_t n, size_t max, size_t *out)
{
	uint8_t *b = malloc(n + 4096 + 1);
	MUST(b != NULL);
	memcpy(b, in, n);
	for (uint32_t k = rnd(6); k > 0; k--) {
		size_t at = n > 0 ? rnd((uint32_t)n) : 0, len = rnd(rnd(4) == 0 ? 300 : 8) + 1;
		if (len > n - at)
			len = n - at;
		switch (rnd(7)) {
		case 0:
			if (n > 0)
				b[at] ^= (uint8_t)(1 << rnd(8));
			break;
		case 1:
			if (n > 0)
				b[at] = (uint8_t)rnd(256);
			break;
		case 2:
			if (n > 0)
				b[at] = (uint8_t[]){0, 1, 2, 0x7f, 0x80, 0xff}[rnd(6)];
			break;
		case 3:
			memmove(b + at, b + at + len, n - at - len);
			n -= len;
			break;
		case 4:
			if (n + len <= max) {
				memmove(b + at + len, b + at, n - at);
				n += len;
			}
			break;
		case 5:
			n = at;
			break;
		case 6:
			for (size_t i = 0; n < max && i < len; i++)
				b[n++] = (uint8_t)rnd(256);
			break;
		}
	}
	uint8_t *exact = malloc(n > 0 ? n : 1);
	MUST(exact != NULL);
	memcpy(exact, b, n);
	free(b);
	*out = n;
	return exact;
}

static void md5(uint8_t out[16], const void *const p[], const size_t n[], int parts)
{
	EVP_MD_CTX *m = EVP_MD_CTX_new();
	MUST(m != NULL && EVP_DigestInit_ex(m, EVP_md5(), NULL) == 1);
	for (int i = 0; i < parts; i++)
		EVP_DigestUpdate(m, p[i], n[i]);
	EVP_DigestFinal_ex(m, out, NULL);
	EVP_MD_CTX_free(m);
}

static void sign(uint8_t *r, size_t n, const uint8_t *req, uint8_t out[16])
{
	md5(out, (const void *const[]){r, req + 4, r + 20, "k3y"}, (const size_t[]){4, 16, n - 20, 3}, 4);
}

static unsigned long yes_radius, yes_tacacs, runs, parsed, configs, pairs;

static void fuzz_radius(void)
{
	uint8_t req[RADIUS_REQ_MAX], seed[600] = {2, 0};
	const struct bytes key = {"k3y", 3};
	uint8_t ra[16];
	for (int i = 0; i < 16; i++)
		ra[i] = (uint8_t)rnd(256);
	size_t un = rnd(260), pn = rnd(135);
	uint8_t *u = malloc(un + 1), *p = malloc(pn + 1);
	memset(u, 'u', un);
	memset(p, 'p', pn);
	size_t rn = radius_request(req, key, (struct bytes){u, un}, (struct bytes){p, pn}, (struct bytes){"", 0},
				   (struct bytes){"h", 1}, ra, 7);
	free(u);
	free(p);
	MUST((rn == 0) == (un > 253 || pn > 128));
	if (rn == 0)
		return;
	static const uint8_t codes[] = {2, 2, 2, 3, 11, 5};
	seed[0] = codes[rnd(6)];
	seed[1] = 7;
	size_t n = 20;
	bool ma = rnd(4) != 0;
	size_t at = 0;
	for (uint32_t k = rnd(4); k > 0; k--) {
		size_t l = rnd(60);
		seed[n] = rnd(2) ? 18 : (uint8_t)rnd(256);
		seed[n + 1] = (uint8_t)(l + 2);
		n += l + 2;
	}
	if (ma) {
		seed[n] = 80;
		seed[n + 1] = 18;
		at = n + 2;
		n += 18;
	}
	/* changed before it is signed, after, or both */
	uint8_t *r;
	size_t m = n;
	seed[2] = (uint8_t)(n >> 8);
	seed[3] = (uint8_t)n;
	if (ma) {
		uint8_t whole[600];
		memcpy(whole, seed, n);
		memcpy(whole + 4, req + 4, 16);
		HMAC(EVP_md5(), "k3y", 3, whole, n, seed + at, NULL);
	}
	r = rnd(2) ? mutate(seed, n, 5000, &m) : memcpy(malloc(n), seed, n);
	if (m >= 20 && rnd(4) != 0) {
		if (rnd(8) != 0) {
			r[2] = (uint8_t)(m >> 8);
			r[3] = (uint8_t)m;
		}
		sign(r, m, req, r + 4);
	}
	bool need = rnd(2) == 0;
	struct bytes msg;
	enum radius_answer a = radius_answer(r, m, req, key, need, &msg);
	if (msg.n > 0)
		MUST((const uint8_t *)msg.p >= r + 20 && (const uint8_t *)msg.p + msg.n <= r + m);
	if (a != RADIUS_NOT) {
		uint8_t sum[16];
		MUST(m >= 20 && m <= RADIUS_RESP_MAX && r[1] == 7);
		sign(r, m, req, sum);
		MUST(memcmp(sum, r + 4, 16) == 0);
	}
	if (a == RADIUS_YES) {
		yes_radius++;
		MUST(r[0] == 2);
		size_t found = 0;
		for (size_t i = 20; i + 1 < m; i += r[i + 1])
			if (r[i] == 80)
				found = i + 2;
		MUST(found > 0 || !need);
		if (found > 0) {
			uint8_t sum[16], *w = malloc(m);
			memcpy(w, r, m);
			memcpy(w + 4, req + 4, 16);
			memset(w + found, 0, 16);
			HMAC(EVP_md5(), "k3y", 3, w, m, sum, NULL);
			MUST(memcmp(sum, r + found, 16) == 0);
			free(w);
		}
	}
	free(r);
}

static void fuzz_tacacs(void)
{
	static const uint8_t session[4] = {1, 2, 3, 4};
	const struct bytes key = {"k3y", 3};
	bool tls = rnd(3) == 0;
	uint8_t hdr[TACACS_HDR] = {0xc1, 1, 2, tls ? 1 : 0, 1, 2, 3, 4};
	size_t ml = rnd(100), dl = rnd(3) ? 0 : rnd(100), n = 6 + ml + dl, m;
	uint8_t body[300] = {(uint8_t)(rnd(3) ? 1 : rnd(256)), 0, 0, (uint8_t)ml, 0, (uint8_t)dl};
	uint8_t *b = mutate(body, n, 5000, &m);
	hdr[10] = (uint8_t)(m >> 8);
	hdr[11] = (uint8_t)m;
	if (rnd(4) == 0)
		hdr[rnd(12)] = (uint8_t)rnd(256);
	size_t want = tacacs_reply_len(hdr, session);
	if (want == 0) {
		free(b);
		return;
	}
	MUST(want >= 6 && want <= TACACS_BODY_MAX && memcmp(hdr + 4, session, 4) == 0 && hdr[2] == 2);
	if (want != m) { /* the caller always reads that many */
		b = realloc(b, want);
		if (want > m)
			memset(b + m, 0, want - m);
		m = want;
	}
	uint8_t *plain = malloc(m);
	memcpy(plain, b, m);
	if (!(hdr[3] & 1)) { /* its pad, by OpenSSL */
		uint8_t h[16];
		for (size_t i = 0; i < m; i += 16) {
			md5(h, (const void *const[]){hdr + 4, "k3y", hdr, hdr + 2, h},
			    (const size_t[]){4, 3, 1, 1, 16}, i > 0 ? 5 : 4);
			for (size_t j = 0; j < 16 && i + j < m; j++)
				b[i + j] ^= h[j];
		}
	}
	struct bytes msg;
	int status;
	enum tacacs_answer a = tacacs_reply(hdr, b, m, key, tls, &msg, &status);
	if (msg.n > 0)
		MUST((const uint8_t *)msg.p >= b + 6 && (const uint8_t *)msg.p + msg.n <= b + m);
	if (a == TACACS_YES) {
		yes_tacacs++;
		MUST(plain[0] == 1 && tls == ((hdr[3] & 1) != 0));
		MUST(6 + (size_t)plain[2] * 256 + plain[3] + (size_t)plain[4] * 256 + plain[5] == m);
	}
	free(plain);
	free(b);
}

/* A question to a helper. */
static void fuzz_ask(void)
{
	uint8_t raw[2000];
	struct wire_out w = {.p = raw, .cap = sizeof raw};
	uint32_t servers = rnd(4);
	wire_puts(&w, rnd(2) ? "radius" : "tacacs");
	wire_puts(&w, rnd(2) ? "tls" : "");
	wire_puts(&w, "secret");
	wire_puts(&w, rnd(2) ? "name" : "");
	wire_puts(&w, rnd(2) ? "1" : "");
	wire_putn(&w, 3);
	wire_putn(&w, 15000);
	wire_putn(&w, servers);
	for (uint32_t i = 0; i < servers; i++)
		wire_puts(&w, "192.0.2.1:49");
	for (int i = 0; i < 3; i++)
		wire_puts(&w, "text");
	struct aaafiles files = {{'+', (char *)(uintptr_t)"CA", 2}, {rnd(2) ? '-' : '!', NULL, 0}};
	for (uint32_t i = rnd(4); i > 0; i--) {
		aaafiles_put(raw + w.len, &files);
		w.len += aaafiles_size(&files);
	}
	size_t m;
	uint8_t *b = mutate(raw, w.len, AAA_ASK_MAX, &m);
	struct question *q = calloc(1, sizeof *q);
	q->raw = b;
	if (ask_parse(q, m)) {
		parsed++;
		MUST(q->nservers >= 1 && q->nservers <= AAA_MAX_SERVERS && q->secret_len <= AAA_SECRET_MAX);
		MUST(q->timeout > 0 && q->timeout <= 10000 && q->deadline <= conn_now() + 60000);
		const uint8_t *end = q->raw + m;
		MUST(q->tls ? q->nfiles == 1 || q->nfiles == 2 : q->nfiles == 0);
		const struct aaafile *last = &q->files[q->nfiles > 0 ? q->nfiles - 1 : 0].client;
		MUST(q->tls ? (const uint8_t *)last->p + last->n == end : (const uint8_t *)q->from.p + q->from.n == end);
		MUST(q->user.n <= AAA_FIELD_MAX && q->pw.n <= AAA_FIELD_MAX);
	}
	free(q);
	/* and a helper's answer */
	uint8_t ans[600] = {(uint8_t) "YNUERBX"[rnd(7)]};
	struct wire_out o = {.p = ans, .cap = sizeof ans, .len = 1};
	wire_puts(&o, "192.0.2.1:49");
	wire_puts(&o, "some \x1b[31m text\n\xc3\xa9");
	wire_putn(&o, (long)rnd(70000));
	wire_puts(&o, rnd(2) ? "" : "the CA: \x1b no");
	free(b);
	b = mutate(ans, o.len, AAA_ANSWER_MAX + 50, &m);
	struct buf in = {0}, server = {0}, text = {0}, stale = {0};
	buf_add(&in, b, m);
	long shake = 0;
	char k = parse_answer(&in, &server, &text, &shake, &stale);
	MUST(k == 0 || (shake >= 0 && shake <= AAA_SHAKE_MAX));
	MUST(k == 0 || (m > 0 && k == (char)b[0] && strchr("YNUERB", k) != NULL));
	buf_free(&in);
	buf_free(&server);
	buf_free(&text);
	buf_free(&stale);
	free(b);
	/* a server's name */
	static const char some[] = "[]:.:a1%\\ \x80";
	char s[24], host[24];
	size_t n = rnd(sizeof s);
	for (size_t i = 0; i < n; i++)
		s[i] = some[rnd(sizeof some - 1)];
	s[n] = '\0';
	const char *port;
	if (aaa_split(s, host, &port))
		MUST(port > s && port <= s + n && strlen(host) < n);
}

static char dir[200], path[260];
static void put_file(const char *name, const uint8_t *b, size_t n)
{
	snprintf(path, sizeof path, "%s/%s", dir, name);
	FILE *f = fopen(path, "w");
	MUST(f != NULL && fwrite(b, 1, n, f) == n && fclose(f) == 0);
}

static void fuzz_config(void)
{
	static const char *const seeds[] = {
		"{\"mode\":\"radius\",\"servers\":[\"192.0.2.9:1812\",\"[2001:db8::1]:1812\"],\"secret\":\"s\\u0000\\ud83d\\ude00x\","
		"\"timeout_s\":2,\"ma_optional\":true}",
		"{\"mode\":\"tacacs\",\"servers\":[\"a:300\"],\"transport\":\"tls\",\"server_name\":\"n.test\",\"timeout_s\":10}",
		"{\"mode\":\"off\",\"servers\":null,\"secret\":\"\"}",
	};
	const char *s = seeds[rnd(3)];
	size_t m;
	uint8_t *b = mutate((const uint8_t *)s, strlen(s), 4000, &m);
	put_file("aaa.json", b, m);
	free(b);
	static struct aaacfg c, d;
	char err[1024];
	if (aaacfg_load(path, &c, err, sizeof err) != 0)
		return;
	configs++;
	/* written again, it is the same */
	MUST(aaacfg_save(path, &c, err, sizeof err) == 0 && aaacfg_load(path, &d, err, sizeof err) == 0);
	MUST(c.mode == d.mode && c.nservers == d.nservers && strcmp(c.secret, d.secret) == 0 &&
	     c.tls == d.tls && c.timeout_s == d.timeout_s && c.ma_optional == d.ma_optional);
	struct buf j = {0};
	char warning[400];
	aaacfg_left_out(&c, (long)rnd(AAA_SHAKE_MAX + 1), warning, sizeof warning);
	aaacfg_json(&j, &c, "{}", warning, NULL);
	MUST(strstr(buf_str(&j), "\"secret\"") == NULL);
	buf_free(&j);
}

static uint8_t pem[65536];
static size_t npem;
static void fuzz_files(void)
{
	size_t m, k;
	uint8_t *b = mutate(pem, npem, sizeof pem, &m), *key = rnd(2) ? mutate(pem, npem, sizeof pem, &k) : NULL;
	char err[1024] = "";
	struct buf w = {0}, i = {0};
	if (files_set_cert(dir, (char *)b, m, (char *)key, key != NULL ? k : 0, tls_takes, &w, err, sizeof err) == 0) {
		pairs++;
		MUST(files_check_client(dir, tls_takes, err, sizeof err) == 0); /* what was written loads */
	} else {
		MUST(err[0] != '\0' && strlen(err) < sizeof err);
	}
	files_set_ca(dir, (char *)b, m, err, sizeof err);
	put_file("aaa-client.pem", b, m);
	files_info(dir, &i);
	MUST(i.len > 2 && i.p[i.len - 1] == '}');
	files_check_ca(dir, err, sizeof err);
	files_check_client(dir, tls_takes, err, sizeof err);
	buf_free(&w);
	buf_free(&i);
	free(b);
	free(key);
}

int main(int argc, char **argv)
{
	if (argc != 4)
		return 2;
	time_t end = time(NULL) + atoi(argv[1]);
	rs = strtoull(argv[2], NULL, 10) * 0x9e3779b97f4a7c15u + 1;
	snprintf(dir, sizeof dir, "%s", argv[3]);
	snprintf(path, sizeof path, "%s/seed.pem", dir);
	FILE *f = fopen(path, "r");
	MUST(f != NULL && (npem = fread(pem, 1, sizeof pem, f)) > 0);
	fclose(f);
	while (time(NULL) < end) {
		for (int i = 0; i < 200; i++) {
			fuzz_radius();
			fuzz_tacacs();
			fuzz_ask();
			runs++;
		}
		for (int i = 0; i < 4; i++) {
			fuzz_config();
			fuzz_files();
		}
	}
	printf("ok   seed %s: %lu rounds; accepted %lu RADIUS, %lu TACACS+; %lu questions, %lu settings, %lu pairs read\n",
	       argv[2], runs, yes_radius, yes_tacacs, parsed, configs, pairs);
	MUST(yes_radius > 0 && yes_tacacs > 0 && parsed > 0 && configs > 0 && pairs > 0);
	return 0;
}
