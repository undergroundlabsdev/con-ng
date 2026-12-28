/* SPDX-License-Identifier: GPL-2.0-only */
/* con-ups and con-ups-tls (CON_AAA's folder has them) with a NUT server of this file's own, whose
 * manners each test sets: the lines told, and what the server was sent. A real upsd is Go's
 * real_test.go. */
#include "t.h"

#include <arpa/inet.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <poll.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <sys/socket.h>
#include <time.h>

#include "nut.h"

/* ---- the words ---- */

TEST(words)
{
	char b[300], s[10];
	CHECK(nut_quote("a \"b\"\\", b, sizeof b));
	CHECK_STR(b, "\"a \\\"b\\\"\\\\\"");
	CHECK(!nut_quote("12345678", s, sizeof s));
	CHECK(nut_value("VAR ups ups.status \"OL CHRG\"", "ups", "ups.status", b, sizeof b));
	CHECK_STR(b, "OL CHRG");
	CHECK(nut_value("VAR \"a b\" x \"q\\\"\\\\\"", "a b", "x", b, sizeof b));
	CHECK_STR(b, "q\"\\");
	static const char *const no[] = {"VAR ups ups.status OL", "VAR ups ups.status \"OL", "VAR ups ups.status \"OL\" x", "VAR other ups.status \"OL\"",
					 "VAR ups ups.statu \"OL\"", "", "VAR ups ups.status \"OL\\\""};
	for (size_t i = 0; i < sizeof no / sizeof no[0]; i++)
		if (!CHECK(!nut_value(no[i], "ups", "ups.status", b, sizeof b)))
			fprintf(stderr, "  %s\n", no[i]);
	CHECK_INT(nut_number("97", 100), 97);
	CHECK_INT(nut_number("97.5", 100), 97);
	CHECK_INT(nut_number("0", 100), 0);
	CHECK_INT(nut_number("101", 100), -1);
	CHECK_INT(nut_number("-1", 100), -1);
	CHECK_INT(nut_number("+1", 100), -1);
	CHECK_INT(nut_number("", 100), -1);
	CHECK_INT(nut_number("1x", 100), -1);
	CHECK_INT(nut_number("99999999999999999999", 100), -1);
	nut_clean("a\tb\xc3\xa4" "c", b, 100);
	CHECK_STR(b, "a?b?c");
	CHECK(nut_ups("UPS rack \"The rack\"", b, sizeof b));
	CHECK_STR(b, "rack");
	CHECK(!nut_ups("UPS rack", b, sizeof b));
}

/* ---- a server ---- */

struct server {
	int fd, port;
	bool offers, behind, silent, hang_shake, weak, plain_after; /* plain_after: offers no encryption the second time */
	const char *status, *raw; /* raw: the answer to every GET VAR */
	bool deny_login;
	SSL_CTX *ctx;
	char fp[97];
	pthread_mutex_t mu;
	char got[8192]; /* every line it was sent; "+" for a connection */
	int conns, in_shake; /* STARTTLS answered, and the handshake not begun */
	bool crossed; /* two in a handshake at once */
};

struct one {
	struct server *s;
	int fd;
};

static void note(struct server *s, const char *line)
{
	pthread_mutex_lock(&s->mu);
	size_t n = strlen(s->got);
	snprintf(s->got + n, sizeof s->got - n, "%s\n", line);
	pthread_mutex_unlock(&s->mu);
}

static bool was_sent(struct server *s, const char *line)
{
	pthread_mutex_lock(&s->mu);
	bool yes = strstr(s->got, line) != NULL;
	pthread_mutex_unlock(&s->mu);
	return yes;
}

static void answer(struct one *o, SSL *ssl, const char *text)
{
	size_t n = strlen(text);
	if (ssl != NULL)
		(void)SSL_write(ssl, text, (int)n);
	else
		(void)!send(o->fd, text, n, MSG_NOSIGNAL);
}

static atomic_int serving; /* connections open at the servers */

static void *serve(void *arg)
{
	struct one *o = arg;
	struct server *s = o->s;
	SSL *ssl = NULL;
	char b[2048], line[600];
	size_t have = 0;
	pthread_mutex_lock(&s->mu);
	int me = ++s->conns;
	pthread_mutex_unlock(&s->mu);
	note(s, "+");
	for (;;) {
		char *nl;
		while ((nl = memchr(b, '\n', have)) == NULL) {
			ssize_t k = ssl != NULL ? SSL_read(ssl, b + have, (int)(sizeof b - have)) : recv(o->fd, b + have, sizeof b - have, 0);
			if (k <= 0)
				goto out;
			have += (size_t)k;
		}
		size_t n = (size_t)(nl - b);
		snprintf(line, sizeof line, "%.*s", (int)n, b);
		have -= n + 1;
		memmove(b, nl + 1, have);
		note(s, line);
		if (s->silent)
			continue;
		if (strcmp(line, "STARTTLS") == 0) {
			if (!s->offers || (s->plain_after && me > 1)) {
				answer(o, ssl, "ERR FEATURE-NOT-CONFIGURED\n");
				continue;
			}
			answer(o, ssl, s->behind ? "OK STARTTLS\nVAR ups ups.status \"OB LB\"\n" : "OK STARTTLS\n");
			pthread_mutex_lock(&s->mu);
			s->crossed = s->crossed || s->in_shake++ > 0;
			pthread_mutex_unlock(&s->mu);
			if (s->hang_shake) {
				while (recv(o->fd, b, sizeof b, 0) > 0)
					;
				goto out;
			}
			usleep(300000); /* long enough for another to come */
			/* (not after the handshake: its last message is the client's, which goes on at once) */
			pthread_mutex_lock(&s->mu);
			s->in_shake--;
			pthread_mutex_unlock(&s->mu);
			ssl = SSL_new(s->ctx);
			SSL_set_fd(ssl, o->fd);
			if (SSL_accept(ssl) != 1)
				goto out;
		} else if (strncmp(line, "GET VAR ", 8) == 0) {
			char r[800], *var = strrchr(line, ' ') + 1, *end = var - 1;
			*end = '\0';
			const char *v = strcmp(var, "ups.status") == 0 ? s->status : strcmp(var, "battery.charge") == 0 ? "64.0" :
					strcmp(var, "battery.runtime") == 0 ? "1380" : strcmp(var, "ups.mfr") == 0 ? "ACME" : strcmp(var, "ups.model") == 0 ? "P\\\"1" : NULL;
			if (s->raw != NULL)
				snprintf(r, sizeof r, "%s", s->raw);
			else if (v == NULL)
				snprintf(r, sizeof r, "ERR VAR-NOT-SUPPORTED\n");
			else
				snprintf(r, sizeof r, "VAR %s %s \"%s\"\n", line + 8, var, v);
			answer(o, ssl, r);
		} else if (strcmp(line, "LIST UPS") == 0) {
			answer(o, ssl, "BEGIN LIST UPS\nUPS ups \"The rack\"\n");
			answer(o, ssl, "UPS other \"x\"\nEND LIST UPS\n");
		} else if (strncmp(line, "LOGIN", 5) == 0 && s->deny_login) {
			answer(o, ssl, "ERR ACCESS-DENIED\n");
		} else {
			answer(o, ssl, "OK\n");
		}
	}
out:
	if (ssl != NULL)
		SSL_free(ssl);
	close(o->fd);
	note(s, "-");
	free(o);
	serving--;
	return NULL;
}

static void *listening(void *arg)
{
	struct server *s = arg;
	for (;;) {
		int fd = accept(s->fd, NULL, NULL);
		pthread_t t;
		if (fd < 0)
			return NULL;
		struct one *o = malloc(sizeof *o);
		*o = (struct one){s, fd};
		serving++;
		pthread_create(&t, NULL, serve, o);
		pthread_detach(t);
	}
}

static void certificate(struct server *s)
{
	EVP_PKEY *k = EVP_RSA_gen(2048); /* as a NAS has it */
	X509 *x = X509_new();
	unsigned char sum[64];
	unsigned n = 0;
	ASN1_INTEGER_set(X509_get_serialNumber(x), 1);
	X509_gmtime_adj(X509_getm_notBefore(x), -3600);
	ASN1_TIME_set_string_X509(X509_getm_notAfter(x), "20360102000000Z");
	X509_NAME *name = X509_NAME_new();
	X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (const unsigned char *)"nas", -1, -1, 0);
	X509_set_subject_name(x, name);
	X509_set_issuer_name(x, name);
	X509_NAME_free(name);
	X509_set_pubkey(x, k);
	X509_sign(x, k, EVP_sha256());
	s->ctx = SSL_CTX_new(TLS_server_method());
	SSL_CTX_use_certificate(s->ctx, x);
	SSL_CTX_use_PrivateKey(s->ctx, k);
	if (s->weak)
		SSL_CTX_set1_groups_list(s->ctx, "X25519:P-256");
	X509_digest(x, EVP_sha384(), sum, &n);
	for (unsigned i = 0; i < n; i++)
		snprintf(s->fp + 2 * i, 3, "%02x", sum[i]);
	X509_free(x);
	EVP_PKEY_free(k);
}

static void start_server(struct server *s)
{
	struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
	socklen_t n = sizeof a;
	pthread_t t;
	signal(SIGPIPE, SIG_IGN);
	pthread_mutex_init(&s->mu, NULL);
	if (s->status == NULL)
		s->status = "OL CHRG";
	if (s->offers)
		certificate(s);
	s->fd = socket(AF_INET, SOCK_STREAM, 0);
	CHECK_INT(bind(s->fd, (struct sockaddr *)&a, sizeof a), 0);
	CHECK_INT(listen(s->fd, 8), 0);
	getsockname(s->fd, (struct sockaddr *)&a, &n);
	s->port = ntohs(a.sin_port);
	pthread_create(&t, NULL, listening, s);
	pthread_detach(t);
}

/* ---- the program ---- */

struct prog {
	pid_t pid;
	int in, out;
	char text[16384];
	size_t n;
};

static void start_prog(struct prog *p, const char *name, const char *what)
{
	int in[2], out[2];
	char path[600];
	*p = (struct prog){0};
	snprintf(path, sizeof path, "%s/%s", getenv("CON_AAA") != NULL ? getenv("CON_AAA") : "build/check", name);
	REQUIRE(pipe2(in, O_CLOEXEC) == 0 && pipe2(out, O_CLOEXEC) == 0);
	p->pid = fork();
	if (p->pid == 0) {
		dup2(in[0], 0);
		dup2(out[1], 1);
		setenv("CON_UPS_LIMIT_MS", "3000", 0);
		setenv("CON_UPS_SECOND_MS", "20", 1);
		execl(path, name, what, NULL);
		_exit(126);
	}
	close(in[0]);
	close(out[1]);
	p->in = in[1];
	p->out = out[0];
}

__attribute__((format(printf, 2, 3))) static void put(struct prog *p, const char *fmt, ...)
{
	char b[2048];
	va_list ap;
	va_start(ap, fmt);
	int n = vsnprintf(b, sizeof b, fmt, ap);
	va_end(ap);
	(void)!write(p->in, b, (size_t)n);
}

/* Read until text is there; false: it did not come, or the program ended. */
static bool comes(struct prog *p, const char *text)
{
	for (int i = 0; i < 200; i++) {
		if (strstr(p->text, text) != NULL)
			return true;
		struct pollfd f = {.fd = p->out, .events = POLLIN};
		if (poll(&f, 1, 100) <= 0)
			continue;
		ssize_t k = read(p->out, p->text + p->n, sizeof p->text - 1 - p->n);
		if (k <= 0)
			break;
		p->n += (size_t)k;
		p->text[p->n] = '\0';
	}
	if (strstr(p->text, text) != NULL)
		return true;
	fprintf(stderr, "  not told: %s\n  but:\n%s", text, p->text);
	return false;
}

/* The end of the program: its exit code. */
static int ends(struct prog *p)
{
	int st = 0;
	close(p->in);
	for (int i = 0; i < 100; i++) {
		if (waitpid(p->pid, &st, WNOHANG) == p->pid) {
			for (int k = 0; k < 200 && serving > 0; k++)
				usleep(50000); /* the servers see it, and let go of theirs */
			return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
		}
		usleep(50000);
	}
	kill(p->pid, SIGKILL);
	waitpid(p->pid, &st, 0);
	return -2;
}

#define CLEAR(n, port, name, user, pw, flags) "%d\n127.0.0.1\n%d\n%s\nclear\n\n%s\n%s\n%s\n", n, port, name, user, pw, flags
#define TLS(n, port, cert, flags) "%d\n127.0.0.1\n%d\nups\ntls\n%s\nmon\nsecret\n%s\n", n, port, cert, flags

TEST(clear)
{
	static struct server s = {.status = "OB LB"};
	struct prog p;
	start_server(&s);
	start_prog(&p, "con-ups", "watch");
	put(&p, CLEAR(0, s.port, "ups", "", "", "00"));
	put(&p, "go\n");
	CHECK(comes(&p, "o 0 0\nl 0 \na 0 -1\tACME\tP\"1\nr 0 1 64 1380 OB LB\nr 0 0 64 1380 OB LB\nr 0 0 "));
	CHECK(was_sent(&s, "+\nSTARTTLS\nGET VAR \"ups\" ups.status\nGET VAR \"ups\" battery.charge\nGET VAR \"ups\" battery.runtime\nGET VAR \"ups\" ups.mfr\n"));
	/* what does not change is asked for once */
	CHECK(was_sent(&s, "battery.charge.low\nGET VAR \"ups\" ups.status\nGET VAR \"ups\" battery.charge\nGET VAR \"ups\" battery.runtime\nGET VAR \"ups\" ups.status"));
	CHECK_INT(ends(&p), 0);
}

/* The longest names there may be (upscfg.h) come whole. */
TEST(the_longest_names)
{
	static struct server s = {0};
	struct prog p;
	char name[64], user[64], pw[129], want[600];
	memset(name, 'n', 63);
	memset(user, 'u', 63);
	memset(pw, 'p', 128);
	name[63] = user[63] = pw[128] = '\0';
	start_server(&s);
	start_prog(&p, "con-ups", "watch");
	put(&p, CLEAR(0, s.port, name, user, pw, "11"));
	put(&p, "go\n");
	CHECK(comes(&p, "r 0 1 "));
	snprintf(want, sizeof want, "USERNAME \"%s\"\nPASSWORD \"%s\"\nLOGIN \"%s\"\nGET VAR \"%s\" ups.status\n", user, pw, name, name);
	CHECK(was_sent(&s, want));
	CHECK_INT(ends(&p), 0);
}

TEST(how_often)
{
	static struct server s = {0};
	struct prog p;
	start_server(&s);
	setenv("CON_UPS_LIMIT_MS", "3000", 1);
	start_prog(&p, "con-ups", "watch");
	put(&p, CLEAR(1, s.port, "ups", "", "", "00"));
	put(&p, "go\n");
	CHECK(comes(&p, "r 1 1 "));
	put(&p, "every 1 1000 300\n"); /* 20 s */
	usleep(700000);
	size_t n = p.n;
	struct pollfd f = {.fd = p.out, .events = POLLIN};
	CHECK_INT(poll(&f, 1, 600), 0);
	put(&p, "every 1 1 300\n");
	CHECK(comes(&p, "r 1 0 "));
	CHECK(p.n > n);
	CHECK_INT(ends(&p), 0);
}

TEST(a_password_in_clear_only_if_that_is_allowed)
{
	static struct server s = {0}, no = {.deny_login = true};
	struct prog p;
	start_server(&s);
	start_server(&no);
	start_prog(&p, "con-ups", "watch");
	put(&p, CLEAR(0, s.port, "ups", "mon", "secret", "10"));
	put(&p, CLEAR(1, no.port, "my \"ups\"", "m\\n", "sec ret", "11"));
	put(&p, "go\n");
	CHECK(comes(&p, "l 0 not logged in: the password does not go over a link in clear\n"));
	CHECK(comes(&p, "r 0 1 "));
	CHECK(comes(&p, "l 1 not logged in: the server refuses it (ACCESS-DENIED)\n"));
	CHECK(comes(&p, "r 1 1 ")); /* read all the same */
	CHECK(!was_sent(&s, "secret") && !was_sent(&s, "USERNAME"));
	CHECK(was_sent(&no, "USERNAME \"m\\\\n\"\nPASSWORD \"sec ret\"\nLOGIN \"my \\\"ups\\\"\"\nGET VAR \"my \\\"ups\\\"\" ups.status\n"));
	CHECK_INT(ends(&p), 0);
}

TEST(a_server_in_clear_that_has_encryption)
{
	static struct server s = {.offers = true};
	struct prog p;
	start_server(&s);
	start_prog(&p, "con-ups", "watch");
	put(&p, CLEAR(0, s.port, "ups", "mon", "secret", "11"));
	put(&p, "go\n");
	CHECK(comes(&p, "o 0 1\nl 0 not logged in: the server offers encryption now, and the password is no longer sent in clear\n"));
	CHECK(comes(&p, "r 0 1 "));
	CHECK(was_sent(&s, "+\nSTARTTLS\n"));
	CHECK(!was_sent(&s, "secret"));
	CHECK_INT(ends(&p), 0);
}

TEST(encrypted)
{
	static struct server s = {.offers = true};
	struct prog p;
	start_server(&s);
	start_prog(&p, "con-ups-tls", "watch");
	put(&p, TLS(0, s.port, s.fp, "10"));
	put(&p, "go\n");
	CHECK(comes(&p, "o 0 0\nl 0 ok\na 0 -1\tACME\tP\"1\nr 0 1 64 1380 OL CHRG\nr 0 0 "));
	CHECK(was_sent(&s, "STARTTLS\nUSERNAME \"mon\"\nPASSWORD \"secret\"\nLOGIN \"ups\"\n"));
	CHECK_INT(ends(&p), 0);
}

/* Not one of these is sent anything behind STARTTLS. */
TEST(servers_that_are_not_trusted)
{
	char other[97];
	memset(other, 'a', 96);
	other[96] = '\0';
	static struct server s[] = {{.offers = true}, {0}, {.offers = true, .behind = true}, {.offers = true, .weak = true}};
	static const char *const why[] = {"the server has another certificate than the accepted one", "the server offers no encryption (STARTTLS)",
					  "the server sent something in clear before the encryption began", "the server does not agree on encryption as strong as this unit uses"};
	for (int i = 0; i < 4; i++) {
		struct prog p;
		char want[300];
		start_server(&s[i]);
		start_prog(&p, "con-ups-tls", "watch");
		put(&p, TLS(0, s[i].port, i == 0 || !s[i].offers ? other : s[i].fp, "11"));
		put(&p, "go\n");
		snprintf(want, sizeof want, "f 0 %s", why[i]);
		CHECK(comes(&p, want));
		CHECK_INT(ends(&p), 0);
		CHECK(!was_sent(&s[i], "USERNAME") && !was_sent(&s[i], "GET"));
		CHECK(strstr(p.text, "r 0") == NULL);
	}
}

TEST(what_a_strange_server_says)
{
	static char endless[790];
	memset(endless, 'x', sizeof endless - 1);
	const struct {
		const char *raw, *why;
	} t[] = {{"HELLO\n", "the server's answer is no NUT server's"}, {endless, "the server's answer is no NUT server's"},
		 {"VAR ups ups.status \"\"\n", "the server tells no state of this UPS"}, {"ERR UNKNOWN-UPS\n", "the server knows no UPS of that name (UNKNOWN-UPS)"},
		 {"ERR DATA-STALE\n", "what the server knows of it is old (DATA-STALE)"}, {"ERR \x1b[31mred\n", "the server answered ?[31mred"}};
	for (size_t i = 0; i < sizeof t / sizeof t[0]; i++) {
		static struct server all[sizeof t / sizeof t[0]];
		struct server *k = &all[i];
		struct prog p;
		char want[200];
		k->raw = t[i].raw;
		start_server(k);
		start_prog(&p, "con-ups", "watch");
		put(&p, CLEAR(0, k->port, "ups", "", "", "00"));
		put(&p, "go\n");
		snprintf(want, sizeof want, "f 0 %s\n", t[i].why);
		CHECK(comes(&p, want));
		CHECK(strstr(p.text, "\nr 0") == NULL);
		CHECK_INT(ends(&p), 0);
	}
}

/* One server that hangs in the handshake, or says nothing, keeps nobody from the other. */
TEST(one_does_not_delay_the_other)
{
	static struct server bad = {.offers = true, .hang_shake = true}, good = {.status = "OB LB"};
	struct prog p;
	struct timespec a, b;
	start_server(&bad);
	start_server(&good);
	clock_gettime(CLOCK_MONOTONIC, &a);
	start_prog(&p, "con-ups-tls", "watch");
	put(&p, TLS(0, bad.port, bad.fp, "00"));
	put(&p, CLEAR(1, good.port, "ups", "", "", "00"));
	put(&p, "go\nevery 1 2\n");
	CHECK(comes(&p, "r 1 0 64 1380 OB LB\nr 1 0 64 1380 OB LB\nr 1 0 64 1380 OB LB\n"));
	clock_gettime(CLOCK_MONOTONIC, &b);
	CHECK(b.tv_sec - a.tv_sec < 3);
	CHECK(strstr(p.text, "f 0") == NULL);
	CHECK(comes(&p, "f 0 no answer in time\n"));
	CHECK_INT(ends(&p), 0);
}

TEST(one_handshake_at_a_time_at_a_server)
{
	static struct server s = {.offers = true};
	struct prog p;
	start_server(&s);
	start_prog(&p, "con-ups-tls", "watch");
	put(&p, TLS(0, s.port, s.fp, "00"));
	put(&p, TLS(1, s.port, s.fp, "00"));
	put(&p, "go\n");
	CHECK(comes(&p, "r 0 1 "));
	CHECK(comes(&p, "r 1 1 "));
	CHECK(!s.crossed);
	CHECK_INT(ends(&p), 0);
}

TEST(again_after_the_server_was_gone)
{
	static struct server s = {0};
	struct prog p;
	start_server(&s);
	int port = s.port;
	shutdown(s.fd, SHUT_RDWR);
	close(s.fd);
	usleep(100000);
	start_prog(&p, "con-ups", "watch");
	put(&p, CLEAR(0, port, "ups", "", "", "00"));
	put(&p, "go\n");
	CHECK(comes(&p, "f 0 connection refused\nf 0 connection refused\n"));
	struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK), .sin_port = htons((uint16_t)port)};
	int one = 1;
	pthread_t t;
	s.fd = socket(AF_INET, SOCK_STREAM, 0);
	setsockopt(s.fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
	REQUIRE(bind(s.fd, (struct sockaddr *)&a, sizeof a) == 0 && listen(s.fd, 8) == 0);
	pthread_create(&t, NULL, listening, &s);
	pthread_detach(t);
	CHECK(comes(&p, "r 0 1 "));
	CHECK_INT(ends(&p), 0);
}

/* While a shutdown waits it is tried again soon, also when the pause was begun before. */
TEST(sooner_when_it_counts)
{
	struct prog p;
	start_prog(&p, "con-ups", "watch");
	put(&p, "0\n127.0.0.1\n1\nups\nclear\n\n\n\n00\ngo\n");
	CHECK(comes(&p, "f 0 connection refused\nf 0 connection refused\nf 0 connection refused\nf 0 connection refused\nf 0 connection refused\n"));
	/* 160 seconds of pause now, of 20 ms: 3.2 s */
	struct timespec a, b;
	clock_gettime(CLOCK_MONOTONIC, &a);
	put(&p, "every 0 2 10\n");
	p.n = 0;
	p.text[0] = '\0';
	CHECK(comes(&p, "f 0 connection refused\nf 0 connection refused\nf 0 connection refused\nf 0 connection refused\n"));
	clock_gettime(CLOCK_MONOTONIC, &b);
	CHECK((b.tv_sec - a.tv_sec) * 1000 + (b.tv_nsec - a.tv_nsec) / 1000000 < 2500);
	CHECK_INT(ends(&p), 0);
}

/* Only an administrator ends it: once every 5 minutes, whatever the service says of the pauses. */
TEST(a_refused_server_is_left_in_peace)
{
	static struct server s = {.offers = true};
	char other[97];
	memset(other, 'a', 96);
	other[96] = '\0';
	struct prog p;
	start_server(&s);
	start_prog(&p, "con-ups-tls", "watch");
	put(&p, TLS(0, s.port, other, "11"));
	put(&p, "go\nevery 0 2 10\n"); /* in one piece: both count */
	struct timespec a, b;
	CHECK(comes(&p, "f 0 the server has another certificate than the accepted one\n"));
	clock_gettime(CLOCK_MONOTONIC, &a);
	put(&p, "every 0 2 10\n");
	p.n = 0;
	p.text[0] = '\0';
	CHECK(comes(&p, "f 0 the server has another certificate than the accepted one\n"));
	clock_gettime(CLOCK_MONOTONIC, &b);
	/* 300 seconds of 20 ms */
	CHECK((b.tv_sec - a.tv_sec) * 1000 + (b.tv_nsec - a.tv_nsec) / 1000000 >= 5800);
	CHECK_INT(ends(&p), 0);
}

/* What the service says in one piece with the configuration counts at once. */
TEST(told_with_the_configuration)
{
	struct prog p;
	start_prog(&p, "con-ups", "watch");
	struct timespec a, b;
	clock_gettime(CLOCK_MONOTONIC, &a);
	put(&p, "0\n127.0.0.1\n1\nups\nclear\n\n\n\n00\ngo\nevery 0 2 1\n");
	CHECK(comes(&p, "f 0 connection refused\nf 0 connection refused\nf 0 connection refused\nf 0 connection refused\nf 0 connection refused\n"));
	clock_gettime(CLOCK_MONOTONIC, &b);
	/* 4 pauses of one second, not of 10, 20, 40 and 80, of 20 ms: 3 s */
	CHECK((b.tv_sec - a.tv_sec) * 1000 + (b.tv_nsec - a.tv_nsec) / 1000000 < 2000);
	CHECK_INT(ends(&p), 0);
}

TEST(a_name_that_is_none)
{
	struct prog p;
	start_prog(&p, "con-ups", "watch");
	/* a label of 64 letters: no name server is asked */
	put(&p, "0\n%064d.invalid\n3493\nups\nclear\n\n\n\n00\ngo\n", 0);
	CHECK(comes(&p, "f 0 the server's name cannot be resolved\n"));
	CHECK_INT(ends(&p), 0);
}

TEST(tests)
{
	static struct server s = {.offers = true}, c = {0};
	struct prog p;
	char want[400];
	start_server(&s);
	start_server(&c);
	/* the certificate shown; nothing sent to a server whose one was not accepted */
	start_prog(&p, "con-ups-tls", "test");
	put(&p, TLS(1, s.port, "", "10"));
	put(&p, "go\n");
	snprintf(want, sizeof want, "c 1 %s 2036-01-02\tRSA 2048\tnas\nf 1 the server's certificate has not been accepted yet\n", s.fp);
	CHECK(comes(&p, want));
	CHECK_INT(ends(&p), 0);
	CHECK(!was_sent(&s, "USERNAME"));
	/* accepted */
	start_prog(&p, "con-ups-tls", "test");
	put(&p, TLS(0, s.port, s.fp, "10"));
	put(&p, "go\n");
	CHECK(comes(&p, "s 0\no 0 0\nl 0 ok\nn 0 ups\nn 0 other\na 0 -1\tACME\tP\"1\nr 0 1 64 1380 OL CHRG\n"));
	CHECK_INT(ends(&p), 0);
	CHECK(was_sent(&s, "LOGOUT"));
	/* in clear, and the certificate of a server that has one */
	start_prog(&p, "con-ups-tls", "test");
	put(&p, CLEAR(0, s.port, "ups", "", "", "00"));
	put(&p, "go\n");
	snprintf(want, sizeof want, "c 0 %s 2036-01-02\tRSA 2048\tnas\no 0 1\nl 0 \nn 0 ups\n", s.fp);
	CHECK(comes(&p, want));
	CHECK(comes(&p, "r 0 1 "));
	CHECK_INT(ends(&p), 0);
	/* and of one without */
	start_prog(&p, "con-ups-tls", "test");
	put(&p, CLEAR(0, c.port, "ups", "", "", "00"));
	put(&p, "go\n");
	CHECK(comes(&p, "o 0 0\nl 0 \nn 0 ups\nn 0 other\na 0 -1\tACME\tP\"1\nr 0 1 "));
	CHECK(strstr(p.text, "c 0") == NULL);
	CHECK_INT(ends(&p), 0);
}

/* Its memory's mark, read from outside: 1000, although it makes itself unreadable. */
TEST(the_first_to_go)
{
	static struct server s = {0};
	struct prog p;
	char path[64], b[16] = "";
	start_server(&s);
	start_prog(&p, "con-ups", "watch");
	put(&p, CLEAR(0, s.port, "ups", "", "", "00"));
	put(&p, "go\n");
	CHECK(comes(&p, "r 0 1 "));
	snprintf(path, sizeof path, "/proc/%d/oom_score_adj", (int)p.pid);
	int fd = open(path, O_RDONLY);
	CHECK(fd >= 0 && read(fd, b, sizeof b - 1) > 0);
	CHECK_STR(b, "1000\n");
	CHECK_INT(ends(&p), 0);
}
