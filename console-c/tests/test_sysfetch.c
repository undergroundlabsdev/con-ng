/* SPDX-License-Identifier: GPL-2.0-only */
/* test_sysfetch: a system's host key fetched and its offer asked for, as the Go service's
 * console/internal/sysport (fetch.go, probe_test.go). No test listens on the network: the
 * probe is given one end of a socket pair. */
#include "t.h"
#include "tpty.h"

#include <poll.h>
#include <sys/socket.h>
#include <sys/wait.h>

#include "sysfetch.h"
#include "sysport.h"
#include "sysproc.h"

#define TFIX_DIR "systems"
#include "tfix.h"

#define PINNED "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFh"

/* This program is also the probe: the service starts itself for it. */
__attribute__((constructor)) static void as_probe(void)
{
	char b[1000], *f[5];
	FILE *c = fopen("/proc/self/cmdline", "r");
	size_t n = c != NULL ? fread(b, 1, sizeof b - 1, c) : 0;
	int k = 0;
	if (c != NULL)
		fclose(c);
	b[n] = '\0';
	for (char *p = b; p < b + n && k < 5; p += strlen(p) + 1)
		f[k++] = p;
	if (k == 4 && strcmp(f[1], "probe") == 0)
		_exit(sysprobe_main(f[2], f[3]));
}

struct lists {
	const char *v[10];
};

static void u32(struct buf *b, size_t n)
{
	const char x[4] = {(char)(n >> 24), (char)(n >> 16), (char)(n >> 8), (char)n};
	buf_add(b, x, 4);
}

/* A packet with payload (Go's packet). */
static void packet(struct buf *b, const char *payload, size_t n)
{
	size_t pad = 8 - (5 + n) % 8;
	if (pad < 4)
		pad += 8;
	u32(b, 1 + n + pad);
	const char p = (char)pad;
	buf_add(b, &p, 1);
	buf_add(b, payload, n);
	buf_add(b, (const char[16]){0}, pad);
}

static void kexinit(struct buf *b, struct lists l)
{
	struct buf p = {0};
	buf_add(&p, "\x14", 1);
	buf_add(&p, (const char[16]){0}, 16);
	for (int i = 0; i < 10; i++) {
		const char *s = l.v[i] != NULL ? l.v[i] : "";
		u32(&p, strlen(s));
		buf_adds(&p, s);
	}
	buf_add(&p, (const char[5]){0}, 5);
	packet(b, p.p, p.len);
	buf_free(&p);
}

/* What the probe makes of a server that writes b. */
static const char *probe(struct buf *b, struct sysoffer *o, long ms)
{
	int s[2];
	char id[64] = "";
	socketpair(AF_UNIX, SOCK_STREAM, 0, s);
	CHECK(write(s[1], b->p, b->len) == (ssize_t)b->len);
	if (b->len > 0 && ms > 1000)
		shutdown(s[1], SHUT_WR);
	const char *why = sysprobe_ask(s[0], ms, o);
	if (o->software != NULL && o->software[0] != '\0') {
		CHECK(read(s[1], id, sizeof id - 1) > 0);
		CHECK_STR(id, "SSH-2.0-con-ng_probe\r\n");
	}
	close(s[0]);
	close(s[1]);
	buf_free(b);
	*b = (struct buf){0};
	return why;
}

static const char *offer(const struct sysoffer *o)
{
	static struct buf b;
	buf_free(&b);
	b = (struct buf){0};
	sysoffer_json(&b, o);
	return buf_str(&b);
}

TEST(probe_offers)
{
	struct sysoffer o = {0};
	struct buf b = {0};
	/* the lab's Cisco router: a line before its identification, then its offer */
	buf_adds(&b, "some text before\r\nSSH-1.99-Cisco-1.25\r\n");
	kexinit(&b, (struct lists){{"diffie-hellman-group1-sha1", "ssh-rsa", "aes128-cbc,3des-cbc,aes192-cbc,aes256-cbc",
				    "aes128-cbc,3des-cbc,aes192-cbc,aes256-cbc", "hmac-sha1,hmac-sha1-96,hmac-md5,hmac-md5-96",
				    "hmac-sha1,hmac-sha1-96,hmac-md5,hmac-md5-96", "none", "none"}});
	CHECK(probe(&b, &o, 5000) == NULL);
	CHECK_STR(offer(&o), "{\"software\":\"SSH-1.99-Cisco-1.25\",\"kex\":[\"diffie-hellman-group1-sha1\"],\"hostkeys\":[\"ssh-rsa\"],\"ciphers\":[\"aes128-cbc\",\"3des-cbc\",\"aes192-cbc\",\"aes256-cbc\"],\"macs\":[\"hmac-sha1\",\"hmac-sha1-96\",\"hmac-md5\",\"hmac-md5-96\"]}");
	sysoffer_free(&o);
	/* ciphers and MACs: what serves both ways */
	o = (struct sysoffer){0};
	buf_adds(&b, "SSH-2.0-x\r\n");
	kexinit(&b, (struct lists){{"curve25519-sha256", "ssh-ed25519", "aes256-ctr,aes128-ctr", "aes128-ctr", "hmac-sha2-256", "hmac-sha2-256,hmac-sha1"}});
	CHECK(probe(&b, &o, 5000) == NULL);
	CHECK_STR(offer(&o), "{\"software\":\"SSH-2.0-x\",\"kex\":[\"curve25519-sha256\"],\"hostkeys\":[\"ssh-ed25519\"],\"ciphers\":[\"aes128-ctr\"],\"macs\":[\"hmac-sha2-256\"]}");
	sysoffer_free(&o);
}

TEST(probe_refuses)
{
	char many[65 * 11 + 20] = "";
	for (int i = 0; i < 64; i++)
		strcat(many, "aes128-ctr,");
	strcat(many, "aes256-ctr");
	for (int i = 0; i < 11; i++) {
		struct sysoffer o = {0};
		struct buf b = {0};
		if (i > 0 && i < 9)
			buf_adds(&b, "SSH-2.0-x\r\n");
		switch (i) {
		case 0: buf_adds(&b, "HTTP/1.1 400 Bad Request\r\n\r\n"); break;
		case 1: packet(&b, "\x15", 1); break;
		case 2: kexinit(&b, (struct lists){{"curve25519-sha256", "ssh-ed25519", many, many, "hmac-sha1", "hmac-sha1"}}); break;
		case 3: kexinit(&b, (struct lists){{"curve25519-sha256\n<b>", "ssh-ed25519", "aes128-ctr", "aes128-ctr", "hmac-sha1", "hmac-sha1"}}); break;
		case 4: u32(&b, 1 << 20); buf_adds(&b, "xxxx"); break;
		case 5: break; /* it ends there */
		case 6: kexinit(&b, (struct lists){{"a,,b"}}); break;
		case 7: kexinit(&b, (struct lists){{"a"}}); b.len -= 20; break; /* cut short */
		case 8: { /* a list longer than the packet */
			char p[40] = {20};
			memset(p + 17, 0x7f, 4);
			packet(&b, p, sizeof p);
			break;
		}
		case 9:
			for (int k = 0; k < 21; k++)
				buf_adds(&b, "x\n");
			buf_adds(&b, "SSH-2.0-x\r\n");
			break;
		case 10:
			for (int k = 0; k < 40; k++)
				buf_adds(&b, "0123456789");
			break;
		}
		const char *why = probe(&b, &o, 5000);
		CHECK_STR(why != NULL ? why : "(taken)", "the system did not answer as an SSH server");
		sysoffer_free(&o);
	}
}

struct got {
	int n;
	char line[2000], err[400];
};

static void on_offer(void *arg, const struct sysoffer *o, const char *err)
{
	struct got *g = arg;
	g->n++;
	snprintf(g->line, sizeof g->line, "%s", o != NULL ? offer(o) : "");
	snprintf(g->err, sizeof g->err, "%s", err != NULL ? err : "");
}

static void on_line(void *arg, const char *line, const char *err)
{
	struct got *g = arg;
	g->n++;
	snprintf(g->line, sizeof g->line, "%s", line != NULL ? line : "");
	snprintf(g->err, sizeof g->err, "%s", err != NULL ? err : "");
}

static void until(struct loop *l, struct got *g)
{
	for (int i = 0; i < 50000 && g->n == 0; i++)
		loop_once(l, 10);
	CHECK_INT(g->n, 1);
}

TEST(probe_program)
{
	struct sysoffer o = {0};
	struct buf b = {0};
	struct loop *l = loop_new(NULL);
	struct got g = {0};
	char err[300], dir[4000], prog[4096];
	sysproc_min_kb = 0;
	sysproc_max_data = (size_t)-1; /* this program has the sanitizers */
	CHECK_STR(probe(&b, &o, 200) != NULL ? "i/o timeout" : "", "i/o timeout");
	/* nothing listens there (T_PROBE: this program, for the kernel here to run it) */
	const char *self = getenv("T_PROBE");
	struct sysprobe *p = sysprobe_start(l, self != NULL ? self : "/proc/self/exe", "127.0.0.1", 1, on_offer, &g, err, sizeof err);
	REQUIRE(p != NULL);
	until(l, &g);
	CHECK_STR(g.err, "dial tcp 127.0.0.1:1: connect: connection refused");
	/* what it answers is read back whole */
	snprintf(dir, sizeof dir, "%s", t_tmpdir());
	snprintf(prog, sizeof prog, "%s/probe", dir);
	const char *script = "#!/bin/sh\n[ \"$*\" = \"probe sw.test 22\" ] || exit 2\n"
			     "echo '{\"software\":\"SSH-2.0-x\",\"kex\":[\"k1\",\"k2\"],\"hostkeys\":[],\"ciphers\":[\"c\"],\"macs\":null}'\n";
	put(prog, script, strlen(script), 0755);
	g = (struct got){0};
	REQUIRE(sysprobe_start(l, prog, "sw.test", 22, on_offer, &g, err, sizeof err) != NULL);
	until(l, &g);
	CHECK_STR(g.err, "");
	CHECK(strstr(g.line, "\"kex\":[\"k1\",\"k2\"]") != NULL && strstr(g.line, "\"ciphers\":[\"c\"]") != NULL);
	/* too little memory: nothing started */
	sysproc_min_kb = 1L << 30;
	CHECK(sysprobe_start(l, prog, "sw.test", 22, on_offer, &g, err, sizeof err) == NULL);
	CHECK_STR(err, SYSPROC_NO_ROOM);
	loop_free(l);
}

static char logged[1000];
static void on_log(void *arg, const char *line)
{
	(void)arg;
	snprintf(logged, sizeof logged, "%s", line);
}

TEST(fetch)
{
	static const struct {
		const char *host, *pinned, *line, *err;
	} v[] = {
		{"ok.test", "", PINNED, ""},
		{"twice.test", "", "", "the client did not write one host key"},
		{"other.test", "", "", "the client did not write one host key"},
		{"dss.test", "", "", "the system's host key is of a type that is not pinned here (\"ssh-dss\")"},
		{"badopt.test", "", "", SYSPORT_OWN_OPTIONS},
		{"typechanged.test", "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQC7", "", SYSFETCH_KEY_GONE},
		{"typechanged.test", "", "", "Unable to negotiate with 192.0.2.1 port 22: no matching host key type found. Their offer: ssh-ed25519"},
		{"noanswer.test", "", "", "ssh: connect to host noanswer.test port 22: Connection refused"},
		{"silent.test", "", "", "exit status 3"},
		{"nothing.test", "", "", "no host key was received"},
	};
	struct loop *l = loop_new(NULL);
	char dir[4000], client[4096], err[300];
	snprintf(dir, sizeof dir, "%s", t_tmpdir());
	snprintf(client, sizeof client, "%s/ssh", dir);
	const char *script =
		"#!/bin/sh\nfor a; do case $a in UserKnownHostsFile=*) k=${a#*=};; esac; h=$a; done\n"
		"p='con-ng-system-101 " PINNED "'\ncase ${h%%.*} in\n"
		"ok) echo \"$p\" >>\"$k\"; echo 'x@h: Permission denied (publickey).' >&2; exit 255;;\n"
		"twice) echo \"$p\" >>\"$k\"; echo \"$p\" >>\"$k\";;\n"
		"other) echo \"x $p\" >>\"$k\";;\n"
		"dss) echo 'con-ng-system-101 ssh-dss AAAAB3NzaC1kc3MAAAA=' >>\"$k\";;\n"
		"badopt) echo 'command-line line 0: Bad configuration option: frobnicate' >&2; exit 255;;\n"
		"typechanged) echo 'packet.c:sshpkt_vfatal():2098 (bin=ssh, pid=71): Unable to negotiate with 192.0.2.1 port 22: no matching host key type found. Their offer: ssh-ed25519' >&2; exit 255;;\n"
		"noanswer) echo \"ssh: connect to host $h port 22: Connection refused\" >&2; exit 255;;\n"
		"silent) exit 3;;\nesac\n";
	put(client, script, strlen(script), 0755);
	sysproc_min_kb = 0;
	for (size_t i = 0; i < sizeof v / sizeof v[0]; i++) {
		struct sysdef d;
		struct got g = {0};
		sysdef_init(&d);
		d.n = 101;
		d.tcp_port = 22;
		sysdef_text(&d.host, v[i].host);
		sysdef_text(&d.username, "netops");
		sysdef_text(&d.host_key, v[i].pinned);
		logged[0] = '\0';
		CHECK(sysfetch_start(l, &d, client, dir, on_log, on_line, &g, err, sizeof err) != NULL);
		until(l, &g);
		CHECK_STR(g.line, v[i].line);
		CHECK_STR(g.err, v[i].err);
		if (strcmp(v[i].err, SYSPORT_OWN_OPTIONS) == 0)
			CHECK_STR(logged, "system NET-A: the SSH client said of its options: command-line line 0: Bad configuration option: frobnicate");
		CHECK_INT(nfiles(dir), 1); /* the known hosts file is gone */
		sysdef_free(&d);
	}
	/* given up: ended, waited for, nothing told */
	struct sysdef d;
	struct got g = {0};
	sysdef_init(&d);
	d.n = 101;
	d.tcp_port = 22;
	sysdef_text(&d.host, "ok.test");
	sysdef_text(&d.username, "netops");
	struct sysfetch *f = sysfetch_start(l, &d, client, dir, on_log, on_line, &g, err, sizeof err);
	REQUIRE(f != NULL);
	sysfetch_destroy(f);
	CHECK(waitpid(-1, NULL, WNOHANG) < 0);
	CHECK_INT(g.n, 0);
	CHECK_INT(nfiles(dir), 1);
	sysdef_free(&d);
	loop_free(l);
}
