/* SPDX-License-Identifier: GPL-2.0-only */
/* sysalgo: see sysalgo.h. The models are console/internal/sysport/command.go and choose.go. */
#include "sysalgo.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

/* Choose's order of each kind, strongest first (choose.go says why): every catalogue name of
 * the kind exactly once (test_sysalgo keeps it so). */
static const char *const strength[SYS_LISTS][16] = {
	[SYS_KEX] = {"mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com",
		     "ecdh-sha2-nistp521", "ecdh-sha2-nistp384", "curve25519-sha256", "curve25519-sha256@libssh.org",
		     "ecdh-sha2-nistp256", "diffie-hellman-group18-sha512", "diffie-hellman-group16-sha512",
		     "diffie-hellman-group14-sha256", "diffie-hellman-group-exchange-sha256",
		     "diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1",
		     "diffie-hellman-group1-sha1"},
	[SYS_CIPHERS] = {"aes256-gcm@openssh.com", "aes256-ctr", "aes256-cbc", "aes192-ctr", "aes192-cbc",
			 "aes128-gcm@openssh.com", "aes128-ctr", "aes128-cbc", "3des-cbc"},
	[SYS_MACS] = {"hmac-sha2-512-etm@openssh.com", "hmac-sha2-512", "hmac-sha2-256-etm@openssh.com",
		      "hmac-sha2-256", "umac-128-etm@openssh.com", "umac-128@openssh.com",
		      "hmac-sha1-etm@openssh.com", "hmac-sha1", "umac-64-etm@openssh.com",
		      "umac-64@openssh.com", "hmac-sha1-96", "hmac-md5"},
	[SYS_HOSTKEYS] = {"ssh-mldsa44-ed25519", "ecdsa-sha2-nistp521", "ecdsa-sha2-nistp384", "ssh-ed25519",
			  "ecdsa-sha2-nistp256", "rsa-sha2-512", "rsa-sha2-256", "ssh-rsa"},
};

/* The kinds in the order Choose takes them, with their words for people. */
static const struct {
	int list;
	const char *words;
} kinds[] = {{SYS_KEX, "key exchange method"}, {SYS_HOSTKEYS, "host-key algorithm"}, {SYS_CIPHERS, "cipher"},
	     {SYS_MACS, "MAC"}};

void sysoffer_free(struct sysoffer *o)
{
	free(o->software);
	for (int i = 0; i < SYS_LISTS; i++)
		syslist_free(&o->list[i]);
	*o = (struct sysoffer){0};
}

void sysoffer_json(struct buf *b, const struct sysoffer *o)
{
	const char *s = o->software != NULL ? o->software : "";
	buf_adds(b, "{\"software\":");
	gj_quote(b, s, strlen(s));
	static const int order[] = {SYS_KEX, SYS_HOSTKEYS, SYS_CIPHERS, SYS_MACS};
	for (int i = 0; i < SYS_LISTS; i++) {
		buf_addf(b, ",\"%s\":", sys_list_names[order[i]]);
		if (o->list[order[i]].n > 0)
			syslist_json(b, &o->list[order[i]]);
		else
			buf_adds(b, "null");
	}
	buf_adds(b, "}");
}

static int rank(int list, const char *name)
{
	int i = 0;
	while (strength[list][i] != NULL && strcmp(strength[list][i], name) != 0)
		i++;
	return i;
}

int sys_offered(const struct sysdef *d, int list, struct syslist *out)
{
	*out = (struct syslist){0};
	int bad = 0, n;
	const struct syslist *own = &d->alg[list];
	for (int i = 0; i < own->n; i++)
		if (!sys_retired(list, own->v[i]))
			bad |= syslist_add(out, own->v[i], strlen(own->v[i]));
	const struct syschoice *c = sys_catalogue(&n);
	bool chosen = out->n > 0;
	for (int i = 0; !chosen && i < n; i++)
		if (c[i].list == list && !c[i].legacy)
			bad |= syslist_add(out, c[i].name, strlen(c[i].name));
	if (bad) {
		syslist_free(out);
		return -1;
	}
	for (int i = 1; i < out->n; i++) /* a stable sort by strength */
		for (int k = i; k > 0 && rank(list, out->v[k]) < rank(list, out->v[k - 1]); k--) {
			char *t = out->v[k];
			out->v[k] = out->v[k - 1];
			out->v[k - 1] = t;
		}
	return 0;
}

const char *sys_key_type(const char *alg)
{
	size_t n = strlen(alg);
	if (strstr(alg, "-cert-v01@openssh.com") != NULL || (n >= 5 && strcmp(alg + n - 5, "-cert") == 0))
		return "";
	if (strcmp(alg, "rsa-sha2-256") == 0 || strcmp(alg, "rsa-sha2-512") == 0)
		return "ssh-rsa";
	return alg;
}

/* The accepted host key's type ("" for none), in out. */
static const char *pinned_type(const struct sysdef *d, char out[64])
{
	snprintf(out, 64, "%.*s", (int)strcspn(d->host_key, " "), d->host_key);
	return out;
}

bool sys_key_gone(const struct sysdef *d, const struct sysoffer *o)
{
	char pinned[64];
	if (pinned_type(d, pinned)[0] == '\0')
		return false;
	const struct syslist *h = &o->list[SYS_HOSTKEYS];
	for (int i = 0; i < h->n; i++)
		if (strcmp(sys_key_type(h->v[i]), pinned) == 0)
			return false;
	return true;
}

int sys_choose(struct sysdef *d, const struct sysoffer *o, struct sysset *set, int *nset, struct buf *err)
{
	*nset = 0;
	/* the lists without the names no longer offered, so that d can be saved */
	for (int l = 0; l < SYS_LISTS; l++) {
		struct syslist *a = &d->alg[l];
		int kept = 0;
		for (int i = 0; i < a->n; i++) {
			if (sys_retired(l, a->v[i]))
				free(a->v[i]);
			else
				a->v[kept++] = a->v[i];
		}
		a->n = kept;
	}
	char pinned[64];
	pinned_type(d, pinned);
	if (sys_key_gone(d, o))
		pinned[0] = '\0';
	for (size_t k = 0; k < sizeof kinds / sizeof kinds[0]; k++) {
		int list = kinds[k].list;
		const struct syslist *theirs = &o->list[list];
		struct syslist ours;
		if (sys_offered(d, list, &ours) != 0) {
			buf_adds(err, "cannot allocate memory");
			return -1;
		}
		bool shared = false;
#define OF_TYPE(name) (list != SYS_HOSTKEYS || pinned[0] == '\0' || strcmp(sys_key_type(name), pinned) == 0)
		for (int i = 0; i < ours.n && !shared; i++)
			shared = syslist_has(theirs, ours.v[i]) && OF_TYPE(ours.v[i]);
		syslist_free(&ours);
		if (shared)
			continue;
		const struct syschoice *pick = NULL;
		for (int i = 0; strength[list][i] != NULL && pick == NULL; i++)
			if (syslist_has(theirs, strength[list][i]) && OF_TYPE(strength[list][i]))
				pick = sys_choice(list, strength[list][i]);
		if (pick == NULL) {
			buf_addf(err, "the unit has no %s this system offers: it offers %s", kinds[k].words,
				 theirs->n == 0 ? "none" : "");
			for (int i = 0; i < theirs->n; i++)
				buf_addf(err, "%s%s", i > 0 ? ", " : "", theirs->v[i]);
			return -1;
		}
		syslist_free(&d->alg[list]);
		if (syslist_add(&d->alg[list], pick->name, strlen(pick->name)) != 0) {
			buf_adds(err, "cannot allocate memory");
			return -1;
		}
		set[(*nset)++] = (struct sysset){list, pick->name, pick->legacy};
	}
	return 0;
}

/* ---- the command lines ---- */

void sysargs_free(struct sysargs *a)
{
	for (int i = 0; i < a->n; i++)
		free(a->v[i]);
	free(a->v);
	*a = (struct sysargs){0};
}

__attribute__((format(printf, 2, 3)))
static void arg(struct sysargs *a, const char *fmt, ...)
{
	char **v = realloc(a->v, (size_t)(a->n + 2) * sizeof *v);
	if (v == NULL) {
		a->oom = true;
		return;
	}
	a->v = v;
	va_list ap;
	va_start(ap, fmt);
	if (vasprintf(&v[a->n], fmt, ap) < 0) {
		v[a->n] = NULL;
		a->oom = true;
	} else {
		v[++a->n] = NULL;
	}
	va_end(ap);
}

static void args(struct sysargs *a, ...)
{
	va_list ap;
	va_start(ap, a);
	for (const char *s = va_arg(ap, const char *); s != NULL; s = va_arg(ap, const char *))
		arg(a, "%s", s);
	va_end(ap);
}

static void opt(struct sysargs *a, const char *name, const char *value)
{
	arg(a, "-o");
	arg(a, "%s=%s", name, value);
}

static void opt_list(struct sysargs *a, const char *name, const struct syslist *l)
{
	struct buf b = {0};
	for (int i = 0; i < l->n; i++)
		buf_addf(&b, "%s%s", i > 0 ? "," : "", l->v[i]);
	opt(a, name, buf_str(&b));
	a->oom |= b.oom;
	buf_free(&b);
}

static int fail(char *err, size_t errlen, const char *fmt, const char *what)
{
	snprintf(err, errlen, fmt, what);
	return -1;
}

static int common(const struct sysdef *d, const char *known, const struct syslist *hostkeys,
		  struct sysargs *a, char *err, size_t errlen)
{
	if (d->username[0] == '-')
		return fail(err, errlen, "%s", "the user name cannot start with '-'");
	if (d->host[0] == '\0' || d->host[0] == '-')
		return fail(err, errlen, "the host \"%s\" cannot be connected to", d->host);
	arg(a, "-p");
	arg(a, "%d", d->tcp_port);
	args(a, "-l", d->username, NULL);
	opt(a, "UserKnownHostsFile", known);
	opt(a, "GlobalKnownHostsFile", "/dev/null");
	arg(a, "-o");
	arg(a, "HostKeyAlias=" SYS_ALIAS, d->n);
	opt(a, "UpdateHostKeys", "no");
	opt(a, "CheckHostIP", "no");
	opt(a, "LogLevel", "ERROR");
	/* These functions' lines are printed whatever the LogLevel, each with a tag before it (sysport.c,
	 * untag): why the client gave a connection up ("Unable to negotiate with ..."), and that the login
	 * is done. LogLevel=INFO would print them too, but also the server's banner, in which a server can
	 * write what it likes before any login. */
	opt(a, "LogVerbose", "packet.c:sshpkt_vfatal():*,sshconnect2.c:ssh_userauth2():*");
	static const struct {
		int list;
		const char *name;
	} o[] = {{SYS_KEX, "KexAlgorithms"}, {SYS_CIPHERS, "Ciphers"}, {SYS_MACS, "MACs"}};
	for (int i = 0; i < 3; i++) {
		struct syslist l;
		a->oom |= sys_offered(d, o[i].list, &l) != 0;
		opt_list(a, o[i].name, &l);
		syslist_free(&l);
	}
	opt_list(a, "HostKeyAlgorithms", hostkeys);
	/* RSA keys under 1024 bits only for a system that chose the retired ssh-rsa (the
	 * client's own floor, patched for old gear, is 512) */
	if (!syslist_has(&d->alg[SYS_HOSTKEYS], "ssh-rsa"))
		opt(a, "RequiredRSASize", "1024");
	return 0;
}

/* The host-key algorithms offered to a system whose key is accepted: its type's alone. */
static int pinned_host_keys(const struct sysdef *d, struct syslist *l, char *err, size_t errlen)
{
	char pinned[64];
	pinned_type(d, pinned);
	if (sys_offered(d, SYS_HOSTKEYS, l) != 0)
		return fail(err, errlen, "%s", "cannot allocate memory");
	int kept = 0;
	for (int i = 0; i < l->n; i++) {
		if (strcmp(sys_key_type(l->v[i]), pinned) == 0)
			l->v[kept++] = l->v[i];
		else
			free(l->v[i]);
	}
	l->n = kept;
	if (kept > 0)
		return 0;
	syslist_free(l);
	return fail(err, errlen,
		    "the accepted host key is a %s key, which none of the system's host-key algorithms uses", pinned);
}

static int finish(const struct sysdef *d, struct sysargs *a, char *err, size_t errlen)
{
	args(a, "--", d->host, NULL);
	if (!a->oom)
		return 0;
	sysargs_free(a);
	return fail(err, errlen, "%s", "cannot allocate memory");
}

/* remote: no terminal, for a program of the unit's own (sys_remote_command). */
static int command(const struct sysdef *d, const struct sysfiles *f, const char *ktype, bool password,
		   bool remote, bool subsystem, struct sysargs *a, char *err, size_t errlen)
{
	struct syslist hostkeys;
	*a = (struct sysargs){0};
	if (d->host_key[0] == '\0')
		return fail(err, errlen, "%s", SYS_NO_HOST_KEY);
	if (pinned_host_keys(d, &hostkeys, err, errlen) != 0)
		return -1;
	/* the first value of an option is the one the client takes: common's 1024 bits are not
	 * enough for a server the unit's own backups go to */
	if (remote)
		args(a, "ssh", "-F", "/dev/null", "-T", "-o", "RequiredRSASize=2048", NULL);
	else
		args(a, "ssh", "-F", "/dev/null", "-tt", "-e", "none", NULL);
	int rc = common(d, f->known, &hostkeys, a, err, errlen);
	syslist_free(&hostkeys);
	if (rc != 0) {
		sysargs_free(a);
		return -1;
	}
	opt(a, "BatchMode", "no");
	opt(a, "StrictHostKeyChecking", "yes");
	opt(a, "NumberOfPasswordPrompts", "1");
	opt(a, "ConnectTimeout", "20");
	opt(a, "ServerAliveInterval", "30");
	if (ktype[0] != '\0') {
		/* an RSA key signs with SHA-2, and with SHA-1 for a system that chose ssh-rsa */
		if (strcmp(ktype, "ssh-rsa") == 0)
			opt(a, "PubkeyAcceptedAlgorithms",
			    syslist_has(&d->alg[SYS_HOSTKEYS], "ssh-rsa") ? "rsa-sha2-512,rsa-sha2-256,ssh-rsa"
									   : "rsa-sha2-512,rsa-sha2-256");
		else
			opt(a, "PubkeyAcceptedAlgorithms", ktype);
		args(a, "-i", f->key, "-o", "IdentitiesOnly=yes", NULL);
	} else {
		opt(a, "PubkeyAuthentication", "no");
	}
	if (!password) {
		opt(a, "PasswordAuthentication", "no");
		opt(a, "KbdInteractiveAuthentication", "no");
	}
	if (subsystem)
		arg(a, "-s");
	return finish(d, a, err, errlen);
}

int sys_command(const struct sysdef *d, const struct sysfiles *f, const char *ktype, bool password,
		struct sysargs *a, char *err, size_t errlen)
{
	return command(d, f, ktype, password, false, false, a, err, errlen);
}

int sys_remote_command(const struct sysdef *d, const struct sysfiles *f, const char *ktype, bool password,
		       const char *what, bool subsystem, struct sysargs *a, char *err, size_t errlen)
{
	if (command(d, f, ktype, password, true, subsystem, a, err, errlen) != 0)
		return -1;
	args(a, what, NULL);
	if (!a->oom)
		return 0;
	sysargs_free(a);
	return fail(err, errlen, "%s", "cannot allocate memory");
}

int sys_fetch_command(const struct sysdef *d, const char *known, struct sysargs *a, char *err,
		      size_t errlen)
{
	struct syslist hostkeys;
	*a = (struct sysargs){0};
	if (d->host_key[0] != '\0') {
		if (pinned_host_keys(d, &hostkeys, err, errlen) != 0)
			return -1;
	} else if (sys_offered(d, SYS_HOSTKEYS, &hostkeys) != 0) {
		return fail(err, errlen, "%s", "cannot allocate memory");
	}
	args(a, "ssh", "-F", "/dev/null", "-T", "-N", NULL);
	int rc = common(d, known, &hostkeys, a, err, errlen);
	syslist_free(&hostkeys);
	if (rc != 0) {
		sysargs_free(a);
		return -1;
	}
	static const char *const o[][2] = {
		{"BatchMode", "yes"}, {"StrictHostKeyChecking", "accept-new"}, {"ConnectTimeout", "8"},
		{"PubkeyAuthentication", "no"}, {"PasswordAuthentication", "no"},
		{"KbdInteractiveAuthentication", "no"}, {"HostbasedAuthentication", "no"},
		{"IdentitiesOnly", "yes"}, {"PreferredAuthentications", "publickey"},
	};
	for (size_t i = 0; i < sizeof o / sizeof o[0]; i++)
		opt(a, o[i][0], o[i][1]);
	return finish(d, a, err, errlen);
}

void sys_files(struct sysfiles *f, const char *run, int n, unsigned gen)
{
	snprintf(f->known, sizeof f->known, "%s/%d-%u.known", run, n, gen);
	snprintf(f->key, sizeof f->key, "%s/%d-%u.key", run, n, gen);
	snprintf(f->ask, sizeof f->ask, "%s/%d-%u.ask", run, n, gen);
}
