/* SPDX-License-Identifier: GPL-2.0-only */
/* cryptocfg: see cryptocfg.h. The model is console/internal/cryptocfg (cryptocfg.go, live.go)
 * and console/cmd/con-consoled/crypto.go (cryptoSSHD). */
#include "cryptocfg.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "gjdecode.h"
#include "safefile.h"

/* The most of crypto.json that is read (Go's safefile.Read takes 16 MiB; the file is under
 * 1 KiB, as network.json's NETCFG_READ_MAX). */
#define CRYPTO_READ_MAX ((size_t)1 << 20)

static const struct crypto_choice groups[] = {
	{"SecP384r1MLKEM1024", true, "ML-KEM-1024 with P-384", true, "SecP384r1MLKEM1024"},
	{"SecP256r1MLKEM768", true, "ML-KEM-768 with P-256", true, "SecP256r1MLKEM768"},
	{"X25519MLKEM768", true, "ML-KEM-768 with X25519: what browsers offer", true, "X25519MLKEM768"},
	{"P-384", false, "classic", true, "secp384r1"},
	{"P-256", false, "classic", true, "prime256v1"},
	{"P-521", false, "classic", true, "secp521r1"},
};

static const struct crypto_choice tls_ciphers[] = {
	{"AES-256-GCM", false, "AES-256", true, "TLS_AES_256_GCM_SHA384"},
	{"AES-128-GCM", false, "AES-128", true, "TLS_AES_128_GCM_SHA256"},
};

/* The same ciphers' TLS 1.2 suites (Go's tlsSuites, in OpenSSL's names). */
static const char *const tls12_suites[] = {
	"ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384",
	"ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256",
};

static const struct crypto_choice kex[] = {
	{"mlkem768x25519-sha256", true, "ML-KEM-768 with X25519 (OpenSSH 9.9 and later)", true, NULL},
	{"sntrup761x25519-sha512@openssh.com", true,
	 "Streamlined NTRU Prime with X25519 (OpenSSH 9.0 and later)", false, NULL},
	{"curve25519-sha256", false, "classic", true, NULL},
};

static const struct crypto_choice ciphers[] = {
	{"aes256-ctr", false, "AES-256", true, NULL},
	{"aes192-ctr", false, "AES-192", false, NULL},
	{"aes128-ctr", false, "AES-128", false, NULL},
};

static const struct crypto_choice macs[] = {
	{"hmac-sha2-512-etm@openssh.com", false, "HMAC-SHA2-512", false, NULL},
	{"hmac-sha2-256-etm@openssh.com", false, "HMAC-SHA2-256", true, NULL},
	{"umac-128-etm@openssh.com", false, "UMAC-128", false, NULL},
};

#define N(a) ((int)(sizeof a / sizeof a[0]))

const struct crypto_catalog crypto_catalog[CRYPTO_NLISTS] = {
	{"tls_groups", "TLS groups", groups, N(groups)},
	{"tls_ciphers", "TLS ciphers", tls_ciphers, N(tls_ciphers)},
	{"ssh_kex", "SSH key exchange", kex, N(kex)},
	{"ssh_ciphers", "SSH ciphers", ciphers, N(ciphers)},
	{"ssh_macs", "SSH MACs", macs, N(macs)},
};

void cryptocfg_default(struct cryptocfg *c)
{
	memset(c, 0, sizeof *c);
	for (int l = 0; l < CRYPTO_NLISTS; l++)
		for (int i = 0; i < crypto_catalog[l].n; i++)
			if (crypto_catalog[l].c[i].def)
				c->set[l] |= 1u << i;
}

static int index_of(const struct crypto_catalog *cat, const char *name)
{
	for (int i = 0; i < cat->n; i++)
		if (strcmp(cat->c[i].name, name) == 0)
			return i;
	return -1;
}

/* Go's check: the first problem of the list appended to b (after a newline if b holds
 * one already); false if there was one. */
static bool check(const struct crypto_catalog *cat, const char *const *names, int n,
		  struct buf *b)
{
	const char *why = NULL;
	int at = 0;
	if (n == 0)
		why = "at least one is needed";
	for (int i = 0; i < n && why == NULL; i++) {
		for (int k = 0; k < i && why == NULL; k++)
			if (strcmp(names[k], names[i]) == 0)
				why = "is there twice";
		if (why == NULL && index_of(cat, names[i]) < 0)
			why = "is not one the unit offers";
		at = i;
	}
	if (why == NULL)
		return true;
	if (b->len > 0)
		buf_adds(b, "\n");
	buf_addf(b, "%s: ", cat->what);
	if (n > 0) {
		go_quote(b, names[at], strlen(names[at]));
		buf_adds(b, " ");
	}
	buf_adds(b, why);
	return false;
}

int cryptocfg_validate(const struct cryptocfg_in *in, struct cryptocfg *out, char *err,
		       size_t errlen)
{
	struct buf b = {0};
	bool ok = true;
	memset(out, 0, sizeof *out);
	out->tls12 = in->tls12;
	for (int l = 0; l < CRYPTO_NLISTS; l++) {
		if (!check(&crypto_catalog[l], in->names[l], in->n[l], &b)) {
			ok = false;
			continue;
		}
		for (int i = 0; i < in->n[l]; i++)
			out->set[l] |= 1u << index_of(&crypto_catalog[l], in->names[l][i]);
	}
	if (ok && !b.oom) {
		buf_free(&b);
		return 0;
	}
	snprintf(err, errlen, "%s", b.oom ? "cannot allocate memory" : buf_str(&b));
	buf_free(&b);
	return -1;
}

/* ---- reading and writing ---- */

int cryptocfg_load(const char *path, struct cryptocfg *c, char *err, size_t errlen)
{
	char *data = NULL;
	size_t len = 0;
	if (safefile_read(path, CRYPTO_READ_MAX, &data, &len, err, errlen) != 0) {
		if (errno == EFBIG)
			return CRYPTOCFG_DAMAGED;
		if (errno != ENOENT)
			return -1;
		cryptocfg_default(c);
		return 0;
	}
	struct gjd_bool tls12 = {0};
	struct gjd_strs l[CRYPTO_NLISTS] = {{0}};
	struct gjd_field f[1 + CRYPTO_NLISTS] = {{"tls12", GJD_BOOL, &tls12}};
	for (int i = 0; i < CRYPTO_NLISTS; i++)
		f[1 + i] = (struct gjd_field){crypto_catalog[i].key, GJD_STRS, &l[i]};
	struct gj *doc = NULL;
	char msg[2048];
	int rc = -1;
	errno = 0;
	if (gjd_unmarshal(data, len, f, 1 + CRYPTO_NLISTS, "cryptocfg.Config", "Config", &doc, msg,
			  sizeof msg) == 0) {
		struct cryptocfg_in in = {.tls12 = tls12.v};
		for (int i = 0; i < CRYPTO_NLISTS; i++) {
			in.names[i] = l[i].v;
			in.n[i] = l[i].n;
		}
		const char *all[N(tls_ciphers)];
		if (!l[CRYPTO_TLS_CIPHERS].set) { /* from before the setting: both */
			for (int i = 0; i < N(tls_ciphers); i++)
				all[i] = tls_ciphers[i].name;
			in.names[CRYPTO_TLS_CIPHERS] = all;
			in.n[CRYPTO_TLS_CIPHERS] = N(tls_ciphers);
		}
		rc = cryptocfg_validate(&in, c, msg, sizeof msg);
	}
	if (rc != 0) {
		rc = errno == ENOMEM ? -1 : CRYPTOCFG_DAMAGED;
		snprintf(err, errlen, "%s: %s", path, msg);
	}
	gjd_free(f, 1 + CRYPTO_NLISTS);
	gj_free(doc);
	free(data);
	return rc;
}

static void list_json(struct buf *b, int l, unsigned set, const char *open, const char *sep,
		      const char *close)
{
	const char *s = "";
	buf_adds(b, open);
	for (int i = 0; i < crypto_catalog[l].n; i++)
		if (set & 1u << i) {
			buf_adds(b, s);
			gj_quote(b, crypto_catalog[l].c[i].name, strlen(crypto_catalog[l].c[i].name));
			s = sep;
		}
	buf_adds(b, close);
}

void cryptocfg_json(struct buf *b, const struct cryptocfg *c)
{
	buf_addf(b, "{\"tls12\":%s", c->tls12 ? "true" : "false");
	for (int l = 0; l < CRYPTO_NLISTS; l++) {
		buf_addf(b, ",\"%s\":", crypto_catalog[l].key);
		list_json(b, l, c->set[l], "[", ",", "]");
	}
	buf_adds(b, "}");
}

int cryptocfg_save(const char *path, const struct cryptocfg *c, char *err, size_t errlen)
{
	/* MarshalIndent(c.Normal(), "", "  ") and a newline */
	struct buf b = {0};
	buf_addf(&b, "{\n  \"tls12\": %s", c->tls12 ? "true" : "false");
	for (int l = 0; l < CRYPTO_NLISTS; l++) {
		buf_addf(&b, ",\n  \"%s\": ", crypto_catalog[l].key);
		if (c->set[l] == 0)
			buf_adds(&b, "null"); /* never: a choice is checked first */
		else
			list_json(&b, l, c->set[l], "[\n    ", ",\n    ", "\n  ]");
	}
	buf_adds(&b, "\n}\n");
	if (b.oom) {
		buf_free(&b);
		snprintf(err, errlen, "cannot allocate memory");
		return -1;
	}
	int rc = safefile_replace(path, ".crypto-", b.p, b.len, 0600,
				  SAFEFILE_SYNC_DIR | SAFEFILE_DIR_OWNER, err, errlen);
	buf_free(&b);
	return rc;
}

/* ---- for the panel ---- */

void cryptocfg_catalog_json(struct buf *b)
{
	/* encoding/json sorts a map's keys: ssh_ciphers, ssh_kex, ssh_macs, tls_ciphers,
	 * tls_groups */
	static const int order[CRYPTO_NLISTS] = {CRYPTO_CIPHERS, CRYPTO_KEX, CRYPTO_MACS,
						 CRYPTO_TLS_CIPHERS, CRYPTO_GROUPS};
	buf_adds(b, "{");
	for (int k = 0; k < CRYPTO_NLISTS; k++) {
		const struct crypto_catalog *cat = &crypto_catalog[order[k]];
		buf_addf(b, "%s\"%s\":[", k > 0 ? "," : "", cat->key);
		for (int i = 0; i < cat->n; i++) {
			const struct crypto_choice *ch = &cat->c[i];
			buf_addf(b, "%s{\"name\":", i > 0 ? "," : "");
			gj_quote(b, ch->name, strlen(ch->name));
			buf_addf(b, ",\"pq\":%s,\"note\":", ch->pq ? "true" : "false");
			gj_quote(b, ch->note, strlen(ch->note));
			buf_addf(b, ",\"default\":%s}", ch->def ? "true" : "false");
		}
		buf_adds(b, "]");
	}
	buf_adds(b, "}");
}

bool cryptocfg_pq_only(const struct cryptocfg *c)
{
	static const int lists[2] = {CRYPTO_GROUPS, CRYPTO_KEX};
	for (int k = 0; k < 2; k++) {
		const struct crypto_catalog *cat = &crypto_catalog[lists[k]];
		for (int i = 0; i < cat->n; i++)
			if ((c->set[lists[k]] & 1u << i) && !cat->c[i].pq)
				return false;
	}
	return true;
}

bool cryptocfg_browsers(const struct cryptocfg *c)
{
	static const char *const ours[] = {"X25519MLKEM768", "P-384", "P-256"};
	for (int k = 0; k < 3; k++) {
		int i = index_of(&crypto_catalog[CRYPTO_GROUPS], ours[k]);
		if (i >= 0 && (c->set[CRYPTO_GROUPS] & 1u << i))
			return true;
	}
	return false;
}

/* The catalogue's entries among the words of v (len bytes, by commas) in OpenSSL's names; for
 * the ciphers' TLS 1.2 suites those of one kind ("ECDSA", "RSA"). */
static unsigned words(int l, const char *v, size_t len, const char *kind)
{
	unsigned set = 0;
	while (len > 0) {
		const char *comma = memchr(v, ',', len);
		size_t n = comma != NULL ? (size_t)(comma - v) : len;
		for (int i = 0; i < crypto_catalog[l].n; i++) {
			char name[64];
			snprintf(name, sizeof name, "%s", crypto_catalog[l].c[i].openssl);
			if (kind != NULL) /* AES-256-GCM: its TLS 1.2 suite */
				snprintf(name, sizeof name, "ECDHE-%s-%s", kind, i == 0 ? "AES256-GCM-SHA384" : "AES128-GCM-SHA256");
			if ((strlen(name) == n && memcmp(name, v, n) == 0) ||
			    (l == CRYPTO_GROUPS && strcmp(name, "prime256v1") == 0 && n == 9 &&
			     memcmp(v, "secp256r1", 9) == 0)) /* P-256's other name */
				set |= 1u << i;
		}
		n += comma != NULL;
		v += n;
		len -= n;
	}
	return set;
}

static int first_of(unsigned set)
{
	for (int i = 0; i < 32; i++)
		if (set & 1u << i)
			return i;
	return -1;
}

int cryptocfg_client_of(const char *v, struct cryptocfg_client *who)
{
	const char *f[5];
	size_t n[5];
	memset(who, 0, sizeof *who);
	for (int i = 0; i < 5; i++) {
		if (v == NULL || *v == '\0')
			return -1;
		f[i] = v;
		n[i] = strcspn(v, " ");
		v += n[i];
		if (*v == ' ')
			v++;
	}
	if (*v != '\0' || n[0] != 7 || (memcmp(f[0], "TLSv1.3", 7) != 0 && memcmp(f[0], "TLSv1.2", 7) != 0))
		return -1;
	who->tls12 = f[0][6] == '2';
	const char *kind = NULL;
	if (who->tls12)
		kind = n[2] > 12 && memcmp(f[2], "ECDHE-ECDSA-", 12) == 0 ? "ECDSA" : "RSA";
	unsigned g = words(CRYPTO_GROUPS, f[1], n[1], NULL);
	unsigned s = words(CRYPTO_TLS_CIPHERS, f[2], n[2], kind);
	who->group = first_of(g);
	who->cipher = first_of(s);
	who->groups = words(CRYPTO_GROUPS, f[3], n[3], NULL);
	if (who->tls12)
		for (int i = 0; i < N(groups); i++)
			if (groups[i].pq)
				who->groups &= ~(1u << i);
	who->groups |= g;
	who->ciphers = s | words(CRYPTO_TLS_CIPHERS, f[4], n[4], kind);
	return 0;
}

bool cryptocfg_takes(const struct cryptocfg *c, const struct cryptocfg_client *who)
{
	return (c->tls12 || !who->tls12) && (c->set[CRYPTO_GROUPS] & who->groups) != 0 &&
	       (c->set[CRYPTO_TLS_CIPHERS] & who->ciphers) != 0;
}

/* The names of a list chosen, joined by sep, in their own names or OpenSSL's. */
static void joined(struct buf *b, int l, unsigned set, const char *sep, bool openssl)
{
	const char *s = "";
	for (int i = 0; i < crypto_catalog[l].n; i++)
		if (set & 1u << i) {
			const struct crypto_choice *ch = &crypto_catalog[l].c[i];
			buf_addf(b, "%s%s", s, openssl && ch->openssl != NULL ? ch->openssl : ch->name);
			s = sep;
		}
}

void cryptocfg_sshd_lines(struct buf *b, const struct cryptocfg *c)
{
	buf_adds(b, "KexAlgorithms ");
	joined(b, CRYPTO_KEX, c->set[CRYPTO_KEX], ",", false);
	buf_adds(b, "\nCiphers ");
	joined(b, CRYPTO_CIPHERS, c->set[CRYPTO_CIPHERS], ",", false);
	buf_adds(b, "\nMACs ");
	joined(b, CRYPTO_MACS, c->set[CRYPTO_MACS], ",", false);
	buf_adds(b, "\n");
}

void cryptocfg_lighttpd(struct buf *b, const struct cryptocfg *c)
{
	buf_adds(b, "# The web UI's TLS, from the crypto settings (crypto.json): made by con-consoled\n"
		    "# crypto-lighttpd; lighttpd.conf includes it after its own defaults, which it\n"
		    "# replaces.\n"
		    "ssl.openssl.ssl-conf-cmd := (\n");
	buf_addf(b, "    \"MinProtocol\" => \"%s\",\n", c->tls12 ? "TLSv1.2" : "TLSv1.3");
	buf_adds(b, "    \"Ciphersuites\" => \"");
	joined(b, CRYPTO_TLS_CIPHERS, c->set[CRYPTO_TLS_CIPHERS], ":", true);
	buf_adds(b, "\",\n");
	if (c->tls12) {
		const char *s = "";
		buf_adds(b, "    \"CipherString\" => \"");
		for (int i = 0; i < N(tls12_suites); i++)
			if (c->set[CRYPTO_TLS_CIPHERS] & 1u << i) {
				buf_addf(b, "%s%s", s, tls12_suites[i]);
				s = ":";
			}
		buf_adds(b, "\",\n");
	}
	buf_adds(b, "    \"Options\" => \"ServerPreference\",\n"); /* AES-256 first */
	buf_adds(b, "    \"Groups\" => \"");
	joined(b, CRYPTO_GROUPS, c->set[CRYPTO_GROUPS], ":", true);
	buf_adds(b, "\",\n)\n");
}

/* The choice kept, written to out by make (prefix: the temporary file's). A damaged one gives
 * the defaults, which is said; one that cannot be read now is an error, and out stays: the
 * defaults may allow what the choice does not. */
static int write_out(const char *state_dir, const char *out, const char *prefix, const char *whom,
		     void (*make)(struct buf *, const struct cryptocfg *), FILE *msg, char *err,
		     size_t errlen)
{
	char path[4096], why[2300];
	safefile_join(path, sizeof path, state_dir, "crypto.json");
	struct cryptocfg c;
	int rc = cryptocfg_load(path, &c, why, sizeof why);
	if (rc != 0 && rc != CRYPTOCFG_DAMAGED) {
		snprintf(err, errlen, "%s", why);
		return -1;
	}
	if (rc != 0) {
		if (msg != NULL)
			fprintf(msg, "the crypto settings are damaged (%s): %s gets the defaults\n", why,
				whom);
		cryptocfg_default(&c);
	}
	struct buf b = {0};
	make(&b, &c);
	if (b.oom) {
		buf_free(&b);
		snprintf(err, errlen, "cannot allocate memory");
		return -1;
	}
	rc = safefile_replace(out, prefix, b.p, b.len, 0644, 0, err, errlen);
	buf_free(&b);
	return rc;
}

int cryptocfg_sshd_file(const char *state_dir, const char *out, FILE *msg, char *err,
			size_t errlen)
{
	return write_out(state_dir, out, ".sshd-crypto-", "SSH", cryptocfg_sshd_lines, msg, err,
			 errlen);
}

int cryptocfg_lighttpd_file(const char *state_dir, const char *out, FILE *msg, char *err,
			    size_t errlen)
{
	return write_out(state_dir, out, ".lighttpd-crypto-", "the web UI", cryptocfg_lighttpd, msg,
			 err, errlen);
}

/* ---- con-crypto ---- */

int cryptocfg_command(const char *state_dir, int argc, char **argv, FILE *out, FILE *msg,
		      char *err, size_t errlen)
{
	char path[4096];
	struct cryptocfg c;
	safefile_join(path, sizeof path, state_dir, "crypto.json");
	if (argc == 1 && strcmp(argv[0], "show") == 0) {
		static const struct {
			const char *before;
			int l;
		} part[CRYPTO_NLISTS] = {{"; groups: ", CRYPTO_GROUPS},
					 {"; ciphers: ", CRYPTO_TLS_CIPHERS},
					 {"\nSSH key exchange: ", CRYPTO_KEX},
					 {"\nSSH ciphers: ", CRYPTO_CIPHERS},
					 {"\nSSH MACs: ", CRYPTO_MACS}};
		if (cryptocfg_load(path, &c, err, errlen) != 0)
			return -1;
		struct buf b = {0};
		buf_addf(&b, "web UI: TLS %s", c.tls12 ? "1.2 and 1.3" : "1.3");
		for (int i = 0; i < CRYPTO_NLISTS; i++) {
			buf_adds(&b, part[i].before);
			joined(&b, part[i].l, c.set[part[i].l], ", ", false);
		}
		fprintf(out, "%s\npost-quantum only: %s\n", buf_str(&b), cryptocfg_pq_only(&c) ? "yes" : "no");
		buf_free(&b);
		return 0;
	}
	if (argc == 1 && strcmp(argv[0], "default") == 0) {
		cryptocfg_default(&c);
		if (cryptocfg_save(path, &c, err, errlen) != 0) {
			/* no room for a new file, say: none at all means the defaults too */
			struct stat st;
			if (unlink(path) != 0 && (errno != ENOENT || stat(state_dir, &st) != 0))
				return -1;
			int fd = open(state_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
			if (fd >= 0) { /* or a power cut could bring the old choice back */
				fsync(fd);
				close(fd);
			}
			fprintf(msg, "%s: the choice's file is removed instead\n", err);
		}
		fprintf(msg, "the defaults are back: the web UI and SSH take them within a few seconds\n");
		return 0;
	}
	snprintf(err, errlen, "usage: con-crypto show|default");
	return -1;
}

/* ---- Live ---- */

static long long mono_ms(void)
{
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return (long long)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

/* Go's stampOf: the lstat's mtime and size ("" when there is nothing). */
static void stamp_of(const char *path, bool *ok, long long *ns, long long *size)
{
	struct stat st;
	*ok = lstat(path, &st) == 0;
	*ns = *ok ? (long long)st.st_mtim.tv_sec * 1000000000LL + st.st_mtim.tv_nsec : 0;
	*size = *ok ? (long long)st.st_size : 0;
}

void cryptocfg_live_get(struct cryptocfg_live *l, const char *path, struct cryptocfg *out)
{
	long long now = mono_ms();
	if (!l->init) { /* Go's NewLive: a damaged file gives the defaults */
		int rc = cryptocfg_load(path, &l->cur, NULL, 0);
		if (rc != 0)
			cryptocfg_default(&l->cur);
		stamp_of(path, &l->stamp_ok, &l->stamp_ns, &l->stamp_size);
		if (rc != 0 && rc != CRYPTOCFG_DAMAGED)
			l->stamp_ok = !l->stamp_ok; /* not read: looked at again */
		l->checked_ms = now;
		l->init = true;
	} else {
		long long every = l->every_ms == 0 ? CRYPTOCFG_EVERY_MS : l->every_ms;
		if (l->every_ms < 0 || now - l->checked_ms >= every) {
			l->checked_ms = now;
			bool ok;
			long long ns, size;
			stamp_of(path, &ok, &ns, &size);
			if (ok != l->stamp_ok || ns != l->stamp_ns || size != l->stamp_size) {
				struct cryptocfg c;
				if (cryptocfg_load(path, &c, NULL, 0) == 0) {
					l->cur = c;
					l->stamp_ok = ok;
					l->stamp_ns = ns;
					l->stamp_size = size;
				}
			}
		}
	}
	*out = l->cur;
}

int cryptocfg_live_save(const char *path, const struct cryptocfg *c, struct cryptocfg_live *made,
			char *err, size_t errlen)
{
	if (cryptocfg_save(path, c, err, errlen) != 0)
		return -1;
	made->cur = *c;
	stamp_of(path, &made->stamp_ok, &made->stamp_ns, &made->stamp_size);
	return 0;
}

void cryptocfg_live_take(struct cryptocfg_live *l, const struct cryptocfg_live *made)
{
	l->cur = made->cur;
	l->stamp_ok = made->stamp_ok;
	l->stamp_ns = made->stamp_ns;
	l->stamp_size = made->stamp_size;
	l->checked_ms = mono_ms();
	l->init = true;
}

int cryptocfg_live_set(struct cryptocfg_live *l, const char *path, const struct cryptocfg *c,
		       char *err, size_t errlen)
{
	struct cryptocfg_live made = {0};
	if (cryptocfg_live_save(path, c, &made, err, errlen) != 0)
		return -1;
	cryptocfg_live_take(l, &made);
	return 0;
}
