/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * con-aaa-tls: con-aaa's sister for what needs OpenSSL: logins over RadSec and TACACS+ over
 * TLS 1.3, and the certificates of the settings' panel. con-consoled (src/aaa.h) starts it
 * for each; DIR is the console service's state directory.
 *
 *   con-aaa-tls ask          a login (aaawire.h; its files come with the question)
 *   con-aaa-tls ldap-login, ldap-round   a directory's (ldap.h; not in a build with LDAP=0)
 *   con-aaa-tls info DIR     the files as the panel shows them
 *   con-aaa-tls load DIR     the files can be used as they are: then as info
 *   con-aaa-tls request DIR  fields: host name, then addresses; {"csr":...,"tls":...}
 *   con-aaa-tls cert DIR     fields: certificate, key ("": the unit's); {"tls":...,"warnings":...}
 *   con-aaa-tls ca DIR       field: the CA; then as info
 *   con-aaa-tls look DIR     field: another CA; info as it would be with it, nothing written
 *   con-aaa-tls reform DIR   the keys in the form wanted (sealing.h); "lost": the unit's does not open
 *   con-aaa-tls load-kept DIR  load for a restore: a key that this unit cannot open is no error
 *   con-aaa-tls check-ca DIR, check-client DIR   one of the files alone (a restore's)
 *
 * All but ask answer "+" and JSON, or "-" and the reason. The long fields (certificates, a
 * key) have four bytes of length, not aaawire.h's two.
 */
#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "aaacfg.h"
#include "files.h"
#include "gojson.h"
#include "ldap.h"
#include "safefile.h"
#include "tls.h"

#define INPUT_MAX (300 * 1024)
#define IPS_MAX 32
#define LOCK_MS 20000 /* the most to wait for the folder, as a settings change */

/* The next field of the input (4 bytes of length): NUL-terminated by the caller's copy. */
static char *field(const uint8_t *in, size_t len, size_t *at, size_t *n)
{
	*n = 0;
	if (len - *at < 4)
		return NULL;
	const uint8_t *p = in + *at;
	size_t k = (size_t)p[0] << 24 | (size_t)p[1] << 16 | (size_t)p[2] << 8 | p[3];
	if (k > len - *at - 4)
		return NULL;
	char *s = malloc(k + 1);
	if (s == NULL)
		return NULL;
	memcpy(s, p + 4, k);
	s[k] = '\0';
	*at += 4 + k;
	*n = k;
	return s;
}

static int command(const char *what, const char *dir, struct buf *out, char *err, size_t errlen)
{
	if (strcmp(what, "info") == 0) {
		files_info(dir, out);
		return 0;
	}
	if (strcmp(what, "check-ca") == 0)
		return files_check_ca(dir, err, errlen);
	if (strcmp(what, "check-client") == 0)
		return files_check_client(dir, tls_takes, err, errlen);
	bool lost = false;
	if (strcmp(what, "reform") == 0) {
		char any[PATH_MAX];
		safefile_join(any, sizeof any, dir, AAA_FILE);
		int lock = safefile_lock(any, LOCK_MS, err, errlen);
		int rc = lock == -1 ? -1 : files_reform(dir, &lost, err, errlen);
		safefile_unlock(lock);
		if (lost)
			buf_adds(out, "lost");
		return rc;
	}
	if (strcmp(what, "load-kept") == 0) {
		if (files_reform(dir, &lost, err, errlen) != 0)
			return -1;
		if (lost)
			return files_check_ca(dir, err, errlen);
	}
	if (strcmp(what, "load") == 0 || strcmp(what, "load-kept") == 0) {
		struct aaafiles f;
		aaafiles_read(dir, &f);
		int rc = ask_tls.load(&f, err, errlen);
		aaafiles_free(&f);
		if (rc != 0)
			return -1;
		files_info(dir, out);
		return 0;
	}
	uint8_t *in = malloc(INPUT_MAX);
	if (in == NULL)
		return -2;
	long len = ask_input(in, INPUT_MAX);
	size_t at = 0, n[1 + IPS_MAX];
	char *f[1 + IPS_MAX];
	int nf = 0, rc = -2;
	while (len > 0 && at < (size_t)len && nf < 1 + IPS_MAX &&
	       (f[nf] = field(in, (size_t)len, &at, &n[nf])) != NULL)
		nf++;
	bool whole = len > 0 && at == (size_t)len;
	struct buf part = {0};
	/* one that changes a file at a time, and none while a settings restore or con-users has
	 * the folder: each reads what it writes back */
	char any[PATH_MAX];
	safefile_join(any, sizeof any, dir, AAA_FILE);
	int lock = safefile_lock(any, LOCK_MS, err, errlen);
	if (lock == -1) {
		rc = -1;
		whole = false;
	}
	if (whole && strcmp(what, "ca") == 0 && nf == 1) {
		rc = files_set_ca(dir, f[0], n[0], err, errlen);
		if (rc == 0)
			files_info(dir, out);
	} else if (whole && strcmp(what, "look") == 0 && nf == 1) {
		rc = files_look_ca(dir, f[0], n[0], out, err, errlen);
	} else if (whole && strcmp(what, "cert") == 0 && nf == 2) {
		rc = files_set_cert(dir, f[0], n[0], n[1] > 0 ? f[1] : NULL, n[1], tls_takes, &part,
				    err, errlen);
		if (rc == 0) {
			buf_adds(out, "{\"tls\":");
			files_info(dir, out);
			buf_addf(out, ",\"warnings\":%s}", buf_str(&part));
		}
	} else if (whole && strcmp(what, "request") == 0 && nf >= 1) {
		rc = files_request(dir, f[0], (const char *const *)(f + 1), nf - 1, &part, err, errlen);
		if (rc == 0) {
			buf_adds(out, "{\"csr\":");
			gj_quote(out, buf_str(&part), part.len);
			buf_adds(out, ",\"tls\":");
			files_info(dir, out);
			buf_adds(out, "}");
		}
	}
	safefile_unlock(lock);
	buf_free(&part);
	for (int i = 0; i < nf; i++) {
		explicit_bzero(f[i], n[i]);
		free(f[i]);
	}
	explicit_bzero(in, INPUT_MAX);
	free(in);
	return rc;
}

int main(int argc, char **argv)
{
	ask_guard();
	if (argc == 2 && strcmp(argv[1], "ask") == 0)
		_exit(ask_main(&ask_tls));
#ifndef CON_NG_NO_LDAP
	if (argc == 2 && (strcmp(argv[1], "ldap-login") == 0 || strcmp(argv[1], "ldap-round") == 0))
		_exit(ldap_main(strcmp(argv[1], "ldap-round") == 0));
#endif
	if (argc != 3)
		_exit(2);
	struct buf out = {0};
	char err[1024] = "";
	int rc = command(argv[1], argv[2], &out, err, sizeof err);
	if (rc < -1 || out.oom)
		_exit(1);
	if (rc == 0)
		_exit(ask_output("+", 1) != 0 || ask_output(buf_str(&out), out.len) != 0);
	_exit(ask_output("-", 1) != 0 || ask_output(err, strlen(err)) != 0);
}
