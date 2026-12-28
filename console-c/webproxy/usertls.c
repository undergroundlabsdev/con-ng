/* SPDX-License-Identifier: GPL-2.0-only */
#include "usertls.h"

#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <stdio.h>
#include <string.h>

SSL_CTX *usertls_new(const char *cert, const char *key, const char *groups, bool aes128, bool tls12, char *err, size_t errlen)
{
	static unsigned char tickets[80]; /* the key of the tickets: this program's, new at each start */
	static bool have;
	const char *what = "TLS could not be started";
	SSL_CTX *c = NULL;
	BIO *b = NULL;
	X509 *x = NULL;
	EVP_PKEY *k = NULL;
	OPENSSL_init_ssl(OPENSSL_INIT_NO_LOAD_CONFIG, NULL);
	ERR_clear_error();
	if (!have && RAND_bytes(tickets, sizeof tickets) != 1)
		goto bad;
	have = true;
	if (!(c = SSL_CTX_new(TLS_server_method())) || SSL_CTX_set_min_proto_version(c, tls12 ? TLS1_2_VERSION : TLS1_3_VERSION) != 1)
		goto bad;
	SSL_CTX_set_security_level(c, 2);
	what = "the settings of the key exchange or the ciphers were not taken";
	if (SSL_CTX_set1_groups_list(c, groups) != 1 ||
	    SSL_CTX_set_ciphersuites(c, aes128 ? "TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256" : "TLS_AES_256_GCM_SHA384") != 1 ||
	    SSL_CTX_set_cipher_list(c, aes128 ? "ECDHE+AESGCM" : "ECDHE+AESGCM+AES256") != 1)
		goto bad;
	what = "the unit's certificate or its key was not taken";
	if (!(b = BIO_new_mem_buf(cert, -1)) || !(x = PEM_read_bio_X509(b, NULL, NULL, NULL)) || SSL_CTX_use_certificate(c, x) != 1)
		goto bad;
	for (X509 *more; (more = PEM_read_bio_X509(b, NULL, NULL, NULL));)
		if (SSL_CTX_add0_chain_cert(c, more) != 1) {
			X509_free(more);
			goto bad;
		}
	BIO_free(b);
	if (!(b = BIO_new_mem_buf(key, -1)) || !(k = PEM_read_bio_PrivateKey(b, NULL, NULL, NULL)) || SSL_CTX_use_PrivateKey(c, k) != 1 ||
	    SSL_CTX_check_private_key(c) != 1)
		goto bad;
	SSL_CTX_set_options(c, SSL_OP_NO_COMPRESSION | SSL_OP_NO_RENEGOTIATION | SSL_OP_CIPHER_SERVER_PREFERENCE);
	SSL_CTX_set_mode(c, SSL_MODE_RELEASE_BUFFERS | SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
	SSL_CTX_set_session_cache_mode(c, SSL_SESS_CACHE_OFF);
	SSL_CTX_set_session_id_context(c, (const unsigned char *)"con-ng", 6);
	SSL_CTX_set_timeout(c, 3600);
	SSL_CTX_set_num_tickets(c, 2);
	SSL_CTX_set_max_early_data(c, 0);
	SSL_CTX_set_tlsext_ticket_keys(c, tickets, sizeof tickets);
	goto out; /* no ALPN is answered: a browser takes HTTP/1.1 then */
bad:
	snprintf(err, errlen, "%s", what);
	SSL_CTX_free(c);
	c = NULL;
out:
	ERR_clear_error();
	EVP_PKEY_free(k);
	X509_free(x);
	BIO_free(b);
	return c;
}
