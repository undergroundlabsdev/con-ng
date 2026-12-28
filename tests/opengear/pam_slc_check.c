/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * pam_slc_check: the image's own pam_slc.so against console-c's PAM socket server (pamd),
 * through libpam, as the SSH server asks it. Built and run by test_pam_slc_qemu.sh, under
 * qemu-user as an ARM922T against the image's libraries, as root when it can be (then the
 * server's peer check is the kernel's SO_PEERCRED; else the server is told the peer is root
 * and says so).
 *
 * Usage: pam_slc_check DIR MODULE   (DIR: an empty directory with DIR/pam.d in it; MODULE:
 *                                    the path of pam_slc.so)
 *        pam_slc_check ask DIR MODULE SOCKET USER PASSWORD RHOST
 *
 * The server runs on its event loop in a thread of its own, with a users.json in DIR (alice;
 * newbie, whose password must be changed) and the activity log DIR/audit.log. The main
 * thread asks libpam (pam_start_confdir with DIR/pam.d) for each case, with PAM_RHOST set,
 * then checks the activity log. Exit 0 if every case went as it should.
 *
 * With "ask", there is no server here: libpam asks the module once, with the service file
 * DIR/pam.d/ask naming SOCKET (a running con-consoled's, test_e2e.sh), whether USER may log
 * in with PASSWORD from RHOST, and the answer is printed: "OK", or "NO (PAM's text)"; exit
 * 0 for OK, 1 for NO, 2 if it could not ask.
 */
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <security/pam_appl.h>

#include "audit.h"
#include "limiter.h"
#include "loop.h"
#include "pamd.h"
#include "users.h"

static int failed;

#define EXPECT(cond, ...)                                                                \
	do {                                                                             \
		if (cond) {                                                              \
			printf("ok   ");                                                 \
		} else {                                                                 \
			printf("FAIL ");                                                 \
			failed = 1;                                                      \
		}                                                                        \
		printf(__VA_ARGS__);                                                     \
		printf("\n");                                                            \
	} while (0)

static atomic_int stop;

static void on_wake(struct loop *l, void *arg)
{
	(void)arg;
	if (atomic_load(&stop))
		loop_stop(l);
}

static void *run_loop(void *arg)
{
	loop_run(arg);
	return NULL;
}

static int root_peer(void *arg, int fd, uid_t *uid)
{
	(void)arg;
	(void)fd;
	*uid = 0;
	return 0;
}

/* The conversation: the password for every prompt that hides what is typed. */
static int conv(int n, const struct pam_message **msg, struct pam_response **resp, void *arg)
{
	struct pam_response *r = calloc((size_t)n, sizeof *r);
	if (r == NULL)
		return PAM_BUF_ERR;
	for (int i = 0; i < n; i++)
		if (msg[i]->msg_style == PAM_PROMPT_ECHO_OFF)
			r[i].resp = strdup(arg);
	*resp = r;
	return PAM_SUCCESS;
}

/* pam_authenticate of user with password pw from rhost, with the service file service in
 * confdir; and, when acct is set, pam_acct_mgmt and pam_chauthtok's answers too. */
static int auth(const char *confdir, const char *service, const char *user, const char *pw,
		const char *rhost, int *acct, int *chauthtok)
{
	struct pam_conv c = {conv, (void *)pw};
	pam_handle_t *h = NULL;
	int rc = pam_start_confdir(service, user, &c, confdir, &h);
	if (rc != PAM_SUCCESS) {
		printf("pam_start_confdir: %d\n", rc);
		return rc;
	}
	pam_set_item(h, PAM_RHOST, rhost);
	rc = pam_authenticate(h, 0);
	if (acct != NULL)
		*acct = pam_acct_mgmt(h, 0);
	if (chauthtok != NULL)
		*chauthtok = pam_chauthtok(h, 0);
	pam_end(h, rc);
	return rc;
}

static int write_file(const char *path, const char *text)
{
	FILE *f = fopen(path, "w");
	if (f == NULL)
		return -1;
	fputs(text, f);
	return fclose(f);
}

/* "ask": one question to a running service's socket. */
static int ask(const char *dir, const char *module, const char *sock, const char *user,
	       const char *pw, const char *rhost)
{
	char confdir[4096], svc[4200], text[16384];
	snprintf(confdir, sizeof confdir, "%s/pam.d", dir);
	snprintf(svc, sizeof svc, "%s/ask", confdir);
	snprintf(text, sizeof text, "auth required %s socket=%s\n", module, sock);
	if ((mkdir(confdir, 0755) != 0 && errno != EEXIST) || write_file(svc, text) != 0) {
		perror(svc);
		return 2;
	}
	int rc = auth(confdir, "ask", user, pw, rhost, NULL, NULL);
	if (rc == PAM_SUCCESS) {
		printf("OK\n");
		return 0;
	}
	printf("NO (%s)\n", pam_strerror(NULL, rc));
	return 1;
}

int main(int argc, char **argv)
{
	if (argc == 8 && strcmp(argv[1], "ask") == 0)
		return ask(argv[2], argv[3], argv[4], argv[5], argv[6], argv[7]);
	if (argc != 3) {
		fprintf(stderr, "usage: pam_slc_check DIR MODULE\n"
				"       pam_slc_check ask DIR MODULE SOCKET USER PASSWORD RHOST\n");
		return 2;
	}
	const char *dir = argv[1], *module = argv[2];
	char users[4096], sock[4096], auditp[4096], confdir[4096], svc[4200], text[16384];
	snprintf(users, sizeof users, "%s/users.json", dir);
	snprintf(sock, sizeof sock, "%s/pam.sock", dir);
	snprintf(auditp, sizeof auditp, "%s/audit.log", dir);
	snprintf(confdir, sizeof confdir, "%s/pam.d", dir);

	/* the service files: one asking the server, one whose socket is not there */
	snprintf(svc, sizeof svc, "%s/check", confdir);
	snprintf(text, sizeof text,
		 "auth required %s socket=%s\naccount required %s\npassword required %s\n",
		 module, sock, module, module);
	if (write_file(svc, text) != 0) {
		perror(svc);
		return 1;
	}
	snprintf(svc, sizeof svc, "%s/nosocket", confdir);
	snprintf(text, sizeof text, "auth required %s socket=%s/none.sock\n", module, dir);
	if (write_file(svc, text) != 0) {
		perror(svc);
		return 1;
	}

	struct store st;
	char err[512] = "";
	struct store_opts opts = {.root_is_user = true};
	if (store_open(&st, users, &opts, err, sizeof err) != 0 ||
	    store_create(&st, "alice", "alice's password", "user", NULL, 0, NULL, 0, false, err,
			 sizeof err) != 0 ||
	    store_create(&st, "newbie", "default password", "user", NULL, 0, NULL, 0, true, err,
			 sizeof err) != 0) {
		fprintf(stderr, "the users: %s\n", err);
		return 1;
	}
	struct audit *audit = audit_open(auditp, AUDIT_CAP);
	struct limiter *lim = limiter_new();
	struct loop *l = loop_new(NULL);
	if (audit == NULL || lim == NULL || l == NULL || loop_on_wake(l, on_wake, NULL) != 0) {
		fprintf(stderr, "out of memory\n");
		return 1;
	}
	struct pam_ctx ctx = {.store = &st, .limiter = lim, .audit = audit};
	if (geteuid() == 0) {
		printf("as root: the server's peer check is the kernel's (SO_PEERCRED)\n");
	} else {
		printf("not root (uid %u): the server is told the peer is root\n",
		       (unsigned)geteuid());
		ctx.peer_uid = root_peer;
	}
	if (pamd_listen(l, sock, &ctx, err, sizeof err) != 0) {
		fprintf(stderr, "pamd_listen: %s\n", err);
		return 1;
	}
	pthread_t th;
	if (pthread_create(&th, NULL, run_loop, l) != 0) {
		fprintf(stderr, "pthread_create failed\n");
		return 1;
	}

	int acct = -1, chauthtok = -1;
	int rc = auth(confdir, "check", "alice", "alice's password", "192.0.2.10", &acct,
		      &chauthtok);
	EXPECT(rc == PAM_SUCCESS, "alice, the right password: %s", pam_strerror(NULL, rc));
	EXPECT(acct == PAM_SUCCESS, "account: %s", pam_strerror(NULL, acct));
	EXPECT(chauthtok == PAM_AUTHTOK_ERR, "password change refused: %s",
	       pam_strerror(NULL, chauthtok));
	rc = auth(confdir, "check", "alice", "wrong", "192.0.2.10", NULL, NULL);
	EXPECT(rc == PAM_AUTH_ERR, "alice, a wrong password: %s", pam_strerror(NULL, rc));
	rc = auth(confdir, "check", "newbie", "default password", "192.0.2.10", NULL, NULL);
	EXPECT(rc == PAM_AUTH_ERR, "newbie (must change), the right password: %s",
	       pam_strerror(NULL, rc));
	rc = auth(confdir, "check", "ghost", "x", "192.0.2.10", NULL, NULL);
	EXPECT(rc == PAM_AUTH_ERR, "an unknown name: %s", pam_strerror(NULL, rc));
	/* the module's own limit: a 401-byte password is "no" without asking */
	char p401[402];
	memset(p401, 'p', 401);
	p401[401] = '\0';
	rc = auth(confdir, "check", "alice", p401, "192.0.2.10", NULL, NULL);
	EXPECT(rc == PAM_AUTH_ERR, "a 401-byte password: %s", pam_strerror(NULL, rc));
	/* no service: the module falls back to the account's own hash (none here) */
	rc = auth(confdir, "nosocket", "alice", "alice's password", "192.0.2.10", NULL, NULL);
	EXPECT(rc == PAM_AUTH_ERR, "no service, no system account: %s", pam_strerror(NULL, rc));

	atomic_store(&stop, 1);
	loop_wake(l);
	pthread_join(th, NULL);
	pamd_close(&ctx);

	FILE *f = fopen(auditp, "r");
	size_t n = f != NULL ? fread(text, 1, sizeof text - 1, f) : 0;
	text[n] = '\0';
	if (f != NULL)
		fclose(f);
	static const char *const want[] = {
		" alice - SSH password from 192.0.2.10 accepted (the unit's own password)\n",
		" alice - SSH password from 192.0.2.10 refused (the unit's own password)\n",
		" newbie - SSH password from 192.0.2.10 refused (the password must be changed in "
		"the web UI first)\n",
		" ? - SSH password from 192.0.2.10 refused (no such user)\n",
	};
	/* each line is "YYYY-MM-DD HH:MM:SS" and then the text */
	const char *p = text;
	int lines = 0;
	for (size_t i = 0; i < sizeof want / sizeof want[0]; i++) {
		const char *nl = strchr(p, '\n');
		bool ok = nl != NULL && (size_t)(nl - p) > 19 &&
			  strncmp(p + 19, want[i], strlen(want[i])) == 0;
		EXPECT(ok, "activity line %zu:%.*s", i + 1, (int)strlen(want[i]) - 1, want[i]);
		if (nl == NULL)
			break;
		p = nl + 1;
		lines++;
	}
	EXPECT(*p == '\0', "no more activity lines (%d read)", lines);
	printf("%s\n", failed ? "FAIL" : "PASS: pam_slc.so and the console-c PAM socket");
	audit_close(audit);
	limiter_free(lim);
	store_close(&st);
	loop_free(l);
	return failed;
}
