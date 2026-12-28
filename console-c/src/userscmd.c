/* SPDX-License-Identifier: GPL-2.0-only */
/* userscmd: see userscmd.h. The model is console/cmd/con-consoled/users.go. */
#include "userscmd.h"

#include <limits.h>
#include <stdlib.h>
#include <string.h>

#include "aaacfg.h"
#include "consoled.h"
#include "gojson.h"
#include "safefile.h"
#include "syslabel.h"

#define OWN_PASSWORDS "login servers: none; the unit's own passwords decide\n"
#define BACK "back to the unit's own passwords: con-users login-servers off"

static int no_user(const char *name, char *err, size_t errlen)
{
	struct buf q = {0};
	go_quote(&q, name, strlen(name));
	snprintf(err, errlen, "no user %s", buf_str(&q));
	buf_free(&q);
	return -1;
}

/* A change in the activity record, as the web UI's is. */
static void record(const char *state, const char *what)
{
	char who[96];
	audit_line(state, AUDIT_ADMIN, users_by_doas(who), "", what);
}

static void ranges(struct buf *b, const struct portset *p)
{
	const char *sep = "";
	for (int n = 1; n <= USERS_MAX_PORTS; n++) {
		int to = n;
		if (!portset_has(p, n))
			continue;
		while (portset_has(p, to + 1))
			to++;
		buf_addf(b, n == to ? "%s%d" : "%s%d-%d", sep, n, to);
		sep = ",";
		n = to;
	}
}

static void ports_text(struct buf *b, const struct portset *p)
{
	size_t before = b->len;
	if (p->bits == ((uint64_t)1 << USERS_MAX_PORTS) * 2 - 2)
		buf_adds(b, "all");
	else
		ranges(b, p);
	if (b->len == before)
		buf_adds(b, "none");
}

/* "ports 1-4,9; watch 5; manage 6; NET-A use" */
static void user_ports(struct buf *b, const struct user *u)
{
	buf_adds(b, "ports ");
	if (u->role == ROLE_ADMIN || u->use_all)
		buf_adds(b, "all");
	else
		ports_text(b, &u->use);
	if (u->role == ROLE_ADMIN)
		return;
	const struct portset *more[] = {&u->watch, &u->manage};
	for (int i = 0; i < 2; i++) {
		if (more[i]->bits != 0) {
			buf_adds(b, i == 0 ? "; watch " : "; manage ");
			ports_text(b, more[i]);
		}
	}
	for (int i = 0; i < u->nsystems; i++) {
		char label[SYSLABEL_LEN];
		buf_addf(b, "; %s %s", sys_label(atoi(u->systems[i].key), label), u->systems[i].value);
	}
}

static void keys_text(struct buf *b, int n)
{
	if (n == 0)
		buf_adds(b, "no keys");
	else
		buf_addf(b, n == 1 ? "%d key" : "%d keys", n);
}

static int list(struct store *s, FILE *out, char *err, size_t errlen)
{
	int n, wide = 0;
	struct buf b = {0};
	const struct user *u = store_users(s, &n);
	if (n == 0)
		buf_adds(&b, "no users\n");
	for (int i = 0; i < n; i++)
		if ((int)strlen(u[i].name) > wide)
			wide = (int)strlen(u[i].name);
	for (int i = 0; i < n; i++) {
		buf_addf(&b, "%-*s  %-13s  ", wide, u[i].name, u[i].role == ROLE_ADMIN ? "administrator" : "ordinary user");
		user_ports(&b, &u[i]);
		buf_adds(&b, "; ");
		keys_text(&b, u[i].nkeys);
		buf_adds(&b, u[i].must_change ? "; must change the password\n" : "\n");
	}
	if (b.oom) {
		buf_free(&b);
		snprintf(err, errlen, "cannot allocate memory");
		return -1;
	}
	fputs(buf_str(&b), out);
	buf_free(&b);
	return 0;
}

int userscmd_ports(const char *text, int v[USERS_MAX_PORTS])
{
	struct portset got = {0};
	for (const char *p = text;; p++) {
		int end[2];
		for (int i = 0; i < 2; i++) {
			size_t n = strspn(p, "0123456789");
			if (n == 0 || n > 2 || *p == '0')
				return -1;
			end[i] = atoi(p);
			p += n;
			if (i == 0 && *p != '-')
				end[++i] = end[0];
			else if (i == 0)
				p++;
		}
		if (end[1] > USERS_MAX_PORTS || end[0] > end[1])
			return -1;
		for (int n = end[0]; n <= end[1]; n++)
			got.bits |= (uint64_t)1 << n;
		if (*p == '\0')
			break;
		if (*p != ',')
			return -1;
	}
	int n = 0;
	for (int i = 1; i <= USERS_MAX_PORTS; i++)
		if (portset_has(&got, i))
			v[n++] = i;
	return n;
}

static int ports(const char *state, struct store *s, const char *name, const char *to, FILE *out, FILE *msg, char *err, size_t errlen)
{
	int v[USERS_MAX_PORTS], n = 0;
	const struct user *u = store_find(s, name);
	if (u == NULL)
		return no_user(name, err, errlen);
	bool all = to != NULL && strcmp(to, "all") == 0, admin = u->role == ROLE_ADMIN;
	if (to != NULL && !all && strcmp(to, "none") != 0 && (n = userscmd_ports(to, v)) < 0) {
		char cut[41];
		struct buf q = {0};
		snprintf(cut, sizeof cut, "%s", to);
		go_quote(&q, cut, strlen(cut));
		snprintf(err, errlen, "%s is not a list of ports: all, none, or numbers such as 1-4,9", buf_str(&q));
		buf_free(&q);
		return -1;
	}
	if (to != NULL && store_set_ports(s, name, all ? NULL : v, n, err, errlen) != 0)
		return -1;
	struct buf b = {0};
	if (to != NULL) {
		buf_addf(&b, "user %s changed: ports %s (con-users)", name, to);
		record(state, buf_str(&b));
		b.len = 0;
	}
	if ((u = store_find(s, name)) != NULL)
		user_ports(&b, u);
	fprintf(to != NULL ? msg : out, "%s: %s\n", name, buf_str(&b));
	buf_free(&b);
	if (to != NULL && admin)
		fprintf(msg, "an administrator has all ports, whatever is set here\n");
	return to != NULL ? 0 : 1;
}

static int login_servers(const char *state, bool off, FILE *out, FILE *msg, char *err, size_t errlen)
{
	char path[PATH_MAX], why[1024] = "";
	struct aaacfg c;
	safefile_join(path, sizeof path, state, AAA_FILE);
	int bad = aaacfg_load(path, &c, why, sizeof why), rc = 1;
	/* (a secret that cannot be read just now: the rest of the setting is there) */
	if (bad != 0 && aaacfg_pending(&c) && !off)
		bad = 0;
	if (bad == 0 && c.mode == AAA_OFF) {
		fputs(OWN_PASSWORDS, off ? msg : out);
	} else if (!off && bad != 0) {
		snprintf(err, errlen, "the login servers' setting cannot be read (%s); " BACK, why);
		rc = -1;
	} else if (!off) {
		const char *how = c.tls ? " over TLS" : "";
#ifndef CON_NG_NO_LDAP
		if (c.mode == AAA_LDAP)
			how = c.ldap.starttls ? " (starttls)" : " (ldaps)";
#endif
		fprintf(out, "login servers: %s%s, ", aaacfg_name(&c), how);
		for (int i = 0; i < c.nservers; i++)
			fprintf(out, "%s%s", i > 0 ? ", " : "", c.server[i]);
		fprintf(out, "\n" BACK "\n");
	} else {
		/* Whatever state it is in: servers and secret stay where the web page keeps them too. */
		if (bad != 0 || c.mode == AAA_LDAP) {
			aaacfg_wipe(&c);
			memset(&c, 0, sizeof c);
			c.servers_null = true;
		}
		c.mode = AAA_OFF;
#ifndef CON_NG_NO_LDAP
		c.own[0] = '\0';
		c.own_uid = 0;
#endif
		int lock = safefile_lock(path, 20000, err, errlen);
		rc = lock == -1 ? -1 : aaacfg_save(path, &c, err, errlen);
		safefile_unlock(lock);
		if (rc == 0) {
			record(state, "outside password check: none (con-users)");
			fputs(OWN_PASSWORDS, msg);
		}
	}
	aaacfg_wipe(&c);
	return rc;
}

static int ssh_passwords(const char *state, struct store *s, const char *to, FILE *out, FILE *msg, char *err, size_t errlen)
{
	bool on = to != NULL ? strcmp(to, "on") == 0 : store_ssh_passwords(s);
	if (to != NULL) {
		if (store_set_ssh_passwords(s, on, err, errlen) != 0)
			return -1;
		record(state, on ? "passwords for SSH to the ports: on (con-users)" : "passwords for SSH to the ports: off (con-users)");
	}
	fputs(on ? "ssh-passwords on: SSH to the serial ports takes passwords and keys\n"
		 : "ssh-passwords off: SSH to the serial ports takes keys only\n", to != NULL ? msg : out);
	return to != NULL ? 0 : 1;
}

bool userscmd_is(int argc, char **argv)
{
	const char *w = argc > 0 ? argv[0] : "", *to = argc == 2 ? argv[1] : "";
	bool off = strcmp(to, "off") == 0;
	return (argc == 1 && strcmp(w, "list") == 0) || ((argc == 2 || argc == 3) && strcmp(w, "ports") == 0) ||
	       (strcmp(w, "login-servers") == 0 && (argc == 1 || off)) ||
	       (strcmp(w, "ssh-passwords") == 0 && (argc == 1 || off || strcmp(to, "on") == 0));
}

int userscmd(const char *state, struct store *s, int argc, char **argv, FILE *out, FILE *msg, char *err, size_t errlen)
{
	if (!userscmd_is(argc, argv))
		return -2;
	if (strcmp(argv[0], "list") == 0)
		return list(s, out, err, errlen) == 0 ? 1 : -1;
	if (strcmp(argv[0], "ports") == 0)
		return ports(state, s, argv[1], argc == 3 ? argv[2] : NULL, out, msg, err, errlen);
	if (strcmp(argv[0], "login-servers") == 0)
		return login_servers(state, argc == 2, out, msg, err, errlen);
	return ssh_passwords(state, s, argc == 2 ? argv[1] : NULL, out, msg, err, errlen);
}

void userscmd_ask_keys(FILE *msg, const char *whose, int have, const char *off)
{
	struct buf b = {0};
	keys_text(&b, have);
	fprintf(msg, "%s: %s now. Type or paste the new SSH keys, one a line (ssh-ed25519 ...): they take the place of the old ones.\n"
		     "To end: Ctrl-D on an empty line. With no key typed nothing is changed; to remove all keys: %s\n",
		whose, buf_str(&b), off);
	fflush(msg);
	buf_free(&b);
}
