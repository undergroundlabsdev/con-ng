/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * con-key on the Opengear: the unit's master key in the board flash, for root:
 *
 *   con-key status            whether there is one, its number, what is encrypted with it
 *   con-key create [--clear]  makes the unit's key (it asks first); once for each unit.
 *                             --clear: also where the flash holds something unknown
 *   con-key encrypt           encrypts the stored logins if that can be done now, or says what is in
 *                             the way (it is done by itself: usr/lib/con-ng/key-form)
 *   con-key load              at start: reads it, repairs it, gives the service its key
 *   con-key reset             for con-reset, once the settings are gone: the next key
 *
 * and for con-consoled, as its own account (it links no OpenSSL): con-key seal and con-key
 * open, a filter that ends with its input. One line for each value, its words apart by one
 * space, texts in base64 ("-" for an empty one):
 *
 *   seal:  KIND PLAIN BIND...    answered with the sealed text
 *   open:  KIND SEALED BIND...   answered with "= PLAIN", "damaged" or "other-key"
 *
 * The master key never leaves this process; seal and open have the key derived from it, from
 * /run/con-ng/key/settings. As the SLC's (console/cmd/con-consoled/masterkeycmd.go); the
 * design is docs/superpowers/specs/2026-12-24-master-key-design.md. No key is made but by
 * create: birth at the first start is a commit of its own, after the owner's yes.
 */
#include <errno.h>
#include <fcntl.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "mtd.h"
#include "record.h"
#include "safefile.h"
#include "sealed.h"

/* Set by the tests alone (root runs this: its environment is root's own). */
static const char *env(const char *name, const char *otherwise)
{
	const char *v = getenv(name);
	return v != NULL && *v != '\0' ? v : otherwise;
}
#define STATE env("CON_NG_STATE_DIR", "/var/lib/con-ng/console")
#define RUN env("CON_NG_RUN", "/run/con-ng")

/* The files that can hold sealed values, on either make: masterkey.SealedFiles in Go. */
static const char *const FILES[] = { "systems-sealed.json", "offbox-backup-sealed.json",
				     "snmp-sealed.json", "aaa.json", "aaa-client.pem", "aaa-key.new.pem" };
/* On purpose not among them: mothership-users.json with the kind users-key (a lost key is made again there), and,
 * reserved and not used yet, ups-sealed.json with ups-password and wifi-sealed.json with wifi-password
 * (masterkey/files.go says what they are). They hold up neither a new master key nor an update. */
#define MAX_NAMED 16

struct stored {
	char files[256], unread[256];    /* names, ", " between */
	unsigned char named[MAX_NAMED][8];
	size_t nnamed;
	bool more;                       /* than named has room for */
};

static void add_name(char *list, size_t len, const char *name)
{
	size_t n = strlen(list);
	snprintf(list + n, len - n, "%s%s", n ? ", " : "", name);
}

static void look(struct stored *s)
{
	memset(s, 0, sizeof *s);
	for (size_t i = 0; i < sizeof FILES / sizeof FILES[0]; i++) {
		char path[512], *b;
		size_t len, pos = 0;
		unsigned char n[8];
		bool any = false;
		snprintf(path, sizeof path, "%s/%s", STATE, FILES[i]);
		if (safefile_read(path, 4 << 20, &b, &len, NULL, 0) != 0) {
			if (errno != ENOENT)
				add_name(s->unread, sizeof s->unread, FILES[i]);
			continue;
		}
		while (sealed_named(b, len, &pos, n)) {
			size_t j = 0;
			any = true;
			while (j < s->nnamed && memcmp(s->named[j], n, 8) != 0)
				j++;
			if (j < s->nnamed)
				continue;
			if (s->nnamed == MAX_NAMED)
				s->more = true;
			else
				memcpy(s->named[s->nnamed++], n, 8);
		}
		free(b);
		if (any)
			add_name(s->files, sizeof s->files, FILES[i]);
	}
}

static bool any_stored(const struct stored *s)
{
	return s->files[0] || s->unread[0];
}

static int fail(const char *what, const char *why)
{
	fprintf(stderr, "con-key: %s%s%s\n", what, why ? ": " : "", why ? why : "");
	return 1;
}

static void first_line(const char *path, char *out, size_t len)
{
	FILE *f = fopen(path, "re");
	out[0] = '\0';
	if (f == NULL)
		return;
	if (fgets(out, (int)len, f) == NULL)
		out[0] = '\0';
	out[strcspn(out, "\r\n")] = '\0';
	fclose(f);
}

static void identity(struct kr_identity *id)
{
	*id = (struct kr_identity){ .make = 2, .model = "Opengear IM42xx" };
	first_line(env("CON_NG_ROOT_FILE", "/etc/con-ng-root"), id->version, sizeof id->version);
	struct tm tm;
	time_t t = time(NULL);
	if (gmtime_r(&t, &tm) != NULL && tm.tm_year >= 2026 - 1900) /* else the clock was not set */
		id->born = (uint64_t)t;
	for (int i = 0; i < 2; i++) {
		char path[128], v[32];
		unsigned m[6];
		snprintf(path, sizeof path, "/sys/class/net/eth%d/address", i);
		first_line(path, v, sizeof v);
		if (sscanf(v, "%2x:%2x:%2x:%2x:%2x:%2x", m, m + 1, m + 2, m + 3, m + 4, m + 5) == 6)
			for (int j = 0; j < 6; j++)
				id->mac[i][j] = (unsigned char)m[j];
	}
}

/* A file of RUN/key, whole; service: for the owner of the service's folder. */
static int put(const char *name, const void *data, size_t len, mode_t mode, bool service)
{
	char path[512], tmp[520];
	struct stat st;
	snprintf(path, sizeof path, "%s/key/%s", RUN, name);
	snprintf(tmp, sizeof tmp, "%s.new", path);
	unlink(tmp); /* the folder is root's: one that a killed con-key left */
	int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
	if (fd < 0)
		return fail(tmp, strerror(errno));
	int ok = (!service || geteuid() != 0 ||
		  (lstat(STATE, &st) == 0 && fchown(fd, st.st_uid, st.st_gid) == 0)) &&
		 fchmod(fd, mode) == 0 && write(fd, data, len) == (ssize_t)len;
	int e = errno;
	if (close(fd) == 0 && ok && rename(tmp, path) == 0)
		return 0;
	if (ok)
		e = errno;
	unlink(tmp);
	return fail(path, strerror(e));
}

/* Reads the flash (again, after a write), repairs what can be repaired, removes keys no longer
 * needed (repair: both only then), and gives the service its key and the state. */
static int hand(struct mtd *m, bool repair)
{
	struct kr r;
	struct stored s;
	bool done = false;
	char err[320], why[320], path[512], text[400], num[KEY_NUMBER_TEXT] = "-";
	unsigned char out[KR_MAX_KEYS * 40];
	int rc = 0;
	if (kr_read(&r, &m->flash) != 0)
		return fail("no memory", NULL);
	look(&s);
	if (repair && kr_repair(&r, &m->flash, &done, err, sizeof err) != 0)
		printf("ALERT: the master key is in one place only, and could not be written to the other: %s\n", err);
	else if (done)
		printf("the master key was missing from one of its two places, and was written there again\n");
	if (repair && !s.unread[0] && !s.more &&
	    kr_zero_old(&r, &m->flash, (const unsigned char(*)[8])s.named, s.nnamed, err, sizeof err) != 0)
		printf("an old master key could not be removed: %s\n", err);
	enum kr_state st = kr_state(&r, any_stored(&s), why, sizeof why);
	if (st == KR_UNUSABLE && any_stored(&s))
		printf("ALERT: this unit's master key cannot be read, nor the logins encrypted with it (con-key status): %s\n", why);
	if (st == KR_LOST)
		printf("ALERT: this unit's master key is lost: the logins encrypted with it must be entered again (con-key create makes a new key)\n");
	snprintf(path, sizeof path, "%s/key", RUN);
	if (mkdir(path, 0755) != 0 && errno != EEXIST)
		rc = fail(path, strerror(errno));
	for (size_t i = 0; rc == 0 && i < r.nkeys; i++) {
		struct key k;
		if (key_settings(&r.keys[i], &k) != 0)
			rc = fail("the service's key could not be derived", NULL);
		memcpy(out + 40 * i, k.number, 8);
		memcpy(out + 40 * i + 8, k.secret, 32);
		OPENSSL_cleanse(&k, sizeof k);
	}
	if (rc == 0 && r.nkeys > 0) {
		key_number_text(r.keys[0].number, num);
		rc = put("settings", out, 40 * r.nkeys, 0400, true);
	} else if (rc == 0) {
		snprintf(path, sizeof path, "%s/key/settings", RUN);
		if (unlink(path) != 0 && errno != ENOENT)
			rc = fail(path, strerror(errno));
	}
	OPENSSL_cleanse(out, sizeof out);
	kr_free(&r);
	if (rc != 0)
		return rc;
	printf("master key: %s\n", kr_state_name[st]);
	/* for key-form: whether anything is encrypted now */
	int n = snprintf(text, sizeof text, "%s%s%s", s.files, s.files[0] && s.unread[0] ? ", " : "", s.unread);
	if (put("stored", text, (size_t)n < sizeof text ? (size_t)n : sizeof text - 1, 0444, false) != 0)
		return 1;
	n = snprintf(text, sizeof text, "%s %s\n%s\n", kr_state_name[st], num, why);
	return put("state", text, (size_t)n, 0444, false);
}

static int status(struct mtd *m)
{
	struct kr r;
	struct stored s;
	char why[320], num[KEY_NUMBER_TEXT];
	if (kr_read(&r, &m->flash) != 0)
		return fail("no memory", NULL);
	look(&s);
	enum kr_state st = kr_state(&r, any_stored(&s), why, sizeof why);
	printf("master key: %s%s%s%s\n", kr_state_name[st], why[0] ? " (" : "", why, why[0] ? ")" : "");
	if (r.nkeys > 0) {
		key_number_text(r.keys[0].number, num);
		printf("key number: %s (the unit's key %d)\n", num, r.keys[0].number[0] << 8 | r.keys[0].number[1]);
	}
	if (r.has_id) {
		char born[40] = "at a time not known";
		time_t t = (time_t)r.id.born;
		struct tm tm;
		if (t != 0 && gmtime_r(&t, &tm) != NULL)
			strftime(born, sizeof born, "%Y-%m-%d %H:%M UTC", &tm);
		printf("unit: ");
		for (int i = 0; i < 16; i++)
			printf("%s%02x", i == 4 || i == 6 || i == 8 || i == 10 ? "-" : "", r.id.uuid[i]);
		printf(", made %s by con-ng %s on model %s\n", born, r.id.version, r.id.model);
	}
	if (s.files[0])
		printf("encrypted with it: %s\n", s.files);
	else if (!s.unread[0])
		printf("encrypted with it: nothing yet\n");
	if (s.unread[0])
		printf("could not be read: %s\n", s.unread);
	kr_free(&r);
	/* What key-form left: whether the logins may be encrypted, and which do not open. */
	char path[512], line[400];
	snprintf(path, sizeof path, "%s/key/form", RUN);
	FILE *f = fopen(path, "re");
	if (f != NULL) {
		if (fgets(line, sizeof line, f) != NULL && strcmp(line, "sealed\n") == 0)
			printf("the stored logins for other devices are encrypted\n");
		else if (fgets(line, sizeof line, f) != NULL)
			printf("the stored logins for other devices are not encrypted: %.*s\n", (int)strcspn(line, "\n"), line);
		fclose(f);
	}
	snprintf(path, sizeof path, "%s/key/unread", RUN);
	f = fopen(path, "re");
	for (int i = 0; f != NULL && fgets(line, sizeof line, f) != NULL; i++)
		printf("%s  %.*s\n", i > 0 ? "" : st == KR_UNUSABLE ? "these cannot be read now:\n" :
		       "these cannot be read, and must be entered again:\n", (int)strcspn(line, "\n"), line);
	if (f != NULL)
		fclose(f);
	return 0;
}

static bool yes(void)
{
	char b[100];
	printf("Type yes to go on: ");
	fflush(stdout);
	return fgets(b, sizeof b, stdin) != NULL && (b[strcspn(b, "\r\n")] = '\0', strcmp(b, "yes") == 0);
}

/* The lock that con-flash holds too for the whole of a write (the design, section 6): waited for at
 * most so long; -1, with the reason said. */
static int take_lock(int seconds)
{
	char path[512];
	if (mkdir(RUN, 0755) != 0 && errno != EEXIST)
		return fail(RUN, strerror(errno)), -1;
	snprintf(path, sizeof path, "%s/con-key.lock", RUN);
	int fd = open(path, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
	if (fd < 0)
		return fail(path, strerror(errno)), -1;
	for (int i = 0;; i++) {
		if (flock(fd, LOCK_EX | LOCK_NB) == 0)
			return fd;
		if (errno != EWOULDBLOCK && errno != EINTR)
			fail(path, strerror(errno));
		else if (i >= seconds * 20)
			fail("con-key, or an update, is at work: try again when it has ended", NULL);
		else {
			nanosleep(&(struct timespec){0, 50000000}, NULL);
			continue;
		}
		close(fd);
		return -1;
	}
}

/* What create would do: which places it erases first, whether one holds something unknown, and what of
 * the stored logins it gives up. */
struct plan {
	bool erase[KR_PLACES], other;
	struct stored s;
};

/* 0 and the plan, or 1 with the reason said. */
static int may_create(struct mtd *m, bool clear, struct plan *p)
{
	struct kr r;
	char why[320];
	memset(p, 0, sizeof *p);
	if (m->fd < 0)
		return fail("no key can be made", m->err);
	if (kr_read(&r, &m->flash) != 0)
		return fail("no memory", NULL);
	size_t had = r.nkeys;
	kr_state(&r, false, why, sizeof why);
	kr_free(&r);
	if (had > 0)
		return fail("the unit has a master key (con-key status)", NULL);
	for (int i = 0; i < KR_PLACES; i++) {
		enum mtd_holds is = mtd_look(m, i);
		p->erase[i] = is == MTD_PADDING || (is == MTD_OTHER && clear);
		p->other |= is == MTD_OTHER;
		if (is == MTD_OURS || p->erase[i])
			continue;
		if (is == MTD_OTHER)
			return fail(why, "if nothing there is needed, con-key create --clear erases it");
		return fail("no key can be made", why);
	}
	look(&p->s);
	return 0;
}

static int create(struct mtd *m, bool clear)
{
	struct kr r;
	struct kr_identity id;
	struct plan p, now;
	char err[320];
	if (may_create(m, clear, &p) != 0)
		return 1;
	const bool *erase = p.erase;
	const struct stored s = p.s;
	if (any_stored(&s)) {
		printf("This unit's master key is lost, but values encrypted with it are still stored:\n");
		printf("  %s%s%s\n", s.files, s.files[0] && s.unread[0] ? ", " : "", s.unread);
		printf("A new key cannot open them: those logins must be entered again.\n");
	}
	printf("This writes a new master key into two blocks of the board flash, for good.\n");
	for (int i = 0; i < KR_PLACES; i++)
		if (erase[i])
			printf("The block at 0x%lX is erased first: it holds %s.\n", KM_OFFSET + i * KM_BLOCK,
			       mtd_look(m, i) == MTD_PADDING ? "nothing but zeros" : "SOMETHING UNKNOWN, which is lost");
	printf("The boot loader's part of the flash is not touched. Do not switch the unit off meanwhile.\n");
	if (!yes())
		return fail("nothing written", NULL);
	/* Only now the lock (a prompt that nobody answers holds nobody up), and everything looked at again.
	 * It is held until the process ends. */
	if (take_lock(0) < 0 || may_create(m, clear, &now) != 0)
		return 1;
	if (memcmp(&p, &now, sizeof p) != 0)
		return fail("nothing written", "what is in the flash, or the stored logins, changed while this asked; try again");
	for (int i = 0; i < KR_PLACES; i++)
		if (erase[i] && mtd_erase(m, i, clear && p.other, err, sizeof err) != 0)
			return fail("no key was made", err);
	identity(&id);
	if (kr_read(&r, &m->flash) != 0)
		return fail("no memory", NULL);
	int rc = kr_create(&r, &m->flash, &id, err, sizeof err);
	const size_t had = r.nkeys;
	kr_free(&r);
	if (had == 0)
		return fail("no key was made", err);
	if (rc != 0)
		printf("ALERT: the key is not in both places: %s\n", err);
	return hand(m, true);
}

static int reset(struct mtd *m)
{
	struct kr r;
	struct stored s;
	char err[320];
	look(&s);
	if (any_stored(&s))
		return fail("encrypted values are still stored: con-reset removes them first", NULL);
	if (kr_read(&r, &m->flash) != 0)
		return fail("no memory", NULL);
	if (r.nkeys > 0) {
		unsigned char old[8];
		memcpy(old, r.keys[0].number, 8);
		int rc = kr_renew(&r, &m->flash, err, sizeof err);
		if (memcmp(old, r.keys[0].number, 8) == 0)
			printf("ALERT: the master key could not be renewed, and is the old one: %s\n", err);
		else if (rc != 0)
			printf("ALERT: the master key was renewed, but not everywhere: %s\n", err);
		else
			printf("the master key was renewed\n");
	}
	kr_free(&r);
	return hand(m, true);
}

/* --- seal and open --- */

#define LINE_MAX_ (1 << 20)
#define MAX_BIND 8

/* A word's text (malloc'd, NUL-terminated beyond *len); NULL if it is not base64. */
static unsigned char *unword(const char *w, size_t *len)
{
	size_t n = strcmp(w, "-") == 0 ? 0 : strlen(w);
	unsigned char *b = malloc(n / 4 * 3 + 1);
	int got = b == NULL ? -1 : n == 0 ? 0 : EVP_DecodeBlock(b, (const unsigned char *)w, (int)n);
	if (got < 0 || n % 4 != 0) {
		free(b);
		return NULL;
	}
	while (n > 0 && got > 0 && w[n - 1] == '=') {
		got--;
		n--;
	}
	b[got] = '\0';
	*len = (size_t)got;
	return b;
}

static void out_word(const unsigned char *b, size_t len)
{
	char *t = malloc((len + 2) / 3 * 4 + 1);
	if (t == NULL)
		exit(fail("no memory", NULL));
	EVP_EncodeBlock((unsigned char *)t, b, (int)len);
	printf("= %s\n", len ? t : "-");
	OPENSSL_cleanse(t, strlen(t));
	free(t);
}

static int one(const struct key *keys, size_t nkeys, bool seal, char *line)
{
	char *word[2 + MAX_BIND], *save = NULL;
	unsigned char *bind[MAX_BIND] = { NULL }, *b = NULL;
	size_t n = 0, len, nbind = 0;
	int rc = -1;
	for (char *w = strtok_r(line, " ", &save); w != NULL; w = strtok_r(NULL, " ", &save)) {
		if (n == 2 + MAX_BIND)
			return -1;
		word[n++] = w;
	}
	if (n < 2)
		return -1;
	for (; nbind < n - 2; nbind++) {
		bind[nbind] = unword(word[2 + nbind], &len);
		if (bind[nbind] == NULL || strlen((char *)bind[nbind]) != len)
			goto out;
	}
	if (seal) {
		b = unword(word[1], &len);
		char *s = b == NULL ? NULL : sealed_seal(&keys[0], word[0], (const char *const *)bind, nbind, b, len, NULL);
		/* opened again, to be sure: what is sealed now is soon the only copy */
		unsigned char *back = NULL;
		size_t n2 = 0;
		if (s != NULL && sealed_open(&keys[0], 1, word[0], (const char *const *)bind, nbind, s, &back, &n2) == SEALED_OK &&
		    n2 == len && memcmp(back, b, len) == 0) {
			puts(s);
			rc = 0;
		}
		if (back != NULL)
			OPENSSL_cleanse(back, n2);
		free(back);
		free(s);
	} else {
		switch (sealed_open(keys, nkeys, word[0], (const char *const *)bind, nbind, word[1], &b, &len)) {
		case SEALED_OK: out_word(b, len); rc = 0; break;
		case SEALED_DAMAGED: puts("damaged"); rc = 0; break;
		case SEALED_OTHER_KEY: puts("other-key"); rc = 0; break;
		}
	}
	if (b != NULL)
		OPENSSL_cleanse(b, len);
out:
	free(b);
	for (size_t i = 0; i < nbind + 1 && i < MAX_BIND; i++)
		free(bind[i]);
	return rc;
}

static int filter(bool seal)
{
	struct key keys[KR_MAX_KEYS];
	unsigned char b[sizeof keys + 1];
	char path[512];
	snprintf(path, sizeof path, "%s/key/settings", RUN);
	int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
	ssize_t n = fd < 0 ? -1 : read(fd, b, sizeof b);
	if (n < 0)
		return fail(path, strerror(errno));
	close(fd);
	if (n == 0 || n % 40 != 0 || (size_t)n > sizeof keys)
		return fail(path, "damaged");
	size_t nkeys = (size_t)n / 40;
	for (size_t i = 0; i < nkeys; i++) {
		memcpy(keys[i].number, b + 40 * i, 8);
		memcpy(keys[i].secret, b + 40 * i + 8, 32);
	}
	char *line = malloc(LINE_MAX_);
	int rc = line == NULL ? fail("no memory", NULL) : 0;
	while (rc == 0 && fgets(line, LINE_MAX_, stdin) != NULL) {
		size_t len = strlen(line);
		if (len == 0 || line[len - 1] != '\n' || (line[len - 1] = '\0', one(keys, nkeys, seal, line) != 0))
			rc = fail("a line that is not as it must be", NULL);
		else if (fflush(stdout) != 0) /* each is answered before the next is asked */
			rc = fail("writing", strerror(errno));
	}
	if (rc == 0 && ferror(stdin))
		rc = fail("reading", strerror(errno));
	if (line != NULL)
		OPENSSL_cleanse(line, LINE_MAX_);
	free(line);
	OPENSSL_cleanse(keys, sizeof keys);
	OPENSSL_cleanse(b, sizeof b);
	return rc;
}

int main(int argc, char **argv)
{
	static const struct rlimit no_core = { 0, 0 };
	const char *cmd = argc > 1 ? argv[1] : "";
	bool clear = argc == 3 && strcmp(cmd, "create") == 0 && strcmp(argv[2], "--clear") == 0;
	bool is_create = strcmp(cmd, "create") == 0, is_load = strcmp(cmd, "load") == 0,
	     is_reset = strcmp(cmd, "reset") == 0, is_status = strcmp(cmd, "status") == 0;
	setrlimit(RLIMIT_CORE, &no_core);
	umask(022);
	if (argc == 2 && (strcmp(cmd, "seal") == 0 || strcmp(cmd, "open") == 0))
		return filter(cmd[0] == 's');
	const char *form = env("CON_NG_KEYFORM", "/usr/lib/con-ng/key-form");
	if (argc == 2 && strcmp(cmd, "encrypt") == 0) {
		execl(form, "key-form", "encrypt", (char *)NULL);
		return fail(form, strerror(errno));
	}
	if ((argc != 2 && !clear) || !(is_create || is_load || is_reset || is_status)) {
		fprintf(stderr, "usage: con-key status | create [--clear] | encrypt\n");
		return 2;
	}
	/* A system that was not unpacked whole (S00second) only reads the key: what it lacks could be what
	 * a write needs. */
	char cut[512];
	struct stat st;
	snprintf(cut, sizeof cut, "%s/not-whole", RUN);
	const bool whole = lstat(cut, &st) != 0 && errno == ENOENT;
	if (!whole && (is_create || is_reset))
		return fail("this system was not unpacked whole: it writes no master key (write a good image first: con-flash)", NULL);
	/* (far longer than anything holds it but an update, which leaves a reset without a new key) */
	if ((is_load || is_reset) && take_lock(atoi(env("CON_NG_KEY_WAIT", "60"))) < 0)
		return 1;
	struct mtd m;
	mtd_open(&m, env("CON_NG_SYS_MTD", "/sys/class/mtd"), env("CON_NG_DEV", "/dev"), !is_status && whole);
	int rc = is_status ? status(&m) : is_create ? create(&m, clear) : is_reset ? reset(&m) : hand(&m, whole);
	mtd_close(&m);
	if (is_create && rc == 0) { /* (it takes the lock itself: ours goes with the exec) */
		fflush(stdout);
		execl(form, "key-form", "created", (char *)NULL);
	}
	return rc;
}
