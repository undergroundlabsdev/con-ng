/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * settings: the backup archive, its reading and the restore's checks (contracts W §6; plan 3
 * Task 5, ruling R5), against the Go service's own results: tests/fixtures/settings
 * (generator tools/opengear/fixture-gen/settings): Go's Backup of a fixed state (the tar
 * stream byte for byte, the gzip header), Go's Read of every archive under read/ (good
 * ones, and each kind of damage and trick), and Go's Prepare as the Opengear makes it
 * (prepare.txt: R5's files left out, the network loaded with the Opengear's offers, 6
 * ports). The certificate checks run the openssl at $T_OPENSSL (default /usr/bin/openssl).
 */
#include "t.h"

#define TFIX_DIR "settings"
#include "tfix.h"

#include <dirent.h>
#include <zlib.h>

#include "aaacfg.h"
#include "netcfg.h"
#include "msockd.h"
#include "pushsw.h"
#include "settings.h"
#include "usbdef.h"
#include "users.h"

#define TRIAL "0123456789abcdef"
#define CHUNK_TEST 16384 /* settings.c's inflate buffer */
#define OG_OFFERS "net-both dhcp-server accept-ra"

static const char *openssl(void)
{
	const char *o = getenv("T_OPENSSL");
	return o != NULL && *o != '\0' ? o : "/usr/bin/openssl";
}

static struct settings_unit unit(void)
{
	return (struct settings_unit){.nports = 6, .offers = OG_OFFERS, .root_is_user = false,
				      .openssl = openssl(), .helpers = getenv("CON_AAA"), .chosen = PICK_SYS | PICK_USB};
}

/* A restore, and what it says of the systems and USB consoles, "A|B|". */
static char said[2000];

static void say(void *arg, const char *note)
{
	(void)arg;
	strncat(said, note, sizeof said - strlen(said) - 2);
	strcat(said, "|");
}

static int restore_it(const char *state, char *gz, size_t len, const struct settings_unit *u, const char *trial, atomic_int *cancel,
		      int (*allowed)(void *arg, char *err, size_t errlen), void *arg, struct settings_restored *r, char *err,
		      size_t errlen)
{
	int rc = settings_restore(state, gz, len, u, trial, cancel, allowed, arg, r, err, errlen);
	said[0] = '\0';
	CHECK_INT(picked_notes(&r->picked, say, NULL), 0);
	picked_free(&r->picked);
	return rc;
}
#define settings_restore restore_it

/* The whole of a gzip stream (members joined), inflated: malloc'd, *n bytes. */
static char *gunzip(const char *gz, size_t len, size_t *n)
{
	z_stream zs;
	memset(&zs, 0, sizeof zs);
	if (!CHECK(inflateInit2(&zs, 16 + 15) == Z_OK))
		abort();
	size_t cap = 1 << 20, got = 0;
	char *out = malloc(cap);
	zs.next_in = (Bytef *)(uintptr_t)gz;
	zs.avail_in = (uInt)len;
	for (;;) {
		if (got == cap)
			out = realloc(out, cap *= 2);
		zs.next_out = (Bytef *)out + got;
		zs.avail_out = (uInt)(cap - got);
		int rc = inflate(&zs, Z_NO_FLUSH);
		got = cap - zs.avail_out;
		if (rc == Z_STREAM_END || rc != Z_OK)
			break;
	}
	inflateEnd(&zs);
	*n = got;
	return out;
}

static void hexval(const char *hex, struct buf *out)
{
	out->len = 0;
	if (strcmp(hex, "-") == 0)
		return;
	for (size_t i = 0; hex[i] != '\0' && hex[i + 1] != '\0'; i += 2) {
		unsigned v;
		sscanf(hex + i, "%2x", &v);
		char c = (char)v;
		buf_add(out, &c, 1);
	}
}

/* A fresh empty folder under the test's directory. */
static const char *fresh(const char *name)
{
	static char p[8][2900];
	static int next;
	char *d = p[next++ % 8];
	snprintf(d, sizeof p[0], "%s/%s", t_tmpdir(), name);
	if (!CHECK(mkdir(d, 0700) == 0))
		abort();
	return d;
}

/* What a folder holds: "NAME MODE SIZE" lines, sorted (names starting with "." too). */
static void listing(const char *dir, struct buf *out)
{
	out->len = 0;
	char *names[64];
	int n = 0;
	DIR *d = opendir(dir);
	REQUIRE(d != NULL);
	struct dirent *de;
	while ((de = readdir(d)) != NULL && n < 64)
		if (strcmp(de->d_name, ".") != 0 && strcmp(de->d_name, "..") != 0)
			names[n++] = strdup(de->d_name);
	closedir(d);
	for (int i = 0; i < n; i++)
		for (int j = i + 1; j < n; j++)
			if (strcmp(names[j], names[i]) < 0) {
				char *t = names[i];
				names[i] = names[j];
				names[j] = t;
			}
	for (int i = 0; i < n; i++) {
		struct stat st;
		lstat(path_in(dir, names[i]), &st);
		buf_addf(out, "%s %o %lld\n", names[i], (unsigned)(st.st_mode & 07777), (long long)st.st_size);
		free(names[i]);
	}
}

/* ---- archives made here (for what is R5's own: too big, the gzip bomb) ---- */

static void tar_add(struct buf *t, const char *name, char type, const char *data, size_t len)
{
	unsigned char h[512] = {0};
	memcpy(h, name, strlen(name));
	snprintf((char *)h + 100, 8, "%07o", 0600);
	snprintf((char *)h + 108, 8, "%07o", 0);
	snprintf((char *)h + 116, 8, "%07o", 0);
	snprintf((char *)h + 124, 12, "%011zo", len);
	snprintf((char *)h + 136, 12, "%011o", 0);
	h[156] = (unsigned char)type;
	memcpy(h + 257, "ustar\0" "00", 8);
	memset(h + 148, ' ', 8);
	unsigned sum = 0;
	for (int i = 0; i < 512; i++)
		sum += h[i];
	snprintf((char *)h + 148, 8, "%06o", sum);
	h[155] = ' ';
	buf_add(t, h, 512);
	if (len > 0)
		buf_add(t, data, len);
	static const char zero[512];
	if (len % 512)
		buf_add(t, zero, 512 - len % 512);
}

static void tar_end(struct buf *t)
{
	static const char zero[1024];
	buf_add(t, zero, sizeof zero);
}

static void gzip_of(const struct buf *t, struct buf *out)
{
	z_stream zs;
	memset(&zs, 0, sizeof zs);
	REQUIRE(deflateInit2(&zs, 9, Z_DEFLATED, 16 + 15, 9, Z_DEFAULT_STRATEGY) == Z_OK);
	size_t cap = deflateBound(&zs, t->len);
	char *room = buf_room(out, cap);
	zs.next_in = (Bytef *)t->p;
	zs.avail_in = (uInt)t->len;
	zs.next_out = (Bytef *)room;
	zs.avail_out = (uInt)cap;
	REQUIRE(deflate(&zs, Z_FINISH) == Z_STREAM_END);
	buf_commit(out, cap - zs.avail_out);
	deflateEnd(&zs);
}

static const char man[] = "con-ng settings 1\nhost x\nmade 2026-12-01T00:00:00Z\n";

/* ---- Backup ---- */

/* Every file of a backup is named here, with whether the Opengear keeps it at a restore: a new
 * one is not taken, or dropped, without a word. */
TEST(every_file_is_kept_or_not)
{
	static const struct {
		const char *name;
		bool kept;
	} want[] = {
		{"users.json", true},
		{"ports.json", true},
		{"network.json", true},
		{"notice.txt", true},
		{"tls-key.pem", true},
		{"tls-cert.pem", true},
		{"crypto.json", true},
		{"aaa.json", true},
		{"aaa-ca.pem", true},
		{"aaa-client.pem", true},
		{"mothership-policy.json", true},
		{"systems.json", true},
		{"system-keys.json", true},
		{"mothership-systems.json", true},
		{"recovery.json", true},
		{"front-panel.json", true},
		{"offbox-backup.json", true},
		{"snmp.json", false},
		{"usb-consoles.json", true},
		{"snapshots.json", true},
		{"ups.json", true},
	};
	const int n = (int)(sizeof want / sizeof want[0]);
	CHECK_INT(n, SETTINGS_NFILES);
	for (int i = 0; i < n && i < SETTINGS_NFILES; i++) {
		CHECK_STR(settings_files[i], want[i].name);
		if (!CHECK(settings_skipped(i) == !want[i].kept))
			fprintf(stderr, "  %s\n", want[i].name);
		CHECK(settings_named(i));
	}
}

/* backup-layout-matches-go: the tar stream of the C archive is Go's byte for byte (every
 * file of settings.Files in order, the activity log left out; and a state holding three
 * of them), the gzip header is Go's; the time rounds up in the entries, not in the
 * manifest. With T_ARCHIVE_OUT set, the archive is also written there (for the generator's
 * -verify: Go's settings.Read of it). */
TEST(backup_layout_matches_go)
{
	struct timespec at = {1800000000, 600000000};
	const char *cases[][2] = {{"state", "backup.tar"}, {"state-some", "some.tar"}};
	for (size_t c = 0; c < 2; c++) {
		struct buf out = {0};
		char err[512] = "";
		if (!CHECK(settings_backup(fixture(cases[c][0]), "unit-7", at, &out, err, sizeof err) == 0))
			fprintf(stderr, "  %s\n", err);
		size_t want_n = 0, got_n = 0, go_n = 0;
		char *want = slurp(fixture(cases[c][1]), &want_n);
		REQUIRE(want != NULL);
		char *got = gunzip(out.p, out.len, &got_n);
		CHECK_INT(got_n, want_n);
		CHECK(got_n == want_n && memcmp(got, want, want_n) == 0);
		char *go = slurp(fixture("backup.tar.gz"), &go_n);
		REQUIRE(go != NULL && out.len > 10);
		CHECK(memcmp(out.p, go, 10) == 0);
		const char *keep = getenv("T_ARCHIVE_OUT");
		if (c == 0 && keep != NULL && *keep != '\0')
			put(keep, out.p, out.len, 0644);
		free(want);
		free(got);
		free(go);
		buf_free(&out);
	}
}

/* Go's safefile.Read: a link is refused (the whole backup fails); a file not there is left
 * out; more than 1 MiB in all is refused (R5: a backup this unit could not take back). */
TEST(backup_refuses)
{
	const char *d = fresh("st");
	put(path_in(d, "notice.txt"), "x\n", 2, 0600);
	symlink("/etc/passwd", path_in(d, "users.json"));
	struct buf out = {0};
	char err[512] = "", want[4400];
	struct timespec at = {1800000000, 0};
	CHECK(settings_backup(d, "h", at, &out, err, sizeof err) == -1);
	snprintf(want, sizeof want, "%s/users.json: too many levels of symbolic links (not a plain file?)", d);
	CHECK_STR(err, want);
	unlink(path_in(d, "users.json"));
	char *big = calloc(1, 600000);
	put(path_in(d, "users.json"), big, 600000, 0600);
	put(path_in(d, "ports.json"), big, 600000, 0600);
	out.len = 0;
	CHECK(settings_backup(d, "h", at, &out, err, sizeof err) == -1);
	CHECK_STR(err, "the settings are too big for a backup: over 1048576 bytes");
	unlink(path_in(d, "ports.json"));
	out.len = 0;
	CHECK(settings_backup(d, "h", at, &out, err, sizeof err) == 0);
	free(big);
	buf_free(&out);
}

/* ---- Read ---- */

/* Our text for an archive where we differ from Go's Read on purpose (W §11): a PAX
 * header's data over SETTINGS_SPECIAL_MAX (Go reads up to 1 MiB, and takes the archive). */
static const char *differs(const char *name)
{
	if (strcmp(name, "pax-too-long") == 0)
		return "not a settings backup: archive/tar: header field too long";
	return NULL;
}

/* restore refusal texts (W §6), reading: every archive of read.txt read as Go reads it:
 * the same files (those R5 drops reported as dropped, not written), or the same text. */
TEST(read_matches_go)
{
	FILE *fx = fopen(fixture("read.txt"), "r");
	REQUIRE(fx != NULL);
	static char line[1 << 21];
	int n = 0;
	struct buf want = {0}, l = {0};
	while (fgets(line, sizeof line, fx) != NULL) {
		line[strcspn(line, "\n")] = '\0';
		char *name = strtok(line, " "), *kind = strtok(NULL, " ");
		REQUIRE(name != NULL && kind != NULL);
		char file[600];
		snprintf(file, sizeof file, "read/%s.tar.gz", name);
		size_t len = 0;
		char *gz = slurp(fixture(file), &len);
		REQUIRE(gz != NULL);
		char dname[64];
		snprintf(dname, sizeof dname, "r%d", n++);
		const char *d = fresh(dname);
		struct settings_found f;
		char err[2048] = "";
		int rc = settings_read(gz, len, d, &f, err, sizeof err);
		free(gz);
		if (strcmp(kind, "err") == 0 || differs(name) != NULL) {
			if (strcmp(kind, "err") == 0)
				hexval(strtok(NULL, " "), &want);
			const char *w = differs(name) != NULL ? differs(name) : buf_str(&want);
			bool ok = CHECK_INT(rc, -1);
			size_t pre = strlen(w);
			if (strstr(name, ".prefix") != NULL) /* up to the last space: zlib's offset */
				pre = (size_t)(strrchr(w, ' ') - w);
			ok &= CHECK(strncmp(err, w, pre) == 0 && (pre != strlen(w) || err[pre] == '\0'));
			if (!ok)
				fprintf(stderr, "  %s: got \"%s\", want \"%s\"\n", name, err, w);
			continue;
		}
		if (!CHECK_INT(rc, 0)) {
			fprintf(stderr, "  %s: %s\n", name, err);
			continue;
		}
		unsigned kept = 0, skipped = 0;
		for (char *t = strtok(NULL, " "); t != NULL; t = strtok(NULL, " ")) {
			char *colon = strchr(t, ':');
			REQUIRE(colon != NULL);
			*colon = '\0';
			int i = 0;
			while (i < SETTINGS_NFILES && strcmp(settings_files[i], t) != 0)
				i++;
			REQUIRE(i < SETTINGS_NFILES);
			if (settings_skipped(i)) {
				skipped |= 1u << i;
				continue;
			}
			kept |= 1u << i;
			hexval(colon + 1, &want);
			size_t got_n = 0;
			char *got = slurp(path_in(d, t), &got_n);
			if (!CHECK(got != NULL && got_n == want.len && memcmp(got, want.p, got_n) == 0))
				fprintf(stderr, "  %s: %s not as Go read it\n", name, t);
			struct stat st;
			if (got != NULL && stat(path_in(d, t), &st) == 0)
				CHECK_INT(st.st_mode & 0777, 0600);
			free(got);
		}
		if (!(CHECK_INT(f.kept, kept) & CHECK_INT(f.skipped, skipped)))
			fprintf(stderr, "  %s\n", name);
		listing(d, &l);
		int files = 0;
		for (size_t i = 0; i < l.len; i++)
			files += l.p[i] == '\n';
		CHECK_INT(files, __builtin_popcount(kept));
	}
	fclose(fx);
	CHECK(n > 80);
	buf_free(&want);
	buf_free(&l);
}

/* Go's own backup reads back: every file of it is one the Opengear keeps. */
TEST(read_go_backup)
{
	size_t len = 0;
	char *gz = slurp(fixture("backup.tar.gz"), &len);
	REQUIRE(gz != NULL);
	const char *d = fresh("r");
	struct settings_found f;
	char err[512] = "";
	CHECK(settings_read(gz, len, d, &f, err, sizeof err) == 0);
	CHECK_INT(f.kept, 0x7ff);
	CHECK_INT(f.skipped, 0);
	for (int i = 0; i < 11; i++) {
		char rel[64];
		snprintf(rel, sizeof rel, "state/%s", settings_files[i]);
		char *a = slurp(fixture(rel), NULL), *b = slurp(path_in(d, settings_files[i]), NULL);
		CHECK(a != NULL && b != NULL && strcmp(a, b) == 0);
		free(a);
		free(b);
	}
	free(gz);
}

/* restore-too-big: the files kept may hold 1 MiB in all (R5; Go reads a 4 MiB tar): an
 * entry that would go past it is refused at its header, nothing of it inflated. Exactly
 * 1 MiB is taken. Files R5 drops do not count. */
TEST(restore_too_big)
{
	char *a = malloc(SETTINGS_MAX_FILE);
	memset(a, 'a', SETTINGS_MAX_FILE);
	const char *names[] = {"users.json", "ports.json", "network.json", "notice.txt", "crypto.json"};
	for (int over = 0; over <= 1; over++) {
		struct buf t = {0}, gz = {0};
		tar_add(&t, SETTINGS_MANIFEST, '0', man, strlen(man));
		tar_add(&t, "snmp.json", '0', a, SETTINGS_MAX_FILE);
		for (int i = 0; i < 4; i++)
			tar_add(&t, names[i], '0', a, SETTINGS_MAX_FILE);
		if (over)
			tar_add(&t, names[4], '0', "{}", 2);
		tar_end(&t);
		gzip_of(&t, &gz);
		const char *d = fresh(over ? "over" : "fits");
		struct settings_found f;
		char err[512] = "";
		int rc = settings_read(gz.p, gz.len, d, &f, err, sizeof err);
		if (over) {
			CHECK_INT(rc, -1);
			CHECK_STR(err, "not a settings backup: too big");
			CHECK_INT(f.kept_bytes, SETTINGS_KEPT_MAX);
			CHECK(access(path_in(d, "crypto.json"), F_OK) != 0);
		} else {
			CHECK_INT(rc, 0);
			CHECK_INT(f.kept_bytes, SETTINGS_KEPT_MAX);
			CHECK_INT(f.kept, 0xf);
			CHECK_INT(f.skipped, 1u << 17);
			/* the data read up to 16 KiB at a time (ruling D-11 (d)): 5 entries of 256 KiB
			 * and the manifest, a read cut short where the inflated piece ends */
			CHECK(f.data_reads >= 5 * (SETTINGS_MAX_FILE / CHUNK_TEST) + 1);
			CHECK(f.data_reads <= 2 * (5 * (SETTINGS_MAX_FILE / CHUNK_TEST) + 1));
		}
		buf_free(&t);
		buf_free(&gz);
	}
	free(a);
}

/* restore-gzip-bomb: a few KiB that inflate to many MiB stop at the 1 MiB kept limit: no
 * more of the tar is inflated than that and the headers (and nothing allocated for it: the
 * files are written as they come). A header that says 1 GiB is refused before a byte of
 * it is read. */
TEST(restore_gzip_bomb)
{
	char *z = calloc(1, SETTINGS_MAX_FILE);
	struct buf t = {0}, gz = {0};
	tar_add(&t, SETTINGS_MANIFEST, '0', man, strlen(man));
	const char *names[] = {"users.json", "ports.json", "network.json", "notice.txt",
			       "tls-key.pem", "tls-cert.pem", "crypto.json"};
	for (int i = 0; i < 7; i++)
		tar_add(&t, names[i], '0', z, SETTINGS_MAX_FILE);
	for (int i = 0; i < 64; i++) /* 64 MiB more of nothing after the end */
		buf_add(&t, z, SETTINGS_MAX_FILE);
	tar_end(&t);
	gzip_of(&t, &gz);
	CHECK(gz.len < 200 * 1024);
	const char *d = fresh("bomb");
	struct settings_found f;
	char err[512] = "";
	CHECK_INT(settings_read(gz.p, gz.len, d, &f, err, sizeof err), -1);
	CHECK_STR(err, "not a settings backup: too big");
	CHECK(f.tar_bytes <= SETTINGS_KEPT_MAX + 6 * 512 + 2 * CHUNK_TEST);
	buf_free(&t);
	buf_free(&gz);

	/* the size field says 1 GiB */
	struct buf u = {0}, gu = {0};
	tar_add(&u, SETTINGS_MANIFEST, '0', man, strlen(man));
	tar_add(&u, "users.json", '0', "", 0);
	memcpy(u.p + 512 * 2 + 124, "10000000000", 11);
	unsigned char *h = (unsigned char *)u.p + 1024;
	memset(h + 148, ' ', 8);
	unsigned sum = 0;
	for (int i = 0; i < 512; i++)
		sum += h[i];
	snprintf((char *)h + 148, 8, "%06o", sum);
	h[155] = ' ';
	tar_end(&u);
	gzip_of(&u, &gu);
	CHECK_INT(settings_read(gu.p, gu.len, d, &f, err, sizeof err), -1);
	CHECK_STR(err, "\"users.json\" in the backup is too big");
	CHECK(f.tar_bytes <= 3 * 512);
	buf_free(&u);
	buf_free(&gu);
	free(z);
}

/* A PAX sparse file: refused (Go would read it, expanded: W §11). */
TEST(read_pax_sparse)
{
	struct buf t = {0}, gz = {0};
	tar_add(&t, SETTINGS_MANIFEST, '0', man, strlen(man));
	const char rec[] = "22 GNU.sparse.major=1\n22 GNU.sparse.minor=0\n";
	tar_add(&t, "PaxHeaders/x", 'x', rec, strlen(rec));
	tar_add(&t, "notice.txt", '0', "1\n0\n1\n", 6);
	tar_end(&t);
	gzip_of(&t, &gz);
	struct settings_found f;
	char err[512] = "";
	CHECK_INT(settings_read(gz.p, gz.len, fresh("s"), &f, err, sizeof err), -1);
	CHECK_STR(err, "not a settings backup: archive/tar: invalid tar header");
	buf_free(&t);
	buf_free(&gz);
}

/* ---- Prepare ---- */

static char *mask(const char *s, const char *dir)
{
	struct buf b = {0};
	size_t dl = strlen(dir);
	while (*s != '\0') {
		if (strncmp(s, dir, dl) == 0) {
			buf_adds(&b, "TMP");
			s += dl;
		} else {
			buf_add(&b, s++, 1);
		}
	}
	char *out = strdup(buf_str(&b));
	buf_free(&b);
	return out;
}

/* restore refusal texts (W §6), checking; restore-cert-mismatch: every case of prepare.txt
 * checked as Go's Prepare checks it on the Opengear: the same text (the temporary folder
 * TMP), or the same count and the network settings written with the trial id. */
TEST(prepare_matches_go)
{
	FILE *fx = fopen(fixture("prepare.txt"), "r");
	REQUIRE(fx != NULL);
	static char line[1 << 20];
	struct buf v = {0};
	int n = 0;
	struct settings_unit u = unit();
	while (fgets(line, sizeof line, fx) != NULL) {
		line[strcspn(line, "\n")] = '\0';
		char *name = strtok(line, " "), *files = strtok(NULL, " "), *kind = strtok(NULL, " ");
		REQUIRE(name != NULL && files != NULL && kind != NULL);
		/* con-aaa-tls: make check's (none under qemu-user, which cannot start it) */
		if (getenv("CON_AAA") == NULL && strstr(files, "aaa-") != NULL)
			continue;
		char dname[64];
		snprintf(dname, sizeof dname, "p%d", n++);
		const char *d = fresh(dname);
		unsigned kept = 0;
		char *fsave = NULL;
		for (char *f = strcmp(files, "-") == 0 ? NULL : strtok_r(files, ",", &fsave); f != NULL;
		     f = strtok_r(NULL, ",", &fsave)) {
			char *colon = strchr(f, ':');
			REQUIRE(colon != NULL);
			*colon = '\0';
			int i = 0;
			while (i < SETTINGS_NFILES && strcmp(settings_files[i], f) != 0)
				i++;
			REQUIRE(i < SETTINGS_NFILES);
			if (settings_skipped(i)) /* R5: dropped by the reading */
				continue;
			hexval(colon + 1, &v);
			put(path_in(d, f), v.p != NULL ? v.p : "", v.len, 0600);
			kept |= 1u << i;
		}
		char err[4096] = "";
		int count = -1;
		int rc = settings_prepare(d, kept, &u, TRIAL, &count, err, sizeof err);
		if (strcmp(kind, "err") == 0) {
			hexval(strtok(NULL, " "), &v);
			char *got = mask(err, d);
			if (!(CHECK_INT(rc, -1) & CHECK_STR(got, buf_str(&v))))
				fprintf(stderr, "  %s\n", name);
			free(got);
			continue;
		}
		if (!CHECK_INT(rc, 0)) {
			fprintf(stderr, "  %s: %s\n", name, err);
			continue;
		}
		CHECK_INT(count, atoi(strtok(NULL, " ")));
		hexval(strtok(NULL, " "), &v);
		if (v.len > 0) {
			char *got = slurp(path_in(d, "network.json"), NULL);
			if (!CHECK(got != NULL && strcmp(got, buf_str(&v)) == 0))
				fprintf(stderr, "  %s: network.json %s\n", name, got);
			free(got);
		}
	}
	fclose(fx);
	CHECK(n > 25);
	buf_free(&v);
}

/* The notice is written as checked (Go writes notice.Check's text). */
TEST(prepare_rewrites_notice)
{
	const char *d = fresh("n");
	put(path_in(d, "notice.txt"), "Private.\r\nKeep out.  \n\n", 23, 0600);
	struct settings_unit u = unit();
	int count;
	char err[512] = "";
	CHECK(settings_prepare(d, 1u << 3, &u, TRIAL, &count, err, sizeof err) == 0);
	CHECK_INT(count, 1);
	char *got = slurp(path_in(d, "notice.txt"), NULL);
	CHECK_STR(got, "Private.\nKeep out.\n");
	free(got);
}

/* LLDP and CDP in an SLC's backup: what it sends, and what it says of listening, which means
 * nothing here, are written as they came: the backup goes back whole. */
TEST(prepare_keeps_neighbours)
{
	static const char in[] = "{\n  \"hostname\": \"x\",\n  \"eth0\": {\n    \"mode\": \"dhcp\"\n  },\n  \"eth1\": {\n    \"mode\": \"off\"\n  },\n"
				 "  \"neighbours\": {\n    \"eth0\": {\n      \"send_lldp\": true,\n      \"send_cdp\": true\n    },\n"
				 "    \"eth1\": {\n      \"off\": true\n    },\n    \"send_version\": true\n  },\n  \"trial\": \"" TRIAL "\"\n}\n";
	const char *d = fresh("ne");
	put(path_in(d, "network.json"), in, sizeof in - 1, 0600);
	struct settings_unit u = unit();
	int count;
	char err[512] = "";
	CHECK_INT(settings_prepare(d, 1u << 2, &u, TRIAL, &count, err, sizeof err), 0);
	CHECK_STR(err, "");
	char *got = slurp(path_in(d, "network.json"), NULL);
	CHECK_STR(got, in);
	free(got);
}

/* The static routes of an SLC's backup go back as they came. */
TEST(prepare_keeps_routes)
{
	static const char in[] = "{\n  \"hostname\": \"x\",\n  \"eth0\": {\n    \"mode\": \"dhcp\"\n  },\n  \"eth1\": {\n    \"mode\": \"off\"\n  },\n"
				 "  \"routes\": [\n    {\n      \"to\": \"198.51.100.0/24\",\n      \"via\": \"192.0.2.254\",\n      \"dev\": \"eth0\"\n    },\n"
				 "    {\n      \"to\": \"2001:db8:1::/48\",\n      \"via\": \"fe80::1\",\n      \"dev\": \"eth0\"\n    }\n  ],\n  \"trial\": \"" TRIAL "\"\n}\n";
	const char *d = fresh("ro");
	put(path_in(d, "network.json"), in, sizeof in - 1, 0600);
	struct settings_unit u = unit();
	int count;
	char err[512] = "";
	CHECK_INT(settings_prepare(d, 1u << 2, &u, TRIAL, &count, err, sizeof err), 0);
	CHECK_STR(err, "");
	char *got = slurp(path_in(d, "network.json"), NULL);
	CHECK_STR(got, in);
	free(got);
}

/* openssl not there: the check cannot be made (500, not a refusal). */
TEST(prepare_no_openssl)
{
	const char *d = fresh("o");
	char *c = slurp(fixture("pki/cert.pem"), NULL), *k = slurp(fixture("pki/key.pem"), NULL);
	REQUIRE(c != NULL && k != NULL);
	put(path_in(d, "tls-cert.pem"), c, strlen(c), 0600);
	put(path_in(d, "tls-key.pem"), k, strlen(k), 0600);
	struct settings_unit u = unit();
	u.openssl = "/nonexistent/openssl";
	int count;
	char err[512] = "";
	CHECK_INT(settings_prepare(d, 3u << 4, &u, TRIAL, &count, err, sizeof err), -2);
	CHECK_STR(err, "the certificate and its key: cannot run /nonexistent/openssl: no such file or directory");
	free(c);
	free(k);
}

/* The unit's AAA certificate is tried as a login will use it (test_web_aaa.c: the upload's). */
TEST(prepare_tries_the_aaa_certificate)
{
	if (getenv("CON_AAA") == NULL)
		return; /* under qemu-user, which cannot start con-aaa-tls */
	static const char *const chain[] = {"../aaa/chain.pem", "../aaa/chain-weak.pem"};
	for (int i = 0; i < 2; i++) {
		const char *d = fresh(i == 0 ? "t0" : "t1");
		char *c = slurp(fixture(chain[i]), NULL), *k = slurp(fixture("../aaa/key.pem"), NULL);
		struct buf b = {0};
		buf_addf(&b, "%s%s", c, k);
		put(path_in(d, "aaa-client.pem"), b.p, b.len, 0600);
		struct settings_unit u = unit();
		int count;
		char err[512] = "";
		CHECK_INT(settings_prepare(d, 1u << 9, &u, TRIAL, &count, err, sizeof err), i == 0 ? 0 : -1);
		CHECK_STR(err, i == 0 ? "" : "the unit's AAA certificate and key: ca key too small");
		buf_free(&b);
		free(c);
		free(k);
	}
}

/* ---- the whole restore ---- */

/* The good files of a backup (prepare.txt's "good" case, read from its line). */
static void good_files(const char *dir)
{
	FILE *fx = fopen(fixture("prepare.txt"), "r");
	REQUIRE(fx != NULL);
	static char line[1 << 20];
	struct buf v = {0};
	while (fgets(line, sizeof line, fx) != NULL) {
		if (strncmp(line, "good ", 5) != 0)
			continue;
		line[strcspn(line, "\n")] = '\0';
		strtok(line, " ");
		char *files = strtok(NULL, " "), *save = NULL;
		for (char *f = strtok_r(files, ",", &save); f != NULL; f = strtok_r(NULL, ",", &save)) {
			char *colon = strchr(f, ':');
			*colon = '\0';
			hexval(colon + 1, &v);
			put(path_in(dir, f), v.p, v.len, 0600);
		}
	}
	fclose(fx);
	buf_free(&v);
}

static char *archive_of(const char *dir, size_t *len)
{
	struct buf out = {0};
	char err[512] = "";
	struct timespec at = {1800000000, 0};
	if (!CHECK(settings_backup(dir, "unit-7", at, &out, err, sizeof err) == 0))
		abort();
	*len = out.len;
	return out.p; /* the buffer's own: freed by the restore */
}

/* restore-roundtrip: a backup of good settings restored into another state: each file as
 * kept (0600), the network settings on a trial of their own, the notice as checked; no
 * folder of the restore's left; the activity log untouched. */
TEST(restore_roundtrip)
{
	const char *a = fresh("a"), *b = fresh("b");
	good_files(a);
	put(path_in(b, "audit.log"), "x\n", 2, 0600);
	put(path_in(b, "users.json"), "old\n", 4, 0600);
	size_t len;
	char *gz = archive_of(a, &len);
	struct settings_unit u = unit();
	struct settings_restored r;
	char err[1024] = "";
	if (!CHECK(settings_restore(b, gz, len, &u, TRIAL, NULL, NULL, NULL, &r, err, sizeof err) == 0))
		fprintf(stderr, "  %s\n", err);
	CHECK_INT(r.status, 200);
	CHECK_INT(r.count, 7);
	CHECK(r.written);
	CHECK_INT(r.skipped, 0);
	const char *same[] = {"users.json", "ports.json", "tls-key.pem", "tls-cert.pem", "crypto.json"};
	for (size_t i = 0; i < 5; i++) {
		char *x = slurp(path_in(a, same[i]), NULL), *y = slurp(path_in(b, same[i]), NULL);
		if (!CHECK(x != NULL && y != NULL && strcmp(x, y) == 0))
			fprintf(stderr, "  %s\n", same[i]);
		free(x);
		free(y);
	}
	char *net = slurp(path_in(b, "network.json"), NULL);
	CHECK(net != NULL && strstr(net, "\"trial\": \"" TRIAL "\"") != NULL);
	free(net);
	char *notice = slurp(path_in(b, "notice.txt"), NULL);
	CHECK_STR(notice, "Private.\nKeep out.\n");
	free(notice);
	struct buf l = {0};
	listing(b, &l);
	const char *names[] = {"audit.log", "crypto.json", "network.json", "notice.txt", "ports.json",
			       "tls-cert.pem", "tls-key.pem", "users.json"};
	const char *at = buf_str(&l);
	for (size_t i = 0; i < 8; i++) {
		char w[64];
		snprintf(w, sizeof w, "%s 600 ", names[i]);
		CHECK(strncmp(at, w, strlen(w)) == 0);
		at = strchr(at, '\n') + 1;
	}
	CHECK_STR(at, "");
	buf_free(&l);
}

/* A refused restore writes nothing: the state as it was, no folder left; a folder an
 * unfinished restore left is removed. */
TEST(restore_refused_writes_nothing)
{
	const char *a = fresh("a"), *b = fresh("b");
	good_files(a);
	put(path_in(a, "ports.json"), "{\"ports\":[{\"n\":9}]}", 19, 0600); /* beyond 6 */
	put(path_in(b, "users.json"), "old\n", 4, 0600);
	char stale[3000];
	snprintf(stale, sizeof stale, "%s/.restore-abcdef", b);
	REQUIRE(mkdir(stale, 0700) == 0);
	put(path_in(stale, "users.json"), "x", 1, 0600);
	struct buf before = {0}, after = {0};
	size_t len;
	char *gz = archive_of(a, &len);
	struct settings_unit u = unit();
	struct settings_restored r;
	char err[1024] = "";
	CHECK(settings_restore(b, gz, len, &u, TRIAL, NULL, NULL, NULL, &r, err, sizeof err) == -1);
	CHECK_INT(r.status, 400);
	CHECK(!r.written);
	CHECK(strncmp(err, "the port settings: ", 19) == 0);
	listing(b, &after);
	CHECK_STR(buf_str(&after), "users.json 600 4\n");
	char *old = slurp(path_in(b, "users.json"), NULL);
	CHECK_STR(old, "old\n");
	free(old);
	/* not gzip */
	char *junk = strdup("hello");
	CHECK(settings_restore(b, junk, 5, &u, TRIAL, NULL, NULL, NULL, &r, err, sizeof err) == -1);
	CHECK_INT(r.status, 400);
	CHECK_STR(err, "not a settings backup (not gzip)");
	listing(b, &after);
	CHECK_STR(buf_str(&after), "users.json 600 4\n");
	buf_free(&before);
	buf_free(&after);
}

/* Cancelled before the first file is moved: nothing written. */
TEST(restore_cancelled)
{
	const char *a = fresh("a"), *b = fresh("b");
	good_files(a);
	size_t len;
	char *gz = archive_of(a, &len);
	struct settings_unit u = unit();
	struct settings_restored r;
	atomic_int cancel = 1;
	char err[1024] = "";
	CHECK(settings_restore(b, gz, len, &u, TRIAL, &cancel, NULL, NULL, &r, err, sizeof err) == -1);
	CHECK_STR(err, "cancelled");
	CHECK_INT(r.status, 0);
	CHECK(!r.written);
	struct buf l = {0};
	listing(b, &l);
	CHECK_STR(buf_str(&l), "");
	buf_free(&l);
}

/* restore-skips-later-features: R5's files read, dropped, not written, not checked, named
 * in the audit line; the answer's count leaves them out. */
TEST(restore_skips_later_features)
{
	const char *a = fresh("a"), *b = fresh("b");
	put(path_in(a, "notice.txt"), "Hello.\n", 7, 0600);
	put(path_in(a, "snmp.json"), "nope", 4, 0600);
	size_t len;
	char *gz = archive_of(a, &len);
	struct settings_unit u = unit();
	struct settings_restored r;
	char err[1024] = "";
	CHECK(settings_restore(b, gz, len, &u, TRIAL, NULL, NULL, NULL, &r, err, sizeof err) == 0);
	CHECK_INT(r.count, 1);
	CHECK_INT(r.skipped, 1u << 17);
	struct buf l = {0};
	listing(b, &l);
	CHECK_STR(buf_str(&l), "notice.txt 600 7\n");
	l.len = 0;
	settings_audit_line(&l, r.count, r.skipped);
	CHECK_STR(buf_str(&l), "settings restored (1 files; skipped: snmp.json); "
			       "the service starts again");
	l.len = 0;
	settings_audit_line(&l, 7, 0);
	CHECK_STR(buf_str(&l), "settings restored (7 files); the service starts again");
	buf_free(&l);
}

/* The defined systems and their keys' public halves restore, and are in a backup; their
 * passwords and private halves (systems-secrets.json) never are. */
TEST(restore_systems)
{
	static const char secret[] = "{\"systems\":{\"101\":{\"password\":\"Pa55\"}}}\n";
	static const char defs[] = "{\"systems\":[{\"n\":101,\"name\":\"sw\",\"host\":\"h\",\"tcp_port\":22,"
				   "\"username\":\"a\",\"algorithms\":{},\"key\":\"gone\"}]}\n";
	const char *a = fresh("a"), *b = fresh("b");
	put(path_in(a, "notice.txt"), "Hello.\n", 7, 0600);
	put(path_in(a, "systems.json"), defs, sizeof defs - 1, 0600);
	put(path_in(a, "system-keys.json"), "{\"keys\":[]}\n", 12, 0600);
	put(path_in(a, "systems-secrets.json"), secret, sizeof secret - 1, 0600);
	size_t len;
	char *gz = archive_of(a, &len);
	struct settings_unit u = unit();
	struct settings_restored r;
	char err[1024] = "";
	CHECK(settings_restore(b, gz, len, &u, TRIAL, NULL, NULL, NULL, &r, err, sizeof err) == 0);
	CHECK_STR(err, "");
	CHECK_INT(r.count, 3);
	CHECK_INT(r.skipped, 0);
	CHECK(same_bytes(path_in(b, "systems.json"), defs, sizeof defs - 1, "systems.json"));
	struct buf l = {0};
	listing(b, &l);
	CHECK(strstr(buf_str(&l), "secrets") == NULL);
	buf_free(&l);
}

/* Keys without the systems they are for: not restored, not counted. */
TEST(restore_no_keys_alone)
{
	const char *a = fresh("a"), *b = fresh("b");
	put(path_in(a, "notice.txt"), "Hello.\n", 7, 0600);
	put(path_in(a, "system-keys.json"), "{\"keys\":[]}\n", 12, 0600);
	size_t len;
	char *gz = archive_of(a, &len);
	struct settings_unit u = unit();
	struct settings_restored r;
	char err[1024] = "";
	CHECK(settings_restore(b, gz, len, &u, TRIAL, NULL, NULL, NULL, &r, err, sizeof err) == 0);
	CHECK_INT(r.count, 1);
	CHECK(access(path_in(b, "system-keys.json"), F_OK) != 0);
}

/* Systems the service could not load are refused, and nothing is written. */
TEST(restore_refuses_bad_systems)
{
	static const struct {
		const char *file, *data, *want;
	} bad[] = {
		{"systems.json", "{\"systems\":[{\"n\":99}]}", "the systems: systems.json: "},
		{"systems.json", "{", "the systems: systems.json: unexpected end of JSON input"},
		{"system-keys.json", "{\"keys\":5}", "the systems: system-keys.json: "},
	};
	for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
		char an[8], bn[8];
		snprintf(an, sizeof an, "a%zu", i);
		snprintf(bn, sizeof bn, "b%zu", i);
		const char *a = fresh(an), *b = fresh(bn);
		put(path_in(a, "notice.txt"), "Hello.\n", 7, 0600);
		put(path_in(a, bad[i].file), bad[i].data, strlen(bad[i].data), 0600);
		size_t len;
		char *gz = archive_of(a, &len);
		struct settings_unit u = unit();
		struct settings_restored r;
		char err[1024] = "";
		CHECK(settings_restore(b, gz, len, &u, TRIAL, NULL, NULL, NULL, &r, err, sizeof err) == -1);
		CHECK_INT(r.status, 400);
		if (!CHECK(strncmp(err, bad[i].want, strlen(bad[i].want)) == 0))
			fprintf(stderr, "  %s\n", err);
		struct buf l = {0};
		listing(b, &l);
		CHECK_STR(buf_str(&l), "");
		buf_free(&l);
	}
}

#define OFF_KEY "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFh"

/* restore-recovery: the recovery file server's setting is restored, an SLC's too, once it has
 * been checked; what the Opengear has not (the traps) is read, dropped and named
 * in the audit line, not refused as a file no settings have. The copies sent to a server: the
 * setting as an SLC has it, checked, without what logs in. */
TEST(restore_recovery)
{
	const char *a = fresh("a"), *b = fresh("b");
	put(path_in(a, "notice.txt"), "Hello.\n", 7, 0600);
	put(path_in(a, "recovery.json"), "{\"size_cap_mib\":64}\n", 20, 0600);
	static const char off[] = "{\"schedule\":\"daily\",\"at\":\"03:00\",\"method\":\"sftp\",\"host\":\"192.0.2.7\",\"port\":22,"
				  "\"user\":\"store\",\"host_key\":\"" OFF_KEY "\",\"keep\":3}\n";
	put(path_in(a, "offbox-backup.json"), off, sizeof off - 1, 0600);
	put(path_in(a, "offbox-backup-secret.json"), "{\"password\":\"Pa55\"}\n", 20, 0600);
	put(path_in(a, "snmp.json"), "{}\n", 3, 0600);
	size_t len;
	char *gz = archive_of(a, &len);
	struct settings_unit u = unit();
	struct settings_restored r;
	char err[1024] = "";
	CHECK(settings_restore(b, gz, len, &u, TRIAL, NULL, NULL, NULL, &r, err, sizeof err) == 0);
	CHECK_STR(err, "");
	CHECK_INT(r.count, 3);
	struct buf l = {0};
	listing(b, &l);
	CHECK(strstr(buf_str(&l), "notice.txt 600 7\noffbox-backup.json 600 ") == buf_str(&l) &&
	      strstr(buf_str(&l), "\nrecovery.json 600 20\n") != NULL && strstr(buf_str(&l), "secret") == NULL);
	l.len = 0;
	settings_audit_line(&l, r.count, r.skipped);
	CHECK_STR(buf_str(&l), "settings restored (3 files; skipped: snmp.json); the service starts again");
	buf_free(&l);
	put(path_in(a, "recovery.json"), "{\"size_cap_mib\":5}\n", 19, 0600);
	gz = archive_of(a, &len);
	CHECK(settings_restore(b, gz, len, &u, TRIAL, NULL, NULL, NULL, &r, err, sizeof err) != 0);
	CHECK_STR(err, "the recovery TFTP setting: the size is 16 to 4096 MiB, not 5");
	CHECK_INT(r.status, 400);
	put(path_in(a, "recovery.json"), "{\"size_cap_mib\":64}\n", 20, 0600);
	put(path_in(a, "offbox-backup.json"), "{\"schedule\":\"hourly\"}\n", 22, 0600);
	gz = archive_of(a, &len);
	CHECK(settings_restore(b, gz, len, &u, TRIAL, NULL, NULL, NULL, &r, err, sizeof err) != 0);
	CHECK(strncmp(err, "the off-box backup's setting: ", 30) == 0);
	CHECK_INT(r.status, 400);
}

#define UNIT_A "00112233445566778899aabbccddeeff\n"
#define UNIT_B "ffeeddccbbaa99887766554433221100\n"

/* A backup says which unit it is from, in its manifest alone; a restore keeps the unit's own id. */
TEST(which_unit)
{
	static const struct {
		const char *here, *there, *note;
	} v[] = {
		{UNIT_A, UNIT_A, ""},
		{UNIT_A, UNIT_B, "This backup is from another unit, or from before a factory reset of this one: check the users and their access rights|"},
		{UNIT_A, NULL, "It cannot be told which unit this backup is from: check the users and their access rights|"},
		{NULL, UNIT_A, "It cannot be told which unit this backup is from: check the users and their access rights|"},
		{UNIT_A, "0011\n", "It cannot be told which unit this backup is from: check the users and their access rights|"},
	};
	for (size_t i = 0; i < sizeof v / sizeof v[0]; i++) {
		char na[8], nc[8], err[1024] = "";
		snprintf(na, sizeof na, "a%d", (int)i);
		snprintf(nc, sizeof nc, "c%d", (int)i);
		const char *a = fresh(na), *c = fresh(nc);
		put(path_in(a, "notice.txt"), "Hello.\n", 7, 0600);
		if (v[i].there != NULL)
			put(path_in(a, "unit-id"), v[i].there, strlen(v[i].there), 0600);
		if (v[i].here != NULL)
			put(path_in(c, "unit-id"), v[i].here, strlen(v[i].here), 0600);
		size_t len;
		struct settings_unit u = unit();
		u.chosen = 0;
		struct settings_restored r;
		char *gz = archive_of(a, &len);
		CHECK(settings_restore(c, gz, len, &u, TRIAL, NULL, NULL, NULL, &r, err, sizeof err) == 0);
		CHECK_STR(err, "");
		CHECK_STR(said, v[i].note);
		CHECK_INT(r.count, 1);
		CHECK_INT(access(path_in(c, "unit-id"), F_OK) == 0, v[i].here != NULL);
		if (v[i].here != NULL)
			CHECK(same_bytes(path_in(c, "unit-id"), v[i].here, strlen(v[i].here), "its own id"));
	}
}

/* A UPS's setting is checked, and another unit's comes without the safe shutdown. */
TEST(restore_ups)
{
	static const char on[] = "{\"entries\":[{\"server\":\"nas.example\",\"port\":3493,\"name\":\"ups\",\"link\":\"clear\",\"cert\":\"\",\"user\":\"\",\"clear_password\":false,\"feeds\":true}],\"shutdown\":true}";
	for (int i = 0; i < 3; i++) {
		char na[8], nc[8], err[1024] = "";
		snprintf(na, sizeof na, "u%d", i);
		snprintf(nc, sizeof nc, "v%d", i);
		const char *a = fresh(na), *c = fresh(nc);
		put(path_in(a, "ups.json"), i < 2 ? on : "{\"wait\":5}", i < 2 ? sizeof on - 1 : 10, 0600);
		put(path_in(a, "ups-sealed.json"), "{}", 2, 0600); /* in no backup */
		put(path_in(a, "unit-id"), UNIT_A, strlen(UNIT_A), 0600);
		put(path_in(c, "unit-id"), i == 0 ? UNIT_A : UNIT_B, strlen(UNIT_A), 0600);
		size_t len;
		struct settings_unit u = unit();
		u.chosen = 0;
		struct settings_restored r;
		char *gz = archive_of(a, &len);
		CHECK_INT(settings_restore(c, gz, len, &u, TRIAL, NULL, NULL, NULL, &r, err, sizeof err), i < 2 ? 0 : -1);
		CHECK(access(path_in(c, "ups-sealed.json"), F_OK) != 0);
		if (i == 2) {
			CHECK_STR(err, "the UPS's setting: the wait before the shutdown is 30 to 600");
			CHECK(access(path_in(c, "ups.json"), F_OK) != 0);
			continue;
		}
		CHECK_STR(err, "");
		CHECK((strstr(said, "The UPS: the safe shutdown at a low battery is off, for this is another unit's setting.") != NULL) == (i == 1));
		char *s = slurp(path_in(c, "ups.json"), NULL);
		CHECK(s != NULL && strstr(s, "nas.example") != NULL && (strstr(s, i == 0 ? "\"shutdown\":true" : "\"shutdown\": false") != NULL));
		free(s);
	}
}

/* The users last, and who checks them just before: cut short earlier, the unit's own users are there. */
TEST(users_come_last)
{
	const char *a = fresh("a"), *c = fresh("c");
	static const char now[] = "{\"users\":[{\"name\":\"bob\",\"hash\":\"x\",\"role\":\"admin\",\"uid\":2001,\"ports\":null}]}",
			  then[] = "{\"users\":[{\"name\":\"amy\",\"hash\":\"x\",\"role\":\"admin\",\"uid\":2002,\"ports\":null}]}";
	put(path_in(a, "users.json"), then, sizeof then - 1, 0600);
	put(path_in(a, "aaa.json"), "{\"mode\":\"off\"}\n", 15, 0600);
	put(path_in(a, "notice.txt"), "Hello.\n", 7, 0600);
	put(path_in(c, "users.json"), now, sizeof now - 1, 0600);
	REQUIRE(mkdir(path_in(c, "notice.txt"), 0700) == 0);
	size_t len;
	struct settings_unit u = unit();
	struct settings_restored r;
	char err[1024] = "";
	char *gz = archive_of(a, &len);
	CHECK(settings_restore(c, gz, len, &u, TRIAL, NULL, NULL, NULL, &r, err, sizeof err) != 0);
	CHECK(r.written && r.status == 500);
	CHECK(same_bytes(path_in(c, "users.json"), now, sizeof now - 1, "the users"));
	CHECK(access(path_in(c, "aaa.json"), F_OK) != 0);
}

/* The login servers' secret and key, encrypted by the unit that made the backup: it reads them again,
 * in the form it wants now; on another unit the rest is restored, and they are asked for. */
static void restore_sealed(int unit_key)
{
	if (getenv("CON_AAA") == NULL || getenv("CON_KEY") == NULL)
		return; /* under qemu-user */
	const char *a = fresh("a"), *run = fresh("run");
	static const char *const names[] = {"aaa.json", "aaa-client.pem"};
	char *sealed[2], *clear[2];
	setenv("CON_NG_RUN", run, 1);
	REQUIRE(mkdir(path_in(run, "key"), 0755) == 0);
	for (int i = 0; i < 2; i++) {
		char f[80];
		size_t n;
		snprintf(f, sizeof f, "../sealed/state/sealed/%s", names[i]);
		sealed[i] = slurp(fixture(f), &n);
		put(path_in(a, names[i]), sealed[i], n, 0600);
		snprintf(f, sizeof f, "../sealed/state/clear/%s", names[i]);
		clear[i] = slurp(fixture(f), NULL);
	}
	const char *c = fresh("c");
	char k[40];
	memset(k, unit_key, sizeof k);
	k[0] = 0;
	k[1] = 1;
	put(path_in(run, "key/settings"), k, sizeof k, 0600);
	put(path_in(run, "key/form"), "clear\n\n", 7, 0600);
	size_t len;
	struct settings_unit u = unit();
	struct settings_restored r;
	char err[1024] = "";
	put(path_in(run, "not-whole"), "cut\n", 4, 0600); /* nothing is restored on such a system */
	char *gz = archive_of(a, &len);
	CHECK(settings_restore(c, gz, len, &u, TRIAL, NULL, NULL, NULL, &r, err, sizeof err) != 0);
	CHECK(r.status == 503 && !r.written && strstr(err, "not unpacked whole") != NULL && access(path_in(c, "aaa.json"), F_OK) != 0);
	unlink(path_in(run, "not-whole"));
	err[0] = '\0';
	gz = archive_of(a, &len);
	CHECK_INT(settings_restore(c, gz, len, &u, TRIAL, NULL, NULL, NULL, &r, err, sizeof err), 0);
	CHECK_STR(err, "");
	CHECK((strstr(said, "The login servers: the saved shared secret of the login servers cannot be read") != NULL) == (unit_key == 2));
	CHECK((strstr(said, "The login servers: the saved private key for the login servers cannot be read") != NULL) == (unit_key == 2));
	for (int i = 0; i < 2; i++) {
		char *got = slurp(path_in(c, names[i]), NULL);
		CHECK_STR(got != NULL ? got : "", unit_key == 1 ? clear[i] : sealed[i]);
		free(got);
	}
	for (int i = 0; i < 2; i++) {
		free(sealed[i]);
		free(clear[i]);
	}
}

TEST(restore_sealed_same_unit)
{
	restore_sealed(1);
}

TEST(restore_sealed_other_unit)
{
	restore_sealed(2);
}

/* The systems and USB consoles only by choice (each choice: test_restorepick): whole or not at all in the state,
 * with the numbers that change hands held; what is not chosen is not checked. */
TEST(restore_by_choice)
{
#define P(name, uid, rest) "{\"name\":\"" name "\",\"hash\":\"x\",\"role\":\"admin\",\"uid\":" uid ",\"ports\":null" rest "}"
#define SYS(n, name, host) "{\"n\":" #n ",\"name\":\"" name "\",\"host\":\"" host "\",\"tcp_port\":22,\"username\":\"x\"}"
	const char *a = fresh("a"), *c = fresh("c");
	struct usbdef d = {.n = 201, .what = "FTDI cable", .cable = true,
			   .id = {.vendor = "0403", .product = "6001", .path = "1-1.4", .iface = "00"}};
	portcfg_default(&d.cfg);
	struct buf mine = {0}, theirs = {0}, held = {0};
	REQUIRE(usbdef_give(&d, "bob", 2001, LEVEL_USE) == 0 && usbdef_give(&d, "eve", 2002, LEVEL_USE) == 0);
	usbdefs_encode(&mine, &d, 1);
	usbdef_give(&d, "eve", 0, LEVEL_NONE);
	usbdefs_encode(&held, &d, 1); /* eve is another one after the restore */
	snprintf(d.id.path, sizeof d.id.path, "1-1.5");
	usbdefs_encode(&theirs, &d, 1);
	static const char now[] = "{\"users\":[" P("bob", "2001", ",\"systems\":{\"102\":\"use\"}") "," P("eve", "2002", "") "]}",
			  then[] = "{\"users\":[" P("bob", "2001", ",\"systems\":{\"102\":\"manage\"}") "," P("eve", "2009", "") "]}";
	static const char there[] = "{\"systems\":[" SYS(101, "a", "192.0.2.1") "," SYS(102, "b", "192.0.2.2") "," SYS(104, "d", "192.0.2.4") "]}";
	static const char here_[] = "{\"systems\":[" SYS(101, "z", "192.0.2.1") "," SYS(102, "b", "192.0.2.9") "," SYS(103, "c", "192.0.2.3") "]}";
	put(path_in(a, "users.json"), then, sizeof then - 1, 0600);
	put(path_in(a, "systems.json"), there, sizeof there - 1, 0600);
	put(path_in(a, "usb-consoles.json"), theirs.p, theirs.len, 0600);
	put(path_in(c, "users.json"), now, sizeof now - 1, 0600);
	put(path_in(c, "systems.json"), here_, sizeof here_ - 1, 0600);
	put(path_in(c, "usb-consoles.json"), mine.p, mine.len, 0600);
	put(path_in(c, "usb-logs-held.json"), "{\"held\":[205]}\n", 15, 0600);
	put(path_in(c, "unit-id"), UNIT_A, 33, 0600);
	put(path_in(a, "unit-id"), UNIT_A, 33, 0600);
	size_t len;
	struct settings_unit u = unit();
	struct settings_restored r;
	char err[1024] = "";
	u.chosen = 0;
	char *gz = archive_of(a, &len);
	CHECK(settings_restore(c, gz, len, &u, TRIAL, NULL, NULL, NULL, &r, err, sizeof err) == 0);
	CHECK_STR(err, "");
	CHECK_INT(r.count, 1);
	CHECK_STR(said, "Users who are not in the backup are gone, and their access rights with them: 1|"
			"Not restored: 3 defined systems, the access rights to defined systems|Not restored: 1 USB console, the access rights to USB consoles|");
	CHECK(same_bytes(path_in(c, "systems.json"), here_, sizeof here_ - 1, "its systems"));
	CHECK(same_bytes(path_in(c, "usb-consoles.json"), held.p, held.len, "its USB consoles, without eve"));
	CHECK(same_bytes(path_in(c, "usb-logs-held.json"), "{\"held\":[205]}\n", 15, "nothing more held"));
	CHECK(access(path_in(c, "system-logs-held.json"), F_OK) != 0);
	char *text = slurp(path_in(c, "users.json"), NULL);
	CHECK(text != NULL && strstr(text, "\"102\": \"use\"") != NULL && strstr(text, "2009") != NULL);
	free(text);
	/* a unit without USB consoles knows the choices, and takes them as not made */
	u.chosen = PICK_USB;
	u.no_usb = true;
	gz = archive_of(a, &len);
	CHECK(settings_restore(c, gz, len, &u, TRIAL, NULL, NULL, NULL, &r, err, sizeof err) == 0);
	CHECK(strstr(said, "1 USB console, the access rights to USB consoles|") != NULL);
	CHECK(same_bytes(path_in(c, "usb-consoles.json"), held.p, held.len, "still its own"));
	/* all of it */
	u = unit();
	gz = archive_of(a, &len);
	CHECK(settings_restore(c, gz, len, &u, TRIAL, NULL, NULL, NULL, &r, err, sizeof err) == 0);
	CHECK_STR(err, "");
	CHECK_STR(said, "");
	CHECK_INT(r.count, 2); /* the USB consoles are not counted */
	CHECK(same_bytes(path_in(c, "systems.json"), there, sizeof there - 1, "the backup's systems"));
	CHECK(same_bytes(path_in(c, "usb-consoles.json"), theirs.p, theirs.len, "the backup's USB consoles"));
	CHECK(same_bytes(path_in(c, "system-logs-held.json"), "{\"held\":[102,103,104]}\n", 23, "the systems'"));
	CHECK(same_bytes(path_in(c, "usb-logs-held.json"), "{\"held\":[201,205]}\n", 19, "the USB consoles'"));
	text = slurp(path_in(c, "users.json"), NULL);
	CHECK(text != NULL && strstr(text, "\"102\":\"manage\"") != NULL);
	free(text);
	struct buf l = {0};
	listing(c, &l);
	CHECK(strstr(buf_str(&l), "unit-id 600 33") != NULL);
	CHECK(strstr(buf_str(&l), "restore") == NULL && strstr(buf_str(&l), "first") == NULL);
	buf_free(&l);
	/* damaged files: a refusal if a choice of their kind is on, else passed over */
	put(path_in(a, "systems.json"), "{", 1, 0600);
	put(path_in(a, "usb-consoles.json"), "{", 1, 0600);
	static const struct {
		unsigned chosen;
		const char *err;
	} bad[] = {{PICK_SYS_RIGHTS, "the systems: systems.json: "}, {PICK_USB_RIGHTS, "the USB consoles: "}, {0, ""}};
	for (size_t i = 0; i < 3; i++) {
		u.chosen = bad[i].chosen;
		err[0] = '\0';
		gz = archive_of(a, &len);
		int rc = settings_restore(c, gz, len, &u, TRIAL, NULL, NULL, NULL, &r, err, sizeof err);
		CHECK(rc == (i < 2 ? -1 : 0) && r.status == (i < 2 ? 400 : 200));
		CHECK(strncmp(err, bad[i].err, strlen(bad[i].err)) == 0);
	}
	CHECK_STR(said, "Not restored: the defined systems (their file is damaged), the access rights to defined systems|Not restored: the USB consoles (their file is damaged)|");
	CHECK(same_bytes(path_in(c, "usb-consoles.json"), theirs.p, theirs.len, "as they were"));
	usbdef_free(&d);
	buf_free(&mine);
	buf_free(&theirs);
	buf_free(&held);
}

/* The files as they are when each gets its name: cut there, nobody has a right on another device. */
TEST(restore_order)
{
	/* the systems cannot be put in place (a folder is there): the users are those with fewer rights */
	const char *a = fresh("a"), *c = fresh("c");
	static const char now[] = "{\"users\":[" P("bob", "2001", ",\"systems\":{\"101\":\"use\",\"102\":\"use\"}") "]}",
			  then[] = "{\"users\":[" P("bob", "2001", ",\"systems\":{\"101\":\"manage\",\"102\":\"manage\"}") "]}";
	static const char there[] = "{\"systems\":[" SYS(101, "a", "192.0.2.1") "," SYS(102, "b", "192.0.2.2") "]}";
	put(path_in(a, "users.json"), then, sizeof then - 1, 0600);
	put(path_in(a, "systems.json"), there, sizeof there - 1, 0600);
	put(path_in(c, "users.json"), now, sizeof now - 1, 0600);
	REQUIRE(mkdir(path_in(c, "systems.json"), 0700) == 0);
	size_t len;
	struct settings_unit u = unit();
	struct settings_restored r;
	char err[1024] = "";
	char *gz = archive_of(a, &len);
	CHECK(settings_restore(c, gz, len, &u, TRIAL, NULL, NULL, NULL, &r, err, sizeof err) != 0);
	CHECK(r.written && r.status == 500);
	char *text = slurp(path_in(c, "users.json"), NULL);
	CHECK(text != NULL && strstr(text, "bob") != NULL && strstr(text, "\"10") == NULL);
	free(text);
	CHECK(same_bytes(path_in(c, "system-logs-held.json"), "{\"held\":[101,102]}\n", 19, "held first"));
	/* the same with an outside password check in the backup: it is there before its users */
	static const char on[] = "{\"mode\":\"radius\",\"servers\":[\"192.0.2.9:1812\"],\"secret\":\"k\",\"timeout_s\":3}",
			  off[] = "{\"mode\":\"off\"}";
	for (int i = 0; i < 2; i++) {
		const char *was = i == 0 ? on : off; /* one that goes off does so last, as before */
		put(path_in(a, "aaa.json"), i == 0 ? on : off, strlen(was), 0600);
		put(path_in(c, "aaa.json"), i == 0 ? off : on, strlen(i == 0 ? off : on), 0600);
		put(path_in(c, "users.json"), now, sizeof now - 1, 0600);
		gz = archive_of(a, &len);
		CHECK(settings_restore(c, gz, len, &u, TRIAL, NULL, NULL, NULL, &r, err, sizeof err) != 0);
		CHECK_INT(r.status, 500);
		text = slurp(path_in(c, "aaa.json"), NULL);
		CHECK_STR(text, on);
		free(text);
	}
}

/* restore-front-panel: what the front panel is allowed (here the Erase button) is in the
 * backup, and a restore checks it as con-consoled panel reads it, with Go's words. */
TEST(restore_front_panel)
{
	const char *a = fresh("a"), *b = fresh("b");
	const char *body = "{\n  \"factory_reset\": false,\n  \"reset_users\": true\n}\n";
	put(path_in(a, "front-panel.json"), body, strlen(body), 0600);
	size_t len;
	char *gz = archive_of(a, &len);
	struct settings_unit u = unit();
	struct settings_restored r;
	char err[1024] = "";
	CHECK(settings_restore(b, gz, len, &u, TRIAL, NULL, NULL, NULL, &r, err, sizeof err) == 0);
	CHECK_INT(r.count, 1);
	CHECK_INT(r.skipped, 0);
	char *got = slurp(path_in(b, "front-panel.json"), NULL);
	CHECK_STR(got, body);
	free(got);
	const char *bad[] = {"nope", "{\"factory_reset\":\"off\",\"reset_users\":true}", "{\"factory_reset\":false}",
			     "{\"factory_reset\":false,\"reset_users\":true,\"dhcp\":false}"};
	for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
		char cn[8], dn[8];
		snprintf(cn, sizeof cn, "c%zu", i);
		snprintf(dn, sizeof dn, "d%zu", i);
		const char *c = fresh(cn), *d = fresh(dn);
		put(path_in(c, "front-panel.json"), bad[i], strlen(bad[i]), 0600);
		gz = archive_of(c, &len);
		CHECK(settings_restore(d, gz, len, &u, TRIAL, NULL, NULL, NULL, &r, err, sizeof err) == -1);
		CHECK_INT(r.status, 400);
		CHECK(strncmp(err, "the front panel's settings: ", 28) == 0);
		CHECK(access(path_in(d, "front-panel.json"), F_OK) != 0);
	}
}

/* Go's keepsAdmin: no restore after which nobody could manage the unit. The users are the
 * backup's or, with the outside password check alone in it, the unit's own. */
#define U_USER "{\"users\":[{\"name\":\"amy\",\"hash\":\"$6$x$y\",\"role\":\"user\",\"uid\":2000}],\"next_uid\":2001}"
#define U_ADMIN "{\"users\":[{\"name\":\"amy\",\"hash\":\"$6$x$y\",\"role\":\"admin\",\"uid\":2000}],\"next_uid\":2001}"
#define U_ROOT "{\"users\":[{\"name\":\"amy\",\"hash\":\"$6$x$y\",\"role\":\"user\",\"uid\":2000}," \
	       "{\"name\":\"root\",\"hash\":\"$6$x$y\",\"role\":\"admin\",\"uid\":0}],\"next_uid\":2001}"
TEST(restore_keeps_an_administrator)
{
	static const char off[] = "{\"mode\":\"off\"}", none[] = "{\"users\":[],\"next_uid\":2000}";
	static const char refused[] = "the users: none of them is an administrator";
	static const struct {
		const char *backup, *aaa, *unit; /* the backup's users and check; the unit's users */
		const char *err;                 /* NULL: restored */
	} c[] = {
		{U_USER, NULL, U_ADMIN, refused},
		{U_USER, off, U_ADMIN, refused},
		{U_ADMIN, NULL, U_USER, NULL},
		{U_ROOT, NULL, U_ADMIN, NULL}, /* root, with a password of its own */
		{none, NULL, U_ADMIN, NULL},   /* the default administrator's start */
		{NULL, off, U_USER, refused},  /* the unit's own users stay */
		{NULL, off, U_ROOT, NULL},
		{NULL, off, NULL, NULL},
		{NULL, off, "damaged", "the users: "},
	};
	for (size_t i = 0; i < sizeof c / sizeof *c; i++) {
		char an[16], bn[16];
		snprintf(an, sizeof an, "ka%zu", i);
		snprintf(bn, sizeof bn, "kb%zu", i);
		const char *a = fresh(an), *b = fresh(bn);
		if (c[i].backup != NULL)
			put(path_in(a, "users.json"), c[i].backup, strlen(c[i].backup), 0600);
		if (c[i].aaa != NULL)
			put(path_in(a, "aaa.json"), c[i].aaa, strlen(c[i].aaa), 0600);
		if (c[i].unit != NULL)
			put(path_in(b, "users.json"), c[i].unit, strlen(c[i].unit), 0600);
		struct buf before = {0}, after = {0};
		listing(b, &before);
		size_t len;
		char *gz = archive_of(a, &len);
		struct settings_unit u = unit();
		u.root_is_user = true;
		struct settings_restored r;
		char err[1024] = "";
		int rc = settings_restore(b, gz, len, &u, TRIAL, NULL, NULL, NULL, &r, err, sizeof err);
		bool ok = CHECK_INT(rc, c[i].err != NULL ? -1 : 0) &
			  CHECK_INT(r.status, c[i].err != NULL ? 400 : 200);
		if (c[i].err != NULL) {
			listing(b, &after);
			ok &= CHECK(strncmp(err, c[i].err, strlen(c[i].err)) == 0) & CHECK(!r.written) &
			      CHECK_STR(buf_str(&after), buf_str(&before));
		}
		if (!ok)
			fprintf(stderr, "  row %zu: %s\n", i, err);
		buf_free(&before);
		buf_free(&after);
	}
}

/* How far a mothership may go on the systems goes with them, by the choices; a damaged file hinders only
 * a restore that has a choice of the systems on. */
TEST(restore_mothership_systems)
{
	static const char none[] = "{\"systems\":[]}\n", use[] = "{\n  \"systems\": \"use\"\n}\n";
	const char *a = fresh("a"), *b = fresh("b");
	put(path_in(a, "notice.txt"), "Hello.\n", 7, 0600);
	put(path_in(a, "users.json"), U_ADMIN, strlen(U_ADMIN), 0600);
	put(path_in(a, "systems.json"), none, strlen(none), 0600);
	put(path_in(a, "mothership-systems.json"), use, strlen(use), 0600);
	struct settings_unit u = unit();
	struct settings_restored r;
	char err[1024] = "";
	size_t len;
	for (int all = 0; all < 2; all++) {
		char *gz = archive_of(a, &len);
		u.chosen = all ? PICK_SYS : 0;
		CHECK(settings_restore(b, gz, len, &u, TRIAL, NULL, NULL, NULL, &r, err, sizeof err) == 0);
		CHECK_STR(err, "");
		CHECK_INT(r.count, all ? 4 : 2);
		CHECK_INT(r.skipped, 0);
		char *is = slurp(path_in(b, "mothership-systems.json"), NULL);
		CHECK_STR(is != NULL ? is : "none", all ? use : "none");
		free(is);
	}
	put(path_in(a, "mothership-systems.json"), "{\"systems\":\"all\"}", 17, 0600);
	for (int all = 0; all < 2; all++) {
		char *gz = archive_of(a, &len);
		u.chosen = all ? PICK_SYS_RIGHTS : 0;
		CHECK_INT(settings_restore(b, gz, len, &u, TRIAL, NULL, NULL, NULL, &r, err, sizeof err), all ? -1 : 0);
		CHECK_INT(r.status, all ? 400 : 200);
	}
	CHECK(strncmp(err, "the setting systems for mothership: ", 36) == 0);
}

/* A restore turns the mothership's restart off, never on; the backup says it in its manifest alone. */
TEST(restore_never_turns_a_switch_on)
{
	static const char on[] = "Mothership may restart this unit: on in the backup, but it stays off. Turn it on by hand if you want it";
	const char *a = fresh("a"), *b = fresh("b");
	const struct msetting_at from = {.dir = a}, to = {.dir = b};
	struct settings_unit u = unit();
	struct settings_restored r;
	char err[1024] = "";
	put(path_in(a, "notice.txt"), "Hello.\n", 7, 0600);
	for (int was = -1; was < 2; was++)
		for (int is = 0; is < 2; is++) {
			size_t len;
			put(path_in(a, MSOCK_JOINED), "joined\n", 7, 0600);
			put(path_in(b, MSOCK_JOINED), "joined\n", 7, 0600);
			msetting_forget(&from);
			if (was >= 0)
				CHECK_INT(msetting_set(&from, MSET_RESTART, was ? "on" : "off", err, sizeof err), 0);
			CHECK_INT(msetting_set(&to, MSET_RESTART, is ? "on" : "off", err, sizeof err), 0);
			char *gz = archive_of(a, &len);
			CHECK_INT(settings_restore(b, gz, len, &u, TRIAL, NULL, NULL, NULL, &r, err, sizeof err), 0);
			CHECK_INT(r.count, 1);
			CHECK_INT(msetting_on(&to, MSET_RESTART), is && was != 0);
			CHECK_INT(strstr(said, on) != NULL, was == 1 && !is);
		}
}

static void people_at(const char *dir, enum pushsw_level level)
{
	unsigned char pair[PUSHSW_SEED + PUSHSW_PUBLIC];
	struct pushsw sw;
	char err[600] = "";
	memset(pair, 7, sizeof pair);
	put(path_in(dir, MSOCK_JOINED), "joined\n", 7, 0600);
	CHECK_INT(pushsw_forget(dir, false, err, sizeof err), 0);
	if (level == PUSHSW_OFF)
		return;
	CHECK_INT(pushsw_make(&sw, level, (const unsigned char *)"the certificate", 15, pair), 0);
	CHECK_INT(pushsw_save(dir, &sw, err, sizeof err), 0);
	CHECK_STR(err, "");
	pushsw_free(&sw);
}

/* The switch for people from mothership (Go's TestMothershipUsersBackedUp): a restore lowers it, never raises it. */
TEST(restore_only_lowers_who_may_log_in)
{
	const char *a = fresh("a"), *b = fresh("b");
	setenv("CON_NG_RUN", b, 1); /* no master key */
	put(path_in(a, "notice.txt"), "Hello.\n", 7, 0600);
	for (int was = PUSHSW_OFF; was <= PUSHSW_ADMINS; was++)
		for (int is = PUSHSW_OFF; is <= PUSHSW_ADMINS; is++) {
			struct settings_unit u = unit();
			struct settings_restored r;
			struct pushsw sw;
			char err[1024] = "", note[200];
			size_t len;
			people_at(a, (enum pushsw_level)was);
			people_at(b, (enum pushsw_level)is);
			char *gz = archive_of(a, &len);
			CHECK_INT(settings_restore(b, gz, len, &u, TRIAL, NULL, NULL, NULL, &r, err, sizeof err), 0);
			int got = PUSHSW_OFF;
			if (pushsw_load(b, &sw, err, sizeof err) == 1) {
				unsigned char seed[PUSHSW_SEED];
				got = (int)sw.level;
				CHECK(pushsw_seed(&sw, seed) == SEALING_OK && seed[0] == 7);
				pushsw_free(&sw);
			}
			CHECK_INT(got, was < is ? was : is);
			snprintf(note, sizeof note, "People from mothership may log in: %s in the backup, but it stays %s", pushsw_word((enum pushsw_level)was),
				 pushsw_word((enum pushsw_level)is));
			CHECK_INT(strstr(said, note) != NULL, was > is);
		}
}

/* A damaged switch, as good as off, stops no restore, and is off after it. */
TEST(restore_with_a_damaged_switch)
{
	const char *a = fresh("a"), *b = fresh("b");
	struct settings_unit u = unit();
	struct settings_restored r;
	struct pushsw sw;
	char err[1024] = "";
	size_t len;
	setenv("CON_NG_RUN", b, 1); /* no master key */
	put(path_in(a, "notice.txt"), "Hello.\n", 7, 0600);
	people_at(a, PUSHSW_ORDINARY);
	people_at(b, PUSHSW_ADMINS);
	put(path_in(b, PUSHSW_FILE), "{\"users\":", 9, 0600);
	char *gz = archive_of(a, &len);
	CHECK_INT(settings_restore(b, gz, len, &u, TRIAL, NULL, NULL, NULL, &r, err, sizeof err), 0);
	CHECK_INT(pushsw_load(b, &sw, err, sizeof err), 0);
}

/* Go's TestRestoreKeepsTheUIDCounter: a restore never lowers the counter of the uids. */
TEST(restore_keeps_the_uid_counter)
{
	static const char backup[] = "{\"users\":[{\"name\":\"amy\",\"hash\":\"$6$x$y\",\"role\":\"admin\","
				     "\"uid\":2000}],\"next_uid\":2001}";
	static const struct {
		const char *unit;
		int next;
	} c[] = {
		{"{\"users\":[{\"name\":\"amy\",\"hash\":\"$6$x$y\",\"role\":\"admin\",\"uid\":2000}],\"next_uid\":2007}", 2007},
		{"{\"users\":[{\"name\":\"amy\",\"hash\":\"$6$x$y\",\"role\":\"admin\",\"uid\":2009}]}", 2010},
		{"{\"users\":[],\"next_uid\":2000}", 2001},
		{NULL, 2001},
		{"damaged", 2001},
	};
	for (size_t i = 0; i < sizeof c / sizeof *c; i++) {
		char an[16], bn[16];
		snprintf(an, sizeof an, "a%zu", i);
		snprintf(bn, sizeof bn, "b%zu", i);
		const char *a = fresh(an), *b = fresh(bn);
		put(path_in(a, "users.json"), backup, strlen(backup), 0600);
		if (c[i].unit != NULL)
			put(path_in(b, "users.json"), c[i].unit, strlen(c[i].unit), 0600);
		size_t len;
		char *gz = archive_of(a, &len);
		struct settings_unit u = unit();
		struct settings_restored r;
		char err[1024] = "", want[32];
		CHECK_INT(settings_restore(b, gz, len, &u, TRIAL, NULL, NULL, NULL, &r, err, sizeof err), 0);
		char *got = slurp(path_in(b, "users.json"), NULL);
		if (c[i].next == 2001) {
			CHECK_STR(got, backup);
		} else {
			struct store st;
			REQUIRE(store_open(&st, path_in(b, "users.json"), NULL, err, sizeof err) == 0);
			CHECK_INT(st.next, c[i].next);
			CHECK_INT(st.nusers, 1);
			CHECK_INT(st.users[0].uid, 2000);
			store_close(&st);
			snprintf(want, sizeof want, "\"next_uid\": %d", c[i].next);
			CHECK(got != NULL && strstr(got, want) != NULL);
		}
		free(got);
	}
}

/* Go's TestRestoreSaysWhoIsLeftOut: a backup with a user who has the name of one of the unit's
 * own accounts is restored, that user the only administrator too, and it is said. */
TEST(restore_says_who_is_left_out)
{
	static const char users[] = "{\"users\":[{\"name\":\"lighttpd\",\"hash\":\"$6$x$y\",\"role\":\"admin\",\"uid\":2000}],\"next_uid\":2001}";
	static const char passwd[] = "root:x:0:0::/:/bin/sh\nlighttpd:x:103:103::/:/bin/false\n";
	const char *a = fresh("a"), *b = fresh("b"), *base = fresh("base");
	put(path_in(a, "users.json"), users, sizeof users - 1, 0600);
	put(path_in(base, "passwd"), passwd, sizeof passwd - 1, 0644);
	users_set_accounts_base(base);
	size_t len;
	char *gz = archive_of(a, &len);
	struct settings_unit u = unit();
	u.root_is_user = true;
	struct settings_restored r;
	char err[1024] = "", text[USERS_LEFT_OUT_LEN], want[USERS_LEFT_OUT_LEN + 40];
	CHECK_INT(settings_restore(b, gz, len, &u, TRIAL, NULL, NULL, NULL, &r, err, sizeof err), 0);
	users_left_out_text("lighttpd", text, sizeof text);
	snprintf(want, sizeof want, "After the restore, %s|", text);
	CHECK(strstr(said, want) != NULL);
	users_set_accounts_base(NULL);
}

#ifndef CON_NG_NO_LDAP
/* A setting with a directory, for the CA ca, and admin always with the unit's own password. */
static void ldap_files(const char *dir, const char *ca)
{
	struct buf b = {0};
	char sum[65];
	aaacfg_ca_sum(ca, strlen(ca), sum);
	buf_addf(&b, "{\"mode\":\"ldap\",\"servers\":[\"192.0.2.1:636\"],\"secret\":\"\",\"timeout_s\":3,\"ldap\":{\"kind\":\"openldap\","
		 "\"encryption\":\"ldaps\",\"account\":\"cn=s\",\"password\":\"dirpass\",\"ca_sha256\":\"%s\",\"base\":\"dc=x\","
		 "\"filter\":\"(uid={user})\",\"keys\":true,\"key_field\":\"sshPublicKey\",\"keep_hours\":24},"
		 "\"own\":{\"name\":\"admin\",\"uid\":2000}}", sum);
	put(path_in(dir, "aaa.json"), buf_str(&b), b.len, 0600);
	put(path_in(dir, "aaa-ca.pem"), ca, strlen(ca), 0600);
	buf_free(&b);
}

/* A setting with a directory: who always logs in with the unit's own password comes with the backup's
 * users alone; the search password is not taken to another CA; and without its CA it is refused. */
TEST(restore_ldap)
{
	if (getenv("CON_AAA") == NULL)
		return; /* under qemu-user, which cannot start con-aaa-tls */
	size_t n;
	char *old = slurp(fixture("../aaa/chain.pem"), NULL), err[1024] = "";
	struct buf other = {0};
	REQUIRE(old != NULL);
	buf_addf(&other, "another\n%s", old);
	static const char users[] = "{\"users\":[{\"name\":\"admin\",\"hash\":\"$6$x$y\",\"role\":\"admin\",\"uid\":2000}],\"next_uid\":2001}";
	struct settings_unit u = unit();
	struct settings_restored r;
	for (int with = 0; with < 2; with++) {
		const char *a = fresh(with ? "a1" : "a0"), *b = fresh(with ? "b1" : "b0");
		ldap_files(a, old);
		if (with)
			put(path_in(a, "users.json"), users, sizeof users - 1, 0600);
		put(path_in(b, "users.json"), users, sizeof users - 1, 0600);
		char *gz = archive_of(a, &n);
		if (!CHECK_INT(restore_it(b, gz, n, &u, TRIAL, NULL, NULL, NULL, &r, err, sizeof err), 0))
			fprintf(stderr, "  %s\n", err);
		struct aaacfg c;
		CHECK_INT(aaacfg_load(path_in(b, "aaa.json"), &c, err, sizeof err), 0);
		CHECK_STR(c.own, with ? "admin" : "");
		CHECK_STR(c.secret, "dirpass");
		CHECK_INT(strstr(said, "nobody always logs in with the unit's own password now") != NULL, !with);
		CHECK(strstr(said, "another CA") == NULL);
		aaacfg_wipe(&c);
	}
	/* another CA beside the unit's own setting; the setting with another CA than its own */
	for (int i = 0; i < 2; i++) {
		const char *a = fresh(i ? "c1" : "c0"), *b = fresh(i ? "d1" : "d0");
		ldap_files(b, old);
		if (i)
			ldap_files(a, old);
		put(path_in(a, "aaa-ca.pem"), buf_str(&other), other.len, 0600);
		char *gz = archive_of(a, &n);
		CHECK_INT(restore_it(b, gz, n, &u, TRIAL, NULL, NULL, NULL, &r, err, sizeof err), 0);
		struct aaacfg c;
		CHECK_INT(aaacfg_load(path_in(b, "aaa.json"), &c, err, sizeof err), 0);
		CHECK_STR(c.secret, "");
		CHECK(c.other_ca);
		if (!CHECK(strstr(said, "The login servers: the saved password of the search account cannot be read (it was entered for another CA of the servers). "
					"Enter it again; until then the unit's own passwords count|") != NULL))
			fprintf(stderr, "  %s\n", said);
		aaacfg_wipe(&c);
	}
	const char *a = fresh("e"), *b = fresh("f");
	ldap_files(a, old);
	unlink(path_in(a, "aaa-ca.pem"));
	char *gz = archive_of(a, &n);
	CHECK(restore_it(b, gz, n, &u, TRIAL, NULL, NULL, NULL, &r, err, sizeof err) != 0);
	CHECK_INT(r.status, 400);
	CHECK_STR(err, "the outside password check uses TLS: LDAP needs the CA of the servers' certificates (none set) (are its files in the backup?)");
	free(old);
	buf_free(&other);
}
#endif
