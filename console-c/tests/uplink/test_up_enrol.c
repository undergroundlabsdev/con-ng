/* SPDX-License-Identifier: GPL-2.0-only */
/* enrol, msgs, unitinfo: the lines and files Go writes (fixtures/mship), and an enrolment on
 * disk made of the certificates Go issued. */
#include "t.h"

#define TFIX_DIR "mship"
#include "tfix.h"

#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>

#include "enrol.h"
#include "msgs.h"

/* The line NAME of msgs.txt. */
static char *want(const char *name)
{
	char *all = slurp(fixture("msgs.txt"), NULL), *got = NULL;
	for (char *save, *l = strtok_r(all, "\n", &save); l != NULL; l = strtok_r(NULL, "\n", &save)) {
		char *t = strchr(l, '\t');
		if (t != NULL && (size_t)(t - l) == strlen(name) && strncmp(l, name, strlen(name)) == 0)
			got = strdup(t + 1);
	}
	free(all);
	return got;
}

static void same(struct buf *b, const char *name)
{
	char *w = want(name);
	REQUIRE(w != NULL);
	if (b->len > 0 && b->p[b->len - 1] == '\n')
		b->p[--b->len] = '\0';
	CHECK_STR(buf_str(b), w);
	free(w);
	buf_free(b);
	memset(b, 0, sizeof *b);
}

static struct mpolicy pol(const char *ports)
{
	struct mpolicy p;
	char err[200];
	memset(&p, 0, sizeof p);
	CHECK_INT(mpolicy_set(&p, "ports", ports, err, sizeof err), 0);
	return p;
}

TEST(lines_as_go)
{
	struct buf b = {0}, csr = {.p = (char[]){"request"}, .len = 7};
	struct unit u = {.model = "IM4248", .version = "abc1234", .boot_id = "0f0e", .name = "unit<7>\"\xc3\xa9", .ports = 48};
	struct mpolicy p = pol("use");
	p = mpolicy_effective(&p, false);
	msg_hello(&b, &u, &p, false, "", "", 0, NULL, "");
	same(&b, "hello");
	p = pol("manage");
	p = mpolicy_effective(&p, true);
	msg_hello(&b, &u, &p, true, "aa55", "bb66", 0, NULL, "");
	same(&b, "hello-internet");
	struct health h = {.uptime = 1234, .mem_kb = 17000, .card = "mounted", .log_card = "absent"};
	msg_health(&b, &h, NULL, 0);
	same(&b, "health");
	h = (struct health){.uptime = 1, .card = "absent", .log_card = "absent"};
	struct link_state l[] = {{"b", "192.0.2.11:7022", "mothership closed the link", false, 1800000000},
				 {"c", "192.0.2.12:7022", "", true, 1800000001}};
	msg_health(&b, &h, l, 2);
	same(&b, "health-links");
	p = pol("watch");
	p = mpolicy_effective(&p, false);
	msg_policy(&b, &p, NULL);
	same(&b, "policy");
	msg_renew(&b, 3, &csr);
	same(&b, "renew");
	msg_set_tags(&b, 7, "bob", 5, (const uint16_t[]){9, 65535}, 2);
	same(&b, "set-tags");
	msg_set_tags(&b, 8, "bob", 48, NULL, 0);
	same(&b, "set-no-tags");
	msg_error(&b, 4, "ports", "too many requests at once");
	same(&b, "error");
	struct msg_answer a = {.ports = {"[{\"n\":1}]", 9}};
	msg_answer(&b, 5, "ports", &a);
	same(&b, "ports");
	a = (struct msg_answer){.settings = {"{\"name\":\"x\"}", 12}, .port = {"{\"n\":2}", 7}};
	msg_answer(&b, 6, "port-settings", &a);
	same(&b, "settings");
	msg_enrol(&b, "ABCD", "unit-7", &csr);
	same(&b, "enrol");
	msg_request(&b, &(struct msg_request){.op = "attach", .user = "bob", .level = "use", .port = 3});
	same(&b, "sock-attach");
	msg_request(&b, &(struct msg_request){.op = "set", .user = "bob", .level = "manage", .port = 3, .id = 9, .seen = 2,
					      .settings = {"{\"name\":\"x\"}", 12}});
	same(&b, "sock-set");
	msg_request(&b, &(struct msg_request){.op = "events", .run = "0123456789abcdef", .from = UINT64_MAX});
	same(&b, "sock-events");
	msg_request(&b, &(struct msg_request){.op = "event", .kind = "link", .text = "link to \"a\" up"});
	same(&b, "sock-event");
}

/* The line NAME of the mothership round (Go's round_test.go), without the texts in cut. */
static void round_is(struct buf *b, const char *name, const char *cut)
{
	char *all = slurp("../console/internal/mship/link/testdata/round/messages.txt", NULL), head[60];
	snprintf(head, sizeof head, "\n%s\t", name);
	struct buf nl = {0};
	buf_addf(&nl, "\n%s", all);
	char *w = strstr(buf_str(&nl), head);
	REQUIRE(w != NULL);
	w += strlen(head);
	w[strcspn(w, "\n")] = '\0';
	char *c = cut != NULL ? strstr(w, cut) : NULL;
	CHECK((c != NULL) == (cut != NULL));
	if (c != NULL)
		memmove(c, c + strlen(cut), strlen(c + strlen(cut)) + 1);
	CHECK_STR(buf_str(b), w);
	buf_free(b);
	memset(b, 0, sizeof *b);
	buf_free(&nl);
	free(all);
}

TEST(round_as_go)
{
	struct buf b = {0};
	struct unit u = {.model = "MODEL", .version = "0.3.0", .boot_id = "0f0e", .name = "unit-1", .ports = 48};
	struct mpolicy p = pol("use");
	char err[200];
	mpolicy_set(&p, "shell", "off", err, sizeof err);
	p = mpolicy_effective(&p, false);
	msg_hello(&b, &u, &p, false, "", "", 0, NULL, ""); /* to an older mothership: the hello as it was */
	round_is(&b, "hello-before", NULL);
	msg_hello(&b, &u, &p, false, "", "", 0, "none", "im42xx");
	round_is(&b, "hello-im42xx", NULL);
	msg_can(&b, CAN_RESTART);
	round_is(&b, "can", NULL);
	msg_can(&b, CAN_RESTART | CAN_USB);
	CHECK(strstr(buf_str(&b), "\"events\",\"restart\",\"usb\"]}") != NULL);
	buf_free(&b);
	memset(&b, 0, sizeof b);
	static const char list[] = "[{\"n\":1},{\"n\":101,\"kind\":\"system\",\"id\":\"0123456789abcdef0123456789abcdef\"},"
				   "{\"n\":201,\"kind\":\"usb\",\"id\":\"0123456789abcdef0123456789abcdef\"}]";
	static const char *const known[][2] = {{"ports", "[\"0123456789abcdef0123456789abcdef\"]"}, {"ports-usb-none", "[]"}, {"ports-usb-unsure", NULL}};
	for (int i = 0; i < 3; i++) {
		const char *k = known[i][1];
		msg_answer(&b, 10, "ports", &(struct msg_answer){.ports = {list, sizeof list - 1}, .usb_known = {k, k != NULL ? strlen(k) : 0}});
		round_is(&b, known[i][0], NULL);
	}
	msg_request(&b, &(struct msg_request){.op = "attach", .user = "bob", .level = "use", .port = 201, .usb_ok = true,
					      .usb = "0123456789abcdef0123456789abcdef"});
	CHECK_STR(buf_str(&b), "{\"op\":\"attach\",\"user\":\"bob\",\"level\":\"use\",\"port\":201,\"usb_ok\":true,"
			       "\"usb\":\"0123456789abcdef0123456789abcdef\"}");
	buf_free(&b);
	memset(&b, 0, sizeof b);
	msg_policy(&b, &p, "use");
	CHECK_STR(buf_str(&b), "{\"id\":0,\"op\":\"policy\",\"policy\":{\"admin\":\"off\",\"ports\":\"use\",\"restore\":\"off\",\"shell\":\"off\","
			       "\"updates\":\"off\"},\"systems\":\"use\"}");
	buf_free(&b);
	memset(&b, 0, sizeof b);
	msg_answer(&b, 9, "restart", &(struct msg_answer){0});
	round_is(&b, "restart-ok", NULL);
	msg_error(&b, 9, "restart", "the unit started less than 10 minutes ago");
	round_is(&b, "restart-refused", NULL);
	msg_request(&b, &(struct msg_request){.op = "attach", .user = "bob", .level = "use", .port = 101, .systems = true});
	CHECK_STR(buf_str(&b), "{\"op\":\"attach\",\"user\":\"bob\",\"level\":\"use\",\"port\":101,\"systems\":true}");
	buf_free(&b);
}

TEST(temperatures)
{
	static const struct {
		long m;
		const char *want;
	} t[] = {{41500, "\"temp_c\":41.5,"}, {40000, "\"temp_c\":40,"}, {-1250, "\"temp_c\":-1.25,"}, {-50, "\"temp_c\":-0.05,"}};
	for (int i = 0; i < 4; i++) {
		struct buf b = {0};
		struct health h = {.has_temp = true, .milli_c = t[i].m, .card = "absent", .log_card = "absent"};
		msg_health(&b, &h, NULL, 0);
		CHECK(strstr(buf_str(&b), t[i].want) != NULL);
		buf_free(&b);
	}
}

static void status_is(struct status *s, const char *name)
{
	char *all = slurp(fixture("status.txt"), NULL), head[40];
	struct buf b = {0};
	snprintf(head, sizeof head, "== %s\n", name);
	char *w = strstr(all, head);
	REQUIRE(w != NULL);
	w += strlen(head);
	char *end = strstr(w, "\n== ");
	if (end != NULL)
		*end = '\0';
	w[strlen(w) - (w[strlen(w) - 1] == '\n')] = '\0';
	msg_status(&b, s);
	CHECK_STR(buf_str(&b), w);
	buf_free(&b);
	free(all);
}

TEST(status_as_go)
{
	struct status s = {.name = "", .id = "", .fingerprint = "", .db_hash = "", .expires = LNK_NO_TIME};
	status_is(&s, "none");
	struct link_state one = {"main", "192.0.2.10:7022", "", true, 1800000000};
	s = (struct status){.configured = true, .internet = true, .name = "unit-7", .id = "abc123", .fingerprint = "ab:cd",
			    .expires = 1800000000, .db_version = 5, .db_generation = 2, .db_hash = "aa55", .tags_version = 3, .tags_hash = "bb66", .links = &one, .nlinks = 1};
	status_is(&s, "joined");
	struct link_state two[] = {{"a", "a:1", "x \"y\"", false, 1800000000}, {"b", "b:1", "", true, 1800000000}};
	s = (struct status){.configured = true, .name = "unit-7", .id = "", .fingerprint = "ab:cd", .expires = 1800000000,
			    .db_hash = "", .links = two, .nlinks = 2};
	status_is(&s, "two");
}

/* For people: the texts of Go's statusText. */
TEST(status_text)
{
	static const char links[] =
		"[{\"mothership\":\"ms.example\",\"address\":\"192.0.2.1:7022\",\"connected\":true,\"since\":\"2026-12-28T01:02:03Z\",\"error\":\"\"},"
		"{\"mothership\":\"192.0.2.2:7022\",\"address\":\"192.0.2.2:7022\",\"connected\":false,\"since\":\"2026-12-28T01:02:03Z\",\"error\":\"no\\u001b route\"},"
		"{\"mothership\":\"c\",\"address\":\"\",\"connected\":false,\"since\":\"0001-01-01T00:00:00Z\",\"error\":\"\"}]";
	struct status s = {.name = "", .id = "", .fingerprint = "", .db_hash = "", .expires = LNK_NO_TIME};
	struct buf b = {0};
	msg_status_text(&b, &s);
	CHECK_STR(buf_str(&b), "not joined to a mothership\n");
	buf_free(&b);
	s.configured = true;
	s.name = "unit-1";
	s.expires = 1830000000;
	msg_status_text(&b, &s);
	CHECK_STR(buf_str(&b), "joined as unit-1\nlink: not running (con-uplink has not said anything yet)\n"
			       "this unit's certificate ends: 2027-12-28 13:20:00 UTC\n");
	buf_free(&b);
	s.internet = true;
	s.id = "ms-1";
	s.raw_links = (struct js){links, sizeof links - 1};
	msg_status_text(&b, &s);
	CHECK_STR(buf_str(&b), "joined as unit-1, over the Internet\n"
			       "link to ms.example (192.0.2.1:7022): up since 2026-12-28 01:02:03 UTC\n"
			       "link to 192.0.2.2:7022: down since 2026-12-28 01:02:03 UTC: no? route\n"
			       "link to c: down\nmothership's ID: ms-1\n"
			       "this unit's certificate ends: 2027-12-28 13:20:00 UTC\n");
	buf_free(&b);
}

/* ---- on disk ---- */

static void copy(const char *dir, const char *from, const char *to)
{
	char f[100], p[600];
	size_t n;
	snprintf(f, sizeof f, "pki/%s.pem", from);
	char *b = slurp(fixture(f), &n);
	REQUIRE(b != NULL);
	snprintf(p, sizeof p, "%s/%s", dir, to);
	put(p, b, n, 0600);
	free(b);
}

static void put_text(const char *dir, const char *to, const char *text)
{
	char p[600];
	snprintf(p, sizeof p, "%s/%s", dir, to);
	put(p, text, strlen(text), 0600);
}

static bool have(const char *dir, const char *name)
{
	char p[600];
	struct stat st;
	snprintf(p, sizeof p, "%s/%s", dir, name);
	return stat(p, &st) == 0;
}

static const char *enrolled(void)
{
	static char dir[300];
	snprintf(dir, sizeof dir, "/tmp/test_up_enrol.XXXXXX");
	CHECK(mkdtemp(dir) != NULL);
	copy(dir, "ca", "mothership-ca.pem");
	copy(dir, "unit-key", "mothership-key.pem");
	copy(dir, "unit", "mothership-cert.pem");
	put_text(dir, "mothership.json", "{\"zeta\":[1, 2],\"address\":\"192.0.2.10\",\"name\":\"unit-7\"}\n");
	return dir;
}

static void gone(const char *dir)
{
	char c[400];
	snprintf(c, sizeof c, "rm -rf %s", dir);
	CHECK_INT(system(c), 0);
}

static void joined_is(const char *dir, const char *want_text)
{
	char p[600];
	snprintf(p, sizeof p, "%s/mothership.json", dir);
	char *b = slurp(p, NULL);
	CHECK_STR(b, want_text);
	free(b);
}

TEST(files)
{
	const char *dir = enrolled();
	struct enrolment *en;
	char err[600], a[LNK_ADDR_MAX];
	REQUIRE(enrol_load(dir, &en, err, sizeof err) == 0);
	CHECK_STR(en->joined.address, "192.0.2.10:7022");
	CHECK_STR(en->joined.name, "unit-7");
	CHECK(en->db == NULL && enrol_current(dir, en));
	CHECK_INT(enrol_address(dir, "ms.example", a, err, sizeof err), -1);
	CHECK_STR(err, "this unit has not seen mothership's ID yet: let it link once at its current address first");
	CHECK_INT(enrol_internet(dir, true, err, sizeof err), 0);
	joined_is(dir, "{\"address\":\"192.0.2.10\",\"internet\":true,\"name\":\"unit-7\",\"zeta\":[1, 2]}\n");
	CHECK(enrol_current(dir, en)); /* not another enrolment */
	CHECK_INT(enrol_pin(dir, "abc123", err, sizeof err), 0);
	CHECK_INT(enrol_pin(dir, "abc123", err, sizeof err), 0);
	CHECK_INT(enrol_pin(dir, "other", err, sizeof err), -1);
	CHECK_STR(err, "mothership's certificate names mothership other; this unit joined abc123");
	CHECK_INT(enrol_internet(dir, false, err, sizeof err), 0);
	CHECK_INT(enrol_address(dir, " ms.example ", a, err, sizeof err), 0);
	CHECK_STR(a, "ms.example:7022");
	joined_is(dir, "{\"address\":\"ms.example:7022\",\"mothership_id\":\"abc123\",\"name\":\"unit-7\",\"zeta\":[1, 2]}\n");
	CHECK(!enrol_current(dir, en));
	/* a join over a live enrolment is refused before anything is dialled */
	CHECK_INT(enrol_join(dir, "192.0.2.1", "x", "code",
			     "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff", false, err, sizeof err),
		  -1);
	CHECK_STR(err, "this unit has joined a mothership already: leave first");
	enrol_free(en);
	copy(dir, "unit-other-key", "mothership-cert.pem");
	CHECK_INT(enrol_load(dir, &en, err, sizeof err), -1);
	CHECK_STR(err, "mothership-cert.pem is not for the key in mothership-key.pem");
	put_text(dir, "mothership.json", "{\"address\":5}");
	CHECK_INT(enrol_internet(dir, true, err, sizeof err), -1);
	CHECK_STR(err, "mothership.json is damaged: join again");
	CHECK_INT(enrol_load(dir, &en, err, sizeof err), -1);
	CHECK_INT(enrol_leave(dir, err, sizeof err), 0);
	CHECK(!have(dir, "mothership-key.pem") && !have(dir, "mothership.json"));
	CHECK_INT(enrol_leave(dir, err, sizeof err), -1);
	CHECK_STR(err, "this unit has not joined a mothership");
	CHECK_INT(enrol_load(dir, &en, err, sizeof err), 1);
	CHECK_INT(enrol_internet(dir, true, err, sizeof err), -1);
	CHECK_STR(err, "this unit has not joined a mothership");
	gone(dir);
}

/* mothership.json is held by another program that changes it: nothing is written over its change. */
TEST(changes_wait_for_another)
{
	const char *dir = enrolled();
	char err[600] = "", a[LNK_ADDR_MAX];
	int fd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	REQUIRE(fd >= 0 && flock(fd, LOCK_EX) == 0);
	CHECK_INT(enrol_internet(dir, true, err, sizeof err), -1);
	CHECK(strstr(err, " is being changed by another program: try again") != NULL);
	CHECK_INT(enrol_pin(dir, "abc123", err, sizeof err), 1); /* the next link tries again */
	REQUIRE(flock(fd, LOCK_UN) == 0);
	CHECK_INT(enrol_pin(dir, "abc123", err, sizeof err), 0);
	REQUIRE(flock(fd, LOCK_EX) == 0);
	CHECK_INT(enrol_address(dir, "ms.example", a, err, sizeof err), -1);
	REQUIRE(flock(fd, LOCK_UN) == 0);
	CHECK_INT(enrol_internet(dir, true, err, sizeof err), 0);
	joined_is(dir, "{\"address\":\"192.0.2.10\",\"internet\":true,\"mothership_id\":\"abc123\",\"name\":\"unit-7\",\"zeta\":[1, 2]}\n");
	CHECK(flock(fd, LOCK_EX | LOCK_NB) == 0); /* let go each time */
	close(fd);
	gone(dir);
}

TEST(databases_as_go)
{
	const char *dir = enrolled();
	struct enrolment *en;
	char err[600], got[700];
	REQUIRE(enrol_load(dir, &en, err, sizeof err) == 0);
	char *all = slurp(fixture("dbs.txt"), NULL);
	for (char *save, *l = strtok_r(all, "\n", &save); l != NULL; l = strtok_r(NULL, "\n", &save)) {
		char *f[4], *p = l;
		for (int i = 0; i < 4; i++) {
			f[i] = p;
			p = strchr(p, '\t');
			if (p != NULL)
				*p++ = '\0';
		}
		size_t dn, sn;
		char *db = unhex_alloc(f[1], &dn), *sig = unhex_alloc(f[2], &sn);
		struct buf b = {0};
		buf_adds(&b, "{\"db\":\"");
		lnk_base64(&b, (unsigned char *)db, dn);
		buf_adds(&b, "\",\"sig\":\"");
		lnk_base64(&b, (unsigned char *)sig, sn);
		buf_adds(&b, "\"}");
		static struct unitdb d;
		int rc = enrol_db(en->ca, "dev1", b.p, b.len, &d, err, sizeof err);
		if (rc == 0)
			snprintf(got, sizeof got, "ok %llu %llu %s %d", (unsigned long long)d.version,
				 (unsigned long long)d.generation, d.hash, d.listed);
		else
			snprintf(got, sizeof got, "err %s", err);
		/* past "bad signature:" and "unreadable:" the libraries' own words */
		if (strncmp(f[3], "err bad signature:", 18) == 0)
			CHECK(strncmp(got, f[3], 18) == 0);
		else if (strncmp(f[3], "err unreadable:", 15) == 0)
			CHECK(strncmp(got, f[3], 15) == 0);
		else
			CHECK_STR(got, f[3]);
		if (strcmp(f[0], "good") == 0) {
			struct enrolment *again;
			CHECK_INT(enrol_db_store(dir, b.p, b.len, 0600, err, sizeof err), 0);
			REQUIRE(enrol_load(dir, &again, err, sizeof err) == 0);
			CHECK(again->db != NULL && again->db->version == d.version);
			enrol_free(again);
		}
		buf_free(&b);
		free(db);
		free(sig);
	}
	free(all);
	enrol_free(en);
	gone(dir);
}

/* The tag database: as Go judges it, stored readable for the service's account, and none when
 * its file is longer than what is kept. */
TEST(tag_databases_as_go)
{
	const char *dir = enrolled();
	struct enrolment *en, *again;
	char err[600], got[700], p[600];
	struct stat st;
	int n = 0;
	REQUIRE(enrol_load(dir, &en, err, sizeof err) == 0);
	CHECK(en->tags == NULL);
	char *all = slurp(fixture("tagdbs.txt"), NULL);
	for (char *save, *l = strtok_r(all, "\n", &save); l != NULL; l = strtok_r(NULL, "\n", &save), n++) {
		char *f[4];
		for (int i = 0; i < 4; i++)
			f[i] = strsep(&l, "\t");
		REQUIRE(f[3] != NULL);
		size_t dn, sn;
		char *db = unhex_alloc(f[1], &dn), *sig = unhex_alloc(f[2], &sn);
		struct buf b = {0};
		struct tagsdb d;
		buf_adds(&b, "{\"db\":\"");
		lnk_base64(&b, (unsigned char *)db, dn);
		buf_adds(&b, "\",\"sig\":\"");
		lnk_base64(&b, (unsigned char *)sig, sn);
		buf_adds(&b, "\"}");
		if (enrol_tags(en->ca, b.p, b.len, &d, err, sizeof err) == 0)
			snprintf(got, sizeof got, "ok %llu %llu %s", (unsigned long long)d.version, (unsigned long long)d.generation, d.hash);
		else
			snprintf(got, sizeof got, "err %s", err);
		size_t same = strncmp(f[3], "err bad signature:", 18) == 0 ? 18 : strncmp(f[3], "err unreadable:", 15) == 0 ? 15 : sizeof got;
		if (!CHECK(strncmp(got, f[3], same) == 0))
			fprintf(stderr, "  %s: %s\n", f[0], got);
		if (n == 0) {
			snprintf(p, sizeof p, "%s/" TAGS_LIST_FILE, dir);
			CHECK_INT(enrol_tags_store(dir, b.p, b.len, 0644, err, sizeof err), 0);
			CHECK(stat(p, &st) == 0 && (st.st_mode & 0777) == 0644);
			REQUIRE(enrol_load(dir, &again, err, sizeof err) == 0);
			CHECK(again->tags != NULL && again->tags->version == 4 && strcmp(again->tags->hash, "bb66") == 0);
			enrol_free(again);
			CHECK_INT(truncate(p, ENROL_TAGS_MAX + 1), 0);
			REQUIRE(enrol_load(dir, &again, err, sizeof err) == 0);
			CHECK(again->tags == NULL);
			enrol_free(again);
		}
		buf_free(&b);
		free(db);
		free(sig);
	}
	CHECK_INT(n, 4);
	free(all);
	enrol_free(en);
	gone(dir);
}

TEST(unit)
{
	const char *dir = enrolled();
	char c[1500];
	snprintf(c, sizeof c,
		 "cd %s && mkdir -p etc proc/sys/kernel/random sys/class/hwmon/hwmon0 && printf 'abc1234\\nmore\\n' >etc/con-ng-root &&"
		 "echo im >proc/sys/kernel/hostname && echo 0f-0e >proc/sys/kernel/random/boot_id && echo 1234.56 7.0 >proc/uptime &&"
		 "printf 'MemTotal: 48000 kB\\nMemAvailable:   17000 kB\\n' >proc/meminfo && echo 41500 >sys/class/hwmon/hwmon0/temp1_input &&"
		 "printf 'ubi0:x /var/lib/con-ng ubifs rw,sync 0 0\\n/dev/sda1 /mnt ext4 ro,noatime 0 0\\n' >proc/mounts", dir);
	REQUIRE(system(c) == 0);
	struct unit u;
	struct health h;
	unit_info(dir, 48, &u);
	unit_health(dir, &h);
	CHECK_STR(u.model, "IM4248");
	CHECK_STR(u.version, "abc1234");
	CHECK_STR(u.name, "im");
	CHECK_STR(u.boot_id, "0f-0e");
	CHECK_INT(h.uptime, 1234);
	CHECK_INT(h.mem_kb, 17000);
	CHECK_STR(h.card, "mounted");
	CHECK_STR(h.log_card, "read-only");
	CHECK(h.has_temp && h.milli_c == 41500);
	gone(dir);
}

/* When a renewal is asked for: past half the certificate's life, and at most once a day by
 * the clock that never steps: a clock put back must not put renewals off for years. */
TEST(renewals)
{
	const time_t from = 1000000, until = from + 200 * 86400, half = from + 100 * 86400;
	const int64_t day = 86400 * (int64_t)1000;
	CHECK(!enrol_renew_due(half - 1, from, until, 5000, -1));
	CHECK(enrol_renew_due(half, from, until, 5000, -1));
	CHECK(enrol_renew_due(until + 86400, from, until, 0, -1));
	CHECK(!enrol_renew_due(half, from, until, 5000 + day - 1, 5000));
	CHECK(enrol_renew_due(half, from, until, 5000 + day, 5000));
	CHECK(!enrol_renew_due(half, from, until, 10, 0)); /* asked in the first moment after the start */
}

/* What a power cut in the middle of a write left, the key among it, goes with a leave. */
TEST(leave_takes_the_leftovers)
{
	const char *dir = enrolled();
	char err[600];
	put_text(dir, ".mothership-key.pem-a1B2c3", "half a key");
	put_text(dir, ".other-x", "not ours");
	CHECK_INT(enrol_leave(dir, err, sizeof err), 0);
	CHECK(!have(dir, ".mothership-key.pem-a1B2c3"));
	CHECK(have(dir, ".other-x"));
	gone(dir);
}
