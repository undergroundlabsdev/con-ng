/* SPDX-License-Identifier: GPL-2.0-only */
/* offbox: Go's cases (console/internal/offbox/offbox_test.go) with a stand-in for the SSH client
 * that has the server in it (fixtures/offbox/fake-ssh): no network. The real client and a real
 * server: tests/opengear/test_offbox_ssh.sh. */
#include "t.h"
#define TFIX_DIR "offbox"
#include "tfix.h"

#include <dirent.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "offbox.h"
#include "settings.h"
#include "sysproc.h"
#include "sysremote.h"
#include "systems.h"
#include "webd.h"

#define HOSTKEY "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFh"
#define OTHERKEY "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJi"

/* ---- a small sftp-server: this program, started by fake-ssh ---- */

static uint32_t in32(void)
{
	unsigned char p[4];
	if (fread(p, 1, 4, stdin) != 4)
		_exit(0);
	return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

static char *in_str(uint32_t *n)
{
	*n = in32();
	char *s = calloc(1, *n + 1);
	if (s == NULL || fread(s, 1, *n, stdin) != *n)
		_exit(3);
	return s;
}

static void say(const char *p, size_t n)
{
	for (size_t i = 0; i < n; i++) /* a byte at a time */
		if (write(1, p + i, 1) != 1)
			_exit(4);
}

__attribute__((constructor)) static void sftp_server(void)
{
	const char *what = getenv("OFFBOX_TEST_SFTP");
	if (what == NULL)
		return;
	if (strcmp(what, "sftp") != 0)
		_exit(5);
	int fd = -1;
	for (;;) {
		uint32_t len = in32(), n, m;
		int type = getchar();
		uint32_t id = in32();
		if (type == 1) {
			say("\0\0\0\5\2\0\0\0\3", 9);
			continue;
		}
		char *a = in_str(&n), *b = NULL;
		int rc = -1;
		if (type == 3) {
			uint32_t flags = in32(), attrs = in32(), mode = attrs == 4 ? in32() : 0;
			fd = open(a, O_WRONLY | (flags & 8 ? O_CREAT : 0) | (flags & 0x20 ? O_EXCL : 0), (mode_t)mode);
			if (fd >= 0) {
				const char h[] = {0, 0, 0, 10, 102, 0, 0, 0, (char)id, 0, 0, 0, 1, 'h'};
				say(h, sizeof h);
				free(a);
				continue;
			}
		} else if (type == 6) {
			uint32_t hi = in32(), lo = in32();
			b = in_str(&m);
			rc = hi == 0 && pwrite(fd, b, m, lo) == (ssize_t)m ? 0 : -1;
		} else if (type == 4) {
			rc = close(fd);
		} else if (type == 18) {
			b = in_str(&m);
			/* the link breaks before the file gets its name, or after, unanswered */
			if (access("../cut-before", F_OK) == 0)
				_exit(0);
			rc = link(a, b) == 0 ? unlink(a) : -1;
			if (access("../cut-after", F_OK) == 0)
				_exit(0);
			if (access("../hang-after", F_OK) == 0) {
				close(open("../named", O_CREAT | O_WRONLY, 0600));
				for (;;)
					pause();
			}
		} else if (type == 13) {
			if (access("../cut-remove", F_OK) == 0)
				_exit(0);
			rc = unlink(a);
			if (access("../cut-removed", F_OK) == 0) /* and what is on file then */
				_exit(system("cp ../../state/" OFFBOX_STATUS_FILE " ../kept") == 0 ? 0 : 6);
		} else if (type == 17) {
			struct stat fs;
			rc = stat(a, &fs);
			if (rc == 0) {
				const char at[] = {0, 0, 0, 9, 105, 0, 0, 0, (char)id, 0, 0, 0, 0};
				say(at, sizeof at);
				free(a);
				continue;
			}
		}
		(void)len;
		const char st[] = {0, 0, 0, 17, 101, 0, 0, 0, (char)id, 0, 0, 0, rc == 0 ? 0 : errno == ENOENT ? 2 : 4,
				   0, 0, 0, 0, 0, 0, 0, 0};
		say(st, sizeof st);
		if (type == 4 && access("../cut-close", F_OK) == 0)
			_exit(0);
		free(a);
		free(b);
	}
}

/* ---- the rig ---- */

struct env {
	struct loop *l;
	struct saver *saver;
	struct offbox *o;
	struct offbox_opts opts;
	char dir[300], state[340], run[340], bin[340], srv[360], client[360], askpass[4200], keygen[PATH_MAX];
	struct buf records, alerts;
	char *pem, *public, key_err[300];
	int keys;
};

static int64_t clock_now;
static int64_t now(void)
{
	return clock_now;
}

static void on_host(void *arg, char *out, size_t n)
{
	(void)arg;
	snprintf(out, n, "unit.example");
}

static void on_record(void *arg, const char *text)
{
	buf_addf(&((struct env *)arg)->records, "%s\n", text);
}

static void on_alert(void *arg, const char *text, const char *detail)
{
	buf_addf(&((struct env *)arg)->alerts, "%s: %s\n", text, detail);
}

static void server(struct env *e, const char *name, const char *text)
{
	char p[700];
	snprintf(p, sizeof p, "%s/%s", e->bin, name);
	FILE *f = fopen(p, "w");
	REQUIRE(f != NULL);
	fputs(text, f);
	fclose(f);
}

static void open_it(struct env *e)
{
	char err[300] = "";
	e->o = offbox_open(&e->opts, err, sizeof err);
	if (e->o == NULL)
		fprintf(stderr, "%s\n", err);
	REQUIRE(e->o != NULL);
}

static void up(struct env *e)
{
	char exe[4000], cmd[1500];
	setenv("TZ", "UTC", 1);
	tzset();
	clock_now = 1798027200; /* 2026-12-23 12:00 */
	signal(SIGPIPE, SIG_IGN); /* as the service */
	sysproc_min_kb = 0;
	sysproc_max_data = SIZE_MAX; /* (the stand-in server is this program) */
	ssize_t k = readlink("/proc/self/exe", exe, sizeof exe - 1);
	REQUIRE(k > 0);
	exe[k] = '\0';
	snprintf(e->dir, sizeof e->dir, "%s", t_tmpdir());
	snprintf(e->state, sizeof e->state, "%s/state", e->dir);
	snprintf(e->run, sizeof e->run, "%s/offbox", e->dir);
	snprintf(e->bin, sizeof e->bin, "%s/bin", e->dir);
	snprintf(e->srv, sizeof e->srv, "%s/srv", e->bin);
	snprintf(e->client, sizeof e->client, "%s/ssh", e->bin);
	mkdir(e->state, 0700);
	mkdir(e->bin, 0700);
	mkdir(e->srv, 0700);
	snprintf(cmd, sizeof cmd, "cp '%s' '%s'", fixture("fake-ssh"), e->client);
	REQUIRE(system(cmd) == 0);
	server(e, "exe", exe);
	const char *runner = getenv("T_RUNNER"); /* under qemu */
	server(e, "runner", runner != NULL ? runner : "");
	server(e, "hostkey", HOSTKEY);
	server(e, "password", "");
	server(e, "key", "none");
	*strrchr(exe, '/') = '\0';
	snprintf(e->askpass, sizeof e->askpass, "%s/../con-askpass", exe);
	snprintf(cmd, sizeof cmd, "%s/../systems/fake-ssh-keygen", fixture(""));
	REQUIRE(realpath(cmd, e->keygen) != NULL);
	snprintf(cmd, sizeof cmd, "%s/notice.txt", e->state);
	FILE *f = fopen(cmd, "w");
	REQUIRE(f != NULL);
	fputs("a notice\n", f);
	fclose(f);
	e->l = loop_new(NULL);
	e->saver = saver_new(e->l);
	REQUIRE(e->l != NULL && e->saver != NULL);
	e->opts = (struct offbox_opts){.l = e->l, .saver = e->saver, .state = e->state, .run = e->run, .client = e->client,
				       .askpass = e->askpass, .keygen = e->keygen, .host = on_host, .record = on_record,
				       .alert = on_alert, .arg = e, .now = now, .tick_ms = 3600 * 1000L};
	open_it(e);
}

static void close_it(struct env *e)
{
	offbox_stop(e->o);
	saver_drain(e->saver);
	offbox_free(e->o);
	e->o = NULL;
}

static void down(struct env *e)
{
	if (e->o != NULL)
		close_it(e);
	saver_free(e->saver);
	loop_free(e->l);
	buf_free(&e->records);
	buf_free(&e->alerts);
	free(e->pem);
	free(e->public);
	CHECK(waitpid(-1, NULL, WNOHANG) < 0 && errno == ECHILD); /* every client waited for */
}

static void turn(struct env *e)
{
	REQUIRE(loop_once(e->l, 50) >= 0);
}

#define WAIT(e, cond) do { \
	time_t end_ = time(NULL) + 30; \
	while (!(cond) && time(NULL) < end_) \
		turn(e); \
	CHECK(cond); \
} while (0)

/* The changes, as the web makes them: through the saver. */
struct mine {
	struct saver_job job;
	struct env *e;
	const struct offboxcfg *c;
	const char *pw, *pem, *public;
	struct obchange *ch;
	bool over;
	char err[600];
};

static int m_begin(void *arg, char *err, size_t n)
{
	struct mine *m = arg;
	m->ch = m->c != NULL ? offbox_set_begin(m->e->o, m->c, err, n)
	      : m->pw != NULL ? offbox_password_begin(m->e->o, m->pw, strlen(m->pw), err, n)
			      : offbox_key_begin(m->e->o, m->pem, m->public, err, n);
	return m->ch != NULL ? 0 : -1;
}

static int m_write(void *arg, char *err, size_t n)
{
	return offbox_change_write(((struct mine *)arg)->ch, err, n);
}

static void m_done(void *arg, int rc, const char *err)
{
	struct mine *m = arg;
	snprintf(m->err, sizeof m->err, "%s", rc != 0 ? err : "");
	if (m->ch != NULL)
		offbox_change_end(m->ch, rc);
	m->over = true;
}

static const char *change(struct env *e, const struct offboxcfg *c, const char *pw, const char *pem, const char *public)
{
	static struct mine m;
	m = (struct mine){.e = e, .c = c, .pw = pw, .pem = pem, .public = public};
	m.job = (struct saver_job){.begin = m_begin, .write = m_write, .done = m_done, .arg = &m};
	saver_put(e->saver, &m.job);
	WAIT(e, m.over);
	return m.err;
}

static const char *set(struct env *e, const struct offboxcfg *c)
{
	return change(e, c, NULL, NULL, NULL);
}

static const char *password(struct env *e, const char *pw)
{
	return change(e, NULL, pw, NULL, NULL);
}

static void replace(char **s, const char *with)
{
	free(*s);
	*s = strdup(with);
}

static void config(struct offboxcfg *c)
{
	REQUIRE(offboxcfg_default(c) == 0);
	replace(&c->host, "192.0.2.7");
	replace(&c->user, "store");
	replace(&c->host_key, HOSTKEY);
	c->keep = 2;
}

static void send_it(struct env *e, const char *who)
{
	char err[300] = "";
	CHECK_INT(offbox_send(e->o, who, err, sizeof err), 0);
	WAIT(e, !offbox_running(e->o));
}

static const char *view(struct env *e)
{
	static struct buf b;
	char err[900] = "";
	buf_free(&b);
	b = (struct buf){0};
	if (offbox_view(e->o, &b, err, sizeof err) != 0)
		buf_adds(&b, err);
	return buf_str(&b);
}

static int by_name(const void *a, const void *b)
{
	return strcmp(*(char *const *)a, *(char *const *)b);
}

/* A folder's names, sorted, a space after each. */
static const char *files(const char *dir)
{
	static char out[4000];
	char *v[64];
	int n = 0;
	DIR *d = opendir(dir);
	if (!CHECK(d != NULL))
		return "";
	for (struct dirent *x; (x = readdir(d)) != NULL && n < 64;)
		if (x->d_name[0] != '.')
			v[n++] = strdup(x->d_name);
	closedir(d);
	qsort(v, (size_t)n, sizeof *v, by_name);
	out[0] = '\0';
	for (int i = 0; i < n; i++) {
		snprintf(out + strlen(out), sizeof out - strlen(out), "%s ", v[i]);
		free(v[i]);
	}
	return out;
}

static void on_key(void *arg, const char *pem, const char *public, const char *err)
{
	struct env *e = arg;
	e->keys++;
	free(e->pem);
	free(e->public);
	e->pem = pem != NULL ? strdup(pem) : NULL;
	e->public = public != NULL ? strdup(public) : NULL;
	snprintf(e->key_err, sizeof e->key_err, "%s", err != NULL ? err : "");
}

static void clear(struct buf *b)
{
	buf_free(b);
	*b = (struct buf){0};
}

#define FIRST "con-ng-settings-unit-example-20261223-120000.tar.gz"
#define OTHER "con-ng-settings-another-20260101-000000.tar.gz"

/* With the password, then with the unit's own key: the copy arrives whole and private, is a
 * backup that can be read, and only this unit's own older copies go. */
static void send_and_keep(const char *method)
{
	struct env e = {0};
	struct offboxcfg c;
	char p[700], err[300];
	struct stat st;
	up(&e);
	snprintf(p, sizeof p, "%s/units", e.srv);
	mkdir(p, 0700);
	snprintf(p, sizeof p, "%s/units/" OTHER, e.srv);
	close(open(p, O_CREAT | O_WRONLY, 0600));
	config(&c);
	replace(&c.method, method);
	replace(&c.dir, "units");
	CHECK_STR(set(&e, &c), "");
	server(&e, "password", "the server's $ecret");
	CHECK_STR(password(&e, "the server's $ecret"), "");
	send_it(&e, "ann");
	snprintf(p, sizeof p, "%s/units", e.srv);
	CHECK_STR(files(p), OTHER " " FIRST " ");
	snprintf(p, sizeof p, "%s/units/" FIRST, e.srv);
	CHECK(stat(p, &st) == 0 && (st.st_mode & 0777) == 0600);
	char cmd[2000];
	snprintf(cmd, sizeof cmd, "cd '%s' && tar xzOf '%s' --wildcards '*notice.txt' > notice && tar tzf '%s' > list", e.dir, p, p);
	CHECK_INT(system(cmd), 0);
	snprintf(p, sizeof p, "%s/notice", e.dir);
	char *s = slurp(p, NULL);
	CHECK_STR(s != NULL ? s : "", "a notice\n");
	free(s);
	snprintf(p, sizeof p, "%s/list", e.dir);
	s = slurp(p, NULL);
	CHECK(s != NULL && strstr(s, OFFBOX_SECRET_FILE) == NULL && strstr(s, OFFBOX_STATUS_FILE) == NULL &&
	      strstr(s, OFFBOXCFG_FILE) != NULL);
	free(s);
	/* now by key */
	server(&e, "password", "");
	CHECK_STR(password(&e, ""), "");
	CHECK_INT(offbox_make_key(e.o, on_key, &e, err, sizeof err), 0);
	CHECK_INT(offbox_make_key(e.o, on_key, &e, err, sizeof err), -1);
	CHECK_STR(err, OFFBOX_KEY_BUSY);
	WAIT(&e, e.keys == 1);
	CHECK_STR(e.key_err, "");
	REQUIRE(e.pem != NULL);
	CHECK(strncmp(e.public, "ecdsa-sha2-nistp384 ", 20) == 0);
	CHECK_STR(files(e.run), "fake-args fake-env "); /* (the stand-in's own) */
	snprintf(p, sizeof p, "%s/fake-args", e.run);
	unlink(p);
	snprintf(p, sizeof p, "%s/fake-env", e.run);
	unlink(p);
	CHECK_STR(change(&e, NULL, NULL, e.pem, e.public), "");
	server(&e, "key", e.pem);
	for (int i = 0; i < 2; i++) {
		clock_now += 3600;
		send_it(&e, "");
	}
	snprintf(p, sizeof p, "%s/units", e.srv);
	CHECK_STR(files(p), OTHER " con-ng-settings-unit-example-20261223-130000.tar.gz con-ng-settings-unit-example-20261223-140000.tar.gz ");
	const char *v = view(&e);
	CHECK(strstr(v, "\"copies\":2,") != NULL && strstr(v, "\"error\":\"\"") != NULL && strstr(v, "\"password_set\":false") != NULL &&
	      strstr(v, "\"last_ok\":1798034400,") != NULL && strstr(v, "\"public_key\":\"ecdsa-sha2-nistp384 ") != NULL &&
	      strstr(v, "PRIVATE") == NULL);
	CHECK_STR(buf_str(&e.records),
		  "settings backup asked for by ann sent: " FIRST "\n"
		  "scheduled settings backup sent: con-ng-settings-unit-example-20261223-130000.tar.gz\n"
		  "scheduled settings backup sent: con-ng-settings-unit-example-20261223-140000.tar.gz (1 older removed)\n");
	CHECK_STR(buf_str(&e.alerts), "");
	CHECK_STR(files(e.run), "");
	/* the same after a start */
	char *before = strdup(view(&e));
	close_it(&e);
	open_it(&e);
	CHECK_STR(view(&e), before);
	free(before);
	/* the password was not in the client's arguments */
	snprintf(p, sizeof p, "%s/args", e.bin);
	s = slurp(p, NULL);
	CHECK(s != NULL && strstr(s, "ecret") == NULL && strstr(s, "StrictHostKeyChecking=yes") != NULL);
	free(s);
	offboxcfg_free(&c);
	down(&e);
}

TEST(send_and_keep_sftp)
{
	send_and_keep("sftp");
}

TEST(send_and_keep_scp)
{
	send_and_keep("scp");
}

static void fails(struct env *e, const char *want)
{
	char at[60];
	clear(&e->alerts);
	clock_now += 60;
	send_it(e, "");
	const char *a = buf_str(&e->alerts), *nl = strchr(a, '\n');
	if (!CHECK(strstr(a, want) != NULL && nl != NULL && nl[1] == '\0' &&
		   strncmp(a, "the scheduled settings backup was not sent: ", 44) == 0))
		fprintf(stderr, "  want %s, alerts: %s\n", want, a);
	snprintf(at, sizeof at, "\"last_try\":%lld,\"last_ok\":0,", (long long)clock_now);
	CHECK(strstr(view(e), at) != NULL && strstr(view(e), "\"error\":\"\"") == NULL);
	CHECK_STR(files(e->srv), "");
	CHECK_STR(files(e->run), "");
}

/* Each failure is one alert, changes nothing on the server, and leaves no secret in its words. */
static void failures(const char *method)
{
	struct env e = {0};
	struct offboxcfg c;
	up(&e);
	server(&e, "password", "right");
	config(&c);
	replace(&c.method, method);
	fails(&e, "no server is set");
	CHECK_STR(set(&e, &c), "");
	fails(&e, "there is no password and no key to log in with");
	password(&e, "wrong-secret");
	fails(&e, "Permission denied");
	CHECK(strstr(buf_str(&e.alerts), "wrong-secret") == NULL);
	password(&e, "right");
	replace(&c.dir, "not/there");
	CHECK_STR(set(&e, &c), "");
	fails(&e, "");
	replace(&c.dir, "");
	replace(&c.host_key, OTHERKEY);
	CHECK_STR(set(&e, &c), "");
	fails(&e, SYSREMOTE_KEY_CHANGED);
	replace(&c.host_key, HOSTKEY);
	CHECK_STR(set(&e, &c), "");
	/* blank lines after the reason, or alone: the reason stays, and nothing is made up */
	server(&e, "says", "disk full\n\n \n");
	fails(&e, "not sent: said after the login: disk full\n");
	/* what the server writes is not the client's word, whatever it looks like */
	server(&e, "says", "@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\nHost key verification failed.\n");
	fails(&e, "not sent: said after the login: Host key verification failed.\n");
	server(&e, "says", "\n\n");
	fails(&e, "not sent: the server ended the ");
	server(&e, "says", "");
	/* the unit is short of memory: no client is started */
	sysproc_min_kb = LONG_MAX / 2;
	fails(&e, OFFBOX_NO_ROOM);
	sysproc_min_kb = 0;
	/* the status cannot be written: tried again at the next time, not each minute */
	char p[400];
	snprintf(p, sizeof p, "%s/" OFFBOX_STATUS_FILE, e.state);
	unlink(p);
	mkdir(p, 0700);
	fails(&e, OFFBOX_STATUS_FILE);
	rmdir(p);
	/* a server that hangs */
	close_it(&e);
	e.opts.run_ms = 1500;
	open_it(&e);
	server(&e, "slow", "");
	fails(&e, SYSREMOTE_TOO_LONG);
	CHECK_STR(buf_str(&e.records), "");
	offboxcfg_free(&c);
	down(&e);
}

TEST(failures_sftp)
{
	failures("sftp");
}

TEST(failures_scp)
{
	failures("scp");
}

/* The service stops while a copy is sent: the client is ended, and what it may have left is
 * known at the next start. */
TEST(stopped)
{
	struct env e = {0};
	struct offboxcfg c;
	char err[300], p[700];
	up(&e);
	config(&c);
	set(&e, &c);
	server(&e, "password", "pw");
	password(&e, "pw");
	server(&e, "slow", "");
	CHECK_INT(offbox_send(e.o, "", err, sizeof err), 0);
	CHECK_STR(set(&e, &c), OFFBOX_BUSY);
	CHECK_INT(offbox_send(e.o, "", err, sizeof err), -1);
	CHECK_STR(err, OFFBOX_BUSY);
	snprintf(p, sizeof p, "%s/commands", e.bin);
	WAIT(&e, access(p, F_OK) == 0);
	close_it(&e);
	CHECK_STR(files(e.run), "");
	snprintf(p, sizeof p, "%s/" OFFBOX_STATUS_FILE, e.state);
	char *s = slurp(p, NULL);
	CHECK(s != NULL && strstr(s, FIRST ".part") != NULL);
	free(s);
	/* it did leave one: removed with the next copy */
	snprintf(p, sizeof p, "%s/" FIRST ".part", e.srv);
	close(open(p, O_CREAT | O_WRONLY, 0600));
	snprintf(p, sizeof p, "%s/slow", e.bin);
	unlink(p);
	open_it(&e);
	clock_now += 60;
	send_it(&e, "");
	CHECK_STR(files(e.srv), "con-ng-settings-unit-example-20261223-120100.tar.gz ");
	offboxcfg_free(&c);
	/* stopped at once: with the job still the saver's, and a key being made */
	CHECK_INT(offbox_send(e.o, "", err, sizeof err), 0);
	CHECK_INT(offbox_make_key(e.o, on_key, &e, err, sizeof err), 0);
	down(&e);
	CHECK_INT(e.keys, 1);
}

_Static_assert(OFFBOX_KEYGEN_MS + 5000 <= WEBD_DEFER_MS, "the page is told by ssh-keygen's end, not by the call's own");

/* An ssh-keygen that does not end is ended, and said to have been; the next key can be made. */
TEST(keygen_has_a_limit)
{
	struct env e = {0};
	char p[400], err[300] = "";
	up(&e);
	close_it(&e);
	CHECK_INT(e.opts.keygen_ms, 0);
	e.opts.keygen_ms = 1000;
	open_it(&e);
	snprintf(p, sizeof p, "%s/fake-hang", e.run);
	close(open(p, O_CREAT | O_WRONLY, 0600));
	CHECK_INT(offbox_make_key(e.o, on_key, &e, err, sizeof err), 0);
	WAIT(&e, e.keys == 1);
	CHECK_STR(e.key_err, SYSTEMS_KEY_TOO_LONG);
	CHECK(e.pem == NULL && e.public == NULL);
	unlink(p);
	/* it is gone; it may have been ended before it wrote its number */
	snprintf(p, sizeof p, "%s/fake-pid", e.run);
	char *pid = slurp(p, NULL);
	CHECK(pid == NULL || atoi(pid) <= 0 || (kill(atoi(pid), 0) != 0 && errno == ESRCH));
	free(pid);
	unlink(p);
	e.opts.keygen_ms = 0;
	close_it(&e);
	open_it(&e);
	CHECK_INT(offbox_make_key(e.o, on_key, &e, err, sizeof err), 0);
	WAIT(&e, e.keys == 2);
	CHECK_STR(e.key_err, "");
	CHECK(e.pem != NULL);
	down(&e);
}

/* A server that is away for a long time leaves a list of names with an end: the newest. */
TEST(partial_has_an_end)
{
	struct env e = {0};
	struct offboxcfg c;
	struct buf b = {0};
	char p[400];
	up(&e);
	config(&c);
	set(&e, &c);
	password(&e, "x");
	close_it(&e);
	buf_adds(&b, "{\"where\":\"store@192.0.2.7 port 22 \\\"\\\"\",\"partial\":[");
	for (int i = 0; i < 3 * OFFBOX_PARTIAL_MAX; i++)
		buf_addf(&b, "%s\"old-%d\"", i > 0 ? "," : "", i);
	buf_adds(&b, "]}");
	snprintf(p, sizeof p, "%s/" OFFBOX_STATUS_FILE, e.state);
	FILE *f = fopen(p, "w");
	REQUIRE(f != NULL);
	fputs(buf_str(&b), f);
	fclose(f);
	buf_free(&b);
	open_it(&e);
	send_it(&e, ""); /* refused: another password */
	char *s = slurp(p, NULL), *k = s != NULL ? strstr(s, "\"partial\"") : NULL;
	REQUIRE(k != NULL);
	int n = 0;
	for (char *q = strstr(k, "\t\t\""); q != NULL; q = strstr(q + 1, "\t\t\""))
		n++;
	if (n == 0)
		for (char *q = strstr(k, "    \""); q != NULL; q = strstr(q + 1, "    \""))
			n++;
	CHECK_INT(n, OFFBOX_PARTIAL_MAX);
	CHECK(strstr(k, "\"old-200\"") == NULL && strstr(k, "\"old-201\"") != NULL && strstr(k, FIRST ".part\"") != NULL);
	free(s);
	offboxcfg_free(&c);
	down(&e);
}

/* A copy that arrived is one, even if the older ones cannot be removed: they are tried again. */
TEST(prune_fails)
{
	struct env e = {0};
	struct offboxcfg c;
	up(&e);
	server(&e, "password", "pw");
	server(&e, "deny", "rm -f");
	config(&c);
	replace(&c.method, "scp");
	c.keep = 1;
	set(&e, &c);
	password(&e, "pw");
	for (int i = 0; i < 2; i++) {
		clock_now += 3600;
		send_it(&e, "");
	}
	CHECK_STR(buf_str(&e.alerts), "the scheduled settings backup was sent, but older copies could not be removed: said after the login: denied\n");
	server(&e, "deny", "");
	clock_now += 3600;
	send_it(&e, "");
	CHECK_STR(files(e.srv), "con-ng-settings-unit-example-20261223-150000.tar.gz ");
	offboxcfg_free(&c);
	down(&e);
}

static int send_at(struct env *e, int hour, const char *cut)
{
	char p[400];
	if (cut != NULL)
		server(e, cut, "");
	clock_now = 1798027200 + (hour - 12) * 3600;
	clear(&e->alerts);
	send_it(e, "");
	if (cut != NULL) {
		snprintf(p, sizeof p, "%s/%s", e->bin, cut);
		unlink(p);
	}
	return e->alerts.len == 0 ? 0 : -1;
}

#define AT(h) "con-ng-settings-unit-example-20261223-" h "0000.tar.gz"

/* The link breaks at the renaming. Had the copy got its name, it is counted with the next one, and goes
 * in its time; had it not, its rest goes. A copy that had the name before (the clock was set back) is
 * not taken for it. */
static void link_breaks(int kind)
{
	struct offboxcfg c;
	char p[500];
	struct env e = {0};
	up(&e);
	server(&e, "password", "pw");
	config(&c); /* two are kept */
	set(&e, &c);
	password(&e, "pw");
	if (kind == 0) { /* after */
		CHECK_INT(send_at(&e, 12, NULL), 0);
		CHECK_INT(send_at(&e, 13, "cut-after"), -1);
		CHECK_STR(files(e.srv), AT("12") " " AT("13") " ");
		CHECK(strstr(view(&e), "\"copies\":1,") != NULL);
		close_it(&e); /* a restart, and the server away for a while: it is still known */
		open_it(&e);
		server(&e, "says", "away");
		CHECK_INT(send_at(&e, 14, NULL), -1);
		server(&e, "says", "");
		CHECK_INT(send_at(&e, 15, NULL), 0);
		CHECK_STR(files(e.srv), AT("13") " " AT("15") " ");
		CHECK(strstr(view(&e), "\"copies\":2,") != NULL);
		CHECK_INT(send_at(&e, 16, NULL), 0);
		CHECK_STR(files(e.srv), AT("15") " " AT("16") " ");
		snprintf(p, sizeof p, "%s/" OFFBOX_STATUS_FILE, e.state);
		char *s = slurp(p, NULL);
		CHECK(s != NULL && strstr(s, "named") == NULL);
		free(s);
	} else if (kind == 1) { /* before */
		CHECK_INT(send_at(&e, 13, "cut-before"), -1);
		CHECK_STR(files(e.srv), AT("13") ".part ");
		CHECK_INT(send_at(&e, 14, NULL), 0);
		CHECK_STR(files(e.srv), AT("14") " ");
		CHECK(strstr(view(&e), "\"copies\":1,") != NULL);
	} else { /* a copy of that name, not counted */
		server(&e, "srv/" AT("13"), "a good one");
		CHECK_INT(send_at(&e, 13, "cut-before"), -1);
		for (int h = 14; h < 18; h++)
			CHECK_INT(send_at(&e, h, NULL), 0);
		CHECK_STR(files(e.srv), AT("13") " " AT("16") " " AT("17") " ");
		/* the name of one that is counted: the server says no, and nothing is lost */
		CHECK_INT(send_at(&e, 17, NULL), -1);
		CHECK_INT(send_at(&e, 18, NULL), 0);
		CHECK_STR(files(e.srv), AT("13") " " AT("17") " " AT("18") " ");
	}
	offboxcfg_free(&c);
	down(&e);
}

TEST(link_breaks_after_the_name)
{
	link_breaks(0);
}

TEST(link_breaks_before_the_name)
{
	link_breaks(1);
}

TEST(link_breaks_and_the_name_is_taken)
{
	link_breaks(2);
}

/* The password is for the server it was entered for: another server, by the page or by a
 * restored setting, does not get it; a host key accepted by an administrator keeps it. */
/* The service ends at the renaming (or the power goes): what is on file then is enough. */
TEST(stopped_at_the_name)
{
	struct offboxcfg c;
	char p[500], err[300];
	struct env e = {0};
	up(&e);
	server(&e, "password", "pw");
	config(&c); /* two are kept */
	set(&e, &c);
	password(&e, "pw");
	CHECK_INT(send_at(&e, 12, NULL), 0);
	server(&e, "hang-after", "");
	clock_now += 3600;
	CHECK_INT(offbox_send(e.o, "", err, sizeof err), 0);
	snprintf(p, sizeof p, "%s/named", e.bin);
	WAIT(&e, access(p, F_OK) == 0);
	close_it(&e);
	CHECK_STR(files(e.srv), AT("12") " " AT("13") " ");
	snprintf(p, sizeof p, "%s/hang-after", e.bin);
	unlink(p);
	open_it(&e);
	CHECK_INT(send_at(&e, 14, NULL), 0);
	CHECK_STR(files(e.srv), AT("13") " " AT("14") " ");
	CHECK(strstr(view(&e), "\"copies\":2,") != NULL);
	offboxcfg_free(&c);
	down(&e);
}

/* The service ends while the note of the renaming is being written: nothing is asked for any more. */
TEST(stopped_at_the_note)
{
	struct offboxcfg c;
	char p[500], err[300];
	struct env e = {0};
	up(&e);
	server(&e, "password", "pw");
	config(&c);
	set(&e, &c);
	password(&e, "pw");
	clock_now = 1798027200 + 3600;
	CHECK_INT(offbox_send(e.o, "", err, sizeof err), 0);
	snprintf(p, sizeof p, "%s/commands", e.bin);
	WAIT(&e, access(p, F_OK) == 0);
	saver_lock(e.saver); /* the flash is busy */
	WAIT(&e, saver_busy(e.saver) > 0);
	offbox_stop(e.o);
	saver_unlock(e.saver, false);
	close_it(&e);
	CHECK_STR(files(e.srv), AT("13") ".part ");
	open_it(&e);
	CHECK_INT(send_at(&e, 14, NULL), 0);
	CHECK_STR(files(e.srv), AT("14") " ");
	CHECK(strstr(view(&e), "\"copies\":1,") != NULL);
	offboxcfg_free(&c);
	down(&e);
}

/* The link breaks while that note is being written: the same. */
TEST(link_breaks_at_the_note)
{
	struct offboxcfg c;
	char p[500], err[300];
	struct env e = {0};
	up(&e);
	server(&e, "password", "pw");
	config(&c);
	set(&e, &c);
	password(&e, "pw");
	server(&e, "cut-close", "");
	CHECK_INT(offbox_send(e.o, "", err, sizeof err), 0);
	snprintf(p, sizeof p, "%s/commands", e.bin);
	WAIT(&e, access(p, F_OK) == 0);
	saver_lock(e.saver);
	WAIT(&e, saver_busy(e.saver) > 0);
	for (int i = 0; i < 20; i++) { /* the client's end is seen */
		turn(&e);
		usleep(10000);
	}
	CHECK(offbox_running(e.o));
	saver_unlock(e.saver, false);
	WAIT(&e, !offbox_running(e.o));
	CHECK(strstr(buf_str(&e.alerts), "was not sent: the file could not be given its name on the server: the server ended") != NULL);
	snprintf(p, sizeof p, "%s/cut-close", e.bin);
	unlink(p);
	CHECK_INT(send_at(&e, 14, NULL), 0);
	CHECK_STR(files(e.srv), AT("14") " ");
	offboxcfg_free(&c);
	down(&e);
}

/* The power goes once a rest is removed, before that is on file: its copy, which never got its name, is
 * not counted, and no older one goes for it. */
TEST(power_at_the_removal)
{
	struct offboxcfg c;
	char cmd[900];
	struct env e = {0};
	up(&e);
	server(&e, "password", "pw");
	config(&c);
	c.keep = 3;
	set(&e, &c);
	password(&e, "pw");
	CHECK_INT(send_at(&e, 12, NULL), 0);
	CHECK_INT(send_at(&e, 13, NULL), 0);
	CHECK_INT(send_at(&e, 14, "cut-before"), -1);
	CHECK_INT(send_at(&e, 15, "cut-removed"), -1);
	CHECK_STR(files(e.srv), AT("12") " " AT("13") " " AT("15") " ");
	close_it(&e);
	snprintf(cmd, sizeof cmd, "cp '%s/kept' '%s/" OFFBOX_STATUS_FILE "'", e.bin, e.state);
	REQUIRE(system(cmd) == 0);
	open_it(&e);
	CHECK_INT(send_at(&e, 16, NULL), 0);
	CHECK_STR(files(e.srv), AT("13") " " AT("15") " " AT("16") " ");
	CHECK(strstr(view(&e), "\"copies\":3,") != NULL);
	offboxcfg_free(&c);
	down(&e);
}

/* A link that breaks at the first removal says nothing about the others, not asked for yet. */
TEST(link_breaks_at_the_removal)
{
	struct offboxcfg c;
	struct env e = {0};
	up(&e);
	server(&e, "password", "pw");
	config(&c); /* two are kept */
	set(&e, &c);
	password(&e, "pw");
	CHECK_INT(send_at(&e, 13, "cut-after"), -1);
	CHECK_INT(send_at(&e, 14, "cut-after"), -1);
	CHECK_INT(send_at(&e, 15, "cut-remove"), -1);
	CHECK_STR(files(e.srv), AT("13") " " AT("14") " " AT("15") " ");
	CHECK_INT(send_at(&e, 16, NULL), 0);
	CHECK_STR(files(e.srv), AT("15") " " AT("16") " ");
	CHECK(strstr(view(&e), "\"copies\":2,") != NULL);
	offboxcfg_free(&c);
	down(&e);
}

/* SCP cannot tell whether a copy got its name: that waits for the next one by SFTP. */
static void then_scp(const char *cut, const char *left)
{
	struct offboxcfg c;
	char want[300];
	struct env e = {0};
	up(&e);
	server(&e, "password", "pw");
	config(&c); /* two are kept */
	set(&e, &c);
	password(&e, "pw");
	CHECK_INT(send_at(&e, 13, cut), -1);
	replace(&c.method, "scp");
	set(&e, &c);
	for (int h = 14; h < 17; h++)
		CHECK_INT(send_at(&e, h, NULL), 0);
	snprintf(want, sizeof want, "%s " AT("15") " " AT("16") " ", left);
	CHECK_STR(files(e.srv), want);
	CHECK(strstr(view(&e), "\"copies\":2,") != NULL);
	replace(&c.method, "sftp");
	set(&e, &c);
	CHECK_INT(send_at(&e, 17, NULL), 0);
	CHECK_STR(files(e.srv), AT("16") " " AT("17") " ");
	CHECK(strstr(view(&e), "\"copies\":2,") != NULL);
	offboxcfg_free(&c);
	down(&e);
}

TEST(link_breaks_then_scp)
{
	then_scp("cut-after", AT("13"));
}

TEST(link_breaks_before_then_scp)
{
	then_scp("cut-before", AT("13") ".part");
}

TEST(password_is_bound)
{
	struct env e = {0};
	struct offboxcfg c;
	struct buf b = {0};
	struct stat st;
	char p[400], secret[400];
	up(&e);
	config(&c);
#define HAS() (strstr(view(&e), "\"password_set\":true") != NULL)
	CHECK_STR(password(&e, "pw"), "set the server first: the password is kept for it alone");
	set(&e, &c);
	CHECK_STR(password(&e, "p\nw"), "the password: at most 1024 bytes, without a line break");
	CHECK_STR(password(&e, "pw"), "");
	replace(&c.host_key, OTHERKEY);
	c.keep = 5;
	CHECK_STR(set(&e, &c), "");
	CHECK(HAS());
	close_it(&e); /* as a restore would: the file alone */
	replace(&c.host_key, HOSTKEY);
	offboxcfg_file(&b, &c);
	snprintf(p, sizeof p, "%s/" OFFBOXCFG_FILE, e.state);
	FILE *f = fopen(p, "w");
	REQUIRE(f != NULL);
	fputs(buf_str(&b), f);
	fclose(f);
	buf_free(&b);
	open_it(&e);
	CHECK(!HAS());
	password(&e, "pw");
	CHECK(HAS());
	replace(&c.host, "192.0.2.1");
	CHECK_STR(set(&e, &c), "");
	CHECK(!HAS());
	snprintf(secret, sizeof secret, "%s/" OFFBOX_SECRET_FILE, e.state);
	char *s = slurp(secret, NULL);
	CHECK(s != NULL && strstr(s, "pw") == NULL);
	free(s);
	CHECK(stat(secret, &st) == 0 && (st.st_mode & 0777) == 0600);
	/* a setting that cannot be read is said, stops nothing else, and is replaced */
	close_it(&e);
	f = fopen(p, "w");
	REQUIRE(f != NULL);
	fputs("{]", f);
	fclose(f);
	open_it(&e);
	CHECK(strncmp(view(&e), "the off-box backup's setting: ", 30) == 0);
	CHECK(!offbox_due(e.o));
	CHECK_STR(set(&e, &c), "");
	CHECK(view(&e)[0] == '{');
	offboxcfg_free(&c);
	down(&e);
}

TEST(due_once)
{
	struct env e = {0};
	struct offboxcfg c;
	up(&e);
	config(&c);
	replace(&c.schedule, "daily");
	replace(&c.at, "11:00"); /* an hour ago */
	set(&e, &c);
	CHECK(!offbox_due(e.o)); /* a time before it was set */
	clock_now += 23 * 3600;
	CHECK(offbox_due(e.o));
	send_it(&e, ""); /* fails: no password */
	CHECK(!offbox_due(e.o));
	clock_now += 24 * 3600 + 2;
	send_it(&e, "");
	clock_now -= 5; /* the clock is set right by a little */
	CHECK(!offbox_due(e.o));
	clock_now += 50 * 3600;
	CHECK(offbox_due(e.o)); /* a missed time is made up */
	clock_now = 1000;
	CHECK(!offbox_due(e.o));
	offboxcfg_free(&c);
	down(&e);
}

/* The schedule's own look: a copy with too little memory waits, and is then given up, once. */
TEST(scheduled)
{
	struct env e = {0};
	struct offboxcfg c;
	up(&e);
	close_it(&e);
	e.opts.tick_ms = 20;
	open_it(&e);
	server(&e, "password", "pw");
	config(&c);
	replace(&c.schedule, "daily");
	replace(&c.at, "11:00");
	set(&e, &c);
	password(&e, "pw");
	sysproc_min_kb = LONG_MAX / 2;
	clock_now += 23 * 3600;
	for (int i = 0; i < 3; i++)
		turn(&e);
	CHECK_STR(buf_str(&e.alerts), "");
	CHECK(!offbox_running(e.o));
	WAIT(&e, e.alerts.len > 0 && !offbox_running(e.o));
	CHECK_STR(buf_str(&e.alerts), "the scheduled settings backup was not sent: " OFFBOX_NO_ROOM "\n");
	sysproc_min_kb = 0;
	clock_now += 24 * 3600;
	WAIT(&e, e.records.len > 0);
	for (int i = 0; i < 10; i++)
		turn(&e);
	CHECK_STR(files(e.srv), "con-ng-settings-unit-example-20261225-110000.tar.gz ");
	CHECK_STR(buf_str(&e.records), "scheduled settings backup sent: con-ng-settings-unit-example-20261225-110000.tar.gz\n");
	offboxcfg_free(&c);
	down(&e);
}

static void never(void *arg, const char *line, const char *err)
{
	(void)arg, (void)line, (void)err;
	CHECK(false);
}

TEST(no_option_as_host)
{
	struct env e = {0};
	char err[600] = "";
	up(&e);
	CHECK(offbox_fetch(e.o, "-oProxyCommand=x", 22, never, NULL, err, sizeof err) == NULL);
	CHECK(err[0] != '\0');
	down(&e);
}

/* The real client and a real server, for tests/opengear/test_offbox_ssh.sh, which says where in
 * OFFBOX_REAL: CLIENT PORT USER FOLDER HOST-KEY-FILE AUTHORIZED-KEYS-FILE, a line each. */
TEST(real_server)
{
	const char *f = getenv("OFFBOX_REAL");
	char *s = f != NULL ? slurp(f, NULL) : NULL, *v[7], *save = NULL, err[600] = "", p[700], *key, *other;
	struct env e = {0};
	struct offboxcfg c;
	if (s == NULL)
		t_skip("no OFFBOX_REAL: tests/opengear/test_offbox_ssh.sh runs it");
	for (int i = 0; i < 7; i++)
		REQUIRE((v[i] = strtok_r(i == 0 ? s : NULL, "\n", &save)) != NULL);
	REQUIRE((key = slurp(v[4], NULL)) != NULL && (other = slurp(v[6], NULL)) != NULL);
	up(&e);
	close_it(&e);
	e.opts.client = v[0];
	e.opts.keygen = "/usr/bin/ssh-keygen";
	open_it(&e);
	CHECK_INT(offbox_make_key(e.o, on_key, &e, err, sizeof err), 0);
	WAIT(&e, e.keys == 1);
	CHECK_STR(e.key_err, "");
	REQUIRE(e.pem != NULL);
	CHECK_STR(change(&e, NULL, NULL, e.pem, e.public), "");
	FILE *a = fopen(v[5], "w");
	REQUIRE(a != NULL);
	fprintf(a, "%s\n", e.public);
	fclose(a);
	config(&c);
	replace(&c.host, "127.0.0.1");
	replace(&c.user, v[2]);
	replace(&c.dir, v[3]);
	c.port = atoi(v[1]);
	key[strcspn(key, "\n")] = '\0'; /* "TYPE BASE64 comment" */
	*strrchr(key, ' ') = '\0';
	other[strcspn(other, "\n")] = '\0';
	*strrchr(other, ' ') = '\0';
	replace(&c.host_key, key);
	clock_now = time(NULL);
	for (int m = 0; m < 2; m++) {
		replace(&c.method, m == 0 ? "sftp" : "scp");
		CHECK_STR(set(&e, &c), "");
		for (int i = 0; i < 3; i++) {
			clock_now += 60;
			send_it(&e, "ann");
		}
		CHECK_STR(buf_str(&e.alerts), "");
		CHECK(strstr(view(&e), "\"copies\":2,") != NULL);
		int n = 0;
		for (const char *q = files(v[3]); (q = strstr(q, ".tar.gz ")) != NULL; q++)
			n++;
		CHECK_INT(n, 2);
		CHECK(strstr(files(v[3]), ".part") == NULL);
	}
	/* a big copy, in many pieces */
	snprintf(p, sizeof p, "head -c 700000 /dev/urandom | base64 >'%s/notice.txt'", e.state);
	CHECK_INT(system(p), 0);
	for (int m = 0; m < 2; m++) {
		replace(&c.method, m == 0 ? "sftp" : "scp");
		CHECK_STR(set(&e, &c), "");
		clock_now += 60;
		send_it(&e, "ann");
		CHECK_STR(buf_str(&e.alerts), "");
		snprintf(p, sizeof p, "cd '%s' && tar xzOf \"$(ls | tail -1)\" --wildcards '*notice.txt' | cmp - '%s/notice.txt'", v[3], e.state);
		CHECK_INT(system(p), 0);
	}
	/* another key of the same type is accepted: the server's is refused, with the reason */
	replace(&c.host_key, other);
	for (int m = 0; m < 2; m++) {
		replace(&c.method, m == 0 ? "sftp" : "scp");
		CHECK_STR(set(&e, &c), "");
		clock_now += 60;
		clear(&e.alerts);
		send_it(&e, "ann");
		if (!CHECK(strstr(buf_str(&e.alerts), "was not sent: " SYSREMOTE_KEY_CHANGED) != NULL))
			fprintf(stderr, "another host key: %s", buf_str(&e.alerts));
	}
	/* a key of another type is accepted */
	replace(&c.host_key, HOSTKEY);
	for (int m = 0; m < 2; m++) {
		replace(&c.method, m == 0 ? "sftp" : "scp");
		CHECK_STR(set(&e, &c), "");
		clock_now += 60;
		clear(&e.alerts);
		send_it(&e, "ann");
		if (!CHECK(strstr(buf_str(&e.alerts), "was not sent: " SYSREMOTE_KEY_CHANGED " (its type too: it now offers ecdsa-sha2-nistp384)") != NULL))
			fprintf(stderr, "a host key of another type: %s", buf_str(&e.alerts));
	}
	/* the right key, and a server whose command writes what the client would say of a changed one
	 * (OpenSSH's server drops what a subsystem's command writes there) */
	replace(&c.host_key, key);
	a = fopen(v[5], "w");
	REQUIRE(a != NULL);
	fprintf(a, "command=\"echo '@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @' >&2; echo 'Host key verification failed.' >&2; exit 1\" %s\n", e.public);
	fclose(a);
	for (int m = 0; m < 2; m++) {
		replace(&c.method, m == 0 ? "sftp" : "scp");
		CHECK_STR(set(&e, &c), "");
		clock_now += 60;
		clear(&e.alerts);
		send_it(&e, "ann");
		if (!CHECK(strstr(buf_str(&e.alerts), m == 0 ? "was not sent: the server ended the SFTP session" : "was not sent: said after the login: ") != NULL))
			fprintf(stderr, "forged by the server: %s", buf_str(&e.alerts));
	}
	clear(&e.alerts);
	c.port = 1;
	CHECK_STR(set(&e, &c), "");
	clock_now += 60;
	send_it(&e, "ann");
	CHECK(strstr(buf_str(&e.alerts), "refused") != NULL);
	fprintf(stderr, "nobody there: %s", buf_str(&e.alerts));
	offboxcfg_free(&c);
	free(key);
	free(other);
	free(s);
	down(&e);
}

/* ---- encrypted with the unit's master key (sealing.h; test_sealing.c) ---- */

static void key_unit(struct env *e, int b, const char *form)
{
	char p[700], k[40];
	snprintf(p, sizeof p, "%s/unit", e->dir);
	mkdir(p, 0755);
	setenv("CON_NG_RUN", p, 1);
	snprintf(p, sizeof p, "%s/unit/key", e->dir);
	mkdir(p, 0755);
	memset(k, b, sizeof k);
	k[0] = 0;
	k[1] = 1;
	put(path_in(p, "settings"), k, sizeof k, 0600);
	put(path_in(p, "form"), form, strlen(form), 0600);
}

/* The unit's other image, with the same settings and key, sends as before and nothing is entered;
 * another unit with a copy of them has nothing to send with, says so, and asks nobody. */
TEST(encrypted)
{
	struct env e = {0};
	struct offboxcfg c;
	char p[700], q[700];
	if (getenv("CON_KEY") == NULL) {
		t_skip("no con-key to start");
		return;
	}
	up(&e);
	key_unit(&e, 1, "sealed\n\n");
	config(&c);
	CHECK_STR(set(&e, &c), "");
	server(&e, "password", "the server's $ecret");
	CHECK_STR(password(&e, "the server's $ecret"), "");
	snprintf(p, sizeof p, "%s/" OFFBOX_SEALED_FILE, e.state);
	snprintf(q, sizeof q, "%s/" OFFBOX_SECRET_FILE, e.state);
	char *s = slurp(p, NULL);
	CHECK(s != NULL && strstr(s, "con-ng:1:") != NULL && strstr(s, "ecret") == NULL);
	free(s);
	CHECK(access(q, F_OK) != 0);
	close_it(&e);
	open_it(&e);
	send_it(&e, "ann");
	CHECK_STR(files(e.srv), FIRST " ");
	CHECK(strstr(view(&e), "\"password_set\":true") != NULL && strstr(view(&e), "login_lost\":\"\"") != NULL);
	close_it(&e);
	key_unit(&e, 2, "clear\nno\n");
	snprintf(q, sizeof q, "%s/fake-args", e.run);
	unlink(q);
	clock_now += 60;
	open_it(&e);
	CHECK(strstr(view(&e), "\"password_set\":false") != NULL && strstr(view(&e), "\"login_lost\":\"it was encrypted by another unit") != NULL);
	send_it(&e, "ann");
	CHECK(strstr(view(&e), "the saved login cannot be read (it was encrypted by another unit") != NULL);
	CHECK(access(q, F_OK) != 0); /* no client was started */
	CHECK_STR(files(e.srv), FIRST " ");
	/* another change keeps it; the password entered takes its place */
	c.keep = 3;
	CHECK_STR(set(&e, &c), "");
	CHECK(strstr(view(&e), "it was encrypted by another unit") != NULL);
	CHECK_STR(password(&e, "the server's $ecret"), "");
	CHECK(strstr(view(&e), "\"password_set\":true") != NULL && strstr(view(&e), "login_lost\":\"\"") != NULL);
	CHECK(access(p, F_OK) != 0);
	send_it(&e, "ann");
	CHECK_STR(files(e.srv), FIRST " con-ng-settings-unit-example-20261223-120100.tar.gz ");
	offboxcfg_free(&c);
	down(&e);
}
