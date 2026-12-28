/* SPDX-License-Identifier: GPL-2.0-only */
/* fwhelper: see fwhelper.h. */
#include "fwhelper.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "gojson.h"
#include "http.h"
#include "safefile.h"
#include "sha256.h"
#include "sysproc.h"
#include "unixsock.h"

const struct fwhelper fwhelper_unit = {
	.run = FW_RUN,
	.flash = "/usr/sbin/con-flash",
	.power = "/usr/sbin/con-power",
	.keyform = "/usr/lib/con-ng/key-form",
	.sys_mtd = "/sys/class/mtd",
	.dev = "/dev",
	.self = "/usr/sbin/con-consoled",
	.state_dir = "/var/lib/con-ng/console",
	.oom = "/proc/self/oom_score_adj",
	.connect_ms = 15000,
	.lock_ms = 25000,
	.idle_ms = 60000,
	.floor_ms = 60000,
	.go_ms = 20000,
	.keep_ms = 900000,
	.rate = 16384,
};

#define PIECE 16384
#define TELL (256 * 1024)
#define OUT_MAX 8192

/* The names in FW_DIR, root's folder. */
#define RAM_NEW "image.new"
#define RAM_IMAGE "image.bin"
#define RAM_SUM "image.sha256"
#define FAILED "failed"
#define STEP "step" /* "WORD SHA256" (FW_STATE's step and step_sha) */
#define OUT "out"
#define DRIVE_NEW "upload.bin" /* in the drive's folder, root's alone */

struct ask {
	const struct fwhelper *h;
	int sock;   /* the service */
	int body;   /* the browser's connection (send), or -1 */
	int dir;    /* FW_DIR */
	char line[FW_LINE_MAX];
	char early[HTTP_HEADER_MAX];
	size_t nearly;
	char user[65], addr[65], sha[65];
	unsigned long long size;
	bool frames;  /* body is con-uplink's connection */
	unsigned char head[3];
	size_t nhead, left; /* of the frame being read */
	bool done;    /* its frame that ends the image has come */
	bool dropped; /* the image that was ready in RAM had to go for this one */
};

static int64_t now_ms(void)
{
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static void nap(long ms)
{
	struct timespec t = {ms / 1000, ms % 1000 * 1000000};
	nanosleep(&t, NULL);
}

static int why(char *err, size_t errlen, const char *what)
{
	snprintf(err, errlen, "%s: %s", what, safefile_errstr(errno));
	return -1;
}

int fw_valid_sha(const char *s)
{
	return strlen(s) == 64 && strspn(s, "0123456789abcdef") == 64;
}

#define NOTHING "nothing was changed"
#define DROPPED "the image that was ready in RAM was dropped; the flash was not changed"

/* A line to the service; whether it was taken (it may be gone). One that ends with NOTHING says
 * DROPPED instead when that is so. */
__attribute__((format(printf, 2, 3)))
static bool tell(const struct ask *a, const char *fmt, ...)
{
	char l[1200];
	va_list ap;
	va_start(ap, fmt);
	int n = vsnprintf(l, sizeof l - 1, fmt, ap);
	va_end(ap);
	if (n < 0)
		return false;
	if ((size_t)n > sizeof l - 2)
		n = sizeof l - 2;
	if (a->dropped && (size_t)n >= strlen(NOTHING) && strcmp(l + n - strlen(NOTHING), NOTHING) == 0) {
		n -= (int)strlen(NOTHING);
		n += snprintf(l + n, sizeof l - 1 - (size_t)n, "%s", DROPPED);
		if ((size_t)n > sizeof l - 2)
			n = sizeof l - 2;
	}
	for (int i = 0; i < n; i++)
		if ((unsigned char)l[i] < ' ')
			l[i] = ' ';
	l[n++] = '\n';
	return send(a->sock, l, (size_t)n, MSG_NOSIGNAL) == n;
}

static void put_file(const struct ask *a, const char *name, const char *text, size_t n, mode_t mode)
{
	char tmp[40];
	snprintf(tmp, sizeof tmp, "%s.tmp", name);
	unlinkat(a->dir, tmp, 0);
	int fd = openat(a->dir, tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode);
	if (fd < 0)
		return;
	bool ok = fchmod(fd, mode) == 0 && write(fd, text, n) == (ssize_t)n;
	close(fd);
	if (!ok || renameat(a->dir, tmp, a->dir, name) != 0)
		unlinkat(a->dir, tmp, 0);
}

static void get_at(int dir, const char *name, char *out, size_t size);

/* What FW_DIR/name holds, at most size - 1 bytes, its last ones; "" if it cannot be read. */
static void get_file(const struct ask *a, const char *name, char *out, size_t size)
{
	get_at(a->dir, name, out, size);
}

static void get_at(int dir, const char *name, char *out, size_t size)
{
	out[0] = '\0';
	int fd = openat(dir, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0)
		return;
	struct stat st;
	if (fstat(fd, &st) == 0 && st.st_size > (off_t)size - 1)
		lseek(fd, st.st_size - ((off_t)size - 1), SEEK_SET);
	ssize_t n = read(fd, out, size - 1);
	out[n > 0 ? n : 0] = '\0';
	close(fd);
}

static bool there(const struct ask *a, const char *name)
{
	struct stat st;
	return fstatat(a->dir, name, &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISREG(st.st_mode);
}

static bool unsure(const struct ask *a)
{
	struct stat st;
	return fstatat(a->dir, "../flash-unsure", &st, AT_SYMLINK_NOFOLLOW) == 0;
}

static void score(const struct fwhelper *h, const char *s)
{
	int fd = h->oom != NULL ? open(h->oom, O_WRONLY | O_CLOEXEC) : -1;
	if (fd >= 0) {
		(void)!write(fd, s, strlen(s));
		close(fd);
	}
}

/* ---- con-flash ---- */

/* A program run to its end in the folder in (a descriptor), what it says in FW_DIR/OUT. Its
 * exit status, or -1. Nothing of a session or of the service reaches it: a session of its own. */
static int run(const struct ask *a, int in, const char *const argv[])
{
	unlinkat(a->dir, OUT, 0);
	int out = openat(a->dir, OUT, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC | O_APPEND, 0600);
	if (out < 0)
		return -1;
	char user[80], from[120];
	snprintf(user, sizeof user, "DOAS_USER=%s", a->user); /* con-flash's record names who asked */
	snprintf(from, sizeof from, "SSH_CLIENT=%s", a->addr);
	extern char **environ;
	pid_t pid = fork();
	if (pid == 0) {
		sigset_t none;
		sigemptyset(&none);
		sigprocmask(SIG_SETMASK, &none, NULL);
		signal(SIGPIPE, SIG_DFL);
		signal(SIGHUP, SIG_DFL); /* the services con-flash starts again would ignore it too */
		setsid();
		int nul = open("/dev/null", O_RDONLY);
		if (fchdir(in) != 0 || dup2(nul, 0) < 0 || dup2(out, 1) < 0 || dup2(out, 2) < 0)
			_exit(127);
		if (a->user[0] != '\0') {
			putenv(user);
			putenv(from);
		}
		execv(argv[0], (char *const *)(uintptr_t)argv);
		_exit(127);
	}
	close(out);
	int st;
	if (pid < 0)
		return -1;
	while (waitpid(pid, &st, 0) < 0)
		if (errno != EINTR)
			return -1;
	return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

/* Why con-flash refused or failed: its last REASONS lines of the kind "con-flash: ...", whole
 * ones, as many as fit, without the file's name: what failed comes before what follows of it. */
#define REASONS 5
static void reason(const struct ask *a, char *out, size_t size)
{
	static const char *const files[] = {DRIVE_NEW ": ", RAM_NEW ": ", RAM_IMAGE ": "};
	char text[OUT_MAX];
	const char *said[REASONS] = {0};
	get_file(a, OUT, text, sizeof text);
	for (char *save = NULL, *l = strtok_r(text, "\n", &save); l != NULL; l = strtok_r(NULL, "\n", &save)) {
		if (strncmp(l, "con-flash: ", 11) != 0)
			continue;
		l += 11;
		for (size_t i = 0; i < sizeof files / sizeof files[0]; i++)
			if (strncmp(l, files[i], strlen(files[i])) == 0)
				l += strlen(files[i]);
		memmove(said, said + 1, sizeof said - sizeof said[0]);
		said[REASONS - 1] = l;
	}
	int from = REASONS;
	for (size_t n = 0; from > 0 && said[from - 1] != NULL; from--) {
		n += strlen(said[from - 1]) + 2;
		if (n > size && from < REASONS)
			break;
	}
	out[0] = '\0';
	for (size_t n = 0; from < REASONS && n < size; from++, n = strlen(out))
		snprintf(out + n, size - n, "%s%s", n > 0 ? "; " : "", said[from]);
	if (out[0] == '\0')
		snprintf(out, size, "con-flash ended without a word (too little memory?)");
	for (char *c = out; *c != '\0'; c++)
		if ((unsigned char)*c < ' ')
			*c = ' '; /* a line of FW_STATE's, and of the record */
}

/* The value of name in con-flash state's lines, "" if it has none. */
static const char *value(const char *text, const char *name, char *out, size_t size)
{
	size_t n = strlen(name);
	out[0] = '\0';
	for (const char *l = text; *l != '\0'; l += strcspn(l, "\n"), l += *l == '\n')
		if (strncmp(l, name, n) == 0 && l[n] == '=')
			snprintf(out, size, "%.*s", (int)strcspn(l + n + 1, "\n"), l + n + 1);
	return out;
}

/* The drive's images; -1: it is not in use. */
static int images(const char *text)
{
	char v[4096], path[4200];
	if (value(text, "dir", v, sizeof v)[0] != '/')
		return -1;
	snprintf(path, sizeof path, "%s/images", v);
	return open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
}

static void named_sum(int dir, const char *name, char sum[65])
{
	char v[80];
	get_at(dir, name, v, sizeof v);
	snprintf(sum, 65, "%.64s", v);
	if (!fw_valid_sha(sum))
		sum[0] = '\0';
}

/* con-flash state, into text; and FW_STATE written from it. */
static bool look(const struct ask *a, char *text, size_t size)
{
	bool ram = there(a, RAM_IMAGE);
	const char *argv[] = {a->h->flash, "state", ram ? RAM_IMAGE : NULL, NULL};
	int rc = run(a, a->dir, argv);
	get_file(a, OUT, text, size);
	if (rc != 0)
		return false;
	struct buf b = {0};
	char v[620];
	for (const char *l = text; *l != '\0'; l += strcspn(l, "\n"), l += *l == '\n')
		if (strncmp(l, "dir=", 4) != 0 && strncmp(l, "file=", 5) != 0)
			buf_addf(&b, "%.*s\n", (int)strcspn(l, "\n"), l);
	if (ram) {
		struct stat st;
		buf_addf(&b, "ram=%s\n", value(text, "file", v, sizeof v));
		get_file(a, RAM_SUM, v, sizeof v);
		buf_addf(&b, "ram_sha=%s\n", v);
		if (fstatat(a->dir, RAM_IMAGE, &st, AT_SYMLINK_NOFOLLOW) == 0)
			buf_addf(&b, "ram_size=%lld\n", (long long)st.st_size);
	}
	char word[16], sha[65];
	get_file(a, STEP, v, sizeof v);
	if (sscanf(v, "%15s %64s", word, sha) == 2)
		buf_addf(&b, "step=%s\nstep_sha=%s\n", word, sha);
	int im = images(text);
	if (im >= 0) {
		named_sum(im, "second.sha256", sha);
		buf_addf(&b, "second_sha=%s\n", sha);
		close(im);
	}
	get_file(a, FAILED, v, sizeof v);
	if (v[0] != '\0')
		buf_addf(&b, "failed=%s\n", v);
	if (!b.oom && b.len > 0)
		put_file(a, "state", b.p, b.len, 0644);
	buf_free(&b);
	return true;
}

/* ---- the image comes ---- */

struct dest {
	int dir;          /* where name is */
	const char *name;
	int fd;
	bool ram;
};

static void drop(struct dest *d)
{
	if (d->fd >= 0)
		close(d->fd);
	d->fd = -1;
	unlinkat(d->dir, d->name, 0);
}

/* A place for the image, with room for all of it taken now. The text told is the answer. */
static bool place(struct ask *a, struct dest *d)
{
	char text[OUT_MAX], v[4096];
	unlinkat(a->dir, RAM_NEW, 0); /* what a helper cut off left */
	/* con-usb prepare makes the drive new under con-flash's lock, and looks under it whether a
	 * helper is at work (FW_LOCK): so either it waits for this one, or is seen here. */
	int busy = openat(a->dir, "../con-flash.lock", O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
	bool free_ = busy >= 0 && fchmod(busy, 0600) == 0 && flock(busy, LOCK_EX | LOCK_NB) == 0;
	if (busy >= 0)
		close(busy);
	if (!free_) {
		tell(a, "no 409 con-flash or con-usb is at work on this unit: try again in a few minutes: nothing was changed");
		return false;
	}
	if (!look(a, text, sizeof text)) {
		tell(a, "no 500 con-flash does not say what this unit holds: nothing was changed");
		return false;
	}
	value(text, "booted", v, sizeof v);
	if (strcmp(v, "flash") != 0 && strcmp(v, "second") != 0) {
		tell(a, "no 409 this system runs from RAM (a recovery): con-flash install, as root, puts it in the flash");
		return false;
	}
	if (value(text, "refuse", v, sizeof v)[0] != '\0') {
		tell(a, "no 409 %s: " NOTHING, v);
		return false;
	}
	if (a->frames && strcmp(value(text, "confirmed", v, sizeof v), "yes") != 0) {
		tell(a, "no 409 " FW_NOT_SOUND);
		return false;
	}
	if (a->frames && strcmp(value(text, "drive", v, sizeof v), "yes") != 0) {
		tell(a, "no 409 " FW_NO_DRIVE);
		return false;
	}
	unsigned long long kb = (a->size + 1023) / 1024;
	*d = (struct dest){.dir = -1, .fd = -1};
	if (strcmp(value(text, "drive", v, sizeof v), "yes") == 0) {
		d->name = DRIVE_NEW;
		d->dir = open(value(text, "dir", v, sizeof v), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
		struct statvfs fs;
		if (d->dir < 0) {
			tell(a, "no 500 the internal USB drive: %s: nothing was changed", safefile_errstr(errno));
			return false;
		}
		unlinkat(d->dir, DRIVE_NEW, 0); /* the same */
		/* this file, con-flash's copy of it, and one of the image in the flash */
		unsigned long long need = 2 * kb + 2 * (FW_IMAGE_MAX / 1024);
		if (fstatvfs(d->dir, &fs) != 0 ||
		    (unsigned long long)fs.f_bavail * fs.f_frsize / 1024 < need) {
			tell(a, "no 507 the internal USB drive has too little room for the image (%llu MB are needed): nothing was changed",
			     need / 1024 + 1);
			return false;
		}
	} else {
		d->name = RAM_NEW;
		d->dir = a->dir;
		d->ram = true;
		struct stat old;
		long have = sysproc_available_kb();
		unsigned long long held = 0; /* what the image before takes */
		if (fstatat(a->dir, RAM_IMAGE, &old, AT_SYMLINK_NOFOLLOW) == 0)
			held = (unsigned long long)old.st_size / 1024;
		if (held > 0 && have >= 0 && (unsigned long long)have < kb + FW_RAM_LEFT_KB && unsure(a)) {
			tell(a, "no 507 there is no room for a second image beside the one that is ready, and that one must stay: the last write to the flash did not come to its end. Write the image that is ready, or prepare the internal USB drive (con-usb prepare) and send this one again: nothing was changed");
			return false;
		}
		if (held > 0 && have >= 0 && (unsigned long long)have < kb + FW_RAM_LEFT_KB &&
		    (unsigned long long)have + held >= kb + FW_RAM_LEFT_KB) {
			unlinkat(a->dir, RAM_IMAGE, 0);
			unlinkat(a->dir, RAM_SUM, 0);
			a->dropped = true;
			look(a, text, sizeof text); /* the page must not offer it any more */
			have = sysproc_available_kb();
		}
		if (have < 0 || (unsigned long long)have < kb + FW_RAM_LEFT_KB) {
			tell(a, "no 507 there is no room for the image: the internal USB drive is not prepared (con-usb prepare), and only %ld MB of RAM are free (%llu MB are needed): nothing was changed",
			     have > 0 ? have / 1024 : 0, (kb + FW_RAM_LEFT_KB) / 1024 + 1);
			return false;
		}
	}
	d->fd = openat(d->dir, d->name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
	int e = d->fd < 0 ? errno : posix_fallocate(d->fd, 0, (off_t)a->size);
	if (e == EOPNOTSUPP || e == ENOSYS || e == EINVAL)
		e = 0; /* the file system cannot: a write says it */
	if (e != 0) {
		tell(a, "no 507 no room for the image: %s: nothing was changed", safefile_errstr(e));
		drop(d);
		return false;
	}
	return true;
}

/* NULL, or why the image that begins so is none for this unit: said before the rest has come. */
static const char *not_ours(const unsigned char *p)
{
	static const unsigned char ours[4] = {0x45, 0x3d, 0xcd, 0x28}, kernel[4] = {0x27, 0x05, 0x19, 0x56};
	if (memcmp(p, ours, 4) == 0)
		return NULL;
	if (memcmp(p, kernel, 4) == 0)
		return FW_SLC_KERNEL;
	return memcmp(p, "hsqs", 4) == 0 ? FW_SLC_SYSTEM : FW_NOT_OURS;
}

/* Whether the service has gone (it says nothing while an image comes). */
static bool service_gone(const struct ask *a)
{
	char c;
	ssize_t n = recv(a->sock, &c, 1, MSG_PEEK | MSG_DONTWAIT);
	return n == 0 || (n < 0 && errno != EAGAIN && errno != EINTR);
}

/* The connection's next bytes, as recv; from con-uplink's, what its frames bring. -2: it has been told
 * why there are no more. */
static ssize_t next_bytes(struct ask *a, char *b, size_t want)
{
	if (!a->frames)
		return recv(a->body, b, want, MSG_DONTWAIT);
	while (a->left == 0) {
		ssize_t n = recv(a->body, a->head + a->nhead, sizeof a->head - a->nhead, MSG_DONTWAIT);
		if (n <= 0)
			return n;
		if ((a->nhead += (size_t)n) < sizeof a->head)
			continue;
		a->nhead = 0;
		a->left = (size_t)(a->head[1] << 8 | a->head[2]);
		if (a->head[0] == FW_F_DONE && a->left == 0) {
			a->done = true;
			return 0;
		}
		if (a->head[0] == FW_F_END) {
			tell(a, "no 400 mothership gave it up");
			return -2;
		}
		if (a->head[0] != FW_F_DATA || a->left > FW_FRAME_MAX) {
			tell(a, "no 400 a frame of kind %d in an image", a->head[0]);
			return -2;
		}
		if (a->left == 0) { /* no bytes: the caller looks at its limits, and at the service, each time */
			errno = EAGAIN;
			return -1;
		}
	}
	ssize_t n = recv(a->body, b, a->left < want ? a->left : want, MSG_DONTWAIT);
	if (n > 0)
		a->left -= (size_t)n;
	return n;
}

/* con-uplink told that n bytes more are on the drive. */
static bool say_taken(const struct ask *a, size_t n)
{
	const unsigned char f[7] = {FW_F_TAKEN, 0, 4, (unsigned char)(n >> 24), (unsigned char)(n >> 16),
				    (unsigned char)(n >> 8), (unsigned char)n};
	return !a->frames || send(a->body, f, sizeof f, MSG_NOSIGNAL | MSG_DONTWAIT) == (ssize_t)sizeof f;
}

/* The frame that ends an image from con-uplink, and nothing after the image but that. */
static bool ended(struct ask *a)
{
	int64_t by = now_ms() + a->h->idle_ms;
	char b[1];
	while (a->frames && !a->done) {
		struct pollfd f[2] = {{.fd = a->body, .events = POLLIN}, {.fd = a->sock, .events = POLLIN}};
		int64_t left = by - now_ms();
		if (left <= 0) {
			tell(a, "no 408 the image did not end");
			return false;
		}
		if (poll(f, 2, (int)left) <= 0)
			continue;
		if (f[1].revents != 0 && service_gone(a))
			return false;
		if (f[0].revents == 0)
			continue;
		ssize_t n = next_bytes(a, b, 1);
		if (n == -2)
			return false;
		if (n < 0 && (errno == EAGAIN || errno == EINTR))
			continue;
		if (n > 0 || !a->done) {
			tell(a, n > 0 ? "no 400 more came than was announced" : "no 400 the stream broke off");
			return false;
		}
	}
	return true;
}

static char piece[PIECE]; /* receive's and sum_of's, never both at once: the helper does one thing */

/* The image from the browser's connection to d, all of it, with its sum. */
static bool receive(struct ask *a, struct dest *d)
{
	char *const b = piece;
	unsigned char first[4];
	struct sha256 s;
	char sum[65];
	unsigned long long got = 0, told = 0;
	const long idle = a->h->idle_ms * (a->frames ? FW_FRAMES_IDLE : 1);
	int64_t heard = now_ms(), until = heard + a->h->floor_ms + (int64_t)(a->size * 1000 / (unsigned long)a->h->rate);
	sha256_start(&s);
	while (got < a->size) {
		size_t want = a->size - got < sizeof piece ? (size_t)(a->size - got) : sizeof piece;
		ssize_t n;
		if (a->nearly > 0) {
			n = (ssize_t)(a->nearly < want ? a->nearly : want);
			memcpy(b, a->early, (size_t)n);
			a->nearly = 0; /* never more than the size (checked) or than PIECE */
		} else {
			int64_t now = now_ms();
			struct pollfd f[2] = {{.fd = a->body, .events = POLLIN}, {.fd = a->sock, .events = POLLIN}};
			if (now >= until || now - heard >= idle) {
				tell(a, "no 408 the image stopped coming, or came too slowly: nothing was changed");
				return false;
			}
			int64_t left = heard + idle < until ? heard + idle - now : until - now;
			if (poll(f, 2, (int)left) <= 0)
				continue;
			if (f[1].revents != 0 && service_gone(a))
				return false;
			if (f[0].revents == 0)
				continue;
			n = next_bytes(a, b, want);
			if (n == -2)
				return false;
			if (n < 0 && (errno == EAGAIN || errno == EINTR))
				continue;
			if (n <= 0) {
				tell(a, "no 400 the image ended after %llu of %llu bytes: nothing was changed", got, a->size);
				return false;
			}
			heard = now_ms();
		}
		for (ssize_t i = 0; got + (unsigned long long)i < 4 && i < n; i++) {
			first[got + (unsigned long long)i] = (unsigned char)b[i];
			if (got + (unsigned long long)i == 3 && not_ours(first) != NULL) {
				tell(a, "no 400 %s", not_ours(first));
				return false;
			}
		}
		for (ssize_t w, o = 0; o < n; o += w) {
			w = write(d->fd, b + o, (size_t)(n - o));
			if (w < 0 && errno == EINTR)
				w = 0;
			else if (w <= 0) {
				tell(a, "no %d writing the image %s failed: %s: nothing was changed",
				     errno == ENOSPC ? 507 : 500, d->ram ? "to RAM" : "to the internal USB drive",
				     safefile_errstr(errno));
				return false;
			}
		}
		sha256_add(&s, b, (size_t)n);
		got += (unsigned long long)n;
		if (!say_taken(a, (size_t)n)) {
			tell(a, "no 400 the stream broke off");
			return false;
		}
		if (got - told >= TELL || got == a->size) {
			told = got;
			if (!tell(a, "got %llu", got))
				return false;
			if (d->ram && sysproc_available_kb() < FW_RAM_LOW_KB) {
				tell(a, "no 507 the unit became short of memory while the image came: it was dropped, nothing was changed");
				return false;
			}
		}
	}
	sha256_end(&s, sum);
	if (!ended(a))
		return false;
	if (strcmp(sum, a->sha) != 0) {
		tell(a, "no 400 the file's SHA-256 is %s, not the one given: another file, or damaged: nothing was changed", sum);
		return false;
	}
	return true;
}

/* The service's word, after the one told to it, that it is to go on (whoever sent it still may). */
static bool go(const struct ask *a, const char *word)
{
	int64_t by = now_ms() + a->h->go_ms;
	char l[8];
	size_t n = 0;
	if (!tell(a, "%s", word))
		return false;
	while (n < 3) {
		struct pollfd f = {.fd = a->sock, .events = POLLIN};
		int64_t left = by - now_ms();
		if (left <= 0)
			return false;
		if (poll(&f, 1, (int)left) <= 0)
			continue;
		ssize_t r = recv(a->sock, l + n, 3 - n, 0);
		if (r < 0 && errno == EINTR)
			continue;
		if (r <= 0)
			return false;
		n += (size_t)r;
	}
	return memcmp(l, "go\n", 3) == 0;
}

/* An image kept in RAM, dropped when its time is over; at once done when another took its place. */
static void keep_ram(struct ask *a, int lock)
{
	struct stat mine, st;
	int64_t by = now_ms() + a->h->keep_ms;
	if (fstatat(a->dir, RAM_IMAGE, &mine, AT_SYMLINK_NOFOLLOW) != 0)
		return;
	score(a->h, "0"); /* ended by the kernel, it would leave the image there */
	close(a->sock);
	a->sock = -1;
	flock(lock, LOCK_UN);
	for (;;) {
		nap(a->h->keep_ms < 1000 ? 20 : 1000);
		if (fstatat(a->dir, RAM_IMAGE, &st, AT_SYMLINK_NOFOLLOW) != 0 || st.st_ino != mine.st_ino)
			return;
		if (now_ms() < by || unsure(a) || flock(lock, LOCK_EX | LOCK_NB) != 0)
			continue;
		if (fstatat(a->dir, RAM_IMAGE, &st, AT_SYMLINK_NOFOLLOW) == 0 && st.st_ino == mine.st_ino && !unsure(a)) {
			char text[OUT_MAX];
			unlinkat(a->dir, RAM_IMAGE, 0);
			unlinkat(a->dir, RAM_SUM, 0);
			look(a, text, sizeof text);
		}
		return;
	}
}

static void do_send(struct ask *a, int lock)
{
	struct dest d;
	char text[OUT_MAX];
	score(a->h, "500"); /* before a person's session, as the recovery store's transfers */
	if (!place(a, &d))
		return;
	bool ok = receive(a, &d);
	close(a->body);
	a->body = -1;
	if (!ok || !go(a, "have")) {
		drop(&d);
		return;
	}
	if (close(d.fd) != 0) {
		d.fd = -1;
		tell(a, "no 500 writing the image failed: %s: nothing was changed", safefile_errstr(errno));
		drop(&d);
		return;
	}
	d.fd = -1;
	unlinkat(a->dir, FAILED, 0);
	const char *argv[] = {a->h->flash, d.ram ? "check" : "stage", "--sha256", a->sha, d.name, NULL};
	if (run(a, d.dir, argv) != 0) {
		char w[600];
		reason(a, w, sizeof w);
		drop(&d);
		look(a, text, sizeof text);
		tell(a, "no 400 %s", w);
		return;
	}
	if (d.ram) {
		put_file(a, RAM_SUM, a->sha, 64, 0600);
		renameat(a->dir, RAM_NEW, a->dir, RAM_IMAGE);
	} else {
		drop(&d); /* con-flash has made its own copy */
	}
	look(a, text, sizeof text);
	tell(a, "done");
	if (d.ram)
		keep_ram(a, lock);
}

/* ---- the flash written, or a trial ---- */

static void do_write(struct ask *a, bool trial)
{
	char text[OUT_MAX], w[600], v[80];
	bool ram = there(a, RAM_IMAGE);
	if (ram) {
		get_file(a, RAM_SUM, v, sizeof v);
		if (strcmp(v, a->sha) != 0) {
			tell(a, "no 409 another image is ready by now: look at it first");
			return;
		}
		if (trial) {
			tell(a, "no 409 a trial needs the internal USB drive (con-usb prepare)");
			return;
		}
	} else if (!look(a, text, sizeof text) || value(text, "next_sha", v, sizeof v)[0] == '\0') {
		tell(a, "no 409 no image is ready: send one first");
		return;
	} else if (strcmp(v, a->sha) != 0) {
		tell(a, "no 409 another image is ready by now: look at it first");
		return;
	}
	/* (con-flash refuses it too, but by then the service has been told that it began) */
	if (!trial && (!ram || look(a, text, sizeof text)) && value(text, "refuse", w, sizeof w)[0] != '\0') {
		tell(a, "no 409 %s: " NOTHING, w);
		return;
	}
	unlinkat(a->dir, FAILED, 0);
	tell(a, "begun");
	nap(1000); /* the answer reaches the browser first */
	const char *argv[8] = {a->h->flash, "update", "-y", "--sha256", a->sha, NULL};
	int n = 5;
	if (trial)
		argv[n++] = "--trial";
	argv[n] = ram ? RAM_IMAGE : "--staged";
	int rc = run(a, a->dir, argv);
	if (rc == 0) { /* the unit is restarting */
		tell(a, "done");
		return;
	}
	reason(a, w, sizeof w);
	put_file(a, FAILED, w, strlen(w), 0600);
	look(a, text, sizeof text);
	if (tell(a, "no 500 %s", w))
		return;
	/* The service that asked was stopped for the write: it cannot record this. */
	snprintf(text, sizeof text, "update: %s: %s", trial ? "the trial was not started" : "the flash was not written", w);
	const char *rec[] = {a->h->self, "-state", a->h->state_dir, "audit", a->user, a->addr, text, NULL};
	run(a, a->dir, rec);
}

/* ---- a mothership's update ---- */

static void step_is(const struct ask *a, const char *word)
{
	char l[100];
	int n = snprintf(l, sizeof l, "%s %s\n", word, a->sha);
	put_file(a, STEP, l, (size_t)n, 0600);
}

/* What came of a step that did not end in a restart, as far as this can be seen here. */
static const char *came_of(const struct ask *a, const char *said)
{
	struct stat st;
	if (unsure(a))
		return "unsure";
	bool wrote = said != NULL ? strstr(said, "is written to the flash") != NULL
				  : fstatat(a->dir, "../flash-not-run", &st, AT_SYMLINK_NOFOLLOW) == 0;
	return wrote ? "written" : "refused";
}

/* A step whose helper was ended before it could say what came of it: only one holds the lock. */
static void left_over(const struct ask *a)
{
	char v[100], word[16];
	struct ask was = *a;
	get_file(a, STEP, v, sizeof v);
	if (sscanf(v, "%15s %64s", word, was.sha) != 2 || strcmp(word, "going") != 0)
		return;
	static const char text[] = "con-flash was ended before it was through (too little memory?)";
	put_file(a, FAILED, text, sizeof text - 1, 0600);
	step_is(&was, came_of(a, NULL));
}

/* The sum of fd's first size bytes (0: all), as the drive or the flash gives them, not from memory. */
static bool sum_of(int fd, unsigned long long size, char sum[65])
{
	char *const b = piece;
	struct sha256 s;
	unsigned long long got = 0;
	posix_fadvise(fd, 0, 0, POSIX_FADV_DONTNEED);
	sha256_start(&s);
	while (size == 0 || got < size) {
		ssize_t n = read(fd, b, size != 0 && size - got < sizeof piece ? (size_t)(size - got) : sizeof piece);
		if (n < 0 && errno == EINTR)
			continue;
		if (n < 0 || (n == 0 && size != 0))
			return false;
		if (n == 0)
			break;
		sha256_add(&s, b, (size_t)n);
		got += (unsigned long long)n;
	}
	sha256_end(&s, sum);
	posix_fadvise(fd, 0, 0, POSIX_FADV_DONTNEED);
	return true;
}

/* A second image that reads as its sum says, to go back to; not the one that comes, unless that has
 * been tried here. */
static bool way_back(const struct ask *a, int im, bool tried)
{
	char want[65], sum[65] = "";
	named_sum(im, "second.sha256", want);
	int fd = want[0] != '\0' ? openat(im, "second.bin", O_RDONLY | O_NOFOLLOW | O_CLOEXEC) : -1;
	if (fd < 0) {
		tell(a, "no 409 there is no second image on the internal USB drive to go back to: " NOTHING);
		return false;
	}
	bool ok = strcmp(want, a->sha) != 0 || tried;
	if (!ok)
		tell(a, "no 409 the second image, to go back to, is the new one itself, which has not been tried on this unit: " NOTHING);
	else if (!(ok = sum_of(fd, 0, sum) && strcmp(sum, want) == 0))
		tell(a, "no 409 the second image on the internal USB drive, to go back to, is damaged: " NOTHING);
	close(fd);
	return ok;
}

static void do_step(struct ask *a, bool trial, bool tried)
{
	char text[OUT_MAX], w[600], v[80];
	if (!look(a, text, sizeof text)) {
		tell(a, "no 500 con-flash does not say what this unit holds: " NOTHING);
		return;
	}
	if (strcmp(value(text, "confirmed", v, sizeof v), "yes") != 0) {
		tell(a, "no 409 " FW_NOT_SOUND);
		return;
	}
	if (trial && unsure(a)) {
		tell(a, "no 409 " FW_NO_WHOLE);
		return;
	}
	int im = strcmp(value(text, "drive", v, sizeof v), "yes") == 0 ? images(text) : -1;
	if (im < 0) {
		tell(a, "no 409 " FW_NO_DRIVE);
		return;
	}
	named_sum(im, "next.sha256", v);
	bool ok = strcmp(v, a->sha) == 0;
	if (!ok)
		tell(a, "no 409 another image is ready on the internal USB drive by now: " NOTHING);
	else if (!trial)
		ok = way_back(a, im, tried);
	if (ok) { /* what con-flash would say of the image after the service has been told that it began */
		const char *argv[] = {a->h->flash, "check", "--sha256", a->sha, "next.bin", NULL};
		if (run(a, im, argv) != 0) {
			reason(a, w, sizeof w);
			tell(a, "no 409 %s: " NOTHING, w);
			ok = false;
		}
	}
	close(im);
	if (ok && !unsure(a) && a->h->power != NULL) {
		const char *argv[] = {a->h->power, "check", NULL};
		if (run(a, a->dir, argv) != 0) {
			char *s = text;
			get_file(a, OUT, text, sizeof text);
			s += strncmp(s, "con-power: ", 11) == 0 ? 11 : 0;
			tell(a, "no 409 %.*s", (int)strcspn(s, "\n"), s[0] != '\0' ? s : "con-power does not say whether the unit can restart");
			ok = false;
		}
	}
	if (!ok || !go(a, "ready"))
		return;
	/* An image that the web page keeps in RAM has had its time. */
	unlinkat(a->dir, RAM_IMAGE, 0);
	unlinkat(a->dir, RAM_SUM, 0);
	unlinkat(a->dir, FAILED, 0);
	step_is(a, "going");
	const char *argv[8] = {a->h->flash, "update", "-y", "--sha256", a->sha, "--staged", trial ? "--trial" : NULL, NULL};
	if (run(a, a->dir, argv) == 0) {
		step_is(a, "down");
		tell(a, "done");
		return;
	}
	reason(a, w, sizeof w);
	put_file(a, FAILED, w, strlen(w), 0600);
	step_is(a, came_of(a, w));
	look(a, text, sizeof text);
	tell(a, "no 500 %s", w);
}

static void do_drop(struct ask *a)
{
	char text[OUT_MAX], sum[65] = "";
	int busy = openat(a->dir, "../con-flash.lock", O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
	if (busy < 0 || fchmod(busy, 0600) != 0 || flock(busy, LOCK_EX | LOCK_NB) != 0) {
		tell(a, "no 409 con-flash or con-usb is at work on this unit: the image is still on the internal USB drive");
		if (busy >= 0)
			close(busy);
		return;
	}
	const char *argv[] = {a->h->flash, "state", NULL}; /* (looks without its lock) */
	int im = run(a, a->dir, argv) == 0 ? (get_file(a, OUT, text, sizeof text), images(text)) : -1;
	if (im >= 0) {
		named_sum(im, "next.sha256", sum);
		if (strcmp(sum, a->sha) == 0) {
			unlinkat(im, "next.sha256", 0);
			unlinkat(im, "next.bin", 0);
			fsync(im);
		}
		close(im);
	}
	close(busy);
	if (strcmp(sum, a->sha) == 0 && a->h->keyform != NULL) { /* the logins, in clear for an old image, encrypted again */
		const char *look_again[] = {a->h->keyform, "look", NULL};
		run(a, a->dir, look_again);
	}
	look(a, text, sizeof text);
	tell(a, "done");
}

/* Whether the flash's image partition begins with the a->size bytes whose sum is a->sha. */
static void do_holds(const struct ask *a)
{
	DIR *d = opendir(a->h->sys_mtd);
	int fd = -1;
	for (struct dirent *e; fd < 0 && d != NULL && (e = readdir(d)) != NULL;) {
		char p[400], name[40] = "";
		int n, used = 0;
		if (sscanf(e->d_name, "mtd%d%n", &n, &used) != 1 || e->d_name[used] != '\0')
			continue;
		snprintf(p, sizeof p, "%.100s/mtd%d/name", a->h->sys_mtd, n);
		get_at(AT_FDCWD, p, name, sizeof name);
		if (strcmp(name, "con-ng-image\n") != 0)
			continue;
		snprintf(p, sizeof p, "%.100s/mtd%d", a->h->dev, n);
		fd = open(p, O_RDONLY | O_CLOEXEC);
		break;
	}
	if (d != NULL)
		closedir(d);
	char sum[65];
	if (fd < 0 || !sum_of(fd, a->size, sum))
		tell(a, "no 500 the flash cannot be read");
	else
		tell(a, strcmp(sum, a->sha) == 0 ? "yes" : "no");
	if (fd >= 0)
		close(fd);
}

/* ---- a request ---- */

/* The request's line, and what came with it. */
static bool hear(struct ask *a)
{
	char b[FW_LINE_MAX + HTTP_HEADER_MAX];
	size_t n = 0, want = 1;
	int64_t by = now_ms() + a->h->connect_ms;
	while (n < want) {
		union {
			struct cmsghdr h;
			char b[CMSG_SPACE(sizeof(int))];
		} c;
		struct iovec v = {b + n, sizeof b - n};
		struct msghdr m = {.msg_iov = &v, .msg_iovlen = 1, .msg_control = &c, .msg_controllen = sizeof c};
		struct pollfd f = {.fd = a->sock, .events = POLLIN};
		int64_t left = by - now_ms();
		if (left <= 0 || n == sizeof b)
			return false;
		if (poll(&f, 1, (int)left) <= 0)
			continue;
		ssize_t r = recvmsg(a->sock, &m, MSG_CMSG_CLOEXEC | MSG_DONTWAIT);
		if (r < 0 && (errno == EINTR || errno == EAGAIN))
			continue;
		if (r <= 0)
			return false;
		struct cmsghdr *h = CMSG_FIRSTHDR(&m);
		if (h != NULL && h->cmsg_level == SOL_SOCKET && h->cmsg_type == SCM_RIGHTS &&
		    h->cmsg_len == CMSG_LEN(sizeof(int)) && a->body < 0)
			memcpy(&a->body, CMSG_DATA(h), sizeof(int));
		n += (size_t)r;
		char *e = memchr(b, '\n', n);
		if (e == NULL) {
			if (n >= FW_LINE_MAX)
				return false;
			want = n + 1;
			continue;
		}
		size_t line = (size_t)(e - b);
		if (line >= sizeof a->line)
			return false;
		memcpy(a->line, b, line);
		a->line[line] = '\0';
		unsigned early = 0;
		if (strncmp(a->line, "send ", 5) == 0 && sscanf(a->line, "send %*s %*s %u ", &early) != 1)
			return false;
		if (early > sizeof a->early)
			return false;
		want = line + 1 + early;
		if (n >= want) {
			a->nearly = early;
			memcpy(a->early, b + line + 1, early);
		}
	}
	return true;
}

static void serve(struct ask *a, int lock)
{
	char size[24], end;
	char text[OUT_MAX];
	left_over(a);
	if (strcmp(a->line, "look") == 0) {
		tell(a, look(a, text, sizeof text) ? "done" : "no 500 con-flash does not say what this unit holds");
		return;
	}
	char tried[4];
	a->frames = strncmp(a->line, "take ", 5) == 0;
	bool holds = sscanf(a->line, "holds %20s %64s%c", size, a->sha, &end) == 2;
	if (holds || (a->frames && sscanf(a->line, "take %20s %64s %64s %64s%c", size, a->sha, a->user, a->addr, &end) == 4)) {
		char *e;
		errno = 0;
		a->size = strtoull(size, &e, 10);
		if (*e != '\0' || size[0] == '-' || errno != 0 || a->size < 4 || a->size > FW_IMAGE_MAX)
			tell(a, "no 413 the image is %s bytes; an Opengear image has at most %d: nothing was changed", size, FW_IMAGE_MAX);
		else if (!fw_valid_sha(a->sha) || (a->frames && a->body < 0))
			tell(a, "no 400 a request that is not one");
		else if (holds)
			do_holds(a);
		else
			do_send(a, lock);
	} else if (sscanf(a->line, "trial %64s %64s %64s%c", a->sha, a->user, a->addr, &end) == 3 && fw_valid_sha(a->sha)) {
		do_step(a, true, false);
	} else if (sscanf(a->line, "final %64s %3s %64s %64s%c", a->sha, tried, a->user, a->addr, &end) == 4 && fw_valid_sha(a->sha)) {
		do_step(a, false, strcmp(tried, "yes") == 0);
	} else if (sscanf(a->line, "drop %64s %64s %64s%c", a->sha, a->user, a->addr, &end) == 3 && fw_valid_sha(a->sha)) {
		do_drop(a);
	} else if (sscanf(a->line, "send %20s %64s %*u %64s %64s%c", size, a->sha, a->user, a->addr, &end) == 4) {
		char *e;
		errno = 0;
		a->size = strtoull(size, &e, 10);
		if (*e != '\0' || size[0] == '-' || errno != 0 || a->size < 4 || a->size > FW_IMAGE_MAX)
			tell(a, "no 413 the image is %s bytes; an Opengear image has at most %d: nothing was changed", size, FW_IMAGE_MAX);
		else if (!fw_valid_sha(a->sha) || a->body < 0 || a->nearly > a->size)
			tell(a, "no 400 a request that is not one");
		else
			do_send(a, lock);
	} else if ((sscanf(a->line, "write %64s %64s %64s%c", a->sha, a->user, a->addr, &end) == 3 ||
		    sscanf(a->line, "try %64s %64s %64s%c", a->sha, a->user, a->addr, &end) == 3) &&
		   fw_valid_sha(a->sha)) {
		do_write(a, a->line[0] == 't');
	} else {
		tell(a, "no 400 a request that is not one");
	}
}

int fwhelper(const struct fwhelper *h, char *err, size_t errlen)
{
	char path[4096], sock[4096];
	struct ask a = {.h = h, .sock = -1, .body = -1, .dir = -1};
	int rc = -1, l = -1;
	signal(SIGPIPE, SIG_IGN);
	signal(SIGHUP, SIG_IGN);
	safefile_join(path, sizeof path, h->run, FW_LOCK);
	int lock = open(path, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
	if (lock < 0)
		return why(err, errlen, path);
	if (fchmod(lock, 0600) != 0) { /* one made with another mode: whoever can open it can hold it */
		why(err, errlen, path);
		goto out;
	}
	int64_t by = now_ms() + h->lock_ms;
	while (flock(lock, LOCK_EX | LOCK_NB) != 0) {
		if (now_ms() >= by) {
			snprintf(err, errlen, "another update helper is still at work");
			goto out;
		}
		nap(100);
	}
	safefile_join(path, sizeof path, h->run, FW_DIR);
	if ((mkdir(path, 0755) != 0 && errno != EEXIST) ||
	    (a.dir = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)) < 0 || fchmod(a.dir, 0755) != 0) {
		why(err, errlen, path);
		goto out;
	}
	safefile_join(sock, sizeof sock, h->run, FW_SOCKET);
	l = unixsock_listen(sock, 0600, err, errlen);
	if (l < 0)
		goto out;
	if (geteuid() == 0 && chown(sock, h->uid, (gid_t)-1) != 0) {
		why(err, errlen, sock);
		goto out;
	}
	struct pollfd f = {.fd = l, .events = POLLIN};
	int64_t left;
	by = now_ms() + h->connect_ms;
	while ((left = by - now_ms()) > 0 && a.sock < 0)
		if (poll(&f, 1, (int)left) > 0)
			a.sock = accept4(l, NULL, NULL, SOCK_CLOEXEC);
	unixsock_close(l, sock); /* one asker: the next has a helper of its own */
	l = -1;
	uid_t uid;
	if (a.sock < 0) {
		snprintf(err, errlen, "nobody asked for an update");
	} else if (unixsock_peer_uid(a.sock, &uid) != 0 || (uid != 0 && uid != h->uid)) {
		snprintf(err, errlen, "an update was asked for by another account: refused");
	} else if (!hear(&a)) {
		snprintf(err, errlen, "a request that is not one");
	} else {
		serve(&a, lock);
		rc = 0;
	}
out:
	if (l >= 0)
		unixsock_close(l, sock);
	if (a.sock >= 0)
		close(a.sock);
	if (a.body >= 0)
		close(a.body);
	if (a.dir >= 0)
		close(a.dir);
	close(lock);
	return rc;
}
