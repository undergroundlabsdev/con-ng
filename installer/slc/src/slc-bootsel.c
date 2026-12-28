/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * slc-bootsel BANK [EEPROM-FILE]
 *
 * Chooses the bank the stock boot loader starts next: the boot record on the EEPROM at
 * I2C 0x57 holds the bank (a little-endian word at offset 56) and the boot count (the word
 * at 60). This writes those 8 bytes, BANK and 0, as one page write, and nothing else. It
 * never reads the chip: bytes 20 to 51 hold the boot loader's passwords.
 *
 * Where it writes: EEPROM-FILE if given (the tests use a plain file); else the kernel's
 * EEPROM file (/sys/bus/i2c/devices/0-0057/eeprom, stock 6.x); else the I2C bus itself
 * (/dev/i2c-0, stock 5.x, which has no EEPROM driver). Exit 0 when written, 1 when not,
 * 2 on wrong use.
 *
 * For the stock systems it is built with SLC_FREESTANDING: no C library, its own start-up
 * and system calls (MIPS o32). Stock 5.x runs Linux 2.6.11, where a C library's start-up
 * (the thread pointer: set_thread_area, rdhwr) crashes before main. Elsewhere (the tests)
 * it uses the C library.
 */
#ifdef SLC_FREESTANDING

typedef unsigned char uint8_t;
typedef long ssize_t;
#define O_WRONLY 1
#define O_RDWR 2
#define SEEK_SET 0
#define SEEK_END 2
#define F_OK 0
#define EINVAL 22
#define EBUSY 16

/* o32: the number in v0, arguments in a0-a2; the result in v0, a3 set on error. */
static long sc(long n, long a, long b, long c)
{
	register long v0 __asm__("$2") = n;
	register long a0 __asm__("$4") = a;
	register long a1 __asm__("$5") = b;
	register long a2 __asm__("$6") = c;
	register long a3 __asm__("$7");

	__asm__ volatile ("syscall"
			  : "+r"(v0), "=r"(a3)
			  : "r"(a0), "r"(a1), "r"(a2)
			  : "$1", "$3", "$8", "$9", "$10", "$11", "$12", "$13", "$14", "$15",
			    "$24", "$25", "hi", "lo", "memory");
	return a3 ? -v0 : v0;
}

static int errno;
static long ret(long r) { if (r < 0) { errno = (int)-r; return -1; } return r; }
static int open(const char *p, int f) { return (int)ret(sc(4005, (long)p, f, 0)); }
static int close(int fd) { return (int)ret(sc(4006, fd, 0, 0)); }
static ssize_t write(int fd, const void *b, unsigned long n) { return ret(sc(4004, fd, (long)b, (long)n)); }
static long lseek(int fd, long off, int wh) { return ret(sc(4019, fd, off, wh)); }
static int fsync(int fd) { return (int)ret(sc(4118, fd, 0, 0)); }
static int access(const char *p, int m) { return (int)ret(sc(4033, (long)p, m, 0)); }
static int ioctl(int fd, unsigned long req, long arg) { return (int)ret(sc(4054, fd, (long)req, arg)); }
static void sleep20ms(void) { long ts[2] = { 0, 20000000 }; sc(4166, (long)ts, 0, 0); }
static void __attribute__((noreturn)) exit_(int code) { for (;;) sc(4001, code, 0, 0); }
static unsigned long strlen(const char *s) { unsigned long n = 0; while (s[n]) n++; return n; }
static int streq(const char *a, const char *b) { while (*a && *a == *b) a++, b++; return *a == *b; }

int main(int argc, char **argv);

/* The entry: the kernel leaves argc at sp, argv after it. Called with sp in a0. */
void __attribute__((noreturn, used)) start_c(long *sp) { exit_(main((int)sp[0], (char **)(sp + 1))); }
__asm__(".text\n.globl __start\n.set noreorder\n__start:\n"
	"\tmove $4, $29\n\taddiu $29, $29, -16\n\tjal start_c\n\tnop\n.set reorder\n");

#else /* the C library: the tests */

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <string.h>
#include <sys/ioctl.h>
#include <time.h>
#include <unistd.h>
static void sleep20ms(void) { struct timespec ts = { 0, 20000000 }; nanosleep(&ts, 0); }
static int streq(const char *a, const char *b) { return strcmp(a, b) == 0; }

#endif

#define SYSFS_EEPROM "/sys/bus/i2c/devices/0-0057/eeprom"
#define I2C_BUS "/dev/i2c-0"
#define EEPROM_ADDR 0x57
#define REC_OFFSET 56		/* the bank word, then the count: one 8-byte page */
#define I2C_SLAVE 0x0703	/* from <linux/i2c-dev.h> */
#define I2C_SLAVE_FORCE 0x0706

/* say(A, B, C): "slc-bootsel: A B C (error N)" on stderr; N only if err is not 0. */
static void say(const char *a, const char *b, const char *c, int err)
{
	char num[12];
	int i = (int)sizeof(num);

	write(2, "slc-bootsel: ", 13);
	write(2, a, strlen(a));
	if (b) { write(2, " ", 1); write(2, b, strlen(b)); }
	if (c) { write(2, " ", 1); write(2, c, strlen(c)); }
	if (err) {
		num[--i] = ')';
		do num[--i] = (char)('0' + err % 10); while ((err /= 10) && i > 1);
		write(2, " (error ", 8);
		write(2, num + i, sizeof(num) - (unsigned long)i);
	}
	write(2, "\n", 1);
}

static int write_file(const char *path, const uint8_t rec[8])
{
	int fd = open(path, O_WRONLY);

	if (fd < 0) {
		say("cannot open", path, 0, errno);
		return 1;
	}
	/* A file shorter than the record is not the EEPROM: never make it longer. */
	if (lseek(fd, 0, SEEK_END) < REC_OFFSET + 8) {
		say(path, "is not the boot record's EEPROM", 0, 0);
		close(fd);
		return 1;
	}
	/* The kernel's EEPROM file on old kernels (stock 6.x: Linux 2.6.34) writes through at
	 * once and has no fsync: EINVAL from it is not a failure. */
	if (lseek(fd, REC_OFFSET, SEEK_SET) != REC_OFFSET || write(fd, rec, 8) != 8 ||
	    (fsync(fd) && errno != EINVAL) || close(fd)) {
		say("writing", path, 0, errno);
		return 1;
	}
	return 0;
}

static int write_bus(const uint8_t rec[8])
{
	uint8_t msg[9];
	int i, fd = open(I2C_BUS, O_RDWR);

	if (fd < 0) {
		say("cannot open", I2C_BUS, 0, errno);
		return 1;
	}
	if (ioctl(fd, I2C_SLAVE, EEPROM_ADDR) < 0 && (errno != EBUSY || ioctl(fd, I2C_SLAVE_FORCE, EEPROM_ADDR) < 0)) {
		say("cannot address the EEPROM at 0x57 on", I2C_BUS, 0, errno);
		close(fd);
		return 1;
	}
	msg[0] = REC_OFFSET;	/* the word address, then the page */
	for (i = 0; i < 8; i++)
		msg[i + 1] = rec[i];
	if (write(fd, msg, sizeof(msg)) != (ssize_t)sizeof(msg)) {
		say("writing the EEPROM on", I2C_BUS, 0, errno);
		close(fd);
		return 1;
	}
	sleep20ms();		/* the chip's write cycle (5 ms at most) */
	close(fd);
	return 0;
}

int main(int argc, char **argv)
{
	uint8_t rec[8] = { 0, 0, 0, 0, 0, 0, 0, 0 };

	if (argc < 2 || argc > 3 || (!streq(argv[1], "1") && !streq(argv[1], "2"))) {
		say("usage: slc-bootsel 1|2 [EEPROM-FILE]", 0, 0, 0);
		return 2;
	}
	rec[0] = (uint8_t)(argv[1][0] - '0');	/* bank, little-endian; count 0 */
	if (argc == 3)
		return write_file(argv[2], rec);
	if (access(SYSFS_EEPROM, F_OK) == 0)
		return write_file(SYSFS_EEPROM, rec);
	return write_bus(rec);
}
