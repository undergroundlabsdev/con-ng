// SPDX-License-Identifier: GPL-2.0-only
/*
 * The CFI driver's wait for the flash, against a chip that shows itself ready late, with and
 * without the board's limits (patch 0014). Two functions are the kernel's own text, cut out of
 * the built tree by test_flash_limits.sh into wait.inc and times.inc:
 *   inval_cache_and_wait_for_operation (cfi_cmdset_0001.c), the loop that gave up on the unit,
 *   og_im42xx_flash_times (board-og.c), which raises its limits,
 *   og_im42xx_flash_settle and og_im42xx_flash_read (board-og.c), the board's status read.
 * The rest here stands in for the kernel: time passes only in udelay and msleep, and the chip's
 * status shows ready from ready_at on. With "latched" set the chip is modelled as the unit is
 * thought to behave: a read of the address read last gives the old status again, until another
 * address is read or a 10 ms tick comes. This says what the loop does with a late chip; it does
 * not say why the unit's chip is late, or how late it is: only the unit shows that.
 */
#include <stdio.h>
#include <stdlib.h>
#include <errno.h>
#define __init
#define HZ 100
#define INVALIDATE_CACHED_RANGE(m, a, l) do { } while (0)
#define CMD(x) (x)
#define DECLARE_WAITQUEUE(w, c) int w = 0
#define TASK_UNINTERRUPTIBLE 0
#define current 0
#define set_current_state(s) do { } while (0)
#define add_wait_queue(q, w) ((void)(w))
#define remove_wait_queue(q, w) ((void)(w))
#define schedule() abort()
#define mutex_lock(m) do { } while (0)
#define mutex_unlock(m) do { } while (0)
#define cond_resched() do { } while (0)
#define map_word_andequal(m, a, b, c) (((a) & (b)) == (c))
#define pr_info(...) printf(__VA_ARGS__)
#define max(a, b) ((a) > (b) ? (a) : (b))
#define roundup(x, y) ((((x) + ((y) - 1)) / (y)) * (y))
#define USEC_PER_SEC 1000000L

typedef unsigned long map_word;
enum { FL_READY, FL_STATUS, FL_ERASING, FL_WRITING };
struct flchip {
	int state, mutex, wq;
	unsigned int write_suspended:1, erase_suspended:1;
	int word_write_time, buffer_write_time, erase_time;
	int word_write_time_max, buffer_write_time_max, erase_time_max;
};
struct cfi_ident { int MaxBufWriteSize; };
struct cfi_private { int numchips; struct cfi_ident *cfiq; struct flchip chips[1]; };
struct map_info { void *fldrv_priv; char *virt; };
#define __iomem
#define u8 unsigned char

static unsigned long long now, ready_at;
static void udelay(unsigned int us) { now += us; }
static void msleep(unsigned int ms) { now += ms * 1000ULL; }
static char flash[4096] __attribute__((aligned(4096)));
static int latched, board_read;
static const volatile void *last;
static unsigned long long last_tick;
static unsigned char latch;

/* One bus read, of whichever address: what the chip shows. */
static unsigned char readb_relaxed(const volatile void *p)
{
	if (!latched || p != last || now / 10000 != last_tick)
		latch = now >= ready_at ? 0x80 : 0;
	last = p;
	last_tick = now / 10000;
	return latch;
}
static map_word inline_map_read(struct map_info *m, unsigned long a) { return readb_relaxed(m->virt + a); }
#include "access.inc"
static map_word map_read(struct map_info *m, unsigned long a)
{ return board_read ? og_im42xx_flash_read(m, a) : inline_map_read(m, a); }
static void map_write(struct map_info *m, map_word d, unsigned long a) { (void)m; (void)d; (void)a; }

#include "wait.inc"
#include "times.inc"

static struct cfi_ident id = { 5 };
static struct cfi_private cfi;
static struct map_info map = { &cfi, flash };
static int failures;

/* a 28F128J3's times as its CFI table can give them: max_exp the power of two of the buffer's maximum */
static void chip(int max_exp)
{
	struct flchip c = { 0 };

	c.word_write_time = 256; c.word_write_time_max = 1 << max_exp;
	c.buffer_write_time = 256; c.buffer_write_time_max = 1 << max_exp;
	c.erase_time = 1000 << 10; c.erase_time_max = 1000 << 12;
	cfi.numchips = 1; cfi.cfiq = &id; cfi.chips[0] = c;
}

static int wait_for(int state, unsigned long long ready, int typ, int lim)
{
	cfi.chips[0].state = state;
	now = 1000; ready_at = now + ready; last = NULL;
	if (ready == ~0ULL) ready_at = ready;
	return inval_cache_and_wait_for_operation(&map, &cfi.chips[0], 0, 0, 0, typ, lim);
}
static int buffer(unsigned long long ready)
{ return wait_for(FL_WRITING, ready, cfi.chips[0].buffer_write_time, cfi.chips[0].buffer_write_time_max); }
static int erase(unsigned long long ready)
{ return wait_for(FL_ERASING, ready, cfi.chips[0].erase_time, cfi.chips[0].erase_time_max); }

static void is(const char *what, int ok) { printf("%s %s\n", ok ? "ok  " : "FAIL", what); if (!ok) failures++; }

int main(void)
{
	int e;

	for (e = 10; e <= 12; e++) {
		chip(e);
		is("the table's limit: a buffer ready in 218 us is written", buffer(218) == 0);
		is("the table's limit: a buffer ready in 10 ms (a tick) times out, as on the unit", buffer(10000) == -ETIME);
		is("the table's limit: an erase that never ends is waited for over an hour (the count wraps)",
		   erase(~0ULL) == -ETIME && now > 3600000000ULL);
		og_im42xx_flash_times(&map);
		is("the board's limit: ready in 218 us, and it waits no longer than that", buffer(218) == 0 && now <= 1219);
		is("the board's limit: ready in 10 ms is written", buffer(10000) == 0 && now <= 11001);
		is("the board's limit: ready in 100 ms is written", buffer(100000) == 0);
		is("the board's limit: a chip that never answers is given up within 1 s", buffer(~0ULL) == -ETIME && now <= 1001000);
		is("the board's limit: an erase of 5 s (the data sheet's maximum) ends well", erase(5000000) == 0);
		is("the board's limit: an erase that never ends is given up within 20 s", erase(~0ULL) == -ETIME && now <= 20000000);
	}
	chip(12);
	cfi.chips[0].erase_time_max = 32000000; cfi.chips[0].buffer_write_time_max = 800000;
	og_im42xx_flash_times(&map);
	is("limits already higher are kept", cfi.chips[0].erase_time_max >= 32000000 && cfi.chips[0].buffer_write_time_max == 800000);
	/* a status that does not change while one address is polled */
	latched = 1;
	chip(12);
	is("latched status, plain reads, the table's limit: a buffer ready in 218 us times out, as on the unit", buffer(218) == -ETIME);
	og_im42xx_flash_times(&map);
	is("latched status, plain reads, the board's limit: written, but only at the next tick", buffer(218) == 0 && now >= 10000);
	board_read = 1;
	is("latched status, the board's reads: written as soon as it is ready", buffer(218) == 0 && now <= 1219);
	chip(12);
	is("latched status, the board's reads: within the table's own limit too", buffer(218) == 0);
	is("the board's reads: a chip that never answers is still given up", buffer(~0ULL) == -ETIME);
	return failures ? 1 : 0;
}
