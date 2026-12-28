// SPDX-License-Identifier: GPL-2.0-only
/*
 * Host unit test of the front panel's core (x15-panel-core.c): the bus writes are those
 * of the stock driver, as handoff 005 read them (docs/handoffs/005-results).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../br-external/board/con-ng/linux-overlay/arch/mips/alchemy/x15-panel-core.h"

static int failures;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); failures++; } } while (0)

/* The log: "w OFF VAL", "r OFF", "d US", one per entry. */
static char log_[200000][16];
static int nlog;
static int busy_left;	/* the number of status reads still to say busy */
static unsigned int keys_raw = 0x7f;
static int bad_access;

static void w8(void *ctx, unsigned int off, unsigned char v)
{
	(void)ctx;
	if (off != X15_PANEL_CTRL && off != X15_PANEL_DATA)
		bad_access++;
	snprintf(log_[nlog++], 16, "w %x %02x", off, v);
}

static unsigned int r16(void *ctx, unsigned int off)
{
	(void)ctx;
	snprintf(log_[nlog++], 16, "r %x", off);
	if (off == X15_PANEL_STATUS) {
		if (busy_left > 0) {
			busy_left--;
			return 0xff80;
		}
		return 0xff40;
	}
	if (off == X15_PANEL_KEYS)
		return 0xff00 | keys_raw;
	bad_access++;
	return 0xffff;
}

static void dly(void *ctx, unsigned int us)
{
	(void)ctx;
	snprintf(log_[nlog++], 16, "d %u", us);
}

static struct x15_panel_io io = { NULL, w8, r16, dly, NULL };

/* expect: the log from position *at matches the list, separated by ';'. A "poll" item
 * is one busy poll that finds the display ready at once. */
static int expect(int *at, const char *list)
{
	char buf[8192], *save = NULL, *tok;
	int ok = 1;

	snprintf(buf, sizeof(buf), "%s", list);
	for (tok = strtok_r(buf, ";", &save); tok; tok = strtok_r(NULL, ";", &save)) {
		while (*tok == ' ')
			tok++;
		if (strcmp(tok, "poll") == 0) {
			const char *p[] = { "w 2 8a", "w 2 8a", "w 2 8b", "w 2 8b", "w 2 8b", "r 4", "w 2 8e", "w 2 88" };
			for (unsigned int i = 0; i < 8; i++)
				if (*at >= nlog || strcmp(log_[(*at)++], p[i]) != 0) {
					printf("  at %d: want %s (in a poll), got %s\n", *at - 1, p[i], *at - 1 < nlog ? log_[*at - 1] : "the end");
					return 0;
				}
			continue;
		}
		if (*at >= nlog || strcmp(log_[*at], tok) != 0) {
			printf("  at %d: want %s, got %s\n", *at, tok, *at < nlog ? log_[*at] : "the end");
			ok = 0;
			break;
		}
		(*at)++;
	}
	return ok;
}

#define CMD(c) "w 2 80; w 6 " c "; w 2 81; w 2 81; w 2 81; w 2 81; w 2 88"
#define CHR(c) "poll; w 2 84; w 6 " c "; w 2 84; w 2 85; w 2 85; w 2 85; w 2 84; w 2 88"

static int reinit;
static int pauses;
static void pause_(void *ctx) { (void)ctx; pauses++; }

static int xtext(const char *buf, unsigned int n, char line[2][X15_PANEL_COLS])
{
	return x15_panel_text(buf, n, line, &reinit);
}

int main(void)
{
	int at;

	/* The start, exactly as display-init.txt lists it. */
	nlog = 0;
	x15_panel_init(&io);
	at = 0;
	CHECK(expect(&at, "w 2 88; " CMD("3f") "; d 4100; " CMD("3f") "; d 100; " CMD("3f") "; d 100; "
		CMD("3c") "; d 100; " CMD("08") "; d 40; " CMD("01") "; d 1500; poll; " CMD("06") "; poll; "
		CMD("0c") "; poll; " CMD("0c")) && at == nlog, "the start is not the stock sequence (%d of %d)", at, nlog);

	/* Two lines: the address of each line, then its 24 characters. */
	char line[2][X15_PANEL_COLS];
	memset(line, ' ', sizeof(line));
	line[0][0] = 'A';
	line[1][23] = 'z';
	nlog = 0;
	x15_panel_show(&io, line);
	at = 0;
	CHECK(expect(&at, "poll; " CMD("80") "; " CHR("41")), "line 0 does not start with its address then A");
	for (int i = 1; i < 24; i++)
		CHECK(expect(&at, CHR("20")), "line 0, column %d", i);
	CHECK(expect(&at, "poll; " CMD("c0")), "line 1 does not start at DDRAM 0x40");
	for (int i = 0; i < 23; i++)
		CHECK(expect(&at, CHR("20")), "line 1, column %d", i);
	CHECK(expect(&at, CHR("7a")) && at == nlog, "line 1 does not end with z");

	/* A display that stays busy: each poll gives up after 2501 reads and goes on. */
	nlog = 0;
	busy_left = 1000000;
	x15_panel_init(&io);
	int reads = 0;
	for (int i = 0; i < nlog; i++)
		reads += strcmp(log_[i], "r 4") == 0;
	CHECK(reads == 3 * X15_PANEL_BUSY_TRIES, "a display always busy: %d status reads, want %d", reads, 3 * X15_PANEL_BUSY_TRIES);
	busy_left = 0;
	/* A display busy for a moment: the poll waits it out. */
	nlog = 0;
	busy_left = 3;
	line[0][0] = 'B';
	x15_panel_show(&io, line);
	reads = 0;
	for (int i = 0; i < nlog; i++)
		reads += strcmp(log_[i], "r 4") == 0;
	CHECK(reads == 48 + 2 + 3, "busy for three reads: %d status reads", reads);

	/* Only the control and data slots are written, and only keys and status read. */
	CHECK(bad_access == 0, "%d accesses outside offsets 0, 2, 4, 6", bad_access);

	/* The keys: active-low on the bus, set while held here; bits 5 to 7 dropped. */
	keys_raw = 0x7f;
	CHECK(x15_panel_keys(&io) == 0, "idle 0x7f: 0x%x", x15_panel_keys(&io));
	keys_raw = 0x6f;
	CHECK(x15_panel_keys(&io) == X15_PANEL_SELECT, "select (0x6f): 0x%x", x15_panel_keys(&io));
	keys_raw = 0x76;
	CHECK(x15_panel_keys(&io) == (X15_PANEL_UP | X15_PANEL_DOWN), "up and down (0x76): 0x%x", x15_panel_keys(&io));
	keys_raw = 0x00;
	CHECK(x15_panel_keys(&io) == X15_PANEL_KEY_MASK, "all bits low: 0x%x", x15_panel_keys(&io));

	/* The supplies, beside the keys: bit 7 supply A, bit 6 supply B, 0 on the bus = failed.
	 * One read of the keys' offset and nothing else, and neither disturbs the other. */
	static const struct { unsigned int raw, failed, keys; } sup[] = {
		{ 0xff, 0, 0 },
		{ 0x7f, X15_PANEL_SUPPLY_A, 0 },
		{ 0xbf, X15_PANEL_SUPPLY_B, 0 },
		{ 0x3f, X15_PANEL_SUPPLY_A | X15_PANEL_SUPPLY_B, 0 },
		{ 0xef, 0, X15_PANEL_SELECT },
		{ 0x6e, X15_PANEL_SUPPLY_A, X15_PANEL_SELECT | X15_PANEL_UP },
		{ 0xdf, 0, 0 },			/* bit 5: no known use, not told */
	};
	for (unsigned int i = 0; i < sizeof(sup) / sizeof(sup[0]); i++) {
		keys_raw = sup[i].raw;
		nlog = 0;
		CHECK(x15_panel_supplies(&io) == sup[i].failed, "supplies at 0x%x: 0x%x", keys_raw, x15_panel_supplies(&io));
		CHECK(strcmp(log_[0], "r 0") == 0, "supplies: the bus saw %s", log_[0]);
		nlog = 0;
		x15_panel_supplies(&io);
		CHECK(nlog == 1, "supplies: %d bus accesses, want 1", nlog);
		CHECK(x15_panel_keys(&io) == sup[i].keys, "keys at 0x%x: 0x%x", keys_raw, x15_panel_keys(&io));
	}

	/* Text: "line0\nline1", padded with spaces, cut at 24; anything not printable is a space. */
	char t[2][X15_PANEL_COLS];
	CHECK(xtext("con-ng\n192.0.2.10", 17, t) == 0 && memcmp(t[0], "con-ng                  ", 24) == 0 &&
	      memcmp(t[1], "192.0.2.10              ", 24) == 0, "two lines");
	CHECK(xtext("only one\n", 9, t) == 0 && memcmp(t[1], "                        ", 24) == 0, "one line and a newline");
	CHECK(xtext("abcdefghijklmnopqrstuvwxyz0\nx", 29, t) == 0 && memcmp(t[0], "abcdefghijklmnopqrstuvwx", 24) == 0 &&
	      t[1][0] == 'x', "a long line is cut at 24");
	CHECK(xtext("a\tb\x01\x7f\xe9\n", 7, t) == 0 && memcmp(t[0], "a b                     ", 24) == 0, "unprintable: %.24s", t[0]);
	CHECK(xtext("x", 0, t) == 0 && memcmp(t[0], "                        ", 24) == 0, "nothing: a blank display");
	CHECK(xtext("a\nb\nc", 5, t) != 0, "three lines accepted");
	char big[X15_PANEL_TEXT_MAX + 1];
	memset(big, 'a', sizeof(big));
	CHECK(xtext(big, sizeof(big), t) != 0, "more than %d bytes accepted", X15_PANEL_TEXT_MAX);

	/* One newline at the end is taken (echo adds one); a form feed first asks for the
	 * display to be started again (a glitched display), as stock's ioctl 0x20004604. */
	CHECK(xtext("a\nb\n", 4, t) == 0 && t[0][0] == 'a' && t[1][0] == 'b' && !reinit, "a trailing newline");
	CHECK(xtext("a\n\n", 3, t) == 0 && t[1][0] == ' ', "an empty second line and a trailing newline");
	CHECK(xtext("\fa\nb", 4, t) == 0 && reinit && t[0][0] == 'a' && t[1][0] == 'b', "a form feed first: reinit %d", reinit);
	CHECK(xtext("a\fb", 3, t) == 0 && !reinit && t[0][1] == ' ', "a form feed elsewhere is a space");

	/* Between characters the core lets others run (io->pause), when it is given. */
	io.pause = pause_;
	pauses = 0;
	x15_panel_show(&io, line);
	CHECK(pauses == 48, "%d pauses, want one a character", pauses);
	io.pause = NULL;

	if (failures)
		return 1;
	return 0;
}
