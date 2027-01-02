// SPDX-License-Identifier: GPL-2.0-only
/*
 * Host unit test of the ACM7000's key flash core: the kernel source file is included directly and runs against
 * acm_spi_model.h. After every case all 32 MiB are compared: nothing outside the one place may have
 * changed, whatever state the chip was in and wherever the power went.
 */
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef CORE
#define CORE "../br-external/board/opengear-acm7000/linux-overlay/drivers/misc/acm-keyflash-core.c"
#endif
#include CORE
#include "acm_spi_model.h"

static int failures, checks;
#define CHECK(c) do { checks++; if (!(c)) { printf("FAIL: %s:%d: %s\n", __FILE__, __LINE__, #c); if (++failures > 20) exit(1); } } while (0)

static unsigned char cells[MODEL_SIZE], before[MODEL_SIZE];
static jmp_buf cut;
static int bus_dead;
static unsigned int rnd(void) { return (unsigned int)rand(); }
static void off(void) { longjmp(cut, 1); }

static int cmd(void *ctx, const unsigned char *out, unsigned int nout, unsigned char *in, unsigned int nin)
{
	(void)ctx;
	if (bus_dead)
		return -1;
	model_select();
	while (nout--)
		model_byte(*out++);
	while (nin--)
		*in++ = model_byte(0);
	model_deselect();
	return 0;
}
static void delay(void *ctx, unsigned int us) { (void)ctx; model_time(us); }

static struct acm_kf_io io;
static const unsigned int at[2] = { 0x1800000, 0x1b00000 };
#define P(p) (cells + at[p])

/* The chip as found: the boot loader and the rest full of something, the places zeros. */
static void chip(void)
{
	static int made;
	unsigned int i;

	if (!made) {
		for (i = 0; i < MODEL_SIZE; i++)
			before[i] = (unsigned char)(i * 2654435761u >> 24) | 1;
		for (i = 0; i < 2; i++)
			memset(before + at[i], 0, 0x10000);
		memcpy(cells, before, MODEL_SIZE);
		made = 1;
	}
	for (i = 0; i < 2; i++)
		memcpy(cells + at[i], before + at[i], 0x10000);
	/* (elsewhere nothing changes: whole() has seen to that, or put it back) */
	model_new(cells);
	m.random = rnd;
	m.off = off;
	bus_dead = 0;
	io = (struct acm_kf_io){ .cmd = cmd, .delay_us = delay };
}
/* All but place P is as it was (P 2: both are). */
static void whole(int line, unsigned int p)
{
	unsigned int i, from = 0;

	checks++;
	for (i = 0; i <= 2; i++) {
		unsigned int to = i < 2 ? at[i] : MODEL_SIZE;

		if (i < 2 && i != p)
			continue;
		if (memcmp(cells + from, before + from, to - from)) {
			printf("FAIL: line %d: something outside place %u changed (%06x to %06x)\n", line, p, from, to);
			failures++;
			memcpy(cells + from, before + from, to - from);
		}
		from = to + 0x10000;
	}
	if (m.outside) {
		printf("FAIL: line %d: a write outside the places, or a command that is not one of the driver's\n", line);
		failures++;
		m.outside = 0;
	}
}
#define WHOLE(p) whole(__LINE__, p)
static int all(unsigned int p, unsigned char v)
{
	unsigned int i;

	for (i = 0; i < 0x10000 && P(p)[i] == v; i++)
		;
	return i == 0x10000;
}

static void test_good(void)
{
	unsigned char b[300], r[300];
	struct acm_kf_chip c;
	unsigned int p, i;

	for (i = 0; i < 300; i++)
		b[i] = (unsigned char)(i * 7 + 3);
	for (p = 0; p < 2; p++) {
		chip();
		CHECK(acm_kf_check(&io, p, &c) == 0 && c.flags == 0x81 && c.status == 0x1e);
		CHECK(acm_kf_holds(&io, p) == ACM_KF_ZEROS);
		CHECK(acm_kf_program(&io, p, 0, b, 16) == ACM_KF_EUSED && !m.changes);
		CHECK(acm_kf_erase(&io, p, 0) == 0 && all(p, 0xff) && m.changes == 1);
		CHECK(acm_kf_holds(&io, p) == ACM_KF_ERASED);
		WHOLE(p);
		CHECK(acm_kf_program(&io, p, 0, mark, 16) == 0);
		CHECK(acm_kf_holds(&io, p) == ACM_KF_OURS);
		CHECK(acm_kf_program(&io, p, 16, b, 240) == 0);
		CHECK(acm_kf_program(&io, p, 0xff00, b, 256) == 0);
		CHECK(acm_kf_read(&io, p, 0, r, 256) == 0 && !memcmp(r, mark, 16) && !memcmp(r + 16, b, 240));
		CHECK(!memcmp(P(p) + 0xff00, b, 256) && P(p)[256] == 0xff && P(p)[0xfeff] == 0xff);
		/* the same again: nothing sent; zeros over anything; else refused */
		i = (unsigned int)m.changes;
		CHECK(acm_kf_program(&io, p, 16, b, 240) == 0 && m.changes == i);
		CHECK(acm_kf_program(&io, p, 17, b, 20) == ACM_KF_EUSED && m.changes == i);
		memset(r, 0, sizeof(r));
		CHECK(acm_kf_program(&io, p, 100, r, 50) == 0 && !P(p)[100] && !P(p)[149] && P(p)[99] == b[83] && P(p)[150] == b[134]);
		/* never erased again */
		i = (unsigned int)m.changes;
		CHECK(acm_kf_erase(&io, p, 0) == ACM_KF_EUSED && acm_kf_erase(&io, p, 1) == ACM_KF_EUSED && m.changes == i);
		WHOLE(p);
		CHECK(io.began == io.ended && acm_kf_settle(&io) == 0);
	}
}

static void test_bounds(void)
{
	unsigned char b[300] = { 1 };
	struct acm_kf_chip c;

	chip();
	CHECK(acm_kf_erase(&io, 0, 0) == 0);
	m.changes = 0;
	CHECK(acm_kf_erase(&io, 2, 1) == ACM_KF_EPLACE && acm_kf_erase(&io, ~0u, 1) == ACM_KF_EPLACE);
	CHECK(acm_kf_program(&io, 2, 0, b, 1) == ACM_KF_EPLACE);
	CHECK(acm_kf_program(&io, 0, 0x10000, b, 1) == ACM_KF_EPLACE);
	CHECK(acm_kf_program(&io, 0, 0xfff0, b, 17) == ACM_KF_EPLACE);
	CHECK(acm_kf_program(&io, 0, 1, b, 256) == ACM_KF_EPLACE);	/* over the page's end */
	CHECK(acm_kf_program(&io, 0, 250, b, 7) == ACM_KF_EPLACE);
	CHECK(acm_kf_program(&io, 0, 0, b, 0) == ACM_KF_EPLACE && acm_kf_program(&io, 0, 0, b, 300) == ACM_KF_EPLACE);
	CHECK(acm_kf_read(&io, 2, 0, b, 1) == ACM_KF_EPLACE && acm_kf_read(&io, 0, 0xffff, b, 2) == ACM_KF_EPLACE);
	CHECK(acm_kf_read(&io, 0, ~0u, b, 2) == ACM_KF_EPLACE && acm_kf_check(&io, 2, &c) == ACM_KF_EPLACE && acm_kf_holds(&io, 9) == ACM_KF_EPLACE);
	CHECK(!m.changes);
	WHOLE(0);
}

/* A chip in any state but the good one: nothing is sent that changes a cell. */
static void refused(int line, int want, unsigned int p)
{
	unsigned char b[16] = { 1, 2, 3 };
	int e;

	m.changes = m.sent[0x02] = m.sent[0xd8] = 0;
	memset(P(p), 0xff, 0x10000);
	e = acm_kf_program(&io, p, 64, b, 16);
	checks++;
	if (e != want || m.changes || m.sent[0x02]) {
		printf("FAIL: line %d: a write gave %d (%s), %lu changes, 02 sent %lu times\n", line, e, acm_kf_why(e), m.changes, m.sent[0x02]);
		failures++;
	}
	e = acm_kf_erase(&io, p, 0);
	checks++;
	if (e != want || m.changes || m.sent[0xd8]) {
		printf("FAIL: line %d: an erase gave %d (%s), %lu changes, D8 sent %lu times\n", line, e, acm_kf_why(e), m.changes, m.sent[0xd8]);
		failures++;
	}
	whole(line, p);
}
#define REFUSED(want, p) refused(__LINE__, want, p)

static void test_guards(void)
{
	static const unsigned char free_sr[] = { 0x00, 0x04, 0x1c, 0x24, 0x38, 0x3c, 0x60 };
	static const unsigned char prot_sr[] = { 0x44, 0x4c, 0x7c, 0x68, 0x6c, 0x5c };
	unsigned int p, i;

	for (p = 0; p < 2; p++) {
		chip(); m.four = 0; REFUSED(ACM_KF_EMODE, p);
		for (i = 0; i < 3; i++) {
			chip(); m.id[i] ^= 1; REFUSED(ACM_KF_EID, p);
		}
		chip(); bus_dead = 1; REFUSED(ACM_KF_EBUS, p);
		for (i = 1; i < 6; i++) {
			if (i == 2)
				continue;
			chip(); m.errors = (unsigned char)(1 << i); REFUSED(ACM_KF_EFLAGS, p);
		}
		chip(); m.errors = 0x40; REFUSED(ACM_KF_EBUSY, p);
		chip(); m.errors = 0x04; REFUSED(ACM_KF_EBUSY, p);
		chip(); m.sr |= 1; REFUSED(ACM_KF_EBUSY, p);
		chip(); m.busy = 1 << 30; m.hang = 1; REFUSED(ACM_KF_EID, p);	/* (at work it does not say what it is) */
		chip(); m.sr &= ~2; m.ignore_wren = 1; REFUSED(ACM_KF_EWEL, p);
		for (i = 0; i < sizeof(prot_sr); i++) {
			struct acm_kf_chip c;

			chip(); m.sr = prot_sr[i];
			CHECK(!!model_protected(at[p]) == (acm_kf_check(&io, p, &c) == ACM_KF_EPROT));
			if (model_protected(at[p]))
				REFUSED(ACM_KF_EPROT, p);
		}
		for (i = 0; i < sizeof(free_sr); i++) {
			chip(); m.sr = free_sr[i];
			CHECK(acm_kf_erase(&io, p, 0) == (model_protected(at[p]) ? ACM_KF_EPROT : 0) && !(m.errors));
			WHOLE(p);
		}
	}
	/* every status there is: the driver's reckoning of the protection is the chip's */
	for (i = 0; i < 256; i++) {
		struct acm_kf_chip c;

		chip(); m.sr = (unsigned char)i & ~1;
		for (p = 0; p < 2; p++)
			CHECK((acm_kf_check(&io, p, &c) == ACM_KF_EPROT) == !!model_protected(at[p]));
	}
}

/* The mode changes between the look and the command, or the chip between two commands: seen before 02 and D8. */
static int when;
static int cmd_turns(void *ctx, const unsigned char *out, unsigned int nout, unsigned char *in, unsigned int nin)
{
	int r = cmd(ctx, out, nout, in, nin);

	if (out[0] == 0x06 && when == 1)
		m.four = 0;
	if (out[0] == 0x06 && when == 2)
		m.sr |= 0x40;			/* (all but the lowest 8 MiB and more) */
	return r;
}
static void test_last_look(void)
{
	for (when = 1; when <= 2; when++) {
		chip(); io.cmd = cmd_turns;
		REFUSED(when == 1 ? ACM_KF_EMODE : ACM_KF_EPROT, 0);
		CHECK(m.sent[0x04] >= 1 && !(m.sr & 2));
	}
}

static void test_holds(void)
{
	unsigned int i;

	chip();
	P(0)[0xffff] = 1;		/* one bit at the end of zeros: somebody's */
	CHECK(acm_kf_holds(&io, 0) == ACM_KF_OTHER && acm_kf_erase(&io, 0, 0) == ACM_KF_EUSED && !m.changes);
	CHECK(acm_kf_holds(&io, 1) == ACM_KF_ZEROS);
	memset(P(0), 0xff, 0x10000); P(0)[0x8000] = 0xfe;
	CHECK(acm_kf_holds(&io, 0) == ACM_KF_OTHER && acm_kf_erase(&io, 0, 0) == ACM_KF_EUSED && !m.changes);
	CHECK(acm_kf_erase(&io, 0, 1) == 0 && all(0, 0xff));	/* con-key's note says that it is a cut erase */
	/* the mark cut off after each byte, and in it */
	for (i = 1; i < 16; i++) {
		chip(); memset(P(0), 0xff, 0x10000);
		memcpy(P(0), mark, i); P(0)[i] = mark[i] | 0x81;
		CHECK(acm_kf_holds(&io, 0) == (i < 15 || P(0)[15] ? ACM_KF_BEGUN : ACM_KF_OURS));
		CHECK(acm_kf_program(&io, 0, 0, mark, 16) == 0 && acm_kf_holds(&io, 0) == ACM_KF_OURS);
		WHOLE(0);
	}
	chip(); memset(P(0), 0xff, 0x10000); memcpy(P(0), mark, 5);
	CHECK(acm_kf_erase(&io, 0, 0) == 0 && all(0, 0xff));
	memcpy(P(0), mark, 5); P(0)[300] = 0;
	CHECK(acm_kf_holds(&io, 0) == ACM_KF_OTHER);
	memcpy(P(0), mark, 16); P(0)[300] = 5;
	m.changes = 0;
	CHECK(acm_kf_holds(&io, 0) == ACM_KF_OURS && acm_kf_erase(&io, 0, 1) == ACM_KF_EUSED && !m.changes);
}

static void test_faults(void)
{
	unsigned char b[32] = { 9, 8, 7 };

	chip(); m.fail = 1;
	CHECK(acm_kf_erase(&io, 0, 0) == ACM_KF_EFAIL && !(m.sr & 2));
	CHECK(acm_kf_erase(&io, 0, 0) == ACM_KF_EFLAGS);	/* and nothing more until the power was off */
	model_power_on();
	CHECK(acm_kf_erase(&io, 0, 0) == 0);
	m.fail = 1;
	CHECK(acm_kf_program(&io, 0, 0, b, 32) == ACM_KF_EFAIL);
	WHOLE(0);
	chip(); m.bad = (int)at[1] + 0x7777;
	CHECK(acm_kf_erase(&io, 1, 0) == ACM_KF_EVERIFY);
	chip(); CHECK(acm_kf_erase(&io, 1, 0) == 0); m.bad = (int)at[1] + 1;
	CHECK(acm_kf_program(&io, 1, 0, b, 32) == ACM_KF_EVERIFY);
	WHOLE(1);
	/* slow: inside the limits, and past them */
	chip(); m.erase_us = 3000000; m.program_us = 5000;
	CHECK(acm_kf_erase(&io, 0, 0) == 0 && acm_kf_program(&io, 0, 0, b, 32) == 0);
	chip(); m.hang = 1;
	CHECK(acm_kf_erase(&io, 0, 0) == ACM_KF_ESTUCK && io.began != io.ended);
	m.changes = 0;
	CHECK(acm_kf_program(&io, 1, 0, b, 32) < 0 && acm_kf_erase(&io, 1, 0) < 0 && !m.changes);
	CHECK(acm_kf_settle(&io) == ACM_KF_ESTUCK);
	m.hang = 0;
	CHECK(acm_kf_settle(&io) == 0 && io.began == io.ended && all(0, 0xff));
	/* a restart asks a chip that nobody wrote nothing */
	chip();
	CHECK(acm_kf_settle(&io) == 0 && !m.sent[0x70]);
	WHOLE(2);
}

/* The power goes in the middle of each change of a place's first life, in every way; then once more from there. */
static int free_slot(const unsigned char *b, unsigned int n)
{
	while (n && *b == 0xff)
		b++, n--;
	return !n;
}
static int life(unsigned int p, int note)
{
	unsigned char rec[432], r[16];
	int is = acm_kf_holds(&io, p), err = 0;
	unsigned int i;

	memset(rec, 0x5a, sizeof(rec));
	if (is != ACM_KF_OURS && (is != ACM_KF_ERASED || note))
		err = is == ACM_KF_BEGUN && !note ? 0 : acm_kf_erase(&io, p, note);
	if (err)
		return err;
	if (acm_kf_read(&io, p, 0, r, 16))
		return 1;
	if (memcmp(r, mark, 16)) {
		err = acm_kf_program(&io, p, 0, mark, 16);
		if (err)
			return err;
	}
	for (i = 0; i < 100; i++)	/* the next slot that is free */
		if (free_slot(P(p) + 512 * i + (i ? 0 : 16), i ? 512 : 496))
			break;
	memset(rec, 0x5a, sizeof(rec));
	err = acm_kf_program(&io, p, 512 * i + 16, rec, 240);
	return err ? err : acm_kf_program(&io, p, 512 * i + 256, rec, 192);
}
static void test_cuts(void)
{
	static unsigned int p, round;	/* (they outlive the longjmp) */
	static int n, kind, second, erasing, cuts;

	for (p = 0; p < 2; p++)
	for (kind = 0; kind < CUT_KINDS; kind++)
	for (n = 0; n < 4; n++)
	for (second = -1; second < 4; second++) {
		erasing = cuts = 0;
		chip();
		m.kind = kind; m.left = n;
		for (round = 0; round < 3; round++) {
			if (!setjmp(cut)) {
				CHECK(life(p, erasing) == 0);
				break;
			}
			erasing = m.erasing;	/* (what con-key's note says) */
			cuts++;
			io.began = io.ended = 0;
			model_power_on();
			WHOLE(p);
			if (cuts == 1 && second >= 0) {
				m.kind = (kind + second) % CUT_KINDS; m.left = second;
			}
		}
		CHECK(cuts == (second < 0 ? 1 : 2) || second > 0);
		CHECK(acm_kf_holds(&io, p) == ACM_KF_OURS);
		WHOLE(p);
	}
}

int main(void)
{
	int e;

	test_good();
	test_bounds();
	test_guards();
	test_last_look();
	test_holds();
	test_faults();
	test_cuts();
	for (e = -12; e <= 0; e++)
		CHECK(strcmp(acm_kf_why(e), "unknown") && strlen(acm_kf_why(e)) < 48);
	CHECK(!strcmp(acm_kf_why(1), "unknown"));
	if (failures)
		return 1;
	printf("%d checks\n", checks);
	return 0;
}
