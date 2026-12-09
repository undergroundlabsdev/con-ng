// SPDX-License-Identifier: GPL-2.0-only
/*
 * Host unit test for the hand-over of boot arguments to a kernel started by kexec.
 * The kernel source file is included directly, so the code tested is the code that
 * goes into the kernel. Built and run by tests/test_x15_handover.sh.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../br-external/board/con-ng/linux-overlay/arch/mips/alchemy/x15-handover.c"

static int failures;

#define CHECK(cond) do { \
	if (!(cond)) { printf("FAIL: %s:%d: %s\n", __FILE__, __LINE__, #cond); failures++; } \
} while (0)

#define BASE 0x800ff000UL
#define FW "root=/dev/hda root=/dev/hda5 console=ttyAU0,9600 " \
	   "ethaddr=00:80:a3:00:00:01  eth1addr=00:80:a3:00:00:02"

static char *page;		/* heap, so the sanitizer sees any access outside it */
static size_t page_size;

/* Follow a pointer as the next kernel would: it sees the buffer at BASE. */
static const char *at(unsigned long addr)
{
	if (addr < BASE || addr >= BASE + page_size) {
		printf("FAIL: address %#lx is outside the hand-over buffer\n", addr);
		failures++;
		return "";
	}
	return page + (addr - BASE);
}

/* The tables hold 32-bit words: pointers of the MIPS32 kernel that reads them. */
static unsigned long word(unsigned long table, int i)
{
	unsigned int v;

	memcpy(&v, at(table + 4 * i), 4);
	return v;
}

static void test_cmdline(void)
{
	char out[256];

	CHECK(x15_handover_cmdline(out, sizeof(out), "kexec console=ttyS1,9600 x15.rescue", FW) == 0);
	CHECK(strcmp(out, "console=ttyS1,9600 x15.rescue "
			  "ethaddr=00:80:a3:00:00:01 eth1addr=00:80:a3:00:00:02") == 0);
	/* the caller's own address wins; nothing else is carried (no root=, no console=) */
	CHECK(x15_handover_cmdline(out, sizeof(out), "kexec ethaddr=02:00:00:00:00:09", FW) == 0);
	CHECK(strcmp(out, "ethaddr=02:00:00:00:00:09 eth1addr=00:80:a3:00:00:02") == 0);
	CHECK(x15_handover_cmdline(out, sizeof(out), "kexec ", FW) == 0);
	CHECK(strcmp(out, "ethaddr=00:80:a3:00:00:01 eth1addr=00:80:a3:00:00:02") == 0);
	/* spaces in what kexec-tools passes collapse; a firmware line without addresses adds nothing */
	CHECK(x15_handover_cmdline(out, sizeof(out), "kexec   a   b  ", "console=ttyAU0,9600") == 0);
	CHECK(strcmp(out, "a b") == 0);
	/* "xethaddr=" is not the key, and "ethaddr=" inside "eth1addr=" is not either */
	CHECK(x15_handover_cmdline(out, sizeof(out), "kexec xethaddr=1", "eth1addr=00:80:a3:00:00:02") == 0);
	CHECK(strcmp(out, "xethaddr=1 eth1addr=00:80:a3:00:00:02") == 0);

	CHECK(x15_handover_cmdline(out, sizeof(out), "console=ttyS1", FW) == -1);	/* no prefix */
	CHECK(x15_handover_cmdline(out, sizeof(out), "kexec", FW) == -1);
	CHECK(x15_handover_cmdline(out, 8, "kexec console=ttyS1,9600", FW) == -1);
	CHECK(x15_handover_cmdline(NULL, 8, "kexec ", FW) == -1);
	CHECK(x15_handover_cmdline(out, sizeof(out), NULL, FW) == -1);
	CHECK(x15_handover_cmdline(out, sizeof(out), "kexec ", NULL) == -1);
}

/* The result must fit exactly: one byte less is a refusal, and nothing past SIZE is written. */
static void test_cmdline_exact_fit(void)
{
	const char *want = "a ethaddr=00:80:a3:00:00:01 eth1addr=00:80:a3:00:00:02";
	size_t need = strlen(want) + 1;
	char *out = malloc(need);

	CHECK(x15_handover_cmdline(out, need, "kexec a", FW) == 0);
	CHECK(strcmp(out, want) == 0);
	free(out);
	out = malloc(need - 1);
	CHECK(x15_handover_cmdline(out, need - 1, "kexec a", FW) == -1);
	free(out);
}

static void use_page(size_t size)
{
	free(page);
	page_size = size;
	page = malloc(size ? size : 1);
	memset(page, 0x55, size ? size : 1);
}

static void test_build(void)
{
	struct x15_handover h;

	use_page(X15_HANDOVER_SIZE);
	CHECK(x15_handover_build(page, page_size, BASE, "console=ttyS1,9600  x15.rescue",
				 134217728UL, &h) == 0);
	CHECK(h.argc == 3);
	CHECK(word(h.argv, 0) == 0);					/* argv[0] is skipped */
	CHECK(strcmp(at(word(h.argv, 1)), "console=ttyS1,9600") == 0);
	CHECK(strcmp(at(word(h.argv, 2)), "x15.rescue") == 0);
	CHECK(word(h.argv, 3) == 0);
	CHECK(strcmp(at(word(h.envp, 0)), "memsize=134217728") == 0);
	CHECK(word(h.envp, 1) == 0);
	CHECK(h.argv >= BASE && h.envp >= BASE && h.argv % 4 == 0 && h.envp % 4 == 0);

	CHECK(x15_handover_build(page, page_size, BASE, "", 67108864UL, &h) == 0);
	CHECK(h.argc == 1 && word(h.argv, 0) == 0 && word(h.argv, 1) == 0);
	CHECK(strcmp(at(word(h.envp, 0)), "memsize=67108864") == 0);
	CHECK(x15_handover_build(page, page_size, BASE, "   ", 0UL, &h) == 0);
	CHECK(h.argc == 1 && strcmp(at(word(h.envp, 0)), "memsize=0") == 0);
}

/* Every size: either a complete, correct layout or -1 with the buffer zeroed. */
static void test_build_sizes(void)
{
	static const size_t sizes[] = { 0, 1, 7, 8, 28, 59, 60, 61, 4096 };
	const char *cmdline = "one two three";
	struct x15_handover h;
	size_t i, j, smallest_ok = 0;

	for (i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
		use_page(sizes[i]);
		if (x15_handover_build(page, page_size, BASE, cmdline, 134217728UL, &h) == 0) {
			if (!smallest_ok)
				smallest_ok = sizes[i];
			CHECK(h.argc == 4);
			CHECK(strcmp(at(word(h.argv, 3)), "three") == 0);
			CHECK(strcmp(at(word(h.envp, 0)), "memsize=134217728") == 0);
		} else {
			for (j = 0; j < page_size; j++)
				CHECK(page[j] == 0);		/* zeroed, not half-built */
		}
	}
	/* 5 + 2 table words (28 bytes), "one\0two\0three\0" (14), "memsize=134217728\0" (18) */
	CHECK(smallest_ok == 60);
}

static void test_build_refusals(void)
{
	struct x15_handover h;
	char *big = malloc(5000);

	memset(big, 'a', 4999);
	big[4999] = 0;
	use_page(X15_HANDOVER_SIZE);
	CHECK(x15_handover_build(page, page_size, BASE, big, 134217728UL, &h) == -1);
	CHECK(x15_handover_build(NULL, 0, BASE, "", 1, &h) == -1);
	CHECK(x15_handover_build(page, page_size, BASE, NULL, 1, &h) == -1);
	CHECK(x15_handover_build(page, page_size, BASE, "", 1, NULL) == -1);
	free(big);
}

/*
 * What the kexec hook keeps between "load" and "execute". A load that fails must leave the
 * hand-over of the load before it (or the default made at boot) in force: the kernel
 * keeps the earlier image loaded in that case, and it must not be started with nothing.
 */
static void test_prepare_all_or_nothing(void)
{
	static struct x15_handover_state st, work, saved;
	static char cmdline[8192], big[5000];

	memset(big, 'a', sizeof(big) - 1);
	memcpy(big, "kexec ", 6);

	CHECK(st.valid == 0);
	CHECK(x15_handover_prepare(&st, &work, cmdline, sizeof(cmdline), "kexec console=ttyS1,9600",
				   FW, 134217728UL, BASE) == 0);
	CHECK(st.valid == 1 && st.args.argc == 4);
	CHECK(st.args.argv == BASE);
	CHECK(strcmp(cmdline, "console=ttyS1,9600 ethaddr=00:80:a3:00:00:01 eth1addr=00:80:a3:00:00:02") == 0);
	CHECK(memcmp(st.page + 4, "\0\0\0\0", 4) != 0);		/* argv[1] points somewhere */

	memcpy(&saved, &st, sizeof(st));
	CHECK(x15_handover_prepare(&st, &work, cmdline, sizeof(cmdline), "no prefix", FW,
				   134217728UL, BASE) == -1);
	CHECK(memcmp(&saved, &st, sizeof(st)) == 0);
	CHECK(x15_handover_prepare(&st, &work, cmdline, sizeof(cmdline), big, FW,
				   134217728UL, BASE) == -1);		/* does not fit the page */
	CHECK(memcmp(&saved, &st, sizeof(st)) == 0);
	CHECK(x15_handover_prepare(&st, &work, cmdline, 8, "kexec console=ttyS1,9600", FW,
				   134217728UL, BASE) == -1);		/* does not fit the buffer */
	CHECK(memcmp(&saved, &st, sizeof(st)) == 0);
	CHECK(x15_handover_prepare(&st, NULL, cmdline, sizeof(cmdline), "kexec a", FW, 1, BASE) == -1);
	CHECK(x15_handover_prepare(NULL, &work, cmdline, sizeof(cmdline), "kexec a", FW, 1, BASE) == -1);
	CHECK(memcmp(&saved, &st, sizeof(st)) == 0);

	CHECK(x15_handover_prepare(&st, &work, cmdline, sizeof(cmdline), "kexec x15.rescue", FW,
				   134217728UL, BASE) == 0);
	CHECK(st.valid == 1 && memcmp(&saved, &st, sizeof(st)) != 0);
	CHECK(strncmp(cmdline, "x15.rescue ", 11) == 0);
}

int main(void)
{
	test_prepare_all_or_nothing();
	test_cmdline();
	test_cmdline_exact_fit();
	test_build();
	test_build_sizes();
	test_build_refusals();
	free(page);
	if (failures) {
		printf("%d check(s) failed\n", failures);
		return 1;
	}
	return 0;
}
