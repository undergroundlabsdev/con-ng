// SPDX-License-Identifier: GPL-2.0-only
/*
 * Runs image.bin's boot stub (br-external/board/opengear-im42xx/imagebin/boot-stub.S) under
 * qemu-arm, as gofsk would start it, and checks what it leaves: the banner (and, when it finds
 * no image, its line) written to the UART's transmit register in order, which of the three
 * places it took, the payload moved and the window zero-filled, a RAM image's magic cleared and
 * the whole image copied to the stash, the command line tag, the registers it starts the kernel
 * with.
 *
 *   imagebin_stub_harness STUB.BIN BOOT-BANNER.TXT
 *
 * STUB.BIN is the stub as make-imagebin.sh --stub assembles it (its kernel-part length 0). Its
 * words are pointed at this program's buffers: +8 dest, +12 window, +16 zoff (at fake_kernel,
 * which records r0-r2 and returns here), +20 uart, +24 kpart (the stub and 512 bytes of a fake
 * zImage after it), +28 stash, +36.. the three places' addresses and limits. The "kernel part"
 * an image must hold is those bytes as patched, exactly what gofsk would have copied to 0x8000.
 * The fake UART is a read-only page whose line status says "transmit holding register empty";
 * each store to its transmit register faults, and the SIGSEGV handler records the byte and
 * steps over the instruction. The three cp15 instructions (instruction cache on) are undefined
 * in user mode and are made no-ops.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <sys/mman.h>
#include <ucontext.h>
#include <unistd.h>

#define CRAMFS_MAGIC 0x28cd3d45u
#define STUB_MAGIC 0x42534e43u
#define ATAG_CORE 0x54410001u
#define ATAG_MEM 0x54410002u
#define ATAG_CMDLINE 0x54410009u
#define MACHINE 0x451u
#define WINDOW (1u << 20)
#define ZEXTRA 512u            /* the fake zImage after the stub */
#define PLACE (3u << 20)       /* each place's buffer */
#define STASH (16u << 20)
#define NET 0
#define FLASH 1
#define USB 2
#define CONSOLE " console=ttyAM0,115200"
#define MEM " mem=48M"
#define INITRD " initrd=0x01000000,8M"
#define NOTHING "con-ng: no image.bin that holds this kernel at 0x00400000, 0x03240000 or 0x02000000\r\n"

uint32_t results[3];
void run_stub(void *stub, uint32_t machine, uint32_t *atags);
void fake_kernel(void);

__asm__(".text\n"
        ".globl fake_kernel\n"
        "fake_kernel:\n"
        "  ldr r3, =results\n"
        "  stmia r3, {r0, r1, r2}\n"
        "  ldmfd sp!, {r4-r11, pc}\n"
        "  .ltorg\n"
        ".globl run_stub\n"
        "run_stub:\n"
        "  stmfd sp!, {r4-r11, lr}\n"
        "  mov r3, r0\n"
        "  mov r0, #0\n"
        "  mov pc, r3\n");

static int failures;
static uint8_t stub_image[4096];
static size_t stub_len;

#define CHECK(cond, ...)                                                                       \
    do {                                                                                       \
        if (!(cond)) {                                                                         \
            printf("FAIL: " __VA_ARGS__);                                                      \
            printf("\n");                                                                      \
            failures++;                                                                        \
        }                                                                                      \
    } while (0)

static uint32_t *atags;
static uint8_t *place[3], *dest, *stash, *big;
static uint32_t limit[3];
static uint8_t *code;   /* the stub as run, and its fake zImage */
static uint32_t kpart;
static uint8_t *uart;
static char sent[8192], want_banner[4096];
static size_t nsent, uart_errors;

/* A store to the fake UART: record the byte if it went to the transmit register (+4). */
static void on_segv(int sig, siginfo_t *si, void *ctx)
{
    (void)sig;
    mcontext_t *mc = &((ucontext_t *)ctx)->uc_mcontext;
    uint32_t insn = *(uint32_t *)mc->arm_pc;
    unsigned long *regs = &mc->arm_r0; /* r0-r10, fp, ip, sp, lr, pc follow in order */
    if ((uint8_t *)si->si_addr != uart + 4 || (insn & 0x0c100000) != 0x04000000 || nsent >= sizeof(sent)) {
        uart_errors++;
        if (uart_errors > 10)
            _exit(3);
    } else {
        sent[nsent++] = (char)(regs[(insn >> 12) & 0xf] & 0xff);
    }
    mc->arm_pc += 4;
}

/* The stub, its words pointed at the buffers, the fake zImage after it. kp: the kernel-part
 * length to write (kpart, or 0 for "not written by the build"). */
static void load_stub(uint32_t kp)
{
    memcpy(code, stub_image, stub_len);
    for (uint32_t i = 0; i < ZEXTRA; i++)
        code[stub_len + i] = (uint8_t)(i * 13 + 5);
    uint32_t *w = (uint32_t *)code;
    w[2] = (uint32_t)(uintptr_t)dest;
    w[3] = WINDOW;
    w[4] = (uint32_t)(uintptr_t)fake_kernel - (uint32_t)(uintptr_t)code;
    w[5] = (uint32_t)(uintptr_t)uart;
    w[6] = kp;
    w[7] = (uint32_t)(uintptr_t)stash;
    for (int p = 0; p < 3; p++) {
        w[9 + 4 * p] = (uint32_t)(uintptr_t)place[p];
        w[10 + 4 * p] = limit[p];
    }
    /* The cp15 accesses are among the first instructions after the words and the version. */
    for (size_t i = 37; i < 64; i++)
        if ((w[i] & 0x0f000f10) == 0x0e000f10 && ((w[i] >> 16) & 0xf) == 1) /* mrc/mcr p15, c1 */
            w[i] = 0xe1a00000;                                             /* mov r0, r0 */
    __builtin___clear_cache((char *)code, (char *)code + 8192);
}

static uint32_t *put_tag(uint32_t *t, uint32_t tag, uint32_t words, const void *body)
{
    t[0] = words;
    t[1] = tag;
    if (body)
        memcpy(t + 2, body, (words - 2) * 4);
    return t + words;
}

static void put_cmdline_tag(uint32_t **t, const char *s)
{
    uint32_t words = 2 + (strlen(s) + 1 + 3) / 4;
    memset(*t, 0, words * 4);
    (*t)[0] = words;
    (*t)[1] = ATAG_CMDLINE;
    strcpy((char *)(*t + 2), s);
    *t += words;
}

/* U-Boot's list: core, mem, then the command line if cmdline is not NULL, then none. */
static void uboot_atags(const char *cmdline, int cmdline_first)
{
    uint32_t core[3] = {0, 0, 0}, mem[2] = {48u << 20, 0};
    memset(atags, 0, 8192);
    uint32_t *t = put_tag(atags, ATAG_CORE, 5, core);
    if (cmdline && cmdline_first)
        put_cmdline_tag(&t, cmdline);
    t = put_tag(t, ATAG_MEM, 4, mem);
    if (cmdline && !cmdline_first)
        put_cmdline_tag(&t, cmdline);
    t[0] = 0;
    t[1] = 0;
}

static const uint32_t *find_tag(uint32_t tag)
{
    const uint32_t *t = atags;
    while (t[0]) {
        if (t[1] == tag)
            return t;
        t += t[0];
    }
    return NULL;
}

/* An image at buf: magic, 8 + len, the payload (never a zero byte), then the kernel part,
 * which is code's (this stub's) unless foreign: then its last byte differs. Returns its
 * length. */
static uint32_t put_image(uint8_t *buf, uint32_t magic, uint32_t len, int foreign)
{
    ((uint32_t *)buf)[0] = magic;
    ((uint32_t *)buf)[1] = 8 + len;
    for (uint32_t i = 0; i < len; i++)
        buf[8 + i] = (uint8_t)(i * 7 + 1) | 1;
    memcpy(buf + 8 + len, code, kpart);
    if (foreign)
        buf[8 + len + kpart - 1] ^= 0x5a;
    return 8 + len + kpart;
}

static void clear_all(void)
{
    for (int p = 0; p < 3; p++)
        memset(place[p], 0, 64);
    memset(dest, 0xaa, WINDOW);
    memset(stash, 0xaa, 64);
}

static void run(const char *name, int nothing)
{
    memset(results, 0xee, sizeof(results));
    nsent = 0;
    uart_errors = 0;
    run_stub(code, MACHINE, atags);
    char want[8192];
    snprintf(want, sizeof(want), "%s%s", want_banner, nothing ? NOTHING : "");
    CHECK(uart_errors == 0, "%s: %zu stores to the UART outside its transmit register", name, uart_errors);
    CHECK(nsent == strlen(want) && memcmp(sent, want, nsent) == 0,
          "%s: the UART got %zu bytes, not the %zu of the banner%s in order", name, nsent, strlen(want),
          nothing ? " and the no-image line" : "");
    CHECK(results[0] == 0 && results[1] == MACHINE && results[2] == (uint32_t)(uintptr_t)atags,
          "%s: kernel started with r0=%x r1=%x r2=%x", name, results[0], results[1], results[2]);
}

static int payload_moved(const uint8_t *hdr, uint32_t len)
{
    if (memcmp(dest, hdr + 8, len))
        return 0;
    for (uint32_t i = len; i < WINDOW; i++)
        if (dest[i])
            return 0;
    return 1;
}

static int dest_untouched(void)
{
    for (uint32_t i = 0; i < WINDOW; i++)
        if (dest[i] != 0xaa)
            return 0;
    return 1;
}

static int stash_untouched(void)
{
    for (uint32_t i = 0; i < 64; i++)
        if (stash[i] != 0xaa)
            return 0;
    return 1;
}

static void check_cmdline(const char *name, const char *want)
{
    const uint32_t *t = find_tag(ATAG_CMDLINE);
    CHECK(t != NULL, "%s: no command line tag", name);
    if (!t)
        return;
    const char *s = (const char *)(t + 2);
    CHECK(strcmp(s, want) == 0, "%s: command line '%s', want '%s'", name, s, want);
    CHECK(t[0] == 2 + (strlen(want) + 1 + 3) / 4, "%s: tag size %u words for %zu chars", name, t[0], strlen(want));
    if (t[1 + t[0]] != ATAG_MEM) /* else the "not last" case: the mem tag follows */
        CHECK(t[t[0]] == 0 && t[t[0] + 1] == 0, "%s: no ATAG_NONE after the command line", name);
    CHECK(find_tag(ATAG_MEM) != NULL, "%s: the mem tag is gone", name);
}

/* What the stub adds for a RAM image of n bytes. */
static const char *image_arg(uint32_t n)
{
    static char s[64];
    snprintf(s, sizeof(s), " con-ng.image=0x01800000,0x%08x", n);
    return s;
}

int main(int argc, char **argv)
{
    if (argc != 3) {
        fprintf(stderr, "usage: %s STUB.BIN BOOT-BANNER.TXT\n", argv[0]);
        return 2;
    }
    /* The banner as the stub must send it: a blank line, the lines with CRLF, a blank line. */
    FILE *b = fopen(argv[2], "r");
    if (!b) {
        perror(argv[2]);
        return 2;
    }
    char line[512];
    strcpy(want_banner, "\r\n");
    while (fgets(line, sizeof(line), b)) {
        line[strcspn(line, "\n")] = 0;
        strcat(want_banner, line);
        strcat(want_banner, "\r\n");
    }
    strcat(want_banner, "\r\n");
    fclose(b);
    uart = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    code = mmap(NULL, 8192, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (uart == MAP_FAILED || code == MAP_FAILED) {
        perror("mmap");
        return 2;
    }
    uart[0x14] = 0x60; /* line status: transmitter empty, holding register empty */
    mprotect(uart, 4096, PROT_READ);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = on_segv;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGSEGV, &sa, NULL);
    FILE *f = fopen(argv[1], "rb");
    if (!f) {
        perror(argv[1]);
        return 2;
    }
    stub_len = fread(stub_image, 1, sizeof(stub_image), f);
    fclose(f);
    const uint32_t *sw = (const uint32_t *)stub_image;
    if (stub_len < 256 || stub_len >= sizeof(stub_image) || sw[4] != stub_len || sw[1] != STUB_MAGIC ||
        sw[6] != 0 || sw[8] != 3) {
        fprintf(stderr, "%s: %zu bytes, not the stub as assembled (zImage offset, magic, kpart 0, 3 places)\n",
                argv[1], stub_len);
        return 2;
    }
    kpart = (uint32_t)stub_len + ZEXTRA;
    for (int p = 0; p < 3; p++) {
        place[p] = malloc(PLACE);
        limit[p] = (uint32_t)(uintptr_t)place[p] + PLACE;
    }
    dest = malloc(WINDOW);
    big = malloc(STASH + PLACE);
    stash = big;
    atags = aligned_alloc(4, 8192);
    const char *recovery = "console=ttyAM0,115200 mem=48M initrd=0x400000,8M root=/dev/ram0";
    const char *usb = "console=ttyAM0,115200 mem=48M initrd=0x2000000,16M root=/dev/ram0";
    char want[2048];
    uint32_t n;

    /* 1. Network recovery: the TFTP copy is taken (the flash holds stock's); moved, stashed,
     *    its magic cleared; the boot tag and the image's range on the command line. */
    load_stub(kpart);
    clear_all();
    n = put_image(place[NET], CRAMFS_MAGIC, 300004, 0);
    put_image(place[FLASH], CRAMFS_MAGIC, 4096, 1);
    uboot_atags(recovery, 0);
    run("recovery", 0);
    CHECK(memcmp(dest, place[NET] + 8, 300004) == 0, "recovery: payload not moved");
    CHECK(((uint32_t *)place[NET])[0] == 0, "recovery: the TFTP copy's magic was not cleared");
    CHECK(((uint32_t *)stash)[0] == CRAMFS_MAGIC && memcmp(stash + 4, place[NET] + 4, n - 4) == 0,
          "recovery: the image was not copied to the stash whole");
    CHECK(((uint32_t *)place[FLASH])[0] == CRAMFS_MAGIC, "recovery: the flash's header was changed");
    snprintf(want, sizeof(want), "%s con-ng.boot=net%s%s", recovery, image_arg(n), INITRD);
    check_cmdline("recovery", want);
    for (uint32_t i = 300004; i < WINDOW; i++)
        if (dest[i]) {
            CHECK(0, "recovery: the window is not zero-filled after the payload");
            break;
        }

    /* 2. Normal boot from the flash, its factory boot arguments "console=null": nothing at
     *    0x400000; the console and mem= added; no stash; the flash's magic kept. */
    clear_all();
    n = put_image(place[FLASH], CRAMFS_MAGIC, 65536, 0);
    uboot_atags("console=null", 0);
    run("flash", 0);
    CHECK(payload_moved(place[FLASH], 65536), "flash: payload not moved or window not zero-filled");
    CHECK(stash_untouched(), "flash: the stash was written");
    CHECK(((uint32_t *)place[FLASH])[0] == CRAMFS_MAGIC, "flash: its magic was cleared");
    check_cmdline("flash", "console=null" CONSOLE MEM " con-ng.boot=flash" INITRD);

    /* 3. A stale copy of another build at 0x400000 (same stub, another zImage) and stock's in
     *    the flash: both skipped, the USB stick's taken. */
    clear_all();
    put_image(place[NET], CRAMFS_MAGIC, 1024, 1);
    put_image(place[FLASH], CRAMFS_MAGIC, 2048, 1);
    n = put_image(place[USB], CRAMFS_MAGIC, 4096, 0);
    uboot_atags(usb, 0);
    run("usb", 0);
    CHECK(payload_moved(place[USB], 4096), "usb: payload not moved");
    CHECK(((uint32_t *)place[NET])[0] == CRAMFS_MAGIC, "usb: the stale copy at 0x400000 was changed");
    CHECK(((uint32_t *)place[USB])[0] == 0, "usb: the stick's copy's magic was not cleared");
    CHECK(((uint32_t *)stash)[0] == CRAMFS_MAGIC && memcmp(stash + 4, place[USB] + 4, n - 4) == 0,
          "usb: the image was not stashed");
    snprintf(want, sizeof(want), "%s con-ng.boot=usb%s%s", usb, image_arg(n), INITRD);
    check_cmdline("usb", want);

    /* 4. The right image at 0x400000, but ending past that place's limit: skipped. */
    limit[NET] = (uint32_t)(uintptr_t)place[NET] + 8 + 1024 + kpart - 4;
    load_stub(kpart);
    clear_all();
    put_image(place[NET], CRAMFS_MAGIC, 1024, 0);
    put_image(place[FLASH], CRAMFS_MAGIC, 2048, 0);
    uboot_atags(recovery, 0);
    run("past its limit", 0);
    CHECK(payload_moved(place[FLASH], 2048), "past its limit: not the flash's payload");
    check_cmdline("past its limit", "console=ttyAM0,115200 mem=48M initrd=0x400000,8M root=/dev/ram0 con-ng.boot=flash" INITRD);
    limit[NET] = (uint32_t)(uintptr_t)place[NET] + PLACE;
    load_stub(kpart);

    /* 5. Nothing anywhere: the console and mem= still added (the kernel's complaint must be
     *    seen), the line on the UART, nothing moved. */
    clear_all();
    uboot_atags("console=null", 0);
    run("nothing", 1);
    CHECK(dest_untouched(), "nothing: the window was written");
    CHECK(stash_untouched(), "nothing: the stash was written");
    check_cmdline("nothing", "console=null" CONSOLE MEM);
    clear_all();
    uboot_atags(recovery, 0);
    run("nothing, recovery", 1);
    check_cmdline("nothing, recovery", recovery);

    /* 6. Bad headers at 0x400000 (magic, payload over the window, not a multiple of 4, empty):
     *    each skipped, the flash's taken. */
    uint32_t bad_lens[] = {WINDOW + 4, 66, 0};
    for (unsigned i = 0; i < 4; i++) {
        clear_all();
        put_image(place[NET], i == 3 ? 0x12345678 : CRAMFS_MAGIC, i == 3 ? 64 : bad_lens[i], 0);
        put_image(place[FLASH], CRAMFS_MAGIC, 128, 0);
        uboot_atags(recovery, 0);
        run("bad header", 0);
        CHECK(payload_moved(place[FLASH], 128), "bad header %u: not the flash's payload", i);
        CHECK(((uint32_t *)place[NET])[0] != 0, "bad header %u: the skipped place was changed", i);
    }

    /* 7. A payload that fills the whole window. */
    clear_all();
    put_image(place[FLASH], CRAMFS_MAGIC, WINDOW, 0);
    uboot_atags("console=null", 0);
    run("full window", 0);
    CHECK(payload_moved(place[FLASH], WINDOW), "full window: payload not moved");

    /* 8. No command line tag, or an empty one: one with ours alone. */
    clear_all();
    put_image(place[FLASH], CRAMFS_MAGIC, 64, 0);
    uboot_atags(NULL, 0);
    run("no cmdline", 0);
    check_cmdline("no cmdline", CONSOLE MEM " con-ng.boot=flash" INITRD);
    clear_all();
    put_image(place[FLASH], CRAMFS_MAGIC, 64, 0);
    uboot_atags("", 0);
    run("empty cmdline", 0);
    check_cmdline("empty cmdline", CONSOLE MEM " con-ng.boot=flash" INITRD);

    /* 9. A command line the kernel's 1024 bytes could not take with ours: ours alone. Just
     *    short enough: kept. */
    char longline[1024];
    memset(longline, 'x', 801);
    longline[801] = 0;
    clear_all();
    put_image(place[FLASH], CRAMFS_MAGIC, 64, 0);
    uboot_atags(longline, 0);
    run("too long", 0);
    check_cmdline("too long", CONSOLE MEM " con-ng.boot=flash" INITRD);
    /* The longest U-Boot passes (1023 characters, a tag of 258 words): ours alone. */
    char full[1024];
    memset(full, 'y', 1023);
    full[1023] = 0;
    clear_all();
    put_image(place[FLASH], CRAMFS_MAGIC, 64, 0);
    uboot_atags(full, 0);
    run("1023 characters", 0);
    check_cmdline("1023 characters", CONSOLE MEM " con-ng.boot=flash" INITRD);
    longline[800] = 0;
    clear_all();
    put_image(place[FLASH], CRAMFS_MAGIC, 64, 0);
    uboot_atags(longline, 0);
    run("long", 0);
    snprintf(want, sizeof(want), "%s%s%s con-ng.boot=flash%s", longline, CONSOLE, MEM, INITRD);
    check_cmdline("long", want);

    /* 10. "console=ttyAM0" with other options, and a mem= of its own: neither added. */
    clear_all();
    put_image(place[FLASH], CRAMFS_MAGIC, 64, 0);
    uboot_atags("mem=40M console=ttyAM0,9600n8", 0);
    run("own console", 0);
    check_cmdline("own console", "mem=40M console=ttyAM0,9600n8 con-ng.boot=flash" INITRD);

    /* 11. The command line tag is not the last: the payload is moved, the tags are left. */
    clear_all();
    put_image(place[FLASH], CRAMFS_MAGIC, 64, 0);
    uboot_atags("console=null", 1);
    run("cmdline not last", 0);
    CHECK(payload_moved(place[FLASH], 64), "cmdline not last: payload not moved");
    check_cmdline("cmdline not last", "console=null");

    /* 12. r2 is not an ATAG list. */
    clear_all();
    put_image(place[FLASH], CRAMFS_MAGIC, 64, 0);
    uboot_atags("console=null", 0);
    atags[1] = 0x12345678;
    run("no atags", 0);
    CHECK(strcmp((const char *)(atags + 5 + 4 + 2), "console=null") == 0, "no atags: the command line was changed");

    /* 13. A USB image that the stash copy overlaps (the stash below it): copied forward,
     *     whole. */
    uint8_t *usb_place = place[USB];
    place[USB] = big + 65536;
    limit[USB] = (uint32_t)(uintptr_t)big + STASH + PLACE;
    load_stub(kpart);
    clear_all();
    n = put_image(place[USB], CRAMFS_MAGIC, 300000, 0);
    uint8_t *copy = malloc(n);
    memcpy(copy, place[USB], n);
    uboot_atags(usb, 0);
    run("usb, overlapping", 0);
    CHECK(((uint32_t *)stash)[0] == CRAMFS_MAGIC && memcmp(stash + 4, copy + 4, n - 4) == 0,
          "usb, overlapping: the stash is not the image");
    free(copy);
    place[USB] = usb_place;
    limit[USB] = (uint32_t)(uintptr_t)usb_place + PLACE;

    /* 14. A stub whose kernel-part length the build did not write: nothing is looked for. */
    load_stub(0);
    clear_all();
    put_image(place[FLASH], CRAMFS_MAGIC, 64, 0);
    uboot_atags("console=null", 0);
    run("no kpart", 1);
    CHECK(dest_untouched(), "no kpart: the window was written");
    check_cmdline("no kpart", "console=null" CONSOLE MEM);

    if (failures) {
        printf("FAIL (%d)\n", failures);
        return 1;
    }
    printf("OK: the boot stub, 15 cases (network, flash, USB, stale and foreign images, limits, the command line), "
           "the banner (%zu bytes) on the UART in each\n",
           strlen(want_banner));
    return 0;
}
