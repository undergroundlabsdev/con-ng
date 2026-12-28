/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * The boot stub at the start of image.bin's kernel part (make-imagebin.sh).
 *
 * The IM4248's U-Boot 1.1.1 boots image.bin three ways, each with gofsk: it
 * reads the 8-byte header (the cramfs magic 45 3d cd 28, then the length of
 * header and file system, little-endian), copies at most 2 MiB from after
 * that length to 0x8000 and jumps there with r0 = 0, r1 = the machine number
 * and r2 = its ATAG list (core, mem, cmdline; no initrd tag), MMU and data
 * cache off, interrupts off:
 *   - network recovery (Erase held at power-on): the file fetched to
 *     0x00400000, command line "console=ttyAM0,115200 mem=48M
 *     initrd=0x400000,8M root=/dev/ram0";
 *   - normal boot: the image in the flash at 0x03240000 (con-flash wrote it
 *     there), command line from the flash's boot arguments ("console=null"
 *     on the factory's);
 *   - a USB stick: the file loaded to 0x02000000.
 *
 * The "file system" is the root file system as an XZ cpio (initramfs). Where
 * U-Boot leaves it, it would not survive (this kernel's image runs from
 * 0x8000 to past 0x00400000) or would not be found. So this stub, which gofsk
 * starts in place of the kernel:
 *   0. prints the boot banner (board/opengear-im42xx/boot-banner.txt, made
 *      into boot-banner.bin by make-imagebin.sh: CRLF line ends, a blank
 *      line before and after, NUL at the end) on the KS8695's UART, which
 *      U-Boot leaves at 115200: polled, each byte when the transmit holding
 *      register is empty, as the kernel's ks8695_console_putchar does;
 *   1. finds its image: the first of the places in the table (network,
 *      flash, USB) that holds the cramfs magic, a payload length that is a
 *      non-empty multiple of 4 within WINDOW, an image that ends at or below
 *      the place's limit, and, at header + length, the very kernel part
 *      gofsk copied to 0x8000 (this stub and the zImage, KPART bytes, a
 *      length the build writes into the stub). A stale or foreign image
 *      (stock's in the flash, another build's in RAM) does not match;
 *   2. copies its payload to DEST and fills the rest of the WINDOW bytes
 *      there with zeros (the kernel's initramfs unpacker skips zeros after
 *      the archive);
 *   3. from RAM (network, USB): clears the magic there, so that a warm
 *      restart never takes the copy again, and copies the whole image to
 *      STASH, magic and all, where the kernel keeps it for con-flash;
 *   4. extends the command line tag (or makes one): " console=ttyAM0,115200"
 *      if it has no console=ttyAM0, " mem=48M" if it has no mem=, then the
 *      place's " con-ng.boot=net|flash|usb", from RAM
 *      " con-ng.image=0x01800000,0xLLLLLLLL" (STASH and the image's length),
 *      and last " initrd=0x01000000,8M" (of several "initrd=" the last one
 *      counts: early_initrd). A command line too long for the kernel's 1024
 *      bytes with these loses its own text first. When no place matched,
 *      only the console and mem= are added (so that the kernel's complaint
 *      is seen) and a line on the UART says so;
 *   5. jumps to the zImage right after it (at ZOFF) with r0, r1, r2 as
 *      gofsk gave them.
 * If the ATAG list is not what it expects, it leaves the tags alone and still
 * starts the kernel. It uses no stack (its two helpers are leaf routines) and
 * writes no flash.
 *
 * The words at offsets 4-83 and the version at 84 are read by
 * tests/opengear/imagebin_check.py and con-flash, and changed by
 * tests/opengear/imagebin_stub_harness.c (which runs the stub under
 * qemu-arm); KPART and VERSION are written by make-imagebin.sh. Keep their
 * order.
 */

#define DEST		0x01000000	/* where the initramfs goes */
#define WINDOW		0x00800000	/* its size on the command line: 8 MiB */
#define ZOFF		0x800		/* the zImage, from the start of the stub */
#define UART		0x03ffe000	/* KS8695 UART (KS8695_UART_PA) */
#define STASH		0x01800000	/* where a RAM image is kept (above the window) */
#define URTH		0x04		/* transmit holding register */
#define URLS		0x14		/* line status register */
#define URLS_URTHRE	(1 << 5)	/* transmit holding register empty */
#define CRAMFS_MAGIC	0x28cd3d45
#define ATAG_NONE	0x00000000
#define ATAG_CORE	0x54410001
#define ATAG_CMDLINE	0x54410009
#define STUB_MAGIC	0x42534e43	/* "CNSB": con-ng stub */
#define KPART_MAX	0x200000	/* gofsk's copy */
#define CMDLINE_KEEP	800		/* the most of U-Boot's text kept (1023 - ours) */
#define FROM_RAM	1

	.arm
	.text
	.globl	_start
_start:
	b	start
magic:	.word	STUB_MAGIC		@ +4
dest:	.word	DEST			@ +8
window:	.word	WINDOW			@ +12
zoff:	.word	ZOFF			@ +16
uart:	.word	UART			@ +20
kpart:	.word	0			@ +24  stub + zImage, written by the build
stash:	.word	STASH			@ +28
ncand:	.word	3			@ +32
	@ +36: the places, each: address, limit, flags, name (from _start)
cands:	.word	0x00400000, 0x00f00000, FROM_RAM, tag_net - _start	@ U-Boot at 0xf00000
	.word	0x03240000, 0x03fe0000, 0, tag_flash - _start	@ gofsk's file system length
	.word	0x02000000, 0x03000000, FROM_RAM, tag_usb - _start	@ mem=48M
version: .space	64			@ +84  "con-ng COMMIT", written by the build

start:
	mov	r8, r1			@ machine number
	mov	r9, r2			@ ATAG list

	@ The instruction cache, for speed (the decompressor sets up its own).
	mrc	p15, 0, r3, c1, c0, 0
	orr	r3, r3, #0x1000
	mcr	p15, 0, r3, c1, c0, 0

	@ 0. The banner.
	adrl	r4, banner
	bl	puts

	@ 1. The image: the first place that holds this very kernel part.
	ldr	r10, ncand
	adr	r11, cands
	ldr	r2, kpart
	cmp	r2, #0
	beq	none
	cmp	r2, #KPART_MAX
	bhi	none
	tst	r2, #3
	bne	none
find:	ldr	r3, [r11]		@ the header
	ldr	r4, [r3]
	ldr	r5, =CRAMFS_MAGIC
	cmp	r4, r5
	bne	next
	ldr	r4, [r3, #4]		@ 8 + payload length
	subs	r5, r4, #8		@ payload length
	bls	next
	tst	r5, #3
	bne	next
	ldr	r6, window
	cmp	r5, r6
	bhi	next
	add	r6, r3, r4		@ its kernel part
	add	r7, r6, r2		@ the end of the image
	ldr	r12, [r11, #4]
	cmp	r7, r12
	bhi	next
	cmp	r7, r3			@ wrapped around
	bls	next
	adr	r12, _start
1:	ldr	r0, [r6], #4		@ the same bytes as gofsk's copy?
	ldr	r1, [r12], #4
	cmp	r0, r1
	bne	next
	cmp	r6, r7
	blo	1b
	b	found
next:	add	r11, r11, #16
	subs	r10, r10, #1
	bne	find
none:	adr	r4, nothing
	bl	puts
	mov	r11, #0			@ no place
	mov	r10, #0
	b	cmdline

found:	@ r3 header, r5 payload length, r7 end of the image, r11 its place.
	@ 2. The payload to DEST, zeros to the end of the window.
	add	r6, r3, #8
	ldr	r0, dest
	add	r1, r0, r5
	ldr	r2, window
	add	r2, r0, r2
2:	ldr	r12, [r6], #4
	str	r12, [r0], #4
	cmp	r0, r1
	blo	2b
	mov	r12, #0
3:	cmp	r0, r2
	strlo	r12, [r0], #4
	blo	3b

	@ 3. From RAM: the copy there is used up; the whole image to STASH.
	mov	r10, #0			@ the image's length if stashed
	ldr	r0, [r11, #8]
	tst	r0, #FROM_RAM
	beq	cmdline
	mov	r0, #0
	str	r0, [r3]		@ no stale header after a warm restart
	ldr	r0, stash
	sub	r10, r7, r3
	mov	r6, r3			@ forward: STASH is below the USB copy
4:	ldr	r12, [r6], #4
	str	r12, [r0], #4
	cmp	r6, r7
	blo	4b
	ldr	r0, stash
	ldr	r12, =CRAMFS_MAGIC
	str	r12, [r0]

	@ 4. The command line. The list must start with ATAG_CORE.
cmdline:
	ldr	r4, [r9, #4]
	ldr	r5, =ATAG_CORE
	cmp	r4, r5
	bne	boot
	mov	r3, r9			@ r3: the tag looked at
	ldr	r5, =ATAG_CMDLINE
	mov	r12, #64		@ at most this many tags
walk:	ldr	r4, [r3]		@ size in words
	cmp	r4, #0
	beq	newtag			@ ATAG_NONE: the end, no command line
	cmp	r4, #260		@ no sane tag is this long (a 1023-character command line is 258)
	bhs	boot
	ldr	r6, [r3, #4]
	cmp	r6, r5
	beq	tag
	add	r3, r3, r4, lsl #2
	subs	r12, r12, #1
	bne	walk
	b	boot

tag:	@ Extend it in place, so it must be the last tag.
	add	r6, r3, r4, lsl #2
	ldr	r6, [r6]
	cmp	r6, #0
	bne	boot
	add	r7, r3, #8		@ the string
5:	ldrb	r6, [r7], #1
	cmp	r6, #0
	bne	5b
	sub	r7, r7, #1		@ its NUL: append here
	sub	r6, r7, r3
	cmp	r6, #(8 + CMDLINE_KEEP)
	bls	have
	add	r7, r3, #8		@ too long: ours alone
	mov	r6, #0
	strb	r6, [r7]
	b	have

newtag:	str	r5, [r3, #4]
	add	r7, r3, #8
	mov	r6, #0
	strb	r6, [r7]

have:	@ r3 the tag, r7 the string's NUL.
	adr	r2, s_console
	bl	has
	cmp	r0, #0
	adreq	r4, a_console
	bleq	cat
	adr	r2, s_mem
	bl	has
	cmp	r0, #0
	adreq	r4, a_mem
	bleq	cat
	cmp	r11, #0
	beq	close
	ldr	r4, [r11, #12]		@ the place's name
	adr	r5, _start
	add	r4, r4, r5
	bl	cat
	cmp	r10, #0
	beq	6f
	adr	r4, a_image
	bl	cat
	mov	r4, #28			@ the length, 8 hex digits
7:	mov	r5, r10, lsr r4
	and	r5, r5, #15
	cmp	r5, #10
	addlo	r5, r5, #'0'
	addhs	r5, r5, #('a' - 10)
	strb	r5, [r7], #1
	subs	r4, r4, #4
	bpl	7b
	mov	r5, #0
	strb	r5, [r7]
6:	adr	r4, a_initrd
	bl	cat

close:	add	r7, r7, #1		@ past the NUL
	sub	r4, r7, r3		@ the tag's size in words, rounded up
	add	r4, r4, #3
	mov	r4, r4, lsr #2
	str	r4, [r3]
	add	r3, r3, r4, lsl #2
	mov	r4, #ATAG_NONE
	str	r4, [r3]
	str	r4, [r3, #4]

	@ 5. The kernel.
boot:	mov	r0, #0
	mov	r1, r8
	mov	r2, r9
	ldr	r3, zoff
	adr	r4, _start
	add	pc, r4, r3

	@ puts: r4 a NUL-terminated string, to the UART. Uses r3, r5, r6.
puts:	ldr	r3, uart
1:	ldrb	r5, [r4], #1
	cmp	r5, #0
	moveq	pc, lr
2:	ldr	r6, [r3, #URLS]
	tst	r6, #URLS_URTHRE
	beq	2b
	str	r5, [r3, #URTH]
	b	1b

	@ has: r0 = 1 if the string at r3 + 8 (up to r7) holds the one at r2,
	@ else 0. Uses r1, r4, r5, r6.
has:	add	r1, r3, #8
1:	mov	r4, r1
	mov	r5, r2
2:	ldrb	r6, [r5], #1
	cmp	r6, #0
	moveq	r0, #1
	moveq	pc, lr			@ the whole of it matched
	cmp	r4, r7
	bhs	3f
	ldrb	r0, [r4], #1
	cmp	r0, r6
	beq	2b
3:	add	r1, r1, #1
	cmp	r1, r7
	blo	1b
	mov	r0, #0
	mov	pc, lr

	@ cat: the string at r4 appended at r7 (with its NUL); r7 is left at
	@ the NUL. Uses r5.
cat:	ldrb	r5, [r4], #1
	strb	r5, [r7], #1
	cmp	r5, #0
	bne	cat
	sub	r7, r7, #1
	mov	pc, lr

	.ltorg
	.align	2
s_console:
	.asciz	"console=ttyAM0"
	.align	2
s_mem:	.asciz	"mem="
	.align	2
a_console:
	.asciz	" console=ttyAM0,115200"
	.align	2
a_mem:	.asciz	" mem=48M"
	.align	2
tag_net:
	.asciz	" con-ng.boot=net"
	.align	2
tag_flash:
	.asciz	" con-ng.boot=flash"
	.align	2
tag_usb:
	.asciz	" con-ng.boot=usb"
	.align	2
a_image:
	.asciz	" con-ng.image=0x01800000,0x"	@ STASH
	.align	2
a_initrd:
	.asciz	" initrd=0x01000000,8M"	@ DEST and WINDOW
	.align	2
nothing:
	.asciz	"con-ng: no image.bin that holds this kernel at 0x00400000, 0x03240000 or 0x02000000\r\n"
	.align	2
banner:
	.incbin	"boot-banner.bin"	@ NUL-terminated
	@ Pad to ZOFF; the assembler stops here if the stub has grown past it.
	.org	ZOFF
