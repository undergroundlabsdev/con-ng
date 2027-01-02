/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * The start of the kernel part of the ACM7000's image (make-image.py): gofsk copies it to 0x8000 with
 * the zImage behind it, and jumps here with r0 = 0, r1 = the machine number, r2 = the ATAG list. It prints
 * the boot banner (board/opengear-im42xx/boot-banner.txt, as CRLF lines) and jumps to the zImage.
 *
 * On port 1: with Erase held at power-on the boot loader has set that UART up (an Exar XR17V354 on PCIe,
 * its first BAR at 0xb0000000, byte registers, 115200) and uses it as its console. At a normal start it
 * has not, so nothing here waits without an end, and nothing but the transmit register is written.
 *
 * The board has a watchdog chip that resets it when MPP61 (GPIO bank 1, bit 29) has had no edge for
 * a second or two; the boot loader toggles it until it jumps here. So do this program (at each byte and before the
 * jump), the zImage's decompressor and the kernel (patches/linux).
 *
 * In an image for the flash (make-image.py fills in the three words before ZOFF) it says nothing: port 1 is a
 * device's then, and its UART is not even touched. What it does instead: the small file system behind the
 * device tree is copied to where the kernel is told to look for it, out of the decompressor's way.
 */
#define UART	0xb0000000
#define THR	0
#define LSR	5
#define GPIO1	0xd0018140	/* data out; + 4: output enable, 0 = output */
#define TICKLE	(1 << 29)
#define ZOFF	0x800		/* the zImage, from _start (STUB in make-image.py) */

	.arm
	.text
	.globl	_start
_start:	mov	r8, r1
	mov	r9, r2
	ldr	r10, =GPIO1
	ldr	r5, [r10, #4]
	bic	r5, r5, #TICKLE
	str	r5, [r10, #4]
	adrl	r4, initrd
	ldmia	r4, {r4, r6, r7}	@ offset from _start, length, place
	cmp	r6, #0
	beq	0f
	adr	r5, _start
	add	r4, r4, r5
5:	tst	r6, #0xfc0		@ edges for the chip every 4 KB
	ldreq	r5, [r10]
	eoreq	r5, r5, #TICKLE
	streq	r5, [r10]
	ldr	r5, [r4], #4
	str	r5, [r7], #4
	subs	r6, r6, #4
	bhi	5b
	b	3f
0:	adr	r4, banner
	ldr	r3, =UART
1:	ldr	r5, [r10]
	eor	r5, r5, #TICKLE
	str	r5, [r10]
	ldrb	r5, [r4], #1
	cmp	r5, #0
	beq	3f
	mov	r7, #0x10000		@ at most so many looks for each byte
2:	ldrb	r6, [r3, #LSR]
	tst	r6, #0x20		@ transmit holding register empty
	bne	4f
	subs	r7, r7, #1
	bne	2b
	b	3f			@ no UART that sends: leave it
4:	strb	r5, [r3, #THR]
	b	1b
3:	mov	r0, #0
	mov	r1, r8
	mov	r2, r9
	adr	r3, _start
	add	pc, r3, #ZOFF
	.ltorg
	.align	2
banner:	.incbin	"boot-banner.bin"	@ NUL at the end
	.org	ZOFF - 12
initrd:	.word	0, 0, 0
	.org	ZOFF
