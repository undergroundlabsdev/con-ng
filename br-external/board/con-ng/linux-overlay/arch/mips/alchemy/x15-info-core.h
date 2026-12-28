/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef __X15_INFO_CORE_H
#define __X15_INFO_CORE_H

/*
 * The product block the stock firmware keeps in NOR flash at 0xBFC60004 (con-ng
 * project, handoffs 004 and 007; offsets from the stock kernel's /proc/ltx/info
 * readers). Only these parts are used:
 *
 *   bytes 56-59   model, little-endian (1: the SLC16 of the original hardware;
 *                 49-97: models with a USB port; 97: the newer board, "NEWHW")
 *   bytes 60-65   the first MAC address (eth0)
 *   bytes 76-79   hardware revision, little-endian
 *   bytes 80-83   number of serial ports, little-endian (8, 16, 32 or 48)
 */
#define X15_INFO_LEN		112
#define X15_INFO_MODEL_OFF	56
#define X15_INFO_MAC_OFF	60
#define X15_INFO_HWREV_OFF	76
#define X15_INFO_NPORTS_OFF	80

struct x15_info {
	unsigned int model, nports, hardware_revision;
};

/*
 * x15_info_parse - the block is trusted only when its first MAC is the one the boot
 * loader gave for eth0 (mac, 6 bytes; NULL: none given) and its port count is one an
 * SLC has. Returns 0 and fills *in, or -1 and leaves *in zeroed.
 */
int x15_info_parse(const unsigned char *blk, const unsigned char *mac, struct x15_info *in);

/* The stock firmware's own reading of the model (handoff 007, its pre-update.sh). */
static inline int x15_info_usb(const struct x15_info *in) { return in->model >= 49 && in->model <= 97; }
static inline int x15_info_newhw(const struct x15_info *in) { return in->model == 97; }

/*
 * The power supplies whose state can be read, by model: the lists of the stock firmware
 * (bin/cli and bin/lcd, SLC 7.8.0.2RC2). AC and DC: two supplies, told in the front panel's
 * key byte. INLETS: the newer board's (model 97) two AC inlets, on GPIO1 pins 7 and 8. Every
 * other model, and a unit with no block that matches (in NULL), has one supply that nothing
 * watches: what those bits read there means nothing. Not checked on a unit with two supplies.
 */
enum x15_supplies { X15_SUPPLIES_SINGLE, X15_SUPPLIES_AC, X15_SUPPLIES_DC, X15_SUPPLIES_INLETS };
enum x15_supplies x15_info_supplies(const struct x15_info *in);

/*
 * The board's clock (handoff 007): the newer board (model 97) has a DS1337 at I2C 0x68, the
 * original boards a MAX6900 at 0x50. No block that matches (in NULL) is the original board.
 */
static inline int x15_info_rtc_ds1337(const struct x15_info *in) { return in && x15_info_newhw(in); }

#endif
