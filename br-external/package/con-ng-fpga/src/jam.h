/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * The stock FPGA design file (bin/multi1_rev1.jam on partition 1): check that it is the
 * known file and take the design out of it. The file is a STAPL program; this code does
 * not run it. It reads one statement, the array A42, which holds the design in Altera's
 * packed text form.
 */
#ifndef CON_NG_FPGA_JAM_H
#define CON_NG_FPGA_JAM_H

#include <stddef.h>
#include <stdint.h>

#define JAM_DESIGN_BITS  2323096u
#define JAM_DESIGN_BYTES 290387u	/* (JAM_DESIGN_BITS + 7) / 8 */

/* SHA-256 of the one design file this loader accepts. */
extern const uint8_t jam_known_sha256[32];

/*
 * The text form to bytes: six bits a character, low bit first. White space is skipped;
 * any other character outside the alphabet is an error, and so is more output than
 * out_cap. Bits left over at the end (fewer than eight) are dropped.
 */
int jam_text_to_bytes(const char *text, size_t n, uint8_t *out, size_t out_cap, size_t *out_len);

/* Unpack Altera's compressed form. An error if the data does not fit or is not sound. */
int jam_unpack(const uint8_t *in, size_t in_len, uint8_t *out, size_t out_cap, size_t *out_len);

/*
 * Find A42 in the file and return the design in a malloc'd buffer of JAM_DESIGN_BYTES.
 * Bit k of the design is bit (k & 7) of byte (k >> 3). On error *design is NULL and *err
 * is a fixed string. This does not check which file it is: use jam_load_design.
 */
int jam_extract_design(const uint8_t *file, size_t file_len, uint8_t **design, const char **err);

/* jam_extract_design, but only for the file whose SHA-256 is jam_known_sha256. */
int jam_load_design(const uint8_t *file, size_t file_len, uint8_t **design, const char **err);

#endif
