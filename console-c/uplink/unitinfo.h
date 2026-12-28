/* SPDX-License-Identifier: GPL-2.0-only */
/* unitinfo: what the unit says of itself; a file that is missing gives an empty value. */
#ifndef CON_UPLINK_UNITINFO_H
#define CON_UPLINK_UNITINFO_H

#include <stdbool.h>
#include <stdint.h>

struct unit {
	char model[32], version[64], boot_id[64], name[256];
	int ports;
};

struct health {
	int64_t uptime, mem_kb;
	bool has_temp;
	long milli_c; /* thousandths of a degree */
	char card[12], log_card[12];
};

/* root: "/" (tests give another). ports is how many the console service has; the model is
 * told from it ("IM4248"): the board has no block that names it. */
void unit_info(const char *root, int ports, struct unit *u);
void unit_health(const char *root, struct health *h);

#endif
