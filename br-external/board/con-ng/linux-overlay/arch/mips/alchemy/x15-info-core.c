// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The product block's parser (see x15-info-core.h). Plain C with no kernel
 * dependencies, so that tests/test_x15_info.c can build it on the host.
 */
#include "x15-info-core.h"

static unsigned int le32(const unsigned char *p)
{
	return (unsigned int)p[0] | (unsigned int)p[1] << 8 | (unsigned int)p[2] << 16 | (unsigned int)p[3] << 24;
}

int x15_info_parse(const unsigned char *blk, const unsigned char *mac, struct x15_info *in)
{
	unsigned int n, i;

	in->model = in->nports = in->hardware_revision = 0;
	if (!mac)
		return -1;
	for (i = 0; i < 6; i++)
		if (blk[X15_INFO_MAC_OFF + i] != mac[i])
			return -1;
	n = le32(blk + X15_INFO_NPORTS_OFF);
	if (n != 8 && n != 16 && n != 32 && n != 48)
		return -1;
	in->model = le32(blk + X15_INFO_MODEL_OFF);
	in->nports = n;
	in->hardware_revision = le32(blk + X15_INFO_HWREV_OFF);
	return 0;
}
