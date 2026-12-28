/* SPDX-License-Identifier: GPL-2.0-only */
/* con-consoled: the console service and its commands. The program is consoled.c's
 * (consoled.h). */
#include "consoled.h"

int main(int argc, char **argv)
{
	return con_consoled_main(argc, argv);
}
