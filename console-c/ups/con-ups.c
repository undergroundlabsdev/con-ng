/* SPDX-License-Identifier: GPL-2.0-only */
/* con-ups: see run.h. */
#include "run.h"

int main(int argc, char **argv)
{
	return ups_run(argc, argv, NULL);
}
