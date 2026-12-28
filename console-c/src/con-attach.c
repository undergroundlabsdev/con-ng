/* SPDX-License-Identifier: GPL-2.0-only */
/* con-attach: joins the shared session on one of the device ports; what an SSH login to a
 * port is made to run. The program is attachcli.c's (attachcli.h). */
#include "attachcli.h"

int main(int argc, char **argv)
{
	return con_attach_main(argc, argv);
}
