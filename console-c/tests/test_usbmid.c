/* SPDX-License-Identifier: GPL-2.0-only */
/* usbmid: the mark of a USB console's id, as the Go service makes it (console/internal/usbport's id_test.go). The
 * rest is in test_usbmgr.c. */
#include "t.h"

#include "usbmid.h"

TEST(marks_as_go)
{
	static const char unit[] = "0123456789abcdef0123456789abcdef";
	struct usbdef d;
	char mark[KEPTID_MARK_LEN];
	memset(&d, 0, sizeof d);
	d.n = 201;
	snprintf(d.id.vendor, sizeof d.id.vendor, "05a6");
	snprintf(d.id.product, sizeof d.id.product, "0009");
	snprintf(d.id.serial, sizeof d.id.serial, "ABC123");
	snprintf(d.id.path, sizeof d.id.path, "1-1.2");
	snprintf(d.id.iface, sizeof d.id.iface, "00");
	d.by_serial = true;
	usbmid_mark(unit, &d, mark);
	CHECK_STR(mark, "7ef64eefafed9f44fb74ef31ae9408c52cbd0f2c2df4f35db40e51e95f41aee4183b500853152a29b5dc2db1689170f3");
	d.by_serial = false;
	usbmid_mark(unit, &d, mark);
	CHECK_STR(mark, "31b1342443a2c27b4d2fa20e9befd1cc860e3871cd360f465d57e89874c43b3b1a313b02f5035a7a58685a2dc22282ca");
}
