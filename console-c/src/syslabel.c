/* SPDX-License-Identifier: GPL-2.0-only */
/* syslabel: see syslabel.h. */
#include "syslabel.h"

#include <stdio.h>
#include <string.h>
#include <strings.h>

#include "gojson.h"

bool sys_is(int n)
{
	return n >= SYS_FIRST && n <= SYS_LAST;
}

bool usb_is(int n)
{
	return n >= USB_FIRST && n <= USB_LAST;
}

bool port_own(int n)
{
	return sys_is(n) || usb_is(n);
}

int sys_slot(int n, int nports)
{
	if (n >= 1 && n <= nports)
		return n - 1;
	if (usb_is(n))
		return nports + SYS_MAX + n - USB_FIRST;
	return sys_is(n) ? nports + n - SYS_FIRST : -1;
}

int sys_slot_port(int i, int nports)
{
	if (i < nports)
		return i + 1;
	i -= nports;
	return i < SYS_MAX ? SYS_FIRST + i : USB_FIRST + i - SYS_MAX;
}

int port_next(int n, int nports)
{
	if (n < nports)
		return n + 1;
	if (n < SYS_FIRST)
		return USB_FIRST;
	if (n == USB_LAST)
		return SYS_FIRST;
	return n == SYS_LAST ? 0 : n + 1;
}

const char *sys_label(int n, char out[SYSLABEL_LEN])
{
	if (sys_is(n))
		snprintf(out, SYSLABEL_LEN, "NET-%c", 'A' + n - SYS_FIRST);
	else if (usb_is(n))
		snprintf(out, SYSLABEL_LEN, "USB-%d", n - USB_FIRST + 1);
	else
		snprintf(out, SYSLABEL_LEN, "%d", n);
	return out;
}

const char *sys_called(int n, char out[SYSLABEL_LEN])
{
	if (sys_is(n) || usb_is(n))
		return sys_label(n, out);
	snprintf(out, SYSLABEL_LEN, "port %d", n);
	return out;
}

const char *sys_pair(int a, int b, char out[2 * SYSLABEL_LEN + 8])
{
	char x[SYSLABEL_LEN], y[SYSLABEL_LEN];
	if (!sys_is(a) && !sys_is(b) && !usb_is(a) && !usb_is(b))
		snprintf(out, 2 * SYSLABEL_LEN + 8, "ports %d and %d", a, b);
	else
		snprintf(out, 2 * SYSLABEL_LEN + 8, "%s and %s", sys_called(a, x), sys_called(b, y));
	return out;
}

bool sys_parse(const char *s, int *n)
{
	if (strlen(s) == 5 && strncasecmp(s, "NET-", 4) == 0) {
		char c = (char)(s[4] | 0x20);
		if (c < 'a' || c >= 'a' + SYS_MAX)
			return false;
		*n = SYS_FIRST + (c - 'a');
		return true;
	}
	if (strncasecmp(s, "USB-", 4) == 0) {
		s += 4;
		if (s[0] < '1' || s[0] > '9' || s[strspn(s, "0123456789")] != '\0' || strlen(s) > 2 ||
		    go_atoi(s, n) != 0 || *n > USB_MAX)
			return false;
		*n += USB_FIRST - 1;
		return true;
	}
	if (s[0] == '\0' || s[strspn(s, "0123456789")] != '\0' || (s[0] == '0' && s[1] != '\0'))
		return false;
	return go_atoi(s, n) == 0;
}
