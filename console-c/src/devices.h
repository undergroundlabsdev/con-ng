/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * devices: the kinds of device a port can be set to, each with the texts that, on its
 * console, mean it has crashed or is in trouble (the Go service's console/internal/devices):
 * the page offers them as the port's alert texts in one click. The keys are those
 * portcfg_validate takes.
 */
#ifndef CONSOLE_C_DEVICES_H
#define CONSOLE_C_DEVICES_H

#include "gojson.h"

/* The catalogue as GET /api/devices gives it (no newline), appended to out: byte for byte as
 * Go's encoding/json writes devices.Types. */
void devices_json(struct buf *out);

#endif
