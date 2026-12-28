/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * panelcfg: what the administrator allows on the unit's front panel, as the Go service's
 * console/internal/panelcfg: STATE/front-panel.json, {"factory_reset": B, "reset_users": B},
 * both on by default, in the backup and gone with a factory reset (which so turns both on
 * again). On the Opengear the front panel is its Erase button (erase.h): factory_reset is
 * its factory reset; reset_users has nothing to turn off here and is only kept (the file, and
 * a backup of it, is the same on both makes).
 *
 * The web UI (web_panel.h) and con-panel set them; con-consoled panel (root) reads them.
 */
#ifndef CONSOLE_C_PANELCFG_H
#define CONSOLE_C_PANELCFG_H

#include <stdbool.h>
#include <stddef.h>

#include "gojson.h"

/* Another program that changes the settings (con-panel, the service, a restore) is waited for. */
#define PANELCFG_LOCK_MS 20000
#define PANELCFG_FILE "front-panel.json"

struct panelcfg {
	bool factory_reset, reset_users;
};

/* A unit's own: both allowed. */
void panelcfg_default(struct panelcfg *c);

/* The file's content: the two settings, each true or false, both there, nothing else. 0, or
 * -1 with why in err. */
int panelcfg_parse(const char *data, size_t len, struct panelcfg *c, char *err, size_t errlen);

/* The settings at path; the defaults when there is none. A file that cannot be used gives
 * the defaults and -1, with why in err and errno the read's (0 for its content): the button is
 * the way back in when every password is lost, and a damaged file must not shut it. */
int panelcfg_load(const char *path, struct panelcfg *c, char *err, size_t errlen);

/* Keep c at path (0600), whole or not at all. */
int panelcfg_save(const char *path, const struct panelcfg *c, char *err, size_t errlen);

/* c in words: "factory reset allowed, reset users not allowed". */
void panelcfg_words(struct buf *b, const struct panelcfg *c);

#endif
