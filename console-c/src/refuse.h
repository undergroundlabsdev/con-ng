/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refuse: whose logins are refused while it is not known which of two versions of the
 * accounts is the newer one: the flash's, in use, or those of a copy of the settings that was
 * changed while the flash's could not be used (con-usb). A user removed there, or whose
 * password was changed there, must not come back unnoticed.
 *
 *   - with the copy at hand: every user whose entry is not the same in both;
 *   - without it (the internal drive is away): everyone but root.
 * root is never refused, in either case: the owner may know no other administrator's password,
 * and root has to be there to decide. It logs in with the password of the accounts in use, which
 * may be the older one. Without a root, and with no administrator who is the same in both, every
 * administrator is let in. (One with the name of one of the unit's own accounts has the web UI
 * only, and does not count: store_left_out.)
 */
#ifndef CONSOLE_C_REFUSE_H
#define CONSOLE_C_REFUSE_H

#include "gojson.h"
#include "users.h"

/* now: the accounts in use; kept: the copy's, or NULL. In refused, the names for
 * store_opts.refused, a line each; in let_in, the administrators let in although their entry
 * is not known to be the newer one, a line each. */
void refuse_list(struct store *now, struct store *kept, struct buf *refused, struct buf *let_in);

#endif
