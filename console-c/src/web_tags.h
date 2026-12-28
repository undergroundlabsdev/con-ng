/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * web_tags: the tags' API (the Go service's console/internal/web/tags.go), while the unit is
 * enrolled with a mothership (else 404 "the unit is not enrolled with a mothership"):
 *
 *   GET  /api/tags              the tag table {"tags":[...],"version":V}, to anyone who may
 *                               watch a port (else 403 "you have not been given any ports").
 *                               One answer over WEBD_BIG_BODY at a time (429 WEBD_BUSY_TEXT:
 *                               the page asks again), so that a table of 1 MiB exists twice
 *                               at most: a difference from Go
 *   POST /api/ports/{n}/tags    {"tags":[ids]}: the port's tags from now on, asked of
 *                               mothership through con-uplink's socket, nothing kept here.
 *                               In Go's order: enrolled, Origin, port, manager, the body (at
 *                               most WEB_TAGS_MAX bytes: 413), one change at a time (503),
 *                               a place among the calls that wait (web_hold: 429),
 *                               the answer: 200, recorded; mothership's refusal, 400 with its
 *                               words; 503 WEB_UPLINK_UNREACHABLE
 *
 * The request to con-uplink is a line {"op":"set-port-tags","port":5,"tags":[9,7],
 * "user":"admin"}, the answer a line {"ok":BOOL,"error":TEXT} within WEB_UPLINK_WAIT_MS; the
 * socket must be of a process of con-uplink's account (ctx.uplink_uid): anything else at that
 * path, which is that account's to choose, is told nothing. All of it on the event loop, without
 * waiting: the call is deferred.
 */
#ifndef CONSOLE_C_WEB_TAGS_H
#define CONSOLE_C_WEB_TAGS_H

#include "webd.h"

#define WEB_UPLINK_SOCKET "/run/con-ng/uplink/uplink.sock" /* in con-uplink's own directory */
#define WEB_UPLINK_WAIT_MS 8000                             /* Go's uplinkWait */
#define WEB_UPLINK_ANSWER_MAX 4096
#define WEB_UPLINK_UNREACHABLE "mothership cannot be reached"
#define WEB_TAGS_MAX 2048

extern const struct web_route web_tags_routes[];
extern const int web_tags_nroutes;

#endif
