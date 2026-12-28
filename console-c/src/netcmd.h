/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * netcmd: con-net on a unit that sends LLDP and CDP and has too little memory to listen for
 * them ("con-consoled net", usr/sbin/con-net): the sockets' addresses, the static routes and what is
 * sent, seen and changed as root, with the words of the SLC's con-net
 * (console/cmd/con-consoled/network.go). So that a unit with its serial console alone can be given an
 * address; the rest of the network is set in the web UI here.
 *
 *   show                          the settings, the addresses now, and a change on trial
 *   dhcp eth0|eth1                the address by DHCP
 *   both eth0|eth1 [ADDRESS/PREFIX]   DHCP and a fixed address; without one, the one it has
 *   static eth0|eth1 ADDRESS/PREFIX [GATEWAY]
 *   off eth0|eth1
 *   route                         the static routes
 *   route NETWORK GATEWAY eth0|eth1   one set, in place of the one to that network
 *   route NETWORK off             one removed
 *   neighbours                    why there is no list, and what is sent
 *   lldp|cdp [eth0|eth1 on|off]   send it on a port; without a value, what is sent
 *   send-version [on|off]         with the exact version of the software
 *   confirm                       keep the network change on trial; one not applied yet is waited for
 *
 * A change goes on trial as the web UI's (web_net.h) and is in the activity record; what is sent is
 * kept at once (web_net_put). dhcp, both, static and off leave the socket's other settings but for
 * router advertisements at their defaults, as the SLC's.
 */
#ifndef CONSOLE_C_NETCMD_H
#define CONSOLE_C_NETCMD_H

#include <stddef.h>
#include <stdio.h>

struct webd_ctx;

/* How long "confirm" waits for root's half to take the change up (console-sync's rounds: a change made
 * right after a confirmation is taken up in the round after the next). A test sets its own. */
#define NETCMD_CONFIRM_MS 20000
extern int netcmd_confirm_ms;

/* The command, on ctx's state_dir, offers, net_trial and net_good. What was asked for goes to
 * out, what was done to msg. 0, or -1 with the text. */
int netcmd(const struct webd_ctx *ctx, int argc, char **argv, FILE *out, FILE *msg, char *err, size_t errlen);

#endif
