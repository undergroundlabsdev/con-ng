/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * attachcli: con-attach, the SSH side of a port session, as the Go service's
 * console/cmd/con-attach (contracts §2). src/con-attach.c is its main; the program is here
 * so that the tests can run it in a child of their own (a test binary under qemu-user cannot
 * exec another ARM program).
 *
 *   con-attach [-socket PATH] [-no-leave] PORT
 *   con-attach [-socket PATH] [-no-leave] -ssh   (the port from SSH_CONNECTION: TCP 3001 is port 1)
 *   con-attach                                   (the usage, and the ports the person may open; exit 2)
 *
 * On a terminal Ctrl-] typed twice in a row leaves the session: the first goes to the device at once,
 * the second does not. Whatever starts con-attach for an SSH login or a web session gives -no-leave:
 * there the connection is what is closed, and every key is the device's.
 *
 * SSH_ORIGINAL_COMMAND (ssh -p 3003 USER@UNIT break), if it has a word in it, sends "break",
 * "sysrq LETTER" (ATTACH_SYSRQ) or "dtr" to the port instead: exit 0 and "sent to port 3,
 * core-switch: SysRq b" on stderr when it has been sent, 1 with "con-attach: port N: REASON", and 2 with a help text for anything else,
 * none of which goes to the device. When nobody holds the other end of stdout any more (the SSH
 * connection has ended), what still waits is given up. SIGUSR1 (our sshd's, for the client's break request)
 * sends a break from within the session: typing read meanwhile waits until it has been sent,
 * so that a SysRq letter typed after it comes after it; the device's output goes on. Those
 * that come during one make one more. "\r\n[no break sent: REASON]\r\n" on stderr if not.
 *
 * It holds no secret and decides nothing: the service sees which user is at the other end
 * of its socket. The flags are read as Go's flag package does ("-socket=P", "--socket P",
 * "-ssh=true", "--" ends them, the first word that is not a flag too). It connects
 * (attach_dial), and if stdin is a terminal prints
 *
 *   PORT is a serial port's number, 1 to 48, or a defined system's label, NET-A to NET-P in
 *   any letter case, or its number, 101 to 116 (ssh-gate gives the number); the messages
 *   below then name it "NET-A" in place of "port N".
 *
 *   [port N: port-NN. Ctrl-] twice: leave]\r\n
 *   [port N: port-NN. To leave, close the connection (with ssh: Enter, then ~.)]\r\n   (-no-leave)
 *
 * to stderr and puts the terminal in raw mode (Go's flags exactly), which is put back on
 * every way out, SIGHUP, SIGTERM and SIGINT included (each exits 0). Then it copies the
 * socket to stdout and stdin to the socket until either ends; exit 0.
 *
 * Exit 2 with the usage for bad arguments, 1 with "con-attach: ..." for the rest.
 *
 * Unlike Go, a write to a closed stdout does not kill it with SIGPIPE: it ends the copy, and
 * the terminal is put back.
 */
#ifndef CONSOLE_C_ATTACHCLI_H
#define CONSOLE_C_ATTACHCLI_H

#include <stddef.h>

#define ATTACH_FIRST_SSH_PORT 3001

/* The program: what main returns. Uses the descriptors 0, 1 and 2, and SSH_CONNECTION. */
int con_attach_main(int argc, char **argv);

/* The device port of an SSH_CONNECTION ("client-addr client-port server-addr server-port"):
 * 0 and *port, or -1 with Go's text in err (without "con-attach: "). */
int attach_ssh_port(const char *conn, int *port, char *err, size_t errlen);

/* Connect to the service at path and ask for port n (Go's attach.Dial): the connection's
 * descriptor (blocking), with the port's name in name; or -1 with Go's text in err
 * ("cannot reach the console service: ...", "no answer from the console service: ...",
 * "the console service's answer makes no sense", or the service's ERR reason). */
int attach_dial(const char *path, int n, char *name, size_t namelen, char *err,
		size_t errlen);

#endif
