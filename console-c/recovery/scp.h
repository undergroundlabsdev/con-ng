/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * scp: the login shell of the recovery account, which attached devices use to reach the
 * recovery store, as the Go con-recovery-shell (console/cmd/con-recovery-shell), with its
 * texts. sshd runs it inside the account's chroot (the store, its files in /files) as
 * "con-recovery-shell -c COMMAND" for the legacy scp protocol, which old clients speak:
 * COMMAND is "scp -t TARGET" to receive files or "scp -f NAME" to send one. Nothing else is
 * run: sftp goes through sshd's internal-sftp.
 *
 * What the device sends is never logged, and nothing but the protocol goes to stdout. A
 * client gone, a signal or SCP_IDLE_S without a byte leaves no temporary file.
 */
#ifndef CON_RECOVERY_SCP_H
#define CON_RECOVERY_SCP_H

#define SCP_FILES "/files"
#define SCP_LINE_MAX 2048 /* a protocol line, as OpenSSH's sink */
#define SCP_IDLE_S 300

/* The shell on stdin, stdout and stderr, with the store's files in the folder files: the
 * exit status. argc and argv as main's. */
int scp_shell(int argc, char **argv, const char *files);

#endif
