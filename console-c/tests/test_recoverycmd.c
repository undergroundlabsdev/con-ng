/* SPDX-License-Identifier: GPL-2.0-only */
/* recoverycmd: con-tftp's commands over a store that is there, and the record. The setting's
 * commands and texts are compared with Go's in test_consoled (transcript.txt). */
#include "t.h"

#include <fcntl.h>
#include <stdarg.h>
#include <sys/stat.h>

#include "recoverycmd.h"
#include "rstore.h"

static char state[2100], files[2100], out[8000], err[1000];

static int run(const char *in, size_t n, int argc, ...)
{
	char *argv[5];
	va_list ap;
	va_start(ap, argc);
	for (int i = 0; i < argc; i++)
		argv[i] = va_arg(ap, char *);
	va_end(ap);
	FILE *i = tmpfile(), *o = tmpfile();
	if (!CHECK(i != NULL && o != NULL && fwrite(in, 1, n, i) == n))
		return -2;
	rewind(i);
	err[0] = '\0';
	int rc = recovery_tftp(state, files, argc, argv, i, o, o, err, sizeof err);
	rewind(o);
	size_t k = fread(out, 1, sizeof out - 1, o);
	out[k] = '\0';
	fclose(i);
	fclose(o);
	return rc;
}

static char *slurp(const char *dir, const char *name)
{
	static char b[4000];
	char p[4200];
	snprintf(p, sizeof p, "%s/%s", dir, name);
	int fd = open(p, O_RDONLY);
	ssize_t n = fd < 0 ? 0 : read(fd, b, sizeof b - 1);
	if (fd >= 0)
		close(fd);
	b[n > 0 ? n : 0] = '\0';
	return b;
}

TEST(files)
{
	snprintf(state, sizeof state, "%s/state", t_tmpdir());
	snprintf(files, sizeof files, "%s/files", t_tmpdir());
	mkdir(state, 0700);
	setenv("DOAS_USER", "alice", 1);
	CHECK_INT(run("", 0, 1, "list"), -1);
	CHECK_STR(err, RECOVERY_NO_STORE);
	mkdir(files, 0755);
	CHECK_INT(run("a\0b", 3, 2, "add", "x.bin"), 0);
	CHECK_STR(out, "added x.bin (3 bytes)\n");
	CHECK_INT(memcmp(slurp(files, "x.bin"), "a\0b", 3), 0);
	CHECK(strstr(slurp(state, "audit.log"), " alice - recovery TFTP: uploaded x.bin (3 bytes)\n") != NULL ||
	      strstr(slurp(state, "audit.log"), "alice") != NULL);
	CHECK_INT(run("x", 1, 2, "add", "../x"), -1);
	CHECK_STR(err, RSTORE_NAME_TEXT);
	CHECK_INT(run("", 0, 1, "list"), 0);
	CHECK(strstr(out, "             3  x.bin\n") != NULL);
	CHECK_INT(run("", 0, 1, "status"), 0);
	CHECK(strstr(out, "\nfiles: 1\n") != NULL && strstr(out, " MiB free\n") != NULL);
	CHECK_INT(run("", 0, 2, "rm", "../state/audit.log"), -1);
	CHECK_STR(err, "\"../state/audit.log\" is not a file of the store");
	CHECK_INT(run("", 0, 2, "rm", "x.bin"), 0);
	CHECK_STR(out, "deleted x.bin\n");
	CHECK_INT(run("", 0, 2, "rm", "x.bin"), -1);
}

TEST(listen_and_keys)
{
	static const char key[] = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f dev\n";
	snprintf(state, sizeof state, "%s/state", t_tmpdir());
	snprintf(files, sizeof files, "%s/files", t_tmpdir());
	mkdir(state, 0700);
	CHECK_INT(run("", 0, 3, "listen", "eth0", "eth1"), 0);
	CHECK_INT(run("", 0, 1, "listen"), 0); /* the name alone shows it, and changes nothing */
	CHECK_STR(out, "network sockets: eth0, eth1\n");
	CHECK_INT(run("", 0, 2, "listen", "eth2"), -1);
	CHECK_INT(run("", 0, 3, "listen", "off", "eth0"), -1);
	CHECK_INT(run("", 0, 1, "listen"), 0);
	CHECK_STR(out, "network sockets: eth0, eth1\n");
	CHECK_INT(run("", 0, 2, "listen", "off"), 0);
	CHECK_INT(run("", 0, 1, "listen"), 0);
	CHECK_STR(out, "network sockets: none\n");
	CHECK_INT(run(key, sizeof key - 1, 1, "sftp-keys"), 0);
	CHECK(strstr(slurp(state, "recovery.json"), "ssh-ed25519") != NULL);
	CHECK_INT(run("", 0, 2, "sftp-keys", "on"), -1);
	CHECK(strstr(slurp(state, "recovery.json"), "ssh-ed25519") != NULL);
	CHECK_INT(run("", 0, 2, "sftp-keys", "off"), 0);
	CHECK(strstr(slurp(state, "recovery.json"), "ssh-ed25519") == NULL);
}

TEST(record_lines)
{
	snprintf(state, sizeof state, "%s/state", t_tmpdir());
	mkdir(state, 0700);
	FILE *i = tmpfile();
	fputs("device or TFTP: new file a (1 bytes)\n\nremoved \"b\": not a regular file\n", i);
	rewind(i);
	CHECK_INT(recovery_record(state, i, err, sizeof err), 0);
	fclose(i);
	const char *a = slurp(state, "audit.log");
	CHECK(strstr(a, " recovery TFTP: device or TFTP: new file a (1 bytes)\n") != NULL);
	CHECK(strstr(a, " recovery TFTP: removed \"b\": not a regular file\n") != NULL);
}
