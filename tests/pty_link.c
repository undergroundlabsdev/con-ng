// SPDX-License-Identifier: GPL-2.0-only
/*
 * For tests/test_porttest.sh: a pseudo-terminal whose far end sends back whatever it is
 * sent, like a loopback plug, and can be told to spoil one byte.
 *
 * usage: pty_link [drop N | dup N | flip N | dead | close N]
 * Prints the terminal's name on the first line, then runs until it is killed.
 * N counts bytes from 1: that byte is dropped, sent twice, or sent with a bit changed; with
 * "close" the far end goes away for good after N bytes, as a port that is taken offline.
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv)
{
	const char *mode = argc > 1 ? argv[1] : "clean";
	unsigned long at = argc > 2 ? strtoul(argv[2], NULL, 10) : 0, n = 0;
	int fd = posix_openpt(O_RDWR | O_NOCTTY);
	unsigned char in[512], out[1024];

	if (fd < 0 || grantpt(fd) || unlockpt(fd)) {
		perror("pty");
		return 1;
	}
	printf("%s\n", ptsname(fd));
	fflush(stdout);
	for (;;) {
		ssize_t r = read(fd, in, sizeof(in));
		size_t o = 0;

		if (r <= 0) {		/* nobody has the other end open yet, or it was closed */
			usleep(20000);
			continue;
		}
		if (!strcmp(mode, "dead"))
			continue;
		for (ssize_t i = 0; i < r; i++) {
			n++;
			if (n == at && !strcmp(mode, "close")) {
				if (write(fd, out, o) < 0)
					return 1;
				/* held: the terminal's name must not become another program's */
				if (open(ptsname(fd), O_RDWR | O_NOCTTY) < 0)
					return 1;
				close(fd);
				pause();
			}
			if (n == at && !strcmp(mode, "drop"))
				continue;
			out[o++] = n == at && !strcmp(mode, "flip") ? in[i] ^ 0x10 : in[i];
			if (n == at && !strcmp(mode, "dup"))
				out[o++] = in[i];
		}
		for (size_t w = 0; w < o;) {
			ssize_t k = write(fd, out + w, o - w);

			if (k > 0)
				w += (size_t)k;
		}
	}
}
