/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * con-aaa: asks a RADIUS (UDP) or TACACS+ (TCP) server about one login, for con-consoled
 * (src/aaa.h), which starts one for each question: the password and the shared secret come
 * on standard input, the answer goes to standard output (src/aaawire.h). A process of its
 * own, so that a server that is slow or dead, a name that does not resolve, or a packet that
 * breaks something never touches the service that holds the ports. No OpenSSL: con-aaa-tls
 * is the TLS transports'.
 */
#include <string.h>
#include <unistd.h>

#include "ask.h"

int main(int argc, char **argv)
{
	ask_guard();
	/* no cleaning up: a lookup left behind may still be running */
	_exit(argc == 2 && strcmp(argv[1], "ask") == 0 ? ask_main(NULL) : 2);
}
