/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * con-announce's program (announce/main.c) with every call to the kernel stood in for: in what
 * order it gives up root and sends, what it tells of a port's addresses, and what it does when a
 * call fails. The real calls, as root on the build VM: tests/test_announce_net.sh.
 */
#include "t.h"

#include <arpa/inet.h>
#include <errno.h>
#include <grp.h>
#include <ifaddrs.h>
#include <linux/seccomp.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <netinet/in.h>
#include <netpacket/packet.h>
#include <pwd.h>
#include <setjmp.h>
#include <stdarg.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/utsname.h>

static char calls[4000], said[1000];
static uint8_t sent[8][1100];
static size_t sent_len[8];
static int nsent;
static const char *refused; /* the call that fails */
static jmp_buf over;
static int code;
static uid_t now_uid;
static struct ifaddrs *list;

static int did(const char *what)
{
	snprintf(calls + strlen(calls), sizeof calls - strlen(calls), "%s ", what);
	if (refused == NULL || strncmp(what, refused, strlen(refused)) != 0)
		return 0;
	errno = EPERM;
	return -1;
}

static unsigned f_alarm(unsigned s)
{
	char t[30];
	snprintf(t, sizeof t, "alarm:%u", s);
	did(t);
	return 0;
}
static int f_chroot(const char *d)
{
	char t[60];
	snprintf(t, sizeof t, "chroot:%s", d);
	return did(t);
}
static int f_chdir(const char *d)
{
	char t[60];
	snprintf(t, sizeof t, "chdir:%s", d);
	return did(t);
}
static int f_setrlimit(int what, const struct rlimit *r)
{
	char t[40];
	snprintf(t, sizeof t, "limit:%d:%d", what, (int)r->rlim_max);
	return did(t);
}
static int f_setgroups(size_t n, const gid_t *g)
{
	(void)g;
	return did(n == 0 ? "nogroups" : "groups");
}
static int f_setresgid(gid_t r, gid_t e, gid_t s)
{
	return did(r == 77 && e == 77 && s == 77 ? "gid" : "wronggid");
}
static int f_setresuid(uid_t r, uid_t e, uid_t s)
{
	now_uid = r;
	return did(r == 66 && e == 66 && s == 66 ? "uid" : "wronguid");
}
static int f_setuid(uid_t u)
{
	did(u == 0 ? "root?" : "setuid");
	return -1;
}
static uid_t f_getuid(void) { return now_uid; }
static gid_t f_getegid(void) { return 77; }
static int f_prctl(int what, unsigned long a, ...)
{
	return did(what == PR_SET_NO_NEW_PRIVS && a == 1 ? "nonew" :
		   what == PR_SET_SECCOMP && a == SECCOMP_MODE_STRICT ? "strict" : "prctl");
}
static int f_socket(int family, int type, int protocol)
{
	static int fd = 100;
	if (did(family == AF_PACKET && (type & 0xf) == SOCK_RAW && protocol == 0 ? "socket" : "wrongsocket") != 0)
		return -1;
	return fd++;
}
static int f_bind(int fd, const struct sockaddr *a, socklen_t n)
{
	char t[40];
	(void)fd, (void)n;
	snprintf(t, sizeof t, "bind:%d:%d", ((const struct sockaddr_ll *)a)->sll_ifindex, ((const struct sockaddr_ll *)a)->sll_protocol);
	return did(t);
}
static ssize_t f_write(int fd, const void *p, size_t n)
{
	if (fd == 2) {
		snprintf(said + strlen(said), sizeof said - strlen(said), "%.*s", (int)n, (const char *)p);
		return (ssize_t)n;
	}
	if (did("send") != 0)
		return -1;
	if (nsent < 8 && n <= sizeof sent[0]) {
		memcpy(sent[nsent], p, n);
		sent_len[nsent++] = n;
	}
	return (ssize_t)n;
}
static int f_close(int fd)
{
	return fd < 3 ? did("closed-standard") : 0;
}
static int f_getifaddrs(struct ifaddrs **to)
{
	*to = list;
	return did("look");
}
static void f_freeifaddrs(struct ifaddrs *a) { (void)a; }
static struct passwd *f_getpwnam(const char *n)
{
	static struct passwd who = {.pw_uid = 66, .pw_gid = 77};
	return strcmp(n, "someone") == 0 ? &who : NULL;
}
static _Noreturn long f_syscall(long what, ...)
{
	va_list a;
	va_start(a, what);
	code = what == SYS_exit ? va_arg(a, int) : -1;
	va_end(a);
	longjmp(over, 1);
}

#define alarm f_alarm
#define chroot f_chroot
#define chdir f_chdir
#define setrlimit f_setrlimit
#define setgroups f_setgroups
#define setresgid f_setresgid
#define setresuid f_setresuid
#define setuid f_setuid
#define getuid f_getuid
#define geteuid f_getuid
#define getegid f_getegid
#define prctl(...) f_prctl(__VA_ARGS__, 0UL)
#define socket f_socket
#define bind f_bind
#define write f_write
#define close f_close
#define getifaddrs f_getifaddrs
#define freeifaddrs f_freeifaddrs
#define getpwnam f_getpwnam
#define syscall f_syscall
#define main announce_main
#define SYSNET "/tmp/con-announce-sysnet"
#include "../announce/main.c"
#undef main
#undef socket
#undef bind
#undef write
#undef close

/* The kernel's list of ports and addresses, in its order. */
static struct ifaddrs nodes[16];
static union {
	struct sockaddr sa;
	struct sockaddr_ll ll;
	struct sockaddr_in in;
	struct sockaddr_in6 in6;
} addrs[16];
static char names[16][16];
static int nnodes;

static void node(const char *name, const char *addr)
{
	int k = nnodes++;
	snprintf(names[k], sizeof names[k], "%s", name);
	memset(&addrs[k], 0, sizeof addrs[k]);
	nodes[k] = (struct ifaddrs){.ifa_name = names[k], .ifa_flags = IFF_UP, .ifa_addr = &addrs[k].sa};
	if (addr == NULL) {
		addrs[k].ll.sll_family = AF_PACKET;
		addrs[k].ll.sll_hatype = ARPHRD_ETHER;
		addrs[k].ll.sll_halen = 6;
		addrs[k].ll.sll_ifindex = 2 + name[3] - '0';
		addrs[k].ll.sll_addr[5] = (uint8_t)name[3];
	} else if (strchr(addr, ':') != NULL) {
		addrs[k].in6.sin6_family = AF_INET6;
		inet_pton(AF_INET6, addr, &addrs[k].in6.sin6_addr);
	} else {
		addrs[k].in.sin_family = AF_INET;
		inet_pton(AF_INET, addr, &addrs[k].in.sin_addr);
	}
	if (k > 0)
		nodes[k - 1].ifa_next = &nodes[k];
	list = nodes;
}

/* eth0 and eth1, both up, without an address */
static void two_ports(void)
{
	nnodes = 0;
	node("eth0", NULL);
	node("eth1", NULL);
}

static int go(const char *line)
{
	static char text[400];
	static char *argv[24];
	static int argc; /* (static: longjmp comes back here) */
	char *save = NULL;
	argc = 0;
	snprintf(text, sizeof text, "con-announce %s", line);
	for (char *w = strtok_r(text, " ", &save); w != NULL && argc < 23; w = strtok_r(NULL, " ", &save))
		argv[argc++] = w;
	argv[argc] = NULL;
	calls[0] = said[0] = '\0';
	nsent = 0;
	now_uid = 0;
	memset(ports, 0, sizeof ports);
	memset(lens, 0, sizeof lens);
	nports = nspares = 0;
	if (setjmp(over) == 0)
		announce_main(argc, argv);
	return code;
}
#define A "-user someone -dir /empty "

static bool tells(int k, const char *addr)
{
	uint8_t a[4];
	return inet_pton(AF_INET, addr, a) == 1 && memmem(sent[k], sent_len[k], a, 4) != NULL;
}

/* Joined sockets: each says its own MAC address, and bond0's IPv4 address; with no MAC address of its
 * own to be read, or not one, the shared one. */
TEST(joined)
{
	static const uint8_t own[6] = {0x02, 0, 0, 0, 0, 0xab};
	two_ports();
	node("bond0", "192.0.2.10");
	nodes[0].ifa_flags |= IFF_SLAVE;
	nodes[1].ifa_flags |= IFF_SLAVE;
	addrs[1].ll.sll_addr[5] = '0';
	const char *dirs[] = {SYSNET, SYSNET "/eth1", SYSNET "/eth1/bonding_slave"};
	for (int i = 0; i < 3; i++)
		mkdir(dirs[i], 0700);
	FILE *f = fopen(SYSNET "/eth1/bonding_slave/perm_hwaddr", "w");
	fputs("02:00:00:00:00:ab\n", f);
	fclose(f);
	CHECK_INT(go(A "-lldp eth0,eth1"), 0);
	CHECK_INT(nsent, 2);
	CHECK(tells(0, "192.0.2.10") && tells(1, "192.0.2.10"));
	CHECK(sent[0][11] == '0' && memcmp(sent[1] + 6, own, 6) == 0);
	f = fopen(SYSNET "/eth1/bonding_slave/perm_hwaddr", "w");
	fputs("02:00:00:00:00-ab\n", f);
	fclose(f);
	CHECK_INT(go(A "-lldp eth1"), 0);
	CHECK(sent[0][11] == '0');
	unlink(SYSNET "/eth1/bonding_slave/perm_hwaddr");
	for (int i = 2; i >= 0; i--)
		rmdir(dirs[i]);
}

/* The time limit before anything else; the sockets and frames as root; then root given up, every step,
 * seccomp the last; only then is anything sent. */
TEST(order)
{
	two_ports();
	CHECK_INT(go(A "-lldp eth0 -cdp eth0,eth1"), 0);
	char want[600];
	snprintf(want, sizeof want, "alarm:5 look socket bind:2:0 socket bind:3:0 chroot:/empty chdir:/ limit:%d:4096 limit:%d:0 "
		 "limit:%d:0 limit:%d:0 nogroups gid uid nonew root? strict send send send ",
		 (int)RLIMIT_FSIZE, (int)RLIMIT_CORE, (int)RLIMIT_NOFILE, (int)RLIMIT_NPROC);
	CHECK_STR(calls, want);
	CHECK_STR(said, "");
}

/* Whatever of it fails, nothing is sent; but a kernel without seccomp is only said. */
TEST(root_not_given_up)
{
	static const char *const steps[] = {"chroot", "chdir", "limit", "nogroups", "gid", "uid", "nonew"};
	two_ports();
	for (size_t i = 0; i < sizeof steps / sizeof steps[0]; i++) {
		refused = steps[i];
		CHECK_INT(go(A "-lldp eth0"), 1);
		CHECK_INT(nsent, 0);
		CHECK(said[0] != '\0');
	}
	refused = "strict";
	CHECK_INT(go(A "-lldp eth0"), 0);
	CHECK_INT(nsent, 1);
	CHECK(strstr(said, "without seccomp") != NULL);
	refused = NULL;
}

/* One port whose socket is refused keeps the other from nothing; it is said, and the exit code is 1. */
TEST(one_port_refused)
{
	two_ports();
	refused = "bind:2";
	CHECK_INT(go(A "-lldp eth0,eth1 -cdp eth0,eth1"), 1);
	CHECK_INT(nsent, 2);
	CHECK(nsent == 2 && sent[0][11] == '1' && sent[1][11] == '1');
	CHECK_STR(said, "con-announce: eth0: the socket: Operation not permitted\n");
	refused = "bind";
	CHECK_INT(go(A "-lldp eth0,eth1"), 1);
	CHECK_INT(nsent, 0);
	refused = NULL;
}

/* A spare address (the Opengear's fixed one, beside DHCP) is told only while the port has no other. */
TEST(spare)
{
	two_ports();
	node("eth0", "192.168.0.1");
	CHECK_INT(go(A "-lldp eth0 -cdp eth0 -spare 192.168.0.1"), 0);
	CHECK(nsent == 2 && tells(0, "192.168.0.1") && tells(1, "192.168.0.1"));
	/* the same address by DHCP too, with another prefix */
	node("eth0", "192.168.0.1");
	go(A "-lldp eth0 -spare 192.168.0.1");
	CHECK(nsent == 1 && tells(0, "192.168.0.1"));
	/* one that holds only on the link does not count */
	node("eth0", "169.254.3.4");
	go(A "-lldp eth0 -spare 192.168.0.1");
	CHECK(nsent == 1 && tells(0, "192.168.0.1") && !tells(0, "169.254.3.4"));
	/* the lease comes after it in the kernel's list; another after that changes nothing */
	node("eth0", "203.0.113.40");
	node("eth0", "203.0.113.41");
	CHECK_INT(go(A "-lldp eth0 -cdp eth0 -spare 192.168.0.1"), 0);
	for (int k = 0; k < 2; k++)
		CHECK(nsent == 2 && tells(k, "203.0.113.40") && !tells(k, "192.168.0.1") && !tells(k, "203.0.113.41"));
	/* not spare: the first, as ever */
	go(A "-lldp eth0");
	CHECK(nsent == 1 && tells(0, "192.168.0.1") && !tells(0, "203.0.113.40"));
	/* before it in the list, and another port's changes nothing here */
	two_ports();
	node("eth0", "203.0.113.40");
	node("eth0", "192.168.0.1");
	node("eth1", "198.51.100.9");
	go(A "-lldp eth0 -spare 172.16.0.1,192.168.0.1");
	CHECK(nsent == 1 && tells(0, "203.0.113.40") && !tells(0, "192.168.0.1") && !tells(0, "198.51.100.9"));
	static const char *const bad[] = {"x", "", "1.2.3.4,", "1.2.3", "1.2.3.4,1.2.3.4,1.2.3.4,1.2.3.4,1.2.3.4", "::1"};
	for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
		char l[200];
		snprintf(l, sizeof l, A "-lldp eth0 -spare %s", bad[i]);
		CHECK_INT(go(l), 2);
	}
}
