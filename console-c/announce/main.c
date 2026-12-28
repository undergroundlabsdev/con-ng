/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * con-announce: tells the neighbours on the unit's Ethernet ports who the unit is, by one LLDP
 * and one CDP frame, and ends. For units with too little memory for con-neighbours, which stays
 * and listens too (console/cmd/con-neighbours; the frames are the same): console-sync starts
 * this one once a minute (usr/lib/con-ng/announce). It receives nothing.
 *
 *	con-announce [bye] -user NAME -dir DIR [-lldp IF,IF] [-cdp IF,IF] [-spare ADDR,ADDR]
 *		[-model TEXT] [-version TEXT]
 *
 * bye: that the unit goes (a TTL of 0), so that a switch forgets it. DIR, an empty directory of
 * root's, becomes the root directory. ADDR: an IPv4 address that is told only while its port has
 * no other: the fixed one the Opengear's eth0 has beside its DHCP address, the same on every unit.
 *
 * Exit codes: 1 a failure, 2 wrong arguments; the reason on standard error, one line. A port
 * without a link, or down, is no failure: nobody is there. A port that cannot be sent on does not
 * keep the others from it.
 *
 * As root it does only this: ask the kernel for the ports and their addresses, find the
 * account, and open a packet socket for each port. The sockets have no protocol, and are bound
 * to none: the kernel then hands them no frame at all (packet(7)); they can only send. The
 * frames are made. Then it gives up root (confine), last by seccomp's strict mode: from there
 * on it can write to what it has open and end, no more. It has LIMIT seconds in all: the
 * kernel ends it then, wherever it hangs.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <ifaddrs.h>
#include <linux/seccomp.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <netinet/in.h>
#include <netpacket/packet.h>
#include <pwd.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <unistd.h>

#include "frame.h"

#define LIMIT 5
#ifndef SYSNET /* a test's own */
#define SYSNET "/sys/class/net"
#endif
#define JOINED "bond0" /* the device of joined sockets (net-join) */
#define PORTS 4

struct port {
	char name[IFNAMSIZ];
	bool lldp, cdp; /* send */
	bool there, up;
	bool joined; /* one of JOINED's: its addresses are there */
	bool spare; /* its IPv4 address is a spare one */
	int index, fd;
	struct self self;
};

static struct port ports[PORTS];
static int nports;
static uint8_t spares[PORTS][4];
static int nspares;
static uint8_t frames[PORTS][2][FRAME_MAX];
static size_t lens[PORTS][2];

/* Ends the program: by itself, for seccomp's strict mode knows exit, and not exit_group. */
static _Noreturn void end(int code)
{
	for (;;)
		syscall(SYS_exit, code);
}

static void say(const char *a, const char *b, const char *c)
{
	char t[256] = "con-announce: ";
	size_t n = strlen(t);
	const char *const parts[] = {a, b, c, "\n"};
	for (int i = 0; i < 4; i++)
		for (const char *p = parts[i]; *p != '\0' && n < sizeof t - (i < 3); p++)
			t[n++] = *p;
	if (write(2, t, n) < 0)
		return; /* nobody to tell */
}

static _Noreturn void fail(const char *a, const char *b, const char *c)
{
	say(a, b, c);
	end(1);
}

static _Noreturn void usage(const char *what)
{
	say("wrong arguments at ", what, "");
	end(2);
}

/* The ports of a list, "eth0,eth1", for one protocol. */
static void take_ports(const char *list, bool cdp)
{
	for (const char *p = list;; p++) {
		size_t n = strspn(p, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-");
		int i = 0;
		if (n == 0 || n >= IFNAMSIZ || (p[n] != ',' && p[n] != '\0'))
			usage(list);
		while (i < nports && (strncmp(ports[i].name, p, n) != 0 || ports[i].name[n] != '\0'))
			i++;
		if (i == PORTS)
			usage(list);
		if (i == nports) {
			memcpy(ports[i].name, p, n);
			nports++;
		}
		*(cdp ? &ports[i].cdp : &ports[i].lldp) = true;
		p += n;
		if (*p == '\0')
			return;
	}
}

/* The spare addresses, "192.168.0.1,...". */
static void take_spares(const char *list)
{
	for (const char *p = list;; p++) {
		char t[INET_ADDRSTRLEN];
		size_t n = strcspn(p, ",");
		if (n >= sizeof t || nspares == PORTS)
			usage(list);
		memcpy(t, p, n);
		t[n] = '\0';
		if (inet_pton(AF_INET, t, spares[nspares++]) != 1)
			usage(list);
		p += n;
		if (*p == '\0')
			return;
	}
}

static bool is_spare(const uint8_t *a)
{
	for (int i = 0; i < nspares; i++)
		if (memcmp(spares[i], a, 4) == 0)
			return true;
	return false;
}

/* An address a port may say: none that holds only on the link or the unit (Go's
 * IsGlobalUnicast). */
static bool sayable4(const uint8_t *a)
{
	return a[0] != 127 && (a[0] & 0xf0) != 0xe0 && !(a[0] == 169 && a[1] == 254) &&
	       (a[0] | a[1] | a[2] | a[3]) != 0 && (a[0] & a[1] & a[2] & a[3]) != 0xff;
}

static bool sayable6(const struct in6_addr *a)
{
	return !IN6_IS_ADDR_UNSPECIFIED(a) && !IN6_IS_ADDR_LOOPBACK(a) && !IN6_IS_ADDR_MULTICAST(a) &&
	       !IN6_IS_ADDR_LINKLOCAL(a);
}

/* Whether an entry of the kernel's list is the device's (an IPv4 address may have a label, "eth0:1"). */
static bool of_dev(const char *dev, const char *name)
{
	size_t n = strlen(dev);
	return name != NULL && strncmp(name, dev, n) == 0 && (name[n] == '\0' || name[n] == ':');
}

/* Joined sockets carry one MAC address, both: a frame with it from the one not in use would have
 * the switch send the other's traffic there. So a joined port says its own. */
static void own_mac(struct port *p)
{
	static const char *const parts[] = {SYSNET, "/", NULL, "/bonding_slave/perm_hwaddr"};
	char path[128] = "", text[18] = "", *at = text;
	uint8_t mac[6];
	for (int i = 0; i < 4; i++)
		strncat(path, i == 2 ? p->name : parts[i], sizeof path - 1 - strlen(path));
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return;
	ssize_t n = read(fd, text, sizeof text - 1);
	close(fd);
	if (n != 17)
		return;
	for (int i = 0; i < 6; i++) {
		const char *from = at;
		mac[i] = (uint8_t)strtoul(from, &at, 16);
		if (at != from + 2 || *at != (i < 5 ? ':' : '\0'))
			return;
		at++;
	}
	memcpy(p->self.mac, mac, 6);
}

/* What the kernel says of the ports: index, MAC address, and each its own addresses, never
 * another's: they would tell one network of the other. */
static void look(void)
{
	struct ifaddrs *all;
	if (getifaddrs(&all) != 0)
		fail("the ports: ", strerror(errno), "");
	for (const struct ifaddrs *a = all; a != NULL; a = a->ifa_next)
		for (int i = 0; i < nports; i++)
			if ((a->ifa_flags & IFF_SLAVE) != 0 && a->ifa_name != NULL && strcmp(a->ifa_name, ports[i].name) == 0)
				ports[i].joined = true;
	for (const struct ifaddrs *a = all; a != NULL; a = a->ifa_next) {
		for (int i = 0; i < nports; i++) {
			struct port *p = &ports[i];
			if (a->ifa_addr == NULL ||
			    !of_dev(p->joined && a->ifa_addr->sa_family != AF_PACKET ? JOINED : p->name, a->ifa_name))
				continue;
			if (a->ifa_addr->sa_family == AF_PACKET) {
				const struct sockaddr_ll *l = (const struct sockaddr_ll *)a->ifa_addr;
				if (l->sll_hatype != ARPHRD_ETHER || l->sll_halen != 6)
					continue;
				p->index = l->sll_ifindex;
				memcpy(p->self.mac, l->sll_addr, 6);
				if (p->joined)
					own_mac(p);
				p->there = true;
				p->up = (a->ifa_flags & IFF_UP) != 0;
			} else if (a->ifa_addr->sa_family == AF_INET && (!p->self.has4 || p->spare)) {
				const uint8_t *v4 = (const uint8_t *)&((const struct sockaddr_in *)a->ifa_addr)->sin_addr;
				if (!sayable4(v4) || (p->self.has4 && is_spare(v4)))
					continue;
				p->spare = is_spare(v4);
				memcpy(p->self.v4, v4, 4);
				p->self.has4 = true;
			} else if (a->ifa_addr->sa_family == AF_INET6 && !p->self.has6) {
				const struct sockaddr_in6 *in = (const struct sockaddr_in6 *)a->ifa_addr;
				memcpy(p->self.v6, &in->sin6_addr, 16);
				p->self.has6 = sayable6(&in->sin6_addr);
				p->self.six_first = !p->self.has4;
			}
		}
	}
	freeifaddrs(all);
}

/* A socket that can send on the port and never gets a frame: no protocol, bound to none. */
static int sender(int index)
{
	struct sockaddr_ll to = {.sll_family = AF_PACKET, .sll_protocol = 0, .sll_ifindex = index};
	int fd = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
	if (fd < 0 || bind(fd, (const struct sockaddr *)&to, sizeof to) != 0)
		return -1;
	return fd;
}

/* Gives up root for good, and nearly everything else: DIR the root directory, no groups but the
 * account's, no more rights to be had, no process, no descriptor, no file over 4 KiB (its
 * messages); then seccomp's strict mode. */
static void confine(uid_t uid, gid_t gid, const char *dir)
{
	static const struct {
		int what;
		rlim_t most;
	} limits[] = {{RLIMIT_FSIZE, 4096}, {RLIMIT_CORE, 0}, {RLIMIT_NOFILE, 0}, {RLIMIT_NPROC, 0}};
	if (chroot(dir) != 0 || chdir("/") != 0)
		fail(dir, ": ", strerror(errno));
	for (size_t i = 0; i < sizeof limits / sizeof limits[0]; i++) {
		struct rlimit r = {limits[i].most, limits[i].most};
		if (setrlimit(limits[i].what, &r) != 0)
			fail("the limits: ", strerror(errno), "");
	}
	if (setgroups(0, NULL) != 0 || setresgid(gid, gid, gid) != 0 || setresuid(uid, uid, uid) != 0 ||
	    prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
		fail("giving up root: ", strerror(errno), "");
	if (setuid(0) == 0 || getuid() != uid || geteuid() != uid || getegid() != gid)
		fail("root could be had again", "", "");
	/* A kernel without it: the rest above holds. Said, so that it is seen. */
	if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_STRICT) != 0)
		say("without seccomp: ", strerror(errno), "");
}

int main(int argc, char **argv)
{
	const char *user = NULL, *dir = NULL, *model = NULL, *version = NULL, *lldp = NULL, *cdp = NULL, *spare = NULL;
	const struct {
		const char *name;
		const char **to;
	} options[] = {{"-user", &user}, {"-dir", &dir}, {"-model", &model}, {"-version", &version},
		       {"-lldp", &lldp}, {"-cdp", &cdp}, {"-spare", &spare}};
	bool bye = false;
	int i = 1, left = 0, code = 0;
	alarm(LIMIT);
	if (argc > 1 && strcmp(argv[1], "bye") == 0) {
		bye = true;
		i++;
	}
	for (; i < argc; i += 2) {
		size_t k = 0;
		while (k < sizeof options / sizeof options[0] && strcmp(argv[i], options[k].name) != 0)
			k++;
		if (k == sizeof options / sizeof options[0] || i + 1 == argc || *options[k].to != NULL)
			usage(argv[i]);
		*options[k].to = argv[i + 1];
	}
	if (user == NULL || dir == NULL || (lldp == NULL && cdp == NULL)) {
		say("-user, -dir and one of -lldp and -cdp are needed", "", "");
		end(2);
	}
	if (lldp != NULL)
		take_ports(lldp, false);
	if (cdp != NULL)
		take_ports(cdp, true);
	if (spare != NULL)
		take_spares(spare);
	/* Nothing it was started with stays open but its messages' way. */
	for (int fd = 3; fd < 64; fd++)
		close(fd);

	const struct passwd *who = getpwnam(user);
	if (who == NULL || who->pw_uid == 0 || who->pw_gid == 0)
		fail("no account ", user, " to run as");
	uid_t uid = who->pw_uid;
	gid_t gid = who->pw_gid;
	struct utsname host;
	if (uname(&host) != 0)
		host.nodename[0] = '\0';
	look();
	for (i = 0; i < nports; i++) {
		struct port *p = &ports[i];
		if (!p->there) {
			say(p->name, " is not there", "");
			continue;
		}
		p->fd = -1;
		if (p->up && (p->fd = sender(p->index)) < 0) {
			say(p->name, ": the socket: ", strerror(errno));
			code = 1;
			continue;
		}
		left++;
		if (!p->up)
			continue;
		p->self.port = p->name;
		p->self.name = host.nodename;
		p->self.model = model;
		p->self.version = version;
		if (p->lldp)
			lens[i][0] = lldp_frame(frames[i][0], &p->self, LLDP_HOLD, bye);
		if (p->cdp)
			lens[i][1] = cdp_frame(frames[i][1], &p->self, bye);
	}
	if (left == 0)
		end(1);
	confine(uid, gid, dir);

	for (i = 0; i < nports; i++) {
		for (int k = 0; k < 2; k++) {
			if (lens[i][k] == 0 || write(ports[i].fd, frames[i][k], lens[i][k]) >= 0)
				continue;
			if (errno == ENETDOWN || errno == ENOBUFS || errno == ENXIO) /* no link, or gone down since */
				continue;
			say(ports[i].name, ": not sent: ", strerror(errno));
			code = 1;
		}
	}
	end(code);
}
