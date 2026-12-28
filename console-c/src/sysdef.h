/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * sysdef: a defined system's definition (never a secret), its JSON, its rules, and the
 * catalogue of the algorithms it may name, as the Go service's console/internal/systems
 * (systems.go's Def, catalogue.go), with its texts.
 */
#ifndef CONSOLE_C_SYSDEF_H
#define CONSOLE_C_SYSDEF_H

#include <stdbool.h>
#include <stddef.h>

#include "gjdecode.h"
#include "gojson.h"
#include "syslabel.h"

/* The lists of algorithms, in the JSON's order: kex, ciphers, macs, hostkeys. */
enum { SYS_KEX, SYS_CIPHERS, SYS_MACS, SYS_HOSTKEYS, SYS_LISTS };
extern const char *const sys_list_names[SYS_LISTS];

/* A list of texts, each malloc'd. */
struct syslist {
	char **v;
	int n;
};
void syslist_free(struct syslist *l);
int syslist_add(struct syslist *l, const char *s, size_t len); /* 0, -1: no memory */
int syslist_copy(struct syslist *to, const struct syslist *from);
bool syslist_has(const struct syslist *l, const char *s);
bool syslist_same(const struct syslist *a, const struct syslist *b);

/* A system reached by Telnet has no user name, key, host key or algorithms: people log in by
 * hand. In the file the user name of a system not reached by SSH is its protocol and SYS_MARK: a
 * con-ng from before the protocols reads an SSH system without an accepted host key, which it
 * never connects, and drops the protocol when it writes the file, not the mark. */
#define SYS_SSH "ssh"
#define SYS_TELNET "telnet"
#define SYS_MARK "(no-login)"
#define SYS_BY_HAND "this system is reached by Telnet: people log in by hand, and nothing is saved for it"
#define SYS_PROXIED "this system is reached through a port of its own: people log in at the device itself, and nothing is saved for it"
/* Shown as a screen by the browser (Go's screen.go): on this unit such a system is kept and
 * listed, and never opened. What an administrator accepted for the device stays with it. */
#define SYS_VNC "vnc"
#define SYS_RDP "rdp"
#define SYS_ILO4 "ilo4"
#define SYS_SCREEN "this system is shown as a screen: it has no host key, no key and no terminal"
#define SYS_SCREEN_FAR "a screen opens through mothership only: this unit has too little memory"
#define SYS_NEWER "this system was defined by a newer con-ng, with a protocol that this one does not know"

#define SYSID_LEN 33

/* A device's accepted certificate (Go's cert.go). Every text is malloc'd. */
struct syscert {
	char *sha384; /* of the DER, 96 hex digits */
	char *tls;    /* the version it was accepted with: "ssl3", "1.0" to "1.3" */
	char *at;     /* the day */
	char *until;  /* the day it ends, "" */
	char *via;    /* "mothership": seen by it, not by this unit; "" */
};
struct syscert *syscert_copy(const struct syscert *c); /* NULL without memory */
void syscert_free(struct syscert *c);		       /* NULL: nothing */
bool syscert_same(const struct syscert *a, const struct syscert *b); /* NULL: none */
void syscert_json(struct buf *b, const struct syscert *c);

/* The texts of a screen (Go's Screen), each malloc'd. */
enum { SCR_USER, SCR_DOMAIN, SCR_SEC, SCR_TLS, SCR_VIA };
#define SYS_TEXTS 5
#define SYS_SCREEN_IDLE_MIN 5 /* minutes, at least; 0: 60 */
struct sysextra {
	char *t[SYS_TEXTS];
	bool view_only;
};

/* Every text is malloc'd and never NULL once the definition is made (sysdef_init,
 * sysdef_copy, sysdef_decoded). */
struct sysdef {
	int n; /* 101 to 116 */
	char *name, *host, *username;
	int tcp_port;
	bool ssh_off;
	int ssh_port; /* 0: 3000 + n */
	bool log_off;
	int idle_min;
	struct syslist alerts;
	struct syslist alg[SYS_LISTS];
	char *host_key; /* "TYPE BASE64", "" for none accepted */
	char *key;      /* the name of the key it logs in with, "" for none */
	char *protocol; /* "" for SSH, SYS_TELNET, one of those below, a screen's, or a newer con-ng's (Go's protocol.go) */
	/* of a system reached through a TCP port of this unit, which is ssh_port (Go's webport.go) */
	char *present;	      /* "" for link, "port", "both" */
	int open_min;	      /* 0: 60 */
	struct syscert *cert; /* the accepted one, NULL for none; never set by a definition itself */
	struct sysextra *screen; /* a screen's, NULL for none */
	char id[SYSID_LEN]; /* what a mothership knows it by (sysid.h), "" for none, "?" for one read that cannot be used:
			     * the store's to give, and in the file alone */
};

int sysdef_init(struct sysdef *d); /* all empty; 0, -1: no memory */
int sysdef_copy(struct sysdef *to, const struct sysdef *from);
void sysdef_free(struct sysdef *d);
/* Their ids aside. */
bool sysdef_same(const struct sysdef *a, const struct sysdef *b);
/* Set *field to a copy of s (NULL s: ""). 0, or -1 with the old text kept. */
int sysdef_text(char **field, const char *s);

/* Go's Validate; saved: a definition read from the file, which may name host-key algorithms
 * no longer offered. 0, or -1 with Go's text. */
int sysdef_validate(const struct sysdef *d, bool saved, char *err, size_t errlen);
/* The TCP port SSH to the system through the unit listens on; 0 when off. */
int sysdef_ssh_at(const struct sysdef *d);

/* ---- a system reached through a TCP port of this unit: con-ng ends the user's TLS there and passes
 * the bytes to the device, unchanged and not looked at (web-tls, web-oldtls, web-tcp, tls, oldtls,
 * tcp) ---- */

#define SYS_MIN_OPEN 5 /* open_min, minutes */
#define SYS_MAX_OPEN 1440
#define SYS_DEFAULT_OPEN 60
#define SYS_FIRST_PORT 1024 /* the lowest port of such a system */
/* Links' ports: a browser keeps storage for a name and port, so a number should not come again soon
 * for another device. */
#define SYS_PICK_FIRST 3300
#define SYS_PICK_LAST 3999

bool sysdef_proxied(const struct sysdef *d);
bool sysdef_web(const struct sysdef *d); /* a browser opens it */
/* What con-ng speaks with the device: "none", "new" or "old". */
const char *sysdef_device_tls(const struct sysdef *d);
/* What people get: "link" (a click opens the page), "port" (they are told the port) or "both". */
const char *sysdef_shows(const struct sysdef *d);
int sysdef_open_for(const struct sysdef *d); /* minutes */
int sysdef_port_at(const struct sysdef *d);  /* its port on this unit, 0 for a system without one */
/* Why the system cannot be opened on this unit, NULL if it can. */
const char *sysdef_proxy_ready(const struct sysdef *d);
/* Whether c can be the accepted certificate of d's device: 0, or -1 with Go's text. */
int sysdef_check_cert(const struct sysdef *d, const struct syscert *c, char *err, size_t errlen);
/* Who logs in, for the activity log: the user name, or how else it is reached. */
const char *sysdef_how(const struct sysdef *d);
/* A free port for a link: at random from SYS_PICK_FIRST to SYS_PICK_LAST, or, if all are taken, the
 * first free one from SYS_FIRST_PORT on. 0 with the text: none. */
int sys_pick_port(bool (*taken)(void *arg, int port), void *arg, char *err, size_t errlen);

/* The definition as encoding/json writes it, without the braces around it; as it is in the
 * file; and as it begins the API's view, which has the protocol at its end (systems_view). */
void sysdef_json(struct buf *b, const struct sysdef *d);
void sysdef_json_file(struct buf *b, const struct sysdef *d);
void sysdef_json_view(struct buf *b, const struct sysdef *d);
/* The protocol by its name, SSH's too; and the TCP port one has if none is given. */
const char *sysdef_proto(const struct sysdef *d);
bool sysdef_telnet(const struct sysdef *d);
bool sysdef_screen(const struct sysdef *d);
/* A login is accepted for the screen. */
bool sysdef_accepted(const struct sysdef *d);
/* What is accepted for the screen: taken from old (NULL: nothing, so taken away) if that is
 * the same device by the same protocol. 0, -1: no memory. */
int sysdef_accept_as(struct sysdef *d, const struct sysdef *old);
int sysdef_default_port(const struct sysdef *d);
/* Why nothing can be saved, fetched or tested for its login: NULL for an SSH system. */
const char *sysdef_no_login(const struct sysdef *d);
/* What was read from the file made into what it means (Go's loaded). 0, -1: no memory. */
int sysdef_loaded(struct sysdef *d);
/* ["a","b"] */
void syslist_json(struct buf *b, const struct syslist *l);

/* A definition being decoded: its fields for gjdecode, for a file's (request false) or a
 * request's (no host_key, cert or id; ssh_off absent means off: *ssh_off_set). */
#define SYSDEF_FIELDS 19
struct sysdef_in {
	struct gjd_int n, tcp_port, ssh_port, idle_min;
	struct gjd_str name, host, username, host_key, key, protocol, id;
	struct gjd_bool ssh_off, log_off;
	struct gjd_strs alerts, alg[SYS_LISTS];
	struct gjd_field algf[SYS_LISTS];
	struct gjd_obj algo, screen;
	struct gjd_str present, certs[5];
	struct gjd_int open_min;
	struct gjd_field certf[5];
	struct gjd_obj cert;
	struct gjd_str screent[SYS_TEXTS];
	struct gjd_bool view_only;
	struct gjd_field screenf[SYS_TEXTS + 1];
	struct gjd_field fields[SYSDEF_FIELDS];
	int nfields;
};
void sysdef_in_init(struct sysdef_in *in, bool request);
/* What was decoded as a definition (made here; sysdef_free it), and the lists of in freed.
 * 0, or -1: no memory. */
int sysdef_decoded(struct sysdef_in *in, struct sysdef *d);

/* Go's cleanHostKey: "TYPE BASE64" (with_host: "HOST TYPE BASE64" too) as "TYPE BASE64",
 * malloc'd; NULL with the text in err. */
char *sys_clean_host_key(const char *line, bool with_host, char *err, size_t errlen);

/* Whether h is an address or a host name. */
bool sysdef_valid_host(const char *h);

/* Whether s holds a control character (a NUL as gojson keeps it included). */
bool sys_has_control(const char *s);
/* 1 to 32 letters, digits, '.', '-', '_'. */
bool sys_valid_name(const char *s);

/* ---- the catalogue ---- */

struct syschoice {
	int list;
	const char *name;
	bool legacy;
	const char *hint; /* NULL: none */
};
/* Every algorithm a definition may name, defaults first within each list. */
const struct syschoice *sys_catalogue(int *n);
/* The catalogue as the API gives it. */
void sys_catalogue_json(struct buf *b);
/* The catalogue's entry, NULL if it has none. */
const struct syschoice *sys_choice(int list, const char *name);
/* An algorithm no longer offered that a saved definition may hold. */
bool sys_retired(int list, const char *name);

/* json.MarshalIndent(v, "", "  ") of the compact JSON in, and a newline, at out's end. */
void sys_json_indent(struct buf *out, const char *in, size_t len);

#endif
