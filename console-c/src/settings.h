/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * settings: the backup of the console service's settings and its restore (contracts W §6),
 * as the Go service's console/internal/settings (Backup, Read, Prepare) and W/settings.go's
 * writes, with the plan's ruling R5 for the Opengear:
 *
 * The archive is gzip around a tar, byte for byte the layout Go's writers give it (the
 * deflate stream itself is zlib's, not Go's): a gzip header with no name, mtime 0, XFL 0
 * and OS 255; USTAR entries (mode 0600, uid and gid 0, no user or group names, the time
 * the backup's rounded to the nearest second, as archive/tar rounds it), each padded to
 * 512 bytes, and the two zero blocks at the end. The first entry is the manifest,
 * "con-ng-SETTINGS": "con-ng settings 1\nhost HOST\nmade YYYY-MM-DDTHH:MM:SSZ\n" and a
 * line "left out: WHAT\n" for each thing the archive does not hold; then each
 * file of settings_files that the state holds, in that order.
 *
 * settings_read takes an archive apart as Go's Read does (gzip.Reader over the bytes, the
 * tar read by archive/tar's rules: USTAR, PAX and GNU headers, a stream that ends at a
 * block's edge taken as the end, the gzip trailer looked at only if the tar reads up to it)
 * and gives Go's texts for every refusal. What Go's text holds an offset of its own
 * inflater for ("flate: corrupt input before offset N") gives zlib's place instead. R5 on
 * top: the files of features the Opengear does not offer (the SNMP traps') are read and dropped, not kept (still known names, still once each); the files kept hold at most SETTINGS_KEPT_MAX bytes in all, an
 * entry that would go past it refused at its header, before a byte of it is inflated
 * ("not a settings backup: too big"); a PAX or GNU header's data at most
 * SETTINGS_SPECIAL_MAX (Go: 1 MiB) and PAX sparse files refused ("archive/tar: invalid
 * tar header"; Go reads them). Each file kept is written as it is read, 0600, into a
 * folder the caller gives (a private one), never held whole in memory: what the reader
 * holds is zlib's window and state (about 40 KiB) and a 16 KiB buffer, whatever the
 * archive.
 *
 * settings_prepare checks the files in that folder as the service would load them, in
 * Go's order and with its texts: the users (store_open, with the unit's store options),
 * the ports (portcfg_load for the unit's ports), the network (netcfg_load_for with the
 * unit's offers; then written again with the trial id given, as netcfg_save writes),
 * the notice (notice_check; written again as checked), the crypto choice (cryptocfg_load),
 * the outside password check (its CA, its certificate and key, then aaa.json, aaacfg_load;
 * the first two, and all three together when it uses TLS, by con-aaa-tls: aaa.h),
 * the TLS pair (both or neither; Go's tls.X509KeyPair's PEM rules and texts, then the
 * image's openssl, run with a fixed argument list and no shell on the chosen blocks
 * written to files of their own: "x509 -noout -pubkey -in CERT" and "pkey -pubout -in KEY
 * -passin pass:", their outputs compared). Texts that Go takes from the x509 parser or the
 * key types are ours: "x509: malformed certificate" (openssl refused the certificate),
 * "tls: failed to parse private key" (openssl refused the key), "tls: private key does
 * not match public key" (for any mismatch, a type mismatch too).
 *
 * settings_restore is the whole of a restore: a private folder in the state (".restore-"
 * and six random characters, 0700; one left by a restore that never finished is removed
 * first), read (the upload then wiped and freed: its 1 MiB is not held while the checks
 * run), prepare (of the systems and the USB consoles only where a choice of their kind is on),
 * what is taken of these two made (restorepick.h), then the numbers whose log is held written, and
 * each file moved into the state: usb-consoles.json; if a system's number changes its device the users
 * without their rights on it; the systems and their keys; then in settings_files order
 * (fsync, chmod 0600, rename: on the same file system, so no copy is made), the state's
 * directory flushed, the folder removed. A refusal writes nothing into the state. A
 * failure to move a file stops there: the files moved before stay (Go's writes, no
 * rollback).
 *
 * Every function that can fail returns -1 with the text in err (errlen bytes,
 * NUL-terminated when errlen > 0).
 */
#ifndef CONSOLE_C_SETTINGS_H
#define CONSOLE_C_SETTINGS_H

#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <time.h>

#include "gojson.h"
#include "msetting.h"
#include "restorepick.h"

#define SETTINGS_MANIFEST "con-ng-SETTINGS"
#define SETTINGS_FORMAT "con-ng settings 1"
#define SETTINGS_MAX_FILE (256 << 10)    /* Go's MaxFile */
#define SETTINGS_MAX_ARCHIVE (1 << 20)   /* Go's MaxArchive: the upload */
#define SETTINGS_TAR_MAX (4 << 20)       /* Go's limit on the tar stream read */
#define SETTINGS_KEPT_MAX (1 << 20)      /* R5: the files kept, in all */
#define SETTINGS_SPECIAL_MAX (64 << 10)  /* a PAX or GNU header's data (Go: 1 MiB) */
#define SETTINGS_NFILES 21
#define SETTINGS_RECOVERY 14 /* recovery.json's place in settings_files */
#define SETTINGS_PANEL 15 /* front-panel.json's place in settings_files */
#define SETTINGS_OFFBOX 16 /* offbox-backup.json's */
#define SETTINGS_USERS 0    /* users.json's bit */
#define SETTINGS_AAA 7      /* aaa.json's */
#define SETTINGS_SYSTEMS 11 /* systems.json's */
#define SETTINGS_SYSTEM_KEYS 12 /* system-keys.json's */
#define SETTINGS_MSHIP_SYSTEMS 13 /* mothership-systems.json's */
#define SETTINGS_USB 18 /* usb-consoles.json's */
#define SETTINGS_SNAPSHOTS 19 /* snapshots.json's */
#define SETTINGS_UPS 20 /* ups.json's */
#define SETTINGS_OPENSSL "/usr/bin/openssl"

/* Remove the private folders that restores cut short left in state: they may hold the web
 * certificate's key. At the service's start, and before each restore; none runs meanwhile. */
void settings_remove_stale(const char *state);

#define SETTINGS_RESTORE_PREFIX ".restore-"

/* Go's settings.Files, in order. */
extern const char *const settings_files[SETTINGS_NFILES];

/* Whether settings_files[i] is one of R5's, read and dropped on the Opengear: said by name, in
 * settings.c's table. A file the table does not name (settings_named) is dropped. */
bool settings_skipped(int i);
bool settings_named(int i);

/* What the unit is, for the checks. */
struct settings_unit {
	int nports;          /* the ports there (portcfg_load's count) */
	const char *offers;  /* the network offers (netcfg_load_for's) */
	bool root_is_user;   /* the store's option (store_opts) */
	const char *openssl; /* the openssl program; NULL: SETTINGS_OPENSSL */
	const char *helpers; /* con-aaa-tls's folder; NULL: AAA_HELPERS (aaa.h) */
	unsigned chosen;     /* a restore: what it takes of the systems and USB consoles (PICK_..., restorepick.h) */
	bool no_usb;         /* the unit has no USB consoles: their choices are as not made */
};

/* Go's Backup of the files kept in dir: the archive appended to out. The files are read as
 * Go's safefile.Read reads them (not a link, a plain file), each and all together at most
 * SETTINGS_KEPT_MAX bytes (Go: 16 MiB each, no total): over that, "the settings are too
 * big for a backup: over 1048576 bytes" (a backup this unit could not take back). now: the
 * backup's time (the manifest's in UTC, the entries' rounded to the second). */
int settings_backup(const char *dir, const char *host, struct timespec now, struct buf *out,
		    char *err, size_t errlen);

/* What a backup does not hold, for people, as a JSON list (the manifest names the same). */
void settings_left_out_json(struct buf *b);

/* What settings_read found. */
struct settings_found {
	unsigned kept;     /* bit i: settings_files[i] was in the archive, written into dir */
	unsigned skipped;  /* bit i: was in the archive and dropped (R5) */
	char unit[33];     /* the unit it is from, by its manifest (unitid.h); "": not told */
	/* The switches for a mothership, by its manifest: "true", "false" or "" (not told). They are no files
	 * of a backup, for an older con-ng refuses one with a file it does not know. */
	char sw[MSET_COUNT][6];
	int users; /* the switch for people from mothership (enum pushsw_level); -1: not told */
	size_t kept_bytes; /* the bytes of the files kept */
	size_t tar_bytes;  /* the bytes of tar inflated (tests: the gzip bomb) */
	size_t data_reads; /* the entries' data read, in reads of up to 16 KiB (tests) */
};

/* Go's Read of the archive gz (len bytes), with R5: each file kept written into dir
 * (which must exist and be private; the files there must not exist yet). 0, -1 with Go's
 * text (a refusal), or -2 when dir could not be written (the system's text); some of the
 * files may have been written into dir either way. */
int settings_read(const void *gz, size_t len, const char *dir, struct settings_found *f,
		  char *err, size_t errlen);

/* Go's Prepare of the files kept in dir (bit i of kept: settings_files[i] is there), for
 * this unit, with the trial id given: dir's network.json and notice.txt rewritten as they
 * are to be written. 0 and *count (the files to write), -1 with Go's text (a refusal), or
 * -2 when the check could not be made (dir not written, openssl not run). */
int settings_prepare(const char *dir, unsigned kept, const struct settings_unit *u,
		     const char *trial, int *count, char *err, size_t errlen);

/* The whole of a restore (see above) of the archive gz (len bytes, malloc'd: freed here,
 * wiped first). cancel (may be NULL): when it reads non-zero before the first file is
 * moved, nothing is moved and the result is -1 with "cancelled" (status 0). allowed (may be
 * NULL) is asked once the state is held against con-users (safefile_lock, which may have
 * waited), just before the first file is moved: 0, or the status to refuse with (the text in
 * err), and nothing is moved. Then the last check, Go's keepsAdmin: a restore of the users or
 * of the outside password check that would leave no administrator is refused. */
struct settings_restored {
	int count;        /* the backup's files restored or taken in part, but usb-consoles.json */
	unsigned skipped; /* bit i: settings_files[i] was dropped (R5) */
	int status;       /* 200; 400 for a refusal (Read's or Prepare's); 500 when the state
			     could not be written (written then tells whether any file was) */
	bool written;     /* the writing was begun: the service is to start again, whatever became of it */
	struct picked picked; /* what is said of the systems and USB consoles: picked_free */
};
int settings_restore(const char *state, char *gz, size_t len, const struct settings_unit *u,
		     const char *trial, atomic_int *cancel,
		     int (*allowed)(void *arg, char *err, size_t errlen), void *arg,
		     struct settings_restored *r, char *err, size_t errlen);

/* con-consoled reform: the private keys for the login servers in the state folder, by con-aaa-tls. 0, 1 (the
 * unit's cannot be opened), or below 0. */
int settings_reform_client(const char *state, char *err, size_t errlen);

/* For the certificate's install (certcmd.h), the restore's own means:
 * settings_pem_next: Go's pem.Decode of data: true, the next block (its type in data, its
 * bytes malloc'd, NULL when memory runs out: the caller wipes and frees them) and where the
 * rest starts; false: no more.
 * settings_openssl: openssl run with argv (no shell), stdin the descriptor in (-1: nothing),
 * its standard output into out: 0, 1 (it refused), -1 with errno (not run). */
struct settings_pem {
	const char *type;
	size_t tlen;
	unsigned char *der;
	size_t derlen;
	bool headers; /* the block had headers (Proc-Type: an encrypted key) */
};
bool settings_pem_next(const char *data, size_t len, struct settings_pem *b, size_t *next);
int settings_openssl(const char *prog, char *const argv[], int in, struct buf *out);

/* R5's audit line: "settings restored (N files); the service starts again", with
 * "; skipped: A, B" after "files" when files were dropped (in settings_files order). */
void settings_audit_line(struct buf *b, int count, unsigned skipped);

#endif
