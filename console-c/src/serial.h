/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * serial: a serial port's descriptor, as the Go service's console/internal/port/serial.go
 * (contracts §3), with its texts:
 *
 *   - opened O_RDWR|O_NOCTTY|O_NONBLOCK|O_CLOEXEC, then the line made raw with the settings
 *     asked for (TCGETS, termios as termiosFor, TCSETS), then both queues thrown away
 *     (TCFLSH TCIOFLUSH);
 *   - settings are given with TCSETS, never TCSETSW: with flow control holding the line, a
 *     drain could wait forever;
 *   - at the open, the port is asked not to wait for its output at close (TIOCSSERIAL
 *     closing_wait ASYNC_CLOSING_WAIT_NONE); that needs CAP_SYS_ADMIN, which the service
 *     does not have, so it is tried and its refusal ignored. Closing is therefore done on a
 *     thread of its own (serial_close_bg), as Go's `go p.Close()`: a tty's close waits for
 *     its output to drain, up to 30 s with flow control holding it;
 *   - a break is set and cleared by hand (TIOCSBRK, TIOCCBRK), never tcsendbreak, which
 *     would first wait for all output to be sent. The caller holds it SERIAL_BREAK_MS with a
 *     loop timer (hub_break): nothing here waits.
 *
 * Errors are Go's texts: "open /dev/ttyM0: no such file or directory", "/dev/ttyM0: setting
 * 115200 8N1: invalid argument", "speed 9601 is not one the ports have".
 */
#ifndef CONSOLE_C_SERIAL_H
#define CONSOLE_C_SERIAL_H

#include <stdbool.h>
#include <stddef.h>

#include "loop.h"
#include "portcfg.h"

/* How long a break lasts (Go's port.BreakLength). */
#define SERIAL_BREAK_MS 300
/* How long DTR stays down when it is dropped to hang up (Go's port.DTRLength). */
#define SERIAL_DTR_MS 1000

/* Open dev with the line settings l: the descriptor, or -1 with the text in err. */
int serial_open(const char *dev, const struct line *l, char *err, size_t errlen);

/* Give the open port fd (named dev, for the texts) the line settings l, at once and without
 * waiting for output to drain. 0, or -1 with the text in err (the old settings stay). */
int serial_apply(int fd, const char *dev, const struct line *l, char *err, size_t errlen);

/* t made raw, with the line settings l (Go's termiosFor). */
struct termios;
void serial_termios(struct termios *t, const struct line *l);

/* Put the line in break (on) or take it out. 0, or -1 with errno. */
int serial_break(int fd, bool on);

/* Drop DTR, or raise it again. 0, or -1 with errno. */
int serial_dtr(int fd, bool up);

/* Whether the serial device dev has a DTR line: a USB device's own console (CDC-ACM, ttyACMn)
 * has only a message for it (Go's port.HasDTR). */
bool serial_has_dtr(const char *dev);

/* Whether the port holds bytes still to send, in the kernel's queue or, where the driver can tell
 * (TIOCSERGETLSR), in the UART; one that cannot tell holds none. */
bool serial_sending(int fd);

/* The modem inputs: whether the device asserts CTS and DSR (TIOCMGET). 0, or -1 with errno
 * (a pty has none: ENOTTY). */
int serial_modem(int fd, bool *cts, bool *dsr);

/* Close the port, throwing away first what it still had to send (TCFLSH TCOFLUSH). The
 * close may still wait, for the hardware's own buffer with flow control holding it: the
 * loop uses serial_close_bg. */
void serial_close(int fd);

/* A close running on a thread of its own. */
struct serial_closing;

/* Close fd (as serial_close) on a detached thread, which calls loop_wake(l) when it is
 * done. Returns the handle to ask with serial_closed; NULL if no thread could be made, and
 * then fd was closed here, waiting. */
struct serial_closing *serial_close_bg(int fd, struct loop *l);

/* Whether the close has finished; when it says true the handle is freed. */
bool serial_closed(struct serial_closing *c);

/* Stop waiting for the close: the handle is freed when it finishes, and l is not woken
 * (the loop may be freed meanwhile). */
void serial_close_abandon(struct serial_closing *c);

#endif
