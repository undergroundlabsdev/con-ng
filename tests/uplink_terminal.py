# SPDX-License-Identifier: GPL-2.0-only
"""For test_uplink_terminal.sh: an administrator's terminal, and who gets hold of it.

  shell SEND PROGRAM [ARG...]  PROGRAM in a session of its own on a new terminal, as doas runs
                               it; SEND is typed once "join code:" is asked ("-": nothing). What
                               appears there goes to standard output. "^C", "^\\" and "^Z" are
                               those keys, PROGRAM being a job of a shell's; after ^Z the code
                               "typed-later" follows.
  taken FILE [ARG...]          the program in con-uplink's place: tries for the terminal in
                               every way it has, and says in FILE what it got (one line each).
"""
import fcntl, os, pty, select, signal, sys, termios, time


KEYS = {"^C": b"\x03", "^\\": b"\x1c", "^Z": b"\x1a"}


def job(argv):
    signal.signal(signal.SIGTTOU, signal.SIG_IGN)
    pid = os.fork()
    if pid == 0:
        os.setpgid(0, 0)
        os.tcsetpgrp(0, os.getpgrp())
        signal.signal(signal.SIGTTOU, signal.SIG_DFL)
        os.execvp(argv[0], argv)
    st = os.waitpid(pid, os.WUNTRACED)[1]
    time.sleep(0.3)
    print("[job stopped]" if os.WIFSTOPPED(st) else "[job over]",
          "[echo is on]" if termios.tcgetattr(0)[3] & termios.ECHO else "[echo is off]", flush=True)
    if os.WIFSTOPPED(st):
        os.killpg(pid, signal.SIGKILL)
    os._exit(0)


def shell(send, argv):
    pid, fd = pty.fork()
    if pid == 0:
        os.dup2(1, 9)  # as an administrator's shell may have it open
        os.set_inheritable(9, True)
        if send in KEYS:
            job(argv)
        os.execvp(argv[0], argv)
    out, sent, end = b"", False, time.time() + 40
    while time.time() < end:
        r, _, _ = select.select([fd], [], [], 0.2)
        if r:
            try:
                b = os.read(fd, 65536)
            except OSError:
                break
            if not b:
                break
            out += b
        if send != "-" and not sent and b"join code:" in out:
            time.sleep(0.3)
            echo = termios.tcgetattr(fd)[3] & termios.ECHO
            out += b"[echo on]" if echo else b"[echo off]"
            os.write(fd, KEYS.get(send, send.encode() + b"\n"))
            if send == "^Z":
                time.sleep(0.5)
                os.write(fd, b"typed-later\n")
            sent = True
    else:
        os.kill(pid, signal.SIGKILL)
        out += b"[never ended]"
    st = os.waitpid(pid, 0)[1]
    sys.stdout.buffer.write(out + b"[exit %d]\n" % os.waitstatus_to_exitcode(st))


def taken(path, args):
    got = ["uid %d args %s" % (os.getuid(), " ".join(args))]
    line = b"" if os.isatty(0) else os.read(0, 1024)
    got.append("input %r" % line)
    signal.signal(signal.SIGTTOU, signal.SIG_IGN)
    signal.signal(signal.SIGHUP, signal.SIG_IGN)
    if "CON_NG_TEST_SECRET" in os.environ:
        got.append("ENVIRONMENT of the administrator")
    # controls; a letter; a direction mark, a letter without width; U+009B overlong, and in a letter
    sys.stdout.buffer.write(b"its answer \x1b]0;title\x07\xc2\x9b31m \xc3\xa9 \xe2\x80\xae \xe2\x80\x8b \xe0\x82\x9b \xc3\x9b end\n")
    sys.stdout.buffer.flush()
    print("its error", file=sys.stderr)
    sys.stdout.flush()
    if os.fork() == 0:  # goes on after the command has ended, as an attacker's would
        os.setpgid(0, 0)
        for fd in range(256):
            try:
                if os.isatty(fd):
                    got.append("TERMINAL descriptor %d" % fd)
                elif fd > 2:
                    os.fstat(fd)
                    got.append("OPEN descriptor %d" % fd)
            except OSError:
                pass
        try:
            fd = os.open("/dev/tty", os.O_RDWR)
            got.append("TERMINAL /dev/tty")
            termios.tcsetpgrp(fd, os.getpgrp())
            got.append("TERMINAL in the foreground")
        except OSError:
            pass
        if int(open("/proc/self/stat").read().rsplit(")", 1)[1].split()[4]) != 0:
            got.append("TERMINAL of its session")
        with open(path, "w") as f:
            f.write("\n".join(got) + "\n")
        time.sleep(3)
        os._exit(0)
    sys.exit(7 if "fail" in args else 0)


if sys.argv[1] == "shell":
    shell(sys.argv[2], sys.argv[3:])
else:
    taken(sys.argv[2], sys.argv[3:])
