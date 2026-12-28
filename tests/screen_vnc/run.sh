#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# VNC from con-ng's page to real servers: con-consoled and con-devtls as they are, TigerVNC in a
# network of its own beside them, a real browser (drive.py has the checks). On the build VM only,
# in networks without a way out; as an ordinary user.
#
# Usage: SERVERS=DIR CHROME=PROGRAM FIREFOX=PROGRAM screen_vnc/run.sh
#   DIR: Debian's tigervnc-standalone-server, tigervnc-tools, xterm and what they need, unpacked
#   there (apt-get download, dpkg -x), several with ':' between them; nothing is installed. A
#   browser not given is left out.
#   DRIVE=hostile.py: a hostile server in place of the real ones.
#   DRIVE=../screen_rdp/drive.py: FreeRDP's server (freerdp3-shadow-x11 and winpr3-utils too);
#   DRIVE=../screen_rdp/hostile.py: a hostile one.
#   DRIVE=paste.py: the Paste button, to TigerVNC and to an RDP server that notes what comes.
#   DRIVE=keyboard.py: the virtual keyboard, to the same two.
#   SHOTS=DIR: pictures of the page are put there.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
top=$(cd "$here/../.." && pwd)
: "${SERVERS:?}"
if [ -z "${IN_NET:-}" ]; then
    IN_NET=1 exec unshare --user --map-root-user --net --mount --pid --fork --kill-child "$0"
fi
W=$(mktemp -d /dev/shm/screen-vnc.XXXXXX)
trap 'rm -rf "${W:?}"' EXIT
trap 'exit 1' INT TERM HUP
mount -t proc proc /proc
ip link set lo up

# The programs, before the devices' folders are laid over the system's.
(cd "$top/console" && CGO_ENABLED=0 go build -tags screen_vnc,screen_rdp -o "$W/" ./cmd/con-consoled)
make -s -C "$top/console-c" BUILD="${CBUILD:-$W/c}" "${CBUILD:-$W/c}/con-devtls" > "$W/make.log" 2>&1 || { tail "$W/make.log"; exit 1; }
cp "${CBUILD:-$W/c}/con-devtls" "$W/"

mkdir -p "$W/etc/pam.d" "$W/devices"
cat > "$W/etc/pam.d/vnc" <<PAM
auth required pam_exec.so quiet expose_authtok $W/password-of
account required pam_permit.so
PAM
cat > "$W/password-of" <<'SH'
#!/bin/sh
[ "$PAM_USER" = tester ] && [ "$(tr -d '\000')" = Plain-Pass-1 ]
SH
chmod +x "$W/password-of"
printf 'root:x:0:\ntty:x:0:\n' > "$W/etc/group" # xterm gives its terminal to this group: here is only one
mount -t overlay o -o "lowerdir=$(echo "$SERVERS" | sed 's/:/\/usr:/g')/usr:/usr" /usr
mount -t overlay o -o "lowerdir=$W/etc:${SERVERS%%:*}/etc:/etc" /etc
mount -t tmpfs tmp /tmp
mkdir -p /tmp/.X11-unix

# The devices' network: con-devtls connects to no address of the unit's own.
unshare --net sleep 1000000 &
far=$!
while [ "$(readlink /proc/$far/ns/net)" = "$(readlink /proc/self/ns/net)" ]; do sleep 0.1; done
ip link add u0 type veth peer name d0 netns $far
# No address of their own making: when it is ready, a second later, Chrome sees another network and
# closes all its connections, in the middle of the viewer's files.
ip link set u0 addrgenmode none
nsenter --net=/proc/$far/ns/net ip link set d0 addrgenmode none
ip addr add 10.66.1.1/24 dev u0 && ip link set u0 up
nsenter --net=/proc/$far/ns/net sh -c 'ip link set lo up; ip addr add 10.66.1.2/24 dev d0; ip link set d0 up'
export W FAR=$far PYTHONDONTWRITEBYTECODE=1

mkdir -m 700 "$W/state"
printf 'Admin-pass-1\n' | "$W/con-consoled" -state "$W/state" passwd admin > /dev/null 2>&1
"$W/con-devtls" -socket "$W/dev.sock" -service-user root 2> "$W/devtls.log" &
"$W/con-consoled" -sim -state "$W/state" -listen 127.0.0.1:8443 -root-hash "$W/state/root.hash" -mothership-socket "$W/state/m.sock" \
    -devtls-socket "$W/dev.sock" > "$W/service.log" 2>&1 &
bad=0
for browser in chrome firefox; do
    case $browser in chrome) prog=${CHROME:-} ;; *) prog=${FIREFOX:-} ;; esac
    [ -n "$prog" ] || { echo "SKIP $browser: not given"; continue; }
    mkdir "$W/$browser"
    timeout 900 python3 -I "$here/${DRIVE:-drive.py}" "$browser" "$W/$browser" || { bad=1; for f in "$W/service.log" "$W/devtls.log" "$W/$browser/devices.log"; do tail -n 25 "$f"; done; }
done
exit $bad
