#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Deploy the committed tree to the build VM and run make targets there.
#
#   vm.sh sync              deploy `git archive HEAD` to /srv/slc16/src (replaces it)
#   vm.sh run TARGET        start `make TARGET` on the VM, detached; returns at once
#   vm.sh wait TARGET       block until that run ends; exit with its exit code
#   vm.sh tail TARGET [N]   last N lines (default 20) of that run's log
#   vm.sh sh 'COMMAND'      run a shell command on the VM
#
# Run from the repository root. The VM is set with CON_NG_VM (user@host) and the SSH key
# for it with CON_NG_VM_KEY (default ~/.ssh/id_ed25519); both may be kept in local/site.env
# (not in git), which is read if it is there.
set -eu

[ -f local/site.env ] && . ./local/site.env
VM=${CON_NG_VM:-}
SSH_OPTS="-o BatchMode=yes -o IdentitiesOnly=yes -i ${CON_NG_VM_KEY:-$HOME/.ssh/id_ed25519} -o ConnectTimeout=8"
ROOT=/srv/slc16

vm() {
    [ -n "$VM" ] || { echo "vm.sh: set CON_NG_VM to the build VM (user@host), or put it in local/site.env" >&2; exit 2; }
    # shellcheck disable=SC2086  # SSH_OPTS is a list of options
    ssh $SSH_OPTS "$VM" "$@"
}

usage() {
    sed -n '3,13p' "$0" | sed 's/^# \{0,1\}//' >&2
    exit 2
}

# Make targets become file names on the VM, so keep them to a safe alphabet.
check_target() {
    case "${1:-}" in
    '' | *[!A-Za-z0-9._-]*) echo "vm.sh: bad target name: '${1:-}'" >&2; exit 2 ;;
    esac
}

cmd=${1:-}
case "$cmd" in
sync)
    if [ -n "$(git status --porcelain)" ]; then
        echo "vm.sh: uncommitted changes; commit before sync (only committed trees are deployed)" >&2
        exit 1
    fi
    commit=$(git rev-parse HEAD)
    # Never replace the tree under a running build: the build would read a mix of old
    # and new files. A status of "running" with a dead process is a crashed run, not a
    # live one, and does not block.
    live=$(vm "for s in $ROOT/log/*.status; do
            [ -f \"\$s\" ] || continue
            [ \"\$(cat \"\$s\")\" = running ] || continue
            t=\$(basename \"\$s\" .status)
            kill -0 \"\$(cat \"$ROOT/log/\$t.pid\" 2>/dev/null)\" 2>/dev/null && echo \"\$t\"
        done; true")
    if [ -n "$live" ]; then
        echo "vm.sh: not syncing: still running on the VM: $(echo $live)" >&2
        exit 1
    fi
    # Unpack beside the old tree, then swap, so a failed transfer leaves the old tree intact.
    git archive --format=tar HEAD | vm "set -e
        rm -rf $ROOT/src.new
        mkdir -p $ROOT/src.new
        tar -x -C $ROOT/src.new
        echo $commit > $ROOT/src.new/.deployed-commit
        rm -rf $ROOT/src
        mv $ROOT/src.new $ROOT/src"
    echo "synced $commit to $VM:$ROOT/src"
    ;;
run)
    check_target "${2:-}"
    vm sh -s -- "$2" "$ROOT" <<'REMOTE'
set -eu
t=$1 root=$2
mkdir -p "$root/log" "$root/tmp"
status=$root/log/$t.status
pidfile=$root/log/$t.pid
if [ "$(cat "$status" 2>/dev/null)" = running ] && kill -0 "$(cat "$pidfile" 2>/dev/null)" 2>/dev/null; then
    echo "vm.sh: '$t' is already running on the VM (pid $(cat "$pidfile"))" >&2
    exit 1
fi
log=$root/log/$t-$(date +%Y%m%d-%H%M%S).log
echo running > "$status"
ln -sfn "$log" "$root/log/$t.latest"
# setsid + nohup: the run must survive this SSH session ending.
TMPDIR=$root/tmp setsid nohup sh -c "echo \$\$ > '$pidfile'; make -C '$root/src' '$t'; echo \$? > '$status'" \
    > "$log" 2>&1 < /dev/null &
echo "started '$t' on the VM, log $log"
REMOTE
    ;;
wait)
    check_target "${2:-}"
    while :; do
        s=$(vm "cat $ROOT/log/$2.status 2>/dev/null || echo missing")
        case "$s" in
        running) sleep 5 ;;
        missing) echo "vm.sh: no run of '$2' found on the VM" >&2; exit 2 ;;
        *[!0-9]* | '') echo "vm.sh: unexpected status '$s' for '$2'" >&2; exit 2 ;;
        *) exit "$s" ;;
        esac
    done
    ;;
tail)
    check_target "${2:-}"
    n=${3:-20}
    case "$n" in *[!0-9]* | '') echo "vm.sh: line count must be a number" >&2; exit 2 ;; esac
    vm "tail -n $n $ROOT/log/$2.latest"
    ;;
sh)
    [ $# -eq 2 ] || usage
    vm "$2"
    ;;
*)
    usage
    ;;
esac
