#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Deploy the committed tree to the build VM and run make targets there.
#
#   vm.sh sync              deploy `git archive HEAD` to the VM's source tree (replaces it)
#   vm.sh run TARGET        start `make TARGET` in that tree on the VM, detached; returns at once
#   vm.sh wait TARGET       block until that run ends; exit with its exit code
#   vm.sh tail TARGET [N]   last N lines (default 20) of that run's log
#   vm.sh sh 'COMMAND'      run a shell command on the VM
#
# Run from the repository root. The VM is set with CON_NG_VM (user@host) and the SSH key
# for it with CON_NG_VM_KEY (default ~/.ssh/id_ed25519); both may be kept in local/site.env
# (not in git), which is read if it is there. The source tree on the VM is CON_NG_VM_SRC:
# /srv/slc16/src (the default, the SLC's) or /srv/slc16/src-NAME (NAME of a-z, 0-9 and -),
# nothing else, since sync removes the tree it replaces. Only main (or a commit already in
# origin/main) is synced to the SLC's tree; work on another branch sets its own, e.g.
# CON_NG_VM_SRC=/srv/slc16/src-opengear for the Opengear work. Each tree's runs keep their
# files (TARGET.status, .pid, .latest and the logs) apart: the SLC's tree in /srv/slc16/log
# as always, the tree src-NAME in /srv/slc16/log/src-NAME.
set -eu

[ -f local/site.env ] && . ./local/site.env
VM=${CON_NG_VM:-}
SSH_OPTS="-o BatchMode=yes -o IdentitiesOnly=yes -i ${CON_NG_VM_KEY:-$HOME/.ssh/id_ed25519} -o ConnectTimeout=8"
ROOT=/srv/slc16
SRC=${CON_NG_VM_SRC-$ROOT/src}
# SRC goes into remote shell commands and `rm -rf`: the SLC's tree $ROOT/src or a tree
# $ROOT/src-NAME of its own, never $ROOT itself, its output or download trees, or any other
# path. TREE names the tree's run files: none for the SLC's (their names of before).
case "$SRC" in
"$ROOT/src") TREE="" ;;
"$ROOT"/src-?*) TREE=${SRC#"$ROOT"/} ;;
*) TREE=/ ;;
esac
case "$TREE" in
*[!a-z0-9-]*) echo "vm.sh: CON_NG_VM_SRC must be $ROOT/src or $ROOT/src-NAME, NAME of a-z, 0-9 and -: '$SRC'" >&2; exit 2 ;;
esac
LOG=$ROOT/log${TREE:+/$TREE}

vm() {
    [ -n "$VM" ] || { echo "vm.sh: set CON_NG_VM to the build VM (user@host), or put it in local/site.env" >&2; exit 2; }
    # shellcheck disable=SC2086  # SSH_OPTS is a list of options
    ssh $SSH_OPTS "$VM" "$@"
}

usage() {
    sed -n '3,/^set /p' "$0" | sed -e '/^set /d' -e 's/^# \{0,1\}//' >&2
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
    # The SLC's tree is main's: the SLC's builds and installs take it as theirs.
    if [ -z "$TREE" ] && [ "$commit" != "$(git rev-parse -q --verify refs/heads/main || true)" ] &&
        ! git merge-base --is-ancestor HEAD origin/main 2> /dev/null; then
        echo "vm.sh: not syncing to $SRC, the SLC's tree: HEAD is neither main nor in origin/main;" \
            "set CON_NG_VM_SRC=$ROOT/src-NAME for a tree of this work's own" >&2
        exit 1
    fi
    # Never replace the tree under a running build (of this tree): the build would read a
    # mix of old and new files. A status of "running" with a dead process is a crashed run, not a
    # live one, and does not block.
    live=$(vm "for s in $LOG/*.status; do
            [ -f \"\$s\" ] || continue
            [ \"\$(cat \"\$s\")\" = running ] || continue
            t=\$(basename \"\$s\" .status)
            kill -0 \"\$(cat \"$LOG/\$t.pid\" 2>/dev/null)\" 2>/dev/null && echo \"\$t\"
        done; true")
    if [ -n "$live" ]; then
        echo "vm.sh: not syncing: still running on the VM: $(echo $live)" >&2
        exit 1
    fi
    # Unpack beside the old tree, then swap, so a failed transfer leaves the old tree intact.
    git archive --format=tar HEAD | vm "set -e
        rm -rf $SRC.new
        mkdir -p $SRC.new
        tar -x -C $SRC.new
        echo $commit > $SRC.new/.deployed-commit
        rm -rf $SRC
        mv $SRC.new $SRC"
    echo "synced $commit to $VM:$SRC"
    ;;
run)
    check_target "${2:-}"
    vm sh -s -- "$2" "$ROOT" "$SRC" "$LOG" <<'REMOTE'
set -eu
t=$1 root=$2 src=$3 logdir=$4
mkdir -p "$logdir" "$root/tmp"
status=$logdir/$t.status
pidfile=$logdir/$t.pid
if [ "$(cat "$status" 2>/dev/null)" = running ] && kill -0 "$(cat "$pidfile" 2>/dev/null)" 2>/dev/null; then
    echo "vm.sh: '$t' is already running on the VM (pid $(cat "$pidfile"))" >&2
    exit 1
fi
log=$logdir/$t-$(date +%Y%m%d-%H%M%S).log
echo running > "$status"
ln -sfn "$log" "$logdir/$t.latest"
# setsid + nohup: the run must survive this SSH session ending.
TMPDIR=$root/tmp setsid nohup sh -c "echo \$\$ > '$pidfile'; make -C '$src' '$t'; echo \$? > '$status'" \
    > "$log" 2>&1 < /dev/null &
echo "started '$t' on the VM, log $log"
REMOTE
    ;;
wait)
    check_target "${2:-}"
    while :; do
        s=$(vm "cat $LOG/$2.status 2>/dev/null || echo missing")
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
    vm "tail -n $n $LOG/$2.latest"
    ;;
sh)
    [ $# -eq 2 ] || usage
    vm "$2"
    ;;
*)
    usage
    ;;
esac
