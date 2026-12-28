#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Unit test of tools/vm.sh with stand-ins for ssh and git (no VM, no repository): the source
# tree it may replace (CON_NG_VM_SRC: $ROOT/src or $ROOT/src-NAME, nothing else, since sync
# runs rm -rf on it), the refusal to sync over the SLC's tree ($ROOT/src) from anything but
# main, and the run files' names, per tree (the SLC's tree keeps its names of before).
# tests/test_vm_workflow.sh is the check against the real VM. Run from the repository root.
set -u
vmsh=$PWD/tools/vm.sh
T=$(mktemp -d)
[ -n "$T" ] && [ -d "$T" ] || { echo "no temporary directory"; exit 2; }
trap 'find "${T:?}" -mindepth 1 -delete 2>/dev/null; rmdir "${T:?}"' EXIT
# fail: counted in a file, so that a failure inside a subshell counts too.
fail() { echo "FAIL: $*"; echo x >> "$T/failures"; }
calls() { cat "$T/calls" 2> /dev/null; }

sh -n "$vmsh" || fail "vm.sh does not parse (sh)"
if command -v dash > /dev/null 2>&1; then dash -n "$vmsh" || fail "vm.sh does not parse (dash)"; fi

mkdir -p "$T/bin" "$T/repo"
# ssh: records its arguments in calls and its standard input in stdin.N (the Nth call); prints
# STUB_STATUS for a status read (vm.sh wait) and STUB_LIVE for sync's look at running builds.
cat > "$T/bin/ssh" << EOF
#!/bin/sh
n=\$(( \$(cat "$T/ncalls" 2> /dev/null || echo 0) + 1 )); echo \$n > "$T/ncalls"
echo "ssh \$*" >> "$T/calls"
cat > "$T/stdin.\$n"
case "\$*" in
*"for s in "*) printf '%s' "\${STUB_LIVE:-}" ;;
*"cat "*.status*) echo "\${STUB_STATUS:-0}" ;;
esac
exit 0
EOF
# git: a clean tree whose HEAD is STUB_HEAD; main's tip is STUB_MAIN; HEAD is in origin/main
# when STUB_IN_ORIGIN is yes.
cat > "$T/bin/git" << 'EOF'
#!/bin/sh
case "$*" in
"status --porcelain") ;;
"rev-parse HEAD") echo "${STUB_HEAD:-1111111111111111111111111111111111111111}" ;;
"rev-parse -q --verify refs/heads/main") [ -n "${STUB_MAIN:-}" ] && echo "$STUB_MAIN" || exit 1 ;;
"merge-base --is-ancestor HEAD origin/main") [ "${STUB_IN_ORIGIN:-no}" = yes ] ;;
"archive --format=tar HEAD") echo TAR ;;
*) echo "git stand-in: unexpected 'git $*'" >&2; exit 99 ;;
esac
EOF
chmod +x "$T/bin/ssh" "$T/bin/git"

# vm ARGS...: vm.sh from a directory with no local/site.env, the VM set, standard input empty.
vm() { : > "$T/calls"; rm -f "$T"/stdin.* "$T/ncalls"; (cd "$T/repo" && env PATH="$T/bin:$PATH" CON_NG_VM=u@vm \
    CON_NG_VM_KEY=/dev/null sh "$vmsh" "$@" > "$T/out" 2>&1 < /dev/null); }

# ---- the guard on CON_NG_VM_SRC ----
for bad in /srv/slc16 /srv/slc16/ /srv/slc16/out /srv/slc16/dl /srv/slc16/out-opengear /srv/slc16/log \
    /srv/slc16/src- /srv/slc16/src-Opengear /srv/slc16/src-a/b /srv/slc16/src-../x /srv/slc16/src/x /srv/slc16/src/ \
    /srv/slc16/src-a.new /srv/slc16/src-a_b /srv/slc16/srcx /srv/slc16/src.new /srv/slc16//src /srv/slc16/./src \
    /tmp/src /tmp/src-x src src-x /srv/slc16/src-a\ b '/srv/slc16/src-a;rm' '/srv/slc16/src-$(id)' '/srv/slc16/src-*' ''; do
    for cmd in sync "tail build" "sh true"; do
        # shellcheck disable=SC2086  # cmd is a command and its argument
        CON_NG_VM_SRC=$bad vm $cmd; code=$?
        [ "$code" = 2 ] || fail "CON_NG_VM_SRC='$bad' ($cmd): exit $code, not 2"
        [ -s "$T/calls" ] && fail "CON_NG_VM_SRC='$bad' ($cmd): reached the VM: $(calls)"
    done
    grep -q "CON_NG_VM_SRC" "$T/out" || fail "CON_NG_VM_SRC='$bad': the refusal does not name it: $(cat "$T/out")"
done
# An empty CON_NG_VM_SRC above is refused: only an unset one means the default.
for good in /srv/slc16/src-opengear /srv/slc16/src-a1-b /srv/slc16/src-x; do
    CON_NG_VM_SRC=$good vm tail build || fail "CON_NG_VM_SRC='$good' refused: $(cat "$T/out")"
done
(unset CON_NG_VM_SRC; vm tail build) || fail "no CON_NG_VM_SRC (the default) refused: $(cat "$T/out")"

# ---- sync over the SLC's tree ($ROOT/src) only from main ----
M=2222222222222222222222222222222222222222
synced() { grep -q "rm -rf $1\$" "$T/calls" && grep -q "mv $1.new $1\$" "$T/calls"; }
(unset CON_NG_VM_SRC; STUB_HEAD=1111111111111111111111111111111111111111 STUB_MAIN=$M vm sync); code=$?
[ "$code" = 1 ] || fail "sync to /srv/slc16/src from a branch: exit $code, not 1"
[ -s "$T/calls" ] && fail "sync to /srv/slc16/src from a branch reached the VM: $(calls)"
grep -q "CON_NG_VM_SRC" "$T/out" || fail "the refusal to sync over the SLC's tree does not name CON_NG_VM_SRC: $(cat "$T/out")"
(unset CON_NG_VM_SRC; STUB_HEAD=$M STUB_MAIN=$M vm sync) || fail "sync from main refused: $(cat "$T/out")"
synced /srv/slc16/src || fail "sync from main: the tree was not replaced: $(calls)"
grep -qx TAR "$T/stdin.2" || fail "sync from main: git archive's output did not reach the VM"
(unset CON_NG_VM_SRC; STUB_HEAD=1111111111111111111111111111111111111111 STUB_IN_ORIGIN=yes vm sync) ||
    fail "sync of a commit in origin/main refused: $(cat "$T/out")"
synced /srv/slc16/src || fail "sync of a commit in origin/main: the tree was not replaced: $(calls)"
CON_NG_VM_SRC=/srv/slc16/src-opengear STUB_MAIN=$M vm sync || fail "sync to src-opengear from a branch refused: $(cat "$T/out")"
synced /srv/slc16/src-opengear || fail "sync to src-opengear: $(calls)"
grep -q "/srv/slc16/src\$\|/srv/slc16/src " "$T/calls" && fail "sync to src-opengear touched /srv/slc16/src: $(calls)"
# A run still going in the tree blocks its sync.
CON_NG_VM_SRC=/srv/slc16/src-opengear STUB_LIVE=build vm sync; code=$?
[ "$code" = 1 ] && grep -q "still running on the VM: build" "$T/out" || fail "sync under a running build: exit $code: $(cat "$T/out")"
synced /srv/slc16/src-opengear && fail "sync replaced the tree under a running build"

# ---- the run files, per tree ----
# names TREE-LOG-DIR: sync, run, wait and tail use that directory and nothing else of log/.
names() {
    d=$1
    vm sync; grep -q "for s in $d/\*.status" "$T/calls" || fail "sync looks for runs outside $d: $(calls)"
    grep -q "$d/\$t.pid" "$T/calls" || fail "sync reads pids outside $d: $(calls)"
    vm run build || fail "run ($d): $(cat "$T/out")"
    grep -qx "ssh .* u@vm sh -s -- build /srv/slc16 ${SRC_WANT} $d" "$T/calls" || fail "run's arguments ($d): $(calls)"
    STUB_STATUS=3 vm wait build; code=$?
    [ "$code" = 3 ] || fail "wait ($d): exit $code, not the run's 3"
    grep -q "cat $d/build.status" "$T/calls" || fail "wait reads another status than $d/build.status: $(calls)"
    vm tail build 7; grep -q "tail -n 7 $d/build.latest\$" "$T/calls" || fail "tail ($d): $(calls)"
}
(unset CON_NG_VM_SRC; export SRC_WANT=/srv/slc16/src STUB_HEAD=$M STUB_MAIN=$M; names /srv/slc16/log)
(export SRC_WANT=/srv/slc16/src-opengear CON_NG_VM_SRC=/srv/slc16/src-opengear; names /srv/slc16/log/src-opengear)

# The run script itself (what run sends to the VM), on a stand-in root here: its files go to
# the tree's log directory; the default tree's are log/TARGET.* as before.
printf '#!/bin/sh\necho "make $*" >> "%s/made"\nexit 4\n' "$T" > "$T/bin/make"; chmod +x "$T/bin/make"
CON_NG_VM_SRC=/srv/slc16/src-opengear vm run build
cp "$T/stdin.1" "$T/run-script"
for d in "$T/root/log/src-opengear" "$T/root/log"; do
    (PATH="$T/bin:$PATH" sh "$T/run-script" build "$T/root" "$T/root/src-x" "$d" > /dev/null 2>&1) || fail "the run script ($d)"
    i=0; while [ "$(cat "$d/build.status" 2> /dev/null)" = running ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i + 1)); done
    [ "$(cat "$d/build.status" 2> /dev/null)" = 4 ] || fail "the run script ($d): status $(cat "$d/build.status" 2> /dev/null)"
    [ -s "$d/build.pid" ] || fail "the run script ($d): no pid file"
    case "$(readlink "$d/build.latest")" in "$d"/build-*.log) ;; *) fail "the run script ($d): latest is $(readlink "$d/build.latest")" ;; esac
done
grep -qx "make -C $T/root/src-x build" "$T/made" || fail "the run script did not make the target in the tree: $(cat "$T/made")"
[ -e "$T/root/log/src-opengear/build.status" ] && [ -e "$T/root/log/build.status" ] ||
    fail "the two trees' runs share their files"

failures=$(cat "$T/failures" 2> /dev/null | wc -l)
if [ "$failures" -gt 0 ]; then
    echo "test_vm_sh: $failures failure(s)"
    exit 1
fi
echo "test_vm_sh: all passed"
