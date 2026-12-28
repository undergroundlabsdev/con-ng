# The ext4 programs that stay make, check, change, grow and list a file system (with the features
# con-usb and the recovery store ask for); the others are gone (post-build.d/40-e2fsprogs.sh).
img=$work/ext4.img
dd if=/dev/zero of="$img" bs=1M count=16 2> /dev/null
e2() { p=$1; shift; run "$target/sbin/$p" "$@" > "$work/e2" 2>&1; }
if e2 mke2fs -q -F -t ext4 -b 4096 -I 256 -m 0 -J size=4 -E nodiscard,lazy_itable_init=0 -L smoke "$img" 12M &&
    e2 tune2fs -L smoke2 "$img" && e2 e2fsck -f -p "$img" && e2 resize2fs "$img" 16M && e2 e2fsck -f -p "$img" &&
    e2 dumpe2fs -h "$img" && grep -q '^Filesystem volume name: *smoke2$' "$work/e2" && grep -q '^Block count: *4096$' "$work/e2"; then
    ok "mke2fs, tune2fs, e2fsck, resize2fs and dumpe2fs work"
else
    fail "the ext4 programs: $(tail -3 "$work/e2")"
fi
bad=
for f in sbin/badblocks sbin/e2freefrag sbin/e4crypt sbin/logsave bin/chattr usr/lib/libss.so.2; do
    [ ! -e "$target/$f" ] || bad="$bad $f"
done
if [ -z "$bad" ]; then ok "no ext4 program nobody runs"; else fail "in the image:$bad"; fi
