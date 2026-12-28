# What con-usb, recovery-store, consoled-folder, S15usb and con-second run is in the image: nobody
# misses it at the build (post-build.d takes programs out), only a unit with its drive in use.
bad=
for p in awk blkid cat chmod chown cmp cp cut date dd df e2fsck e2label env find flock fstrim grep head id ip \
    kill logger mke2fs mktemp mount mv nice partprobe readlink reboot resize2fs rm rmdir sed setsid setuidgid \
    sha256sum sleep sort stat sync tail tar touch tr tune2fs umount wc \
    con-consoled con-flash con-second con-usb con-tftp; do
    for d in bin sbin usr/bin usr/sbin; do
        [ ! -x "$target/$d/$p" ] || continue 2
    done
    bad="$bad $p"
done
for f in usr/libexec/con-ng/con-recovery usr/lib/con-ng/recovery-store usr/lib/con-ng/consoled-folder; do
    [ -s "$target/$f" ] || bad="$bad $f"
done
if [ -z "$bad" ]; then ok "all that the internal drive and the recovery store need"; else fail "not in the image:$bad"; fi
# e2label is tune2fs by another name (the drive is known by its labels)
if run "$target/sbin/e2label" "$img" > "$work/e2" 2>&1 && [ "$(cat "$work/e2")" = smoke2 ]; then ok "e2label reads a label"
else fail "e2label: $(tail -3 "$work/e2")"; fi
# the drive's file system, and a PC's stick: in the kernel or a module
bad=
for m in ext4 vfat usb-storage; do
    grep -q "/$m\.ko" "$target"/lib/modules/*/modules.dep "$target"/lib/modules/*/modules.builtin 2> /dev/null || bad="$bad $m"
done
if [ -z "$bad" ]; then ok "ext4, vfat and usb-storage are there"; else fail "the kernel has no$bad"; fi
