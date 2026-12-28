# The kernel modules, compressed (post-build.d/25-modules.sh): every one modules.dep names is
# there and BusyBox's own xz unpacks it to a whole module, with a dictionary of at most 512 KiB;
# modprobe can read them; everything they use of the kernel is in this image's kernel. (That each
# loads can only be seen in a running kernel.)
n=0
bad=
for dep in "$target"/lib/modules/*/modules.dep; do
    d=${dep%/*}
    for m in $(tr -d : < "$dep" | tr ' ' '\n' | sort -u); do
        n=$((n + 1))
        case "$m" in *.ko.xz) ;; *) bad="$bad $m(not-compressed)"; continue ;; esac
        run "$target/bin/busybox" xz -dc < "$d/$m" > "$work/m.ko" 2> /dev/null || bad="$bad $m(xz)"
        mkdir -p "$work/mods/lib/modules/${d##*/}/${m%/*}"
        cp "$work/m.ko" "$work/mods/lib/modules/${d##*/}/${m%.xz}"
        "$READELF" -SW "$work/m.ko" 2> /dev/null | grep -q '\.gnu\.linkonce\.this_module' || bad="$bad $m(not-a-module)"
        xz --robot -lvv "$d/$m" | grep '^block' | grep -q 'dict=512KiB' || bad="$bad $m(dictionary)"
    done
    [ "$n" = "$(find "$d" -name '*.ko*' | wc -l)" ] || bad="$bad $n-named,$(find "$d" -name '*.ko*' | wc -l)-there"
done
if [ "$n" -gt 10 ] && [ -z "$bad" ]; then ok "$n compressed modules, each whole"; else fail "$n modules:$bad"; fi
if grep -qx 'CONFIG_FEATURE_SEAMLESS_XZ=y' "$out"/build/busybox-*/.config; then ok "BusyBox's modprobe reads .ko.xz"
else fail "BusyBox without FEATURE_SEAMLESS_XZ: modprobe cannot read .ko.xz"; fi
if msg=$("$out/host/sbin/depmod" -n -e -F "$out/build/linux-custom/System.map" -b "$work/mods" "${d##*/}" 2>&1 > /dev/null) &&
    ! echo "$msg" | grep -q 'unknown symbol'; then
    ok "the modules find all they need in the kernel"
else
    fail "modules and kernel: $(echo "$msg" | grep -v modules\\. | head -3)"
fi
