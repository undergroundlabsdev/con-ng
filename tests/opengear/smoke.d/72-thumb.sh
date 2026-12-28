# The console service's programs are small, Thumb code (console-c/Makefile, SMALL=1), and everything they
# are linked with goes back to its caller by "bx": on an ARMv4T a return by "pop {pc}", "ldm {pc}" or
# "mov pc, lr" stays in the state it is in, and Thumb code called from ARM code, or the other way, would
# go on as nonsense. An "mov pc, lr" right after "tst lr, #1" (OpenSSL's assembly) looks first.
objdump=$(ls "$out"/host/bin/arm-buildroot-linux-*-objdump 2> /dev/null | head -n 1)
small="usr/sbin/con-consoled usr/bin/con-attach usr/bin/con-uplink usr/lib/con-ng/uplink-files usr/lib/con-ng/con-aaa
    usr/lib/con-ng/con-aaa-tls usr/sbin/con-key usr/libexec/con-ng/con-askpass usr/libexec/con-ng/con-announce usr/sbin/con-second
    usr/libexec/con-ng/con-recovery usr/lib/con-ng/con-ups usr/lib/con-ng/con-ups-tls"
# (A stripped program has no marks of its Thumb code: its size says it. The tables between the
# libraries' code read as odd instructions too; only those that take the stack count. libcrypto is
# left out: its assembly for P-256 returns so, to libcrypto's own ARM code alone.)
if [ -z "$objdump" ]; then fail "no objdump in $out/host/bin"
else
    # with LDAP 956252 bytes; as ARM code it would have 1279920
    n=$(wc -c < "$target/usr/sbin/con-consoled")
    if [ "$n" -lt 1100000 ]; then ok "con-consoled is built small: $n bytes"
    else fail "con-consoled has $n bytes: not built with SMALL=1?"; fi
    libs=$(for p in $small; do
        "$READELF" -d "$target/$p" 2> /dev/null | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p'
    done | LC_ALL=C sort -u | grep -v '^libcrypto')
    bad=
    seen=
    for l in $libs; do
        f=
        for d in lib usr/lib; do [ -e "$target/$d/$l" ] && f=$target/$d/$l && break; done
        [ -n "$f" ] || { fail "no $l in the image"; continue; }
        seen="$seen $l"
        # shellcheck disable=SC2016 # awk's
        w=$("$objdump" -d -M reg-names-std "$f" | awk '
            /tst\t(lr|r14), #1/ { looked = NR }
            /\tpop\t.*pc}$/ || /\tldm[a-z]*\t(sp|r13|fp|r11)!?, .*pc}$/ || /\tldr\tpc, \[(sp|r13)\], #4/ || /\tmov[a-z]*\tpc, (lr|r14)/ {
                if (/moveq\tpc, (lr|r14)/ && NR - looked == 1) next
                n++; if (n == 1) first = $0 }
            END { if (n) print n ": " first }')
        [ -z "$w" ] || bad="$bad $l ($w)"
    done
    if [ -z "$seen" ]; then fail "no library looked at"
    elif [ -z "$bad" ]; then ok "every return in$seen is one to either state"
    else fail "returns that cannot go back to Thumb code:$bad"; fi
fi
