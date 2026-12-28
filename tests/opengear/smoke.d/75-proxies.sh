# Systems reached through a TCP port of the unit: con-proxyd and con-proxydial are both in the image or
# both not (PROXY= at the build; with PROXY=1 here they must be there). Here they use the image's OpenSSL, which has no SSL 3; their accounts
# are there in either case. Together they are smaller than 150 KB (the owner's limit for this make).
there=0 size=0
for p in con-proxyd con-proxydial; do
    f=$target/usr/libexec/con-ng/$p
    [ -e "$f" ] || continue
    there=$((there + 1)) size=$((size + $(wc -c < "$f")))
    rc=0; said=$(run "$f" 2>&1) || rc=$?
    if [ "$rc" = 2 ] && echo "$said" | grep -q "^usage: $p "; then ok "$p starts, and says how it is used"; else fail "$p without options exits $rc and says '$said'"; fi
done
case $there in
0) if [ -z "${PROXY:-}" ]; then ok "no programs for the systems' ports (built without PROXY)"; else fail "PROXY=$PROXY, and no programs for the systems' ports"; fi ;;
2) if [ "$size" -lt 153600 ]; then ok "con-proxyd and con-proxydial: $size bytes"; else fail "con-proxyd and con-proxydial: $size bytes"; fi ;;
*) fail "one of con-proxyd and con-proxydial alone" ;;
esac
# (Buildroot makes the accounts in the image, not in the target tree)
inimage() { cpio -i --quiet --to-stdout "$1" < "${out:?}/images/rootfs.cpio" 2> /dev/null; }
if inimage etc/accounts/passwd | grep -q '^condial:x:109:109:' && inimage etc/accounts/passwd | grep -q '^conproxy:x:108:108:' &&
    inimage etc/accounts/group | grep -q '^condial:x:109:$' && ! inimage etc/accounts/group | grep -E ':.*[:,](condial|conproxy)(,|$)' | grep -q .; then
    ok "condial and conproxy, in no other group"; else fail "the accounts condial and conproxy"; fi
if grep -q '^    proxies$' "$target/usr/lib/con-ng/console-sync" && [ -s "$target/usr/lib/con-ng/proxies" ]; then ok "console-sync runs them"; else fail "no proxies for console-sync"; fi
