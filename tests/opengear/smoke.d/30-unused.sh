# The files post-build.d/30-unused.sh takes out are out, and OpenSSL and the outbound client
# work without the provider (the client's retired algorithms are checked in 4a above; in use:
# make opengear-systems-e2e).
bad=
for f in lib/libgcc_s.so.1 usr/lib/ossl-modules lib/modules/*/modules.symbols lib/modules/*/modules.dep.bin; do
    for p in "$target"/$f; do [ ! -e "$p" ] || bad="$bad ${p#"$target"}"; done
done
if [ -z "$bad" ]; then ok "no libgcc_s, no OpenSSL provider modules, no kmod indexes"; else fail "in the image:$bad"; fi
for f in "$target"/lib/modules/*/modules.dep "$target"/lib/modules/*/modules.alias "$target"/lib/modules/*/modules.builtin; do
    if [ -s "$f" ]; then ok "${f##*/}, which modprobe reads"; else fail "no ${f#"$target"}"; fi
done
if printf con-ng | run "$target/usr/bin/openssl" enc -aes-256-cbc -pbkdf2 -k x > "$work/enc" 2> "$work/enc.err" &&
    [ "$(run "$target/usr/bin/openssl" enc -d -aes-256-cbc -pbkdf2 -k x < "$work/enc" 2>> "$work/enc.err")" = con-ng ]; then
    ok "openssl enciphers and deciphers without provider modules"
else
    fail "openssl enc: $(cat "$work/enc.err")"
fi
