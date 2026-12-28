# Nothing the image has is missing its other half: every library a program or library is linked
# with is there, and no link points at nothing (but those into /run, /proc and the like).
libs=$(find "$target/lib" "$target/usr/lib" -maxdepth 1 -name '*.so*' | sed 's|.*/||')
n=0
miss=
find "$target" -path "$target/lib/modules" -prune -o -type f -print > "$work/files"
while IFS= read -r f; do
    [ "$(head -c 4 "$f" | od -An -c | tr -d ' ')" = '177ELF' ] || continue
    n=$((n + 1))
    for l in $("$READELF" -d "$f" 2> /dev/null | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p'); do
        echo "$libs" | grep -qxF "$l" || miss="$miss ${f#"$target"}:$l"
    done
done < "$work/files"
if [ "$n" -gt 20 ] && [ -z "$miss" ]; then ok "the libraries of all $n programs and libraries are there"
else fail "of $n programs and libraries, without their library:$miss"; fi
bad=
find "$target" -type l > "$work/files"
while IFS= read -r l; do
    to=$(readlink "$l")
    case "$to" in
    /run/* | /proc/* | /tmp/* | /dev/* | ../run/* | ../proc/* | ../tmp/*) continue ;;
    /*) p=$target$to ;;
    *) p=$(dirname "$l")/$to ;;
    esac
    [ -e "$p" ] || [ -L "$p" ] || bad="$bad ${l#"$target"}"
done < "$work/files"
if [ -z "$bad" ]; then ok "no link points at nothing"; else fail "links to nothing:$bad"; fi
