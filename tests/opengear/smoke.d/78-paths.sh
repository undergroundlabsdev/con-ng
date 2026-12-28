# Every program that a program of ours names by its whole path is in the image at that path. (The keeper of
# mothership's users named /usr/sbin/con-uplink, which is in /usr/bin: the switch could not be turned on.)
missing= named=0
for p in usr/sbin/con-consoled usr/bin/con-attach usr/bin/con-uplink usr/sbin/con-key usr/sbin/con-second; do
    [ -f "$target/$p" ] || { fail "no /$p in the image"; continue; }
    for f in $(LC_ALL=C tr -c '[:alnum:]/._+-' '\n' < "$target/$p" | grep -E '^/usr/(s?bin|libexec/con-ng|lib/con-ng)/[a-z][a-z0-9._-]+$' | sort -u); do
        named=$((named + 1))
        [ -e "$target$f" ] || [ -L "$target$f" ] || missing="$missing $f (named by $p)"
    done
done
if [ "$named" -lt 8 ]; then fail "only $named paths of programs found in our programs: does this look at the right thing?"
elif [ -z "$missing" ]; then ok "the $named programs that ours name by their path are in the image"
else fail "not in the image:$missing"; fi
