# One ssh-keygen in the image, and S50sshd's uses of it (an Ed25519 host key made, read, its
# fingerprint) work with it (post-build.d/50-ssh-keygen.sh).
kg=$work/root/usr/bin/ssh-keygen
if [ "$(readlink "$target/usr/bin/ssh-keygen")" = ../libexec/con-ng/ssh-keygen ]; then ok "ssh-keygen is the defined systems'"
else fail "usr/bin/ssh-keygen is a program of its own"; fi
if msg=$(runu "$kg" -q -t ed25519 -N "" -f "$work/hostkey" 2>&1 < /dev/null) &&
    [ "$(runu "$kg" -y -f "$work/hostkey" 2> /dev/null | cut -d' ' -f1,2)" = "$(cut -d' ' -f1,2 "$work/hostkey.pub")" ] &&
    runu "$kg" -lf "$work/hostkey.pub" 2> /dev/null | grep -q '^256 SHA256:.*(ED25519)$'; then
    ok "ssh-keygen makes and reads the unit's Ed25519 host key"
else
    fail "ssh-keygen and an Ed25519 host key: $msg"
fi
