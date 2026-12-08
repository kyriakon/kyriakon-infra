#!/bin/ksh
set -euo pipefail
[ "$(uname -s)" = OpenBSD ]
[ "$(hostname)" = openbsd.my.domain ]
[ "$(id -u)" = 0 ]
pkg_add rust
src=$PWD/docs/planning/research/publishing-vm-1243
r=/publishing-drafts-fixture
[ ! -e "$r" ]
mkdir -m 755 "$r"
saved=no
if [ -e /etc/doas.conf ]; then cp -p /etc/doas.conf "$r/original"; saved=yes; fi
cleanup() {
    if [ -f "$r/sshd.log" ]; then tail -80 "$r/sshd.log"; fi
    if [ -f "$r/sftp.log" ]; then cat "$r/sftp.log"; fi
    if [ -f "$r/sshd.pid" ]; then kill "$(cat "$r/sshd.pid")" || :; fi
    if [ "$saved" = yes ]; then mv "$r/original" /etc/doas.conf; else rm -f /etc/doas.conf; fi
    rm -f /etc/login.conf.d/pubdraft
    rm -rf "$r"
}
trap cleanup EXIT
useradd -m -u 20001 -g =uid -s /sbin/nologin pubdraft
mkdir -m 700 "$r/control"
touch "$r/control/guard"
chmod 600 "$r/control/guard"
rustc --edition=2024 -D warnings -o "$r/helper" "$src/drafts.rs"
jail=$r/jail
mkdir -p "$jail/bin" "$jail/etc" "$jail/dev" "$jail/usr/libexec" "$jail/var/run"
mkdir -m 700 "$jail/drafts"
chown 20001:20001 "$jail/drafts"
cp /usr/libexec/sftp-server "$jail/bin/sftp-server"
cp /usr/libexec/ld.so "$jail/usr/libexec/ld.so"
cp /etc/passwd /etc/pwd.db "$jail/etc/"
if [ -f /var/run/ld.so.hints ]; then cp /var/run/ld.so.hints "$jail/var/run/"; fi
ldd /usr/libexec/sftp-server | awk '$NF ~ /^\// {print $NF}' | sort -u > "$r/libs"
while IFS= read -r lib; do
    [ -f "$lib" ] || continue
    mkdir -p "$jail$(dirname "$lib")"
    cp "$lib" "$jail$lib"
done < "$r/libs"
cp -Rp /dev/null "$jail/dev/null"
printf 'pubdraft:shell=%s/helper:tc=default:\n' "$r" > /etc/login.conf.d/pubdraft
usermod -L pubdraft pubdraft
printf 'permit nopass pubdraft as root cmd %s/helper args sftp\npermit nopass pubdraft as root cmd %s/helper args publish\n' "$r" "$r" > /etc/doas.conf
chmod 600 /etc/doas.conf
mkdir -m 755 "$r/authorized"
ssh-keygen -q -t ed25519 -N '' -f "$r/host"
ssh-keygen -q -t ed25519 -N '' -f "$r/client"
cp "$r/client.pub" "$r/authorized/pubdraft"
for port in 22222 22223; do
    printf '[127.0.0.1]:%s %s\n' "$port" "$(cat "$r/host.pub")" >> "$r/known"
done
cat > "$r/sshd.conf" <<END
Port 22222
Port 22223
ListenAddress 127.0.0.1
HostKey $r/host
PidFile $r/sshd.pid
AuthorizedKeysFile $r/authorized/%u
AllowUsers pubdraft
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
AuthenticationMethods publickey
DisableForwarding yes
PermitTTY no
LogLevel DEBUG2
Subsystem sftp /usr/libexec/sftp-server
Match LocalPort 22222
    ForceCommand draft-sftp
Match LocalPort 22223
    ForceCommand draft-publish
END
/usr/sbin/sshd -t -f "$r/sshd.conf"
/usr/sbin/sshd -E "$r/sshd.log" -f "$r/sshd.conf"
sftp_run() {
    sftp -v -b - -P 22222 -i "$r/client" -o IdentitiesOnly=yes \
        -o UserKnownHostsFile="$r/known" -o StrictHostKeyChecking=yes pubdraft@127.0.0.1
}
ssh_run() {
    ssh -T -p 22223 -i "$r/client" -o IdentitiesOnly=yes \
        -o UserKnownHostsFile="$r/known" -o StrictHostKeyChecking=yes pubdraft@127.0.0.1 "$@"
}
printf 'first web\n' > "$r/web"
printf 'first gemini\n' > "$r/gem"
mkfifo "$r/feed"
exec 9<> "$r/feed"
sftp_run < "$r/feed" > "$r/sftp.log" 2>&1 &
client=$!
printf 'put %s /drafts/index.html\nput %s /drafts/index.gmi\n' "$r/web" "$r/gem" >&9
n=0
while ! cmp -s "$r/web" "$jail/drafts/index.html" || ! cmp -s "$r/gem" "$jail/drafts/index.gmi"; do
    if ! kill -0 "$client"; then cat "$r/sftp.log"; exit 1; fi
    n=$((n+1)); if [ "$n" -ge 8 ]; then cat "$r/sftp.log"; exit 1; fi
    sleep 1
done
rc=0
ssh_run publish > "$r/refusal" 2>&1 || rc=$?
cat "$r/refusal"
[ "$rc" -ne 0 ]
grep -q 'busy drafts' "$r/refusal"
[ ! -e "$r/control/index.html" ]
echo 'PASS real SFTP session blocks explicit SSH publish'
printf 'bye\n' >&9
wait "$client"
exec 9>&-
ssh_run publish
cmp "$r/web" "$r/control/index.html"
cmp "$r/gem" "$r/control/index.gmi"
echo 'PASS exact sealed draft bytes after SFTP disconnect'
if ssh_run 'publish extra'; then exit 1; fi
if ssh_run id; then exit 1; fi
if printf 'put %s /../control/guard\n' "$r/web" | sftp_run; then exit 1; fi
mv "$jail/drafts/index.gmi" "$jail/drafts/old"
ln -s /etc/passwd "$jail/drafts/index.gmi"
if ssh_run publish; then exit 1; fi
cmp "$r/gem" "$r/control/index.gmi"
echo 'PASS invalid draft and unauthorized commands refused'
