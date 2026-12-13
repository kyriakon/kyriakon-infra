#!/bin/ksh
set -euo pipefail
[ "$(uname -s)" = OpenBSD ]
[ "$(hostname)" = openbsd.my.domain ]
[ "$(id -u)" = 0 ]
pkg_add rust git
src=$PWD/docs/planning/research/publishing-vm-1243
r=/publishing-lifecycle-fixture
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
touch "$r/control/guard" "$r/control/gate"
printf active > "$r/control/status"
chmod 600 "$r/control/guard" "$r/control/gate" "$r/control/status"
rustc --edition=2024 -D warnings -o "$r/helper" "$src/lifecycle.rs"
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
printf 'permit nopass pubdraft as root cmd %s/helper args git\n' "$r" >> /etc/doas.conf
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
helper() { "$r/helper" "$@"; }
refuse() { if "$@"; then echo 'FAIL unexpected acceptance'; exit 1; fi; }
helper begin-lapse
[ "$(cat "$r/control/status")" = draining-lapse ]
refuse helper finish
refuse ssh_run publish
if printf 'ls\n' | sftp_run; then exit 1; fi
helper public
mv "$r/authorized/pubdraft" "$r/revoked"
printf 'late upload\n' > "$r/late"
printf 'put %s /drafts/index.gmi\n' "$r/late" >&9
n=0
while ! cmp -s "$r/late" "$jail/drafts/index.gmi"; do
    kill -0 "$client"
    n=$((n+1)); [ "$n" -lt 8 ]; sleep 1
done
echo 'OBSERVED established SFTP still writes after key removal and drain fence'
refuse helper finish
printf 'bye\n' >&9
wait "$client"
exec 9>&-
helper finish
[ "$(cat "$r/control/status")" = lapsed ]
helper public
mv "$r/revoked" "$r/authorized/pubdraft"
refuse ssh_run publish
echo 'PASS lapse completes after SFTP drains; public eligibility preserved'
helper resume
ssh_run publish
cmp "$r/late" "$r/control/index.gmi"
git init -q --bare --initial-branch=main "$r/repo.git"
git init -q --initial-branch=main "$r/source"
git -C "$r/source" config user.name Fixture
git -C "$r/source" config user.email fixture@example.invalid
printf 'fixture\n' > "$r/source/index.gmi"
git -C "$r/source" add .
git -C "$r/source" commit -qm fixture
git -C "$r/source" push "$r/repo.git" main
chown -R 20001:20001 "$r/repo.git"
mkfifo "$r/gitfeed" "$r/workfeed"
exec 8<> "$r/gitfeed"
exec 7<> "$r/workfeed"
ssh_run "git-receive-pack '$r/repo.git'" < "$r/gitfeed" > "$r/gitout" 2>"$r/giterr" &
gitclient=$!
helper hold < "$r/workfeed" > "$r/worker" 2>&1 &
worker=$!
n=0
while ! grep -aq 'refs/heads/main' "$r/gitout" || ! grep -q 'READY worker' "$r/worker"; do
    kill -0 "$gitclient" "$worker"
    n=$((n+1)); [ "$n" -lt 8 ]; sleep 1
done
helper begin-suspend
refuse helper public
refuse helper finish
refuse ssh_run publish
refuse ssh_run "git-receive-pack '$r/repo.git'"
printf x >&7
rc=0
wait "$worker" || rc=$?
[ "$rc" -eq 77 ]
grep -q 'account not writable' "$r/worker"
[ ! -e "$r/control/activated" ]
echo 'PASS in-flight worker fenced before activation'
refuse helper finish
printf '0000' >&8
wait "$gitclient"
exec 8>&-
exec 7>&-
helper finish
[ "$(cat "$r/control/status")" = suspended ]
refuse helper public
echo 'PASS real receive-pack session drains before suspension completes'
helper resume
helper closing
helper public
ssh_run publish
helper begin-delete
helper finish
[ "$(cat "$r/control/status")" = deleted ]
refuse helper public
refuse ssh_run publish
refuse helper resume
echo 'PASS closing remains writable; deletion fence terminal'
