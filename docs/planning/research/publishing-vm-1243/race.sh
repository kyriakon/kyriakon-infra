#!/bin/ksh
set -eu
[ "$(uname -s)" = OpenBSD ]
[ "$(hostname)" = openbsd.my.domain ]
[ "$(id -u)" = 0 ]
r=/publishing-sftp-fixture
[ ! -e "$r" ]
mkdir -m 755 "$r"
cleanup() {
    if [ -f "$r/sshd.pid" ]; then
        kill "$(cat "$r/sshd.pid")" || :
    fi
    rm -rf "$r"
}
trap cleanup EXIT
useradd -u 20001 -g =uid -d /www -s /sbin/nologin pubsftp
mkdir -m 755 "$r/jail" "$r/authorized"
mkdir -m 755 "$r/jail/www" "$r/jail/www/docs"
chown -R 20001:20001 "$r/jail/www"
ssh-keygen -q -t ed25519 -N '' -f "$r/host"
ssh-keygen -q -t ed25519 -N '' -f "$r/client"
cp "$r/client.pub" "$r/authorized/pubsftp"
printf '[127.0.0.1]:22222 %s\n' "$(cat "$r/host.pub")" > "$r/known"
cat > "$r/sshd.conf" <<END
Port 22222
ListenAddress 127.0.0.1
HostKey $r/host
PidFile $r/sshd.pid
AuthorizedKeysFile $r/authorized/%u
AllowUsers pubsftp
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
AuthenticationMethods publickey
ChrootDirectory $r/jail
ForceCommand internal-sftp -u 0022
DisableForwarding yes
PermitTTY no
Subsystem sftp internal-sftp
END
/usr/sbin/sshd -t -f "$r/sshd.conf"
/usr/sbin/sshd -f "$r/sshd.conf"
cc -Wall -Wextra -Werror -o "$r/race" \
    docs/planning/research/publishing-vm-1243/race.c
sftp_run() {
    sftp -q -b - -P 22222 -i "$r/client" \
        -o IdentitiesOnly=yes -o UserKnownHostsFile="$r/known" \
        -o StrictHostKeyChecking=yes pubsftp@127.0.0.1
}
start_worker() {
    printf old > "$r/jail/www/docs/page"
    chown 20001:20001 "$r/jail/www/docs/page"
    rm -f "$r/ready" "$r/go"
    mkfifo "$r/go"
    exec 9<> "$r/go"
    "$r/race" "$r/jail" < "$r/go" > "$r/ready" &
    worker=$!
    i=0
    while [ ! -s "$r/ready" ]; do
        kill -0 "$worker"
        i=$((i+1))
        [ "$i" -lt 10 ]
        sleep 1
    done
}
finish_worker() {
    printf g >&9
    wait "$worker"
    exec 9>&-
}
printf sftp > "$r/content"
start_worker
printf 'put %s /www/docs/page\n' "$r/content" | sftp_run
[ "$(cat "$r/jail/www/docs/page")" = sftp ]
finish_worker
[ "$(cat "$r/jail/www/docs/page")" = worker ]
echo 'OBSERVED SFTP write after precondition check was overwritten'
start_worker
printf 'rename /www/docs /www/moved\nmkdir /www/docs\n' | sftp_run
printf 'put %s /www/docs/page\n' "$r/content" | sftp_run
finish_worker
[ "$(cat "$r/jail/www/docs/page")" = sftp ]
[ "$(cat "$r/jail/www/moved/page")" = worker ]
echo 'OBSERVED held directory fd followed renamed directory, not replacement path'
if printf 'get /etc/master.passwd %s\n' "$r/out" | sftp_run; then
    exit 1
fi
[ ! -e "$r/out" ]
echo 'PASS SFTP cannot reach host password database'
