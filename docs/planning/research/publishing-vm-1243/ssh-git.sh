#!/bin/ksh
set -eu
[ "$(uname -s)" = OpenBSD ]
[ "$(hostname)" = openbsd.my.domain ]
[ "$(id -u)" = 0 ]
pkg_add git
git --version
work=$(mktemp -d /publishing-git.XXXXXXXX)

chmod 755 "$work"
mkdir -m 700 "$work/private"
jail=$work/private/jail
mkdir -p "$jail/bin" "$jail/dev" "$jail/hooks" "$jail/var/run" "$jail/usr/libexec"
chmod 755 "$jail"
cp /usr/local/bin/git "$jail/bin/git"
cp /usr/libexec/ld.so "$jail/usr/libexec/ld.so"
if [ -f /var/run/ld.so.hints ]; then cp /var/run/ld.so.hints "$jail/var/run/"; fi
ldd /usr/local/bin/git | awk '$NF ~ /^\// {print $NF}' | sort -u > "$work/libs"
while IFS= read -r lib; do
    [ -f "$lib" ] || continue
    mkdir -p "$jail$(dirname "$lib")"
    cp "$lib" "$jail$lib"
done < "$work/libs"
cp -Rp /dev/null "$jail/dev/null"
git init --bare --initial-branch=main "$jail/site.git"
git config --file "$jail/site.git/config" core.logAllRefUpdates false
printf '#!/bin/sh\nexit 99\n' > "$jail/site.git/hooks/pre-receive"
chmod 755 "$jail/site.git/hooks/pre-receive"
chown root:20001 "$jail/site.git"
chmod 1770 "$jail/site.git"
chmod 444 "$jail/site.git/config" "$jail/site.git/HEAD"
chown -R 20001:20001 "$jail/site.git/objects" "$jail/site.git/refs"
cc -Wall -Wextra -Werror -o "$work/receive" docs/planning/research/publishing-vm-1243/receive.c
[ ! -e /etc/login.conf.d/pubgit ]
mkdir -p /etc/login.conf.d
saved=no
if [ -e /etc/doas.conf ]; then
    cp -p /etc/doas.conf "$work/private/doas.conf"
    saved=yes
fi
cleanup() {
    if [ -f "$work/sshd.pid" ]; then
        kill "$(cat "$work/sshd.pid")" || :
    fi
    if [ "$saved" = yes ]; then
        mv "$work/private/doas.conf" /etc/doas.conf
    else
        rm -f /etc/doas.conf
    fi
    rm -f /etc/login.conf.d/pubgit
    rm -rf "$work"
}
trap cleanup EXIT
cat > "$work/site-receiver" <<END
#!/bin/ksh
[ "\$#" -eq 0 ] || exit 1
exec "$work/receive" "$jail" /site.git
END
chmod 555 "$work/site-receiver"
cp scripts/member-git-shell.sh "$work/member-git-shell.sh"
chmod 555 "$work/member-git-shell.sh"
cat > "$work/dispatch" <<END
#!/bin/ksh
case "\${SSH_ORIGINAL_COMMAND:-}" in
"git-receive-pack '/home/pubgit/repos/site.git'")
    exec doas -n "$work/site-receiver" ;;
*) exec "$work/member-git-shell.sh" -c ignored ;;
esac
END
chmod 555 "$work/dispatch"
printf 'pubgit:shell=%s/dispatch:tc=default:\n' "$work" > /etc/login.conf.d/pubgit
useradd -m -u 20001 -g =uid -s /sbin/nologin -L pubgit pubgit
mkdir /home/pubgit/repos
git init --bare --initial-branch=main /home/pubgit/repos/pass.git
chown -R pubgit:pubgit /home/pubgit/repos
printf 'permit nopass pubgit as root cmd %s/site-receiver args\n' "$work" > /etc/doas.conf
chmod 600 /etc/doas.conf
ssh-keygen -q -t ed25519 -N '' -f "$work/host"
ssh-keygen -q -t ed25519 -N '' -f "$work/key"
mkdir "$work/authorized"
cp "$work/key.pub" "$work/authorized/pubgit"
printf '[127.0.0.1]:2222 %s\n' "$(cat "$work/host.pub")" > "$work/known"
cat > "$work/sshd.conf" <<END
Port 2222
ListenAddress 127.0.0.1
HostKey $work/host
PidFile $work/sshd.pid
AuthorizedKeysFile $work/authorized/%u
AllowUsers pubgit
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
AuthenticationMethods publickey
ForceCommand $work/dispatch --force
DisableForwarding yes
PermitTTY no
Subsystem sftp /usr/libexec/sftp-server
END
/usr/sbin/sshd -t -f "$work/sshd.conf"
/usr/sbin/sshd -f "$work/sshd.conf"
export GIT_SSH_COMMAND="ssh -i $work/key -o IdentitiesOnly=yes -o UserKnownHostsFile=$work/known -o StrictHostKeyChecking=yes"
git init --initial-branch=main "$work/client"
cd "$work/client"
git config user.name Fixture
git config user.email fixture@example.invalid
printf '# Fixture\n' > index.gmi
git add index.gmi
git commit -m fixture
base=ssh://pubgit@127.0.0.1:2222/home/pubgit/repos
git push "$base/pass.git" main
git push "$base/site.git" main
expected=$(git rev-parse HEAD)
actual=$(git --git-dir="$jail/site.git" rev-parse refs/heads/main)
[ "$expected" = "$actual" ]
[ "$(git --git-dir="$jail/site.git" cat-file blob "$actual:index.gmi")" = '# Fixture' ]
[ "$(stat -f %u "$jail/site.git/refs/heads/main")" = 20001 ]
[ "$(git ls-remote "$base/pass.git" refs/heads/main | cut -f1)" = "$expected" ]
echo 'PASS site push and existing pass push/fetch over real SSH 2222'
if git ls-remote ssh://pubgit@127.0.0.1:2222/home/other/repos/pass.git; then
    exit 1
fi
if ssh -p 2222 -i "$work/key" -o IdentitiesOnly=yes \
    -o UserKnownHostsFile="$work/known" pubgit@127.0.0.1 id; then
    exit 1
fi
if printf 'ls\n' | sftp -b - -P 2222 -i "$work/key" \
    -o IdentitiesOnly=yes -o UserKnownHostsFile="$work/known" pubgit@127.0.0.1; then
    exit 1
fi
echo 'PASS arbitrary command, foreign repo and SFTP rejected on Git port'
