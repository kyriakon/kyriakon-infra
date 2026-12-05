#!/bin/ksh
set -eu
[ "$(uname -s)" = OpenBSD ]
[ "$(hostname)" = openbsd.my.domain ]
[ "$(id -u)" = 0 ]
pkg_add git
git --version
work=$(mktemp -d /tmp/publishing-git.XXXXXXXX)
trap 'rm -rf "$work"' EXIT
jail=$work/jail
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
mknod -m 666 "$jail/dev/null" c 2 2
git init --bare --initial-branch=main "$jail/site.git"
git config --file "$jail/site.git/config" core.logAllRefUpdates false
printf '#!/bin/sh\nexit 99\n' > "$jail/site.git/hooks/pre-receive"
chmod 755 "$jail/site.git/hooks/pre-receive"
chown root:20001 "$jail/site.git"
chmod 1770 "$jail/site.git"
chmod 444 "$jail/site.git/config" "$jail/site.git/HEAD"
chown -R 20001:20001 "$jail/site.git/objects" "$jail/site.git/refs"
cc -Wall -Wextra -Werror -o "$work/receive" docs/planning/research/publishing-vm-1243/receive.c
git init --initial-branch=main "$work/client"
cd "$work/client"
git config user.name Fixture
git config user.email fixture@example.invalid
printf '# Fixture\n' > index.gmi
git add index.gmi
git commit -m fixture
git push --receive-pack="$work/receive $jail" "$jail/site.git" main
expected=$(git rev-parse HEAD)
actual=$(git --git-dir="$jail/site.git" rev-parse refs/heads/main)
[ "$expected" = "$actual" ]
[ "$(git --git-dir="$jail/site.git" cat-file blob "$actual:index.gmi")" = '# Fixture' ]
[ "$(stat -f %u "$jail/site.git/refs/heads/main")" = 20001 ]
[ "$(stat -f %u "$jail/site.git/config")" = 0 ]
[ "$(stat -f %u "$jail/site.git/HEAD")" = 0 ]
printf 'PASS native receive-pack under member UID; pinned commit %s\n' "$actual"
printf 'PASS protected config and HEAD; disabled hook; exact blob bytes\n'
