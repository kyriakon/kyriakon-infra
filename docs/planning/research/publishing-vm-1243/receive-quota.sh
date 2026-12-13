#!/bin/ksh
set -eu
[ "$(uname -s)" = OpenBSD ]
[ "$(hostname)" = openbsd.my.domain ]
[ "$(id -u)" = 0 ]
pkg_add git
git --version
work=$(mktemp -d /publishing-git.XXXXXXXX)
dev=''
mounted=no
cleanup() {
    if [ "$mounted" = yes ]; then umount "$jail/site.git" || return; fi
    if [ -n "$dev" ]; then vnconfig -u "$dev" || return; fi
    rm -rf "$work"
}
trap cleanup EXIT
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
cp -Rp /dev/null "$jail/dev/null"
dd if=/dev/zero of="$work/disk" bs=1m count=32
dev=$(vnconfig "$work/disk")
case "$dev" in vnd[0-9]*) ;; *) exit 1;; esac
printf '/ *\n' | disklabel -wAT- "$dev"
newfs -O 2 "/dev/r${dev}a"
mkdir "$jail/site.git"
mount "/dev/${dev}a" "$jail/site.git"
mounted=yes
git init --bare --initial-branch=main "$jail/site.git"
git config --file "$jail/site.git/config" core.logAllRefUpdates false
printf '#!/bin/sh\nexit 99\n' > "$jail/site.git/hooks/pre-receive"
chmod 755 "$jail/site.git/hooks/pre-receive"
chown root:20001 "$jail/site.git"
chmod 1770 "$jail/site.git"
chmod 444 "$jail/site.git/config" "$jail/site.git/HEAD"
chown -R 20001:20001 "$jail/site.git/objects" "$jail/site.git/refs"
cc -Wall -Wextra -Werror -o "$work/receive" docs/planning/research/publishing-vm-1243/receive.c
cc -Wall -Wextra -Werror -o "$work/quota" docs/planning/research/publishing-vm-1243/git-quota.c
"$work/quota" "$jail/site.git" init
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
before=$("$work/quota" "$jail/site.git" status)
echo "baseline blocks/inodes/hard-blocks/hard-inodes: $before"
dd if=/dev/urandom of=random.bin bs=4096 count=128 2>/dev/null
git add random.bin
git commit -qm quota
if git push --receive-pack="$work/receive $jail" "$jail/site.git" main > "$work/rejected" 2>&1; then
    cat "$work/rejected"; echo 'FAIL quota'; exit 1
fi
cat "$work/rejected"
[ "$(git --git-dir="$jail/site.git" rev-parse refs/heads/main)" = "$expected" ]
[ -z "$(find "$jail/site.git/objects" -name 'incoming-*' -print)" ]
after=$("$work/quota" "$jail/site.git" status)
echo "after block rejection: $after"
[ "$before" = "$after" ]
echo 'PASS member repository quota rejected push and restored usage'
git reset -q --hard "$expected"
"$work/quota" "$jail/site.git" inode
before=$("$work/quota" "$jail/site.git" status)
for n in 1 2 3 4 5 6 7 8; do printf 'unique-%s' "$n" > "f$n"; done
git add .
git commit -qm inodes
if git push --receive-pack="$work/receive $jail" "$jail/site.git" main > "$work/rejected-inodes" 2>&1; then
    cat "$work/rejected-inodes"; echo 'FAIL inode quota'; exit 1
fi
cat "$work/rejected-inodes"
[ "$(git --git-dir="$jail/site.git" rev-parse refs/heads/main)" = "$expected" ]
[ -z "$(find "$jail/site.git/objects" -name 'incoming-*' -print)" ]
after=$("$work/quota" "$jail/site.git" status)
echo "after inode rejection: $after"
[ "$before" = "$after" ]
echo 'PASS inode quota rejected push and restored usage'
