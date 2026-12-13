#!/bin/ksh
set -euo pipefail
[ "$(uname -s)" = OpenBSD ]
[ "$(hostname)" = openbsd.my.domain ]
[ "$(id -u)" = 0 ]
pkg_add rust git
src=$PWD/docs/planning/research/publishing-vm-1243
r=/publishing-retention-fixture
[ ! -e "$r" ]
mkdir -m 755 "$r"
dev=''
mounted=no
enabled=no
cleanup() {
    if [ "$enabled" = yes ]; then "$r/helper" quota off || return; fi
    if [ "$mounted" = yes ]; then umount "$r/mnt" || return; fi
    if [ -n "$dev" ]; then vnconfig -u "$dev" || return; fi
    rm -rf "$r"
}
trap cleanup EXIT
rustc --edition=2024 -D warnings -o "$r/helper" "$src/retention.rs"
useradd -m -u 20001 -g =uid -s /bin/ksh pubretain
useradd -m -u 20003 -g =uid -s /bin/ksh pubreader
dd if=/dev/zero of="$r/disk" bs=1m count=32
dev=$(vnconfig "$r/disk")
case "$dev" in vnd[0-9]*) ;; *) exit 1;; esac
printf '/ *\n' | disklabel -wAT- "$dev"
newfs -O 2 "/dev/r${dev}a"
mkdir "$r/mnt"
mount "/dev/${dev}a" "$r/mnt"
mounted=yes
pub=$r/mnt/published
mkdir -m 750 "$pub"
chown root:20003 "$pub"
touch "$pub/guard"
chmod 644 "$pub/guard"
"$r/helper" quota init
enabled=yes
usage() { "$r/helper" quota status; }
stage() {
    mkdir -m 700 "$r/mnt/stage"
    chown 20001:20001 "$r/mnt/stage"
    su -m pubretain -c "$r/helper stage $1"
}
promote() {
    chown root:20003 "$r/mnt/stage"
    chmod 750 "$r/mnt/stage"
    chmod 444 "$r/mnt/stage/index.gmi"
    mv "$r/mnt/stage" "$pub/$1"
    printf '%s\n' "$1" > "$pub/next"
    mv "$pub/next" "$pub/current"
}
read_page() { su -m pubreader -c "$r/helper read $1"; }
stage a
promote a
first=$(usage)
echo "after first: $first"
git init -q --initial-branch=main "$r/source"
git -C "$r/source" config user.name Fixture
git -C "$r/source" config user.email fixture@example.invalid
cp "$pub/a/index.gmi" "$r/source/index.gmi"
git -C "$r/source" add .
git -C "$r/source" commit -qm first
old=$(git -C "$r/source" rev-parse HEAD)
mkfifo "$r/feed"
exec 9<> "$r/feed"
read_page pause < "$r/feed" > "$r/reader" &
reader=$!
n=0
while ! grep -qx 'READY a' "$r/reader"; do
    kill -0 "$reader"
    n=$((n+1)); [ "$n" -lt 8 ]; sleep 1
done
stage b
promote b
second=$(usage)
echo "after second: $second"
read_page now
if "$r/helper" collect a; then exit 1; fi
[ -f "$pub/a/index.gmi" ]
echo 'PASS reader lease prevents retired generation collection'
mkdir -m 700 "$r/mnt/stage"
chown 20001:20001 "$r/mnt/stage"
if su -m pubretain -c "$r/helper stage c" > "$r/failure" 2>&1; then exit 1; fi
cat "$r/failure"
grep -i 'quota' "$r/failure"
[ "$(cat "$pub/current")" = b ]
rm -rf "$r/mnt/stage"
[ "$(usage)" = "$second" ]
echo 'PASS staging quota refusal preserved current and restored usage'
printf x >&9
wait "$reader"
exec 9>&-
cat "$r/reader"
grep -qx 'PASS read a' "$r/reader"
"$r/helper" collect a
[ "$(usage)" = "$first" ]
[ ! -e "$pub/a" ]
if "$r/helper" collect b; then exit 1; fi
read_page now
git -C "$r/source" cat-file blob "$old:index.gmi" > "$r/restored"
cmp "$r/restored" "$r/source/index.gmi"
echo 'PASS retired generation removed but source commit remains reconstructible'
stage c
promote c
read_page now
"$r/helper" collect b
[ "$(usage)" = "$first" ]
echo 'PASS reclaimed capacity permits further publication'
"$r/helper" quota inode
before=$(usage)
mkdir -m 700 "$r/mnt/stage"
chown 20001:20001 "$r/mnt/stage"
if su -m pubretain -c "$r/helper stage a" > "$r/inode-failure" 2>&1; then exit 1; fi
cat "$r/inode-failure"
grep -i quota "$r/inode-failure"
rm -rf "$r/mnt/stage"
[ "$(usage)" = "$before" ]
read_page now
echo 'PASS inode exhaustion preserves active generation'
"$r/helper" quota off
enabled=no
echo 'PASS quota disabled before teardown'
