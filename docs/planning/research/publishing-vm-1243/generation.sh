#!/bin/ksh
set -euo pipefail
[ "$(uname -s)" = OpenBSD ]
[ "$(hostname)" = openbsd.my.domain ]
[ "$(id -u)" = 0 ]
r=$(mktemp -d /publishing-generation.XXXXXXXX)
trap 'rm -rf "$r"' EXIT
chmod 755 "$r"
useradd -m -u 20001 -g =uid -s /bin/ksh pubmember
useradd -m -u 20003 -g =uid -s /bin/ksh pubreader
base=$r/member.example
state=$base/.published
mkdir -m 755 "$base" "$base/www" "$base/gemini"
chown 20001:20001 "$base/www" "$base/gemini"
mkdir -m 750 "$state"
chown root:20003 "$state"
cc -Wall -Wextra -Werror -o "$r/reader" docs/planning/research/publishing-vm-1243/generation.c
a=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
b=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
stage() {
    mkdir "$state/$1" "$state/$1/www" "$state/$1/gemini"
    printf '%s\n' "$1" > "$state/$1/commit"
    printf 'web %s\n' "$2" > "$state/$1/www/index.html"
    printf 'gemini %s\n' "$2" > "$state/$1/gemini/index.gmi"
    chown 20001:20001 "$state/$1/www/index.html" "$state/$1/gemini/index.gmi"
    chmod 444 "$state/$1/www/index.html" "$state/$1/gemini/index.gmi"
    chown root:20003 "$state/$1" "$state/$1/www" "$state/$1/gemini"
    chmod 750 "$state/$1" "$state/$1/www" "$state/$1/gemini"
}
switch_to() {
    printf '%s\n' "$1" > "$state/new"
    chmod 644 "$state/new"
    mv -f "$state/new" "$state/current"
}
readgen() {
    su -m pubreader -c "$r/reader $base $1"
}
stage "$a" old
stage "$b" new
switch_to "$a"
printf '%s\nweb old\ngemini old\n' "$a" > "$r/old"
printf '%s\nweb new\ngemini new\n' "$b" > "$r/new"
readgen read > "$r/out"
cmp "$r/out" "$r/old"
echo 'PASS initial generation content and history agree'
# Member-owned legacy trees remain directly writable.
su -m pubmember -c "echo legacy > $base/www/index.html"
su -m pubmember -c "echo legacy > $base/gemini/index.gmi"
for cmd in "cat $state/current" "chmod 644 $state/$a/www/index.html" \
    "echo changed > $state/$a/www/index.html" \
    "mv $state/current $state/replaced"; do
    if su -m pubmember -c "$cmd"; then exit 1; fi
done
[ "$(stat -f %u "$state/$a/www/index.html")" = 20001 ]
readgen read > "$r/out"
cmp "$r/out" "$r/old"
echo 'PASS member-owned published bytes protected by operator directory'
echo 'OBSERVED direct legacy edits do not change managed generation'
mkfifo "$r/feed"
exec 9<> "$r/feed"
readgen pause < "$r/feed" > "$r/paused" &
worker=$!
n=0
while ! grep -q READY "$r/paused"; do
    kill -0 "$worker"
    n=$((n+1)); [ "$n" -lt 5 ]; sleep 1
done
switch_to "$b"
readgen read > "$r/out"
cmp "$r/out" "$r/new"
printf x >&9
wait "$worker"
exec 9>&-
tail -n +2 "$r/paused" > "$r/result"
cmp "$r/result" "$r/old"
echo PASS pinned old and fresh new readers see one generation
reject() {
    if readgen read > "$r/out"; then echo "FAIL $1"; exit 1; fi
    echo "PASS fail closed: $1"
}
switch_to ../www
reject traversal
switch_to cccccccccccccccccccccccccccccccccccccccc
reject missing-generation
rm "$state/current"
ln -s "$state/$a/commit" "$state/current"
reject pointer-symlink
rm "$state/current"
switch_to "$a"
mv "$state/$a" "$state/saved"
ln -s "$state/$b" "$state/$a"
reject generation-symlink
rm "$state/$a"
mv "$state/saved" "$state/$a"
mv "$state/$a/www/index.html" "$state/$a/www/backup"
ln -s "$base/www/index.html" "$state/$a/www/index.html"
reject content-symlink
rm "$state/$a/www/index.html"
mv "$state/$a/www/backup" "$state/$a/www/index.html"
switch_to "$b"
readgen read > "$r/out"
cmp "$r/out" "$r/new"
echo 'PASS restored publication pointer'
