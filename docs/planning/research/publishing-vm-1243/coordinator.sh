#!/bin/ksh
set -euo pipefail
[ "$(uname -s)" = OpenBSD ]
[ "$(hostname)" = openbsd.my.domain ]
[ "$(id -u)" = 0 ]
pkg_add git rust
rustc --version
git --version
src=$PWD/docs/planning/research/publishing-vm-1243
r=/publishing-coordinator-fixture
[ ! -e "$r" ]
mkdir -m 755 "$r"
saved=no
if [ -e /etc/doas.conf ]; then cp -p /etc/doas.conf "$r/original"; saved=yes; fi
cleanup() {
    if [ "$saved" = yes ]; then mv "$r/original" /etc/doas.conf; else rm -f /etc/doas.conf; fi
    rm -rf "$r"
}
trap cleanup EXIT
useradd -m -u 20001 -g =uid -s /bin/ksh pubcoord
useradd -m -u 20003 -g =uid -s /bin/ksh pubreader
useradd -m -u 20004 -g =uid -s /bin/ksh pubcaller
mkdir -m 700 "$r/work"
touch "$r/work/gate" "$r/guard"
chmod 600 "$r/work/gate" "$r/guard"
mkdir -m 755 "$r/site"
mkdir -m 750 "$r/site/.published"
chown root:20003 "$r/site/.published"
printf normal > "$r/phase"
cc -Wall -Wextra -Werror -o "$r/import" "$src/import.c"
cc -Wall -Wextra -Werror -o "$r/reader" "$src/generation.c"
cc -Wall -Wextra -Werror -o "$r/receive" "$src/receive.c"
rustc --edition=2024 -D warnings -o "$r/coordinator" "$src/coordinator.rs"
printf 'permit nopass pubcaller as root cmd %s/coordinator args\n' "$r" > /etc/doas.conf
chmod 600 /etc/doas.conf
token=$(printf '%064d' 1)
wrong=$(printf '%064d' 2)
digest=$(printf %s "$token" | sha256 -q)
printf '%s Y W 1 1 N 0\n' "$digest" > "$r/grant"
printf 'A 1 1\n' > "$r/state"
chmod 600 "$r/grant" "$r/state"
# Native Git receiver from earlier probe, fixed executable and protected config.
jail=$r/gitjail
mkdir -p "$jail/bin" "$jail/dev" "$jail/hooks" "$jail/var/run" "$jail/usr/libexec"
chmod 755 "$jail"
cp /usr/local/bin/git "$jail/bin/git"
cp /usr/libexec/ld.so "$jail/usr/libexec/ld.so"
if [ -f /var/run/ld.so.hints ]; then cp /var/run/ld.so.hints "$jail/var/run/"; fi
ldd /usr/local/bin/git | awk '$NF ~ /^\// {print $NF}' | sort -u > "$r/libs"
while IFS= read -r lib; do
    [ -f "$lib" ] || continue
    mkdir -p "$jail$(dirname "$lib")"
    cp "$lib" "$jail$lib"
done < "$r/libs"
cp -Rp /dev/null "$jail/dev/null"
git init --bare --initial-branch=main "$jail/site.git"
git config --file "$jail/site.git/config" core.logAllRefUpdates false
chown root:20001 "$jail/site.git"
chmod 1770 "$jail/site.git"
chmod 444 "$jail/site.git/config" "$jail/site.git/HEAD"
chown -R 20001:20001 "$jail/site.git/objects" "$jail/site.git/refs"
# shellcheck disable=SC2016 # Perl variables are literal in the substitution.
sed 's@--git-dir=\$repo",@--git-dir=$repo", "-c", "safe.directory=$repo",@' "$src/export.pl" > "$r/export.pl"
git init --initial-branch=main "$r/client"
cd "$r/client"
git config user.name Fixture
git config user.email fixture@example.invalid
mkdir www gemini
commit() {
    printf 'web %s\n' "$1" > www/index.html
    printf 'gemini %s\n' "$1" > gemini/index.gmi
    git add .
    git commit -qm "$1"
    git push --receive-pack="$r/receive $jail" "$jail/site.git" main
}
request() {
    printf '%s\nW\n1\n1\n%s\n' "$1" "$2" | su -m pubcaller -c "doas -n $r/coordinator"
}
readgen() {
    su -m pubreader -c "$r/reader $r/site read"
}
assert_gen() {
    readgen > "$r/out"
    printf '%s\nweb %s\ngemini %s\n' "$1" "$2" "$2" > "$r/expected"
    cmp "$r/out" "$r/expected"
}
refuse() {
    if request "$1" "$2"; then echo 'unexpected acceptance'; exit 1; fi
}
recover_fixture() {
    # Only after synchronous fixture children have exited or injected crash
    # after their exit; not an automatic production recovery algorithm.
    rm -rf "$r/work/jail"
    rm -f "$r/work/wire" "$r/work/reservation"
    printf normal > "$r/phase"
}
commit first
a=$(git rev-parse HEAD)
# Sourced by the disposable coordinator test after first Git receipt.
deny_auth() {
    if printf '%s\n%s\n%s\n%s\n%s\n' "$1" "$2" "$3" "$4" "$a" |
        su -m pubcaller -c "doas -n $r/coordinator"; then
        echo 'FAIL authentication accepted'; exit 1
    fi
    [ ! -e "$r/work/reservation" ]
}
deny_auth "$wrong" W 1 1
deny_auth "$token" R 1 1
deny_auth "$token" W 2 1
deny_auth "$token" W 1 2
deny_auth invalid W 1 1
for fields in 'N W 1 1 N 0' 'Y R 1 1 N 0' 'Y W 1 1 T 1' 'Y W 1 1 N 1' 'Y W 1 1 X 0'; do
    printf '%s %s\n' "$digest" "$fields" > "$r/grant"
    deny_auth "$token" W 1 1
done
printf '%s Y W 1 1 N 0\n' "$digest" > "$r/grant"
for life in S D L; do
    printf '%s 1 1\n' "$life" > "$r/state"
    deny_auth "$token" W 1 1
done
printf 'A 2 1\n' > "$r/state"
deny_auth "$token" W 2 1
printf 'A 1 2\n' > "$r/state"
deny_auth "$token" W 1 2
printf 'A 1 1\n' > "$r/state"
mv "$r/grant" "$r/grant.saved"
ln -s grant.saved "$r/grant"
deny_auth "$token" W 1 1
rm "$r/grant"
mkfifo "$r/grant"
deny_auth "$token" W 1 1
rm "$r/grant"
mv "$r/grant.saved" "$r/grant"
chmod 666 "$r/grant"
deny_auth "$token" W 1 1
chmod 600 "$r/grant"
if su -m pubcaller -c "doas -n $r/coordinator extra"; then exit 1; fi
if su -m pubcaller -c "echo forged > $r/grant"; then exit 1; fi
if printf '%s\nW\n1\n1\n%s\nx' "$token" "$a" |
    su -m pubcaller -c "doas -n $r/coordinator"; then exit 1; fi
[ ! -e "$r/work/reservation" ]
[ ! -e "$r/site/.published/current" ]
# First successful publication uses finite expiry; later requests use never.
printf '%s Y W 1 1 T 4102444800\n' "$digest" > "$r/grant"
echo 'PASS Rust authorization matrix, trusted file checks and fixed invocation'
request "$token" "$a"
assert_gen "$a" first
[ ! -e "$r/work/reservation" ]
echo 'PASS real Git commit to protected generation, exact bytes and history'
printf '%s Y W 1 1 N 0\n' "$digest" > "$r/grant"
commit second
b=$(git rev-parse HEAD)
assert_gen "$a" first
printf 'S 1 1\n' > "$r/state"
refuse "$token" "$b"
[ ! -e "$r/work/reservation" ]
assert_gen "$a" first
printf 'A 1 1\n' > "$r/state"
ln -s /etc/master.passwd www/link
git add www/link
git commit -qm refused-link
bad=$(git rev-parse HEAD)
git push --receive-pack="$r/receive $jail" "$jail/site.git" main
refuse "$token" "$bad"
assert_gen "$a" first
[ "$(cat "$r/work/reservation")" = "$bad" ]
refuse "$token" "$b"
recover_fixture
echo 'PASS unsafe candidate rejected, previous accepted generation intact'
printf before > "$r/phase"
refuse "$token" "$b"
assert_gen "$a" first
[ "$(cat "$r/work/reservation")" = "$b" ]
refuse "$token" "$b"
recover_fixture
echo 'PASS crash before activation leaves prior publication authoritative'
rm www/link
commit third
c=$(git rev-parse HEAD)
printf after > "$r/phase"
refuse "$token" "$c"
assert_gen "$c" third
[ "$(cat "$r/work/reservation")" = "$c" ]
refuse "$token" "$c"
recover_fixture
assert_gen "$c" third
echo 'PASS crash after activation leaves new publication authoritative'
if su -m pubcoord -c "echo bad > $r/site/.published/current"; then exit 1; fi
assert_gen "$c" third
echo 'PASS member cannot mutate accepted pointer'
