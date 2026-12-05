#!/bin/ksh
set -eu
[ "$(uname -s)" = OpenBSD ]
[ "$(hostname)" = openbsd.my.domain ]
[ "$(id -u)" = 0 ]
r=/publishing-auth-fixture
[ ! -e "$r" ]
mkdir -m 755 "$r"
saved=no
if [ -e /etc/doas.conf ]; then
    cp -p /etc/doas.conf "$r/original-doas.conf"
    saved=yes
fi
cleanup() {
    if [ "$saved" = yes ]; then
        mv "$r/original-doas.conf" /etc/doas.conf
    else
        rm -f /etc/doas.conf
    fi
    rm -rf "$r"
}
trap cleanup EXIT
useradd -m -s /bin/ksh pubcaller
mkdir -m 755 "$r/jail"
mkdir -m 700 "$r/jail/www"
chown 20001:20001 "$r/jail/www"
umask 077
touch "$r/guard"
cc -Wall -Wextra -Werror -o "$r/helper" \
    docs/planning/research/publishing-vm-1243/auth.c
chmod 555 "$r/helper"
printf 'permit nopass pubcaller as root cmd %s/helper args\n' "$r" > /etc/doas.conf
chmod 600 /etc/doas.conf
token=$(printf '%064d' 1)
wrong=$(printf '%064d' 2)
digest=$(printf %s "$token" | sha256 -q)
grant() {
    printf '%s %s\n' "$digest" "$*" > "$r/grant"
}
state() {
    printf '%s\n' "$*" > "$r/state"
}
request() {
    printf '%s\n%s\n%s\n%s\ng' "$1" "$2" "$3" "$4" |
        su -m pubcaller -c "doas -n $r/helper"
}
allow() {
    rm -f "$r/jail/www/page"
    request "$token" W 1 1
    [ "$(cat "$r/jail/www/page")" = accepted ]
    [ "$(stat -f %u "$r/jail/www/page")" = 20001 ]
    printf 'PASS allow %s\n' "$1"
}
deny() {
    rm -f "$r/jail/www/page"
    label=$1; shift
    if request "$@"; then
        echo "FAIL accepted $label"; exit 1
    fi
    [ ! -e "$r/jail/www/page" ]
    printf 'PASS deny %s\n' "$label"
}
state A 1 1
grant Y W 1 1 N 0
allow explicit-never
deny wrong-token "$wrong" W 1 1
deny wrong-operation "$token" R 1 1
deny wrong-site-generation "$token" W 1 2
deny wrong-account-generation "$token" W 2 1
if su -m pubcaller -c "doas -n $r/helper extra"; then exit 1; fi
echo 'PASS doas refuses extra arguments'
if su -m pubcaller -c "doas -n /bin/echo wrong"; then exit 1; fi
echo 'PASS doas refuses other executables'
if su -m pubcaller -c "echo forged > $r/grant"; then exit 1; fi
echo 'PASS caller cannot change root grant'
grant N W 1 1 N 0
deny revoked "$token" W 1 1
grant Y R 1 1 N 0
deny wrong-scope "$token" W 1 1
grant Y W 1 1 T 1
deny expired "$token" W 1 1
grant Y W 1 1 X 0
deny malformed-expiry "$token" W 1 1
grant Y W 1 1 T 4102444800
allow finite
grant Y W 1 1 N 0
for lifecycle in L S D; do
    state "$lifecycle" 1 1
    deny "lifecycle-$lifecycle" "$token" W 1 1
done
state A 2 1
deny reused-account "$token" W 2 1
state A 1 2
deny transferred-site "$token" W 1 2
state C 1 1
allow closing
# Pause after admission; the root writer must respect the same lock.
state A 1 1
rm -f "$r/jail/www/page"
cc -Wall -Wextra -Werror -o "$r/revoke" \
    docs/planning/research/publishing-vm-1243/guard.c
mkfifo "$r/gate"
exec 9<> "$r/gate"
su -m pubcaller -c "doas -n $r/helper" < "$r/gate" > "$r/admission" &
worker=$!
printf '%s\nW\n1\n1\n' "$token" >&9
i=0
while [ ! -s "$r/admission" ]; do
    kill -0 "$worker"
    i=$((i+1))
    [ "$i" -lt 5 ]
    sleep 1
done
rc=0
"$r/revoke" || rc=$?
[ "$rc" = 75 ]
[ "$(cat "$r/state")" = 'A 1 1' ]
echo 'PASS lifecycle writer blocked during admitted publication'
printf g >&9
wait "$worker"
exec 9>&-
[ "$(cat "$r/jail/www/page")" = accepted ]
"$r/revoke"
[ "$(cat "$r/state")" = 'S 1 1' ]
deny post-revocation "$token" W 1 1
