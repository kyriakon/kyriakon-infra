#!/bin/ksh
set -euo pipefail
[ "$(uname -s)" = OpenBSD ]
[ "$(hostname)" = openbsd.my.domain ]
[ "$(id -u)" = 0 ]
r=$(mktemp -d /publishing-lifetime.XXXXXXXX)
trap 'rm -rf "$r"' EXIT
chmod 700 "$r"
touch "$r/gate"
chmod 600 "$r/gate"
cc -Wall -Wextra -Werror -o "$r/probe" docs/planning/research/publishing-vm-1243/lifetime.c
run() { "$r/probe" "$r" "$@"; }
busy() {
    rc=0
    run "$1" "$2" > "$r/busy" || rc=$?
    [ "$rc" -eq 75 ]
    grep -Fx "$3" "$r/busy"
}
run a normal
[ ! -e "$r/slot0" ]
rc=0
run a before || rc=$?
[ "$rc" -eq 137 ]
busy a lifecycle 'BUSY site reservation'
run b normal
[ "$(cat "$r/slot0")" = a ]
echo 'PASS reservation survives crash before fork'
# Fixture knows no worker launched in before mode.
rm "$r/slot0"
mkfifo "$r/feed"
exec 8<> "$r/feed"
"$r/probe" "$r" a hold < "$r/feed" > "$r/ready" &
supervisor=$!
n=0
while ! grep -q '^WORKER ' "$r/ready"; do
    kill -0 "$supervisor"
    n=$((n+1)); [ "$n" -lt 5 ]; sleep 1
done
worker=$(awk '/^WORKER / {print $2}' "$r/ready")
kill -KILL "$supervisor"
rc=0
wait "$supervisor" || rc=$?
[ "$rc" -eq 137 ]
kill -0 "$worker"
busy a lifecycle 'BUSY site reservation'
busy a normal 'BUSY site reservation'
rc=0
run b before || rc=$?
[ "$rc" -eq 137 ]
busy c normal 'BUSY global reservation'
echo 'PASS crashed jobs remain charged against site and global admission'
# Wait for the known fixture worker's own alarm; never kill from a stale record.
n=0
while :; do
    state=$(ps -p "$worker" -o state= || :)
    case "$state" in ''|Z*) break;; esac
    n=$((n+1)); [ "$n" -lt 12 ]; sleep 1
done
exec 8>&-
busy a lifecycle 'BUSY site reservation'
echo 'PASS no automatic clearing on worker disappearance'
# Explicit fixture-only recovery with independent knowledge of both jobs.
rm "$r/slot0" "$r/slot1"
run a lifecycle
run c normal
printf 'invalid\n' > "$r/slot0"
rc=0
run b normal || rc=$?
[ "$rc" -eq 78 ]
[ ! -e "$r/slot1" ]
echo 'PASS malformed record fails closed'

cc -Wall -Wextra -Werror -o "$r/track" docs/planning/research/publishing-vm-1243/track.c
"$r/track"
