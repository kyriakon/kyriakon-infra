#!/bin/ksh
# Run only in a disposable OpenBSD CI VM.
set -euo pipefail
[ "$(uname -s)" = OpenBSD ]
[ "$(hostname)" = openbsd.my.domain ]
[ "$(id -u)" = 0 ]
r=$(mktemp -d /publishing-resources.XXXXXXXX)
trap 'rm -rf "$r"' EXIT
chmod 700 "$r"
mkdir -m 755 "$r/jail"
touch "$r/a" "$r/b" "$r/c" "$r/slot0" "$r/slot1"
chmod 600 "$r/a" "$r/b" "$r/c" "$r/slot0" "$r/slot1"
cc -Wall -Wextra -Werror -o "$r/probe" docs/planning/research/publishing-vm-1243/resources.c
run() { "$r/probe" "$r" "$@"; }
for mode in memory fds proc cpu; do run a "$mode"; done
expect_busy() {
    rc=0
    run "$1" "$2" > "$r/busy" || rc=$?
    [ "$rc" -eq 75 ]
    grep -Fx "$3" "$r/busy"
}
mkfifo "$r/feed-a" "$r/feed-b"
exec 8<> "$r/feed-a"
exec 9<> "$r/feed-b"
run a hold < "$r/feed-a" > "$r/ready-a" &
a=$!
run b hold < "$r/feed-b" > "$r/ready-b" &
b=$!
n=0
while ! grep -qx READY "$r/ready-a" || ! grep -qx READY "$r/ready-b"; do
    kill -0 "$a" "$b"
    n=$((n+1)); [ "$n" -lt 5 ]; sleep 1
done
expect_busy a hold 'BUSY site'
expect_busy a lifecycle 'BUSY site'
expect_busy c hold 'BUSY global'
printf x >&8
wait "$a"
run a lifecycle
run c memory
printf x >&9
wait "$b"
exec 8>&-
exec 9>&-
echo 'PASS site exclusion, global cap and release'
rc=0
run a timeout > "$r/timeout" || rc=$?
cat "$r/timeout"
[ "$rc" -eq 124 ]
desc=$(awk '/^DESCENDANT / {print $2}' "$r/timeout")
[ -n "$desc" ]
# A killed orphan may briefly remain a zombie; it must not be running.
state=$(ps -p "$desc" -o state= || :)
case "$state" in ''|Z*) ;; *) echo "FAIL surviving descendant $state"; exit 1;; esac
run a lifecycle
run a fds
echo 'PASS group timeout and subsequent admission'

# Deliberately kill the admission owner while its group is active.
"$r/probe" "$r" a timeout > "$r/orphan" &
supervisor=$!
n=0
while ! grep -q '^DESCENDANT ' "$r/orphan"; do
    kill -0 "$supervisor"
    n=$((n+1)); [ "$n" -lt 5 ]; sleep 1
done
leader=$(awk '/^LEADER / {print $2}' "$r/orphan")
[ -n "$leader" ]
kill -KILL "$supervisor"
rc=0
wait "$supervisor" || rc=$?
[ "$rc" -eq 137 ]
kill -0 "$leader"
run a lifecycle
kill -KILL -- "-$leader"
echo 'OBSERVED supervisor death released admission while worker remained alive'
