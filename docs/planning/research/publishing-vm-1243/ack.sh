#!/bin/ksh
set -euo pipefail
[ "$(uname -s)" = OpenBSD ]
[ "$(hostname)" = openbsd.my.domain ]
[ "$(id -u)" = 0 ]
pkg_add git rust
src=$PWD/docs/planning/research/publishing-vm-1243
r=/publishing-ack-fixture
[ ! -e "$r" ]
mkdir -m 755 "$r"
saved=no
if [ -e /etc/doas.conf ]; then cp -p /etc/doas.conf "$r/original"; saved=yes; fi
cleanup() {
    if [ "$saved" = yes ]; then mv "$r/original" /etc/doas.conf; else rm -f /etc/doas.conf; fi
    rm -rf "$r"
}
trap cleanup EXIT
useradd -m -u 20001 -g =uid -s /bin/ksh puback
mkdir -m 700 "$r/control"
touch "$r/control/gate"
mkdir -m 755 "$r/hooks"
rustc --edition=2024 -D warnings -o "$r/helper" "$src/ack.rs"
cp "$r/helper" "$r/hooks/proc-receive"
chmod 555 "$r/helper" "$r/hooks/proc-receive"
printf 'permit nopass puback as root cmd %s/helper args activate\n' "$r" > /etc/doas.conf
chmod 600 /etc/doas.conf
git init -q --bare --initial-branch=main "$r/repo.git"
git init -q --initial-branch=main "$r/client"
cd "$r/client"
git config user.name Fixture
git config user.email fixture@example.invalid
printf 'initial\n' > index.gmi
git add .
git commit -qm initial
a=$(git rev-parse HEAD)
git push "$r/repo.git" main
git --git-dir="$r/repo.git" config core.hooksPath "$r/hooks"
git --git-dir="$r/repo.git" config receive.procReceiveRefs refs/
git --git-dir="$r/repo.git" config receive.advertisePushOptions false
git --git-dir="$r/repo.git" config receive.advertiseAtomic false
git --git-dir="$r/repo.git" config receive.fsckObjects true
git --git-dir="$r/repo.git" config receive.autogc false
git --git-dir="$r/repo.git" config core.logAllRefUpdates false
chown -R 20001:20001 "$r/repo.git/objects" "$r/repo.git/refs"
chown root:20001 "$r/repo.git"
chmod 1770 "$r/repo.git"
chmod 444 "$r/repo.git/config" "$r/repo.git/HEAD"
printf '%s\n' "$a" > "$r/control/current"
mkdir "$r/control/$a"
cp index.gmi "$r/control/$a/index.gmi"
head_ref() { git --git-dir="$r/repo.git" rev-parse main; }
active() { cat "$r/control/current"; }
phase() { printf '%s\n' "$1" > "$r/control/phase"; }
commit() { printf '%s\n' "$1" > index.gmi; git add .; git commit -qm "$1"; }
push() { git push --receive-pack="$r/helper receive" "$r/repo.git" "$@"; }
refuse() { if push "$@"; then echo 'FAIL push accepted'; exit 1; fi; }
state() { [ "$(head_ref)" = "$1" ] && [ "$(active)" = "$2" ]; }
commit candidate
b=$(git rev-parse HEAD)
phase reject
refuse main
state "$a" "$a"
[ ! -e "$r/control/pending" ]
echo 'PASS rejected push left both ref and active pointer unchanged'
phase normal
push main
state "$b" "$b"
cmp index.gmi "$r/control/$b/index.gmi"
echo 'PASS retry succeeds only after activation'
refuse main:refs/heads/other
refuse :main
refuse "+$a:main"
state "$b" "$b"
echo 'PASS unsupported branch, deletion and rewind refused'
commit lost
c=$(git rev-parse HEAD)
phase lost
refuse main
state "$c" "$c"
[ ! -e "$r/control/pending" ]
phase normal
push main
state "$c" "$c"
echo 'PASS lost acknowledgement retry is truthful and idempotent'
commit split
d=$(git rev-parse HEAD)
phase split
refuse main
state "$d" "$c"
[ -f "$r/control/pending" ]
phase normal
refuse main
state "$d" "$c"
echo 'PASS unreconciled state refused before ref advertisement'
# Known fixture-only repair, not production automatic recovery.
printf '%s\n' "$d" > "$r/control/current"
rm "$r/control/pending"
push main
state "$d" "$d"
cmp index.gmi "$r/control/$d/index.gmi"
echo 'PASS retry after explicit fixture reconciliation'
