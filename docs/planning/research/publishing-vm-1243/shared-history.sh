#!/bin/ksh
set -euo pipefail
[ "$(uname -s)" = OpenBSD ]
[ "$(hostname)" = openbsd.my.domain ]
[ "$(id -u)" = 0 ]
pkg_add git rust
src=$PWD/docs/planning/research/publishing-vm-1243
r=/publishing-shared-history
[ ! -e "$r" ]
mkdir -m 755 "$r"
trap 'rm -rf "$r"' EXIT
useradd -m -u 20001 -g =uid -s /bin/ksh pubhistory
mkdir -m 700 "$r/control"
rustc --edition=2024 -D warnings -o "$r/helper" "$src/shared-history.rs"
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
git --git-dir="$r/repo.git" config receive.denyNonFastForwards true
git --git-dir="$r/repo.git" config receive.denyDeletes true
git --git-dir="$r/repo.git" config core.hooksPath /dev/null
chown -R 20001:20001 "$r/repo.git"
printf '%s\n' "$a" > "$r/control/current"
mkdir "$r/control/$a"
cp index.gmi "$r/control/$a/index.gmi"
printf 'none initial\n' > "$r/control/$a/event"
head_ref() { git -c "safe.directory=$r/repo.git" --git-dir="$r/repo.git" rev-parse main; }
active() { cat "$r/control/current"; }
check_event() {
    [ "$(cat "$r/control/$1/event")" = "$2 $3" ]
}
printf 'intermediate\n' > index.gmi
git add .
git commit -qm intermediate
intermediate=$(git rev-parse HEAD)
printf 'native\n' > index.gmi
git add .
git commit -qm native
b=$(git rev-parse HEAD)
rc=0
git push --receive-pack="$r/helper receive" "$r/repo.git" main > "$r/push.log" 2>&1 || rc=$?
cat "$r/push.log"
printf 'OBSERVED late failure client status %s\n' "$rc"
[ "$(head_ref)" = "$b" ]
[ "$(active)" = "$a" ]
[ ! -e "$r/control/$intermediate/event" ]
echo 'PASS received ref and published state distinguishable'
[ "$rc" -eq 1 ]
git push --receive-pack="$r/helper receive" "$r/repo.git" main
[ "$(active)" = "$a" ]
[ "$(head_ref)" = "$b" ]
echo 'PASS reproduced false success on no-op retry'
printf 'stale draft\n' > "$r/control/sealed"
if "$r/helper" sftp "$a"; then exit 1; fi
[ "$(active)" = "$a" ]
[ "$(head_ref)" = "$b" ]
echo 'PASS draft refused while received main is ahead'
"$r/helper" native "$a"
[ "$(active)" = "$b" ]
check_event "$b" "$a" native
cmp index.gmi "$r/control/$b/index.gmi"
[ ! -e "$r/control/$intermediate/event" ]
echo 'PASS multi-commit push creates one accepted publication event'
if "$r/helper" sftp "$a"; then exit 1; fi
[ "$(head_ref)" = "$b" ]
[ "$(active)" = "$b" ]
echo 'PASS stale draft base refused'
parent=$b
for kind in sftp browser mcp; do
    printf '%s\n\n' "$kind" > "$r/control/sealed"
    new=$("$r/helper" "$kind" "$parent")
    [ "$(head_ref)" = "$new" ]
    [ "$(active)" = "$new" ]
    check_event "$new" "$parent" "$kind"
    [ "$(git -c "safe.directory=$r/repo.git" --git-dir="$r/repo.git" rev-parse "$new^")" = "$parent" ]
    cmp "$r/control/sealed" "$r/control/$new/index.gmi"
    git -c "safe.directory=$r/repo.git" --git-dir="$r/repo.git" cat-file blob "$new:index.gmi" > "$r/check"
    cmp "$r/check" "$r/control/sealed"
    echo "PASS automatic $kind commit joins accepted history"
    parent=$new
done
if "$r/helper" mcp "$b"; then exit 1; fi
[ "$(active)" = "$parent" ]
[ "$(head_ref)" = "$parent" ]
[ "$(git -c "safe.directory=$r/repo.git" --git-dir="$r/repo.git" rev-list --count main)" = 6 ]
echo 'PASS six Git commits but five accepted publication events'
