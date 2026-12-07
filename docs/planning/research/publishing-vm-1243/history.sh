#!/bin/ksh
# Single-file transaction/recovery model, not a deployable publisher.
set -eu
set -o pipefail
[ "$(uname -s)" = OpenBSD ]
[ "$(hostname)" = openbsd.my.domain ]
[ "$(id -u)" = 0 ]
pkg_add git
r=$(mktemp -d /publishing-history.XXXXXXXX)
trap 'rm -rf "$r"' EXIT
chmod 755 "$r"
useradd -m -u 20001 -g =uid -s /bin/ksh pubhist
mkdir -m 700 "$r/control"
mkdir "$r/www" "$r/repo.git"
chown 20001:20001 "$r/www" "$r/repo.git"
g() {
    # All interpolated words in this fixture are controlled ASCII constants/OIDs.
    su -m pubhist -c "GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_NO_REPLACE_OBJECTS=1 /usr/local/bin/git --git-dir=$r/repo.git $*"
}
g init --bare --initial-branch=main
g config user.name Fixture
g config user.email fixture@example.invalid
g config receive.denyNonFastForwards true
g config receive.denyDeletes true
g config receive.hideRefs refs/kyriakon/
g config core.hooksPath /dev/null
make_commit() {
    label=$1
    parent=$2
    blob=$(printf '%s\n' "$label" | g hash-object -w --stdin)
    tree=$(printf '100644 blob %s\tindex.gmi\n' "$blob" | g mktree)
    if [ "$parent" = none ]; then
        printf '%s\n' "$label" | g commit-tree "$tree"
    else
        printf '%s\n' "$label" | g commit-tree "$tree" -p "$parent"
    fi
}
ref=refs/kyriakon/published
main=refs/heads/main
published() { g rev-parse "$ref"; }
head() { g rev-parse "$main"; }
content() { g cat-file blob "$1:index.gmi"; }
write_live() {
    content "$1" > "$r/control/bytes" || return 75
    su -m pubhist -c "umask 022; cat > $r/www/.stage && mv $r/www/.stage $r/www/index.gmi" < "$r/control/bytes"
}
initial=$(make_commit initial none)
g update-ref "$main" "$initial"
g update-ref "$ref" "$initial"
write_live "$initial"
# A real client push of a received but not yet accepted commit.
git init -q --initial-branch=main "$r/client"
git -C "$r/client" config user.name Fixture
git -C "$r/client" config user.email fixture@example.invalid
# root client invokes a fixed member-owned Git transport, not root Git receipt.
cat > "$r/receiver" <<END
#!/bin/ksh
exec su -m pubhist -c "/usr/local/bin/git receive-pack $r/repo.git"
END
chmod 555 "$r/receiver"
cat > "$r/uploader" <<END
#!/bin/ksh
exec su -m pubhist -c "/usr/local/bin/git upload-pack $r/repo.git"
END
chmod 555 "$r/uploader"
git -C "$r/client" fetch --upload-pack="$r/uploader" "$r/repo.git" main
git -C "$r/client" reset -q --hard FETCH_HEAD
printf 'native\n' > "$r/client/index.gmi"
git -C "$r/client" add index.gmi
git -C "$r/client" commit -qm native
native=$(git -C "$r/client" rev-parse HEAD)
git -C "$r/client" push --receive-pack="$r/receiver" "$r/repo.git" main
[ "$(head)" = "$native" ]
[ "$(published)" = "$initial" ]
[ "$(cat "$r/www/index.gmi")" = initial ]
echo 'PASS receipt alone changes neither published history nor live content'
if git -C "$r/client" push --receive-pack="$r/receiver" "$r/repo.git" main:"$ref"; then
    echo 'FAIL hidden ref update'; exit 1
fi
if git -C "$r/client" push --receive-pack="$r/receiver" "$r/repo.git" :"$main"; then
    echo 'FAIL branch deletion'; exit 1
fi
if git -C "$r/client" push --receive-pack="$r/receiver" "$r/repo.git" "+$initial:$main"; then
    echo 'FAIL non-fast-forward'; exit 1
fi
[ "$(head)" = "$native" ] && [ "$(published)" = "$initial" ]
echo 'PASS native push cannot update hidden history ref, delete main or force rewind'
# Experimental durable-intent shape: process interruption only, no power-loss claim.
# Controller is root fixture; Git commands always run as pubhist.
journal=$r/control/pending
intent() {
    printf '%s %s %s\n' "$1" "$2" "$3" > "$journal.tmp"
    mv "$journal.tmp" "$journal"
}
# ksh subshell $$ can be parent PID; use a separate script for crash injection.
cat > "$r/crash" <<'END'
#!/bin/ksh
kill -KILL $$
END
chmod 555 "$r/crash"
update_refs() {
    old=$1 new=$2 kind=$3
    if [ "$kind" = web ]; then
        printf 'start\nupdate %s %s %s\nupdate %s %s %s\nprepare\ncommit\n' \
            "$main" "$new" "$old" "$ref" "$new" "$old" | g update-ref --stdin
    else
        [ "$(head)" = "$new" ]
        g update-ref "$ref" "$new" "$old"
    fi
}
recover() {
    [ -f "$journal" ] || return 0
    read -r old new kind < "$journal"
    current=$(published)
    content "$old" > "$r/control/old" || return 75
    content "$new" > "$r/control/new" || return 75
    if [ "$current" = "$new" ] && cmp -s "$r/www/index.gmi" "$r/control/new"; then
        rm "$journal"
        return 0
    fi
    [ "$current" = "$old" ] || return 75
    if [ "$kind" = web ]; then
        [ "$(head)" = "$old" ] || return 75
    else
        [ "$(head)" = "$new" ] || return 75
    fi
    if cmp -s "$r/www/index.gmi" "$r/control/old"; then
        write_live "$new" || return 75
    elif ! cmp -s "$r/www/index.gmi" "$r/control/new"; then
        return 75
    fi
    update_refs "$old" "$new" "$kind" || return 75
    rm "$journal"
}
intent "$initial" "$native" git
recover
[ "$(published)" = "$native" ]
[ "$(cat "$r/www/index.gmi")" = native ]
echo 'PASS accepted native publication advances history'
# A server-side commit starts from the accepted current main.
browser=$(make_commit browser "$native")
[ "$(g rev-parse "$browser^")" = "$native" ]
intent "$native" "$browser" web
recover
[ "$(head)" = "$browser" ] && [ "$(published)" = "$browser" ]
[ "$(cat "$r/www/index.gmi")" = browser ]
echo 'PASS automatic browser commit joins native history'
mcp=$(make_commit mcp "$browser")
intent "$browser" "$mcp" web
# Separate process actually dies after publication of the file but before refs.
rc=0
(write_live "$mcp"; exec "$r/crash") || rc=$?
[ "$rc" -eq 137 ]
[ "$(published)" = "$browser" ]
[ "$(cat "$r/www/index.gmi")" = mcp ]
echo 'OBSERVED intermediate live/history disagreement'
recover
[ "$(head)" = "$mcp" ] && [ "$(published)" = "$mcp" ]
[ "$(cat "$r/www/index.gmi")" = mcp ]
recover
echo 'PASS journal recovery and idempotent retry after interrupted MCP commit'
next=$(make_commit next "$mcp")
intent "$mcp" "$next" web
write_live "$next"
update_refs "$mcp" "$next" web
recover
[ ! -e "$journal" ] && [ "$(published)" = "$next" ]
echo 'PASS recovery after ref update before journal removal'
# An independent writer must not be silently overwritten by recovery.
later=$(make_commit later "$next")
intent "$next" "$later" web
printf 'external\n' > "$r/www/index.gmi"
rc=0
recover || rc=$?
[ "$rc" -eq 75 ]
[ "$(published)" = "$next" ]
[ "$(cat "$r/www/index.gmi")" = external ]
[ -f "$journal" ]
echo 'PASS recovery refuses unexpected independent filesystem edit'
# An independent ref move also invalidates the expected old value.
printf 'next\n' > "$r/www/index.gmi"
g update-ref "$main" "$later" "$next"
rc=0
recover || rc=$?
[ "$rc" -eq 75 ]
[ "$(published)" = "$next" ]
[ "$(cat "$r/www/index.gmi")" = next ]
echo 'PASS recovery refuses unexpected ref advance'
[ "$(g rev-list --count "$ref")" = 5 ]
echo 'PASS history contains initial, native, browser, MCP and next commits only'
