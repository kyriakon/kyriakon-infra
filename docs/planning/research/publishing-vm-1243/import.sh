#!/bin/ksh
set -eu
[ "$(uname -s)" = OpenBSD ]
[ "$(hostname)" = openbsd.my.domain ]
[ "$(id -u)" = 0 ]
pkg_add git
r=$(mktemp -d /publishing-import.XXXXXXXX)
trap 'rm -rf "$r"' EXIT
chmod 755 "$r"
useradd -m -u 20001 -g =uid -s /bin/ksh pubimport
useradd -m -u 20002 -g =uid -s /bin/ksh pubother
mkdir -m 755 "$r/custom.example" "$r/other.example"
mkdir -m 700 "$r/custom.example/stage" "$r/other.example/private"
chown 20001:20001 "$r/custom.example/stage"
chown 20002:20002 "$r/other.example/private"
printf other > "$r/other.example/private/sentinel"
chown 20002:20002 "$r/other.example/private/sentinel"
chmod 600 "$r/other.example/private/sentinel"
printf original > "$r/custom.example/live"
cc -Wall -Wextra -Werror -o "$r/import" \
    docs/planning/research/publishing-vm-1243/import.c
cp docs/planning/research/publishing-vm-1243/export.pl "$r/export.pl"
git init --initial-branch=main "$r/client"
cd "$r/client"
git config user.name Fixture
git config user.email fixture@example.invalid
printf '# Fixture\n' > index.gmi
mkdir docs
printf nested > docs/page.gmi
git add .
git commit -m valid
good=$(git rev-parse HEAD)
reset_stage() {
    rm -rf "$r/custom.example/stage"
    mkdir -m 700 "$r/custom.example/stage"
    chown 20001:20001 "$r/custom.example/stage"
}
export_commit() {
    git clone -q --bare "$r/client" "$r/repo"
    chown -R 20001:20001 "$r/repo"
    su -m pubimport -c "ulimit -d 65536; ulimit -t 5; ulimit -f 64; /usr/bin/perl $r/export.pl $1 $2" > "$r/wire"
}
reject() {
    label=$1
    oid=$(git rev-parse HEAD)
    reset_stage
    rm -rf "$r/repo"
    if export_commit "$r/repo" "$oid"; then
        echo "FAIL exporter accepted $label"; exit 1
    fi
    if "$r/import" "$r/custom.example" < "$r/wire"; then
        echo "FAIL consumer accepted incomplete stream"; exit 1
    fi
    [ "$(cat "$r/custom.example/live")" = original ]
    [ "$(cat "$r/other.example/private/sentinel")" = other ]
    echo "PASS rejected $label; prior live content intact"
    git reset -q --hard "$good"
    git clean -qfd
}
export_commit "$r/repo" "$good"
"$r/import" "$r/custom.example" < "$r/wire"
cmp index.gmi "$r/custom.example/stage/index.gmi"
cmp docs/page.gmi "$r/custom.example/stage/docs/page.gmi"
[ "$(stat -f %u "$r/custom.example/stage/docs/page.gmi")" = 20001 ]
echo 'PASS exact nested blob bytes and member ownership'
ln -s /etc/master.passwd link
git add link; git commit -qm symlink
reject symlink
printf executable > program
chmod +x program
git add program; git commit -qm executable
reject executable-mode
git update-index --add --cacheinfo "160000,$good,submodule"
git commit -qm gitlink
reject gitlink
printf hidden > .gitconfig
git add .gitconfig; git commit -qm hidden
reject hidden-path
dd if=/dev/zero of=big bs=4096 count=1024 2>/dev/null
git add big; git commit -qm expansion
git gc --quiet
git count-objects -v
reject compressed-expanded-blob
dd if=/dev/zero of=a bs=4096 count=1 2>/dev/null
cp a b
git add a b; git commit -qm aggregate
reject aggregate-bytes
for n in 1 2 3 4 5 6 7; do printf x > "f$n"; done
git add .; git commit -qm count
reject file-count
raw_reject() {
    reset_stage
    if "$r/import" "$r/custom.example" < "$r/raw"; then
        echo "FAIL accepted $1"; exit 1
    fi
    [ "$(cat "$r/custom.example/live")" = original ]
    [ "$(cat "$r/other.example/private/sentinel")" = other ]
    echo "PASS independent consumer refused $1"
}
printf '1 ../live\nxEND\n' > "$r/raw"
raw_reject traversal
printf '1 /etc/master.passwd\nxEND\n' > "$r/raw"
raw_reject absolute
printf '1 a\nx1 a\nyEND\n' > "$r/raw"
raw_reject duplicate
printf '8 a\nx' > "$r/raw"
raw_reject truncated
printf '1 a\nx' > "$r/raw"
raw_reject missing-end
printf 'END\ntrailing' > "$r/raw"
raw_reject trailing
printf '4097 a\n' > "$r/raw"
raw_reject oversize
reset_stage
ln -s /live "$r/custom.example/stage/link"
printf '1 link\nxEND\n' > "$r/raw"
if "$r/import" "$r/custom.example" < "$r/raw"; then exit 1; fi
[ "$(cat "$r/custom.example/live")" = original ]
echo 'PASS independent consumer refused staged symlink'

# Real second account and host filesystem boundaries.
printf private > "$r/custom.example/stage/tenant"
chown 20001:20001 "$r/custom.example/stage/tenant"
chmod 600 "$r/custom.example/stage/tenant"
if su -m pubother -c "cat $r/custom.example/stage/tenant"; then exit 1; fi
if su -m pubimport -c "cat $r/other.example/private/sentinel"; then exit 1; fi
echo 'PASS distinct fixture UIDs cannot access one another private directories'
# Deterministic cancellation after a real file was staged.
start_partial() {
    reset_stage
    rm -f "$r/feed"
    mkfifo "$r/feed"
    exec 9<> "$r/feed"
    "$r/import" "$r/custom.example" < "$r/feed" &
    worker=$!
    printf '4 partial\npart' >&9
    n=0
    while [ "$(cat "$r/custom.example/stage/partial" 2>/dev/null || :)" != part ]; do
        kill -0 "$worker"
        n=$((n+1))
        [ "$n" -lt 5 ]
        sleep 1
    done
}
check_partial() {
    [ "$(cat "$r/custom.example/stage/partial")" = part ]
    [ "$(cat "$r/custom.example/live")" = original ]
    reset_stage
    [ -z "$(ls -A "$r/custom.example/stage")" ]
}
start_partial
kill -KILL "$worker"
rc=0
wait "$worker" || rc=$?
exec 9>&-
[ "$rc" -eq 137 ]
check_partial
echo 'PASS killed worker left only removable staging; live intact'
start_partial
rc=0
wait "$worker" || rc=$?
exec 9>&-
[ "$rc" -eq 142 ]
check_partial
echo 'PASS stalled worker hit wall-clock alarm; staging cleanup; live intact'
