#!/bin/ksh
set -eu
[ "$(uname -s)" = OpenBSD ]
[ "$(hostname)" = openbsd.my.domain ]
[ "$(id -u)" = 0 ]
work=$(mktemp -d /tmp/publishing-quota.XXXXXXXX)
dev=''
mounted=no
cleanup() {
    if [ "$mounted" = yes ]; then umount "$work/mnt" || return; fi
    if [ -n "$dev" ]; then vnconfig -u "$dev" || return; fi
    rm -rf "$work"
}
trap cleanup EXIT
dd if=/dev/zero of="$work/disk" bs=1m count=32
dev=$(vnconfig "$work/disk")
case "$dev" in vnd[0-9]*) ;; *) exit 1;; esac
printf '/ *\n' | disklabel -wAT- "$dev"
disklabel "$dev"
newfs -O 2 "/dev/r${dev}a"
mkdir "$work/mnt"
mount "/dev/${dev}a" "$work/mnt"
mounted=yes
cc -Wall -Wextra -Werror -o "$work/quota" docs/planning/research/publishing-vm-1243/quota.c
"$work/quota" "$work/mnt"
