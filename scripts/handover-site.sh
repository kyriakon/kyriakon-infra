#!/bin/ksh
# handover-site.sh: copy a departing site owner's published tree to the
# replacement before the old account is removed.
#
# Usage:
#   doas ksh scripts/handover-site.sh <departing-owner> <replacement>
#
# Runs ON the box as root. The drain calls it after provision-member.sh has built
# the replacement's empty tree and before the vhost, capsule and ACME lanes are
# re-rooted. Only www/ and gemini/ are copied: mail, repositories and the old
# account's .ssh are not part of the site.
#
# The copy is additive and non-destructive. A file the replacement already
# uploaded is left alone, so a retry after a partial handover completes the
# missing files without overwriting newer content or duplicating anything. A
# symlink anywhere in the source, or at the destination or one of its parents,
# is refused before the copy follows it as root.
#
# Ownership matches what provision-member.sh builds: the two content
# directories and every copied file belong to the replacement and the members
# group, and the responder can read them. A failed copy exits non-zero, so the
# intent fails and retries rather than writing the replacement into the record
# over an empty tree.

set -euo pipefail

PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/sbin:$PATH"
export PATH

script_dir=$(cd "$(dirname "$0")" && pwd)
# shellcheck disable=SC1091 # resolves at runtime from this script's directory
. "$script_dir/lib.sh"

usage() {
	printf 'usage: %s <departing-owner> <replacement>\n' "$0" >&2
	printf '       ksh %s --self-test\n' "$0" >&2
	exit 2
}

# refuse_symlink_chain <path> <stop>: a symlink at the path or any component
# between it and the replacement's tree root would make install, cp or chown act
# on its target. Check before every write. The root itself is checked once at the
# start; the platform's own ancestors (for example /var on a test host) are not
# this copy's to refuse.
refuse_symlink_chain() {
	# `walked`, not `path`: a POSIX-style ksh function's typeset variables are
	# global on ksh93, and `path` is the caller's loop variable.
	typeset walked=$1 stop=$2
	while [ -n "$walked" ] && [ "$walked" != "$stop" ] && [ "$walked" != / ]; do
		if [ -L "$walked" ]; then
			printf '%s is a symlink; refusing to copy through it\n' "$walked" >&2
			exit 1
		fi
		walked=${walked%/*}
	done
}

# copy_tree <source> <destination> <owner> <group>: copy the source's files into
# the destination, keeping existing destination files. The source must be a real
# directory; its two served subdirectories are copied when present.
copy_tree() {
	typeset src=$1 dst=$2 owner=$3 group=$4 sub path rel target list
	if [ -L "$src" ] || [ ! -d "$src" ]; then
		printf '%s is not a real directory; refusing the handover\n' "$src" >&2
		exit 1
	fi
	if [ -L "$dst" ] || [ ! -d "$dst" ]; then
		printf '%s is not a real directory; refusing the handover\n' "$dst" >&2
		exit 1
	fi
	# Refuse every planted link before the first file is copied, so a refusal
	# leaves the destination's existing files untouched.
	for sub in www gemini; do
		[ -d "$src/$sub" ] || continue
		if [ -L "$src/$sub" ]; then
			printf '%s is a symlink; refusing to copy through it\n' "$src/$sub" >&2
			exit 1
		fi
		if [ -n "$(find "$src/$sub" -type l -print)" ]; then
			printf '%s contains a symlink; refusing to copy through it\n' "$src/$sub" >&2
			exit 1
		fi
	done
	list=$(mktemp "${TMPDIR:-/tmp}/handover-site.XXXXXX")
	trap 'rm -f "$list"' EXIT
	for sub in www gemini; do
		[ -d "$src/$sub" ] || continue
		find "$src/$sub" -mindepth 1 -print >"$list"
		while IFS= read -r path; do
			rel=${path#"$src/"}
			target="$dst/$rel"
			refuse_symlink_chain "$target" "$dst"
			if [ -d "$path" ]; then
				if [ -L "$target" ] || { [ -e "$target" ] && [ ! -d "$target" ]; }; then
					printf '%s is not a directory; refusing the handover\n' "$target" >&2
					exit 1
				fi
				[ -d "$target" ] || install -d -m 0755 -o "$owner" -g "$group" "$target"
			elif [ -f "$path" ]; then
				if [ -L "$target" ]; then
					printf '%s is a symlink; refusing to copy through it\n' "$target" >&2
					exit 1
				fi
				[ -e "$target" ] && continue
				cp -p "$path" "$target"
				chown "$owner:$group" "$target"
				chmod 0644 "$target"
			else
				printf '%s is not a regular file; refusing the handover\n' "$path" >&2
				exit 1
			fi
		done <"$list"
	done
	rm -f "$list"
	trap - EXIT
}

self_test() {
	self_test_begin
	# shellcheck disable=SC2154 # set by self_test_begin
	tree=$self_test_work
	owner=$(id -un)
	group=$(id -gn)
	mkdir -p "$tree/old/www/sub" "$tree/old/gemini" "$tree/new/www/sub" "$tree/new/gemini"
	printf 'one\n' >"$tree/old/www/one.txt"
	printf 'two\n' >"$tree/old/www/sub/two.txt"
	printf 'g\n' >"$tree/old/gemini/index.gmi"
	printf 'newer\n' >"$tree/new/www/one.txt"

	( copy_tree "$tree/old" "$tree/new" "$owner" "$group" )
	check "a source file is copied" "$(cat "$tree/new/www/sub/two.txt")" two
	check "the capsule file is copied" "$(cat "$tree/new/gemini/index.gmi")" g
	check "an existing replacement file is left alone" \
		"$(cat "$tree/new/www/one.txt")" newer
	check "a copied file is readable" "$(stat -f '%Lp' "$tree/new/gemini/index.gmi")" 644
	check "the copied file belongs to the replacement" \
		"$(stat -f '%Su:%Sg' "$tree/new/gemini/index.gmi")" "$owner:$group"
	check "the copied directory is the member's" \
		"$(stat -f '%Su:%Sg %Lp' "$tree/new/www/sub")" "$owner:$group 755"

	inode=$(stat -f '%i' "$tree/new/gemini/index.gmi")
	( copy_tree "$tree/old" "$tree/new" "$owner" "$group" )
	check "a second copy does not replace an existing file" \
		"$(stat -f '%i' "$tree/new/gemini/index.gmi")" "$inode"

	ln -s "$tree/old/gemini/index.gmi" "$tree/old/www/link"
	rc=0
	( copy_tree "$tree/old" "$tree/new" "$owner" "$group" ) >"$tree/link.out" 2>&1 || rc=$?
	check "a link in the source is refused" "$rc" 1
	check "and the refusal names the link" \
		"$(grep -c 'contains a symlink' "$tree/link.out")" 1
	rm -f "$tree/old/www/link"

	mkdir "$tree/outside"
	ln -s "$tree/outside" "$tree/new/www/sub/linkdir"
	printf 'x\n' >"$tree/old/www/sub/linkdir.txt"
	mkdir "$tree/old/www/sub/linkdir"
	printf 'x\n' >"$tree/old/www/sub/linkdir/x.txt"
	rc=0
	( copy_tree "$tree/old" "$tree/new" "$owner" "$group" ) >"$tree/dest.out" 2>&1 || rc=$?
	check "a link in the destination is refused" "$rc" 1
	check "and the refusal names the destination link" \
		"$(grep -c 'is a symlink' "$tree/dest.out")" 1
	check "and its target is untouched" "$(ls -A "$tree/outside")" ""

	rc=0
	( copy_tree "$tree/old" "$tree/missing" "$owner" "$group" ) >/dev/null 2>&1 || rc=$?
	check "a missing replacement tree is refused" "$rc" 1
	rm -f "$tree/old/www/sub/linkdir.txt"
	self_test_end
}

if [ "${1:-}" = --self-test ]; then
	self_test
	exit 0
fi
[ "$#" -eq 2 ] || usage
old=$1
new=$2
valid_localpart "$old" || {
	printf 'invalid departing owner: %s\n' "$old" >&2
	exit 2
}
valid_localpart "$new" || {
	printf 'invalid replacement: %s\n' "$new" >&2
	exit 2
}
[ "$(id -u)" -eq 0 ] || {
	printf 'handover-site: run this with doas: it crosses member trees under /home/www\n' >&2
	exit 2
}
copy_tree "/home/www/$old.kyriakon.net" "/home/www/$new.kyriakon.net" "$new" members
