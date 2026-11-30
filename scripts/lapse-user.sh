#!/bin/ksh
# lapse-user.sh: stop a lapsed member's sending, uploading and pushing, and
# put them back when the account is paid.
#
# Usage:
#   doas ksh lapse-user.sh <username>
#   doas ksh lapse-user.sh --restore <username>
#   ksh lapse-user.sh --self-test
#
# Lapsed is the lifecycle state where mail keeps arriving and stays readable and
# everything already published stays up, while sending from the address,
# uploading to the site and pushing to git stop. The mechanisms are the ones the
# runbook and the enforcement research name, not a second kind of lock:
#
#   sending        usermod -L lapsed. The login class sets auth-smtp=reject, so
#                  smtpd authentication refuses while IMAP still authenticates.
#   upload, push   usermod -S ''. Both the sftp upload and git-shell sit behind
#                  the sshd `Match Group members` blocks, so emptying the
#                  secondary groups removes both sessions without touching the
#                  member's key or their published vhosts.
#
# Nothing here touches the Maildir, the public roots, the vhost files or the
# member's authorized_keys: the site stays up and the mail stays readable. The
# reverse run restores the member class and the members group.
#
# Root runs it, from the drain's window sweep and its credit path. The login
# class files are tracked beside the scripts and installed here, the same way
# provision-member.sh installs the member class before naming it in usermod.

set -euo pipefail

PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/sbin:$PATH"
export PATH

die() {
	printf 'lapse-user: %s\n' "$*" >&2
	exit 1
}

script_dir=$(cd "$(dirname "$0")" && pwd)
# shellcheck disable=SC1091 # resolves at runtime from this script's directory
. "$script_dir/lib.sh"
class_src_dir=${CLASS_SRC_DIR:-$script_dir/../openbsd/etc/login.conf.d}
login_conf_d=${LOGIN_CONF_D:-/etc/login.conf.d}
usermod_cmd=${USERMOD:-usermod}
cap_mkdb_cmd=${CAP_MKDB:-cap_mkdb}

user_exists() {
	id -u "$1" >/dev/null 2>&1
}

# install_class <member|lapsed>: install the tracked drop-in and rebuild the
# login database when this box has one, because login_getclass reads the database
# in preference to the plain file.
install_class() {
	class=$1
	[ -f "$class_src_dir/$class" ] || die "no $class class at $class_src_dir/$class"
	install -d -m 0755 "$login_conf_d"
	install -m 0644 "$class_src_dir/$class" "$login_conf_d/$class"
	if [ -f /etc/login.conf.db ]; then
		"$cap_mkdb_cmd" /etc/login.conf
	fi
}

set_class() {
	"$usermod_cmd" -L "$1" "$2"
}

# An empty secondary-group list is what usermod(8) documents as removing the
# user from every secondary group, which is the members group sshd matches on.
set_groups() {
	"$usermod_cmd" -S "$1" "$2"
}

lapse() {
	user=$1
	if ! require_member "$user"; then
		# shellcheck disable=SC2154 # require_member sets member_phase
		die "$user is not a member account (missing $member_phase)"
	fi
	install_class lapsed
	set_class lapsed "$user"
	set_groups "" "$user"
	printf 'lapse-user: %s lapses: submission refused, sftp and git stop, mail and the site stay\n' "$user"
}

restore() {
	user=$1
	if ! require_member "$user"; then
		# shellcheck disable=SC2154 # require_member sets member_phase
		die "$user is not a member account (missing $member_phase)"
	fi
	install_class member
	set_class member "$user"
	set_groups members "$user"
	printf 'lapse-user: %s is active again: submission, sftp and git restored\n' "$user"
}

self_test() {
	self_test_begin
	class_src_dir="$script_dir/../openbsd/etc/login.conf.d"
	check "the lapsed class ships" \
		"$([ -f "$class_src_dir/lapsed" ] && printf yes || printf no)" yes
	check "the lapsed class refuses SMTP authentication" \
		"$(grep -c '^lapsed:.*auth-smtp=reject' "$class_src_dir/lapsed")" 1

	# shellcheck disable=SC2154 # self_test_work is set by lib.sh's self_test_begin
	login_conf_d="$self_test_work/login.conf.d"
	usermod_log="$self_test_work/usermod.log"
	# The fake usermod records the call and applies -S to the group fixture, so
	# `id -Gn` answers with the access the last call left. Without that a lapse
	# would leave the fixture still in members and the restore path that #1062
	# breaks would never be exercised.
	groups_log="$self_test_work/groups"
	printf 'alice members\n' >"$groups_log"
	cat >"$self_test_work/usermod" <<'SH'
#!/bin/sh
printf '%s\n' "$*" >>"$USERMOD_LOG"
[ "$1" = -S ] || exit 0
if [ -n "$2" ]; then
	printf '%s %s\n' "$3" "$2" >"$GROUPS_LOG"
else
	printf '%s\n' "$3" >"$GROUPS_LOG"
fi
SH
	chmod 0755 "$self_test_work/usermod"
	export USERMOD_LOG="$usermod_log"
	export GROUPS_LOG="$groups_log"
	usermod_cmd="$self_test_work/usermod"
	# require_member reads the passwd uid, the home Maildir, the store record and
	# .ssh; the fixture answers without a real account.
	HOME_ROOT="$self_test_work/home"
	ONBOARD_STORE="$self_test_work/store"
	mkdir -p "$HOME_ROOT/alice/Maildir" "$HOME_ROOT/alice/.ssh" \
		"$ONBOARD_STORE/accounts/alice"
	: > "$ONBOARD_STORE/accounts/alice/account.json"
	id() {
		case "$1:$2" in
		-u:alice) printf '1001\n' ;;
		-u:bob) printf '1002\n' ;;
		-u:root) printf '0\n' ;;
		-u:*) return 1 ;;
		-Gn:alice) cat "$GROUPS_LOG" ;;
		-Gn:bob) printf 'bob members\n' ;;
		*) command id "$@" ;;
		esac
	}
	# #884: lapse used to accept root because only the name's shape was checked.
	code=0
	( lapse root ) >"$self_test_work/root.out" 2>&1 || code=$?
	check "root is not a member to lapse" \
		"$([ "$code" -ne 0 ] && printf yes || printf no)" yes
	# Being in members is access, not identity: bob has no Maildir or store
	# record, so he is refused however the group is spelled.
	code=0
	( lapse bob ) >"$self_test_work/bob.out" 2>&1 || code=$?
	check "an account in members without a member tree is refused" \
		"$([ "$code" -ne 0 ] && printf yes || printf no)" yes
	check "and the refusal names the missing Maildir" \
		"$(grep -c 'missing maildir' "$self_test_work/bob.out")" 1
	check "and nothing was run for him" \
		"$([ -e "$usermod_log" ] && printf present || printf absent)" absent
	# shellcheck disable=SC2329 # called indirectly through lapse/restore
	user_exists() { return 0; }

	lapse alice >/dev/null
	check "lapse installs the lapsed class" \
		"$([ -f "$login_conf_d/lapsed" ] && printf yes || printf no)" yes
	check "lapse switches the login class" \
		"$(grep -c '^-L lapsed alice$' "$usermod_log")" 1
	check "lapse empties the secondary groups" \
		"$(grep -c '^-S  alice$' "$usermod_log")" 1
	check "and the account has lost the members group" \
		"$(cat "$groups_log")" alice

	: >"$usermod_log"
	# #1062: the account is now recorded but outside members, and restore must
	# accept it instead of reading its own lapse as "not a member".
	restore alice >/dev/null
	check "restore installs the member class" \
		"$([ -f "$login_conf_d/member" ] && printf yes || printf no)" yes
	check "restore switches the member class" \
		"$(grep -c '^-L member alice$' "$usermod_log")" 1
	check "restore puts the members group back" \
		"$(grep -c '^-S members alice$' "$usermod_log")" 1
	check "and the account is in the members group again" \
		"$(cat "$groups_log")" "alice members"

	self_test_end
}

if [ "${1:-}" = --self-test ]; then
	self_test
fi

case "${1:-}" in
--restore)
	[ "$#" -eq 2 ] || die "usage: ksh $0 --restore <username>"
	user=$2
	restore "$user" || exit 1
	;;
*)
	[ "$#" -eq 1 ] || die "usage: ksh $0 <username>"
	user=$1
	user_exists "$user" || die "there is no account named $user"
	lapse "$user" || exit 1
	;;
esac
