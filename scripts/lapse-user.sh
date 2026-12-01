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
#   forwarding     The key's own `restrict` option. The Match block is the only
#                  place that bans forwarding, and it stops applying the moment
#                  this script empties the group, while the key is kept for the
#                  restore. Lapse therefore rewrites both authorized_keys copies
#                  so each key line carries `restrict`, which keeps TCP, agent
#                  and X11 forwarding, PTY allocation and ~/.ssh/rc off on both
#                  member ports while the account is lapsed (#1092).
#                  provision-member.sh writes new keys that way already, so a
#                  replacement made while lapsed is restrictive too; a key added
#                  through the control plane is refused for a lapsed account.
#
# Nothing here touches the Maildir, the public roots or the vhost files: the site
# stays up and the mail stays readable. The reverse run restores the member class
# and the members group, and leaves the restricted key in place because the
# member Match block applies the same ban to an active account.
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
home_root=${HOME_ROOT:-/home}
keys_root=${AUTHORIZED_KEYS_DIR:-/etc/ssh/authorized_keys}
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

# restrict_key_file <path>: put `restrict` on every key line of one
# authorized_keys file, keeping its owner and mode. A keyless member has no
# file, which is not a failure. A symlink, a symlinked parent, or anything that
# is not a regular file is refused rather than followed: write_atomic stages its
# candidate beside the destination, so a member-controlled `$home/.ssh` symlink
# would let it rewrite another account's key as root. A line that is neither a
# bare key nor already restricted stops the lapse before the account changes:
# silently leaving a key that sshd will accept without the option is the failure
# this exists to prevent.
restrict_key_file() {
	typeset key_path=$1 key_dir key_owner key_mode
	[ -e "$key_path" ] || return 0
	case "$key_path" in
	*/*) key_dir=${key_path%/*} ;;
	*) key_dir=. ;;
	esac
	if [ -L "$key_dir" ]; then
		printf 'lapse-user: %s is a symlink; nothing was changed\n' "$key_dir" >&2
		return 1
	fi
	if [ -L "$key_path" ]; then
		printf 'lapse-user: %s is a symlink; nothing was changed\n' "$key_path" >&2
		return 1
	fi
	if [ ! -f "$key_path" ]; then
		printf 'lapse-user: %s is not a regular file; nothing was changed\n' "$key_path" >&2
		return 1
	fi
	if ! authorized_keys_restricted "$key_path" >/dev/null; then
		printf 'lapse-user: %s has a line that is not a bare key; nothing was changed\n' "$key_path" >&2
		return 1
	fi
	key_owner=$(stat -f '%Su:%Sg' "$key_path") || return 1
	key_mode=$(stat -f '%Lp' "$key_path") || return 1
	restrict_key_path=$key_path
	write_atomic "$key_path" "$key_owner" "$key_mode" restrict_key_body || return 1
	return 0
}

# write_atomic's body contract is no arguments, so the path is handed through
# this variable.
restrict_key_path=
restrict_key_body() {
	authorized_keys_restricted "$restrict_key_path"
}

# member_for_lifecycle <user>: require_member, except that a symlinked home
# .ssh is the home key's problem rather than a membership one. The class and
# group change is the enforcement that must still happen, and lapse() leaves
# that key alone. Every other failed phase refuses.
member_for_lifecycle() {
	require_member "$1" && return 0
	# shellcheck disable=SC2154 # require_member sets member_phase
	[ "$member_phase" = ssh ]
}

lapse() {
	user=$1
	if ! member_for_lifecycle "$user"; then
		# shellcheck disable=SC2154 # member_for_lifecycle leaves member_phase set
		die "$user is not a member account (missing $member_phase)"
	fi
	# Before the class and group change: a key that cannot be made safe leaves
	# the account a member, and the failure is what the sweep reports.
	if ! restrict_key_file "$keys_root/$user"; then
		die "could not restrict the managed key for $user; nothing was changed"
	fi
	# The home copy is the member's own tree and is best-effort: a symlinked
	# .ssh is never written through as root, and any other failure warns rather
	# than leaving the member active. The managed key above is what holds.
	home_ssh="$home_root/$user/.ssh"
	if [ -L "$home_ssh" ]; then
		printf 'lapse-user: %s is a symlink; the home key was left alone\n' "$home_ssh" >&2
	elif ! restrict_key_file "$home_ssh/authorized_keys"; then
		printf 'lapse-user: could not restrict the home key for %s; the class and group change still runs\n' "$user" >&2
	fi
	install_class lapsed
	set_class lapsed "$user"
	set_groups "" "$user"
	printf 'lapse-user: %s lapses: submission refused, sftp and git stop, mail and the site stay\n' "$user"
}

restore() {
	user=$1
	if ! member_for_lifecycle "$user"; then
		# shellcheck disable=SC2154 # member_for_lifecycle leaves member_phase set
		die "$user is not a member account (missing $member_phase)"
	fi
	# The key keeps its `restrict` option: the member Match applies the same
	# forwarding ban to an active account, so there is nothing to undo.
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
	home_root="$HOME_ROOT"
	keys_root="$self_test_work/etc/ssh/authorized_keys"
	mkdir -p "$HOME_ROOT/alice/Maildir" "$HOME_ROOT/alice/.ssh" \
		"$ONBOARD_STORE/accounts/alice" "$keys_root"
	: > "$ONBOARD_STORE/accounts/alice/account.json"
	# A real key, so ssh-keygen can read the restricted line back afterwards.
	ssh-keygen -q -t ed25519 -N '' -f "$self_test_work/id" >/dev/null
	key_line=$(cat "$self_test_work/id.pub")
	printf '%s\n' "$key_line" >"$HOME_ROOT/alice/.ssh/authorized_keys"
	printf '%s\n' "$key_line" >"$keys_root/alice"
	chmod 0640 "$HOME_ROOT/alice/.ssh/authorized_keys"
	chmod 0644 "$keys_root/alice"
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
	# #1092: the key is kept so restore needs nothing reissued, and `restrict`
	# is what keeps forwarding off once the group and its Match block are gone.
	check "lapse restricts the managed key" \
		"$(sed -n '1s/ .*//p' "$keys_root/alice")" restrict
	check "lapse restricts the home key" \
		"$(sed -n '1s/ .*//p' "$HOME_ROOT/alice/.ssh/authorized_keys")" restrict
	check "and keeps the key itself" \
		"$(sed -n '1s/^restrict //p' "$keys_root/alice")" "$key_line"
	check "and the managed copy's mode" "$(stat -f '%Lp' "$keys_root/alice")" 644
	check "and the home copy's mode" \
		"$(stat -f '%Lp' "$HOME_ROOT/alice/.ssh/authorized_keys")" 640
	check "ssh-keygen still reads a restricted key" \
		"$(ssh-keygen -lf "$keys_root/alice" >/dev/null 2>&1 && printf yes || printf no)" yes

	: >"$usermod_log"
	lapse alice >/dev/null
	check "a second lapse adds no second restrict" \
		"$(grep -c '^restrict restrict ' "$keys_root/alice")" 0
	check "and leaves the key file unchanged" \
		"$(cat "$keys_root/alice")" "restrict $key_line"

	# A key path that is a symlink is refused before the account changes, so a
	# lapse never follows a member-linked file as root.
	rm -f "$keys_root/alice"
	printf '%s\n' "$key_line" >"$self_test_work/key-target"
	ln -s "$self_test_work/key-target" "$keys_root/alice"
	: >"$usermod_log"
	code=0
	( lapse alice ) >"$self_test_work/symlink.out" 2>&1 || code=$?
	check "a symlinked managed key refuses the lapse" \
		"$([ "$code" -ne 0 ] && printf yes || printf no)" yes
	check "and the target is untouched" \
		"$(cat "$self_test_work/key-target")" "$key_line"
	check "and no class or group change ran" \
		"$(wc -c <"$usermod_log" | tr -d ' ')" 0
	rm -f "$keys_root/alice"

	# A symlinked home .ssh is member-controlled and must never be written
	# through as root. It is not a membership failure: the lapse still changes
	# the class and group, and the managed key is what holds.
	rm -rf "$HOME_ROOT/alice/.ssh"
	mkdir -p "$self_test_work/root-ssh"
	printf '%s\n' "$key_line" >"$self_test_work/root-ssh/authorized_keys"
	ln -s "$self_test_work/root-ssh" "$HOME_ROOT/alice/.ssh"
	printf '%s\n' "$key_line" >"$keys_root/alice"
	: >"$usermod_log"
	code=0
	( lapse alice ) >"$self_test_work/symlink-home.out" 2>&1 || code=$?
	check "a symlinked home .ssh does not refuse the lapse" "$code" 0
	check "and its target is untouched" \
		"$(cat "$self_test_work/root-ssh/authorized_keys")" "$key_line"
	check "and the symlink is left as it was" \
		"$([ -L "$HOME_ROOT/alice/.ssh" ] && printf yes || printf no)" yes
	check "and the class still changes" \
		"$(grep -c '^-L lapsed alice$' "$usermod_log")" 1
	check "and the groups are still emptied" \
		"$(grep -c '^-S  alice$' "$usermod_log")" 1
	check "and the managed key is still restricted" \
		"$(sed -n '1s/ .*//p' "$keys_root/alice")" restrict
	check "and the warning names the symlinked directory" \
		"$(grep -c "$HOME_ROOT/alice/.ssh is a symlink" "$self_test_work/symlink-home.out")" 1

	# An ordinary home key is still restricted in place by the same lapse.
	rm -f "$HOME_ROOT/alice/.ssh"
	mkdir -p "$HOME_ROOT/alice/.ssh"
	printf '%s\n' "$key_line" >"$HOME_ROOT/alice/.ssh/authorized_keys"
	chmod 0640 "$HOME_ROOT/alice/.ssh/authorized_keys"
	: >"$usermod_log"
	lapse alice >/dev/null
	check "an ordinary home key is restricted" \
		"$(sed -n '1s/ .*//p' "$HOME_ROOT/alice/.ssh/authorized_keys")" restrict
	check "and keeps its mode" \
		"$(stat -f '%Lp' "$HOME_ROOT/alice/.ssh/authorized_keys")" 640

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
	check "restore leaves the key restricted" \
		"$(sed -n '1s/ .*//p' "$HOME_ROOT/alice/.ssh/authorized_keys")" restrict

	# #1092 OpenBSD check: sshd's effective policy for an account inside the
	# Match group and one outside it, which is what lapse creates. The block
	# carries the forwarding ban; without the group there is none, so the key's
	# `restrict` is what holds. Runs wherever sshd(8) is installed; on the box
	# the same command is in the runbook.
	sshd_config="$script_dir/../openbsd/etc/sshd_config"
	if command -v sshd >/dev/null 2>&1 && [ -f "$sshd_config" ]; then
		policy_dir="$self_test_work/policy"
		mkdir -p "$policy_dir"
		ssh-keygen -q -t ed25519 -N '' -f "$policy_dir/host-key" >/dev/null
		group_now=$(command id -gn)
		sed "s/Match Group members/Match Group $group_now/g" "$sshd_config" >"$policy_dir/active"
		sed '/^Match Group members/,$d' "$sshd_config" >"$policy_dir/lapsed"
		policy() {
			typeset err out rc
			err="$policy_dir/policy.err"
			# Prefer the system host keys (root on the box). A non-root run and
			# a workstation without /etc/ssh host keys fall back to the key
			# this test generated.
			rc=0
			out=$(sshd -T -f "$1" -C "user=$(command id -un),lport=$2" 2>"$err") || rc=$?
			if [ "$rc" -ne 0 ]; then
				rc=0
				out=$(sshd -T -f "$1" -h "$policy_dir/host-key" \
					-C "user=$(command id -un),lport=$2" 2>"$err") || rc=$?
			fi
			if [ "$rc" -ne 0 ] || [ -z "$out" ]; then
				printf 'sshd -T failed for %s (rc=%s): %s\n' \
					"$1" "$rc" "$(cat "$err")" >&2
				return 1
			fi
			# OpenBSD's -T dump capitalises the keyword (DisableForwarding) while
			# the workstation build does not, so compare the name case-folded.
			printf '%s\n' "$out" | awk -v k="$3" 'tolower($1) == k { print $2 }'
		}
		check "active member port 22 keeps forwarding disabled" \
			"$(policy "$policy_dir/active" 22 disableforwarding)" yes
		check "active member port 22 denies a TTY" \
			"$(policy "$policy_dir/active" 22 permittty)" no
		check "active member port 2222 keeps forwarding disabled" \
			"$(policy "$policy_dir/active" 2222 disableforwarding)" yes
		check "active member port 2222 denies a TTY" \
			"$(policy "$policy_dir/active" 2222 permittty)" no
		check "lapsed policy allows forwarding (the key restrict closes it)" \
			"$(policy "$policy_dir/lapsed" 22 disableforwarding)" no
		check "lapsed policy allocates a TTY (the key restrict closes it)" \
			"$(policy "$policy_dir/lapsed" 2222 permittty)" yes
	else
		printf 'skip: sshd effective-policy check (sshd or %s missing)\n' "$sshd_config"
	fi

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
