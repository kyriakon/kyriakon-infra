#!/bin/ksh
# delete-user.sh — remove a member, and everything provisioning wrote for them.
#
# Usage:
#   doas ksh scripts/delete-user.sh <username>
#   doas ksh scripts/delete-user.sh --show <username>    report, change nothing
#   ksh scripts/delete-user.sh --self-test               logic only, needs no root
#
# Runs ON the box as root. It is the reverse of the two scripts that make a
# member: add-user.sh, which creates the account, its Maildir and its quota
# record, and provision-member.sh, which builds the tree, installs the upload key
# and the login class, writes the member's line in the mail virtual table, and
# hands the two daemon lanes to scripts of their own.
#
# The order is the spec's (docs/planning/specs/per-member-hosting.md, "Removing a
# member's hosting") and it is not a preference. The daemon configuration goes
# first, the indexes are regenerated and the daemons reloaded, and only then do
# the tree, the certificate material and the account go. A daemon reloaded while
# its index names a file that has already gone keeps its old configuration, and a
# daemon restarted with such an index fails outright, because no daemon in this
# stack can include a directory and an include of a missing file is fatal.
#
# Called by the deletion transition that #241 owns, from the drain, rather than
# by a person. A run with nothing left to remove prints nothing at all: a drain
# and a cron job both keep their output, and a no-op that talks is noise on a
# quiet night.
#
# Not this script's job, and named at the end of a run that did something: the
# store record, the ledger line, the keyring's published set, the backup window
# and the 90-day username hold. Those are the drain's, inside the transition.
#
# The keyring entry on this box is deliberately left where it is.
# check-keyring-drift.sh compares the box's set against the published one and
# raises a signal for a key that is published and missing here, so removing this
# side before the publish pull request lands would raise that signal at the very
# moment the key is meant to be going away. The drain pulls the published set
# through its own token and the check follows it.
#
# The capsule certificate is not touched either: one pair serves every capsule on
# the box (/etc/ssl/capsule-kyriakon.net.crt and its key), so a member's departure
# removes the vhost that named it, not the pair itself. The member's own ACME
# pair, the one issued for their name, does go.
#
# Idempotent: a second run, or a run after one that stopped partway, removes what
# is left and says so. Nothing here is undone by running it twice.

set -euo pipefail

# doas and cron both hand over a minimal PATH, and this script calls install and
# userdel, which live in /usr/sbin. Set it rather than trusting the caller, the
# same line the other box scripts carry.
PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/sbin:$PATH"
export PATH

script_dir=$(cd "$(dirname "$0")" && pwd)
# shellcheck disable=SC1091 # resolves at runtime from this script's directory
. "$script_dir/lib.sh"

# cert_paths: the same three files the relay deploy and the member pass make, so
# the removal cannot miss one under a name of its own.
# shellcheck disable=SC1091 # resolves at runtime from this script's directory
. "$script_dir/lib.sh"

usage() {
	printf 'usage: doas ksh %s <username>\n' "$0" >&2
	printf '       doas ksh %s --show <username>\n' "$0" >&2
	printf '       ksh %s --self-test\n' "$0" >&2
	exit 2
}

# --- the paths, as variables so the self-test can rebind them ---------------
#
# Every path this script removes is built from the username rather than searched
# for, which is what makes the removal complete and also what makes the two
# guards below necessary. The member's home is not among them: userdel -r takes
# it, Maildir and all.
www_root=${WWW_ROOT:-/home/www}
httpd_d=${HTTPD_D:-/etc/httpd.d}
gmid_d=${GMID_D:-/etc/gmid.d}
acme_d=${ACME_D:-/etc/acme-client.d}
authorized_keys_dir=${AUTHORIZED_KEYS_DIR:-/etc/ssh/authorized_keys}
tls_dirs
virtuals=${VIRTUALS:-/etc/mail/virtuals}
mail_from=${MAIL_FROM:-/etc/mail/mail_from}
onboard_store=${ONBOARD_STORE:-/var/db/onboard}
finger_page=${FINGER_PAGE:-/etc/kyriakon/finger.txt}

# --- the steps, as functions, so the self-test can replace them -------------
#
# The self-test redefines these four to record what would have been called. Each
# wraps exactly one external command, so what the tests exercise is this script's
# decisions rather than the tools'.
# Whether there is still an account to remove. The whole script is a no-op when
# there is not, which is what makes a second run silent, and a predicate rather
# than a bare id(1) call because the self-test has to answer it too.
account_exists() { id "$user" >/dev/null 2>&1; }
group_exists() { getent group "$user" >/dev/null 2>&1; }

remove_account() { userdel -r "$user"; }
remove_group() { groupdel "$user" 2>/dev/null; }
clear_quota() { ksh "$script_dir/quota-apply.sh" --clear "$user"; }
regen_indexes() { ksh "$script_dir/cron-apply.sh" --web; }
restart_smtpd() { rcctl restart smtpd >/dev/null; }

# regen_finger: rebuild the page fingerd serves. It is derived from the httpd
# and gmid configuration, so a member's vhosts leaving is the moment it changes.
# gen-finger-page.sh lives in the repository checkout rather than the drain's
# script directory because it reads the tracked configuration beside it. The
# candidate is staged beside the installed page and renamed, so a failed
# generation cannot leave half a page where fingerd reads it.
regen_finger() {
	repo=${KYRIAKON_REPO_DIR:-/usr/local/src/kyriakon-infra}
	tmp=$(mktemp "${finger_page}.XXXXXX") || return 1
	if ! ksh "$repo/scripts/gen-finger-page.sh" >"$tmp"; then
		rm -f "$tmp"
		return 1
	fi
	if ! chmod 0644 "$tmp" || ! mv "$tmp" "$finger_page"; then
		rm -f "$tmp"
		return 1
	fi
	return 0
}

# would <description> <path>: in --show mode, report rather than remove. Returns
# 0 when the caller should keep going (the path is there), 1 when there is
# nothing to do, so the two modes share one body.
would() {
	if [ ! -e "$2" ] && [ ! -L "$2" ]; then
		return 1
	fi
	if [ "$show" = yes ]; then
		printf 'would remove %s (%s)\n' "$2" "$1"
	fi
	return 0
}

# remove_member: the whole job, in the spec's order.
# shellcheck disable=SC2154 # cert_chain and cert_key come from cert_paths in lib.sh
remove_member() {
	# A name that passes the charset is not yet a member: root and the operator's
	# own account pass it too. The full predicate is required before the first
	# recursive removal, while an absent account still lets a partial run finish.
	if account_exists; then
		require_member "$user" || {
			printf 'refusing: %s is not a member account (missing %s)\n' \
				"$user" "$member_phase" >&2
			return 1
		}
	fi
	did=no
	reindex=no

	# 1. The daemon configuration. Three lanes, each written by a script of its
	# own: the site's vhost, the capsule's server block, and the ACME block that
	# the certificate queue adds for the member's name. Any of them may be
	# absent, since a member with no certificate yet has no ACME block and a
	# member with no site has no vhost.
	for pair in \
		"$httpd_d/$user.kyriakon.net.conf" \
		"$gmid_d/$user.kyriakon.net.conf" \
		"$acme_d/$user.kyriakon.net.conf"
	do
		if would "daemon configuration" "$pair"; then
			if [ "$show" = no ]; then
				rm -f "$pair"
				printf 'removed %s\n' "$pair"
			fi
			did=yes
			reindex=yes
		fi
	done

	# 2. The indexes, before anything they name disappears. One reload for the
	# batch, the same pass provisioning asks for at its end. Skipped when no
	# lane file went, because the pass reloads the daemons and a reload that
	# changes nothing is a service blip for no reason.
	if [ "$reindex" = yes ]; then
		if [ "$show" = yes ]; then
			printf 'would regenerate the indexes and reload httpd and gmid\n'
		else
			regen_indexes
			printf 'regenerated the indexes and reloaded httpd and gmid\n'
		fi
	fi

	# 3. The public tree: the chroot root sshd uses for sftp, and the two
	# directories under it. Root-owned at the top so sshd will chroot into it,
	# and never anything but the member's own name, which the two guards below
	# hold to.
	if would "the public tree" "$public"; then
		if [ "$show" = no ]; then
			rm -rf "$public"
			printf 'removed %s\n' "$public"
		fi
		did=yes
	fi

	# 4. The member's own certificate pair, the one issued for their name. The
	# shared capsule pair stays, and so does the certificate itself, which is
	# left to expire rather than revoked: revocation is an act with a rate limit
	# and nothing promises it.
	# All three of what the relay deploy and the member pass make: a chain and
	# key without their /etc/ssl/<name>.crt link leave a name relayd would still
	# try to open, and remove-group.sh removes the same three.
	cert_paths "$ssl_dir" "$ssl_private" "$user.kyriakon.net"
	for f in "$cert_chain" "$cert_key" "$cert_link"; do
		if would "the member's certificate material" "$f"; then
			if [ "$show" = no ]; then
				rm -f "$f"
				printf 'removed %s\n' "$f"
			fi
			did=yes
		fi
	done

	# The mail tables go before the account and its home (#885): a table write
	# that fails after `userdel -r` leaves mail routed at a mailbox that no
	# longer exists. The reload follows the writes, so smtpd has stopped routing
	# to the address before the account it named is gone. The notes about kept
	# aliases stay below, after the account, where they are only printed.
	mail_changed=no
	if [ "$show" = no ] && [ -f "$virtuals" ]; then
		drop_rc=0
		remove_own_addresses || drop_rc=$?
		if [ "$drop_rc" -gt 1 ]; then
			printf 'the address lines for %s@ were not removed from %s; fix the table, then rerun\n' \
				"$user" "$virtuals" >&2
			return 1
		fi
		if [ "$drop_rc" -eq 0 ]; then
			printf 'removed the address lines for %s@ from %s\n' "$user" "$virtuals"
			mail_changed=yes
		fi
	fi
	if [ "$show" = no ] && [ -f "$mail_from" ]; then
		drop_rc=0
		remove_own_senders || drop_rc=$?
		if [ "$drop_rc" -gt 1 ]; then
			printf 'the sender line for %s was not removed from %s; fix the table, then rerun\n' \
				"$user" "$mail_from" >&2
			return 1
		fi
		if [ "$drop_rc" -eq 0 ]; then
			printf 'removed the sender line for %s from %s\n' "$user" "$mail_from"
			mail_changed=yes
		fi
	fi
	if [ "$mail_changed" = yes ]; then
		restart_smtpd
		printf 'restarted smtpd, which reads the tables at start\n'
	fi

	# 5 and 6. The account, its home and the Maildir inside it, and the allowance
	# record that belongs to it. Both are guarded on the account still being
	# there, which is what makes a second run print nothing and call nothing:
	# userdel(8) fails on a name that is not in the password file, and a drain
	# that runs this every pass must not report a failure it caused itself.
	#
	# -r is the flag that removes the home; -p is the one that preserves the
	# account instead, which is the opposite of what this script is for. userdel
	# rewrites the password database through pwd_mkdb in the background, so for a
	# moment afterwards the account can still be resolved and the file is
	# unavailable for other updates: nothing after this step touches either.
	if account_exists; then
		did=yes
		# The managed key is outside the home, so userdel -r does not take it.
		# Left behind, the next account with this name would inherit the key.
		managed_key="$authorized_keys_dir/$user"
		if [ -e "$managed_key" ]; then
			if [ "$show" = yes ]; then
				printf 'would remove %s\n' "$managed_key"
			else
				rm -f "$managed_key"
				printf 'removed %s\n' "$managed_key"
			fi
		fi
		if [ "$show" = yes ]; then
			printf 'would clear the quota record\n'
		else
			if clear_quota; then
				printf 'cleared the quota record\n'
			else
				printf 'warning: the quota record was not cleared (quota-apply.sh --clear failed)\n' >&2
			fi
		fi
		if [ "$show" = yes ]; then
			printf 'would remove the account %s, its home and its Maildir\n' "$user"
		else
			remove_account
			printf 'removed the account %s, its home and its Maildir\n' "$user"
		fi
		# The member's own group, after the account. add-user.sh gives each account
		# a group of its name; a group left behind makes the next account with that
		# name take a numbered gid, and the provision's ownership check then
		# refuses the tree it built. Inside the account's guard, so a second run
		# is silent like the rest.
		if group_exists; then
			if [ "$show" = yes ]; then
				printf 'would remove the group %s\n' "$user"
			else
				remove_group \
					&& printf 'removed the group %s\n' "$user" \
					|| printf 'warning: the group %s was not removed (groupdel failed)\n' "$user" >&2
			fi
		fi
	fi

	# The notes on entries the removal kept. The member's own lines went before
	# the account; these say what is left and why, and are what --show prints.
	if [ -f "$virtuals" ]; then
		if [ "$show" = yes ] && [ -n "$(own_virtual_keys)" ]; then
			printf 'would remove the address lines for %s@\n' "$user"
		fi
		# An address that points at this member without being theirs is a body's
		# alias or the platform's own. Removing it silently would break someone
		# else's mail, and leaving it silently would leave a virtual entry with
		# nothing to deliver to, so it is printed and left alone.
		aliases=$(awk -v u="$user" -F: '{ t = $2; gsub(/^[ \t]+|[ \t]+$/, "", t); if (t == u && $1 !~ ("^" u "@")) print $1 }' "$virtuals" | tr '\n' ' ')
		if [ -n "$aliases" ]; then
			printf 'note: %s point at %s and were left alone; they now deliver nowhere\n' "$aliases" "$user" >&2
			printf '  Re-point or remove them in %s and restart smtpd.\n' "$virtuals" >&2
		fi
		# A line on another domain that carries the member's localpart but
		# delivers elsewhere is someone else's address; it was kept, and the
		# operator should see why the name survives.
		shared=$(awk -v u="$user" -F: '
			{ t = $2; gsub(/^[ \t]+|[ \t]+$/, "", t) }
			substr($1, 1, length(u) + 1) == u "@" && t != u { print $1 }
		' "$virtuals" | tr '\n' ' ')
		if [ -n "$shared" ]; then
			printf 'note: %s carry %s@ but deliver elsewhere and were left alone\n' "$shared" "$user" >&2
		fi
		# shortcut: only `key: value` lines are matched, which is what every
		# writer emits; a hand-edited table can use the space form table(5)
		# allows, and that line would still deliver into the deleted account.
		# A restore or hand edit that brings one back must be checked by hand.
		unparsed=$(awk -v u="$user" '
			{ line = $0; sub(/^[ \t]+/, "", line)
			  if (line ~ ("^" u "@[^:]+[ \t]+" u "$")) print line }
		' "$virtuals" | tr '\n' ' ')
		if [ -n "$unparsed" ]; then
			printf 'note: these deliver to %s but are not in key: value form, so they were not removed:\n  %s\n' \
				"$user" "$unparsed" >&2
		fi
	fi
	if [ "$show" = yes ] && [ -f "$mail_from" ]; then
		if awk -v u="$user" -F: '$1 == u' "$mail_from" | grep -q .; then
			printf 'would remove the sender line for %s\n' "$user"
		fi
	fi

	# The control plane's record of the account, last. The note below says the
	# rest of the store is the drain's and it is right: those are records of money,
	# publication and retention. This one is not, because the drain reads it to
	# decide whether a name is taken, so leaving it behind makes the next approval
	# refuse the name as an account that still exists.
	if [ -d "$onboard_store/accounts/$user" ]; then
		if [ "$show" = yes ]; then
			printf 'would remove the store record %s/accounts/%s\n' "$onboard_store" "$user"
		else
			rm -rf "$onboard_store/accounts/$user"
			printf 'removed the store record %s/accounts/%s\n' "$onboard_store" "$user"
			did=yes
		fi
	fi

	# 8. The finger page, which is derived from the daemon configuration. It runs
	# last, after the vhost files have gone and the indexes have been rewritten,
	# so it describes the box as it now stands.
	if [ "$did" = yes ] && [ "$show" = no ]; then
		if ! regen_finger; then
			printf 'the finger page could not be regenerated; rerun scripts/deploy-mail.sh after fixing the checkout\n' >&2
			return 1
		fi
		printf 'regenerated the finger page\n'
	fi

	# The last line, and the reason a run that did something is not silent.
	if [ "$did" = yes ] && [ "$show" = no ]; then
		printf 'not this script'"'"'s: the ledger line, the keyring'"'"'s published set, the\n'
		printf '  backup window and the 90-day username hold. All the drain'"'"'s.\n'
	fi
	return 0
}

# own_virtual_keys: the virtual-table keys this member owns, one per line: the
# key starts with the member's localpart and delivers to the member.
own_virtual_keys() {
	awk -v u="$user" -F: '
		{ t = $2; gsub(/^[ \t]+|[ \t]+$/, "", t) }
		substr($1, 1, length(u) + 1) == u "@" && t == u { print $1 }
	' "$virtuals"
}

# remove_own_addresses: drop this member's own lines from the virtual table.
# Returns 0 when the file changed, 1 when it did not, and 2 when the write
# failed; the caller must keep 2 apart from 1.
#
# A body's own-domain address can share the member's localpart: deleting
# `alice` must not drop `alice@parish.example: parish-secretary`, which is a
# group mailbox on the body's domain. A line goes only when it names this member
# on both sides, the same rule the caller's alias note applies in reverse.
remove_own_addresses() {
	typeset key status=1 rc
	keys=$(own_virtual_keys) || return 2
	# Each drop is a separate write under the kernel lock, and the table atomically
	# replaced; a failure part-way leaves the earlier keys gone, which a rerun
	# finishes.
	# shellcheck disable=SC2086 # one address per word; an address carries no whitespace
	for key in $keys; do
		rc=0
		mail_table drop "$virtuals" exact "$key" >/dev/null || rc=$?
		case $rc in
		2) return 2 ;;
		0) status=0 ;;
		esac
	done
	return "$status"
}

# remove_own_senders: drop this account's line from the sender mapping. The key
# is the account name compared literally, so no other account's list is touched;
# an address that delivered into this account was in its list, so it goes with
# the line, as its virtuals line does, and the note above names it.
# Returns 0 when the file changed, 1 when it did not, and 2 when the write failed.
remove_own_senders() {
	mail_table drop "$mail_from" exact "$user"
}

# --- the self-test ----------------------------------------------------------
#
# Rebind the paths to a throwaway tree and replace the four steps that need root,
# so the logic runs anywhere: no root, no account, no daemon, nothing outside
# TMPDIR. What it checks is this script's own decisions, not the tools'.
self_test() {
	self_test_begin
	# shellcheck disable=SC2154 # set by self_test_begin in lib.sh
	tree=$self_test_work

	case_dir="$tree/calls"
	mkdir -p "$case_dir"
	WWW_ROOT="$tree/home/www"
	HTTPD_D="$tree/etc/httpd.d"; GMID_D="$tree/etc/gmid.d"; ACME_D="$tree/etc/acme-client.d"
	SSL_DIR="$tree/etc/ssl"; SSL_PRIVATE="$tree/etc/ssl/private"
	VIRTUALS="$tree/etc/mail/virtuals"
	MAIL_FROM="$tree/etc/mail/mail_from"
	ONBOARD_STORE="$tree/store"
	HOME_ROOT="$tree/home"
	AUTHORIZED_KEYS_DIR="$tree/etc/ssh/authorized_keys"
	www_root="$WWW_ROOT"; httpd_d="$HTTPD_D"
	gmid_d="$GMID_D"; acme_d="$ACME_D"; ssl_dir="$SSL_DIR"
	ssl_private="$SSL_PRIVATE"; virtuals="$VIRTUALS"
	mail_from="$MAIL_FROM"
	onboard_store="$ONBOARD_STORE"
	authorized_keys_dir="$AUTHORIZED_KEYS_DIR"

	mkdir -p "$httpd_d" "$gmid_d" "$acme_d" "$ssl_private" "$www_root" \
		"$(dirname "$virtuals")" "$authorized_keys_dir"

	KYRIAKON_DRAIN=$(self_test_mail_table "$tree")
	export KYRIAKON_DRAIN

	# The predicate and the steps, recorded rather than run.
	# require_member reads uid and home; the fixture accounts answer from the
	# throwaway tree, and root is uid 0 so it must be refused. Alice is a lapsed
	# member: her groups are empty because lapse-user.sh took the members group
	# away, and the deletion must still recognise her (#1062).
	id() {
		case "$1:$2" in
		-u:alice) printf '1001\n' ;;
		-u:root) printf '0\n' ;;
		-u:*) return 1 ;;
		-Gn:alice) printf 'alice\n' ;;
		-un:* | -gn:*) printf 'self-test\n' ;;
		*) command id "$@" ;;
		esac
	}
	# shellcheck disable=SC2329 # redefined in the self-test's fixture
	account_exists() { return 0; }
	group_exists() { return 0; }
	remove_account() { printf 'userdel -r %s\n' "$user" >>"$case_dir/calls"; }
	remove_group() { printf 'groupdel %s\n' "$user" >>"$case_dir/calls"; }
	clear_quota() { printf 'quota-apply --clear %s\n' "$user" >>"$case_dir/calls"; }
	regen_indexes() { printf 'cron-apply --web\n' >>"$case_dir/calls"; }
	restart_smtpd() { printf 'rcctl restart smtpd\n' >>"$case_dir/calls"; }
	regen_finger() { printf 'gen-finger-page\n' >>"$case_dir/calls"; }

	# remove_member is called directly, so the root check, the charset check and
	# the two guards on the public tree are not in the way: they are the caller's
	# business and the real entry point still runs them.
	: >"$case_dir/calls"
	user=alice
	show=no
	public="$www_root/$user.kyriakon.net"
	mkdir -p "$public/www" "$onboard_store/accounts/$user"
	mkdir -p "$HOME_ROOT/$user/Maildir" "$HOME_ROOT/$user/.ssh"
	: > "$onboard_store/accounts/$user/account.json"
	: >"$httpd_d/$user.kyriakon.net.conf"
	: >"$gmid_d/$user.kyriakon.net.conf"
	: >"$acme_d/$user.kyriakon.net.conf"
	: >"$ssl_dir/$user.kyriakon.net.fullchain.pem"
	: >"$ssl_private/$user.kyriakon.net.key"
	ln -s "$user.kyriakon.net.fullchain.pem" "$ssl_dir/$user.kyriakon.net.crt"
	printf 'ssh-ed25519 AAAAexample alice@example\n' >"$authorized_keys_dir/$user"
	{
		printf 'alice@kyriakon.net: alice\n'
		printf 'secretary@parish.example: alice\n'
		printf 'alice@parish.example: parish-secretary\n'
		printf 'alice@other.example: alice\n'
		printf 'oliver@kyriakon.net: oliver\n'
	} >"$virtuals"
	# The sender mapping as deploy-mail.sh and provisioning leave it: the
	# member's own line, with the address that delivers into them on it, and
	# another account's line.
	{
		printf 'alice: alice@kyriakon.net,secretary@parish.example\n'
		printf 'oliver: oliver@kyriakon.net\n'
	} >"$mail_from"

	# root passes the charset but is not a member: uid 0 is refused before any
	# recursive removal (#884).
	account_exists() { return 0; }
	user=root
	code=0
	remove_member >"$tree/root.out" 2>"$tree/root.err" || code=$?
	check "root is refused" "$([ "$code" -ne 0 ] && printf yes || printf no)" yes
	check "and the refusal names the phase" \
		"$(grep -c 'not a member account (missing account)' "$tree/root.err")" 1
	user=alice

	# A table write that fails aborts before the account or its home is touched:
	# the account is what a retry can still find, and a deleted one with a live
	# virtuals line bounces at RCPT time (#885).
	: >"$case_dir/calls"
	: >"$virtuals.fail"
	code=0
	remove_member >"$tree/fail.out" 2>"$tree/fail.err" || code=$?
	check "a table failure aborts the removal" \
		"$([ "$code" -ne 0 ] && printf yes || printf no)" yes
	check "and no account removal ran" "$(grep -c 'userdel' "$case_dir/calls" || true)" 0
	check "and the home is untouched" \
		"$([ -d "$HOME_ROOT/$user" ] && printf present || printf gone)" present
	check "and the address still points at it" \
		"$(awk '/^alice@kyriakon.net/' "$virtuals" | wc -l | tr -d ' ')" 1
	rm -f "$virtuals.fail"

	# The sender table's failure aborts before the account in the same way; the
	# virtuals lines may already be gone, which a rerun finishes.
	: >"$mail_from.fail"
	code=0
	remove_member >"$tree/fail-sender.out" 2>"$tree/fail-sender.err" || code=$?
	check "a sender-table failure aborts the removal" \
		"$([ "$code" -ne 0 ] && printf yes || printf no)" yes
	check "and no account removal ran for it" \
		"$(grep -c 'userdel' "$case_dir/calls" || true)" 0
	check "and the home is untouched" \
		"$([ -d "$HOME_ROOT/$user" ] && printf present || printf gone)" present
	rm -f "$mail_from.fail"

	remove_member >"$tree/first.out" 2>"$tree/first.err"
	check "the vhost went" "$([ -e "$httpd_d/$user.kyriakon.net.conf" ] && echo present || echo gone)" gone
	check "the capsule block went" "$([ -e "$gmid_d/$user.kyriakon.net.conf" ] && echo present || echo gone)" gone
	check "the acme block went" "$([ -e "$acme_d/$user.kyriakon.net.conf" ] && echo present || echo gone)" gone
	check "the tree went" "$([ -d "$public" ] && echo present || echo gone)" gone
	check "the member's certificate went" "$([ -e "$ssl_dir/$user.kyriakon.net.fullchain.pem" ] && echo present || echo gone)" gone
	check "the member's key went" "$([ -e "$ssl_private/$user.kyriakon.net.key" ] && echo present || echo gone)" gone
	check "the relayd link went with them" \
		"$([ -L "$ssl_dir/$user.kyriakon.net.crt" ] && echo present || echo gone)" gone
	check "the managed key went with them" \
		"$([ -e "$authorized_keys_dir/$user" ] && echo present || echo gone)" gone
	check "the member's own address went" "$(awk '/^alice@kyriakon.net/' "$virtuals" | wc -l | tr -d ' ')" 0
	check "and a second own line went with it" \
		"$(awk '/^alice@other.example/' "$virtuals" | wc -l | tr -d ' ')" 0
	check "a body's same-localpart address stayed" \
		"$(awk '/^alice@parish.example: parish-secretary$/' "$virtuals" | wc -l | tr -d ' ')" 1
	check "and the note names the kept body address" "$(grep -c 'alice@parish.example' "$tree/first.err")" 1
	check "someone else's address stayed" "$(awk '/^oliver@/' "$virtuals" | wc -l | tr -d ' ')" 1
	check "the alias into them stayed" "$(awk '/^secretary@/' "$virtuals" | wc -l | tr -d ' ')" 1
	check "and the note names it" "$(grep -c 'secretary@parish.example' "$tree/first.err")" 1
	check "the member's own sender line went" \
		"$(awk -F: '$1 == "alice"' "$mail_from" | wc -l | tr -d ' ')" 0
	check "and another account's stayed" \
		"$(awk -F: '$1 == "oliver"' "$mail_from" | wc -l | tr -d ' ')" 1
	check "and the address that delivered into them went with its line" \
		"$(grep -c 'secretary@parish.example' "$mail_from" || true)" 0
	check "the order starts with the indexes" "$(awk 'NR == 1' "$case_dir/calls")" 'cron-apply --web'
	check "the tables are reloaded before the account goes" \
		"$(awk 'NR == 2' "$case_dir/calls")" 'rcctl restart smtpd'
	check "and the account goes after them" "$(awk 'NR == 4' "$case_dir/calls")" 'userdel -r alice'
	check "smtpd restarted once, after both mail tables" \
		"$(grep -c 'rcctl restart smtpd' "$case_dir/calls")" 1
	check "the member's group goes after the account" "$(awk 'NR == 5' "$case_dir/calls")" 'groupdel alice'
	check "the finger page is regenerated last" \
		"$(tail -1 "$case_dir/calls")" 'gen-finger-page'
	# The store's record goes too: the drain reads it to decide whether a name is
	# taken, and an account deleted without it makes the next approval refuse the
	# name as one that exists.
	check "the store record goes with the account" \
		"$([ -d "$onboard_store/accounts/alice" ] && printf no || printf yes)" yes
	check "and the note no longer lists it" \
		"$(grep -c "not this script's: the ledger line" "$tree/first.out" || true)" 1

	# A second run against the same tree must do nothing and say nothing.
	account_exists() { return 1; }
	group_exists() { return 1; }
	: >"$case_dir/calls"
	remove_member >"$tree/second.out" 2>"$tree/second.err"
	check "a second run is silent on stdout" "$(wc -c <"$tree/second.out" | tr -d ' ')" 0
	check "a second run calls no tools" "$(wc -c <"$case_dir/calls" | tr -d ' ')" 0

	# --show removes nothing and reports what it would.
	account_exists() { return 0; }
	: >"$case_dir/calls"
	mkdir -p "$public" "$onboard_store/accounts/$user"
	: > "$onboard_store/accounts/$user/account.json"
	: >"$httpd_d/$user.kyriakon.net.conf"
	show=yes
	remove_member >"$tree/third.out" 2>&1
	check "--show leaves the vhost" "$([ -e "$httpd_d/$user.kyriakon.net.conf" ] && echo present || echo gone)" present
	check "--show leaves the tree" "$([ -d "$public" ] && echo present || echo gone)" present
	check "--show names each path it would remove" "$(grep -c '^would remove /' "$tree/third.out")" 2
	check "and names the account" "$(grep -c 'would remove the account alice' "$tree/third.out")" 1
	check "--show calls no tools" "$(wc -c <"$case_dir/calls" | tr -d ' ')" 0

	# A failed regeneration fails the run and does not print the success line:
	# otherwise the deletion would report a finger page it did not write.
	account_exists() { return 0; }
	mkdir -p "$onboard_store/accounts/$user"
	: > "$onboard_store/accounts/$user/account.json"
	regen_finger() { printf 'gen-finger-page\n' >>"$case_dir/calls"; return 1; }
	show=no
	: >"$case_dir/calls"
	set +e
	remove_member >"$tree/fourth.out" 2>"$tree/fourth.err"
	code=$?
	set -e
	check "a failed finger regeneration fails the run" \
		"$([ "$code" -ne 0 ] && printf yes || printf no)" yes
	check "and does not claim it regenerated" \
		"$(grep -c 'regenerated the finger page' "$tree/fourth.out")" 0
	check "and names the repair" \
		"$(grep -c 'could not be regenerated' "$tree/fourth.err")" 1

	self_test_end
}

# --- the entry --------------------------------------------------------------

self_test_mode=no
case "${1:-}" in
--self-test) self_test_mode=yes ;;
--show) show=yes; shift ;;
-h | --help) usage ;;
*) show=no ;;
esac

if [ "$self_test_mode" = yes ]; then
	self_test
fi

if [ "$#" -ne 1 ]; then
	usage
fi
user="$1"

# The shared charset rule: the name is a filesystem path component, a subdomain
# label and part of three configuration file names. Here it is also the thing
# standing between this script and an rm -rf somewhere else, which is why the two
# guards below repeat the work rather than trusting it.
if ! valid_localpart "$user"; then
	printf 'invalid username: %s (lowercase [a-z0-9-], starts and ends alphanumeric, 1-31 chars)\n' "$user" >&2
	exit 1
fi

if [ "$(id -u)" -ne 0 ]; then
	printf 'must run as root: doas ksh %s %s\n' "$0" "$user" >&2
	exit 1
fi

# The guards. The public tree is the only recursive removal here, so it is
# checked twice: it must be exactly this shape, and it must not be a symlink,
# because rm -rf on a symlink to a directory removes what it points at on some
# systems and the platform's own trees are never symlinks.
public="$www_root/$user.kyriakon.net"
case "$public" in
"$www_root"/*.kyriakon.net) ;;
*)
	printf 'refusing: %s is not the shape this script removes\n' "$public" >&2
	exit 1
	;;
esac
if [ -L "$public" ]; then
	printf 'refusing: %s is a symlink, not the member tree\n' "$public" >&2
	exit 1
fi

remove_member
