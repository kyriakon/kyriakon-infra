#!/bin/ksh
# seed-keyring.sh — deliver and publish from restored authority without Git.
#
# Runs ON the box as root, by hand, on an isolated install or a rebuild before
# the #1213 cutover. It is the no-Git half of scripts/deploy-mail.sh's keyring
# step: deploy-mail.sh keeps seeding /etc/kyriakon/keys from the tracked keys/
# directory, and this script refuses to invent a key from Git, an old snapshot,
# another account or a WKD answer. A rebuild's keys come from the encrypted
# snapshot; a clean install starts with none and gains them as mailboxes are
# approved.
#
# What it does, one action per run:
#
#   (no argument)        verify the restored authority and the WKD structure
#   --empty              create the empty delivery keyring, only when the store
#                        is genuinely empty; a missing store is not empty
#   --record FILE        verify, then write the keyring's private inventory
#   --compare FILE       verify, then compare it with a recovery record (the
#                        operator's off-box last-good.json from
#                        scripts/collect-key-inventory.sh)
#   --invalidate-wkd     verify, then remove every pre-restore WKD generation
#                        and clear the stale published_generation claim. Run it
#                        before the drain starts; the drain's next pass rebuilds
#                        from the verified state.
#
# Verification prints one line per fact, naming the account and never key bytes
# or a raw submission:
#
#   * the keyring is 0755 root; each key is 0644 root, regular and exactly one
#     public key;
#   * every applied, provisioned mailbox has the fingerprint its account record
#     names, and no key exists without an account record;
#   * group records name restored accounts that agree about membership;
#   * an accepted wkd-refresh.json still names the delivery key and instance,
#     matches its digest, carries the same encryption subkeys, and every address
#     in it still routes to that mailbox and appears in its User IDs;
#   * a WKD domain with an enable marker has a 0755 root, 0644 active pointer,
#     0755 generation and 0644 entries.
#
# A non-zero exit means do not start the affected services and do not declare
# the mailbox restored. The runbook's "Restore from backup" section says how to
# reconcile a missing key, a stale key, and a removed or changed address. Leave
# an unreconciled mailbox or route disabled; this script never substitutes.
#
# Env (defaults are the box's own; a fixture overrides them):
#   STORE_ROOT                 account records (default /var/db/onboard)
#   KEYRING_DIR                delivery keyring (default /etc/kyriakon/keys)
#   KYRIAKON_VIRTUALS          exact address table (default /etc/mail/virtuals)
#   KYRIAKON_PASSWD            account database (default /etc/passwd)
#   KYRIAKON_PUBLIC_ROOT       public trees (default /home/www)
#   RECOVERY_OWNER             ownership a live restore must carry (default
#                              root; empty skips it for fixtures)
#   RESTORE_RECOVERY_RECORD    optional recovery record for --verify to compare
#   RESTORE_SNAPSHOT_ID        logged when the caller knows it
#
# Usage:
#   doas ksh seed-keyring.sh [--empty|--record FILE|--compare FILE|--invalidate-wkd]
#   ksh seed-keyring.sh --self-test
#
# Exit: 0 verified (and the action, if one was asked for, completed);
#       1 unreconciled, or a recovery-record difference; 2 the arguments or the
#       environment are not usable, or the action could not run.

set -euo pipefail
umask 077

script_dir=$(cd "$(dirname "$0")" && pwd)
if [ ! -f "$script_dir/lib.sh" ]; then
	printf '%s: lib.sh is not in %s. Install the two files together, as lib.sh describes.\n' \
		"$0" "$script_dir" >&2
	exit 2
fi
# shellcheck disable=SC1091 # lib.sh resolves at runtime from this script's dir
. "$script_dir/lib.sh"

store_root="${STORE_ROOT:-$KYRIAKON_STORE_ROOT}"
keyring_dir="${KEYRING_DIR:-$KYRIAKON_KEYRING_DIR}"
virtuals="${KYRIAKON_VIRTUALS:-/etc/mail/virtuals}"
passwd="${KYRIAKON_PASSWD:-/etc/passwd}"
public_root="${KYRIAKON_PUBLIC_ROOT:-/home/www}"
owner="${RECOVERY_OWNER-root}"

usage() {
	cat <<'EOF'
usage: seed-keyring.sh [--verify | --empty | --record FILE | --compare FILE |
                        --invalidate-wkd | --self-test]

  (no argument)      verify restored delivery keys, refresh state and WKD shape
  --empty            create the empty delivery keyring on a genuinely empty store
  --record FILE      verify, then write the keyring's private inventory
  --compare FILE     verify, then compare with a recovery-record inventory
  --invalidate-wkd   verify, then remove pre-restore WKD generations
  --self-test        run fixtures under TMPDIR (needs gpg and jq)

The header documents the checks and the exit codes; docs/runbook.md documents
the operator procedure and the reconciliation of an unreconciled mailbox.
EOF
}

die() {
	printf '%s: %s\n' "$0" "$1" >&2
	exit 2
}

need_root() {
	[ "$(id -u)" -eq 0 ] ||
		die "$1 writes the box's authority and must run as root"
}

revision() {
	if [ -n "${KYRIAKON_REVISION:-}" ]; then
		printf '%s\n' "$KYRIAKON_REVISION"
	elif command -v git >/dev/null 2>&1 &&
		git -C "$script_dir/.." rev-parse --short HEAD >/dev/null 2>&1; then
		git -C "$script_dir/.." rev-parse --short HEAD
	else
		printf 'unknown\n'
	fi
}

log_context() {
	printf 'seed-keyring: revision %s snapshot %s\n' \
		"$(revision)" "${RESTORE_SNAPSHOT_ID:-unpinned}"
}

# verify_authority: the one verifier both the CLI and the self-test call. It
# prints the findings and returns their status; the WKD structure is checked
# only when a tree exists, because the release switch may be off.
verify_authority() {
	typeset rc=0
	recovery_verify "$store_root" "$keyring_dir" "$virtuals" "$passwd" "$owner" || rc=1
	if [ -d "$public_root/wkd" ]; then
		recovery_wkd_verify "$public_root" "$owner" || rc=1
	fi
	if [ "$rc" -eq 0 ]; then
		printf 'delivery authority verified: %s keyring file(s), %s account record(s), %s group record(s)\n' \
			"$(recovery_inventory "$keyring_dir" | grep -c . || true)" \
			"$(find "$store_root/accounts" -mindepth 2 -maxdepth 2 -name account.json 2>/dev/null | grep -c . || true)" \
			"$(find "$store_root/groups" -mindepth 2 -maxdepth 2 -name group.json 2>/dev/null | grep -c . || true)"
	fi
	return "$rc"
}

# seed_keyring_empty: create the empty keyring only for a store that exists and
# has no account record. "Empty" is a fact about the store, never about a
# missing directory, so a restore that lost /var/db/onboard cannot pass as a
# fresh install and leave delivery with no keys by accident.
seed_keyring_empty() {
	typeset accounts="$store_root/accounts" count
	if [ ! -d "$accounts" ]; then
		printf '%s: no account state at %s; a missing directory is not an empty installation\n' \
			"$0" "$accounts" >&2
		return 1
	fi
	count=$(find "$accounts" -mindepth 2 -maxdepth 2 -name account.json 2>/dev/null | grep -c . || true)
	if [ "$count" -ne 0 ]; then
		printf '%s: %s holds %s account record(s); this is not an empty installation\n' \
			"$0" "$accounts" "$count" >&2
		return 1
	fi
	if [ -e "$keyring_dir" ] && [ ! -d "$keyring_dir" ]; then
		printf '%s: %s exists and is not a directory\n' "$0" "$keyring_dir" >&2
		return 1
	fi
	if [ -d "$keyring_dir" ] &&
		find "$keyring_dir" -mindepth 1 -maxdepth 1 -print -quit | grep -q .; then
		printf '%s: %s is not empty, but no account record names its keys\n' \
			"$0" "$keyring_dir" >&2
		return 1
	fi
	install -d -m 0755 "$keyring_dir" || return 1
	chmod 0755 "$keyring_dir" || return 1
	if [ -n "$owner" ] && [ "$owner" = root ]; then
		chown root "$keyring_dir" 2>/dev/null || true
	fi
	printf 'created the empty delivery keyring at %s (0755)\n' "$keyring_dir"
	return 0
}

write_record() {
	typeset destination="$1" dir candidate
	dir=${destination%/*}
	[ "$dir" = "$destination" ] && dir=.
	[ -d "$dir" ] || die "the record directory does not exist: $dir"
	candidate="$destination.tmp.$$"
	recovery_record "$keyring_dir" >"$candidate" || {
		rm -f "$candidate"
		die "cannot write the recovery record"
	}
	chmod 0600 "$candidate" || {
		rm -f "$candidate"
		die "cannot set the recovery record's mode"
	}
	mv "$candidate" "$destination" || {
		rm -f "$candidate"
		die "cannot install the recovery record at $destination"
	}
	printf 'wrote the recovery record to %s (0600)\n' "$destination"
}

invalidate_wkd() {
	[ -d "$public_root/wkd" ] || {
		printf 'WKD: no tree under %s, so there is no pre-restore generation to invalidate\n' \
			"$public_root/wkd"
		return 0
	}
	recovery_wkd_invalidate "$public_root" "$store_root" || {
		printf '%s: could not invalidate every pre-restore WKD generation\n' "$0" >&2
		return 1
	}
	printf 'WKD invalidated; the drain rebuilds every enabled domain from the verified authority on its next pass\n'
	return 0
}

# --- self-test --------------------------------------------------------------
#
# Throwaway store, keyring, virtuals, WKD tree and GNUPGHOME under TMPDIR. No
# root, no box and no mail; gpg and jq are the only external tools.

self_test() {
	self_test_begin
	# shellcheck disable=SC2154 # set by self_test_begin
	work=$self_test_work
	gnupg=$(mktemp -d /tmp/kyriakon-seed-gnupg.XXXXXX) ||
		{ printf 'self-test: cannot make a GNUPGHOME\n' >&2; exit 1; }
	export GNUPGHOME="$gnupg"
	export KYRIAKON_ENV=/dev/null
	unset ALERT_EMAIL

	make_key() {
		typeset uid="$1" out="$2" fpr
		gpg --batch --pinentry-mode loopback --passphrase '' \
			--quick-generate-key "$uid" ed25519 cert 0 >/dev/null 2>&1 ||
			{ printf 'self-test: cannot generate %s\n' "$uid" >&2; exit 1; }
		fpr=$(gpg --batch --with-colons --list-keys "$uid" 2>/dev/null |
			awk -F: '$1 == "fpr" { print $10; exit }')
		gpg --batch --pinentry-mode loopback --passphrase '' \
			--quick-add-key "$fpr" cv25519 encr 0 >/dev/null 2>&1
		gpg --batch --armor --export "$fpr" >"$out" 2>/dev/null
		printf '%s\n' "$fpr"
	}

	fixture() {
		typeset name="$1"
		store_root="$work/$name/store"
		keyring_dir="$work/$name/keys"
		virtuals="$work/$name/virtuals"
		passwd="$work/$name/passwd"
		public_root="$work/$name/www"
		owner=''
		mkdir -p "$store_root/accounts" "$keyring_dir" "$public_root"
		: >"$virtuals"
		printf 'alice:*:1000:1000:Alice:/home/alice:/sbin/nologin\nbob:*:1001:1001:Bob:/home/bob:/sbin/nologin\n' \
			>"$passwd"
		chmod 0755 "$keyring_dir"
	}

	write_account() {
		typeset name="$1" fpr="${2:-}" group="${3:-}" state="${4:-active}"
		mkdir -p "$store_root/accounts/$name"
		jq -n --arg name "$name" --arg fpr "$fpr" --arg group "$group" \
			--arg state "$state" --arg created "2026-01-01T00:00:00Z" '
			{version: 1, username: $name, state: $state, decision: "approve",
			 decided_at: $created, rail: "no_charge", no_charge: true,
			 created_at: $created}
			+ (if $fpr == "" then {} else {mail_key: $fpr} end)
			+ (if $group == "" then {} else {group: $group} end)
		' >"$store_root/accounts/$name/account.json"
		chmod 0640 "$store_root/accounts/$name/account.json"
	}

	write_refresh() {
		typeset name="$1" primary="$2" export="$3" instance="$4" address="$5"
		jq -n --arg primary "$primary" --arg instance "$instance" \
			--arg digest "$(recovery_sha256 "$export")" \
			--rawfile body "$export" --arg address "$address" '
			{version: 1, request: "01ARZ3NDEKTSV4RRFFQ69G5FAV",
			 primary: $primary, instance: $instance,
			 addresses: [$address], digest: $digest, export: $body,
			 accepted_at: "2026-01-02T00:00:00Z"}
		' >"$store_root/accounts/$name/wkd-refresh.json"
		chmod 0600 "$store_root/accounts/$name/wkd-refresh.json"
	}

	run_verify() {
		set +e
		out=$(verify_authority 2>&1)
		code=$?
		set -e
	}

	# A clean install: the store exists and has no mailbox. Missing state is
	# refused instead of passing as empty.
	fixture clean
	code=0
	seed_keyring_empty >"$work/clean.out" 2>&1 || code=$?
	check "a genuinely empty store creates the keyring" "$code" 0
	check "and the keyring is mode 0755" \
		"$(stat -f '%Lp' "$keyring_dir" 2>/dev/null)" 755
	code=0
	seed_keyring_empty >/dev/null 2>&1 || code=$?
	check "and a second run is idempotent" "$code" 0
	run_verify
	check "a clean install with zero mailboxes verifies" "$code" 0

	fixture missing-store
	rmdir "$store_root/accounts"
	rmdir "$keyring_dir"
	code=0
	seed_keyring_empty >/dev/null 2>&1 || code=$?
	check "a missing store is not an empty installation" "$code" 1
	check "and no keyring is invented" \
		"$([ -e "$keyring_dir" ] && printf present || printf absent)" absent

	fixture has-account
	write_account alice
	code=0
	seed_keyring_empty >/dev/null 2>&1 || code=$?
	check "a store with an account is not empty" "$code" 1

	fixture matching
	alice=$(make_key 'alice@kyriakon.net' "$work/alice.asc")
	write_account alice "$alice"
	cp "$work/alice.asc" "$keyring_dir/alice.asc"
	chmod 0644 "$keyring_dir/alice.asc"
	printf 'alice@kyriakon.net: alice\n' >"$virtuals"
	run_verify
	check "a restored matching key verifies" "$code" 0
	# The restored key is the one inbound mail would be encrypted to. Import
	# only the keyring file into a scratch home, encrypt there, and decrypt with
	# the fixture's private key: the same path delivery and a client take.
	enc_home=$(mktemp -d /tmp/kyriakon-seed-enc.XXXXXX) || exit 1
	GNUPGHOME="$enc_home" gpg --batch --import "$keyring_dir/alice.asc" >/dev/null 2>&1
	printf 'fixture inbound mail\n' >"$work/plain"
	GNUPGHOME="$enc_home" gpg --batch --trust-model always \
		--recipient "$alice" --output "$work/cipher" --encrypt "$work/plain" \
		>/dev/null 2>&1
	gpg --batch --output "$work/roundtrip" --decrypt "$work/cipher" >/dev/null 2>&1
	rm -rf "$enc_home"
	check "and fixture mail encrypts to it and decrypts with the private key" \
		"$(cat "$work/roundtrip" 2>/dev/null)" "fixture inbound mail"

	rm "$keyring_dir/alice.asc"
	run_verify
	check "a missing restored key fails" "$code" 1
	check "and the missing key is named" \
		"$(printf '%s' "$out" | grep -c 'alice: the applied key')" 1

	fixture mismatch
	make_key 'bob@kyriakon.net' "$work/bob.asc" >/dev/null
	write_account alice "$alice"
	cp "$work/bob.asc" "$keyring_dir/alice.asc"
	chmod 0644 "$keyring_dir/alice.asc"
	printf 'alice@kyriakon.net: alice\n' >"$virtuals"
	run_verify
	check "a mismatched restored key fails" "$code" 1
	check "and says delivery would use an unapproved key" \
		"$(printf '%s' "$out" | grep -c 'key nobody approved')" 1

	# A same-fingerprint refresh that still qualifies: the export carries the
	# alias identity and the same encryption material, and the route is restored.
	fixture refresh
	make_key 'alice-refresh@kyriakon.net' "$work/alice-refresh.asc" >/dev/null
	alice_fpr=$(recovery_fingerprint "$work/alice-refresh.asc")
	gpg --batch --pinentry-mode loopback --passphrase '' \
		--quick-add-uid "$alice_fpr" 'Alias <alias@kyriakon.net>' >/dev/null 2>&1
	gpg --batch --armor --export "$alice_fpr" >"$work/alice-refresh.asc" 2>/dev/null
	write_account alice "$alice_fpr"
	cp "$work/alice-refresh.asc" "$keyring_dir/alice.asc"
	chmod 0644 "$keyring_dir/alice.asc"
	printf 'alice@kyriakon.net: alice\nalias@kyriakon.net: alice\n' >"$virtuals"
	write_refresh alice "$alice_fpr" "$work/alice-refresh.asc" \
		"2026-01-01T00:00:00Z" 'alias@kyriakon.net'
	# The page's published claim is what a restore must invalidate, not trust.
	jq '.wkd_refresh = {request: "01ARZ3NDEKTSV4RRFFQ69G5FAV",
		addresses: ["alias@kyriakon.net"], accepted_at: "2026-01-02T00:00:00Z",
		published_generation: "01ARZ3NDEKTSV4RRFFQ69G5FAV"}' \
		"$store_root/accounts/alice/account.json" >"$work/acct.tmp"
	mv "$work/acct.tmp" "$store_root/accounts/alice/account.json"
	chmod 0640 "$store_root/accounts/alice/account.json"
	run_verify
	check "an accepted same-fingerprint refresh still qualifies" "$code" 0

	# The stale publication the snapshot carried: enabled, an active pointer and
	# a generation holding the alias answer. Invalidation removes every prepared
	# answer, keeps the enable marker and clears the published claim.
	wkd="$public_root/wkd/kyriakon.net"
	generation=01ARZ3NDEKTSV4RRFFQ69G5FAV
	mkdir -p "$wkd/$generation"
	printf 'stale alias answer\n' >"$wkd/$generation/alias.pgp"
	printf '{"account":"alice","instance":"x","source":{}}\n' >"$wkd/$generation/alias.json"
	printf '{"generation":"%s","virtuals":{"device":1,"inode":1,"bytes":1,"modified":[0,0],"changed":[0,0]},"checked_until":1}\n' \
		"$generation" >"$wkd/active"
	: >"$wkd/enabled"
	chmod 0755 "$wkd" "$wkd/$generation"
	chmod 0644 "$wkd/active" "$wkd/enabled" "$wkd/$generation/alias.pgp" "$wkd/$generation/alias.json"
	run_verify
	check "a well-formed pre-restore WKD view verifies structurally" "$code" 0
	code=0
	invalidate_wkd >"$work/invalidate.out" 2>&1 || code=$?
	check "invalidation succeeds" "$code" 0
	check "the active pointer is gone" \
		"$([ -e "$wkd/active" ] && printf present || printf absent)" absent
	check "the pre-restore generation is gone" \
		"$([ -e "$wkd/$generation" ] && printf present || printf absent)" absent
	check "the enable marker is kept for the rebuild" \
		"$([ -e "$wkd/enabled" ] && printf present || printf absent)" present
	check "and the stale published claim is cleared" \
		"$(jq -r '.wkd_refresh.published_generation // "cleared"' \
			"$store_root/accounts/alice/account.json")" cleared
	check "and no alias answer survives the invalidation" \
		"$(find "$public_root/wkd" -name 'alias.pgp' -print | grep -c . || true)" 0

	# The removed address: the same accepted batch after its route is gone. The
	# batch must withhold, not resurrect the address from the snapshot.
	printf 'alice@kyriakon.net: alice\n' >"$virtuals"
	run_verify
	check "a refresh naming a removed address fails" "$code" 1
	check "and the address is withheld rather than added back" \
		"$(printf '%s' "$out" | grep -c 'not routed to this mailbox')" 1
	check "and no route was invented" \
		"$(grep -c '^alias@kyriakon.net:' "$virtuals" || true)" 0

	# The off-box recovery record: unchanged passes, a changed fingerprint is a
	# change after the snapshot and must not be declared restored.
	fixture record
	make_key 'alice-record@kyriakon.net' "$work/record.asc" >/dev/null
	alice_fpr=$(recovery_fingerprint "$work/record.asc")
	write_account alice "$alice_fpr"
	cp "$work/record.asc" "$keyring_dir/alice.asc"
	chmod 0644 "$keyring_dir/alice.asc"
	printf 'alice@kyriakon.net: alice\n' >"$virtuals"
	recovery_record "$keyring_dir" >"$work/last-good.json"
	code=0
	cr=$(recovery_record "$keyring_dir")
	actual_file="$work/actual.json"
	printf '%s\n' "$cr" >"$actual_file"
	recovery_compare "$work/last-good.json" "$actual_file" >"$work/compare.out" 2>&1 || code=$?
	check "an unchanged recovery record compares clean" "$code" 0
	jq '.accounts[0].fingerprint = "0000000000000000000000000000000000000000"' \
		"$work/last-good.json" >"$work/changed.json"
	code=0
	recovery_compare "$work/changed.json" "$actual_file" >"$work/compare-bad.out" 2>&1 || code=$?
	check "a fingerprint changed after the snapshot fails the comparison" "$code" 1
	check "and the account is named" \
		"$(grep -c 'alice: the recovery record names' "$work/compare-bad.out")" 1

	rm -rf "$gnupg"
	self_test_end
}

mode=verify
destination=''
case "${1:-}" in
'') ;;
--verify) ;;
--empty) mode=empty ;;
--record)
	[ "$#" -eq 2 ] || { usage >&2; exit 2; }
	mode=record
	destination=$2
	;;
--compare)
	[ "$#" -eq 2 ] || { usage >&2; exit 2; }
	mode=compare
	destination=$2
	;;
--invalidate-wkd) mode=invalidate ;;
--self-test) self_test ;;
-h | --help)
	usage
	exit 0
	;;
*)
	usage >&2
	exit 2
	;;
esac

# Before the live path touches the box. A fixture calls the functions directly.
command -v gpg >/dev/null 2>&1 || die "gpg is not on PATH (pkg_add gnupg)"
command -v jq >/dev/null 2>&1 || die "jq is not on PATH (pkg_add jq)"

log_context
case "$mode" in
empty)
	need_root "creating the keyring"
	seed_keyring_empty
	exit 0
	;;
record)
	need_root "writing the recovery record"
	;;
compare)
	# Reading is the job; the record itself is the operator's.
	[ -f "$destination" ] || die "no recovery record at $destination"
	;;
invalidate)
	need_root "invalidating the WKD view"
	;;
esac

rc=0
verify_authority || rc=1
if [ -n "${RESTORE_RECOVERY_RECORD:-}" ] && [ "$mode" = verify ]; then
	[ -f "$RESTORE_RECOVERY_RECORD" ] ||
		die "no recovery record at $RESTORE_RECOVERY_RECORD"
	current=$(mktemp "${TMPDIR:-/tmp}/seed-keyring-record.XXXXXX") || exit 2
	trap 'rm -f "$current"' EXIT HUP INT TERM
	recovery_record "$keyring_dir" >"$current" || exit 2
	recovery_compare "$RESTORE_RECOVERY_RECORD" "$current" || rc=1
	rm -f "$current"
	trap - EXIT HUP INT TERM
fi

case "$mode" in
verify) ;;
record)
	[ "$rc" -eq 0 ] || {
		printf '%s: not writing a recovery record for an unreconciled restore\n' "$0" >&2
		exit 1
	}
	write_record "$destination"
	;;
compare)
	current=$(mktemp "${TMPDIR:-/tmp}/seed-keyring-record.XXXXXX") || exit 2
	trap 'rm -f "$current"' EXIT HUP INT TERM
	recovery_record "$keyring_dir" >"$current" || exit 2
	recovery_compare "$destination" "$current" || rc=1
	rm -f "$current"
	trap - EXIT HUP INT TERM
	;;
invalidate)
	invalidate_wkd || rc=1
	;;
esac

if [ "$rc" -ne 0 ]; then
	printf '%s: not reconciled; do not start the affected mailboxes or routes, and do not declare them restored\n' \
		"$0" >&2
	exit 1
fi
printf 'seed-keyring: pass\n'
exit 0
