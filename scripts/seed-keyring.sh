#!/bin/ksh
# Verify restored delivery and WKD authority without Git. The operator procedure
# and the trust requirements for the recovery files are in docs/runbook.md.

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
usage: seed-keyring.sh [--verify | --empty | --compare FILE | --attest FILE |
                        --reconcile | --self-test]

  --verify           check snapshot consistency only; does not authorize startup
  --empty            create the keyring on a genuinely empty install
  --compare FILE     also compare an off-box fingerprint observation
  --attest FILE      write digests from independently checked current authority
  --reconcile        require current evidence and invalidate pre-restore WKD
  --self-test        run disposable fixtures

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
	recovery_wkd_verify "$public_root" "$owner" || rc=1
	return "$rc"
}

# seed_keyring_empty: create the empty keyring only for a store that exists and
# has no account record. "Empty" is a fact about the store, never about a
# missing directory, so a restore that lost /var/db/onboard cannot pass as a
# fresh install and leave delivery with no keys by accident.
seed_keyring_empty() {
	typeset accounts="$store_root/accounts" entry
	recovery_path -d "$store_root" "$owner" &&
		recovery_path -d "$accounts" "$owner" &&
		recovery_path -d "${keyring_dir%/*}" "$owner" &&
		recovery_path -f "$passwd" "$owner" || return 1
	for entry in "$accounts"/* "$accounts"/.[!.]* "$accounts"/..?*; do
		[ -e "$entry" ] || [ -L "$entry" ] || continue
		printf '%s: %s is not an empty account store\n' "$0" "$accounts" >&2
		return 1
	done
	if awk -F: '$1 != "oliver" && $6 ~ /^\/home\// { found = 1 } END { exit !found }' "$passwd"; then
		printf '%s: restored OS mailboxes are present; refusing empty mode\n' "$0" >&2
		return 1
	fi
	if [ -e "$keyring_dir" ] || [ -L "$keyring_dir" ]; then
		recovery_path -d "$keyring_dir" "$owner" 755 || return 1
		for entry in "$keyring_dir"/* "$keyring_dir"/.[!.]* "$keyring_dir"/..?*; do
			[ -e "$entry" ] || [ -L "$entry" ] || continue
			printf '%s: %s is not empty\n' "$0" "$keyring_dir" >&2
			return 1
		done
		return 0
	fi
	install -d -m 0755 "$keyring_dir" &&
		recovery_path -d "$keyring_dir" "$owner" 755 || return 1
	return 0
}

snapshot_id() {
	case "${RESTORE_SNAPSHOT_ID:-}" in '' | *[!0-9a-f]*) return 1 ;; esac
	[ "${#RESTORE_SNAPSHOT_ID}" -eq 64 ]
}

current_manifest() {
	recovery_manifest "$store_root" "$keyring_dir" "$virtuals" "$passwd" "$RESTORE_SNAPSHOT_ID"
}

compare_inventory() (
	current=$(mktemp "${TMPDIR:-/tmp}/seed-keyring-record.XXXXXX") || return 2
	trap 'rm -f "$current"' EXIT
	recovery_record "$keyring_dir" >"$current" &&
		recovery_compare "$1" "$current"
)

compare_manifest() (
	current=$(mktemp "${TMPDIR:-/tmp}/seed-keyring-manifest.XXXXXX") || return 2
	trap 'rm -f "$current"' EXIT
	current_manifest >"$current" &&
		recovery_compare_manifest "$1" "$current"
)

invalidate_wkd() {
	recovery_wkd_invalidate "$public_root" "${1-$store_root}" "$owner"
}

reconcile() {
	typeset rc=0
	if ! verify_authority; then
		rc=1
	else
		if ! snapshot_id; then
			printf 'set RESTORE_SNAPSHOT_ID to the full restored snapshot ID\n' >&2
			rc=1
		fi
		if ! recovery_path -f "${RESTORE_RECOVERY_RECORD:-}" "$owner" 600 ||
			! compare_inventory "$RESTORE_RECOVERY_RECORD"; then
			rc=1
		fi
		if ! recovery_path -f "${RESTORE_RECOVERY_MANIFEST:-}" "$owner" 600 ||
			! snapshot_id || ! compare_manifest "$RESTORE_RECOVERY_MANIFEST"; then
			rc=1
		fi
	fi
	if [ "$rc" -ne 0 ]; then
		# Withhold stale answers even when the authority cannot be reconciled.
		invalidate_wkd '' || printf 'could not invalidate the pre-restore WKD view\n' >&2
	else
		invalidate_wkd || rc=1
	fi
	if [ "$rc" -ne 0 ]; then
		printf '%s: not reconciled; do not enable mail, WKD or the drain\n' "$0" >&2
		return 1
	fi
	printf 'current authority reconciled and pre-restore WKD invalidated\n'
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
		printf 'kyriakon.net\n' >"$work/$name/mail_domains"
		: >"$work/$name/mail_from"
		: >"$passwd"
	}

	provision_fixture_account() {
		printf '%s:*:1000:1000:Fixture:/home/%s:/sbin/nologin\n' "$1" "$1" >>"$passwd"
	}

	prepare_test_keyring() {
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
	rmdir "$keyring_dir"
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
	prepare_test_keyring
	provision_fixture_account alice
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
	prepare_test_keyring
	provision_fixture_account alice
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
	prepare_test_keyring
	provision_fixture_account alice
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
	printf 'alice@kyriakon.net: alice\nalias@kyriakon.net alice+Archive\n' >"$virtuals"
	run_verify
	check "space-separated exact route with a mailbox detail qualifies" "$code" 0
	printf 'ALIAS@KYRIAKON.NET: alice\n' >>"$virtuals"
	run_verify
	check "even duplicate agreeing exact routes are ambiguous" "$code" 1
	printf 'alice@kyriakon.net: alice\nalias@kyriakon.net: alice\n' >"$virtuals"

	refresh="$store_root/accounts/alice/wkd-refresh.json"
	jq '.previous = [(. | .request = "01ARZ3NDEKTSV4RRFFQ69G5FAW" |
		.addresses = ["removed-alias@kyriakon.net"])]' "$refresh" >"$work/previous-refresh"
	cp "$work/previous-refresh" "$refresh"
	run_verify
	check "a retained refresh binding is checked independently of the latest batch" "$code" 1
	check "the removed binding is named rather than ignored" \
		"$(printf '%s' "$out" | grep -c 'removed-alias@kyriakon.net, which is not routed')" 1
	jq '.previous[0].retired = true' "$work/previous-refresh" >"$refresh"
	run_verify
	check "a withdrawn retained batch need not have a routable address" "$code" 0

	# The stale publication the snapshot carried: enabled, an active pointer and
	# a generation holding the alias answer. Invalidation removes every prepared
	# answer, keeps the enable marker and clears the published claim.
	wkd="$public_root/wkd/kyriakon.net"
	generation=01ARZ3NDEKTSV4RRFFQ69G5FAV
	mkdir -p "$wkd/$generation"
	chmod 0755 "$public_root/wkd"
	printf 'stale alias answer\n' >"$wkd/$generation/alias.pgp"
	printf '{"account":"alice","instance":"x","source":{}}\n' >"$wkd/$generation/alias.json"
	printf '{"generation":"%s","virtuals":{"device":1,"inode":1,"bytes":1,"modified":[0,0],"changed":[0,0]},"checked_until":1}\n' \
		"$generation" >"$wkd/active"
	: >"$wkd/enabled"
	cp "$wkd/active" "$wkd/.active-$generation"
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
	check "and the abandoned active pointer is gone" \
		"$([ -e "$wkd/.active-$generation" ] && printf present || printf absent)" absent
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
	prepare_test_keyring
	provision_fixture_account alice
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

	RESTORE_SNAPSHOT_ID=$(printf '%064d' 42)
	current_manifest >"$work/current.json"
	code=0
	compare_manifest "$work/current.json" >"$work/manifest.out" 2>&1 || code=$?
	check "unchanged current authority reconciles" "$code" 0
	# The older snapshot still asserts this alias; current verified authority does not.
	printf 'old-alias@kyriakon.net alice\n' >>"$virtuals"
	run_verify
	check "the older address table is internally consistent" "$code" 0
	code=0
	compare_inventory "$work/last-good.json" >"$work/unchanged-inventory.out" 2>&1 || code=$?
	check "the address change is invisible to fingerprint comparison" "$code" 0
	code=0
	compare_manifest "$work/current.json" >"$work/stale-manifest.out" 2>&1 || code=$?
	check "the operator manifest refuses an older address table" "$code" 1
	check "the stale source is named" "$(grep -c '^mail/virtuals:' "$work/stale-manifest.out")" 1
	wkd="$public_root/wkd/kyriakon.net"
	mkdir -p "$wkd/$generation"
	chmod 0755 "$public_root/wkd" "$wkd" "$wkd/$generation"
	printf '{"generation":"%s"}\n' "$generation" >"$wkd/active"
	: >"$wkd/enabled"
	chmod 0644 "$wkd/active" "$wkd/enabled"
	RESTORE_RECOVERY_RECORD="$work/last-good.json"
	RESTORE_RECOVERY_MANIFEST="$work/current.json"
	code=0
	reconcile >"$work/reconcile.out" 2>&1 || code=$?
	check "stale address authority refuses startup even when the fingerprints match" "$code" 1
	check "the refused restore cannot serve the snapshot generation" \
		"$([ -e "$wkd/active" ] && printf present || printf absent)" absent
	printf 'alice@kyriakon.net: alice\n' >"$virtuals"
	code=0
	reconcile >"$work/reconcile.out" 2>&1 || code=$?
	check "reconciled current authority permits the next boot step" "$code" 0

	fixture held
	prepare_test_keyring
	write_account alice "$alice" '' held
	cp "$work/alice.asc" "$keyring_dir/alice.asc"
	chmod 0644 "$keyring_dir/alice.asc"
	run_verify
	check "a held approval cannot account for a keyring entry" "$code" 1
	check "the unapplied key is identified" "$(printf '%s' "$out" | grep -c 'no applied, provisioned mailbox')" 1

	fixture legacy-operator
	prepare_test_keyring
	provision_fixture_account oliver
	cp "$work/alice.asc" "$keyring_dir/oliver.asc"
	chmod 0644 "$keyring_dir/oliver.asc"
	run_verify
	check "a pre-pin legacy operator key is not assumed approved" "$code" 1
	printf '%s\n' "$alice" >"$work/legacy-operator/operator-key.fingerprint"
	chmod 0644 "$work/legacy-operator/operator-key.fingerprint"
	run_verify
	check "the pinned legacy operator has independently named authority" "$code" 0
	chmod 0664 "$work/legacy-operator/operator-key.fingerprint"
	run_verify
	check "a group-writable operator pin is refused" "$code" 1
	rm -rf "$gnupg"
	self_test_end
}

mode=${1:---verify}
case "$mode" in
--verify|--empty|--reconcile|--self-test|-h|--help)
	[ "$#" -le 1 ] || { usage >&2; exit 2; }
	;;
--attest|--compare) [ "$#" -eq 2 ] || { usage >&2; exit 2; } ;;
*) usage >&2; exit 2 ;;
esac
case "$mode" in
--self-test) self_test ;;
-h|--help) usage; exit 0 ;;
esac

command -v jq >/dev/null 2>&1 || die "jq is not on PATH (pkg_add jq)"
command -v gpg >/dev/null 2>&1 || die "gpg is not on PATH (pkg_add gnupg)"
log_context

case "$mode" in
--empty)
	need_root "creating the keyring"
	seed_keyring_empty
	;;
--verify)
	verify_authority
	printf 'snapshot consistency verified; no current-state authorization for startup\n'
	;;
--attest)
	need_root "attesting the current authority"
	snapshot_id || die "set RESTORE_SNAPSHOT_ID to the full selected snapshot ID"
	verify_authority
	write_atomic "$2" "" 0600 current_manifest
	;;
--compare)
	verify_authority
	compare_inventory "$2"
	printf 'snapshot consistency and fingerprint observation agree; no current-state authorization for startup\n'
	;;
--reconcile)
	need_root "reconciling a restore"
	# Startup may not be authorized using fixture paths or a fixture owner.
	store_root=$KYRIAKON_STORE_ROOT
	keyring_dir=$KYRIAKON_KEYRING_DIR
	virtuals=$KYRIAKON_VIRTUALS
	passwd=/etc/passwd
	public_root=/home/www
	owner=root
	reconcile
	;;
esac
exit 0
