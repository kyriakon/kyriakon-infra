#!/bin/ksh
# check-keyring-inventory.sh: compare the box's delivery keyring with the
# applied mailbox records, without GitHub and without changing anything.
#
# The old check-keyring-drift.sh --box compares the keyring with the merged
# published set in Git. This check answers the other question: does the keyring
# still hold exactly the keys the applied account records name? It runs when
# GitHub and WKD are both unavailable, so an outage cannot hide a missing,
# unexpected or replaced delivery key.
#
# The expected inventory is the account records the drain applied:
#
#   - accounts/<mailbox>/account.json is the record. A held approval has no
#     supplied mailbox, and a record with hold_until or state held is excluded;
#   - lapsed, suspended and closing mailboxes are included while they still
#     receive mail;
#   - each mailbox appears once, so a group's aliases do not multiply rows;
#   - an applied mailbox with no recorded mail_key is a finding, not a match;
#   - the legacy operator mailbox has no account record. The mail deploy records
#     its approved fingerprint beside the keyring, separately from the key.
#
# The actual inventory is every regular *.asc file in the delivery keyring,
# read with gpg and reduced to one primary fingerprint. Links are refused rather
# than followed, a file with more than one primary key is ambiguous and is not a
# pass, and a file gpg cannot read makes the run incomplete.
#
# A run is complete only when both inventories were read from one stable state.
# The account files and keyring files are checksummed before and after the
# comparison, and a changed checksum is retried once. A second change, an
# unreadable file, or malformed account state is a failure to run (exit 2) and
# never a healthy empty report.
#
# The report the off-box collector reads is a private JSON file:
#
#   {"version":1,"complete":true,"observed_at":<unix seconds>,
#    "accounts":[{"account":"alice","fingerprint":"..."}]}
#
# It carries fingerprints and account names only: no key bodies, User IDs,
# addresses, payments or request bodies. The file is written beside its
# destination and renamed, mode 0600. An incomplete run writes
# {"version":1,"complete":false,...} with no accounts, so a partial baseline
# can never be mistaken for a good one.
#
# Findings go off the box through notify_operator in lib.sh, the route every
# scheduled script uses. A clean run prints nothing and pings its own
# Healthchecks URL, so silence means the check stopped. Nothing here changes the
# keyring, account state or mail delivery.
#
# Env:
#   STORE_ROOT                         account records (default /var/db/onboard)
#   KEYRING_DIR                        delivery keyring (default /etc/kyriakon/keys)
#   KYRIAKON_PASSWD                     OS accounts (default /etc/passwd)
#   KEYRING_INVENTORY                  report path
#                                      (default /var/db/kyriakon/key-inventory.json)
#   KEYRING_INVENTORY_HEALTHCHECKS_URL this check's own check, daily period
#   ALERT_EMAIL                        off-box address for findings (lib.sh)
#
# Exit: 0 the inventories match and were read completely;
#       1 drift: missing, unexpected or mismatched keys;
#       2 the check could not produce a complete inventory.
#
# crontab (root), installed by scripts/cron-apply.sh:
#   15 4 * * * . /root/.kyriakon-env; /root/bin/check-keyring-inventory.sh

set -euo pipefail
umask 077

script_dir=$(cd "$(dirname "$0")" && pwd)
if [ ! -f "$script_dir/lib.sh" ]; then
	printf '%s: lib.sh is not in %s. Install the two files together.\n' \
		"$0" "$script_dir" >&2
	exit 2
fi
# shellcheck disable=SC1091 # resolves at runtime from this script's directory
. "$script_dir/lib.sh"

store_root="${STORE_ROOT:-/var/db/onboard}"
keyring_dir="${KEYRING_DIR:-/etc/kyriakon/keys}"
operator_pin="${keyring_dir%/*}/operator-key.fingerprint"
passwd="${KYRIAKON_PASSWD:-/etc/passwd}"
inventory="${KEYRING_INVENTORY:-/var/db/kyriakon/key-inventory.json}"
health_url="${KEYRING_INVENTORY_HEALTHCHECKS_URL:-}"

usage() {
	cat <<'EOF'
usage: check-keyring-inventory.sh [--self-test]

  (no argument)  compare the delivery keyring with the applied account records
  --self-test    run the local fixtures (needs gpg, writes only under TMPDIR)
EOF
}

case "${1:-}" in
	'') mode=check ;;
	--self-test) mode=self_test ;;
	-h | --help)
		usage
		exit 0
		;;
	*)
		usage >&2
		exit 2
		;;
esac

tmp=$(mktemp -d "${TMPDIR:-/tmp}/keyring-inventory.XXXXXX") || exit 2
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
expected="$tmp/expected"
actual="$tmp/actual"
findings="$tmp/findings"

die() {
	printf 'check-keyring-inventory: %s\n' "$1" >&2
	write_inventory false || printf 'check-keyring-inventory: cannot replace the inventory at %s\n' "$inventory" >&2
	notify_operator keyring "could not run" "$1" \
		"the check did not run, so the keyring is unverified; the next daily run is the retry"
	if [ -n "$health_url" ]; then
		ping_url "$health_url/fail"
	fi
	exit 2
}

finding() {
	printf '%s\n' "$1" >>"$findings"
}

# fpr_of <file>: one primary fingerprint, or empty when the file cannot be read
# as exactly one public key. --show-keys reads it without importing anything.
fpr_of() {
	typeset out
	out=$(gpg --batch --no-options --with-colons --show-keys "$1" 2>/dev/null |
		awk -F: '
			$1 == "pub" { pubs++ }
			$1 == "sec" || $1 == "ssb" { secret = 1 }
			$1 == "fpr" && !seen { print $10; seen = 1 }
			END { if (pubs != 1 || secret || !seen) exit 3 }
		') || { printf ''; return 0; }
	printf '%s\n' "$out"
}

# snapshot: checksums of every account record and keyring file, sorted, so two
# reads of a normal rotation compare unequal and are retried rather than
# reported as drift against a state that no longer exists.
snapshot() {
	{
		find "$store_root/accounts" -mindepth 1 -maxdepth 2 \
			\( -type l -o -name account.json \) -print || exit 1
		find "$keyring_dir" -maxdepth 1 -name '*.asc' || exit 1
		printf '%s\n' "$passwd"
		if [ -e "$operator_pin" ] || [ -L "$operator_pin" ]; then
			printf '%s\n' "$operator_pin"
		fi
	} | LC_ALL=C sort | while IFS= read -r path; do
		if [ -L "$path" ] || [ ! -f "$path" ]; then
			printf 'check-keyring-inventory: not a regular file: %s\n' "$path" >&2
			exit 1
		fi
		cksum "$path" || exit 1
	done
}

# Held or unapplied approvals have no provisioned mailbox to compare.
read_expected() {
	typeset record line name hold state fpr decision dir_name
	: >"$expected"
	find "$store_root/accounts" -mindepth 2 -maxdepth 2 -name account.json \
		>"$tmp/account-records" || die "cannot enumerate account records"
	while IFS= read -r record; do
		[ -n "$record" ] || continue
		if [ -L "$record" ] || [ ! -f "$record" ]; then
			die "the account record is not a regular file: $record"
		fi
		line=$(jq -ers '
			if length != 1 then error("one account record required") else .[0] end |
			if .version != 1 or (.username | type) != "string"
			  or (.state | IN("held", "active", "lapsed", "suspended", "closing") | not)
			  or (.decision | IN("approve", "decline") | not)
			  or (.hold_until != null and (.hold_until | type) != "string")
			  or (.mail_key != null and (.mail_key | test("\\A([0-9a-fA-F]{40}|[0-9a-fA-F]{64})\\z") | not))
			then error("invalid account record")
			else [.username, (.hold_until // ""), .state, (.mail_key // "" | ascii_upcase), .decision] | @tsv
			end
		' "$record" 2>/dev/null) || die "the account record does not parse: $record"
		name=$(printf '%s\n' "$line" | cut -f1)
		hold=$(printf '%s\n' "$line" | cut -f2)
		state=$(printf '%s\n' "$line" | cut -f3)
		fpr=$(printf '%s\n' "$line" | cut -f4)
		decision=$(printf '%s\n' "$line" | cut -f5)
		dir_name=${record%/account.json}
		dir_name=${dir_name##*/}
		valid_localpart "$name" && [ "$name" = "$dir_name" ] ||
			die "the account record at $record has an invalid mailbox name"
		[ "$decision" = approve ] && [ -z "$hold" ] && [ "$state" != held ] || continue
		grep -qx "$name" "$tmp/provisioned" || continue
		if [ -z "$fpr" ]; then
			finding "$name: applied mailbox has no recorded delivery fingerprint. The account record must name the key delivery uses before this mailbox can be verified."
			continue
		fi
		printf '%s|%s\n' "$name" "$fpr" >>"$expected"
	done <"$tmp/account-records"
	if [ -e "$operator_pin" ] || [ -L "$operator_pin" ]; then
		if [ -L "$operator_pin" ] || [ ! -f "$operator_pin" ] ||
			[ -e "$store_root/accounts/oliver/account.json" ] ||
			! grep -qx oliver "$tmp/provisioned"; then
			die "the legacy operator fingerprint does not name exactly one provisioned mailbox"
		fi
		fpr=$(cat "$operator_pin") || die "cannot read the legacy operator fingerprint"
		case "$fpr" in
		'' | *[!0-9A-F]*) die "the legacy operator fingerprint is invalid" ;;
		esac
		[ "${#fpr}" -eq 40 ] || [ "${#fpr}" -eq 64 ] ||
			die "the legacy operator fingerprint is invalid"
		printf 'oliver|%s\n' "$fpr" >>"$expected"
	fi
	LC_ALL=C sort -o "$expected" "$expected"
}

# Describe one key per mailbox or say why the inventory is incomplete.
read_actual() {
	typeset path name fpr size
	: >"$actual"
	find "$keyring_dir" -maxdepth 1 -name '*.asc' >"$tmp/keyring-files" ||
		die "cannot enumerate delivery keys"
	while IFS= read -r path; do
		[ -n "$path" ] || continue
		name=${path##*/}
		name=${name%.asc}
		valid_localpart "$name" || die "the keyring contains an invalid mailbox filename"
		[ ! -L "$path" ] && [ -f "$path" ] ||
			die "the keyring entry is not a regular file: $path"
		size=$(stat -f '%z' "$path" 2>/dev/null || stat -c '%s' "$path") ||
			die "cannot read the size of $path"
		[ "$size" -le 1048576 ] || die "the keyring file exceeds one MiB: $path"
		fpr=$(fpr_of "$path")
		[ -n "$fpr" ] || die "the keyring file cannot be read as exactly one public key: $path"
		printf '%s|%s\n' "$name" "$fpr" >>"$actual"
	done <"$tmp/keyring-files"
	LC_ALL=C sort -o "$actual" "$actual"
}

# compare: name every difference in both directions.
compare() {
	# A vertical bar, not a tab: tab is IFS whitespace, so `read` would collapse
	# the empty field an unmatched row needs.
	LC_ALL=C join -t '|' -a 1 -a 2 -e '' -o '0,1.2,2.2' \
		"$expected" "$actual" >"$tmp/joined" || die "cannot compare the two inventories"
	while IFS='|' read -r name want got; do
		if [ -z "$want" ]; then
			finding "$name: the keyring holds a key for a mailbox with no applied record: $got"
		elif [ -z "$got" ]; then
			finding "$name: the applied key $want is missing from the delivery keyring. Delivery to $name fails closed until the key is restored."
		elif [ "$want" != "$got" ]; then
			finding "$name: the account records $want, the keyring holds $got. Delivery is encrypting to a key nobody approved."
		fi
	done <"$tmp/joined"
}

# write_inventory <complete> [actual map]: the private report the collector
# reads. Written atomically and mode 0600; an incomplete report has no rows.
write_inventory() {
	typeset complete="$1" dir at
	dir=${inventory%/*}
	[ "$dir" = "$inventory" ] && dir=.
	[ ! -L "$dir" ] && mkdir -p "$dir" || return 1
	[ ! -e "$inventory" ] || [ -f "$inventory" ] || return 1
	at=$(date +%s) || return 1
	if [ "$complete" = true ]; then
		jq -Rn --argjson at "$at" '
			{version: 1, complete: true, observed_at: $at,
			 accounts: [inputs | split("|") | {account: .[0], fingerprint: .[1]}]
			          | sort_by(.account)}
		' <"$actual" >"$tmp/report" || return 1
	else
		jq -n --argjson at "$at" \
			'{version: 1, complete: false, observed_at: $at}' >"$tmp/report" || return 1
	fi
	ATOMIC_REPLACE=yes write_atomic "$inventory" "" 0600 "$tmp/report"
}

run_check() {
	# One retry covers a write that landed between the two checksums. A second
	# change means the box did not settle: say so rather than compare two instants.
	typeset attempt=1 before after
	[ -d "$store_root/accounts" ] && [ ! -L "$store_root/accounts" ] ||
		die "no regular account directory to read: $store_root/accounts"
	[ -d "$keyring_dir" ] && [ ! -L "$keyring_dir" ] ||
		die "no delivery keyring to read: $keyring_dir"
	while :; do
		: >"$findings"
		if before=$(snapshot); then
			awk -F: '$3 ~ /^[0-9]+$/ && $3 > 0 { print $1 }' "$passwd" >"$tmp/provisioned" ||
				die "cannot read provisioned mailboxes from $passwd"
			read_expected
			read_actual
			if after=$(snapshot) && [ "$before" = "$after" ]; then
				break
			fi
		fi
		if [ "$attempt" -ge 2 ]; then
			die "the account records or keyring changed or could not be read; no inventory was compared"
		fi
		attempt=$((attempt + 1))
	done

	compare
	write_inventory true || die "cannot install the inventory at $inventory"

	if [ -s "$findings" ]; then
		cat "$findings" >&2
		notify_operator keyring "delivery keys drifted" "$(cat "$findings")" \
			"restore the approved key or correct the account record; this check never changes either"
		if [ -n "$health_url" ]; then
			ping_url "$health_url/fail"
		fi
		exit 1
	fi

	if [ -n "$health_url" ]; then
		ping_url "$health_url"
	fi
	exit 0
}

# --- self-test --------------------------------------------------------------
#
# One throwaway GNUPGHOME, a store and a keyring built under TMPDIR, and the
# same binary run with the environment each case needs. Needs gpg only.

self_test() {
	typeset work gnupg alice bob case_dir rc
	work="$tmp/self-test"
	mkdir -p "$work"
	# Short path on purpose: gpg's agent socket path is bounded, and TMPDIR on
	# some hosts is long enough that a homedir under it cannot be created.
	gnupg=$(mktemp -d /tmp/kyriakon-inventory-gnupg.XXXXXX) ||
		{ printf 'self-test: cannot make a GNUPGHOME\n' >&2; exit 1; }
	export GNUPGHOME="$gnupg"
	export ALERT_EMAIL='' KEYRING_INVENTORY_HEALTHCHECKS_URL=''

	make_key() {
		typeset uid="$1"
		gpg --batch --pinentry-mode loopback --passphrase '' \
			--quick-gen-key "$uid" ed25519 sign 0 >/dev/null 2>&1 ||
			{ printf 'self-test: cannot generate a key for %s\n' "$uid" >&2; exit 1; }
		gpg --with-colons --list-keys "$uid" 2>/dev/null |
			awk -F: '$1 == "fpr" { print $10; exit }'
	}
	alice=$(make_key alice@example.invalid)
	bob=$(make_key bob@example.invalid)

	# Keys are exported once and copied into each case's keyring, so a case that
	# removes or corrupts one does not disturb the next.
	mkdir -p "$work/keys"
	gpg --armor --export "$alice" >"$work/keys/alice.asc"
	gpg --armor --export "$bob" >"$work/keys/bob.asc"

	new_case() {
		case_dir="$work/$1"
		mkdir -p "$case_dir/store/accounts" "$case_dir/keyring"
		printf 'root:*:0:0::/root:/bin/ksh\n' >"$case_dir/passwd"
	}
	account() {
		typeset name="$1" fingerprint="${2:-}" hold="${3:-}" state="${4:-active}"
		typeset provisioned="${5:-yes}"
		mkdir -p "$case_dir/store/accounts/$name"
		jq -n --arg name "$name" --arg fpr "$fingerprint" \
			--arg hold "$hold" --arg state "$state" '
			{version: 1, username: $name, decision: "approve", state: $state, mail_key: (if $fpr == "" then null else $fpr end)}
			+ (if $hold == "" then {} else {hold_until: $hold} end)
		' >"$case_dir/store/accounts/$name/account.json"
		if [ "$provisioned" = yes ]; then
			printf '%s:*:1000:1000::/home/%s:/sbin/nologin\n' "$name" "$name" >>"$case_dir/passwd"
		fi
	}
	install_key() {
		cp "$work/keys/$1.asc" "$case_dir/keyring/$1.asc"
	}
	run_case() {
		typeset label="$1" want="$2" needle="$3"
		set +e
		STORE_ROOT="$case_dir/store" KEYRING_DIR="$case_dir/keyring" \
			KEYRING_INVENTORY="$case_dir/inventory.json" KYRIAKON_PASSWD="$case_dir/passwd" \
			"${SELF_TEST_KSH:-ksh}" "$0" >"$case_dir/out" 2>&1
		rc=$?
		set -e
		if [ "$rc" != "$want" ]; then
			printf 'self-test: %s exited %s, wanted %s\n' "$label" "$rc" "$want" >&2
			cat "$case_dir/out" >&2
			exit 1
		fi
		if [ -n "$needle" ] && ! grep -qF "$needle" "$case_dir/out"; then
			printf 'self-test: %s did not report %s\n' "$label" "$needle" >&2
			cat "$case_dir/out" >&2
			exit 1
		fi
	}

	new_case empty
	run_case 'clean install' 0 ''
	jq -e '.complete == true and (.accounts | length) == 0' \
		"$case_dir/inventory.json" >/dev/null ||
		{ printf 'self-test: the empty inventory is wrong\n' >&2; exit 1; }

	new_case clean
	account alice "$alice"
	install_key alice
	run_case 'matching key' 0 ''
	jq -e --arg fpr "$alice" '.complete == true and .accounts == [{account:"alice",fingerprint:$fpr}]' \
		"$case_dir/inventory.json" >/dev/null ||
		{ printf 'self-test: the matching inventory is wrong\n' >&2; exit 1; }
	[ "$(stat -f '%Lp' "$case_dir/inventory.json" 2>/dev/null ||
		stat -c '%a' "$case_dir/inventory.json")" = 600 ] ||
		{ printf 'self-test: the inventory is not mode 0600\n' >&2; exit 1; }

	new_case legacy-operator
	printf 'oliver:*:1000:1000::/home/oliver:/bin/ksh\n' >>"$case_dir/passwd"
	printf '%s\n' "$alice" >"$case_dir/operator-key.fingerprint"
	cp "$work/keys/alice.asc" "$case_dir/keyring/oliver.asc"
	run_case 'operator key matches the local pin' 0 ''
	cp "$work/keys/bob.asc" "$case_dir/keyring/oliver.asc"
	run_case 'operator key does not match the local pin' 1 'Delivery is encrypting to a key nobody approved'
	rm -f "$case_dir/keyring/oliver.asc"
	run_case 'operator key missing despite a local pin' 1 'missing from the delivery keyring'

	new_case health
	mkdir "$case_dir/bin"
	cat >"$case_dir/bin/curl" <<'EOF'
#!/bin/sh
for arg do conf=$arg; done
cat "$conf" >"$INVENTORY_TEST_PING"
EOF
	chmod +x "$case_dir/bin/curl"
	export INVENTORY_TEST_PING="$case_dir/ping"
	PATH="$case_dir/bin:$PATH" KEYRING_INVENTORY_HEALTHCHECKS_URL=https://example.invalid/health \
		run_case 'healthy liveness' 0 ''
	grep -qxF 'url = "https://example.invalid/health"' "$case_dir/ping"
	account alice "$alice"
	PATH="$case_dir/bin:$PATH" KEYRING_INVENTORY_HEALTHCHECKS_URL=https://example.invalid/health \
		run_case 'failed liveness' 1 'missing from the delivery keyring'
	grep -qxF 'url = "https://example.invalid/health/fail"' "$case_dir/ping"
	new_case missing
	account alice "$alice"
	run_case 'missing key' 1 'missing from the delivery keyring'
	jq -e '.complete == true and (.accounts | length) == 0' \
		"$case_dir/inventory.json" >/dev/null ||
		{ printf 'self-test: the missing-key inventory is wrong\n' >&2; exit 1; }

	new_case unexpected
	account alice "$alice"
	install_key alice
	install_key bob
	run_case 'unexpected key' 1 'no applied record'

	new_case mismatch
	account alice "$alice"
	cp "$work/keys/bob.asc" "$case_dir/keyring/alice.asc"
	run_case 'mismatched key' 1 'Delivery is encrypting to a key nobody approved'

	new_case held
	account alice "$alice" '2026-01-14' held
	run_case 'held approval' 0 ''
	new_case unapplied
	account alice "$alice" '' active no
	run_case 'unapplied approval' 0 ''
	install_key alice
	run_case 'unapplied account with a key' 1 'no applied record'
	new_case no-fingerprint
	account alice '' ''
	run_case 'applied without a fingerprint' 1 'has no recorded delivery fingerprint'

	new_case suspended
	account alice "$alice" '' suspended
	install_key alice
	run_case 'suspended mailbox' 0 ''

	new_case malformed
	mkdir -p "$case_dir/store/accounts/broken"
	printf '{' >"$case_dir/store/accounts/broken/account.json"
	run_case 'malformed record' 2 'does not parse'
	jq -e '.complete == false and (has("accounts") | not)' "$case_dir/inventory.json" >/dev/null
	new_case linked-directory
	mv "$case_dir/keyring" "$case_dir/elsewhere"
	ln -s "$case_dir/elsewhere" "$case_dir/keyring"
	run_case 'linked keyring directory' 2 'no delivery keyring'

	new_case unreadable
	account alice "$alice"
	printf 'not a key\n' >"$case_dir/keyring/alice.asc"
	run_case 'unreadable key' 2 'cannot be read as exactly one'
	jq -e '.complete == false and (.accounts | length) == 0' \
		"$case_dir/inventory.json" >/dev/null ||
		{ printf 'self-test: the incomplete inventory is wrong\n' >&2; exit 1; }

	new_case symlink
	account alice "$alice"
	ln -s "$work/keys/alice.asc" "$case_dir/keyring/alice.asc"
	run_case 'linked key' 2 'not a regular file'

	new_case ambiguous
	account alice "$alice"
	cat "$work/keys/alice.asc" "$work/keys/bob.asc" >"$case_dir/keyring/alice.asc"
	run_case 'ambiguous key' 2 'cannot be read as exactly one'

	new_case no-keyring
	account alice "$alice"
	rmdir "$case_dir/keyring"
	run_case 'missing keyring' 2 'no delivery keyring'

	new_case unsorted
	account zoe "$bob"
	account alice "$alice"
	cp "$work/keys/bob.asc" "$case_dir/keyring/zoe.asc"
	install_key alice
	run_case 'sorted inventory' 0 ''
	[ "$(jq -r '.accounts[].account' "$case_dir/inventory.json" | tr '\n' ' ')" = 'alice zoe ' ] ||
		{ printf 'self-test: the inventory is not sorted\n' >&2; exit 1; }

	rm -rf "$gnupg"
	printf 'check-keyring-inventory: self-test passed\n'
}

case "$mode" in
	self_test) self_test ;;
	check) run_check ;;
esac
