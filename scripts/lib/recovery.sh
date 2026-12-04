#!/bin/ksh
# recovery.sh: verify restored delivery authority without Git, and invalidate a
# stale WKD view. Sourced by lib.sh.
#
# The authority is the files a restore carries, not anything prepared for
# publication: the applied account records and their delivery fingerprints, the
# delivery keyring, the group records, the exact routes in the mail tables, the
# accepted wkd-refresh state, and the WKD tree. Verification answers whether a
# rebuilt box would deliver with the approved keys and whether the publisher can
# rebuild WKD from that state. It never repairs a key or writes a WKD answer.
#
# Findings name the account and the fact, never key bytes or a raw submission.
# The caller decides what to do; a caller that starts services anyway has been
# told, in its own log, which mailbox is not reconciled.

# recovery_sha256 <file>: hex digest, using whichever implementation this box
# has. OpenBSD ships sha256(1); coreutils and macOS shasum also appear in
# fixtures, so the self-test is not tied to one platform's spelling.
recovery_sha256() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$1" | awk '{ print $1 }'
	elif command -v shasum >/dev/null 2>&1; then
		shasum -a 256 "$1" | awk '{ print $1 }'
	else
		sha256 -q "$1"
	fi
}

# recovery_fingerprint <file>: one primary fingerprint, or empty when the file
# cannot be read as exactly one public key. --show-keys imports nothing.
recovery_fingerprint() {
	typeset out
	[ "$(stat -f '%z' "$1")" -le 1048576 ] || return 1
	out=$(gpg --no-options --batch --with-colons --show-keys "$1" 2>/dev/null) || return 1
	printf '%s\n' "$out" | awk -F: '
		$1 == "pub" { pubs++ }
		$1 == "sec" || $1 == "ssb" { secret = 1 }
		$1 == "fpr" && !seen { fpr = $10; seen = 1 }
		END {
			if (pubs != 1 || secret || fpr ~ /[^0-9A-F]/ ||
				(length(fpr) != 40 && length(fpr) != 64)) exit 1
			print fpr
		}'
}

# Match the whole ordered list, not just whichever subkey GnuPG can use now.
recovery_subkeys() {
	gpg --no-options --batch --with-colons --show-keys "$1" 2>/dev/null | awk -F: '
		$1 == "sub" { wanted = 1; next }
		$1 == "fpr" && wanted { print $10; wanted = 0 }'
}

recovery_can_encrypt() {
	gpg --no-options --batch --with-colons --show-keys "$1" 2>/dev/null |
		awk -F: '$1 == "pub" && $12 ~ /E/ && $2 !~ /^[redi]$/ { ok = 1 } END { exit !ok }'
}

# recovery_uid_matches <file> <address>: whether the key file carries a User ID
# naming exactly that mailbox. This is the shell side of the publisher's
# uid_matches: the whole UID, or the angle address, case-insensitive.
recovery_uid_matches() {
	gpg --no-options --batch --with-colons --show-keys "$1" 2>/dev/null | awk -F: -v want="$2" '
		BEGIN { suffix = "<" tolower(want) ">" }
		$1 == "uid" && $2 !~ /^[redi]$/ {
			uid = tolower($10)
			sub(/^[ \t]+/, "", uid)
			sub(/[ \t]+$/, "", uid)
			if (uid == tolower(want) || (length(uid) >= length(suffix) &&
				substr(uid, length(uid) - length(suffix) + 1) == suffix &&
				substr(uid, 1, length(uid) - length(suffix)) !~ /[<>@]/)) found = 1
		}
		END { exit !found }'
}

# recovery_inventory <keyring_dir>: "account|fingerprint" for every regular
# *.asc file, sorted. A link, an unreadable file or an ambiguous file is left out
# and reported by recovery_verify, so this stays a faithful map of what can be
# read as one key.
recovery_inventory() {
	typeset dir="$1" path name fpr
	for path in "$dir"/*.asc; do
		[ -e "$path" ] || [ -L "$path" ] || continue
		name=${path##*/}
		name=${name%.asc}
		[ -L "$path" ] && continue
		[ -f "$path" ] || continue
		fpr=$(recovery_fingerprint "$path") || return 1
		printf '%s|%s\n' "$name" "$fpr"
	done | LC_ALL=C sort
}

# recovery_record <keyring_dir>: the private report shape check-keyring-inventory
# writes, so an operator's off-box last-good.json is directly comparable and no
# second format has to be learned.
recovery_record() {
	recovery_inventory "$1" | jq -Rn --argjson at "$(date +%s)" '
		{version: 1, complete: true, observed_at: $at,
		 accounts: [inputs | split("|") | {account: .[0], fingerprint: .[1]}]
		          | sort_by(.account)}'
}

# recovery_compare <recovery-record> <actual-record>: one line per account the
# snapshot and the off-box recovery record disagree about. The record is the
# operator's last good observation, so a difference is a change after the
# snapshot that this restore must not silently overwrite.
recovery_compare() {
	jq -ner --slurpfile expected "$1" --slurpfile actual "$2" --argjson now "$(date +%s)" '
		def inventory:
			length == 1 and (first |
				.version == 1 and .complete == true and
				(.observed_at | type == "number" and floor == . and . >= ($now - 129600) and . <= ($now + 600)) and
				(.accounts | type == "array" and
					all(.[]; (.account | type == "string" and
						test("\\A[a-z0-9]([a-z0-9-]{0,29}[a-z0-9])?\\z")) and
						(.fingerprint | type == "string" and test("\\A([0-9A-F]{40}|[0-9A-F]{64})\\z"))) and
					(length == (map(.account) | unique | length))));
		def by_account: first.accounts | INDEX(.account);
		if (($expected | inventory) and ($actual | inventory)) | not then
			"the recovery record is not a current, complete version 1 fingerprint inventory", false
		else
			($expected | by_account) as $want | ($actual | by_account) as $got
			| [($want + $got | keys[]) as $name |
				select($want[$name].fingerprint != $got[$name].fingerprint) |
				"\($name): the recovery record names \($want[$name].fingerprint // "no key") " +
				"and the restored keyring holds \($got[$name].fingerprint // "no key"); reconcile before starting services"] as $changes
			| $changes[], ($changes == [])
		end' | awk '$0 != "true" && $0 != "false"'
}

# A recovery source may not be a symlink or writable by a non-owner.
recovery_path() {
	typeset src_mode expected_mode="${4:-}"
	if [ -L "$2" ] || ! test "$1" "$2"; then
		printf 'missing or invalid restored source: %s\n' "$2" >&2
		return 1
	fi
	if [ "$1" = -f ] && [ "$(stat -f '%l' "$2")" != 1 ]; then
		printf 'restored source must not be hard-linked: %s\n' "$2" >&2
		return 1
	fi
	src_mode=$(stat -f '%Lp' "$2") || return 1
	if [ $(( 0$src_mode & 022 )) -ne 0 ] ||
		{ [ -n "$expected_mode" ] && [ "$src_mode" != "$expected_mode" ]; } ||
		{ [ -n "$3" ] && [ "$(stat -f '%Su' "$2")" != "$3" ]; }; then
		printf 'unsafe ownership or mode (%s) on restored source: %s\n' "$src_mode" "$2" >&2
		return 1
	fi
}

recovery_os_account() {
	awk -F: -v name="$1" '$1 == name { n++; ok = $3 ~ /^[0-9]+$/ && $3 > 0 && $6 ~ /^\/home\// }
		END { exit !(n == 1 && ok) }' "$2"
}

# An operator attests this from independent, current authority. The output
# is an on-demand set of digests, not a second backup or collector report.
recovery_manifest() {
	typeset store="$1" keyring="$2" virtuals="$3" passwd="$4" snapshot="$5" path key hash
	if [ -e "$store/intents" ] || [ -L "$store/intents" ]; then
		recovery_path -d "$store/intents" '' || return 1
	fi
	{
		for path in "$virtuals" "${virtuals%/*}/mail_domains" "${virtuals%/*}/mail_from" "$passwd"; do
			hash=$(recovery_sha256 "$path") || return 1
			printf 'mail/%s\t%s\n' "${path##*/}" "$hash"
		done
		path="${keyring%/*}/operator-key.fingerprint"
		if [ -f "$path" ]; then
			hash=$(recovery_sha256 "$path") || return 1
			printf 'keys/operator-key.fingerprint\t%s\n' "$hash"
		fi
		for path in "$store"/accounts/*/account.json "$store"/accounts/*/wkd-refresh.json \
			"$store"/groups/*/group.json "$store"/intents/*.json "$keyring"/*.asc; do
			[ -e "$path" ] || [ -L "$path" ] || continue
			recovery_path -f "$path" '' || return 1
			case "$path" in
			*/account.json)
				key=${path#"$store"/}
				hash=$(jq -cS '{username, created_at, decision, decided_at, state, hold_until, mail_key,
					group, rotation, wkd_refresh: (.wkd_refresh | del(.published_generation))}' "$path" |
					recovery_sha256 /dev/stdin) || return 1
				;;
			*/group.json)
				key=${path#"$store"/}
				hash=$(jq -cS '{domain, created_at, accounts: (.accounts | sort), site_owner}' "$path" |
					recovery_sha256 /dev/stdin) || return 1
				;;
			*)
				key=${path#"$store"/}
				case "$path" in "$keyring"/*) key="keys/${path##*/}" ;; esac
				hash=$(recovery_sha256 "$path") || return 1
				;;
			esac
			printf '%s\t%s\n' "$key" "$hash"
		done
	} | jq -Rn --arg snapshot "$snapshot" --argjson at "$(date +%s)" '
		{version: 1, snapshot: $snapshot, attested_at: $at,
		 sources: (reduce inputs as $line ({}; ($line | split("\t")) as [$key, $value] | .[$key] = $value))}'
}

recovery_compare_manifest() {
	jq -ner --slurpfile attestation "$1" --slurpfile actual "$2" '
		$actual[0] as $restored | $attestation[0] as $current |
		if ($attestation | length) != 1 or $current.version != 1 or
			$current.snapshot != $restored.snapshot or
			($current.attested_at | type != "number" or floor != .) or
			$current.attested_at < ($restored.attested_at - 86400) or
			$current.attested_at > ($restored.attested_at + 600) or
			($current.sources | type != "object" or
				any(.[]; type != "string" or (test("\\A[0-9a-f]{64}\\z") | not))) then
			"invalid operator recovery manifest for snapshot \($restored.snapshot)", false
		else
			[($current.sources + $restored.sources | keys[]) as $source |
				select($current.sources[$source] != $restored.sources[$source]) |
				"\($source): restored authority differs from current attested state"] as $changes
			| $changes[], ($changes == [])
		end' | awk '$0 != "true" && $0 != "false"'
}

# recovery_verify <store_root> <keyring_dir> <virtuals> <passwd> [owner]
#
# Print one line per unreconciled fact and return 1; return 0 only when the
# restored authority is whole. `owner` is the ownership the live restore must
# carry (root); empty skips the ownership half for a fixture run by a normal
# account.
recovery_verify() {
	typeset store="$1" keyring="$2" virtuals="$3" passwd="$4" owner="${5:-}"
	typeset findings=0 record name dir fpr accounts_dir account line
	typeset hold state decision actual actual_fpr path pin

	accounts_dir="$store/accounts"
	recovery_path -d "$store" "$owner" &&
		recovery_path -d "$accounts_dir" "$owner" &&
		recovery_path -d "$(dirname "$keyring")" "$owner" &&
		recovery_path -d "$keyring" "$owner" 755 || return 1
	for path in "$virtuals" "${virtuals%/*}/mail_domains" "${virtuals%/*}/mail_from" "$passwd"; do
		recovery_path -d "$(dirname "$path")" "$owner" &&
			recovery_path -f "$path" "$owner" || return 1
	done
	path="${keyring%/*}/operator-key.fingerprint"
	pin=''
	if [ -e "$path" ] || [ -L "$path" ]; then
		recovery_path -f "$path" "$owner" 644 || return 1
		pin=$(LC_ALL=C awk '
			NR == 1 && ($0 !~ /[^0-9A-F]/) && (length($0) == 40 || length($0) == 64) { fpr = $0 }
			END { if (NR != 1 || fpr == "") exit 1; print fpr }' "$path") || {
			printf 'invalid legacy operator fingerprint pin: %s\n' "$path" >&2
			return 1
		}
	fi
	actual=$(mktemp "${TMPDIR:-/tmp}/recovery-actual.XXXXXX") || return 2

	# Keyring files first: regular, owned as restored, one key each. The readable
	# map is the temp file; an unreadable or linked entry is a finding, never a
	# silently absent key.
	for dir in "$keyring"/*.asc; do
		[ -e "$dir" ] || [ -L "$dir" ] || continue
		name=${dir##*/}
		name=${name%.asc}
		if ! { valid_localpart "$name" && recovery_path -f "$dir" "$owner" 644; }; then
			printf '%s: the keyring entry is not an approved key file: %s\n' "$name" "$dir"
			findings=$((findings + 1))
			continue
		fi
		if ! fpr=$(recovery_fingerprint "$dir"); then
			printf '%s: the keyring file cannot be read as exactly one public key: %s\n' \
				"$name" "$dir"
			findings=$((findings + 1))
			continue
		fi
		if ! recovery_can_encrypt "$dir"; then
			printf '%s: the delivery key has no usable encryption key\n' "$name"
			findings=$((findings + 1))
		fi
		printf '%s|%s\n' "$name" "$fpr" >>"$actual"
	done
	# Consume keys only for approved, supplied mailbox records.

	# Applied mailbox records. Held approvals have no mailbox yet; every other
	# approved, provisioned account delivers and must have the key its record
	# names. Lapsed, suspended and closing accounts still receive mail.
	for dir in "$accounts_dir"/*; do
		[ -e "$dir" ] || [ -L "$dir" ] || continue
		name=${dir##*/}
		record="$dir/account.json"
		if ! { valid_localpart "$name" && recovery_path -d "$dir" "$owner" &&
			recovery_path -f "$record" "$owner" 640; }; then
			findings=$((findings + 1))
			continue
		fi
		line=$(jq -ers '
			if length != 1 then error("record count") else .[0] end |
			if (.username | type) != "string" or (.created_at | type) != "string" or
				(.created_at | length) == 0 or .version != 1 or
				(.hold_until != null and (.hold_until | type != "string" or length == 0)) or
				(.group != null and (.group | type != "string")) or
				(.mail_key != null and (.mail_key | type != "string" or
					(test("\\A([0-9a-fA-F]{40}|[0-9a-fA-F]{64})\\z") | not))) or
				(.decision != "approve" and .decision != "decline") or
				(.state != "active" and .state != "held" and .state != "lapsed" and
				 .state != "suspended" and .state != "closing") then error("shape")
			else [.username, (.hold_until // ""), .state, .decision, (.mail_key // "" | ascii_upcase)] | @tsv
			end' "$record" 2>/dev/null) || {
			printf '%s: the account record does not parse: %s\n' "$name" "$record"
			findings=$((findings + 1))
			continue
		}
		account=$(printf '%s\n' "$line" | cut -f1)
		[ "$account" = "$name" ] || {
			printf '%s: the account record names %s\n' "$name" "$account"
			findings=$((findings + 1))
		}
		hold=$(printf '%s\n' "$line" | cut -f2)
		state=$(printf '%s\n' "$line" | cut -f3)
		decision=$(printf '%s\n' "$line" | cut -f4)
		fpr=$(printf '%s\n' "$line" | cut -f5)
		if [ "$decision" != approve ] || [ -n "$hold" ] || [ "$state" = held ]; then
			continue
		fi
		if ! recovery_os_account "$name" "$passwd"; then
			printf '%s: the account record has no restored OS account; the mailbox cannot be declared restored\n' "$name"
			findings=$((findings + 1))
		fi
		if [ -z "$fpr" ]; then
			printf '%s: the applied mailbox has no recorded delivery fingerprint; delivery cannot be reconciled\n' "$name"
			findings=$((findings + 1))
		fi
		actual_fpr=$(awk -F'|' -v n="$name" '$1 == n { print $2; exit }' "$actual")
		printf '%s|\n' "$name" >>"$actual"
		if [ -z "$actual_fpr" ]; then
			printf '%s: the applied key %s is missing from the delivery keyring; delivery to this mailbox fails closed until it is restored\n' \
				"$name" "$fpr"
			findings=$((findings + 1))
		elif [ "$actual_fpr" != "$fpr" ]; then
			printf '%s: the account records %s and the keyring holds %s; delivery would encrypt to a key nobody approved\n' \
				"$name" "$fpr" "$actual_fpr"
			findings=$((findings + 1))
		fi
		# The accepted refresh is authority for WKD only. It still has to name
		# this account's current delivery key and instance, and every address it
		# carries still has to route here.
		recovery_refresh_verify "$store" "$keyring" "$virtuals" "$name" "$fpr" "$owner" || \
			findings=$((findings + 1))
	done

	# The reserved legacy operator account has no application record.
	if [ -n "$pin" ]; then
		actual_fpr=$(awk -F'|' '$1 == "oliver" { print $2; exit }' "$actual")
		if [ ! -e "$accounts_dir/oliver/account.json" ] && [ ! -L "$accounts_dir/oliver/account.json" ] &&
			[ "$pin" = "$actual_fpr" ] && recovery_os_account oliver "$passwd"; then
			printf 'oliver|\n' >>"$actual"
		else
			printf 'oliver: the restored key or OS mailbox does not match the legacy operator pin\n'
			findings=$((findings + 1))
		fi
	fi
	awk -F'|' '
		NF == 2 && $2 == "" { applied[$1] = 1; next }
		{ keys[$1] = 1 }
		END {
			for (key in keys) if (!applied[key]) {
				print key ": the keyring holds a key with no applied, provisioned mailbox"; bad = 1
			}
			exit bad
		}' "$actual" || findings=$((findings + 1))

	# Group records: the domain's accounts must exist and agree about membership.
	recovery_group_verify "$store" "$passwd" "$owner" || findings=$((findings + 1))

	rm -f "$actual"
	return $(( findings > 0 ))
}

# Verify the current accepted batch and any retained, still-authorized batches.
recovery_refresh_verify() (
	typeset store="$1" keyring="$2" virtuals="$3" name="$4" fpr="$5" owner="${6:-}"
	typeset record="$store/accounts/$name/account.json" state="$store/accounts/$name/wkd-refresh.json"
	typeset dir group group_instance='' instance batch rc=0
	if [ ! -e "$state" ] && [ ! -L "$state" ]; then
		# A status on the record with no root-only state is lost authority, not
		# "no refresh": the page would claim a batch the publisher cannot see.
		if jq -e '.wkd_refresh != null' "$record" >/dev/null 2>&1; then
			printf '%s: the account records an accepted WKD refresh but %s is missing\n' "$name" "$state"
			return 1
		fi
		return 0
	fi
	recovery_path -f "$state" "$owner" 600 || return 1
	dir=$(mktemp -d "${TMPDIR:-/tmp}/recovery-refresh.XXXXXX") || return 2
	trap 'rm -rf "$dir"' EXIT
	if ! jq -ce '
		def batch:
			.version == 1 and
			(.request | type == "string" and test("\\A[0-9A-HJKMNP-TV-Z]{26}\\z")) and
			(.primary | type == "string" and test("\\A([0-9A-F]{40}|[0-9A-F]{64})\\z")) and
			(.instance | type == "string" and length > 0) and
			(.digest | type == "string" and test("\\A[0-9a-f]{64}\\z")) and
			(.export | type == "string" and length > 0) and
			(.accepted_at | type == "string" and length > 0) and
			(.group_instance | . == null or type == "string") and
			(.authorization | . == null or (type == "object" and
				all(.intent, .session_binding, .signature_digest; type == "string" and length > 0))) and
			(.retired | . == null or type == "boolean") and
			(.addresses | type == "array" and length > 0 and length == (unique | length) and
				all(.[]; type == "string" and test("\\A[a-z0-9._+\\-]+@[a-z0-9.-]+\\z")));
		if (.previous != null and (.previous | type != "array")) then error("history shape") else . end |
		[del(.previous), ((.previous // [])[])] |
		if all(.[]; batch and (.previous == null)) and
			length == (map(.request) | unique | length) then .[]
		else error("shape") end' "$state" >"$dir/batches" 2>/dev/null; then
		printf '%s: the accepted WKD refresh state does not parse\n' "$name"
		return 1
	fi
	if ! jq -e --slurpfile refresh "$state" '.wkd_refresh |
		{request, addresses, accepted_at} == ($refresh[0] | {request, addresses, accepted_at})' \
		"$record" >/dev/null 2>&1; then
		printf '%s: accepted WKD refresh and account approval do not agree\n' "$name"
		return 1
	fi
	instance=$(jq -r '.created_at' "$record") || return 1
	group=$(jq -r '.group // ""' "$record") || return 1
	if [ -n "$group" ]; then
		valid_domain "$group" &&
			recovery_path -d "$store/groups" "$owner" &&
			recovery_path -d "$store/groups/$group" "$owner" &&
			recovery_path -f "$store/groups/$group/group.json" "$owner" || return 1
		group_instance=$(jq -er --arg name "$name" 'select(.accounts | index($name)) | .created_at // ""' \
			"$store/groups/$group/group.json") || return 1
	fi
	while IFS= read -r batch; do
		printf '%s\n' "$batch" >"$dir/batch" || return 2
		if jq -e '.retired == true' "$dir/batch" >/dev/null; then
			continue
		fi
		recovery_refresh_batch_verify "$dir/batch" "$dir/export" "$keyring/$name.asc" "$virtuals" \
			"$name" "$fpr" "$instance" "${group:-kyriakon.net}" "$group_instance" || rc=1
	done <"$dir/batches"
	return "$rc"
)

recovery_refresh_batch_verify() {
	typeset state="$1" export_body="$2" key="$3" virtuals="$4" name="$5" fpr="$6"
	typeset instance="$7" domain="$8" group_instance="$9"
	typeset digest address target addresses primary delivery_subkeys refresh_subkeys problems=0
	if ! jq -e --arg fpr "$fpr" --arg instance "$instance" --arg group "$group_instance" '
		.primary == $fpr and .instance == $instance and
		(.group_instance == null or .group_instance == $group)' "$state" >/dev/null; then
		printf '%s: the accepted WKD refresh names a stale key, mailbox or group instance\n' "$name"
		return 1
	fi
	digest=$(jq -r '.digest' "$state") || return 1
	primary=$(jq -r '.primary' "$state") || return 1
	jq -j '.export' "$state" >"$export_body" || return 1
	if [ "$(recovery_sha256 "$export_body")" != "$digest" ]; then
		printf '%s: the accepted WKD refresh export does not match its digest\n' "$name"
		problems=1
	fi
	[ "$(recovery_fingerprint "$export_body")" = "$primary" ] || {
		printf '%s: the accepted WKD refresh export is not the key it names\n' "$name"
		problems=1
	}
	# The export may add identities, not encryption material.
	if ! delivery_subkeys=$(recovery_subkeys "$key") ||
		! refresh_subkeys=$(recovery_subkeys "$export_body") ||
		[ "$delivery_subkeys" != "$refresh_subkeys" ] ||
		! recovery_can_encrypt "$export_body"; then
		printf '%s: the accepted WKD refresh changes subkey material or cannot encrypt\n' "$name"
		problems=1
	fi
	addresses=$(jq -r '.addresses[]' "$state") || return 1
	while IFS= read -r address; do
		target=$(LC_ALL=C awk -v address="$address" '
			/^[ \t]*#/ { next }
			{
				sub(/^[ \t]+/, "")
				match($0, /^[^: \t]+/)
				if (tolower(substr($0, 1, RLENGTH)) != address) next
				n++
				sub(/^[^: \t]+[ \t]*:?[ \t]*/, "")
				sub(/[ \t]+$/, "")
				value = $0
			}
			END { if (n == 1) { sub(/\+.*/, "", value); print value } }' "$virtuals")
		if ! { [ "${address#*@}" = "$domain" ] && [ "${#address}" -le 254 ] &&
			grep -qxF "$domain" "${virtuals%/*}/mail_domains"; }; then
			printf '%s: the accepted WKD refresh has no eligible hosted address: %s\n' "$name" "$address"
			problems=1
		fi
		if [ "$target" != "$name" ]; then
			printf '%s: the accepted WKD refresh names %s, which is not routed to this mailbox%s; that address is withheld, not resurrected\n' \
				"$name" "$address" "${target:+ (routed to $target)}"
			problems=1
		fi
		recovery_uid_matches "$export_body" "$address" || {
			printf '%s: the accepted WKD refresh names %s, which no User ID on the exported key carries\n' \
				"$name" "$address"
			problems=1
		}
	done <<EOF
$addresses
EOF
	return "$problems"
}

# recovery_group_verify <store> <passwd>: group records and the accounts they
# name. A domain record whose mailbox has no record or no OS account would make
# the publisher drop that address without saying so.
recovery_group_verify() {
	typeset store="$1" passwd="$2" owner="${3:-}" dir record domain line account member
	typeset members site_owner gfail=0
	[ -e "$store/groups" ] || [ -L "$store/groups" ] || return 0
	recovery_path -d "$store/groups" "$owner" || return 1
	for dir in "$store/groups"/*; do
		[ -e "$dir" ] || [ -L "$dir" ] || continue
		record="$dir/group.json"
		domain=${dir##*/}
		if ! { valid_domain "$domain" && recovery_path -d "$dir" "$owner" &&
			recovery_path -f "$record" "$owner" 640; }; then
			gfail=$((gfail + 1))
			continue
		fi
		line=$(jq -er '
			if (.domain | type) != "string" or (.accounts | type) != "array"
				or (.site_owner | type) != "string"
				or any(.accounts[]; type != "string" or (test("\\A[a-z0-9]([a-z0-9-]{0,29}[a-z0-9])?\\z") | not))
				or (.accounts | length != (unique | length))
				or (.site_owner as $owner | .accounts | index($owner) == null) then error("shape")
			else .domain end' "$record" 2>/dev/null) || {
			printf '%s: the group record does not parse: %s\n' "$domain" "$record"
			gfail=$((gfail + 1))
			continue
		}
		[ "$line" = "$domain" ] || {
			printf '%s: the group record names %s\n' "$domain" "$line"
			gfail=$((gfail + 1))
		}
		site_owner=$(jq -r '.site_owner // ""' "$record")
		members=$(mktemp "${TMPDIR:-/tmp}/recovery-members.XXXXXX") || return 2
		jq -r '.accounts[]' "$record" >"$members" 2>/dev/null || {
			rm -f "$members"
			return 2
		}
		while IFS= read -r member; do
			[ -n "$member" ] || continue
			if [ ! -f "$store/accounts/$member/account.json" ]; then
				printf '%s: the group names mailbox %s, which has no restored account record\n' "$domain" "$member"
				gfail=$((gfail + 1))
				continue
			fi
			account=$(jq -r '.group // ""' "$store/accounts/$member/account.json" 2>/dev/null)
			[ "$account" = "$domain" ] || {
				printf '%s: mailbox %s records group "%s"\n' "$domain" "$member" "$account"
				gfail=$((gfail + 1))
			}
			recovery_os_account "$member" "$passwd" || {
				printf '%s: mailbox %s has no restored OS account\n' "$domain" "$member"
				gfail=$((gfail + 1))
			}
		done <"$members"
		rm -f "$members"
		valid_localpart "$site_owner" || gfail=$((gfail + 1))
	done
	return $(( gfail > 0 ))
}

# recovery_wkd_verify <public_root> [owner]: structural check of every WKD
# domain whose enable marker is present. A missing tree is a disabled release,
# not a failure. This never treats the files as authority; recovery_verify and
# recovery_refresh_verify do that from the account records and the keyring.
recovery_wkd_verify() {
	typeset public="$1" owner="${2:-}" root dir generation entry mode
	typeset wfail=0
	root="$public/wkd"
	[ -e "$root" ] || [ -L "$root" ] || return 0
	recovery_path -d "$public" "$owner" &&
		recovery_path -d "$root" "$owner" 755 || return 1
	for dir in "$root"/*; do
		[ -e "$dir" ] || [ -L "$dir" ] || continue
		if ! recovery_path -d "$dir" "$owner" 755; then
			wfail=$((wfail + 1))
			continue
		fi
		[ -e "$dir/enabled" ] || [ -L "$dir/enabled" ] || continue
		if ! recovery_path -f "$dir/enabled" "$owner" 644; then
			wfail=$((wfail + 1))
		fi
		# Enabled but no active pointer is an unavailable view, not stale data.
		[ -e "$dir/active" ] || [ -L "$dir/active" ] || continue
		if ! recovery_path -f "$dir/active" "$owner" 644; then
			wfail=$((wfail + 1))
			continue
		fi
		generation=$(jq -er '.generation | strings' "$dir/active" 2>/dev/null) || generation=''
		case "$generation" in
		'' | *[!0-9A-HJKMNP-TV-Z]*) generation='' ;;
		esac
		if [ -z "$generation" ] || [ "${#generation}" -ne 26 ]; then
			printf 'WKD %s: the active pointer names no valid generation\n' "${dir##*/}"
			wfail=$((wfail + 1))
			continue
		fi
		if ! recovery_path -d "$dir/$generation" "$owner" 755; then
			wfail=$((wfail + 1))
			continue
		fi
		for entry in "$dir/$generation"/*; do
			[ -e "$entry" ] || [ -L "$entry" ] || continue
			if ! recovery_path -f "$entry" "$owner" 644; then
				wfail=$((wfail + 1))
				continue
			fi
			case "$entry" in
			*.json)
				jq -e '(.account | type) == "string" and (.instance | type) == "string"
					and (.source | type) == "object"' "$entry" >/dev/null 2>&1 || {
					printf 'WKD %s: %s is not a generation entry\n' "${dir##*/}" "${entry##*/}"
					wfail=$((wfail + 1))
				}
				;;
			esac
		done
	done
	return $(( wfail > 0 ))
}

# recovery_wkd_invalidate <public_root> [store_root]
#
# Remove every prepared publication: the active pointer, abandoned pointers and
# generation directories, keeping the enable marker so the publisher rebuilds.
# The next drain pass builds a fresh generation from the authority the restore
# just verified. With a store root, the account records' published_generation
# claim is cleared too, because the generation it named is gone. Run this before
# the drain starts: the account rewrite is outside the store's own lock, which is
# safe only while nothing else is writing.
recovery_wkd_invalidate() {
	typeset public="$1" store="${2:-}" owner="${3:-}" root dir name path removed=0
	typeset mode ownership
	root="$public/wkd"
	if [ -e "$root" ] || [ -L "$root" ]; then
		recovery_path -d "$public" "$owner" &&
			recovery_path -d "$root" "$owner" 755 || return 1
	fi
	for dir in "$root"/*; do
		[ -e "$dir" ] || [ -L "$dir" ] || continue
		recovery_path -d "$dir" "$owner" 755 || return 1
		for path in "$dir/active" "$dir"/.active-* "$dir"/*; do
			[ -e "$path" ] || [ -L "$path" ] || continue
			name=${path##*/}
			if [ "$name" = active ]; then
				rm -f "$path" || return 1
				printf 'WKD %s: removed the pre-restore active pointer\n' "${dir##*/}"
				removed=$((removed + 1))
			elif [ "$name" = enabled ]; then
				continue
			elif [ "${#name}" -eq 26 ] && ! printf '%s' "$name" | grep -q '[^0-9A-HJKMNP-TV-Z]'; then
				if [ -L "$path" ]; then
					rm -f "$path" || return 1
				else
					rm -rf "$path" || return 1
				fi
				printf 'WKD %s: removed the pre-restore generation %s\n' "${dir##*/}" "$name"
				removed=$((removed + 1))
			elif [ "${name#.active-}" != "$name" ] &&
				[ "${#name}" -eq 34 ]; then
				rm -f "$path" || return 1
				printf 'WKD %s: removed an abandoned active pointer\n' "${dir##*/}"
				removed=$((removed + 1))
			fi
		done
	done
	if [ -n "$store" ] && [ -d "$store/accounts" ]; then
		for dir in "$store/accounts"/*; do
			[ -e "$dir" ] || [ -L "$dir" ] || continue
			recovery_path -d "$dir" "$owner" &&
				recovery_path -f "$dir/account.json" "$owner" || return 1
			jq -e '.wkd_refresh.published_generation != null' "$dir/account.json" \
				>/dev/null 2>&1 || continue
			path="$dir/account.json"
			mode=$(stat -f '%Lp' "$path") || return 1
			ownership=''
			if [ "$(id -u)" -eq 0 ]; then
				ownership=$(stat -f '%Su:%Sg' "$path") || return 1
			fi
			# shellcheck disable=SC2329 # invoked by write_atomic
			recovery_clear_published_claim() {
				jq 'del(.wkd_refresh.published_generation)' "$path"
			}
			write_atomic "$path" "$ownership" "0$mode" recovery_clear_published_claim || return 1
			printf '%s: cleared the stale published WKD generation\n' "${dir##*/}"
		done
	fi
	[ "$removed" -gt 0 ] || printf 'WKD: no prepared generation was present\n'
	return 0
}
