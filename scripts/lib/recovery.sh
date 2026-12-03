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
	out=$(gpg --batch --with-colons --show-keys "$1" 2>/dev/null) || return 0
	printf '%s\n' "$out" | awk -F: '
		$1 == "pub" { pubs++ }
		$1 == "fpr" && !seen { print $10; seen = 1 }
		END { exit !(pubs == 1) }'
}

# recovery_encryption_subkeys <file>: the fingerprints of the encryption-capable
# subkeys, sorted. A refresh export may add identities but must carry the same
# material delivery already uses.
recovery_encryption_subkeys() {
	gpg --batch --with-colons --show-keys "$1" 2>/dev/null | awk -F: '
		$1 == "sub" && $12 ~ /e/ { want = 1; next }
		$1 == "fpr" && want { print $10; want = 0 }' | LC_ALL=C sort
}

# recovery_uid_matches <file> <address>: whether the key file carries a User ID
# naming exactly that mailbox. This is the shell side of the publisher's
# uid_matches: the whole UID, or the angle address, case-insensitive.
recovery_uid_matches() {
	gpg --batch --with-colons --show-keys "$1" 2>/dev/null | awk -F: -v want="$2" '
		BEGIN { want = tolower(want) }
		$1 == "uid" {
			uid = tolower($10)
			if (uid == want) found = 1
			else if (uid ~ ("<" want ">$")) found = 1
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
		fpr=$(recovery_fingerprint "$path")
		[ -n "$fpr" ] || continue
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
	typeset record="$1" actual="$2" rec act joined line name want got rc=0
	rec=$(mktemp "${TMPDIR:-/tmp}/recovery-record.XXXXXX") || return 2
	act=$(mktemp "${TMPDIR:-/tmp}/recovery-actual.XXXXXX") || {
		rm -f "$rec"
		return 2
	}
	joined="$rec.joined"
	if ! jq -e '.version == 1 and .complete == true' "$record" >/dev/null 2>&1; then
		printf 'the recovery record is not a complete version 1 inventory: %s\n' "$record"
		rm -f "$rec" "$act"
		return 1
	fi
	if ! jq -r '.accounts[] | [.account, .fingerprint] | join("|")' "$record" \
		| LC_ALL=C sort >"$rec"; then
		rm -f "$rec" "$act"
		return 2
	fi
	if ! jq -r '.accounts[] | [.account, .fingerprint] | join("|")' "$actual" \
		| LC_ALL=C sort >"$act"; then
		rm -f "$rec" "$act"
		return 2
	fi
	if ! join -t '|' -a 1 -a 2 -e '' -o '0,1.2,2.2' "$rec" "$act" >"$joined"; then
		rm -f "$rec" "$act" "$joined"
		return 2
	fi
	while IFS='|' read -r name want got; do
		[ -n "$name" ] || continue
		if [ -z "$got" ]; then
			printf '%s: the recovery record has a key the snapshot does not: %s. This is a change after the snapshot; reconcile it from trusted current evidence before starting the mailbox.\n' \
				"$name" "$want"
			rc=1
		elif [ -z "$want" ]; then
			printf '%s: the snapshot has a key the recovery record does not: %s. Decide whether this account is a change after the snapshot; do not publish it as restored.\n' \
				"$name" "$got"
			rc=1
		elif [ "$want" != "$got" ]; then
			printf '%s: the recovery record names %s and the snapshot holds %s. The key changed after the snapshot; reconcile it before starting the mailbox.\n' \
				"$name" "$want" "$got"
			rc=1
		fi
	done <"$joined"
	rm -f "$rec" "$act" "$joined"
	return "$rc"
}

# recovery_verify <store_root> <keyring_dir> <virtuals> <passwd> [owner]
#
# Print one line per unreconciled fact and return 1; return 0 only when the
# restored authority is whole. `owner` is the ownership the live restore must
# carry (root); empty skips the ownership half for a fixture run by a normal
# account.
recovery_verify() {
	typeset store="$1" keyring="$2" virtuals="$3" passwd="$4" owner="${5:-}"
	typeset findings=0 record name dir fpr mode accounts_dir account line
	typeset hold state decision actual actual_fpr

	# A missing store is not an empty installation. The restore has to say the
	# account state was not carried, not pass as a clean box.
	if [ ! -d "$store/accounts" ]; then
		printf 'no account state at %s/accounts; a missing directory is not an empty installation\n' "$store"
		return 1
	fi
	if [ ! -f "$virtuals" ]; then
		printf 'no restored address table at %s\n' "$virtuals"
		return 1
	fi
	[ -f "$passwd" ] || {
		printf 'no restored account database at %s\n' "$passwd"
		return 1
	}

	# The keyring itself: an empty keyring is valid only when there is genuinely
	# no applied mailbox, and the records below decide that.
	if [ ! -d "$keyring" ]; then
		printf 'no delivery keyring at %s; a missing keyring is not an empty installation\n' "$keyring"
		return 1
	fi
	actual=$(mktemp "${TMPDIR:-/tmp}/recovery-actual.XXXXXX") || return 2
	if [ -n "$owner" ]; then
		mode=$(stat -f '%Lp' "$keyring")
		[ "$mode" = 755 ] || {
			printf 'the delivery keyring %s is mode %s, not 0755\n' "$keyring" "$mode"
			findings=$((findings + 1))
		}
		[ "$(stat -f '%Su' "$keyring")" = "$owner" ] || {
			printf 'the delivery keyring %s is owned by %s, not %s\n' \
				"$keyring" "$(stat -f '%Su' "$keyring")" "$owner"
			findings=$((findings + 1))
		}
	fi

	# Keyring files first: regular, owned as restored, one key each. The readable
	# map is the temp file; an unreadable or linked entry is a finding, never a
	# silently absent key.
	for dir in "$keyring"/*.asc; do
		[ -e "$dir" ] || [ -L "$dir" ] || continue
		name=${dir##*/}
		name=${name%.asc}
		if [ -L "$dir" ] || [ ! -f "$dir" ]; then
			printf '%s: the keyring entry is not a regular file: %s\n' "$name" "$dir"
			findings=$((findings + 1))
			continue
		fi
		if [ -n "$owner" ]; then
			[ "$(stat -f '%Su' "$dir")" = "$owner" ] || {
				printf '%s: the keyring file is owned by %s, not %s\n' \
					"$name" "$(stat -f '%Su' "$dir")" "$owner"
				findings=$((findings + 1))
			}
			mode=$(stat -f '%Lp' "$dir")
			[ "$mode" = 644 ] || {
				printf '%s: the keyring file is mode %s, not 0644\n' "$name" "$mode"
				findings=$((findings + 1))
			}
		fi
		fpr=$(recovery_fingerprint "$dir")
		if [ -z "$fpr" ]; then
			printf '%s: the keyring file cannot be read as exactly one public key: %s\n' \
				"$name" "$dir"
			findings=$((findings + 1))
			continue
		fi
		printf '%s|%s\n' "$name" "$fpr" >>"$actual"
	done
	LC_ALL=C sort -o "$actual" "$actual"

	# Applied mailbox records. Held approvals have no mailbox yet; every other
	# approved, provisioned account delivers and must have the key its record
	# names. Lapsed, suspended and closing accounts still receive mail.
	accounts_dir="$store/accounts"
	if [ -n "$owner" ]; then
		[ "$(stat -f '%Su' "$accounts_dir")" = "$owner" ] || {
			printf 'the account state directory is owned by %s, not %s\n' \
				"$(stat -f '%Su' "$accounts_dir")" "$owner"
			findings=$((findings + 1))
		}
		mode=$(stat -f '%Lp' "$accounts_dir")
		[ $(( 0$mode & 022 )) -eq 0 ] || {
			printf 'the account state directory is mode %s, so it is group- or other-writable\n' "$mode"
			findings=$((findings + 1))
		}
	fi
	for dir in "$accounts_dir"/*; do
		[ -d "$dir" ] || continue
		record="$dir/account.json"
		[ -f "$record" ] || continue
		name=${dir##*/}
		if [ -L "$record" ]; then
			printf '%s: the account record is a link\n' "$name"
			findings=$((findings + 1))
			continue
		fi
		if [ -n "$owner" ]; then
			[ "$(stat -f '%Su' "$record")" = "$owner" ] || {
				printf '%s: the account record is owned by %s, not %s\n' \
					"$name" "$(stat -f '%Su' "$record")" "$owner"
				findings=$((findings + 1))
			}
			mode=$(stat -f '%Lp' "$record")
			[ $(( 0$mode & 022 )) -eq 0 ] || {
				printf '%s: the account record is mode %s, which is group- or other-writable\n' \
					"$name" "$mode"
				findings=$((findings + 1))
			}
		fi
		line=$(jq -er '
			if (.username | type) != "string" or (.username | length) == 0 then
				error("no username")
			else
				[.username, (.hold_until // ""), (.state // ""),
				 (.decision // ""), (.mail_key // ""), (.group // ""),
				 (.created_at // "")] | @tsv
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
		if ! grep -q "^$name:" "$passwd"; then
			printf '%s: the account record has no restored OS account; the mailbox cannot be declared restored\n' "$name"
			findings=$((findings + 1))
		fi
		if [ -z "$fpr" ]; then
			printf '%s: the applied mailbox has no recorded delivery fingerprint; delivery cannot be reconciled\n' "$name"
			findings=$((findings + 1))
			continue
		fi
		actual_fpr=$(awk -F'|' -v n="$name" '$1 == n { print $2; exit }' "$actual")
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

	# A key with no applied record is not a restore of an approved mailbox.
	while IFS='|' read -r name fpr; do
		[ -n "$name" ] || continue
		[ -f "$accounts_dir/$name/account.json" ] || {
			printf '%s: the keyring holds a key with no restored account record\n' "$name"
			findings=$((findings + 1))
		}
	done <"$actual"

	# Group records: the domain's accounts must exist and agree about membership.
	recovery_group_verify "$store" "$passwd" "$owner" || findings=$((findings + 1))

	rm -f "$actual"
	return $(( findings > 0 ))
}

# recovery_refresh_verify <store> <keyring> <virtuals> <account> <fingerprint>
# Re-verify one accepted refresh batch against the restored keyring and routes.
# The publisher withholds the whole batch when any address fails, so this fails
# the account's WKD reconciliation rather than only that address.
recovery_refresh_verify() {
	typeset store="$1" keyring="$2" virtuals="$3" name="$4" fpr="$5" owner="${6:-}"
	typeset state="$store/accounts/$name/wkd-refresh.json" line export_body digest
	typeset primary instance want address target addresses problems=0
	if [ ! -e "$state" ] && [ ! -L "$state" ]; then
		# A status on the record with no root-only state is lost authority, not
		# "no refresh": the page would claim a batch the publisher cannot see.
		if jq -e '.wkd_refresh != null' "$store/accounts/$name/account.json" >/dev/null 2>&1; then
			printf '%s: the account records an accepted WKD refresh but %s is missing\n' "$name" "$state"
			return 1
		fi
		return 0
	fi
	if [ -L "$state" ] || [ ! -f "$state" ]; then
		printf '%s: the accepted WKD refresh state is not a regular file: %s\n' "$name" "$state"
		return 1
	fi
	if [ -n "$owner" ]; then
		if [ "$(stat -f '%Su' "$state")" != "$owner" ] ||
			[ "$(stat -f '%Lp' "$state")" != 600 ]; then
			printf '%s: the accepted WKD refresh state must be %s-only mode 0600\n' "$name" "$owner"
			return 1
		fi
	fi
	line=$(jq -er '
		if .version != 1 then error("version")
		elif (.primary | type) != "string" or (.instance | type) != "string"
			or (.digest | type) != "string" or (.export | type) != "string"
			or (.addresses | type) != "array" or (.addresses | length) == 0 then
			error("shape")
		else [.primary, .instance, .digest] | @tsv end' "$state" 2>/dev/null) || {
		printf '%s: the accepted WKD refresh state does not parse\n' "$name"
		return 1
	}
	primary=$(printf '%s\n' "$line" | cut -f1)
	instance=$(printf '%s\n' "$line" | cut -f2)
	digest=$(printf '%s\n' "$line" | cut -f3)
	if [ "$primary" != "$fpr" ]; then
		printf '%s: the accepted WKD refresh names key %s but the mailbox delivers with %s; the batch is stale\n' \
			"$name" "$primary" "$fpr"
		problems=1
	fi
	want=$(jq -r '.created_at // ""' "$store/accounts/$name/account.json")
	if [ "$instance" != "$want" ]; then
		printf '%s: the accepted WKD refresh names instance %s but the account is %s; the batch is stale\n' \
			"$name" "$instance" "${want:-unrecorded}"
		problems=1
	fi
	export_body="$state.export.$$"
	jq -j '.export' "$state" >"$export_body" 2>/dev/null || {
		printf '%s: the accepted WKD refresh export cannot be read\n' "$name"
		rm -f "$export_body"
		return 1
	}
	if [ "$(recovery_sha256 "$export_body")" != "$digest" ]; then
		printf '%s: the accepted WKD refresh export does not match its digest\n' "$name"
		problems=1
	fi
	[ "$(recovery_fingerprint "$export_body")" = "$primary" ] || {
		printf '%s: the accepted WKD refresh export is not the key it names\n' "$name"
		problems=1
	}
	# The export may add identities, not encryption material.
	if [ "$(recovery_encryption_subkeys "$export_body")" != \
		"$(recovery_encryption_subkeys "$keyring/$name.asc")" ]; then
		printf '%s: the accepted WKD refresh export carries encryption subkeys delivery does not use\n' "$name"
		problems=1
	fi
	addresses=$(mktemp "${TMPDIR:-/tmp}/recovery-addresses.XXXXXX") || {
		rm -f "$export_body"
		return 1
	}
	jq -r '.addresses[]' "$state" 2>/dev/null >"$addresses" || {
		printf '%s: the accepted WKD refresh address list cannot be read\n' "$name"
		rm -f "$export_body" "$addresses"
		return 1
	}
	while IFS= read -r address; do
		[ -n "$address" ] || continue
		target=$(awk -F: -v a="$address" '
			{ key = $1; gsub(/^[ \t]+|[ \t]+$/, "", key)
			  if (tolower(key) != tolower(a)) next
			  value = $2; gsub(/^[ \t]+|[ \t]+$/, "", value); print value; exit }' \
			"$virtuals")
		target=${target%%+*}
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
	done <"$addresses"
	rm -f "$addresses" "$export_body"
	return "$problems"
}

# recovery_group_verify <store> <passwd>: group records and the accounts they
# name. A domain record whose mailbox has no record or no OS account would make
# the publisher drop that address without saying so.
recovery_group_verify() {
	typeset store="$1" passwd="$2" owner="${3:-}" dir record domain line account member
	typeset members site_owner gfail=0 mode
	[ -d "$store/groups" ] || return 0
	for dir in "$store/groups"/*; do
		[ -d "$dir" ] || continue
		record="$dir/group.json"
		[ -f "$record" ] || continue
		domain=${dir##*/}
		if [ -n "$owner" ]; then
			[ "$(stat -f '%Su' "$dir")" = "$owner" ] || {
				printf '%s: the group record directory is owned by %s, not %s\n' \
					"$domain" "$(stat -f '%Su' "$dir")" "$owner"
				gfail=$((gfail + 1))
			}
			mode=$(stat -f '%Lp' "$dir")
			[ $(( 0$mode & 022 )) -eq 0 ] || {
				printf '%s: the group record directory is group- or other-writable (mode %s)\n' \
					"$domain" "$mode"
				gfail=$((gfail + 1))
			}
			[ "$(stat -f '%Su' "$record")" = "$owner" ] || {
				printf '%s: the group record is owned by %s, not %s\n' \
					"$domain" "$(stat -f '%Su' "$record")" "$owner"
				gfail=$((gfail + 1))
			}
			mode=$(stat -f '%Lp' "$record")
			[ $(( 0$mode & 022 )) -eq 0 ] || {
				printf '%s: the group record is group- or other-writable (mode %s)\n' \
					"$domain" "$mode"
				gfail=$((gfail + 1))
			}
		fi
		line=$(jq -er '
			if (.domain | type) != "string" or (.accounts | type) != "array"
				or (.site_owner | type) != "string" then error("shape")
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
			grep -q "^$member:" "$passwd" || {
				printf '%s: mailbox %s has no restored OS account\n' "$domain" "$member"
				gfail=$((gfail + 1))
			}
		done <"$members"
		rm -f "$members"
		if [ -n "$site_owner" ] && [ ! -f "$store/accounts/$site_owner/account.json" ]; then
			printf '%s: the site owner %s has no restored account record\n' "$domain" "$site_owner"
			gfail=$((gfail + 1))
		fi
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
	[ -d "$root" ] || return 0
	for dir in "$root"/*; do
		[ -d "$dir" ] || continue
		[ -e "$dir/enabled" ] || [ -L "$dir/enabled" ] || continue
		if [ -L "$dir" ] || [ ! -d "$dir" ]; then
			printf 'WKD %s: the domain is not a directory\n' "${dir##*/}"
			wfail=$((wfail + 1))
			continue
		fi
		if [ -n "$owner" ]; then
			[ "$(stat -f '%Su' "$dir")" = "$owner" ] || {
				printf 'WKD %s: the domain directory is owned by %s, not %s\n' \
					"${dir##*/}" "$(stat -f '%Su' "$dir")" "$owner"
				wfail=$((wfail + 1))
			}
			mode=$(stat -f '%Lp' "$dir")
			[ "$mode" = 755 ] || {
				printf 'WKD %s: the domain directory is mode %s, not 0755\n' "${dir##*/}" "$mode"
				wfail=$((wfail + 1))
			}
		fi
		for entry in enabled active; do
			if [ "$entry" = active ] && [ ! -e "$dir/$entry" ]; then
				printf 'WKD %s: enabled with no active generation\n' "${dir##*/}"
				wfail=$((wfail + 1))
				continue
			fi
			[ -e "$dir/$entry" ] || continue
			if [ -L "$dir/$entry" ] || [ ! -f "$dir/$entry" ]; then
				printf 'WKD %s: %s is not a regular file\n' "${dir##*/}" "$entry"
				wfail=$((wfail + 1))
				continue
			fi
			if [ -n "$owner" ]; then
				[ "$(stat -f '%Su' "$dir/$entry")" = "$owner" ] || {
					printf 'WKD %s: %s is owned by %s, not %s\n' \
						"${dir##*/}" "$entry" "$(stat -f '%Su' "$dir/$entry")" "$owner"
					wfail=$((wfail + 1))
				}
				mode=$(stat -f '%Lp' "$dir/$entry")
				[ "$mode" = 644 ] || {
					printf 'WKD %s: %s is mode %s, not 0644\n' "${dir##*/}" "$entry" "$mode"
					wfail=$((wfail + 1))
				}
			fi
		done
		generation=$(jq -r '.generation // empty' "$dir/active" 2>/dev/null)
		case "$generation" in
		'' | *[!0-9A-HJKMNP-TV-Z]*) generation='' ;;
		esac
		if [ -z "$generation" ] || [ "${#generation}" -ne 26 ]; then
			printf 'WKD %s: the active pointer names no valid generation\n' "${dir##*/}"
			wfail=$((wfail + 1))
			continue
		fi
		[ -d "$dir/$generation" ] || {
			printf 'WKD %s: the active generation %s is missing\n' "${dir##*/}" "$generation"
			wfail=$((wfail + 1))
			continue
		}
		if [ -n "$owner" ]; then
			[ "$(stat -f '%Su' "$dir/$generation")" = "$owner" ] || {
				printf 'WKD %s: generation %s is owned by %s, not %s\n' \
					"${dir##*/}" "$generation" "$(stat -f '%Su' "$dir/$generation")" "$owner"
				wfail=$((wfail + 1))
			}
			mode=$(stat -f '%Lp' "$dir/$generation")
			[ "$mode" = 755 ] || {
				printf 'WKD %s: generation %s is mode %s, not 0755\n' \
					"${dir##*/}" "$generation" "$mode"
				wfail=$((wfail + 1))
			}
		fi
		for entry in "$dir/$generation"/*; do
			[ -e "$entry" ] || continue
			if [ -L "$entry" ] || [ ! -f "$entry" ]; then
				printf 'WKD %s: a generation entry is not a regular file: %s\n' \
					"${dir##*/}" "${entry##*/}"
				wfail=$((wfail + 1))
				continue
			fi
			if [ -n "$owner" ]; then
				[ "$(stat -f '%Su' "$entry")" = "$owner" ] || {
					printf 'WKD %s: %s is owned by %s, not %s\n' \
						"${dir##*/}" "${entry##*/}" "$(stat -f '%Su' "$entry")" "$owner"
					wfail=$((wfail + 1))
				}
				mode=$(stat -f '%Lp' "$entry")
				[ "$mode" = 644 ] || {
					printf 'WKD %s: %s is mode %s, not 0644\n' \
						"${dir##*/}" "${entry##*/}" "$mode"
					wfail=$((wfail + 1))
				}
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
	typeset public="$1" store="${2:-}" root dir name path removed=0
	typeset mode record_owner record_group
	root="$public/wkd"
	[ -d "$root" ] || return 0
	for dir in "$root"/*; do
		if [ -L "$dir" ] || [ ! -d "$dir" ]; then
			continue
		fi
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
				[ "${#name}" -eq 33 ] && [ "${name#.active-}" != "" ]; then
				rm -f "$path" || return 1
				printf 'WKD %s: removed an abandoned active pointer\n' "${dir##*/}"
				removed=$((removed + 1))
			fi
		done
	done
	if [ -n "$store" ] && [ -d "$store/accounts" ]; then
		for dir in "$store/accounts"/*; do
			[ -f "$dir/account.json" ] || continue
			jq -e '.wkd_refresh.published_generation != null' "$dir/account.json" \
				>/dev/null 2>&1 || continue
			path="$dir/account.json"
			name="$path.new.$$"
			mode=$(stat -f '%Lp' "$path")
			record_owner=$(stat -f '%Su' "$path")
			record_group=$(stat -f '%Sg' "$path")
			jq 'del(.wkd_refresh.published_generation)' "$path" >"$name" || {
				rm -f "$name"
				return 1
			}
			chmod "0$mode" "$name" || {
				rm -f "$name"
				return 1
			}
			[ "$(id -u)" -eq 0 ] &&
				chown "$record_owner:$record_group" "$name" 2>/dev/null || true
			mv "$name" "$path" || {
				rm -f "$name"
				return 1
			}
			printf '%s: cleared the stale published WKD generation\n' "${dir##*/}"
		done
	fi
	[ "$removed" -gt 0 ] || printf 'WKD: no prepared generation was present\n'
	return 0
}
