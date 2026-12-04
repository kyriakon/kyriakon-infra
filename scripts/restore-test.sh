#!/bin/ksh
# restore-test.sh — weekly automated restore test against the storage box.
#
# Runs on a SEPARATE read-only machine (never the live mail box): it restores the
# newest snapshot, pinned by id for the whole run, and verifies the output,
# proving the repo is readable, the data decryptable, and the files actually
# restorable to working state — the things a green `restic backup` does not prove
# (research §5). The test machine talks only to the storage box over SFTP; it
# never touches the live box.
#
# Requires (pkg_add restic jq git gnupg) plus:
#   RESTIC_REPOSITORY       sftp:… (a read-only sub-account restricted to the repo)
#   RESTIC_PASSWORD_FILE    mode-0600 password file (offline copy of the key)
#   RESTORE_SNAPSHOT_ID     snapshot the caller pinned and sized the scratch for
#                           (optional; default: the newest snapshot)
#   HEALTHCHECKS_URL        Healthchecks ping URL (optional). Failure pings /fail.
#   SNAPSHOT_MAX_AGE_HOURS  staleness bound (default 30 — nightly cadence + margin)
#   RESTORE_TARGET_ROOT     scratch root (default /var/restore-test)
#   RESTORE_RECOVERY_RECORD optional off-box key inventory to compare with
#                           (the operator's last-good.json); a difference is a
#                           change after the snapshot and fails the run
#
# Verification order (spec §26): snapshot-recency → check → full restore → canary
# byte-identical + Maildir-is-PGP-ciphertext + git fsck + stats count + the
# control store, account database and generated configs present → restored
# delivery authority → node count before invalidating the scratch WKD view →
# HC ping. This test never authorizes service startup.

set -euo pipefail

script_dir="$(dirname "$0")"
if [ ! -f "$script_dir/lib.sh" ]; then
	printf '%s: lib.sh is not in %s. Install the two files together, as lib.sh describes.\n' \
		"$0" "$script_dir" >&2
	exit 1
fi

# shellcheck disable=SC1091 # lib.sh resolves at runtime from this script's dir
. "$script_dir/lib.sh"

# The live pass's required environment is checked after the --self-test
# dispatch below: the guard's fixtures need no repository and no key file.

# restic caches repository metadata under $HOME, and cron hands these scripts
# HOME=/var/log, so the cache would sit in the log directory instead. All three
# run as root.
: "${RESTIC_CACHE_DIR:=/root/.cache/restic}"
export RESTIC_CACHE_DIR

# Every restic call here passes --no-lock. This runs on the weekly test machine
# against a read-only storage sub-account, so it cannot create the lock file that
# snapshots, check, restore and stats otherwise write: without the flag each of
# them fails with "unable to create lock in backend". The sub-account is
# deliberate, since read-only means a fault on the test machine cannot delete the
# backups it exists to verify.

snapshot_max_age_hours="${SNAPSHOT_MAX_AGE_HOURS:-30}"
target_root="${RESTORE_TARGET_ROOT:-/var/restore-test}"
target="$target_root/$(date +%F)"

# Expansion happens when the trap runs, so an unset HEALTHCHECKS_URL must not be
# fatal here: under `set -u` it made the error handler itself die with "parameter
# not set", which replaced the real failure message with a shell error.
trap 'hc_fail "${HEALTHCHECKS_URL:-}"' ERR

die() {
	printf '%s\n' "$1" >&2
	hc_fail "${HEALTHCHECKS_URL:-}"
}

# maildir_ciphertext_ok <file>: a restored message is the RFC 3156 envelope this
# platform writes — the multipart/encrypted Content-Type on its first line — with
# the PGP armor inside it. A plaintext message that merely quotes the armor line
# fails the first test, and one with no armor fails the second.
maildir_ciphertext_ok() {
	head -n 1 "$1" | grep -q '^Content-Type: multipart/encrypted;' || return 1
	# One awk process opens the file itself and reads it to EOF: no writer that
	# can take SIGPIPE when the matcher stops early. Comparing the whole line,
	# with an optional trailing CR, keeps the exact-line and CRLF behavior.
	LC_ALL=C awk -v cr="$(printf '\r')" -v marker='-----BEGIN PGP MESSAGE-----' '
		$0 == marker || $0 == marker cr { found = 1 }
		END { exit !found }
	' "$1" || return 1
	return 0
}

# count_nodes <root>: every node under root, directories included, one per NUL
# byte. A member-uploaded filename may contain a newline, which `find | wc -l`
# split into two and made the snapshot comparison fail by one.
count_nodes() {
	find "$1" -mindepth 1 -print0 | tr -cd '\0' | wc -c | tr -d ' '
}

# select_snapshot_id <snapshots-json> <pinned-id>: the snapshot this drill works
# on. A caller that already sized the scratch pins the id it used; otherwise the
# newest snapshot is selected here, and that id is what every later step names.
select_snapshot_id() {
	typeset pinned=${2:-}
	printf '%s' "$1" | jq -r --arg id "$pinned" '
		if $id == "" then (max_by(.time).id // empty)
		else (.[] | select(.id == $id) | .id) end'
}

# snapshot_epoch <snapshots-json> <id>: the pinned snapshot's own time, so the
# recency guard measures the snapshot being restored rather than a newer one.
snapshot_epoch() {
	printf '%s' "$1" | jq -r --arg id "$2" '
		.[] | select(.id == $id) | .time | sub("\\..*Z$"; "Z") | fromdateiso8601'
}

# count_snapshot_nodes <id>: the node count from that snapshot's own stats. The
# id is named rather than "latest", so a snapshot that lands mid-drill is not
# counted in place of the one that was restored.
count_snapshot_nodes() {
	restic stats "$1" --json --no-lock | jq -r '.total_file_count'
}

# Snapshot stats include directories and the WKD view that we are about to discard.
check_nodes_and_invalidate_wkd() {
	typeset target="$1" expected="$2" public="$3" store="$4" owner="$5" actual
	actual=$(count_nodes "$target") || return 1
	[ "$actual" = "$expected" ] ||
		die "node count mismatch: snapshot=$expected restored=$actual"
	printf 'restored %s nodes (matches snapshot stats)\n' "$actual"
	recovery_wkd_verify "$public" "$owner" ||
		die "the restored WKD view is not structurally valid"
	recovery_wkd_invalidate "$public" "$store" "$owner" ||
		die "could not invalidate the pre-restore WKD view"
}

# check_maildir_ciphertext <target-root>: every message in every mailbox, the
# hidden folders included (admin@ delivers to Maildir/.Admin), must be the
# envelope. Passes vacuously when there is no mail yet. A subfolder was the hole
# in the old glob: it scanned cur/ and new/ under each Maildir but nothing under
# Maildir/.*.
check_maildir_ciphertext() {
	typeset target="$1" msg msg_count=0
	for msg in "$target"/home/*/Maildir/cur/* \
		"$target"/home/*/Maildir/new/* \
		"$target"/home/*/Maildir/.[!.]*/cur/* \
		"$target"/home/*/Maildir/.[!.]*/new/*; do
		[ -f "$msg" ] || continue
		msg_count=$(( msg_count + 1 ))
		maildir_ciphertext_ok "$msg" ||
			die "restored Maildir message is not an RFC 3156 envelope with PGP armor: $msg"
	done
	printf 'verified %s restored Maildir messages are PGP ciphertext\n' "$msg_count"
}

# check_capsule_pairs <target-root>: every restored capsule half has its mate,
# and every restored pair parses with the certificate carrying the key's public
# modulus. A payload that takes one half, or takes two files that only share a
# stem, is a broken backup. Read-only: it never repairs or regenerates a pair.
# A box with no pair passes vacuously, the way the Maildir check does.
check_capsule_pairs() {
	typeset target="$1" f name stem mate openssl=/usr/bin/openssl
	for f in "$target"/etc/ssl/capsule-*.crt "$target"/etc/ssl/private/capsule-*.key; do
		[ -f "$f" ] || continue
		name=${f##*/}
		stem=${name%.*}
		case "$name" in
		*.crt)
			mate="/etc/ssl/private/$stem.key"
			[ -f "$target$mate" ] \
				|| die "capsule pair is split in the snapshot: ${f#"$target"} has no $mate"
			capsule_pair_present "$f" "$target$mate" "$openssl" \
				|| die "capsule pair in the snapshot does not parse or match: ${f#"$target"} and $mate"
			;;
		*)
			mate="/etc/ssl/$stem.crt"
			[ -f "$target$mate" ] \
				|| die "capsule pair is split in the snapshot: ${f#"$target"} has no $mate"
			;;
		esac
	done
}

# check_static_hosts <target-root> [owner]: the responder's own-domain maps under
# /etc/onboard/static-hosts. The directory and every row must restore root-owned
# and not group- or other-writable, so no member can add or rewrite the
# name-to-tree map the responder trusts. A row is one valid hostname naming a
# member tree whose www directory also restored under /home/www: a map whose
# tree or www is missing answers 404 for a site the snapshot claimed to carry,
# while a missing gemini directory is an empty capsule, not lost data. The rows
# are copied as they stood at backup time, so a domain removed before the
# snapshot has no row here; this check never reconstructs one. The owner is a
# parameter because the self-test runs as whoever invokes it, and only the live
# drill can prove root.
check_static_hosts() {
	typeset target="$1" owner="${2:-root}" dir row body mode
	dir="$target/etc/onboard/static-hosts"
	if [ ! -d "$dir" ] || [ -L "$dir" ]; then
		die "no restored /etc/onboard/static-hosts directory: own-domain sites would answer 404"
	fi
	[ "$(stat -f '%Su' "$dir")" = "$owner" ] ||
		die "/etc/onboard/static-hosts is owned by $(stat -f '%Su' "$dir"), not $owner"
	mode=$(stat -f '%Lp' "$dir")
	[ $(( 0$mode & 022 )) -eq 0 ] ||
		die "/etc/onboard/static-hosts is group- or other-writable (mode $mode)"
	for row in "$dir"/*; do
		[ -e "$row" ] || continue
		if [ ! -f "$row" ] || [ -L "$row" ]; then
			die "restored host map is not a regular file: ${row#"$target"}"
		fi
		[ "$(stat -f '%Su' "$row")" = "$owner" ] ||
			die "restored host map is owned by $(stat -f '%Su' "$row"), not $owner: ${row#"$target"}"
		mode=$(stat -f '%Lp' "$row")
		[ $(( 0$mode & 022 )) -eq 0 ] ||
			die "restored host map is group- or other-writable (mode $mode): ${row#"$target"}"
		body=$(cat "$row")
		{ valid_domain "$body" && case "$body" in *.kyriakon.net) true ;; *) false ;; esac; } ||
			die "restored host map does not name a member tree: ${row#"$target"}"
		if [ ! -d "$target/home/www/$body/www" ]; then
			die "restored host map names a tree whose www did not restore: ${row#"$target"} -> $body"
		fi
	done
}

# The guard's own fixtures, no box needed: a real envelope passes, a plaintext
# message quoting the armor line fails, and a plaintext message in a hidden
# folder is not invisible.
self_test() {
	self_test_begin
	# The fixtures exercise the failure paths on purpose; a real dead-man's
	# switch must not be told the box is down by its own test.
	unset HEALTHCHECKS_URL
	# shellcheck disable=SC2154 # set by self_test_begin
	tree=$self_test_work
	mkdir -p "$tree/home/alice/Maildir/cur" "$tree/home/alice/Maildir/.Admin/cur"
	{
		printf 'Content-Type: multipart/encrypted; protocol="application/pgp-encrypted";\n'
		printf '\tboundary="kyriakon-self-test"\n\n'
		printf -- '-----BEGIN PGP MESSAGE-----\n\nciphertext\n'
	} > "$tree/home/alice/Maildir/cur/envelope"
	code=0
	( check_maildir_ciphertext "$tree" ) >/dev/null 2>&1 || code=$?
	check "a real envelope passes" "$code" 0
	printf 'From: sender@example.invalid\nSubject: hi\n\nquoted:\n-----BEGIN PGP MESSAGE-----\n' \
		> "$tree/home/alice/Maildir/cur/plain"
	code=0
	( check_maildir_ciphertext "$tree" ) >/dev/null 2>&1 || code=$?
	check "a plaintext quote of the armor line fails" "$code" 1
	rm "$tree/home/alice/Maildir/cur/plain"
	# An envelope line with no armor is a truncated restore: the armor half of
	# the guard must fail it on its own.
	printf 'Content-Type: multipart/encrypted; protocol="application/pgp-encrypted";\n\nbody\n' \
		> "$tree/home/alice/Maildir/cur/no-armor"
	code=0
	( check_maildir_ciphertext "$tree" ) >/dev/null 2>&1 || code=$?
	check "an envelope with no armor fails" "$code" 1
	rm "$tree/home/alice/Maildir/cur/no-armor"
	# A quote of the armor line under a real envelope header is not the armor.
	printf 'Content-Type: multipart/encrypted; protocol="application/pgp-encrypted";\n\n> -----BEGIN PGP MESSAGE-----\n' \
		> "$tree/home/alice/Maildir/cur/quoted-armor"
	code=0
	( check_maildir_ciphertext "$tree" ) >/dev/null 2>&1 || code=$?
	check "a quoted armor line under an envelope fails" "$code" 1
	rm "$tree/home/alice/Maildir/cur/quoted-armor"
	# A client re-upload can leave CRLF armor; it is still the real armor.
	printf 'Content-Type: multipart/encrypted; protocol="application/pgp-encrypted";\r\n\r\n-----BEGIN PGP MESSAGE-----\r\n\r\nciphertext\r\n' \
		> "$tree/home/alice/Maildir/cur/crlf"
	code=0
	( check_maildir_ciphertext "$tree" ) >/dev/null 2>&1 || code=$?
	check "CRLF armor passes" "$code" 0
	rm "$tree/home/alice/Maildir/cur/crlf"
	# A real message carries the armor early and the ciphertext after it. The
	# armor check used to pipe into `grep -q`, which exits at the match; with
	# pipefail, the writer's SIGPIPE failing on the unread tail rejected an
	# intact message. The tail is far past any pipe buffer.
	{
		printf 'Content-Type: multipart/encrypted; protocol="application/pgp-encrypted";\r\n\r\n-----BEGIN PGP MESSAGE-----\r\n\r\n'
		dd if=/dev/zero bs=1024 count=1024 2>/dev/null | tr '\0' 'A'
	} > "$tree/home/alice/Maildir/cur/large"
	code=0
	( check_maildir_ciphertext "$tree" ) >/dev/null 2>&1 || code=$?
	check "a large CRLF-armored message passes" "$code" 0
	rm "$tree/home/alice/Maildir/cur/large"
	printf 'From: sender@example.invalid\nSubject: hi\n\nplain body\n' \
		> "$tree/home/alice/Maildir/.Admin/cur/plain"
	code=0
	( check_maildir_ciphertext "$tree" ) >/dev/null 2>&1 || code=$?
	check "a plaintext message in a hidden folder fails" "$code" 1
	# A filename may contain a newline. The old line count split one node into
	# two and failed every weekly check while the file sat in the snapshot.
	mkdir -p "$tree/nodes/sub"
	: > "$tree/nodes/sub/$(printf 'name\nwith-a-newline')"
	check "a newline in a filename counts as one node" \
		"$(count_nodes "$tree/nodes")" 2
	# A capsule pair shares a stem. The old gate accepted that alone, so a
	# certificate with a different key, or an empty half, passed the restore.
	capsules=$tree/capsules
	mkdir -p "$capsules/etc/ssl/private"
	/usr/bin/openssl req -x509 -newkey rsa:2048 -nodes \
		-keyout "$capsules/etc/ssl/private/capsule-one.key" \
		-out "$capsules/etc/ssl/capsule-one.crt" \
		-subj /CN=kyriakon-self-test -days 1 >/dev/null 2>&1
	/usr/bin/openssl genrsa -out "$capsules/other.key" 2048 >/dev/null 2>&1
	cert=$capsules/etc/ssl/capsule-one.crt
	key=$capsules/etc/ssl/private/capsule-one.key
	cert_sum=$(cksum < "$cert")
	key_sum=$(cksum < "$key")
	code=0
	( check_capsule_pairs "$capsules" ) >/dev/null 2>&1 || code=$?
	check "a matching capsule pair passes" "$code" 0
	check "the pair check leaves the certificate alone" \
		"$(cksum < "$cert")" "$cert_sum"
	check "the pair check leaves the key alone" "$(cksum < "$key")" "$key_sum"
	# The same stem with another key parses but does not match.
	cp "$capsules/other.key" "$key"
	cert_sum=$(cksum < "$cert")
	key_sum=$(cksum < "$key")
	code=0
	( check_capsule_pairs "$capsules" ) >/dev/null 2>&1 || code=$?
	check "a certificate with a different key fails" "$code" 1
	check "a failed pair check leaves the certificate alone" \
		"$(cksum < "$cert")" "$cert_sum"
	check "a failed pair check leaves the key alone" "$(cksum < "$key")" "$key_sum"
	: > "$key"
	code=0
	( check_capsule_pairs "$capsules" ) >/dev/null 2>&1 || code=$?
	check "an empty capsule key fails" "$code" 1
	# The missing-half check still fails in both directions.
	rm -f "$key"
	code=0
	( check_capsule_pairs "$capsules" ) >/dev/null 2>&1 || code=$?
	check "a capsule certificate without its key fails" "$code" 1
	rm -f "$cert"
	cp "$capsules/other.key" "$key"
	code=0
	( check_capsule_pairs "$capsules" ) >/dev/null 2>&1 || code=$?
	check "a capsule key without its certificate fails" "$code" 1
	code=0
	( check_capsule_pairs "$tree/nodes" ) >/dev/null 2>&1 || code=$?
	check "no capsule pairs passes" "$code" 0
	# A backup can land between the selection and the restore. The drill names
	# one id, so the newer snapshot must not replace the one the scratch was
	# sized from, and the recency guard reads the pinned snapshot's own time.
	first='[
		{"id":"1111","time":"2026-01-01T03:30:00.123456789Z"},
		{"id":"2222","time":"2026-01-02T03:30:00.123456789Z"}
	]'
	later='[
		{"id":"3333","time":"2026-01-03T03:30:00.123456789Z"},
		{"id":"2222","time":"2026-01-02T03:30:00.123456789Z"}
	]'
	selected=$(select_snapshot_id "$first" '')
	check "the newest snapshot is selected when none is pinned" "$selected" 2222
	check "a snapshot that appears later does not displace the pinned id" \
		"$(select_snapshot_id "$later" "$selected")" 2222
	check "the pinned snapshot keeps its own timestamp" \
		"$(snapshot_epoch "$later" "$selected")" 1767324600
	check "a pinned id absent from the repository resolves to nothing" \
		"$(select_snapshot_id "$first" 4444)" ''
	# jq's max_by on [] yields null, which is not empty: without // empty the
	# caller would name the snapshot "null" instead of reporting an empty repo.
	check "an empty repository selects no snapshot" \
		"$(select_snapshot_id '[]' '')" ''
	# The count is the pinned snapshot's own. A count taken from "latest" would
	# read 3333's number, which is what the drill must never compare against.
	restic() {
		case "$2" in
		2222) printf '{"total_file_count": 2}\n' ;;
		*) printf '{"total_file_count": 333}\n' ;;
		esac
	}
	check "the node count comes from the pinned snapshot's statistics" \
		"$(count_snapshot_nodes "$selected")" 2

	# The responder's host maps: the group domain differs from the site owner,
	# an unrelated site sits beside it, and a removed site has no row. The copy
	# must accept the live rows, refuse a member-writable or corrupt one, and
	# invent no row for a domain that was removed.
	mapdir=$tree/etc/onboard/static-hosts
	mkdir -p "$mapdir" \
		"$tree/home/www/alice.kyriakon.net/www" "$tree/home/www/alice.kyriakon.net/gemini" \
		"$tree/home/www/bob.kyriakon.net/www" "$tree/home/www/bob.kyriakon.net/gemini"
	chmod 0755 "$mapdir"
	printf 'alice.kyriakon.net\n' > "$mapdir/parish.example"
	printf 'bob.kyriakon.net\n' > "$mapdir/other.example"
	chmod 0644 "$mapdir/parish.example" "$mapdir/other.example"
	me=$(id -un)
	code=0
	( check_static_hosts "$tree" "$me" ) >/dev/null 2>&1 || code=$?
	check "active host maps pass with their trees restored" "$code" 0
	# The group-site contract requires www; gemini is optional, so a captain who
	# removed the capsule still has a faithful backup and the drill must pass.
	rm -rf "$tree/home/www/alice.kyriakon.net/gemini"
	code=0
	( check_static_hosts "$tree" "$me" ) >/dev/null 2>&1 || code=$?
	check "a tree with no gemini capsule passes" "$code" 0
	: > "$mapdir/removed.example"
	rm "$mapdir/removed.example"
	code=0
	( check_static_hosts "$tree" "$me" ) >/dev/null 2>&1 || code=$?
	check "a removed site's map stays absent" "$code" 0
	check "and verification does not create it" \
		"$([ -e "$mapdir/removed.example" ] && printf present || printf gone)" gone
	chmod 0666 "$mapdir/parish.example"
	code=0
	( check_static_hosts "$tree" "$me" ) >/dev/null 2>&1 || code=$?
	check "a member-writable map fails" "$code" 1
	chmod 0644 "$mapdir/parish.example"
	printf '../../etc/passwd\n' > "$mapdir/parish.example"
	code=0
	( check_static_hosts "$tree" "$me" ) >/dev/null 2>&1 || code=$?
	check "a map naming a path outside the root fails" "$code" 1
	printf 'carol.kyriakon.net\n' > "$mapdir/parish.example"
	code=0
	( check_static_hosts "$tree" "$me" ) >/dev/null 2>&1 || code=$?
	check "a map whose tree did not restore fails" "$code" 1
	printf 'alice.kyriakon.net\n' > "$mapdir/parish.example"
	# The live drill runs as root, and there the owner half matters: a row
	# handed to another account would let that member choose the served tree.
	if [ "$(id -u)" -eq 0 ]; then
		chown nobody "$mapdir/parish.example"
		code=0
		( check_static_hosts "$tree" root ) >/dev/null 2>&1 || code=$?
		check "a map owned by another account fails" "$code" 1
		chown root "$mapdir/parish.example"
	fi
	# Restored delivery authority: the same check the live run makes, on a
	# target-prefixed fixture. A key missing from the keyring fails the mailbox,
	# a refresh whose address is no longer routed is withheld rather than
	# resurrected, and a prepared WKD generation is removed before any rebuild.
	gnupg=$(mktemp -d /tmp/kyriakon-restore-gnupg.XXXXXX) || exit 1
	GNUPGHOME="$gnupg"
	export GNUPGHOME
	gpg --batch --pinentry-mode loopback --passphrase '' \
		--quick-generate-key 'restored@kyriakon.net' ed25519 cert 0 >/dev/null 2>&1
	restored_fpr=$(gpg --batch --with-colons --list-keys 'restored@kyriakon.net' 2>/dev/null |
		awk -F: '$1 == "fpr" { print $10; exit }')
	gpg --batch --pinentry-mode loopback --passphrase '' \
		--quick-add-key "$restored_fpr" cv25519 encr 0 >/dev/null 2>&1
	gpg --batch --pinentry-mode loopback --passphrase '' \
		--quick-add-uid "$restored_fpr" 'Restored Alias <restored-alias@kyriakon.net>' \
		>/dev/null 2>&1
	gpg --batch --armor --export "$restored_fpr" >"$tree/restored.asc" 2>/dev/null
	recovery_fixture="$tree/recovery"
	mkdir -p "$recovery_fixture/store/accounts/alice" \
		"$recovery_fixture/keys" "$recovery_fixture/www/wkd/kyriakon.net/01ARZ3NDEKTSV4RRFFQ69G5FAV"
	printf 'kyriakon.net\n' >"$recovery_fixture/mail_domains"
	: >"$recovery_fixture/mail_from"
	printf 'alice:*:1000:1000:Restored:/home/restored:/sbin/nologin\n' \
		>"$recovery_fixture/passwd"
	printf 'restored@kyriakon.net: alice\nrestored-alias@kyriakon.net: alice\n' \
		>"$recovery_fixture/virtuals"
	cp "$tree/restored.asc" "$recovery_fixture/keys/alice.asc"
	chmod 0755 "$recovery_fixture/keys"
	chmod 0644 "$recovery_fixture/keys/alice.asc"
	jq -n --arg fpr "$restored_fpr" --rawfile body "$tree/restored.asc" '
		{version: 1, request: "01ARZ3NDEKTSV4RRFFQ69G5FAV",
		 primary: $fpr, instance: "2026-01-01T00:00:00Z",
		 addresses: ["restored-alias@kyriakon.net"],
		 digest: "PLACEHOLDER", export: $body,
		 accepted_at: "2026-01-02T00:00:00Z"}' \
		>"$recovery_fixture/store/accounts/alice/wkd-refresh.json"
	digest=$(recovery_sha256 "$tree/restored.asc")
	jq --arg digest "$digest" '.digest = $digest' \
		"$recovery_fixture/store/accounts/alice/wkd-refresh.json" >"$tree/refresh.tmp"
	mv "$tree/refresh.tmp" "$recovery_fixture/store/accounts/alice/wkd-refresh.json"
	chmod 0600 "$recovery_fixture/store/accounts/alice/wkd-refresh.json"
	jq -n --arg fpr "$restored_fpr" '
		{version: 1, username: "alice", state: "active",
		 decision: "approve", decided_at: "2026-01-01T00:00:00Z",
		 rail: "no_charge", no_charge: true,
		 created_at: "2026-01-01T00:00:00Z", mail_key: $fpr,
		 wkd_refresh: {request: "01ARZ3NDEKTSV4RRFFQ69G5FAV",
		   addresses: ["restored-alias@kyriakon.net"], accepted_at: "2026-01-02T00:00:00Z"}}' \
		>"$recovery_fixture/store/accounts/alice/account.json"
	chmod 0640 "$recovery_fixture/store/accounts/alice/account.json"
	code=0
	( recovery_verify "$recovery_fixture/store" "$recovery_fixture/keys" \
		"$recovery_fixture/virtuals" "$recovery_fixture/passwd" ) \
		>"$tree/recovery-verify.out" 2>&1 || code=$?
	check "restored keys and an accepted refresh verify" "$code" 0
	[ "$code" -eq 0 ] || cat "$tree/recovery-verify.out" >&2
	printf 'restored@kyriakon.net: alice\n' >"$recovery_fixture/virtuals"
	code=0
	( recovery_verify "$recovery_fixture/store" "$recovery_fixture/keys" \
		"$recovery_fixture/virtuals" "$recovery_fixture/passwd" ) \
		>"$tree/removed-address.out" 2>&1 || code=$?
	check "a refresh naming a removed address fails" "$code" 1
	if [ "$code" -ne 1 ] || ! grep -q 'not routed to this mailbox' "$tree/removed-address.out"; then
		cat "$tree/removed-address.out" >&2
	fi
	check "and the removed address is withheld, not added back" \
		"$(grep -c 'not routed to this mailbox' "$tree/removed-address.out")" 1
	# A prepared generation that carried the removed address is invalidated.
	wkd="$recovery_fixture/www/wkd/kyriakon.net"
	printf 'stale\n' >"$wkd/01ARZ3NDEKTSV4RRFFQ69G5FAV/stale.pgp"
	printf '{"account":"alice","instance":"x","source":{}}\n' >"$wkd/01ARZ3NDEKTSV4RRFFQ69G5FAV/stale.json"
	printf '{"generation":"01ARZ3NDEKTSV4RRFFQ69G5FAV","virtuals":{"device":1,"inode":1,"bytes":1,"modified":[0,0],"changed":[0,0]},"checked_until":1}\n' \
		>"$wkd/active"
	: >"$wkd/enabled"
	chmod 0755 "$recovery_fixture/www/wkd" "$wkd" "$wkd/01ARZ3NDEKTSV4RRFFQ69G5FAV"
	chmod 0644 "$wkd/active" "$wkd/enabled" "$wkd/01ARZ3NDEKTSV4RRFFQ69G5FAV/stale.pgp" "$wkd/01ARZ3NDEKTSV4RRFFQ69G5FAV/stale.json"
	code=0
	( check_nodes_and_invalidate_wkd "$recovery_fixture/www" 6 \
		"$recovery_fixture/www" "$recovery_fixture/store" '' ) >"$tree/wkd-count.out" 2>&1 || code=$?
	check "a node count mismatch fails before invalidation" "$code" 1
	check "failed count leaves the scratch active pointer intact" \
		"$([ -e "$wkd/active" ] && printf present || printf absent)" present
	code=0
	( check_nodes_and_invalidate_wkd "$recovery_fixture/www" 7 \
		"$recovery_fixture/www" "$recovery_fixture/store" '' ) >"$tree/wkd-count.out" 2>&1 || code=$?
	check "the exact restored count includes an active WKD view" "$code" 0
	check "invalidation removes the pre-restore active pointer" \
		"$([ -e "$wkd/active" ] && printf present || printf absent)" absent
	check "and removes the prepared generation" \
		"$([ -e "$wkd/01ARZ3NDEKTSV4RRFFQ69G5FAV" ] && printf present || printf absent)" absent
	check "and keeps the enable marker for the rebuild" \
		"$([ -e "$wkd/enabled" ] && printf present || printf absent)" present
	rm -rf "$gnupg"
	self_test_end

}

case "${1:-}" in
--self-test) self_test ;;
'') ;;
*)
	printf 'usage: doas ksh %s\n' "$0" >&2
	exit 2
	;;
esac

: "${RESTIC_REPOSITORY:?RESTIC_REPOSITORY is required}"
: "${RESTIC_PASSWORD_FILE:?RESTIC_PASSWORD_FILE is required}"

# The delivery-key verification reads the restored keyring with gpg. On the
# throwaway this is installed by restore-standup.sh after boot; a hand run needs
# pkg_add gnupg. Say so before a full restore, rather than reporting every key
# unreadable at the end.
command -v gpg >/dev/null 2>&1 \
	|| die "gpg is not on PATH; the restored keyring cannot be verified (pkg_add gnupg)"
command -v jq >/dev/null 2>&1 || die "jq is not on PATH (pkg_add jq)"

# Before anything is restored or removed. `${target_root:?}` refuses unset and
# empty, not `/`, so the root is refused here by name. The removal below is
# bounded to the dated directories this script writes, which makes this guard a
# second line rather than the only one. A trailing slash is the same value, so it
# is stripped before the comparison.
case "${target_root%/}" in
"" | /)
	die "RESTORE_TARGET_ROOT=$target_root is the root of the filesystem, and this script restores into its target. Set it to a scratch directory (default /var/restore-test)."
	;;
esac

# --- 1. snapshot selection and recency ----------------------------------
# Resolve the snapshot once and name its id in every later step. The standup
# reads the size and sizes the scratch before this box exists, and passes the id
# it used; without one, this is the newest snapshot at this moment. Naming the id
# rather than asking for "latest" again keeps a backup that lands mid-drill from
# being restored and counted in place of the snapshot the scratch was sized for.
# If the nightly backup silently stopped, snapshots/check/restore still pass on
# whatever is there; only freshness proves the backup is actually still running,
# measured against the pinned snapshot's own time.
snapshots_json=$(restic snapshots --json --no-lock) \
	|| die "could not list snapshots in $RESTIC_REPOSITORY; restic's own words are above"
snapshot_id=$(select_snapshot_id "$snapshots_json" "${RESTORE_SNAPSHOT_ID:-}")
if [ -z "$snapshot_id" ]; then
	if [ -n "${RESTORE_SNAPSHOT_ID:-}" ]; then
		die "RESTORE_SNAPSHOT_ID=$RESTORE_SNAPSHOT_ID is not in $RESTIC_REPOSITORY"
	fi
	die "the repository has no snapshots to restore"
fi
latest_epoch=$(snapshot_epoch "$snapshots_json" "$snapshot_id")
case "${latest_epoch:-}" in
''|*[!0-9]*) die "restic snapshots returned no timestamp for snapshot $snapshot_id" ;;
esac
now=$(date +%s)
age=$(( now - latest_epoch ))
max_age=$(( snapshot_max_age_hours * 3600 ))
if [ "$age" -gt "$max_age" ]; then
	die "snapshot $snapshot_id is ${age}s old (max ${max_age}s) — nightly backup has stopped"
fi
printf 'verifying snapshot %s at revision %s\n' "$snapshot_id" \
	"${RESTORE_TEST_REVISION:-$(git -C "$script_dir/.." rev-parse HEAD 2>/dev/null || printf unknown)}"

# --- 2. check (repo structure + pack integrity; cheap) ------------------
# Full data re-read is covered by the restore below, so no nightly --read-data.
restic check --no-lock

# --- 3. full restore ----------------------------------------------------
mkdir -p "$target_root"
# Stop weekly restores accumulating. Only the dated directories this script
# creates are removed, so a RESTORE_TARGET_ROOT that is a mistyped system path
# costs a restore run rather than the contents of whatever it points at. A check
# of the value alone cannot promise that, because `/home` is a plausible typo and
# a perfectly valid directory. The root itself is refused above.
for d in "$target_root"/[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]; do
	if [ -d "$d" ]; then
		rm -rf "$d"
	fi
done
mkdir -p "$target"
restic restore "$snapshot_id" --target "$target" --no-lock

# --- 4. canary byte-identical ------------------------------------------
expected=$(mktemp) || die "mktemp failed"
trap 'rm -f "$expected"' EXIT
printf '%s\n' "$CANARY_TEXT" > "$expected"
cmp -s "$expected" "$target$CANARY_PATH" \
	|| die "canary missing or altered — backup did not include /home"
rm -f "$expected"
# Printed on success too: the acceptance criterion names the canary, and a test
# that only speaks when it fails gives the log nothing to point at.
printf 'canary byte-identical at %s\n' "$CANARY_PATH"

# --- 5. secrets, account database and control state ---------------------
# The backup takes /home, /etc/mail, any capsule certificate pair, and the state
# a rebuild cannot recreate: the control store, the box keyring and drain
# secrets, the OS account database, the three generated daemon directories, the
# responder's own-domain host maps and the certificate queue. /etc/mail carries
# the DKIM signing key and smtpd's queue key, which exist nowhere else, so a
# rebuild without them comes back unable to sign mail or read an existing queue.
# A capsule key is the only copy of its long-lived certificate, so a pair that
# arrives without its key half is a broken backup. /root carries the box's env
# file and the restic password; the TSIG key in the former is DNS control for
# the domain, and the repository this test reads with read-only credentials is
# no place for it. The presence checks below and the absence of /root are both
# asserted. backup.sh and this test read the same list from lib.sh, so the two
# cannot drift; what fails here is a snapshot taken by an older list, or a
# secret that entered the set.
for need in /etc/mail/dkim/private.rsa.key /etc/mail/smtpd.conf; do
	if [ ! -e "$target$need" ]; then
		die "missing from the snapshot: $need — the backup no longer covers /etc/mail"
	fi
done
# The snapshot is of the mail box, which has carried the control plane and
# per-member hosting since they landed, so every path in BACKUP_PATHS exists on
# the box the backup runs on. A missing one in the restore is a payload that lost
# state, not a box that never had any, and it is not allowed to pass vacuously. A
# snapshot taken before these paths entered the payload fails this check until the
# manual post-deploy backup run replaces it; that run is named in the deploy step.
# The same here-doc shape as backup.sh, so the loop stays in this shell.
while read -r need; do
	[ -e "$target$need" ] \
		|| die "missing from the snapshot: $need — the backup no longer covers it"
done <<EOF
$BACKUP_PATHS
EOF
# The maps are only useful if they still name a tree that restored: a root-owned
# row pointing at a missing tree turns an own-domain site into a 404, and a
# member-writable row would let that member choose another tree. Rows are copied
# as they stood, so a removed domain has none and must not gain one here.
check_static_hosts "$target"
printf 'verified the responder host maps are root-owned and name restored trees\n'
for secret in /root/.kyriakon-env /root/.restic-pass; do
	if [ -e "$target$secret" ]; then
		die "present in the snapshot: $secret — the backup covers a path it should not"
	fi
done
# A capsule pair is two files that share a stem, the cert in /etc/ssl and the key
# in /etc/ssl/private. Assert each restored half brings its mate, and that the
# two halves are the same pair rather than two files that merely share a stem:
# a certificate with someone else's key, or two empty files, is a snapshot that
# provisioning would hand a broken pair.
check_capsule_pairs "$target"
# The account database is asserted as files here, not as a working login: libc
# reads the /etc/pwd.db and /etc/spwd.db that pwd_mkdb derives from
# /etc/master.passwd, and this test starts no service. The recovery procedure
# runs `pwd_mkdb -p /etc/master.passwd` before it starts anything, which is the
# step that makes the restored files the database the daemons and sshd read.
printf 'verified /etc/mail, control state and the account database are in the snapshot and /root secrets are not\n'

# --- 5b. delivery authority and WKD -------------------------------------
# Git is not the source of truth here: the restored keyring, account records,
# group records, accepted wkd-refresh state and address table are. Verify them
# before this run can say a mailbox is restored. A finding names the account and
# never key bytes; any finding fails the run, so an unreconciled mailbox is not
# reported restored.
recovery_store="$target$KYRIAKON_STORE_ROOT"
recovery_keyring="$target$KYRIAKON_KEYRING_DIR"
recovery_virtuals="$target$KYRIAKON_VIRTUALS"
recovery_passwd="$target/etc/passwd"
recovery_public="$target/home/www"
if ! recovery_verify "$recovery_store" "$recovery_keyring" \
	"$recovery_virtuals" "$recovery_passwd" root; then
	die "restored delivery authority is unreconciled (see the findings above); do not start the affected mailboxes or routes"
fi
printf 'verified restored delivery keys, account/group state and accepted WKD refreshes\n'

# The off-box record is the operator's last good observation. A difference is a
# change after the snapshot, and this restore must not overwrite it silently.
if [ -n "${RESTORE_RECOVERY_RECORD:-}" ]; then
	[ -f "$RESTORE_RECOVERY_RECORD" ] \
		|| die "RESTORE_RECOVERY_RECORD=$RESTORE_RECOVERY_RECORD is not there"
	recovery_actual=$(mktemp) || die "mktemp failed"
	trap 'rm -f "$recovery_actual"' EXIT
	recovery_record "$recovery_keyring" >"$recovery_actual" \
		|| die "cannot read the restored keyring for comparison"
	if ! recovery_compare "$RESTORE_RECOVERY_RECORD" "$recovery_actual"; then
		die "the snapshot differs from the recovery record; reconcile the accounts above before starting services"
	fi
	rm -f "$recovery_actual"
	printf 'the snapshot matches the off-box fingerprint observation\n'
else
	printf 'no off-box fingerprint observation supplied\n'
fi
printf 'scratch restore verifies snapshot consistency only; it does not authorize service startup\n'


# --- 6. Maildir-is-PGP-ciphertext --------------------------------------
# Zero-access regression guard: every restored message must be the envelope this
# platform writes, with the armor inside it. A plaintext message, and a message
# that merely quotes "BEGIN PGP MESSAGE", must not pass. Every mailbox is
# scanned, hidden folders included: admin@ is delivered to alice+Admin, so that
# mail lives in Maildir/.Admin. Passes vacuously if there are no messages yet.
check_maildir_ciphertext "$target"

# --- 7. git fsck on restored bare repos ---------------------------------
repo_count=0
for repo in "$target"/home/*/repos/*.git; do
	[ -d "$repo" ] || continue
	# restic restores the member's uid and gid, so the drill runs as root on a
	# repository owned by someone else; git refuses that as dubious ownership
	# unless the path is named. The restored repository is the snapshot's, not
	# a checkout, so the exception is this command only.
	git -c safe.directory="$repo" --git-dir="$repo" fsck >/dev/null || die "git fsck failed: $repo"
	repo_count=$(( repo_count + 1 ))
done
if [ "$repo_count" -eq 0 ]; then
	printf 'no git repos restored yet (git hosting is Phase 2) — skipped\n'
else
	printf 'git fsck clean on %s restored repos\n' "$repo_count"
fi

# --- 8. exact node count before modifying the scratch WKD view ------------
snapshot_nodes=$(count_snapshot_nodes "$snapshot_id")
check_nodes_and_invalidate_wkd "$target" "$snapshot_nodes" \
	"$recovery_public" "$recovery_store" root

# --- 9. Healthchecks ping (success) ------------------------------------
if [ -n "${HEALTHCHECKS_URL:-}" ]; then
	ping_url "$HEALTHCHECKS_URL"
fi
printf 'restore test passed\n'

# This script is run by scripts/restore-standup.sh, over ssh, on a box that exists
# for the length of the run: cron on the mail box creates it, runs this with
# RESTIC_REPOSITORY and RESTIC_PASSWORD_FILE in the environment, and deletes it
# again. That caller withholds HEALTHCHECKS_URL, so the success ping above is for a
# hand run; the weekly run pings success only after the box is confirmed deleted.
# There is no crontab here, and no box of its own.
