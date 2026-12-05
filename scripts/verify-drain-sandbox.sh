#!/bin/ksh
# verify-drain-sandbox.sh — a full drain pass under unveil and pledge.
#
# Usage:
#   doas ksh scripts/verify-drain-sandbox.sh              # OpenBSD, a real pass
#        ksh scripts/verify-drain-sandbox.sh --self-test  # fixture only
#
# Why this exists: the drain is the one program that runs as root from cron,
# and #849 requires it to start with its filesystem view and syscall set cut to
# what a pass uses. No Rust test can prove that: unveil(2) and pledge(2) are
# OpenBSD-only, and a wrong promise kills the process with SIGABRT after the
# first minute of production instead of failing a test. This runs the release
# binary over a fixture store and reads what the pass did.
#
# The fixture is a store with one malformed intent (a failure the drain mails
# about) and one intent of a kind this build does not implement (a refusal it
# journals and leaves in place), plus every path drain.toml names:
#
#   store/intents/01AAAA...json      {"kind":"close"}, a parse failure
#   store/intents/01BBBB...json      {"kind":"future-verb"}, a refusal
#   bin/{sendmail,curl,dig,repquota,gpg}  stubs that record or answer
#   key, stripe-secret, passwd, reserved
#   etc/mail/{mail_domains,virtuals,mail_from,dkim_domains,spamd.alloweddomains}
#   etc/mail/mail_domains.lock      the empty flock file the writer creates
#   logins/, keyring/, mail/new/, bounce/new/, home/www/, store/rates/
#
# The tree is made outside the process's temp directory: restrict unveils /tmp
# with rwc, so a fixture under it would resolve every path and a missing unveil
# entry would pass. The tables have a directory of their own for the same
# reason, because restrict unveils the tables' parent.
#
# Two applications are approved through the console, with the same key the
# drain verifies: one person's, and one body's. The body's approval takes the
# group path, so the pass writes mail_domains, and that write is what opens the
# kernel lock beside the table.
#
# What the pass proves when it exits 0 and the assertions hold: the approval key
# and the config were read, the store lock was taken, an intent was parsed, one
# failure was mailed through `sendmail` (fork and exec under the pledge), the
# rate cache was fetched through `curl` and written, an intent was refused and
# journalled, and every sweep ran over the empty store. A missing promise or
# unveil entry aborts the process, so the exit status is the test.
#
# The second half runs the same config with a store root whose parent does not
# exist: unveil fails at startup and the message must name the path and the
# reason, which is what an operator reading cron mail needs.
#
# The full run needs the built binary. KYRIAKON_DRAIN_BIN names it; the default
# is the release build under control/target. --self-test builds the same fixture
# and checks its shape and the generated config with no binary and no unveil, so
# the fixture cannot be wrong on the day the CI VM runs it.

set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
# shellcheck disable=SC1091 # resolves at runtime from this script's directory
. "$script_dir/lib.sh"

repo=$(cd "$script_dir/.." && pwd)
drain_bin=${KYRIAKON_DRAIN_BIN:-$repo/control/target/release/kyriakon-control-drain}
admin_bin=${KYRIAKON_ADMIN_BIN:-$repo/control/target/release/kyriakon-admin}
keygen_check=${KYRIAKON_KEYGEN_CHECK:-/usr/local/libexec/keygen-check}
case $keygen_check in /*) ;; *) keygen_check=$PWD/$keygen_check ;; esac
# The drain reads the helper from its config and unveils that path, so the
# generated config names the binary this script checked rather than relying on
# an environment variable a release build does not consult.
config_src=$repo/openbsd/etc/onboard/drain.toml
key_src=$repo/keygen/fixtures/generated-clean.asc
wkd_key=$repo/keygen/fixtures/wkd-alice.asc
refused_key=$repo/keygen/fixtures/gpg-no-encryption-subkey.asc
# The application's status token: 26 Crockford characters, the shape
# Store::is_status_token accepts.
status_token=01arz3ndektsv4rrffq69g5fav
# The body's application token, the same shape and a different value.
body_token=01arz3ndektsv4rrffq69g5fax
refused_token=01arz3ndektsv4rrffq69g5fay

usage() {
	cat >&2 <<'USAGE'
usage: doas ksh verify-drain-sandbox.sh
       ksh verify-drain-sandbox.sh --self-test
USAGE
	exit 2
}

die() {
	printf 'verify-drain-sandbox: %s\n' "$*" >&2
	exit 1
}

# fail <why>: the pass's own output and the journal, then exit. A failed
# assertion in CI is otherwise one line with no state to read.
fail() {
	if [ -n "${work:-}" ] && [ -f "$work/out" ]; then
		printf -- '--- drain output\n' >&2
		sed -n 1,40p "$work/out" >&2
	fi
	if [ -n "${tree:-}" ] && [ -f "$tree/store/journal.jsonl" ]; then
		printf -- '--- journal\n' >&2
		tail -n 10 "$tree/store/journal.jsonl" >&2
	fi
	if [ -n "${group_tree:-}" ] && [ -f "$group_tree/store/journal.jsonl" ]; then
		printf -- '--- group journal\n' >&2
		tail -n 10 "$group_tree/store/journal.jsonl" >&2
	fi
	if [ -n "${work:-}" ] && [ -s "$work/group-out" ]; then
		printf -- '--- group output\n' >&2
		tail -n 20 "$work/group-out" >&2
	fi
	if [ -n "${tree:-}" ] && [ -f "$tree/etc/mail/virtuals" ]; then
		printf -- '--- virtuals\n' >&2
		cat "$tree/etc/mail/virtuals" >&2
	fi
	die "$*"
}

# stub <path> <body...>: a script the drain runs instead of a system binary.
# The body is written as given, so a stub that answers on stdout and one that
# records its arguments are the same line here.
stub() {
	typeset path=$1
	shift
	{
		printf '#!/bin/ksh\n'
		printf '%s\n' "$@"
	} > "$path"
	chmod 755 "$path"
}

# make_fixture <dir>: the store, the config's paths and the stubs. One function,
# so the full run and --self-test can never describe two different fixtures.
make_fixture() {
	typeset tree=$1
	mkdir -p "$tree/store/intents" "$tree/store/accounts" "$tree/store/groups" \
		"$tree/store/holds" "$tree/store/webhooks" "$tree/store/ledger" \
		"$tree/store/sessions" \
		"$tree/store/rates" "$tree/store/drafts" "$tree/store/applications" \
		"$tree/logins" "$tree/keyring" "$tree/mail/new" "$tree/mail/cur" \
		"$tree/bounce/new" "$tree/home/www" "$tree/bin" "$tree/log" \
		"$tree/etc/mail" "$tree/httpd.d" || return 1

	# The two keys: root-only 0600, which sign::read_key insists on.
	printf 'unveil-fixture-approval-key\n' > "$tree/key"
	printf 'unveil-fixture-stripe-secret\n' > "$tree/stripe-secret"
	chmod 600 "$tree/key" "$tree/stripe-secret"

	# The account list and the reserved names the approval checks.
	printf 'root:*:0:0::0:0:Charlie &:/root:/bin/ksh\n' > "$tree/passwd"
	printf 'admin\nroot\n' > "$tree/reserved"

	# The five mail tables, in their shipped shape: one domain, one alias. They
	# live in a directory of their own because restrict unveils the tables'
	# parent, and a fixture that put them at the tree root would lay the whole
	# fixture under that rule and hide a missing unveil entry.
	printf 'kyriakon.net\n' > "$tree/etc/mail/mail_domains"
	printf 'postmaster: root\n' > "$tree/etc/mail/virtuals"
	printf 'root: root@kyriakon.net\n' > "$tree/etc/mail/mail_from"
	printf 'kyriakon.net\n' > "$tree/etc/mail/dkim_domains"
	printf '@kyriakon.net\n' > "$tree/etc/mail/spamd.alloweddomains"

	# A malformed intent: the drain mails the operator once and leaves it.
	printf '{"kind":"close"}\n' > "$tree/store/intents/01AAAAAAAAAAAAAAAAAAAAAAAA.json"
	# A kind this build does not implement: refused, journalled, left in place.
	printf '{"kind":"future-verb","note":"left for the release that knows it"}\n' \
		> "$tree/store/intents/01BBBBBBBBBBBBBBBBBBBBBBBB.json"

	# The enqueuer: append what the drain would have sent to one file.
	stub "$tree/bin/sendmail" \
		"printf 'args: %s\\n' \"\$*\" >> '$tree/log/sendmail'" \
		"cat >> '$tree/log/sendmail'"
	# The rate source: the one answer the parser accepts.
	stub "$tree/bin/curl" \
		"printf '%s\\n' '{\"monero\":{\"gbp\":409.44,\"last_updated_at\":1790857880}}'"
	# The remaining tools are installed on the box; the fixture only has to
	# exist so its path can be unveiled and exec'd. The resolver answers the one
	# advanced name the readiness check must see as a conflict.
	# shellcheck disable=SC2016 # the stub's expressions expand when it runs
	stub "$tree/bin/dig" \
		'for arg; do case "$arg" in openpgpkey.*) name=$arg;; esac; done' \
		"if [ -f '$tree/dig-blocked' ] && grep -qx \"\$name\" '$tree/dig-blocked'; then printf '203.0.113.9\\n'; fi" \
		'exit 0'
	stub "$tree/bin/repquota" 'exit 0'
	stub "$tree/bin/gpg" 'exit 0'
	# Every privileged script the approval runs, the group's reload lanes
	# included. Each records its own name, which is what proves the drain exec'd
	# it under the pledge.
	typeset name
	for name in add-user.sh provision-member.sh cron-apply.sh \
		reload-smtpd.sh reload-spamd.sh; do
		stub "$tree/bin/$name" \
			"printf '%s %s\\n' \"\$0\" \"\$*\" >> '$tree/log/scripts'"
	done
}

# config_for <tree> [public_root]: the tracked drain.toml with fixture paths.
# Reading the shipped file rather than restating it means a key added there is
# exercised here without this script being edited.
config_for() {
	typeset tree=$1 public_root=${2:-$1/home/www}
	sed \
		-e "s|^store_root = .*|store_root = \"$tree/store\"|" \
		-e "s|^reserved = .*|reserved = \"$tree/reserved\"|" \
		-e "s|^scripts = .*|scripts = \"$tree/bin\"|" \
		-e "s|^sendmail = .*|sendmail = \"$tree/bin/sendmail\"|" \
		-e "s|^passwd = .*|passwd = \"$tree/passwd\"|" \
		-e "s|^mail_domains = .*|mail_domains = \"$tree/etc/mail/mail_domains\"|" \
		-e "s|^virtuals = .*|virtuals = \"$tree/etc/mail/virtuals\"|" \
		-e "s|^mail_from = .*|mail_from = \"$tree/etc/mail/mail_from\"|" \
		-e "s|^dkim_domains = .*|dkim_domains = \"$tree/etc/mail/dkim_domains\"|" \
		-e "s|^spamd_alloweddomains = .*|spamd_alloweddomains = \"$tree/etc/mail/spamd.alloweddomains\"|" \
		-e "s|^approval_key = .*|approval_key = \"$tree/key\"|" \
		-e "s|^keyring_dir = .*|keyring_dir = \"$tree/keyring\"|" \
		-e "s|^stripe_webhook_secret = .*|stripe_webhook_secret = \"$tree/stripe-secret\"|" \
		-e "s|^stripe_api_key = .*|stripe_api_key = \"$tree/stripe-secret\"|" \
		-e "s|^mail_dir = .*|mail_dir = \"$tree/mail/new\"|" \
		-e "s|^bounce_dir = .*|bounce_dir = \"$tree/bounce/new\"|" \
		-e "s|^resolver = .*|resolver = \"$tree/bin/dig\"|" \
		-e "s|^repquota = .*|repquota = \"$tree/bin/repquota\"|" \
		-e "s|^rates = .*|rates = \"$tree/store/rates/xmr-gbp.json\"|" \
		-e "s|^rates_fetch = .*|rates_fetch = \"$tree/bin/curl\"|" \
		-e "s|^gpg = .*|gpg = \"$tree/bin/gpg\"|" \
		-e "s|^keygen_check = .*|keygen_check = \"$keygen_check\"|" \
		-e "s|^proof_dir = .*|proof_dir = \"$tree/logins\"|" \
		-e "s|^public_root = .*|public_root = \"$public_root\"|" \
		-e "s|^group_conf_dir = .*|group_conf_dir = \"$tree/httpd.d\"|" \
		-e "s|^ipv4 = .*|ipv4 = \"192.0.2.10\"|" \
		-e "s|^ipv6 = .*|ipv6 = \"2001:db8::10\"|" \
		-e "s|^dkim_selector = .*|dkim_selector = \"mail\"|" \
		-e "s|^dkim_public_key = .*|dkim_public_key = \"v=DKIM1; k=rsa; p=example\"|" \
		-e "s|^postal_address = .*|postal_address = \"1 Example Street, Example\"|" \
		"$config_src"
}

# key_fingerprint <key> <home>: the primary fingerprint, read in a scratch GnuPG
# home so a missing or unwritable default home cannot fail the fixture.
key_fingerprint() {
	typeset key=$1 home=$2
	mkdir -p "$home"
	chmod 700 "$home"
	gpg --homedir "$home" --batch --no-options --with-colons --show-keys "$key" \
		2> "$home/stderr" |
		awk -F: '$1 == "fpr" && !found++ { print $10 }'
}

# file_approval <tree> <key> <username> <token>: the handler-shaped application the console's
# decision needs, filed in applications/ under its own token. Every field the
# approval reads is here, and there is no outside address, so the confirmation
# letter has nowhere to go and the pass does not depend on it.
file_approval() {
	typeset tree=$1 key=$2 username=$3 token=$4 fingerprint
	# The handler records the inspected fingerprint when it files the
	# application; the fixture stands in for that step, so it reads the same
	# field from the key it was given.
	fingerprint=$(key_fingerprint "$key" "$tree/gpg-read") || {
		sed -n '1,10p' "$tree/gpg-read/stderr" >&2
		die "the fixture key could not be read"
	}
	[ -n "$fingerprint" ] || die "the fixture key has no fingerprint"
	mkdir -p "$tree/store/applications"
	jq -n --arg token "$token" --arg username "$username" \
		--arg fingerprint "$fingerprint" --rawfile key "$key" '{
		username: $username,
		status_token: $token,
		filed_at: "2026-11-01T09:00:00Z",
		front_end: "web",
		stage: "received",
		answers: {},
		mail_keys: [{mailbox: "", fingerprint: $fingerprint, material: $key, verdict: "works"}],
		upload_key: {mailbox: "", fingerprint: "SHA256:fixture", material: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEneyKlmR58gWNLesodiRodRAss6LnzTWOXQZDDTwgqE alice@example", verdict: "unchecked"},
		rail: "",
		no_charge: true,
		# The applicant asked us to start now, so the approval supplies the
		# account at once. Without this the fourteen-day hold leaves the
		# keyring empty until its sweep, which is not what this pass checks.
		acceptances: [{"document": "immediate supply and the digital-content acknowledgement", "version": "fixture"}],
		question_list: "fixture"
	}' > "$tree/store/applications/$token.json"
}

# file_body_approval <tree> <key>: a community body's application, so the
# console's free approval takes the group path and the drain writes the mail
# tables on its way. One mailbox, which owns the site; no outside address and an
# empty upload key, so the pass makes no hosting lanes and depends on no
# external mail address.
file_body_approval() {
	typeset tree=$1 key=$2
	mkdir -p "$tree/store/applications"
	jq -n --arg token "$body_token" --arg key "$(cat "$key")" '{
		username: "warden",
		status_token: $token,
		filed_at: "2026-11-01T09:00:00Z",
		front_end: "web",
		stage: "received",
		domain: "parish.example",
		outside_address: null,
		answers: {
			whose: "body",
			body_name: "Parish of Example",
			body_kind: "parish",
			body_domain: "parish.example",
			body_records: "yes",
			body_addresses: "secretary: own",
			body_account_names: "parish-secretary"
		},
		mail_keys: [{mailbox: "parish-secretary", fingerprint: "1111 2222 3333 4444", material: $key, verdict: "works"}],
		upload_key: {mailbox: "", fingerprint: "", material: "", verdict: "unchecked"},
		rail: "cash",
		no_charge: true,
		acceptances: [{"document": "terms", "version": "fixture"}],
		question_list: "fixture"
	}' > "$tree/store/applications/$body_token.json"
}

# file_export <tree>: a proved session and the intent the account page files.
# The proof is the root-written file the drain checks, with a real 64 hex name
# and a live expiry, and the intent's id sorts after the console's ULID so the
# second pass reads it after the account exists.
file_export() {
	typeset tree=$1 session proof
	session=01arz3ndektsv4rrffq69g5faw
	proof=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
	printf '{"username":"alice","expires":%s}\n' "$(( $(date +%s) + 3600 ))" \
		> "$tree/logins/$proof"
	printf '{"created_at":"2026-11-01T09:00:00Z","proof":"%s"}\n' "$proof" > "$tree/store/sessions/$session.json"
	printf '{"id":"09ZZZZZZZZZZZZZZZZZZZZZZZZ","kind":"export","filed_at":"2026-11-01T09:05:00Z","username":"alice","session":"%s"}\n' \
		"$session" > "$tree/store/intents/09ZZZZZZZZZZZZZZZZZZZZZZZZ.json"
}

# group_key <out> <address> [extra address...]: an armored key whose UIDs are
# exactly the addresses the fixture gives it, and its primary fingerprint. The
# real gpg is used: the publisher filters the certificate by mailbox UID.
group_key() (
	typeset out=$1 address=$2 home fingerprint uid
	shift 2
	home=$out.gnupg
	# shellcheck disable=SC2031 # the key lives in this subshell's own home
	export GNUPGHOME="$home"
	mkdir -m 700 "$home"
	gpg --batch --no-options --pinentry-mode loopback --passphrase '' \
		--quick-generate-key "Fixture <$address>" ed25519 cert never || return 1
	fingerprint=$(gpg --batch --no-options --with-colons --list-keys |
		awk -F: '$1 == "fpr" && !found++ { print $10 }')
	[ -n "$fingerprint" ] || return 1
	gpg --batch --no-options --pinentry-mode loopback --passphrase '' \
		--quick-add-key "$fingerprint" cv25519 encr never || return 1
	for uid in "$@"; do
		gpg --batch --no-options --pinentry-mode loopback --passphrase '' \
			--quick-add-uid "$fingerprint" "Fixture <$uid>" || return 1
	done
	gpg --batch --no-options --armor --export "$fingerprint" > "$out" || return 1
	gpgconf --kill gpg-agent 2>/dev/null || true
	printf '%s\n' "$fingerprint" > "$out.fpr"
)

# group_account <tree> <name> <domain> <created> <fingerprint>
group_account() {
	typeset tree=$1 name=$2 domain=$3 created=$4 fingerprint=$5
	mkdir -p "$tree/store/accounts/$name"
	jq -n --arg name "$name" --arg domain "$domain" --arg created "$created" \
		--arg fingerprint "$fingerprint" '{
		version: 1, username: $name, state: "active", decision: "approve",
		decided_at: $created, rail: "no_charge", no_charge: true,
		created_at: $created, mail_key: $fingerprint, group: $domain
	}' > "$tree/store/accounts/$name/account.json"
}

# group_record <tree> <domain> <created> <accounts: comma separated>
group_record() {
	typeset tree=$1 domain=$2 created=$3 accounts=$4
	mkdir -p "$tree/store/groups/$domain"
	jq -n --arg domain "$domain" --arg created "$created" --arg accounts "$accounts" '{
		version: 1, domain: $domain, name: "Fixture", kind: "parish",
		payment: {rail: "no_charge", no_charge: true, paid_until: null},
		accounts: ($accounts | split(",")), site_owner: ($accounts | split(",")[0]),
		created_at: $created
	}' > "$tree/store/groups/$domain/group.json"
}

group_http_answer() {
	typeset domain=$1 hash=$2 status=$3 label="$4" expect="${5:-}" actual
	typeset port=${WKD_REHEARSAL_GROUP_PORT:-}
	[ -n "$port" ] || return 0
	actual=$(curl --noproxy '*' -ksS --max-time 5 \
		--resolve "$domain:$port:127.0.0.1" \
		-D "$work/group-http.headers" -o "$work/group-http.body" -w '%{http_code}' \
		"https://$domain:$port/.well-known/openpgpkey/hu/$hash") ||
		fail "$domain $label: HTTPS probe failed"
	[ "$actual" = "$status" ] || fail "$domain $label: HTTP $actual, wanted $status"
	tr -d '\r' < "$work/group-http.headers" > "$work/group-http.clean"
	grep -iq '^cache-control: no-store$' "$work/group-http.clean" ||
		fail "$domain $label: response is cacheable"
	if [ -n "$expect" ]; then
		cmp -s "$expect" "$work/group-http.body" ||
			fail "$domain $label: HTTPS returned a different key"
	else
		[ ! -s "$work/group-http.body" ] || fail "$domain $label: nonempty miss or fault"
	fi
	printf 'WKD transition: %s %s -> %s\n' "$domain" "$label" "$actual"
}

# group_answer <domain> <hash> <yes|no> [expected fingerprint] [context]: the
# marker, active pointer and entry must agree with the answer the responder
# would give.
group_answer() {
	typeset domain=$1 hash=$2 want=$3 expected="${4:-}" where="${5:-}" got=no
	typeset dir="$group_public/wkd/$domain" gen='' actual
	if [ -f "$dir/enabled" ] && [ -f "$dir/active" ]; then
		gen=$(jq -er '.generation' "$dir/active" 2>/dev/null) || gen=''
		if [ -n "$gen" ] && [ -f "$dir/$gen/$hash.pgp" ]; then
			got=yes
		fi
	fi
	[ "$got" = "$want" ] ||
		fail "$domain $hash: wanted a $want answer, got $got${where:+ ($where)}"
	[ "$want" = no ] || [ -z "$expected" ] || {
		mkdir -p "$work/wkd-gpg"
		actual=$(gpg --batch --no-options --homedir "$work/wkd-gpg" --with-colons \
			--show-keys "$dir/$gen/$hash.pgp" 2>/dev/null |
			awk -F: '$1 == "fpr" && !found++ { print $10 }')
		[ "$actual" = "$expected" ] ||
			fail "$domain $hash: served $actual, wanted $expected${where:+ ($where)}"
	}
	if [ "$want" = yes ]; then
		group_http_answer "$domain" "$hash" 200 "$where" "$dir/$gen/$hash.pgp"
	else
		group_http_answer "$domain" "$hash" 404 "$where"
	fi
}

group_uid() {
	typeset domain=$1 hash=$2 want=$3 gen
	gen=$(jq -er '.generation' "$group_public/wkd/$domain/active")
	mkdir -p "$work/wkd-gpg"
	gpg --batch --no-options --homedir "$work/wkd-gpg" --with-colons \
		--show-keys "$group_public/wkd/$domain/$gen/$hash.pgp" 2>/dev/null |
		awk -F: '$1 == "uid" { print $10 }' > "$work/wkd-uids"
	grep -qxF "$want" "$work/wkd-uids" ||
		fail "$domain $hash: UID list has no $want"
}

# set_route <file> <address> <target>: replace that full-address line, or add it.
set_route() {
	typeset file=$1 address=$2 target=$3 tmp=$1.tmp
	awk -v address="$address" -v target="$target" '
		{ key = $1; sub(/:$/, "", key) }
		key == address { print address ": " target; found = 1; next }
		{ print }
		END { if (!found) print address ": " target }
	' "$file" > "$tmp" && mv "$tmp" "$file"
}

# group_pass: one drain run against the group fixture's real-gpg config.
group_pass() {
	if ! "$drain_bin" --config "$work/group.toml" > "$work/group-out" 2>&1; then
		sed -n 1,40p "$work/group-out" >&2
		fail "the drain failed on a hosted-domain WKD pass"
	fi
}

# assert_fixture <dir>: the shape the pass depends on, before anything runs.
assert_fixture() {
	typeset tree=$1 ok=yes
	[ -f "$tree/store/intents/01AAAAAAAAAAAAAAAAAAAAAAAA.json" ] || ok=no
	[ -f "$tree/store/intents/01BBBBBBBBBBBBBBBBBBBBBBBB.json" ] || ok=no
	[ -x "$tree/bin/sendmail" ] || ok=no
	[ -x "$tree/bin/curl" ] || ok=no
	[ -f "$tree/key" ] || ok=no
	[ -d "$tree/store/rates" ] || ok=no
	[ -d "$tree/httpd.d" ] || ok=no
	[ "$(cat "$tree/etc/mail/mail_domains")" = kyriakon.net ] || ok=no
	[ "$ok" = yes ]
}

full_run() {
	# pdksh traces a function call but not its body when the caller sets -x, so
	# the trace is switched on here, where it covers each step.
	if [ "${WKD_FIXTURE_TRACE:-}" = 1 ]; then set -x; fi
	[ "$(uname -s)" = OpenBSD ] || missing "the full run needs OpenBSD's unveil(2) and pledge(2); use --self-test"
	[ -x "$drain_bin" ] || missing "no drain binary at $drain_bin; set KYRIAKON_DRAIN_BIN"
	[ -x "$keygen_check" ] || missing "no key checker"
	[ -f "$config_src" ] || missing "no drain.toml at $config_src"

	if [ "$#" -eq 0 ]; then
		# /tmp is already unveiled by the drain, hiding missing fixture rules.
		work=$(mktemp -d /var/db/kyriakon-verify.XXXXXX) || exit 1
		trap 'rm -rf "$work"' EXIT
	else
		# The hosting check owns cleanup and reads these same stamped sources.
		work=$1
	fi
	tree=$work/fixture
	typeset public_root=${2:-$tree/home/www}
	make_fixture "$tree" || die "could not make the fixture"
	assert_fixture "$tree" || die "the fixture is incomplete"
	config_for "$tree" "$public_root" > "$work/drain.toml"

	[ -x "$admin_bin" ] ||
		missing "no console at $admin_bin; set KYRIAKON_ADMIN_BIN"
	[ -f "$wkd_key" ] || missing "no WKD test key source at $wkd_key"
	command -v gpg >/dev/null 2>&1 ||
		missing "GnuPG is needed to publish and inspect the fixture's WKD key"
	command -v jq >/dev/null 2>&1 || missing "jq is needed to write the fixture's application"

	# The console signs an approval of the fixture's application with the same
	# key the drain verifies, so the pass below carries a real root verb.
	file_approval "$tree" "$wkd_key" alice "$status_token"
	if ! "$admin_bin" --config "$work/drain.toml" approve-free alice "$status_token" \
		> "$work/admin-out" 2>&1; then
		sed -n 1,20p "$work/admin-out" >&2
		die "the console could not sign the fixture's decision"
	fi
	# The body's free approval takes the group path, and the drain's own
	# provision-group transition writes mail_domains. That is the table write
	# the stale lock below is reaped by.
	file_body_approval "$tree" "$key_src"
	if ! "$admin_bin" --config "$work/drain.toml" approve-free warden "$body_token" \
		> "$work/admin-body-out" 2>&1; then
		sed -n 1,20p "$work/admin-body-out" >&2
		die "the console could not sign the fixture's body decision"
	fi

	file_approval "$tree" "$refused_key" basil "$refused_token"
	"$admin_bin" --config "$work/drain.toml" approve-free basil "$refused_token" ||
		die "the console could not sign the signing-only key fixture's decision"

	# The pass must finish. Its stderr carries the malformed intent's report,
	# which is expected; the exit status is what says unveil and pledge held.
	if ! "$drain_bin" --config "$work/drain.toml" > "$work/out" 2>&1; then
		sed -n 1,40p "$work/out" >&2
		fail "the drain failed under unveil and pledge"
	fi

	grep -q 'no encryption-capable key or subkey' "$tree/store/journal.jsonl" ||
		fail "the drain did not inspect the signing-only key"
	[ ! -e "$tree/store/accounts/basil/account.json" ] ||
		fail "the drain provisioned the refused application"

	# The approval reached the store, the keyring and the privileged scripts:
	# account_on_box read /etc/passwd, name_allowed read the reserved names, and
	# the four scripts ran by execve under the pledge.
	[ -f "$tree/store/accounts/alice/account.json" ] ||
		fail "the approval wrote no account record"
	grep -q '"no_charge": true' "$tree/store/accounts/alice/account.json" ||
		fail "the approval did not record the free decision"
	[ -f "$tree/keyring/alice.asc" ] ||
		fail "the approval did not write the member's key into the keyring"
	# The body's approval took the group path and wrote the mail tables on the
	# way. That write also proves the kernel lock beside the table opens under
	# the veil: a refused open aborts the approval.
	[ -f "$tree/store/groups/parish.example/group.json" ] ||
		fail "the body approval wrote no group record"
	[ -f "$tree/store/accounts/parish-secretary/account.json" ] ||
		fail "the body approval wrote no mailbox account"
	[ -f "$tree/keyring/parish-secretary.asc" ] ||
		fail "the body approval did not write the mailbox key into the keyring"
	grep -qx 'parish.example' "$tree/etc/mail/mail_domains" ||
		fail "the body approval did not add its domain to mail_domains"
	[ -f "$tree/etc/mail/mail_domains.lock" ] ||
		fail "the table writer left no kernel lock file"
	for script in add-user.sh provision-member.sh; do
		grep -q "$script" "$tree/log/scripts" ||
			fail "the approval did not run $script"
	done
	grep -q '"outcome":"applied"' "$tree/store/journal.jsonl" ||
		fail "the approval was not journalled as applied"
	# The malformed intent is a pass failure the drain mails about: the stub's
	# marker is proof that fork and exec of sendmail survived the pledge.
	grep -q 'the drain failed' "$tree/log/sendmail" ||
		die "no failure notice was enqueued; sendmail was not run"
	# The unknown kind is refused and left where the release that knows it finds it.
	grep -q 'refused' "$tree/store/journal.jsonl" ||
		die "the unknown intent was not journalled as refused"
	[ -f "$tree/store/intents/01BBBBBBBBBBBBBBBBBBBBBBBB.json" ] ||
		die "the refused intent was removed instead of kept"
	# The rate cache was fetched by curl and written by the pass.
	grep -q '409.44' "$tree/store/rates/xmr-gbp.json" ||
		die "the rate cache was not written"

	# A second pass, with the member now on the box and a proved session, carries
	# the export: public_root is written and every file is chowned.
	printf 'alice:*:1001:1001::0:0:Alice:/nonexistent:/sbin/nologin\n' >> "$tree/passwd"
	mkdir -p "$public_root/alice.kyriakon.net"
	# The provisioning stubs leave the OS account and exact route to the fixture.
	# Use real GnuPG for the passing publication, under the drain's actual pledge.
	typeset wkd_view gpg_bin generation expected actual
	wkd_view="$public_root/wkd/kyriakon.net"
	mkdir -p "$wkd_view"
	chmod 0755 "$wkd_view"
	# The hosted routes are in the table before the platform view is stamped:
	# static witnesses this one table for every domain, so the platform's active
	# pointer must be built from the table the group passes will also use.
	for route in \
		'secretary@parish.example: parish-secretary' \
		'office@parish.example: parish-secretary' \
		'hall@parish.example: parish-secretary' \
		'curate@parish.example: curate' \
		'secretary@other.example: other-secretary'; do
		grep -qxF "$route" "$tree/etc/mail/virtuals" ||
			printf '%s\n' "$route" >> "$tree/etc/mail/virtuals"
	done
	: > "$wkd_view/enabled"
	printf 'alice@kyriakon.net: alice\n' >> "$tree/etc/mail/virtuals"
	gpg_bin=$(command -v gpg) || missing "gpg is needed to prepare the fixture's WKD key"
	sed -e "s|^gpg = .*|gpg = \"$gpg_bin\"|" "$work/drain.toml" > "$work/wkd.toml"
	file_export "$tree"
	if ! "$drain_bin" --config "$work/wkd.toml" > "$work/export-out" 2>&1; then
		sed -n 1,40p "$work/export-out" >&2
		fail "the drain failed on the export pass"
	fi
	# A file list rather than `find -quit`: OpenBSD's find has no `-quit`, and
	# grep exiting early would make the pipeline a SIGPIPE under pipefail.
	# A refused export still exits zero, so the bundle's absence is asserted
	# before find, whose failure under `set -e` would otherwise be silent.
	if [ ! -d "$public_root/alice.kyriakon.net/export" ]; then
		sed -n '1,40p' "$work/export-out" >&2
		tail -n 8 "$tree/store/journal.jsonl" >&2
		fail "the export pass wrote no bundle under public_root"
	fi
	find "$public_root/alice.kyriakon.net/export" -type f > "$work/export-files" 2>/dev/null ||
		fail "the export bundle could not be listed"
	[ -s "$work/export-files" ] || fail "the export wrote no bundle under public_root"
	generation=$(jq -er '.generation' "$wkd_view/active") ||
		fail "WKD did not activate a view under unveil and pledge"
	# The approval records no fingerprint for a fixture key it did not inspect;
	# what WKD must serve is the keyring entry delivery reads, so read that.
	installed="$tree/keyring/alice.asc"
	[ -f "$installed" ] || fail "the approval wrote no installed delivery key"
	expected=$(key_fingerprint "$installed" "$tree/gpg-read") || {
		sed -n '1,10p' "$tree/gpg-read/stderr" >&2
		fail "the installed delivery key could not be read"
	}
	[ -n "$expected" ] || fail "the installed delivery key has no fingerprint"
	# A fixture approval that ran no key check records no fingerprint; when it
	# did, it must name the installed key.
	recorded=$(jq -r '.mail_key // empty' "$tree/store/accounts/alice/account.json")
	[ -z "$recorded" ] || [ "$recorded" = "$expected" ] ||
		fail "the installed fingerprint does not match the account record"
	mkdir -m 700 "$work/wkd-gpg"
	"$gpg_bin" --batch --no-options --homedir "$work/wkd-gpg" --with-colons --show-keys \
		"$wkd_view/$generation/kei1q4tipxxu1yj79k9kfukdhfy631xe.pgp" \
		> "$work/wkd-key" 2>&1 || {
		sed -n 1,20p "$work/wkd-key" >&2
		fail "WKD did not publish a readable binary key for alice"
	}
	actual=$(awk -F: '$1 == "fpr" && !found++ { print $10 }' "$work/wkd-key")
	[ "$actual" = "$expected" ] || fail "WKD did not publish the installed primary fingerprint"
	rm "$wkd_view/enabled"
	cp -R "$wkd_view" "$work/platform-view"

	# --- hosted group WKD -------------------------------------------------
	# Hosted domains publish only while the release switch is on. They run in a
	# copy of the fixture so the individual platform view, its virtuals stamp
	# and its generation are exactly what the HTTPS half then verifies.
	typeset group_tree="$work/group-tree" group_public="$public_root"
	typeset group_view="$wkd_view"
	rm -rf "$group_tree"
	cp -R "$tree" "$group_tree"
	config_for "$group_tree" "$group_public" |
		sed -e "s|^gpg = .*|gpg = \"$gpg_bin\"|" \
			-e "s|^virtuals = .*|virtuals = \"$tree/etc/mail/virtuals\"|" \
			-e "s|^keyring_dir = .*|keyring_dir = \"$tree/keyring\"|" \
			> "$work/group.toml"
	: > "$group_view/enabled"
	# Two hosted domains answer the same localpart from different keys. The
	# fixture also carries an address whose mailbox account name differs, a
	# matching alias, an alias whose key has no UID for it, and a route with no
	# key UID at all. Hashes are the WKD routing hashes of those localparts.
	typeset parish_created other_created readded k1 k2 k3 gen other_gen
	typeset h_secretary h_office h_hall h_rector h_curate h_postmaster
	parish_created=2026-11-01T10:00:00Z
	other_created=2026-11-01T11:00:00Z
	readded=2026-11-04T10:00:00Z
	h_secretary=1jrqqyeecwr5jxdbtz5uj5hqrh65c5iy
	h_office=h3b8ei4jx9oxj6j4qc4preb5tam67ys9
	h_hall=jpx7a5w7kbbqq15mwcwjrm5mhz831s6j
	h_rector=zwuud4d6tyetzudgrbhy3a6otbw9n18q
	h_curate=rj7asc5yncy53xo1t437ynj6xi79woap
	h_postmaster=17o8za5yunot7q6wddwcs4jqodngre8t

	group_key "$work/parish-secretary.asc" secretary@parish.example \
		office@parish.example rector@parish.example ||
		fail "could not make the parish fixture key"
	group_key "$work/other-secretary.asc" secretary@other.example ||
		fail "could not make the other fixture key"
	group_key "$work/curate.asc" curate@parish.example ||
		fail "could not make the curate fixture key"
	k1=$(cat "$work/parish-secretary.asc.fpr")
	k2=$(cat "$work/other-secretary.asc.fpr")
	k3=$(cat "$work/curate.asc.fpr")
	cp "$work/parish-secretary.asc" "$tree/keyring/parish-secretary.asc"
	cp "$work/other-secretary.asc" "$tree/keyring/other-secretary.asc"
	cp "$work/curate.asc" "$tree/keyring/curate.asc"

	for name in parish-secretary other-secretary curate; do
		grep -q "^$name:" "$group_tree/passwd" ||
			printf '%s:*:1101:1101::0:0:Fixture:/nonexistent:/sbin/nologin\n' "$name" \
				>> "$group_tree/passwd"
	done
	group_account "$group_tree" parish-secretary parish.example 2026-11-02T10:00:00Z "$k1"
	group_account "$group_tree" other-secretary other.example 2026-11-03T10:00:00Z "$k2"
	group_account "$group_tree" curate parish.example 2026-11-02T10:05:00Z "$k3"
	group_record "$group_tree" parish.example "$parish_created" parish-secretary,curate
	group_record "$group_tree" other.example "$other_created" other-secretary
	grep -qx 'other.example' "$group_tree/etc/mail/mail_domains" ||
		printf 'other.example\n' >> "$group_tree/etc/mail/mail_domains"
	for route in \
		'secretary@parish.example: parish-secretary' \
		'office@parish.example: parish-secretary' \
		'hall@parish.example: parish-secretary' \
		'curate@parish.example: curate' \
		'secretary@other.example: other-secretary'; do
		grep -qxF "$route" "$tree/etc/mail/virtuals" ||
			printf '%s\n' "$route" >> "$tree/etc/mail/virtuals"
	done
	mkdir -p "$group_tree/httpd.d"
	printf 'server "parish.example" {\n\tlisten on 127.0.0.1 port 8080\n}\n' \
		> "$group_tree/httpd.d/parish.example.conf"

	# Other's vhost is not written yet, so its readiness is false while parish's
	# answers are live: one domain's readiness never stops the other.
	group_pass
	group_answer parish.example "$h_secretary" yes "$k1" primary
	group_answer parish.example "$h_office" yes "$k1" matching alias
	group_answer parish.example "$h_hall" no '' alias without its UID
	group_answer parish.example "$h_rector" no '' route not added yet
	group_answer parish.example "$h_curate" yes "$k3" second mailbox
	group_answer parish.example "$h_postmaster" no '' bare role route
	group_answer other.example "$h_secretary" no '' held off for TLS
	group_uid parish.example "$h_secretary" 'Fixture <secretary@parish.example>'
	gen=$(jq -er '.generation' "$group_public/wkd/parish.example/active") ||
		fail "parish.example has no active WKD generation"
	[ "$(jq -er '.instance' "$group_public/wkd/parish.example/$gen/$h_secretary.json")" = \
		"$parish_created/2026-11-02T10:00:00Z" ] ||
		fail "a group answer did not bind the group and account instances"
	[ "$(stat -f '%u:%Lp' "$group_public/wkd/parish.example")" = '0:755' ] ||
		fail "a hosted WKD tree is not root-owned and only root-writable"

	printf 'server "other.example" {\n\tlisten on 127.0.0.1 port 8080\n}\n' \
		> "$group_tree/httpd.d/other.example.conf"
	group_pass
	group_answer other.example "$h_secretary" yes "$k2" second hosted domain
	other_gen=$(jq -er '.generation' "$group_public/wkd/other.example/active") ||
		fail "other.example has no active WKD generation"
	cmp -s "$group_public/wkd/parish.example/$gen/$h_secretary.pgp" \
		"$group_public/wkd/other.example/$other_gen/$h_secretary.pgp" &&
		fail "two hosted domains served the same key for the same localpart"

	# A name that resolves keeps its directory off while its neighbour serves;
	# losing the vhost, later, does the same.
	printf 'openpgpkey.parish.example\n' > "$tree/dig-blocked"
	group_pass
	group_answer parish.example "$h_secretary" no '' held off for DNS
	group_answer other.example "$h_secretary" yes "$k2" while DNS holds parish
	rm "$tree/dig-blocked"
	group_pass
	group_answer parish.example "$h_secretary" yes "$k1" DNS restored
	mv "$group_tree/httpd.d/parish.example.conf" "$work/parish.conf.held"
	group_pass
	group_answer parish.example "$h_secretary" no '' held off for TLS
	group_answer other.example "$h_secretary" yes "$k2" while TLS holds parish
	mv "$work/parish.conf.held" "$group_tree/httpd.d/parish.example.conf"
	group_pass
	group_answer parish.example "$h_secretary" yes "$k1" TLS restored

	# A per-domain disable marker holds one domain off while its neighbour
	# serves, and removing it brings the domain back on the next pass.
	: > "$group_public/wkd/parish.example/disabled"
	group_pass
	group_answer parish.example "$h_secretary" no '' operator disabled
	group_answer other.example "$h_secretary" yes "$k2" while parish is disabled
	[ ! -e "$group_public/wkd/parish.example/active" ] ||
		fail "a disabled scope kept its active view"
	rm "$group_public/wkd/parish.example/disabled"
	group_pass
	group_answer parish.example "$h_secretary" yes "$k1" disable removed

	# Adding an alias publishes it; repointing an alias at a mailbox whose key
	# carries no UID for that address withdraws it, and restoring the route
	# brings it back. Removing a mailbox from the group withdraws its answers
	# even though the account and route remain.
	set_route "$tree/etc/mail/virtuals" rector@parish.example parish-secretary
	group_pass
	group_answer parish.example "$h_rector" yes "$k1" added alias
	set_route "$tree/etc/mail/virtuals" office@parish.example curate
	group_pass
	group_answer parish.example "$h_office" no '' reassigned alias without its UID
	set_route "$tree/etc/mail/virtuals" office@parish.example parish-secretary
	group_pass
	group_answer parish.example "$h_office" yes "$k1" alias restored
	jq '.accounts = ["parish-secretary"]' "$group_tree/store/groups/parish.example/group.json" \
		> "$work/group.json" && mv "$work/group.json" "$group_tree/store/groups/parish.example/group.json"
	group_pass
	group_answer parish.example "$h_curate" no '' mailbox removed from group
	jq '.accounts += ["curate"]' "$group_tree/store/groups/parish.example/group.json" \
		> "$work/group.json" && mv "$work/group.json" "$group_tree/store/groups/parish.example/group.json"
	group_pass
	group_answer parish.example "$h_curate" yes "$k3" mailbox re-added

	# A handover touches none of the answer: the record's site owner is not an
	# identity any key is bound to.
	gen=$(jq -er '.generation' "$group_public/wkd/parish.example/active")
	cp "$group_public/wkd/parish.example/$gen/$h_secretary.pgp" "$work/before-handover.pgp"
	jq '.site_owner = "curate"' "$group_tree/store/groups/parish.example/group.json" \
		> "$work/group.json" && mv "$work/group.json" "$group_tree/store/groups/parish.example/group.json"
	group_pass
	gen=$(jq -er '.generation' "$group_public/wkd/parish.example/active")
	cmp -s "$work/before-handover.pgp" "$group_public/wkd/parish.example/$gen/$h_secretary.pgp" ||
		fail "a site-owner handover changed a WKD answer"

	# Offboarding removes the domain tree; re-adding it starts from a new
	# generation and the new record's instance rather than inheriting either.
	rm "$group_tree/store/groups/other.example/group.json"
	group_pass
	group_http_answer other.example "$h_secretary" 404 'offboarded'
	[ ! -e "$group_public/wkd/other.example" ] ||
		fail "offboarding left the hosted domain's WKD tree behind"
	group_record "$group_tree" other.example "$readded" other-secretary
	group_pass
	group_answer other.example "$h_secretary" yes "$k2" domain re-added
	other_gen=$(jq -er '.generation' "$group_public/wkd/other.example/active") ||
		fail "the re-added domain has no active WKD generation"
	[ "$(jq -er '.instance' "$group_public/wkd/other.example/$other_gen/$h_secretary.json")" = \
		"$readded/2026-11-03T10:00:00Z" ] ||
		fail "a re-added domain inherited its old instance"

	if [ -n "${WKD_REHEARSAL_GROUP_PORT:-}" ]; then
		rm "$group_public/wkd/parish.example/active"
		group_http_answer parish.example "$h_secretary" 503 'interrupted activation'
		group_http_answer other.example "$h_secretary" 200 'unaffected during fault' \
			"$group_public/wkd/other.example/$other_gen/$h_secretary.pgp"
		group_pass
		group_answer parish.example "$h_secretary" yes "$k1" 'restart after fault'

		rm "$group_view/enabled"
		group_http_answer parish.example "$h_secretary" 404 'global rollback'
		group_http_answer other.example "$h_secretary" 404 'global rollback'
		: > "$group_view/enabled"
		group_pass
		group_answer parish.example "$h_secretary" yes "$k1" 'global rollback lifted'
	fi


	# A box whose card rail is not configured has no webhook secret, and
	# `transitions::stripe` reports that instead of failing the pass. The
	# sandbox has to agree: unveil remembers a non-directory by name, so a
	# missing secret passes unveil and would fail the probe. Point only this
	# value at an absent file; the Stripe API key shares the fixture.
	mkdir -p "$work/no-secret-www"
	sed -e "s|^stripe_webhook_secret = .*|stripe_webhook_secret = \"$work/no-webhook-secret\"|" \
		-e "s|^public_root = .*|public_root = \"$work/no-secret-www\"|" \
		"$work/drain.toml" > "$work/no-secret.toml"
	if ! "$drain_bin" --config "$work/no-secret.toml" > "$work/no-secret-out" 2>&1; then
		sed -n 1,40p "$work/no-secret-out" >&2
		fail "the drain failed with no Stripe webhook secret"
	fi

	# A path whose parent does not exist fails at unveil, and the message names
	# the path and the errno text: the operator can fix the config from cron mail.
	sed -e "s|^store_root = .*|store_root = \"$work/no-such-parent/store\"|" \
		-e "s|^public_root = .*|public_root = \"$work/no-secret-www\"|" \
		"$work/drain.toml" > "$work/bad.toml"
	if "$drain_bin" --config "$work/bad.toml" > "$work/bad-out" 2>&1; then
		die "a missing store root was accepted"
	fi
	grep -q 'unveil' "$work/bad-out" || {
		sed -n 1,10p "$work/bad-out" >&2
		die "the failure does not name unveil"
	}
	grep -q "$work/no-such-parent/store" "$work/bad-out" ||
		die "the failure does not name the path"
	grep -q 'No such file or directory' "$work/bad-out" ||
		die "the failure does not carry the errno text"

	# The alias tests changed the one table static witnesses after the platform
	# view was stamped. Take the table stamp from a hosted domain's fresh active
	# pointer (same table) and keep the platform answer the individual pass
	# already verified; no second GnuPG publication is needed.
	parish_active=$(jq -er '.generation as $g | {generation: $g, virtuals, checked_until}' \
		"$public_root/wkd/parish.example/active") ||
		fail "no hosted active pointer to witness the final table"
	generation=$(printf '%s' "$parish_active" | jq -er '.generation')
	rm -rf "$wkd_view"
	mkdir -p "$wkd_view/$generation"
	snapshot_generation=$(find "$work/platform-view" -mindepth 1 -maxdepth 1 -type d | head -n 1)
	cp -R "$snapshot_generation"/. "$wkd_view/$generation/"
	printf '%s\n' "$parish_active" > "$wkd_view/active"
	chmod 0755 "$wkd_view"
	: > "$wkd_view/enabled"
	for domain in parish.example other.example; do
		if [ -d "$public_root/wkd/$domain" ]; then
			: > "$public_root/wkd/$domain/enabled"
		fi
	done
	printf '\nverify-drain-sandbox: the drain unveiled, pledged and finished a pass\n'
}

# missing <why> only exists so the full-run guards read as one shape.
missing() {
	die "$*"
}

# --- self-test ---------------------------------------------------------------
#
# The fixture, its stubs and the generated config are what the pass rests on;
# all of them are built with no binary and no unveil here.

self_test() {
	typeset tree conf
	self_test_begin
	# shellcheck disable=SC2154 # set by self_test_begin in lib.sh
	tree=$self_test_work/fixture
	mkdir "$tree"
	make_fixture "$tree"

	check "the fixture has both intents" \
		"$(find "$tree/store/intents" -name '*.json' | wc -l | tr -d ' ')" 2
	check "the fixture has the box's account list" \
		"$(grep -c '^root:' "$tree/passwd")" 1
	check "the fixture's key is root-only" \
		"$(stat -f '%Lp' "$tree/key")" 600
	check "the fixture's sendmail is executable" \
		"$([ -x "$tree/bin/sendmail" ] && printf yes || printf no)" yes
	check "a complete fixture passes its own check" \
		"$(assert_fixture "$tree" >/dev/null 2>&1 && printf yes || printf no)" yes

	conf=$(config_for "$tree")
	check "the config points the store at the fixture" \
		"$(printf '%s\n' "$conf" | grep -cF "store_root = \"$tree/store\"")" 1
	check "the config points the approval key at the fixture" \
		"$(printf '%s\n' "$conf" | grep -cF "approval_key = \"$tree/key\"")" 1
	check "the config names the fixture's rate client" \
		"$(printf '%s\n' "$conf" | grep -cF "rates_fetch = \"$tree/bin/curl\"")" 1
	check "the config names the key checker this script checked" \
		"$(printf '%s\n' "$conf" | grep -cF "keygen_check = \"$keygen_check\"")" 1
	check "the config points the group vhosts at the fixture" \
		"$(printf '%s\n' "$conf" | grep -cF "group_conf_dir = \"$tree/httpd.d\"")" 1

	# A broken fixture must fail the check rather than the run.
	rm "$tree/bin/sendmail"
	check "a fixture without the enqueuer is refused" \
		"$(assert_fixture "$tree" >/dev/null 2>&1 && printf yes || printf no)" no

	self_test_end
}

case "${1:-}" in
--self-test)
	[ "$#" -eq 1 ] || usage
	self_test
	;;
--with-hosting)
	[ "$#" -eq 3 ] || usage
	full_run "$2" "$3"
	;;
"")
	full_run
	;;
*)
	usage
	;;
esac
