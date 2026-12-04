#!/bin/ksh
# deploy-mail.sh — bring the kyriakon.net mail stack up on the box.
#
# Runs ON the box as root (invoke under doas). It does NOT touch pf.conf: the
# mail port rules and the spamd divert-to greylisting stay propose-only human
# steps.
#
# Usage:
#   doas ksh deploy-mail.sh [--no-git-seed=empty|--no-git-seed=restore] [repo_dir]
#
#   repo_dir   checkout to install from; defaults to /usr/local/src/kyriakon-infra
#
# The writes it makes into files the box reads are checked without a box:
#
#   ksh deploy-mail.sh --self-test [repo_root]
#
# Idempotent. Re-running reinstalls the configs, rebuilds the two components,
# and restarts what is already running. It:
#   1. installs the packages the build and the daemons need
#   2. installs httpd.conf + acme-client.conf and issues the mail and site
#      certificates
#   3. installs smtpd.conf (with the queue key and the DKIM filter's domain
#      list), dovecot.conf, and seeds the mail tables the domain has to answer
#      for
#   4. generates the DKIM key if absent, and checks the published DKIM and SPF
#      records
#   5. builds and installs the Dovecot plugin and the kyriakon-encrypt binary
#      it runs per save
#   6. syncs the published keyring, starts every service, creates oliver
#
# The queue-encryption key is generated once and persisted in
# /etc/mail/queue.key (0600 root). It must stay stable: changing it makes
# queued mail undecryptable.

set -euo pipefail

key_seed=git

# Everything this installs lives under /usr/local, and doas, cron and rcctl all
# hand over a minimal PATH, so set it explicitly instead of trusting the caller.
PATH="/usr/local/sbin:/usr/local/bin:$PATH"
export PATH

script_dir=$(cd "$(dirname -- "$0")" && pwd)
# shellcheck disable=SC1091 # resolves at runtime from this script's directory
. "$script_dir/lib.sh"

queue_key_file=/etc/mail/queue.key
# smtpd's crypto_setup() requires exactly this many characters (KEY_SIZE in
# usr.sbin/smtpd/crypto.c) and uses them verbatim as the AES-256 key.
queue_key_len=32
dkim_key=/etc/mail/dkim/private.rsa.key
keyring_dir=$KYRIAKON_KEYRING_DIR
# The store root the drain owns, read here for the one fact the keyring install
# needs: which mail key an account record says the box is delivering with. A
# rotation changes it without changing the tracked key, and the install below
# leaves the rotated key alone.
store_root=$KYRIAKON_STORE_ROOT
encrypt_bin=/usr/local/sbin/kyriakon-encrypt

say() { printf '== %s\n' "$*"; }

# The one list of which scripts the box runs, and where. scripts/install-set.tsv
# is its own explanation, and lib.sh's install_rows is how this reads it. This
# deploy installs the /root/bin rows and the one /usr/local/libexec row (the
# member session shell), cron-apply.sh schedules the former, check-hygiene.sh
# checks the copies, and deploy.sh routes a changed script by its row.
install_set="$script_dir/install-set.tsv"

# retired_copies <destination>: the installed names the manifest marks retired,
# which this deploy removes. Before the control plane split out of this deploy
# the drain's scripts lived in /root/bin too, and a box from that time keeps
# them; the retired rows are that history, so the sweep is data rather than a
# second list that can drift from the table.
retired_copies() {
	manifest_retired_names "$install_set" "$1"
}

# docroot_targets: the manifest rows for the landing site's document root, one
# "source<TAB>installed-name" per line. An empty set is refused rather than
# installed as nothing: the restore installer fetches install.conf from this
# tree, and a deploy that skips it leaves the URL 404ing.
docroot_targets() {
	typeset targets
	targets=$(manifest_targets_route "$install_set" /home/www/kyriakon.net/www mail) || return 1
	[ -n "$targets" ] || return 1
	printf '%s\n' "$targets"
}

start_service() {
	rcctl enable "$1"
	if rcctl check "$1" >/dev/null 2>&1; then
		rcctl restart "$1"
	else
		rcctl start "$1"
	fi
	rcctl check "$1" >/dev/null 2>&1 \
		|| { printf '%s did not start; check /var/log/messages\n' "$1" >&2; exit 1; }
	printf 'running: %s\n' "$1"
}

# dkim_domains_add <file> <domain>: put <domain> in the DKIM filter's domain
# list, and print only when it was not already there, so a redeploy that changes
# nothing says nothing. The line is written by the mail-table command, the same
# locked shape the virtual table below uses, which also compares keys literally
# rather than as substrings: parish.example and sub.parish.example are different
# domains and both belong in the list.
dkim_domains_add() {
	typeset how
	# A fresh or replacement box has no list; this deploy is the only thing that
	# creates it, and the writer refuses a table that is not there.
	[ -e "$1" ] || install -m 0644 /dev/null "$1" || return 1
	how=$(mail_table add "$1" "$2") || return 1
	[ "$how" = added ] || return 0
	printf 'dkim domain %s added\n' "$2"
}

# dkim_domains_args lives in lib.sh: the deploy is no longer the only caller, so
# reload-smtpd.sh and provision-member.sh re-expand the filter's -d list from the
# same table after a body joins or leaves.

# set_virtual <table> <name> <entry>
#
# Replace the line whose localpart is exactly <name> with <entry>, or append it
# when there is none, and print which happened. The write is the mail-table
# command, which is also what the signup and removal scripts use: this file is
# the whole answer for local delivery, so an interrupted write that left a
# fragment would make addresses under it unreachable.
set_virtual() {
	typeset table="$1" how
	how=$(mail_table set "$table" "$3") || return 1
	printf 'virtual %s %s\n' "$2" "$how"
}

# require_mail_domains <table> <platform-domain>: the deploy's refusal. Prints
# lib.sh's one-line problem and returns 1 when the first line is not the platform
# domain, so the caller exits rather than seeding over or keeping a table that
# would address a new member on a body's domain.
require_mail_domains() {
	typeset problem
	problem=$(mail_domains_first_problem "$1" "$2")
	[ -z "$problem" ] && return 0
	printf '%s: %s\n' "$1" "$problem" >&2
	return 1
}

# merge_spamd_allowed <seed> <mail-domains> <destination>
#
# The greylist pass-through list, as the mail domain table names it. A box with
# none is seeded from the tracked file, which carries the header and the
# platform's own domain; every domain in the table that has no `@domain` line is
# appended under the same table lock the drain takes, and a line already there is
# not added twice. Installing the tracked file over the live one, which this
# used to do, deleted each body's line on every deploy, and spamd(8) traps a
# destination that has no line here rather than greylisting it.
merge_spamd_allowed() {
	typeset seed="$1" domains="$2" dst="$3" domain
	[ -f "$dst" ] || install -m 0644 "$seed" "$dst"
	while IFS= read -r domain; do
		# The same normalisation check-hygiene.sh compares with: a comment and
		# the spaces around a hand-edited line would otherwise become part of the
		# line this appends, and the next hygiene run would call that drift.
		domain=$(printf '%s' "$domain" | sed -e 's/#.*//' -e 's/[[:space:]]//g')
		[ -n "$domain" ] || continue
		mail_table add "$dst" "@$domain" >/dev/null || return 1
	done <"$domains"
}

# install_smtpd_conf lives in lib.sh: reload-smtpd.sh and provision-member.sh
# re-render the same template from the same two box files whenever they restart
# smtpd, so a body's domain is signed without waiting for the next deploy.

# install_indexes <root> — create the three generated index files and leave them
# 0644. `root` is /etc on the box and a fixture in the self-test, which is what
# lets the third lane's creation be checked without a box.
install_indexes() {
	typeset root="$1" i
	install -d -m 0755 "$root/httpd.d" "$root/gmid.d" "$root/acme-client.d"
	for i in "$root/httpd.d/index.conf" "$root/gmid.d/index.conf" \
		"$root/acme-client.d/index.conf"; do
		[ -e "$i" ] || : >"$i"
		chmod 0644 "$i"
	done
}

# fpr_of <file>: the primary fingerprint of the first key in a public key file,
# or nothing when it cannot be read. The same colon-output shape
# scripts/check-keyring-drift.sh compares.
fpr_of() {
	gpg --batch --no-tty --with-colons --import-options show-only --import "$1" 2>/dev/null \
		| awk -F: '$1 == "fpr" { print $10; exit }'
}

# install_keyring_key <key-file>: install one tracked key into the keyring, unless
# the account record names a different fingerprint. A member's rotation writes the
# new key into the keyring and the record together; installing the tracked key
# over it would silently revert delivery to a key the member no longer holds, and
# the published set is the operator's to update after a rotation.
#
# The file has to be a regular file gpg can read. `install -m 0644` dereferences a
# symlink, so a link pushed as keys/<localpart>.asc would copy its target into
# /etc/kyriakon/keys as a world-readable key on every deploy: the auto-merge guard
# refuses one, but a human merge is enough to get one in, so the deploy is the
# boundary that matters. Both refusals name the file and stop the install; a
# skipped key that the published set names is drift, which
# scripts/check-keyring-drift.sh would then report for ever.
install_keyring_key() {
	typeset name localpart account recorded tracked
	name=$(basename "$1")
	localpart=${name%.asc}
	if [ -L "$1" ] || [ ! -f "$1" ]; then
		printf 'refused %s: not a regular file\n' "$1" >&2
		return 1
	fi
	tracked=$(fpr_of "$1")
	if [ -z "$tracked" ]; then
		printf 'refused %s: gpg can read no key from it\n' "$1" >&2
		return 1
	fi
	account="$store_root/accounts/$localpart/account.json"
	if [ -f "$account" ] && command -v jq >/dev/null 2>&1; then
		recorded=$(jq -r '.mail_key // empty' "$account")
		if [ -n "$recorded" ] && [ "$recorded" != "$tracked" ]; then
			printf 'kept %s: the account record names %s and the tracked key is %s\n' \
				"$name" "$recorded" "$tracked" >&2
			printf '  the box keeps delivering with the rotated key; publish it to keys/%s.asc and deploy again\n' \
				"$localpart" >&2
			return 0
		fi
	fi
	write_atomic "$keyring_dir/$name" "" 0644 "$1" || return 1
	if [ "$localpart" = oliver ] && [ ! -e "$account" ]; then
		write_atomic "${keyring_dir%/*}/operator-key.fingerprint" "" 0644 print_operator_fingerprint ||
			return 1
	fi
	printf 'installed %s\n' "$name"
	warn_aead "$1"
}

print_operator_fingerprint() {
	printf '%s\n' "$tracked"
}

# The AEAD warning for one installed key. gpg picks AEAD (packet tag 20) when the
# recipient key advertises it, and no flag on the encrypt side overrides that:
# --rfc4880 does not stop it. That leaves delivery depending on the reader's AEAD
# support, where SEIPD (tag 18) is read by every implementation, and
# Thunderbird's feature check (MDC alone) reports such a key as advertising an
# unsupported feature. Dropping AEAD from the key's preferences (setpref) removes
# both the pref-aead subpacket and the AEAD feature bit, which makes gpg emit
# SEIPD instead. The fix itself runs on the workstation that holds the secret
# key, not here: scripts/rekey-mail-key.sh.
warn_aead() {
	if gpg --list-packets "$1" 2>/dev/null | grep -q 'pref-aead-algos'; then
		printf 'warning: %s advertises AEAD, so delivery would use packet tag 20 rather than SEIPD\n' "$(basename "$1")" >&2
		printf '  fix on the workstation holding the key: scripts/rekey-mail-key.sh\n' >&2
	fi
}

# queue_key_ensure <file>: leave <file> holding a queue key smtpd accepts, or
# refuse and say why.
#
# A missing file is a first deploy and gets a fresh key: 32 hex characters, the
# shape smtpd's crypto_setup() takes (base64 of 32 bytes is 44 and is rejected at
# startup). An existing key of the right length is kept, which is the whole point
# of the file: changing it makes everything still queued undecryptable.
#
# A file that exists and is unreadable or the wrong length is refused rather than
# rotated. A fresh key is only safe once the queue is empty, which the operator
# knows and the deploy does not, so replacing it is a decision: remove the file
# and run the deploy again.
#
# The new key is written beside the live file at 0600 and renamed onto it. A
# redirect onto the live path truncates it first, so a kill or a full disk
# between the truncate and the write leaves a zero-length key: install_smtpd_conf
# then refuses, and the next deploy would rotate over the key the queue's mail
# was encrypted with.
queue_key_ensure() {
	typeset key_file="$1" key candidate
	if [ -e "$key_file" ]; then
		key=$(cat "$key_file" 2>/dev/null) || {
			printf 'refusing: could not read the queue key in %s; remove it and run this deploy again to generate a new one, which makes anything still queued undecryptable\n' \
				"$key_file" >&2
			return 1
		}
		[ "${#key}" -eq "$queue_key_len" ] || {
			printf 'refusing: %s holds a %s-character queue key and smtpd requires %s; remove it and run this deploy again to generate a new one, which makes anything still queued undecryptable\n' \
				"$key_file" "${#key}" "$queue_key_len" >&2
			return 1
		}
		return 0
	fi
	key=$(openssl rand -hex 16) || {
		printf 'could not generate a queue key for %s\n' "$key_file" >&2
		return 1
	}
	candidate="$key_file.new.$$"
	# The redirection runs in the subshell whose umask applies to the file it
	# creates, so the candidate is never readable by anyone else even before the
	# chmod.
	if ! (umask 077; printf '%s\n' "$key" > "$candidate"); then
		rm -f "$candidate"
		printf 'could not write %s, so %s was left alone\n' "$candidate" "$key_file" >&2
		return 1
	fi
	if ! { chmod 0600 "$candidate" && mv "$candidate" "$key_file"; }; then
		rm -f "$candidate"
		printf 'could not install the queue key at %s, which was left alone\n' "$key_file" >&2
		return 1
	fi
	printf 'generated the queue-encryption key in %s (%s characters) - store it in your password manager.\n' \
		"$key_file" "$queue_key_len"
}

# dkim_selector <smtpd.conf>: the selector the dkimsign filter signs under, read
# from the filter's own -s argument. The zone check and the repair record follow
# it, so a rotation that changes -s does not leave the comparison on the record
# the old selector published.
dkim_selector() {
	awk '/filter "dkimsign"/ { for (i = 1; i < NF; i++) if ($i == "-s") { print $(i + 1); exit } }' "$1"
}

# dkim_zone_check <smtpd.conf>: compare the on-box public key ($dkim_pub) with
# the TXT record the filter's selector names. A value over 255 bytes is served
# as adjacent character-strings, and dig prints one space between them once the
# quoting is stripped, while the base64 from openssl contains no spaces. Drop
# the whitespace before comparing, or a correct record reads as a mismatch on
# every run, which is exactly what happened the first time this record was
# published.
dkim_zone_check() {
	typeset selector published
	selector=$(dkim_selector "$1")
	if [ -z "$selector" ]; then
		printf 'no DKIM selector in %s: the signing filter has no -s argument\n' "$1" >&2
		return 1
	fi
	published=$(dig +short @ns1.he.net "$selector._domainkey.kyriakon.net" TXT | tr -d '"' | tr -d '[:space:]')
	case "$published" in
	*"$dkim_pub"*) printf 'zone record matches the on-box key\n' ;;
	*) printf 'zone record does NOT match. Publish this in\n'
	   printf 'openbsd/etc/nsd/kyriakon.net.zone (bump the SOA serial), then redeploy nsd:\n\n'
	   # split at 255 bytes including the "v=DKIM1; k=rsa; p=" prefix, because
	   # nsd rejects a single longer character-string and stops serving the
	   # zone entirely rather than complaining
	   printf '\t%s._domainkey\tIN\tTXT\t( "v=DKIM1; k=rsa; p=%s"\n' \
		   "$selector" "$(printf '%s' "$dkim_pub" | cut -c1-$((255 - 18)))"
	   printf '\t\t\t\t"%s" )\n\n' "$(printf '%s' "$dkim_pub" | cut -c$((255 - 18 + 1))-)"
	   ;;
	esac
}

# ensure_virtual_address <account> <table> <domain>: add the identity line when
# the writer's parser says the address is absent. A line that already maps the
# address somewhere else is left where it is, so a deliberate forward survives a
# redeploy; a same-value space-form line is not an abort.
ensure_virtual_address() {
	typeset account=$1 table=$2 domain=$3 line
	line="$account@$domain: $account"
	case $(mail_table check "$table" "$line") in
	same | different*) return 0 ;;
	esac
	mail_table set "$table" "$line" >/dev/null || return 1
	[ "$(mail_table check "$table" "$line")" = same ] || {
		printf 'virtual entry did not land in %s: %s\n' "$table" "$line" >&2
		return 1
	}
	printf 'virtual %s added\n' "$line"
}

# self_test — the writes this deploy makes into files the box reads, against
# fixtures and the shipped smtpd.conf, and not the box. Each install moves a
# candidate onto the live file, and that is what the checks are about: a write
# that is interrupted, or that cannot be made at all, leaves the file with what it
# had, never with half of a new one. The routing rules the installed config must
# carry are checked here too, because smtpd -n cannot be run off an OpenBSD box.
# lmtp_listener_ok <dovecot.conf>: the tracked listener must stay named and
# empty. Dovecot's default unix_listener mode is the one the mda can use as the
# recipient; a mode, user or group override tightens it back to root-only, and
# an absolute path creates a second listener for the same socket, which Dovecot
# refuses to start. The comment says why; this is the check.
lmtp_listener_ok() {
	typeset file=$1
	awk '
	/^[[:space:]]*service[[:space:]]+lmtp[[:space:]]*[{]/ {
		in_service = 1
		seen_service = 1
		depth = 1
		next
	}
	in_service {
		if ($0 ~ /^[[:space:]]*unix_listener[[:space:]]+\//) bad = 1
		if ($0 ~ /^[[:space:]]*unix_listener[[:space:]]+lmtp[[:space:]]*[{]/) named++
		if ($0 ~ /^[[:space:]]*(mode|user|group)[[:space:]]*=/) bad = 1
		# An override may share the line that opens the brace, where the
		# anchored check above cannot see it. Fail closed on the remainder.
		if (match($0, /[{]/)) {
			rest = substr($0, RSTART + 1)
			if (rest ~ /(^|[[:space:]])(mode|user|group)[[:space:]]*=/) bad = 1
		}
		depth += gsub(/[{]/, "{") - gsub(/[}]/, "}")
		if (depth <= 0) {
			in_service = 0
			if (named != 1) bad = 1
		}
		next
	}
	END {
		if (!seen_service || named != 1) bad = 1
		exit bad
	}
	' "$file" >/dev/null
}

verify_deploy_delivery() {
	typeset mode="$1" passwd_file="$2" home shell owner d probe_key probe_cmd
	case "$mode" in
	empty)
		printf 'encryptor probe skipped: the isolated install has no provisioned mailbox\n'
		return 0
		;;
	restore)
		printf 'encryptor probe deferred: send fixture mail to the expected restored address and decrypt it as described in the recovery runbook\n'
		return 0
		;;
	esac

	home=$(awk -F: '$1 == "oliver" { print $6 }' "$passwd_file")
	[ -n "$home" ] || { printf 'cannot read the home directory for oliver from /etc/passwd\n' >&2; return 1; }
	shell=$(awk -F: '$1 == "oliver" { print $7 }' "$passwd_file")
	if [ "$shell" = /sbin/nologin ]; then
		chsh -s /bin/ksh oliver || return 1
		shell=/bin/ksh
		printf 'set oliver shell to /bin/ksh (operator account, not a standard-tier one)\n'
	fi

	# Dovecot also needs to write its UID list and indexes at the Maildir root.
	for d in "$home/Maildir" "$home/Maildir/cur" "$home/Maildir/new" "$home/Maildir/tmp"; do
		install -d -m 0700 -o oliver -g oliver "$d" &&
			chown oliver:oliver "$d" || return 1
	done
	owner=$(stat -f '%Su' "$home/Maildir") || return 1
	[ "$owner" = oliver ] || { printf 'Maildir root is owned by %s, not oliver; Dovecot cannot open INBOX\n' "$owner" >&2; return 1; }
	printf 'Maildir: %s/Maildir (owner %s, shell %s)\n' "$home" "$owner" "$shell"

	# The save path runs the encryptor as the mailbox user, not as root.
	probe_key="$keyring_dir/oliver.asc"
	probe_cmd="test -x '$encrypt_bin' &&
		test -x '$keyring_dir' &&
		test -r '$probe_key' || exit 1
		d=\$(mktemp -d) || exit 1
		printf 'From: deploy-check@example.invalid\n\nprobe\n' |
			'$encrypt_bin' encrypt --user oliver --keyring '$keyring_dir' --gpg-home \"\$d\" >/dev/null
		rc=\$?
		rm -rf \"\$d\"
		exit \$rc"
	if id oliver >/dev/null 2>&1; then
		if su oliver -c "$probe_cmd"; then
			printf 'encryptor: runs as oliver and encrypted a probe message\n'
		else
			printf 'encryptor probe failed as oliver: every save would fail closed.\n' >&2
			printf 'Check that %s and %s are readable by a non-root account.\n' \
				"$encrypt_bin" "$probe_key" >&2
			return 1
		fi
	else
		printf 'encryptor probe skipped: no oliver account to run it as, so the first\n' >&2
		printf 'LMTP delivery is the first proof it runs as the mailbox user.\n' >&2
	fi
}

self_test() {
	typeset tree code before after i got
	self_test_begin
	# shellcheck disable=SC2154 # set by self_test_begin in lib.sh
	tree=$self_test_work
	KYRIAKON_DRAIN=$(self_test_mail_table "$tree")
	export KYRIAKON_DRAIN

	# --- the virtual table ---
	# As a previous run and the drain leave it: two platform entries, and one the
	# drain wrote for a body's own address. All three have to survive a redeploy.
	printf 'admin: oliver+Admin\nhello: oliver\nsecretary@parish.example: parish\n' \
		> "$tree/virtuals"
	before=$(stat -f %i "$tree/virtuals")
	set_virtual "$tree/virtuals" hello \
		"hello: hello@kyriakon.net" > "$tree/set.out" 2>&1
	after=$(stat -f %i "$tree/virtuals")
	check "an existing entry is replaced" \
		"$(grep -c '^hello: hello@kyriakon.net$' "$tree/virtuals")" 1
	check "and the lines around it are left alone" \
		"$(grep -c -e '^admin: oliver+Admin$' -e '^secretary@parish.example: parish$' "$tree/virtuals")" 2
	check "and the run says which happened" "$(grep -c '^virtual hello set$' "$tree/set.out")" 1
	# What the move buys: the table is replaced rather than rewritten in place, so
	# there is no moment at which it holds half an entry, with every address under
	# it unreachable until someone notices.
	check "the table is replaced, not rewritten" \
		"$([ "$before" != "$after" ] && printf yes || printf no)" yes
	check "at the mode the table had" "$(stat -f %Lp "$tree/virtuals")" 644

	before=$(stat -f %i "$tree/virtuals")
	set_virtual "$tree/virtuals" dmarc "dmarc: oliver" > "$tree/add.out" 2>&1
	after=$(stat -f %i "$tree/virtuals")
	check "an entry with no line of its own is appended" \
		"$(grep -c '^dmarc: oliver$' "$tree/virtuals")" 1
	# Every write goes through a sibling candidate and a rename, so a reader
	# never sees half a line and the inode changes even for an append.
	check "and the table is replaced atomically, not appended in place" \
		"$([ "$before" != "$after" ] && printf yes || printf no)" yes

	# A write that cannot be made leaves the table exactly as it was.
	cp "$tree/virtuals" "$tree/expected"
	: >"$tree/virtuals.fail"
	set +e
	( set -e; set_virtual "$tree/virtuals" hello "hello: x" ) >/dev/null 2>&1
	code=$?
	set -e
	rm -f "$tree/virtuals.fail"
	check "a write that fails leaves the table as it was" \
		"$(cmp -s "$tree/virtuals" "$tree/expected" && printf same || printf changed)" same
	check "and leaves no candidate beside it" \
		"$(find "$tree" -maxdepth 1 -name 'virtuals.[0-9]*' | wc -l | tr -d ' ')" 0
	check "and says that it failed" "$([ "$code" -ne 0 ] && printf yes || printf no)" yes

	# --- mail_domains ---
	# provision-member.sh reads the first line as the domain a new member is
	# addressed on, so the deploy refuses a table whose first line is anything
	# else rather than seeding over it or leaving it alone.
	platform_domain=kyriakon.net
	printf 'parish.example\nkyriakon.net\n' > "$tree/mail_domains"
	code=0
	out=$( ( require_mail_domains "$tree/mail_domains" "$platform_domain" ) 2>&1 ) || code=$?
	check "the deploy refuses a mail_domains not starting with the platform domain" \
		"$code" 1
	case "$out" in
	*parish.example*kyriakon.net*) ;;
	*) printf 'FAIL: the refusal names the line and the domain it wants; got [%s]\n' \
		"$out" >&2
	   self_test_fails=$((self_test_fails + 1)) ;;
	esac
	printf 'kyriakon.net\nparish.example\n' > "$tree/mail_domains"
	code=0
	( require_mail_domains "$tree/mail_domains" "$platform_domain" ) >/dev/null 2>&1 || code=$?
	check "and accepts one that starts with it" "$code" 0

	# --- the spamd greylist pass-through list ---
	# A destination domain with no line here is not greylisted: spamd treats the
	# sender as a spamtrap hit and blocklists it. So the file follows mail_domains
	# rather than being installed from the tracked copy, which is what used to
	# delete a body's line on every deploy.
	printf 'kyriakon.net\nparish.example\nparish-example.net\n' > "$tree/mail_domains"
	merge_spamd_allowed "$repo_dir/openbsd/etc/spamd.alloweddomains" \
		"$tree/mail_domains" "$tree/spamd.alloweddomains"
	check "the allow list is seeded from the tracked file" \
		"$(grep -c '^#' "$tree/spamd.alloweddomains")" \
		"$(grep -c '^#' "$repo_dir/openbsd/etc/spamd.alloweddomains")"
	check "and every mail domain gets one at-prefixed line" \
		"$(grep -cx -e '@kyriakon.net' -e '@parish.example' -e '@parish-example.net' \
			"$tree/spamd.alloweddomains")" 3
	check "a domain the seed already names is not added twice" \
		"$(grep -cxF '@kyriakon.net' "$tree/spamd.alloweddomains")" 1
	check "and the list is 0644" "$(stat -f %Lp "$tree/spamd.alloweddomains")" 644

	# A deploy after a group was provisioned leaves the body's line where the
	# drain put it, and a hand edit is not clobbered either.
	cp "$tree/spamd.alloweddomains" "$tree/allowed.expected"
	merge_spamd_allowed "$repo_dir/openbsd/etc/spamd.alloweddomains" \
		"$tree/mail_domains" "$tree/spamd.alloweddomains"
	check "a second merge leaves the list as it was" \
		"$(cmp -s "$tree/spamd.alloweddomains" "$tree/allowed.expected" \
			&& printf same || printf changed)" same
	printf '# a hand edit\n@manual.example\n' >> "$tree/spamd.alloweddomains"
	merge_spamd_allowed "$repo_dir/openbsd/etc/spamd.alloweddomains" \
		"$tree/mail_domains" "$tree/spamd.alloweddomains"
	check "a hand-written line and its comment survive a deploy" \
		"$(grep -cx -e '# a hand edit' -e '@manual.example' "$tree/spamd.alloweddomains")" 2

	# A hand edit in mail_domains can carry a comment or trailing spaces.
	# check-hygiene.sh compares the two files after stripping both, so the line
	# this appends must be the bare domain or the next hygiene run reports drift.
	printf 'kyriakon.net\n  parish.example  # the parish\n# a note, not a domain\n' \
		>"$tree/mail_domains"
	merge_spamd_allowed "$repo_dir/openbsd/etc/spamd.alloweddomains" \
		"$tree/mail_domains" "$tree/spamd.alloweddomains"
	check "a commented mail_domains line is appended as the bare domain" \
		"$(grep -cxF '@parish.example' "$tree/spamd.alloweddomains")" 1
	check "and nothing carrying the comment or the spaces is appended" \
		"$(grep -c -e '@parish.example ' -e '@parish.example#' "$tree/spamd.alloweddomains")" 0

	# A fresh box has no dkim_domains. The deploy is the only thing that creates
	# it, so the seed must create the file before the writer will touch it.
	mkdir -p "$tree/fresh"
	out=$(dkim_domains_add "$tree/fresh/dkim_domains" kyriakon.net)
	check "a missing dkim table is seeded" \
		"$(cat "$tree/fresh/dkim_domains")" kyriakon.net
	check "and the seed reports the addition" "$out" 'dkim domain kyriakon.net added'
	out=$(dkim_domains_add "$tree/fresh/dkim_domains" kyriakon.net)
	check "a second seed says nothing" "$out" ''
	check "and adds no duplicate line" \
		"$(grep -c '^kyriakon.net$' "$tree/fresh/dkim_domains")" 1

	# The mail-from generation lives in the mail-table command now, under its
	# lock; the mapping's shape is asserted in `core::mail::table`'s own test,
	# because a shell fixture cannot exercise the kernel-lock window.

	# --- the MTA configuration ---
	# Against the file that gets installed rather than a fixture: the substitution
	# below is what puts the queue key and the filter's domain list in place, and
	# reload-smtpd.sh runs the same function after a body joins or leaves.
	if [ ! -r "$repo_dir/openbsd/etc/smtpd.conf" ]; then
		printf 'self-test: no %s/openbsd/etc/smtpd.conf to read: run this from the checkout, or pass its root as the second argument\n' \
			"$repo_dir" >&2
		exit 1
	fi
	template="$repo_dir/openbsd/etc/smtpd.conf"
	queue_key=0123456789abcdef0123456789abcdef
	printf '%s\n' "$queue_key" > "$tree/queue.key"
	printf 'kyriakon.net\n' > "$tree/dkim_domains"
	# The umask an operator's shell is likely to have. The file holds the queue
	# key, so the mode it lands with must not depend on this.
	umask 022
	install_smtpd_conf "$template" "$tree/dkim_domains" "$tree/queue.key" "$tree/smtpd.conf"
	check "no placeholder is left in the installed configuration" \
		"$(grep -c REPLACE_ME "$tree/smtpd.conf")" 0
	# One substituted line for each placeholder in the shipped file, whatever shape
	# that file's filter declaration has. The key is checked by the line above.
	check "every placeholder line is given the domain list" \
		"$(grep -c -- '-d kyriakon.net' "$tree/smtpd.conf")" \
		"$(grep -c REPLACE_ME_DKIM_DOMAINS "$template")"
	check "the installed configuration is 0600 under a 022 umask" \
		"$(stat -f %Lp "$tree/smtpd.conf")" 600

	# A body's domain appended to the list is in the next render, in file order
	# behind the platform's: the filter falls back to the first -d, so the order
	# is the property, not decoration.
	printf 'kyriakon.net\nparish.example\n' > "$tree/dkim_domains"
	install_smtpd_conf "$template" "$tree/dkim_domains" "$tree/queue.key" "$tree/smtpd.conf"
	check "a body's domain reaches the filter's -d list on a re-render" \
		"$(grep -c '^filter \"dkimsign\" proc-exec \"filter-dkimsign -d kyriakon.net -d parish.example' "$tree/smtpd.conf")" 1
	printf 'kyriakon.net\n' > "$tree/dkim_domains"
	install_smtpd_conf "$template" "$tree/dkim_domains" "$tree/queue.key" "$tree/smtpd.conf"
	check "and a domain dropped from the list leaves the filter" \
		"$(grep -c '^filter.*-d parish.example' "$tree/smtpd.conf")" 0

	# The renderer's rule is the intake's: control/crates/core/src/flow/validate.rs's
	# domain() accepts these, and the same corpus is in its own test. A line the
	# rule refuses can still be in the table from before the rule, so it is
	# skipped with a warning rather than failing the render: one bad line must
	# not stop every body's mail being signed.
	printf 'kyriakon.net\nsub.parish.example\nparish-12.example\na.bb\n' > "$tree/dkim_domains"
	check "every domain the intake accepts renders" \
		"$(dkim_domains_args "$tree/dkim_domains")" \
		"-d kyriakon.net -d sub.parish.example -d parish-12.example -d a.bb"
	printf 'kyriakon.net\nparish.12\n' > "$tree/dkim_domains"
	if dkim_domains_args "$tree/dkim_domains" >"$tree/skipped.out" 2>&1; then
		code=0
	else
		code=$?
	fi
	check "a line the renderer refuses does not fail the render" "$code" 0
	check "and the good domain still renders" \
		"$(grep -cx -- '-d kyriakon.net' "$tree/skipped.out" || true)" 1
	check "and the refused line is named in the warning" \
		"$(grep -c 'not a domain, so it is not signed: parish.12' "$tree/skipped.out")" 1
	check "and it is not in the filter arguments" \
		"$(grep -c -- '-d parish.12' "$tree/skipped.out" || true)" 0
	printf 'kyriakon.net\n' > "$tree/dkim_domains"

	# The first -d is the filter's fallback domain, so a line skipped before it
	# moves the fallback onto a body's domain: every sender whose From domain is
	# not in the list is then signed with d=<body> and fails DMARC alignment. That
	# is silent, so the render refuses instead of skipping, and it does so in the
	# renderer, which is what reload-smtpd.sh and provision-member.sh call too.
	printf ' parish.example\nkyriakon.net\n' > "$tree/dkim_domains"
	code=0
	( dkim_domains_args "$tree/dkim_domains" ) > "$tree/firstbad.out" 2>&1 || code=$?
	check "a malformed first line fails the render" "$code" 1
	check "and the refusal names the file, the line and the text" \
		"$(grep -cF "line 1 is not a domain ( parish.example)" "$tree/firstbad.out")" 1
	check "and renders no -d at all" \
		"$(grep -c -- '-d ' "$tree/firstbad.out" || true)" 0
	printf 'parish.12\nkyriakon.net\n' > "$tree/dkim_domains"
	code=0
	( dkim_domains_args "$tree/dkim_domains" ) >/dev/null 2>&1 || code=$?
	check "a malformed line before the first valid one fails the render" "$code" 1
	# A blank line is not a skipped domain: the first -d is still the platform's.
	printf '\nkyriakon.net\n' > "$tree/dkim_domains"
	check "a blank first line does not move the fallback" \
		"$(dkim_domains_args "$tree/dkim_domains")" '-d kyriakon.net'
	printf 'kyriakon.net\nparish.12\n' > "$tree/dkim_domains"
	check "a malformed later line still only warns" \
		"$(dkim_domains_args "$tree/dkim_domains" 2>/dev/null)" '-d kyriakon.net'

	# Through the render every caller uses, so the live file is left alone.
	printf ' parish.example\nkyriakon.net\n' > "$tree/dkim_domains"
	cp "$tree/smtpd.conf" "$tree/expected-dkim"
	code=0
	( install_smtpd_conf "$template" "$tree/dkim_domains" "$tree/queue.key" \
		"$tree/smtpd.conf" ) >/dev/null 2>&1 || code=$?
	check "a malformed first line fails the smtpd render" \
		"$([ "$code" -ne 0 ] && printf yes || printf no)" yes
	check "and the live configuration is unchanged" \
		"$(cmp -s "$tree/smtpd.conf" "$tree/expected-dkim" && printf same || printf changed)" same
	check "and no candidate is left beside it" \
		"$(find "$tree" -maxdepth 1 -name 'smtpd.conf.*' | wc -l | tr -d ' ')" 0
	printf 'kyriakon.net\n' > "$tree/dkim_domains"

	# The routing rules the mail cannot do without. The enqueuer's rule is what
	# carries cron's own failure copy and every operator alert off the box: with
	# it gone they are refused at RCPT and the alert path disappears silently.
	# The submission listener's `senders` option is what binds an authenticated
	# account to its own addresses, which filter-dkimsign would otherwise sign
	# for whatever domain the sender names. The MX listener must offer no AUTH:
	# a member who authenticated there would relay through `match auth` without
	# passing a signer, so the smtps listener is the only signed submission
	# path. An exact line, so re-adding auth-optional (or the signer) fails here.
	#
	# Each is an exact line of the installed file, so removing the line from the
	# shipped config makes this self-test fail rather than pass on a substring.
	relay_match=$(awk '/^match from local for any action "relay"$/ { print NR; exit }' \
		"$tree/smtpd.conf")
	mail_domains_local=$(awk '/^match from any for domain <mail_domains> action "local_mail"$/ { print NR; exit }' \
		"$tree/smtpd.conf")
	local_for_local=$(awk '/^match from local for local action "local_mail"$/ { print NR; exit }' \
		"$tree/smtpd.conf")
	check "off-box mail from the enqueuer reaches the relay" \
		"$([ -n "$relay_match" ] && printf yes || printf no)" yes
	check "and only after both local delivery rules" \
		"$([ -n "$relay_match" ] && [ -n "$mail_domains_local" ] && [ -n "$local_for_local" ] \
			&& [ "$relay_match" -gt "$mail_domains_local" ] && [ "$relay_match" -gt "$local_for_local" ] \
			&& printf yes || printf no)" yes
	check "authenticated submission is held to the sender mapping" \
		"$(grep -c '^match auth from any for any action "relay"$' "$tree/smtpd.conf")" 1
	check "and the submission listener reads it" \
		"$(grep -c '^listen on egress smtps pki mail.kyriakon.net auth filter "sign" senders <mail_from>$' "$tree/smtpd.conf")" 1
	check "and the MX listener offers no way to authenticate" \
		"$(grep -c '^listen on egress tls pki mail.kyriakon.net$' "$tree/smtpd.conf")" 1
	check "and smtps is the only egress listener that authenticates" \
		"$(grep -c '^listen on egress .* auth' "$tree/smtpd.conf")" 1
	check "and the table the listeners name is installed" \
		"$(grep -c '^table mail_from file:/etc/mail/mail_from$' "$tree/smtpd.conf")" 1
	# The From header is the other half: `senders` binds the envelope and the
	# signer signs whatever From says, so the chain has to put the From check
	# first. An exact line, like the rule checks above, because the order is the
	# property: reversed, the message is signed and then refused, and a reversed
	# chain that still passed `smtpd -n` is what this has to catch.
	check "the From filter runs ahead of the signer" \
		"$(grep -c '^filter "sign" chain { "fromcheck", "dkimsign" }$' "$tree/smtpd.conf")" 1
	check "and the signed local enqueue uses that chain" \
		"$(grep -c '^listen on socket filter "sign"$' "$tree/smtpd.conf")" 1
	check "and the From filter reads the mapping the listeners bind" \
		"$(grep -c '^filter "fromcheck" proc-exec "/usr/local/libexec/filter-fromcheck ' "$tree/smtpd.conf")" 1
	check "and the manifest retires the ksh filter" \
		"$(manifest_retired_names "$install_set" /usr/local/libexec | grep -cx 'filter-fromcheck.sh')" 1
	check "and names the compiled filter's install" \
		"$(manifest_installed_name "$install_set" kyriakon-fromcheck /usr/local/libexec)" \
		filter-fromcheck
	check "no unauthenticated TCP loopback listener is left" \
		"$(grep -c '^listen on lo0' "$tree/smtpd.conf" || true)" 0

	# The apply@ route: a plaintext Maildir for _onboard, matched before the
	# general local delivery. The order is the whole property: a match after it
	# would deliver the key through the encrypting LMTP path, where the drain
	# cannot read it.
	apply_match=$(awk '/^match from any for domain <mail_domains> rcpt-to apply@kyriakon.net action "onboard_mail"$/ { print NR; exit }' \
		"$tree/smtpd.conf")
	local_match=$(awk '/^match from any for domain <mail_domains> action "local_mail"$/ { print NR; exit }' \
		"$tree/smtpd.conf")
	check "apply@ is delivered to the plaintext _onboard Maildir" \
		"$(grep -c '^action "onboard_mail" maildir "/var/db/onboard/mail" user _onboard$' "$tree/smtpd.conf")" 1
	check "apply@ is matched before local delivery" \
		"$([ -n "$apply_match" ] && [ -n "$local_match" ] && [ "$apply_match" -lt "$local_match" ] && printf yes || printf no)" yes

	before=$(stat -f %i "$tree/smtpd.conf")
	install_smtpd_conf "$template" "$tree/dkim_domains" "$tree/queue.key" "$tree/smtpd.conf"
	after=$(stat -f %i "$tree/smtpd.conf")
	check "an installed configuration is replaced, not rewritten" \
		"$([ "$before" != "$after" ] && printf yes || printf no)" yes

	# A template that cannot be read fails after the candidate is staged, which is
	# the failure the redirect used to turn into an empty smtpd.conf, every mail
	# path on the box. The live file must be as it was and the staged candidate
	# gone rather than left beside it.
	cp "$tree/smtpd.conf" "$tree/expected"
	set +e
	( set -e; install_smtpd_conf "$tree/no-such-template" \
		"$tree/dkim_domains" "$tree/queue.key" "$tree/smtpd.conf" ) >/dev/null 2>&1
	code=$?
	set -e
	check "a substitution that fails leaves the configuration as it was" \
		"$(cmp -s "$tree/smtpd.conf" "$tree/expected" && printf same || printf changed)" same
	check "and says that it failed" "$([ "$code" -ne 0 ] && printf yes || printf no)" yes
	check "and leaves no candidate beside it" \
		"$(find "$tree" -maxdepth 1 -name 'smtpd.conf.*' | wc -l | tr -d ' ')" 0

	# The live callers name the parser, so a candidate smtpd refuses never lands.
	printf '#!/bin/sh\nexit 1\n' > "$tree/smtpd-refuses"
	chmod 0755 "$tree/smtpd-refuses"
	cp "$tree/smtpd.conf" "$tree/expected-smtpd"
	code=0
	( install_smtpd_conf "$template" "$tree/dkim_domains" "$tree/queue.key" \
		"$tree/smtpd.conf" "$tree/smtpd-refuses" ) >/dev/null 2>&1 || code=$?
	check "a parser that refuses fails the smtpd render" \
		"$([ "$code" -ne 0 ] && printf yes || printf no)" yes
	check "and leaves the live file alone" \
		"$(cmp -s "$tree/smtpd.conf" "$tree/expected-smtpd" && printf same || printf changed)" same
	check "and leaves no candidate behind it" \
		"$(find "$tree" -maxdepth 1 -name 'smtpd.conf.*' | wc -l | tr -d ' ')" 0

	# The shared staged install, which the other three configs use.
	printf 'new\n' > "$tree/staged.src"
	printf 'old\n' > "$tree/staged.live"
	printf '#!/bin/sh\nexit 0\n' > "$tree/check-ok"
	printf '#!/bin/sh\nexit 1\n' > "$tree/check-bad"
	chmod 0755 "$tree/check-ok" "$tree/check-bad"
	install_validated "$tree/staged.src" "$tree/staged.live" "$tree/check-ok"
	check "a validated config replaces the live file" "$(cat "$tree/staged.live")" new
	printf 'old\n' > "$tree/staged.live"
	code=0
	( install_validated "$tree/staged.src" "$tree/staged.live" "$tree/check-bad" ) \
		>/dev/null 2>&1 || code=$?
	check "a parser that refuses fails the install" \
		"$([ "$code" -ne 0 ] && printf yes || printf no)" yes
	check "and leaves the live file alone" "$(cat "$tree/staged.live")" old
	check "and leaves no candidate behind it" \
		"$([ -e "$tree/staged.live.new" ] && printf present || printf gone)" gone

	# --- the DKIM selector and the zone check ---
	# The zone check follows the filter's -s argument. A rotation changes that
	# argument, and a comparison hardcoded to "mail" would then report the new
	# record as missing on every deploy.
	check "the DKIM selector is read from the filter line" \
		"$(dkim_selector "$tree/smtpd.conf")" mail
	sed 's/-s mail/-s parish/' "$tree/smtpd.conf" > "$tree/rotated.conf"
	check "and a rotated selector is followed" \
		"$(dkim_selector "$tree/rotated.conf")" parish
	dkim_pub=AAAA
	dig() { printf '%s\n' "$*" > "$tree/dig.args"; printf '"AAAA"\n'; }
	dkim_zone_check "$tree/rotated.conf" > "$tree/zone.out"
	check "the zone check queries the selector the filter names" \
		"$(grep -c 'parish\._domainkey\.kyriakon\.net' "$tree/dig.args")" 1
	check "and reports the match" \
		"$(grep -c 'zone record matches the on-box key' "$tree/zone.out")" 1
	dig() { printf '"BBBB"\n'; }
	dkim_zone_check "$tree/rotated.conf" > "$tree/zone-miss.out"
	check "and the repair record names the same selector" \
		"$(grep -c 'parish\._domainkey' "$tree/zone-miss.out")" 1

	# --- the log retention config ---
	# docs/privacy.md promises a seven-day window on the logs that hold a member's
	# address or timestamp. That promise is only a property of the config while
	# these lines say seven daily generations, so the shipped file is checked
	# here rather than left to a reader to notice.
	# shellcheck disable=SC2016 # $D0 is the literal newsyslog token
	check "the daemon log keeps seven daily generations" \
		"$(grep -E -c '^/var/log/daemon[[:space:]]+640[[:space:]]+7[[:space:]]+\*[[:space:]]+\$D0' \
			"$repo_dir/openbsd/etc/newsyslog.conf" || true)" 1
	# shellcheck disable=SC2016 # as above
	check "the access log keeps seven daily generations at root:wheel 600" \
		"$(grep -E -c '^/home/www/logs/access\.log[[:space:]]+root:wheel[[:space:]]+600[[:space:]]+7[[:space:]]+\*[[:space:]]+\$D0' \
			"$repo_dir/openbsd/etc/newsyslog.conf" || true)" 1
	# shellcheck disable=SC2016 # as above
	check "the error log keeps seven daily generations at root:wheel 600" \
		"$(grep -E -c '^/home/www/logs/error\.log[[:space:]]+root:wheel[[:space:]]+600[[:space:]]+7[[:space:]]+\*[[:space:]]+\$D0' \
			"$repo_dir/openbsd/etc/newsyslog.conf" || true)" 1

	# --- the generated indexes ---
	# The three include targets are created here, not by the config they are
	# included from. Dropping one again is what #339 did, and the deployed
	# acme-client then fails to parse a config whose include target is missing.
	install_indexes "$tree/etc"
	for i in httpd gmid acme-client; do
		check "the $i index is installed" \
			"$([ -f "$tree/etc/$i.d/index.conf" ] && printf yes || printf no)" yes
	done
	check "the index is 0644" "$(stat -f %Lp "$tree/etc/httpd.d/index.conf")" 644

	# --- the keyring install and a rotated key ---
	# A rotation writes a key the tracked set does not hold. The deploy leaves it
	# alone rather than putting the old key back, and names both fingerprints in
	# what it prints. gpg is stubbed: this checks the decision, not GnuPG.
	gpg() {
		case " $* " in
		*carol.asc*) return 0 ;;
		*" --list-packets "*) return 0 ;;
		*oliver.asc*) printf 'fpr:::::::::AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:\n'; return 0 ;;
		esac
		printf 'fpr:::::::::BBBB BBBB BBBB BBBB:\n'
	}
	keyring_dir="$tree/keyring"
	store_root="$tree/store"
	install -d -m 0755 "$keyring_dir" "$store_root/accounts/alice"
	printf 'tracked alice key\n' > "$tree/alice.asc"
	printf 'tracked bob key\n' > "$tree/bob.asc"
	printf '{"version": 1, "username": "alice", "mail_key": "AAAA AAAA AAAA AAAA"}\n' \
		> "$store_root/accounts/alice/account.json"
	install_keyring_key "$tree/alice.asc" > "$tree/rotated.out" 2>&1
	check "a rotated key is not overwritten" \
		"$([ -f "$keyring_dir/alice.asc" ] && printf yes || printf no)" no
	check "and the deploy names the account's fingerprint" \
		"$(grep -c 'AAAA AAAA AAAA AAAA' "$tree/rotated.out")" 1
	check "and the tracked one" \
		"$(grep -c 'BBBB BBBB BBBB BBBB' "$tree/rotated.out")" 1
	check "and says where to publish it" \
		"$(grep -c 'keys/alice.asc' "$tree/rotated.out")" 1

	# A key with no account record is the ordinary case and installs.
	install_keyring_key "$tree/bob.asc" > "$tree/new.out" 2>&1
	check "a key with no account record installs" \
		"$(cat "$keyring_dir/bob.asc")" 'tracked bob key'
	printf 'trusted operator key\n' > "$tree/oliver.asc"
	install_keyring_key "$tree/oliver.asc" > "$tree/operator.out" 2>&1
	check "the legacy operator pin comes from the tracked key" \
		"$(cat "$tree/operator-key.fingerprint")" AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
	# The record names the tracked key, which is what a published rotation looks
	# like: the tracked file is the one to install.
	printf '{"mail_key": "BBBB BBBB BBBB BBBB"}\n' \
		> "$store_root/accounts/alice/account.json"
	install_keyring_key "$tree/alice.asc" > "$tree/published.out" 2>&1
	check "a published rotation installs the tracked key" \
		"$(cat "$keyring_dir/alice.asc")" 'tracked alice key'

	# A symlink at keys/<localpart>.asc is refused before install: `install -m
	# 0644` follows it, so the target's bytes would land in the keyring as a key
	# every account on the box can read. The auto-merge guard refuses one too, but
	# a human merge is enough to publish it, so this boundary is the one that has
	# to hold.
	printf 'a target that must not be published\n' > "$tree/secret"
	ln -s "$tree/secret" "$tree/mallory.asc"
	code=0
	( install_keyring_key "$tree/mallory.asc" ) > "$tree/link.out" 2>&1 || code=$?
	check "a symlinked key is refused" \
		"$([ "$code" -ne 0 ] && printf yes || printf no)" yes
	check "and nothing is installed under its name" \
		"$([ -e "$keyring_dir/mallory.asc" ] && printf yes || printf no)" no
	check "and the refusal names the link" \
		"$(grep -cF "refused $tree/mallory.asc: not a regular file" "$tree/link.out")" 1
	# Any other non-regular file is refused the same way: -f is the check, not
	# only -L.
	mkdir "$tree/kept.asc"
	code=0
	( install_keyring_key "$tree/kept.asc" ) > "$tree/kept.out" 2>&1 || code=$?
	check "a directory in keys/ is refused" \
		"$([ "$code" -ne 0 ] && printf yes || printf no)" yes
	check "and the refusal names it" \
		"$(grep -cF "refused $tree/kept.asc: not a regular file" "$tree/kept.out")" 1

	# gpg finding no key in the file used to pass: the rotation comparison was
	# skipped for an empty fingerprint and the install ran, putting a file that
	# delivers nothing into the keyring. It is a refusal now, naming the file.
	printf 'not a key at all\n' > "$tree/carol.asc"
	code=0
	( install_keyring_key "$tree/carol.asc" ) > "$tree/nokey.out" 2>&1 || code=$?
	check "a file gpg can read no key from is refused" \
		"$([ "$code" -ne 0 ] && printf yes || printf no)" yes
	check "and nothing is installed for it" \
		"$([ -e "$keyring_dir/carol.asc" ] && printf yes || printf no)" no
	check "and the refusal names the file" \
		"$(grep -cF "refused $tree/carol.asc: gpg can read no key" "$tree/nokey.out")" 1

	# --- the queue key ---
	# smtpd's crypto_setup() takes exactly 32 characters and exits otherwise, and
	# the key has to stay the one the queue's mail was encrypted with. A new key is
	# written whole, beside the live file and renamed onto it, so an interruption
	# cannot leave a zero-length key where the old one was; an existing key this
	# cannot read or of the wrong length is refused rather than rotated over.
	qk="$tree/fresh-queue.key"
	queue_key_ensure "$qk" > "$tree/qk-new.out" 2>&1
	check "a missing queue key is generated" \
		"$([ -s "$qk" ] && printf yes || printf no)" yes
	check "with the length smtpd requires, and a newline" \
		"$(wc -c < "$qk" | tr -d ' ')" 33
	check "at 0600" "$(stat -f %Lp "$qk")" 600
	check "and the run says to store it" \
		"$(grep -c 'generated the queue-encryption key' "$tree/qk-new.out")" 1
	before=$(stat -f %i "$qk")
	queue_key_ensure "$qk" > "$tree/qk-again.out" 2>&1
	check "an existing key is kept, not rotated" \
		"$([ "$(stat -f %i "$qk")" = "$before" ] && printf yes || printf no)" yes
	check "and a second run says nothing" \
		"$(wc -c < "$tree/qk-again.out" | tr -d ' ')" 0

	: > "$tree/qk-empty"
	code=0
	( queue_key_ensure "$tree/qk-empty" ) > "$tree/qk-empty.out" 2>&1 || code=$?
	check "a zero-length queue key stops the deploy" "$code" 1
	check "and is left as it was" \
		"$(wc -c < "$tree/qk-empty" | tr -d ' ')" 0
	check "and the refusal names the file" \
		"$(grep -cF "$tree/qk-empty" "$tree/qk-empty.out")" 1
	printf '0123456789abcdef\n' > "$tree/qk-short"
	cp "$tree/qk-short" "$tree/qk-short.expected"
	code=0
	( queue_key_ensure "$tree/qk-short" ) > "$tree/qk-short.out" 2>&1 || code=$?
	check "a wrong-length queue key stops the deploy" "$code" 1
	check "and is not replaced" \
		"$(cmp -s "$tree/qk-short" "$tree/qk-short.expected" && printf same || printf changed)" same
	check "and the refusal names the file and the decision" \
		"$(grep -cF 'remove it and run this deploy again' "$tree/qk-short.out")" 1

	# An interruption between generation and the rename leaves no key and no
	# candidate: the live path is either the old key or the new one, which is what
	# the in-place redirect could not promise.
	openssl() { return 1; }
	code=0
	( queue_key_ensure "$tree/qk-nogen" ) > "$tree/qk-nogen.out" 2>&1 || code=$?
	check "a generation that fails installs nothing" \
		"$([ "$code" -eq 1 ] && [ ! -e "$tree/qk-nogen" ] && printf yes || printf no)" yes
	unset -f openssl
	mv() { return 1; }
	code=0
	( queue_key_ensure "$tree/qk-nomv" ) > "$tree/qk-nomv.out" 2>&1 || code=$?
	check "a rename that fails installs nothing" \
		"$([ "$code" -eq 1 ] && [ ! -e "$tree/qk-nomv" ] && printf yes || printf no)" yes
	check "and leaves no candidate beside it" \
		"$(find "$tree" -maxdepth 1 -name 'qk-nomv.new.*' | wc -l | tr -d ' ')" 0
	unset -f mv

	# --- the auto-merge guard ---
	# A key's name is not the key. The pull request's file list carries no mode, so
	# the workflow reads each blob's mode from the head commit's tree; the snippet
	# is run here from the workflow's own bytes, with gh stubbed, because it is the
	# only check standing between a symlink pushed as keys/x.asc and the install
	# above.
	workflow="$repo_dir/.github/workflows/auto-merge-key.yml"
	guard=$(awk '/# --- added key blob guard: run by/ { found = 1 }
		found { print }
		/# --- end added key blob guard ---/ { found = 0 }' "$workflow")
	check "the workflow's guard is a snippet this test can read" \
		"$([ -n "$guard" ] && printf yes || printf no)" yes
	# shellcheck disable=SC2294 # the shipped snippet, read from the workflow above
	eval "$guard"
	# Exported because the workflow's snippet reads them from the environment, the
	# same way lib.sh exports cert_chain so shellcheck sees the cross-file use.
	export GITHUB_REPOSITORY=kyriakon/kyriakon-infra
	export HEAD_SHA=0123456789abcdef0123456789abcdef01234567
	gh() {
		case "$*" in
		*git/trees/*)
			printf '%s\n' \
				'100644 keys/good.asc' \
				'120000 keys/link.asc' \
				'120000 keys/oliver.asc?x=.asc'
			;;
		# A contents URL read the old way: GitHub takes the path up to the first
		# ?, so the injected query answers for the plain key on the default
		# branch. Stubbed so this case fails against that guard.
		*contents/keys/link.asc*) printf 'symlink\n' ;;
		*contents/keys/absent.asc*) return 1 ;;
		*contents/keys/oliver.asc*) printf 'file\n' ;;
		*contents/*) printf 'file\n' ;;
		*) printf 'file\n' ;;
		esac
	}
	code=0
	( keys_regular keys/good.asc ) >/dev/null 2>&1 || code=$?
	check "the guard accepts a regular added key" "$code" 0
	code=0
	( keys_regular keys/good.asc keys/link.asc ) > "$tree/guard.out" 2>&1 || code=$?
	check "a symlinked added key is not merged" "$code" 1
	check "and the guard names it and what it is" \
		"$(grep -c '^keys/link.asc is not a regular file (symlink)$' "$tree/guard.out")" 1
	code=0
	( keys_regular 'keys/oliver.asc?x=.asc' ) > "$tree/guard-inject.out" 2>&1 || code=$?
	check "a name that injects a contents query is not merged" "$code" 1
	check "and the guard names it and what it is" \
		"$(grep -c '^keys/oliver.asc?x=.asc is not a regular file (symlink)$' "$tree/guard-inject.out")" 1
	code=0
	( keys_regular keys/absent.asc ) > "$tree/guard-absent.out" 2>&1 || code=$?
	check "a blob the tree cannot answer for is not merged" "$code" 1
	code=0
	( keys_regular ) >/dev/null 2>&1 || code=$?
	check "a removal with no added key passes the guard" "$code" 0

	# --- the install-set reader ---
	# The /root/bin installs are the table's rows, so this reader decides what
	# reaches the box: it has to skip the comments and take only this
	# destination's rows, and a table it cannot read must not read as an empty
	# install.
	cat > "$tree/install-set.tsv" <<'EOF'
# a comment, not a row
lib.sh	/root/bin	-
keep.sh	/root/bin	30 2 * * *
drain-only.sh	drain	-
EOF
	check "the /root/bin rows are read from the table" \
		"$(install_rows "$tree/install-set.tsv" /root/bin)" "$(printf 'lib.sh\nkeep.sh')"
	got=0
	install_rows "$tree/no-such.tsv" /root/bin >/dev/null 2>&1 || got=$?
	check "a missing table is refused rather than read as no scripts" \
		"$([ "$got" -ne 0 ] && printf yes || printf no)" yes
	check "the checkout's table names lib.sh for /root/bin" \
		"$(install_rows "$script_dir/install-set.tsv" /root/bin | grep -c '^lib\.sh$')" 1
	# The sweep is the manifest's retired rows, so a retired name is removed and
	# an active one is installed, never both in the same run.
	printf 'add-user.sh\t/root/bin\t-\t\tmail\t-\tretired\nlib.sh\t/root/bin\t-\t\tmail\t-\tactive\n' \
		> "$tree/retired.tsv"
	install_set="$tree/retired.tsv"
	check "a retired row is swept" \
		"$(retired_copies /root/bin | grep -c '^add-user\.sh$')" 1
	check "and an active row is not" \
		"$(retired_copies /root/bin | grep -c '^lib\.sh$')" 0
	install_set="$script_dir/install-set.tsv"
	check "the checkout's manifest retires the pre-split copies" \
		"$(retired_copies /root/bin | grep -c '^restore-test\.sh$')" 1
	check "and names the suffixless login checker's install" \
		"$(manifest_installed_name "$install_set" kyriakon-authcheck.sh /usr/local/libexec)" \
		kyriakon-authcheck
	# The login checker and the modules it sources are the control deploy's, so
	# this deploy must not install them just because they share its directory.
	# The query runs before the count: `grep -c` returns 0 for both "no match"
	# and "the join failed", so a masked query would pass this check while the
	# deploy could not read the table at all.
	mail_libexec=$(manifest_targets_route "$install_set" /usr/local/libexec mail) \
		|| mail_libexec=''
	check "the mail libexec rows were read" \
		"$([ -n "$mail_libexec" ] && printf yes || printf no)" yes
	check "the mail libexec set excludes the control rows" \
		"$(printf '%s\n' "$mail_libexec" |
			awk '/^(kyriakon-authcheck\.sh|lib\.sh|lib\/)/ { n++ } END { print n + 0 }')" 0
	# The restore response file is served from the landing site's document root,
	# and the installer fetches it by that name. The row's source is a repo path,
	# so the installed name has to be given rather than defaulted, or the file
	# lands under openbsd/restore-template/ in the doc root and the URL 404s.
	check "the restore response file keeps the name the installer fetches" \
		"$(manifest_installed_name "$install_set" openbsd/restore-template/install.conf \
			/home/www/kyriakon.net/www)" install.conf
	check "the restore response file is the mail deploy's" \
		"$(manifest_routes "$install_set" openbsd/restore-template/install.conf)" mail
	check "the document root query returns that row" \
		"$(docroot_targets)" \
		"$(printf 'openbsd/restore-template/install.conf\tinstall.conf')"
	# A table with no matching row, or one that cannot be read, must fail the
	# deploy rather than install nothing and call it success.
	printf 'other.conf\t/home/www/kyriakon.net/www\t-\t\tcontrol\tother.conf\tactive\n' \
		>"$tree/no-docroot.tsv"
	install_set="$tree/no-docroot.tsv"
	code=0
	docroot_targets >/dev/null 2>&1 || code=$?
	check "an empty document-root set is refused" "$code" 1
	install_set="$tree/no-such.tsv"
	code=0
	docroot_targets >/dev/null 2>&1 || code=$?
	check "a table that cannot be read is refused" "$code" 1
	install_set="$script_dir/install-set.tsv"

	# The deploy loop's guard is the same decision provision-member makes; drive
	# it with the writer's double so a space-form forward and a same-value line
	# are covered here too.
	virtuals=$tree/deploy-virtuals
	printf 'root: oliver\n  alice@kyriakon.net bob\n' >"$virtuals"
	code=0
	ensure_virtual_address alice "$virtuals" kyriakon.net >/dev/null 2>&1 || code=$?
	check "a space-form forward does not abort the deploy" "$code" 0
	check "and the forward is left in place" \
		"$(grep -c '^  alice@kyriakon.net bob$' "$virtuals")" 1
	check "and no colon line is written over it" \
		"$(grep -c '^alice@kyriakon.net: alice$' "$virtuals")" 0
	printf 'root: oliver\n  alice@kyriakon.net alice\n' >"$virtuals"
	code=0
	ensure_virtual_address alice "$virtuals" kyriakon.net >/dev/null 2>&1 || code=$?
	check "a same-value space-form line is not an abort" "$code" 0
	check "and it is left as it was" \
		"$(grep -c '^  alice@kyriakon.net alice$' "$virtuals")" 1
	printf 'root: oliver\n' >"$virtuals"
	code=0
	ensure_virtual_address bob "$virtuals" kyriakon.net >/dev/null 2>&1 || code=$?
	check "an absent address is still added" "$code" 0
	check "and lands as a colon line" \
		"$(grep -c '^bob@kyriakon.net: bob$' "$virtuals")" 1

	# The LMTP listener is left at Dovecot's default because the mda connects as
	# the recipient. The tracked file and every override shape are checked here;
	# this is the incident the comment records, pinned without a live Dovecot.
	dovecot_conf="$repo_dir/openbsd/dovecot/dovecot.conf"
	rc=0
	lmtp_listener_ok "$dovecot_conf" || rc=$?
	check "the tracked LMTP listener adds no override" "$rc" 0
	printf 'service lmtp {\n  unix_listener lmtp {\n  }\n}\n' >"$tree/lmtp.good"
	rc=0
	lmtp_listener_ok "$tree/lmtp.good" || rc=$?
	check "an empty named listener is accepted" "$rc" 0
	printf 'service lmtp {\n  unix_listener lmtp {\n    mode = 0600\n  }\n}\n' >"$tree/lmtp.mode"
	rc=0
	lmtp_listener_ok "$tree/lmtp.mode" || rc=$?
	check "a mode override is refused" "$rc" 1
	printf 'service lmtp {\n  unix_listener lmtp {\n    user = root\n  }\n}\n' >"$tree/lmtp.user"
	rc=0
	lmtp_listener_ok "$tree/lmtp.user" || rc=$?
	check "a user override is refused" "$rc" 1
	printf 'service lmtp {\n  unix_listener lmtp {\n    group = wheel\n  }\n}\n' >"$tree/lmtp.group"
	rc=0
	lmtp_listener_ok "$tree/lmtp.group" || rc=$?
	check "a group override is refused" "$rc" 1
	printf 'service lmtp {\n  unix_listener lmtp { mode = 0600 }\n}\n' >"$tree/lmtp.same-mode"
	rc=0
	lmtp_listener_ok "$tree/lmtp.same-mode" || rc=$?
	check "a same-line mode override is refused" "$rc" 1
	printf 'service lmtp {\n  unix_listener lmtp { user = root }\n}\n' >"$tree/lmtp.same-user"
	rc=0
	lmtp_listener_ok "$tree/lmtp.same-user" || rc=$?
	check "a same-line user override is refused" "$rc" 1
	printf 'service lmtp {\n  unix_listener lmtp { group = wheel }\n}\n' >"$tree/lmtp.same-group"
	rc=0
	lmtp_listener_ok "$tree/lmtp.same-group" || rc=$?
	check "a same-line group override is refused" "$rc" 1
	printf 'service lmtp {\n  unix_listener lmtp {\n  }\n  unix_listener /var/dovecot/lmtp {\n  }\n}\n' >"$tree/lmtp.absolute"
	rc=0
	lmtp_listener_ok "$tree/lmtp.absolute" || rc=$?
	check "an absolute-path listener is refused" "$rc" 1
	# A legacy OS login alone does not turn an empty fixture into a mailbox.
	keyring_dir="$tree/no-git-keys"
	mkdir "$keyring_dir"
	printf 'oliver:*:1000:1000:Operator:%s/operator:/bin/ksh\n' "$tree" >"$tree/no-git-passwd"
	rc=0
	verify_deploy_delivery empty "$tree/no-git-passwd" >"$tree/no-git.out" 2>&1 || rc=$?
	check "an empty install does not require the legacy operator delivery key" "$rc" 0
	check "the operator login has not acquired a Maildir" \
		"$([ -e "$tree/operator/Maildir" ] && printf present || printf absent)" absent
	printf 'alice:*:1001:1001:Member:%s/member:/sbin/nologin\n' "$tree" >"$tree/no-git-passwd"
	cp "$tree/alice.asc" "$keyring_dir/alice.asc"
	rc=0
	verify_deploy_delivery restore "$tree/no-git-passwd" >"$tree/no-git.out" 2>&1 || rc=$?
	check "a member-only recovery does not require the legacy operator" "$rc" 0
	check "the recovery still requires delivery to the expected fixture address" \
		"$(grep -c 'send fixture mail to the expected restored address' "$tree/no-git.out")" 1
	self_test_end
}

# --- how this run was asked for ------------------------------------------
# The live run defaults to the box's checkout. --self-test takes the repo root from
# this script's own location instead, and with no second argument, so a run from a
# checkout of either shape reads the tree it is being run from.
case "${1:-}" in
--self-test)
	[ "$#" -le 2 ] || { printf 'usage: ksh %s [repo_dir] | ksh %s --self-test [repo_root]\n' "$0" "$0" >&2; exit 2; }
	repo_dir="${2:-$(cd "$(dirname "$0")/.." && pwd)}"
	self_test
	;;
--no-git-seed=empty|--no-git-seed=restore)
	key_seed=${1#*=}
	shift
	;;
esac
if [ "$#" -gt 1 ] || case "${1:-}" in -*) true ;; *) false ;; esac; then
	printf 'usage: ksh %s [--no-git-seed=empty|--no-git-seed=restore] [repo_dir]\n' "$0" >&2
	exit 2
fi
repo_dir="${1:-/usr/local/src/kyriakon-infra}"

# --- the preconditions, for a live run -----------------------------------
[ "$(id -u)" -eq 0 ] || { printf 'run as root (doas ksh %s)\n' "$0" >&2; exit 1; }
[ -d "$repo_dir" ] || { printf 'repo_dir not found: %s\n' "$repo_dir" >&2; exit 1; }

for f in openbsd/etc/smtpd.conf openbsd/etc/httpd.conf openbsd/etc/gmid.conf \
	openbsd/etc/acme-client.conf \
	openbsd/dovecot/dovecot.conf \
	openbsd/etc/spamd.alloweddomains openbsd/etc/spamd.conf openbsd/etc/nospamd \
	openbsd/etc/kyriakon.env openbsd/etc/newsyslog.conf \
	dovecot-plugin/Makefile kyriakon-encrypt/Cargo.toml mailparse/Cargo.toml \
	scripts/setup-env.sh; do
	[ -e "$repo_dir/$f" ] || { printf 'missing from repo_dir: %s\n' "$f" >&2; exit 1; }
done
case "$key_seed" in
git) [ -d "$repo_dir/keys" ] || die "missing from repo_dir: keys" ;;
*) [ -f "$repo_dir/scripts/seed-keyring.sh" ] || die "missing from repo_dir: scripts/seed-keyring.sh" ;;
esac

# --- 1. packages ---------------------------------------------------------

say "packages"
# The rows for this deploy are in openbsd/packages.tsv. The table is also what
# CI reads, so a package this deploy needs has one place to be declared.
need_packages "$repo_dir/openbsd/packages.tsv" deploy-mail.sh

# Check restored authority before any mail or web service starts. An isolated
# rebuild must already have run rehearsal.sh before the control deploy.
case "$key_seed" in
empty)
	KYRIAKON_ENV=/dev/null STORE_ROOT="$store_root" KEYRING_DIR="$keyring_dir" \
		KYRIAKON_PASSWD=/etc/passwd RECOVERY_OWNER=root \
		ksh "$repo_dir/scripts/seed-keyring.sh" --empty
	;;
restore)
	for service in smtpd dovecot httpd relayd; do
		if rcctl check "$service" >/dev/null 2>&1; then
			die "stop $service on the isolated restore box before enabling restored services"
		fi
	done
	KYRIAKON_ENV=/dev/null ksh "$repo_dir/scripts/seed-keyring.sh" --reconcile
	;;
esac

# The blocklist check asks Spamhaus, and Spamhaus refuses to answer any resolver
# serving more than one machine, which is every resolver a Hetzner box is handed.
# A resolver on the box is what lets the strongest list answer rather than the
# fallback zones carrying the verdict.
#
# unbound is part of the base system, not a package, so it is checked rather than
# installed. This used to call need_pkg, which could never succeed and printed
# "Can't find unbound" on every deploy: an error line that is not an error, in a
# script whose failures have to be readable at a glance.
[ -x /usr/sbin/unbound ] || {
	printf 'unbound is missing from the base system\n' >&2
	exit 1
}

# The resolver config is tracked for one setting in it: without
# `qname-minimisation: no` Spamhaus gives no verdict for a clean address, so the
# blocklist check reports coverage it does not have. The candidate is parsed
# before it is renamed onto the live path: a typo left there would take the
# next restart down, and this resolver is DNS for everything else on the box.
# The service's own rc_pre repeats the check, so a file that slips past here
# fails loudly at the restart instead of half-starting.
install_validated "$repo_dir/openbsd/etc/unbound.conf" \
	/var/unbound/etc/unbound.conf unbound-checkconf
start_service unbound

command -v cargo >/dev/null || { printf 'cargo missing after pkg_add rust\n' >&2; exit 1; }
command -v gpg >/dev/null || { printf 'gpg missing after pkg_add gnupg\n' >&2; exit 1; }
command -v hx >/dev/null || { printf 'hx missing after pkg_add helix\n' >&2; exit 1; }

# The headers are the real prerequisite for the plugin build. There is nothing
# to run: OpenBSD ships dovecot-config as a 0644 shell variable file rather than
# an executable, so source it for the two paths the plugin build needs.
dovecot_include_dir=/usr/local/include/dovecot
dovecot_module_dir=/usr/local/lib/dovecot
if [ -r /usr/local/lib/dovecot/dovecot-config ]; then
	# shellcheck source=/dev/null
	. /usr/local/lib/dovecot/dovecot-config
	# The sourced file defines dovecot_pkgincludedir and dovecot_moduledir, which
	# is why these locals carry different names: same-name assignment would be a
	# no-op.
	# shellcheck disable=SC2154
	dovecot_include_dir=${dovecot_pkgincludedir:-$dovecot_include_dir}
	# shellcheck disable=SC2154
	dovecot_module_dir=${dovecot_moduledir:-$dovecot_module_dir}
fi
[ -d "$dovecot_include_dir" ] \
	|| { printf 'dovecot headers missing (%s); is the dovecot package installed?\n' "$dovecot_include_dir" >&2; exit 1; }
command -v dovecot >/dev/null || { printf 'dovecot binary not found on PATH\n' >&2; exit 1; }
printf 'dovecot: include %s, modules %s\n' "$dovecot_include_dir" "$dovecot_module_dir"

# --- 2. TLS --------------------------------------------------------------

say "TLS"
# The web tree lives under /home/www and both daemons chroot there, so the
# platform's own sites and the ACME challenge directory sit beside the directory
# each member gets: /home/www/<host>/{www,gemini}. /home/www is root-owned 0755
# because sshd checks every component of a member's ChrootDirectory for root
# ownership and no group or other write bit, and members' directories sit under
# this one. Owner and group are given rather than defaulted, because
# deploy-control.sh now runs first and creates /home/www as a parent of the
# sockets' directories: the mode and owner this line states are the ones the
# chroot check needs whichever deploy made the directory.
install -d -m 0755 -o root -g wheel /home/www
# httpd derives its log directory from the chroot (the chroot plus /logs) and
# refuses to start without it, so it is created here owned the way /var/www/logs
# was: root:daemon 0755.
install -d -m 0755 -o root -g daemon /home/www/logs
# The access log can name a capability URL (/status/<token>, /password/…?sig=)
# and the error log names request paths and client addresses, so both are root's
# alone. newsyslog.conf keeps each new rotation at 600; this repairs the files
# already on the box, which a deploy reaches before the first rotation after the
# change.
# httpd creates a missing log 0644, so each must exist at 600 before httpd starts
# in this same deploy; an empty file does not disturb a live one.
# shellcheck disable=SC2086 # HTTPD_LOGS is a deliberate space-separated list
for name in $HTTPD_LOGS; do
	log=/home/www/logs/$name
	[ -e "$log" ] || : > "$log"
done
# shellcheck disable=SC2086 # HTTPD_LOGS is a deliberate space-separated list
for name in $HTTPD_LOGS; do
	for log in "/home/www/logs/$name" "/home/www/logs/$name".*; do
		[ -f "$log" ] || continue
		chmod 600 "$log"
		chown root:wheel "$log"
	done
done
# acme-client writes the HTTP-01 challenge here. The challenge is served by the
# httpd vhosts, so it has to be inside httpd's chroot, and the default of
# /var/www/acme is not any more. Every domain block in acme-client.conf names
# this directory rather than relying on the default.
install -d -m 0755 -o root -g daemon /home/www/acme
install -d -m 0700 /etc/acme
# The generated indexes the front-ends and acme-client include. include is an
# fopen of one path, so a missing index fails the whole configuration rather than
# being skipped: the file has to exist before httpd -n, gmid -n or acme-client
# parses the config, and an empty one is valid. acme-client.d is the third lane,
# added when member certificates arrived: each member's name gets its own domain
# block there, so the tracked config never gains a per-member line.
install_indexes /etc
# One root per hostname the box serves, each with the www and gemini halves, so
# the platform's own vhosts' root "/<host>/www" and "/<host>/gemini" are relative
# to the same chroot and the whole public surface is one tree that the backup
# covers. A member's tree sits under it too, and is served by the member content
# responder rather than by a root, because a member can write inside their own.
# www.kyriakon.net is absent because it only redirects. The signup hostname has
# no capsule, so it gets www only.
for host in kyriakon.net oliver.kyriakon.net kleio.kyriakon.net press.kyriakon.net; do
	install -d -m 0755 "/home/www/$host/www" "/home/www/$host/gemini"
done
install -d -m 0755 /home/www/signup.kyriakon.net/www
# The restore installer's response file, fetched over HTTPS at the VNC console
# (terraform/README.md). httpd serves the doc root directly, so these bytes are
# the root key, password policy and disk-encryption answer every template built
# from this box trusts. The manifest row says this deploy installs it, and
# check-hygiene.sh compares the installed copy with the tracked one; the source
# is outside scripts/, so the row names its repo path.
restore_conf_targets=$(docroot_targets) \
	|| { printf 'no %s row names a file for /home/www/kyriakon.net/www, or the table cannot be read; the restore installer fetches install.conf there\n' "$install_set" >&2; exit 1; }
while IFS="$(printf '\t')" read -r s installed; do
	install_staged "$repo_dir/$s" "/home/www/kyriakon.net/www/$installed" -m 0644 -o root -g wheel
done <<EOF
$restore_conf_targets
EOF
printf 'restore response file installed in /home/www/kyriakon.net/www\n'
# The vhosts serve from /home/www now, and the directories above are created
# empty. If the old tree is still there, its content has not moved, and saying so
# here is cheaper than debugging a site that returns 404 with every service up.
if [ -d /var/www/kyriakon.net ] || [ -d /var/www/oliver.kyriakon.net ]; then
	printf 'note: /var/www still holds site content, and the vhosts serve /home/www.\n' >&2
	printf '      Move it before relying on the site; the exact commands are in the\n' >&2
	printf '      pull request that introduced /home/www.\n' >&2
fi
# Same move, different tree: httpd's logs follow its chroot, so the live files
# are /home/www/logs and the pre-move archives under /var/www/logs are inert.
# Nothing writes there now, and the newsyslog.conf installed below rotates the
# live path, so those archives are safe to remove by hand.
if [ -d /var/www/logs ]; then
	printf 'note: /var/www/logs holds the pre-move log archives and nothing writes to it.\n' >&2
	printf '      The live logs are /home/www/logs. Delete the stale tree when convenient:\n' >&2
	printf '      doas rm -rf /var/www/logs\n' >&2
fi
install_validated "$repo_dir/openbsd/etc/httpd.conf" /etc/httpd.conf httpd -n -f
install -m 0644 "$repo_dir/openbsd/etc/acme-client.conf" /etc/acme-client.conf

# The log-rotation and retention bound. Installed whole rather than merged: it
# carries the base system's entries as well as ours, because newsyslog has no
# include, so a file holding only our own lines would stop rotating every log
# that is not ours. See the file's header.
install -m 0644 "$repo_dir/openbsd/etc/newsyslog.conf" /etc/newsyslog.conf
start_service httpd

if [ "$key_seed" = git ]; then
# acme-client exits 0 on change, 2 when the certificate is already current.
# The mail certificate is fatal: smtpd and Dovecot do not start without it.
acme_rc=0
acme-client -v mail.kyriakon.net || acme_rc=$?
case "$acme_rc" in
	0) printf 'mail certificate issued or renewed\n' ;;
	2) printf 'mail certificate already current\n' ;;
	*) printf 'acme-client failed for mail.kyriakon.net (exit %s); is port 80\n' "$acme_rc" >&2
	   printf 'reachable and the challenge directory served? see /home/www/acme\n' >&2
	   exit 1 ;;
esac
fi
for f in /etc/ssl/mail.kyriakon.net.fullchain.pem /etc/ssl/private/mail.kyriakon.net.key; do
	[ -s "$f" ] || { printf 'missing certificate file: %s\n' "$f" >&2; exit 1; }
done

if [ "$key_seed" = git ]; then

# The landing site's certificate is issued here because this script is what
# installs httpd.conf, and the site's vhosts reference it. A failure warns
# instead of exiting: the mail stack does not depend on the site, and a broken
# challenge should not stop a mail deploy. Issue #55 covers serving it over TLS.
acme_rc=0
acme-client -v kyriakon.net || acme_rc=$?
case "$acme_rc" in
	0) printf 'site certificate issued or renewed\n' ;;
	2) printf 'site certificate already current\n' ;;
	*) printf 'warning: acme-client failed for kyriakon.net (exit %s); the landing\n' "$acme_rc" >&2
	   printf '  site has no certificate until that succeeds. Check that the\n' >&2
	   printf '  kyriakon.net and www.kyriakon.net vhosts serve the challenge.\n' >&2 ;;
esac

# oliver.kyriakon.net, which httpd.conf has a vhost for and relayd presents for
# it. It was not in this list, so its certificate was issued by hand and nothing
# renewed it: left that way it expires silently and takes the https side down for
# that hostname. The capsules are served from the capsule pair generated below,
# not from this one.
acme_rc=0
acme-client -v oliver.kyriakon.net || acme_rc=$?
case "$acme_rc" in
	0) printf 'oliver.kyriakon.net certificate issued or renewed\n' ;;
	2) printf 'oliver.kyriakon.net certificate already current\n' ;;
	*) printf 'warning: acme-client failed for oliver.kyriakon.net (exit %s); its\n' "$acme_rc" >&2
	   printf '  https vhost has no certificate until that succeeds.\n' >&2 ;;
esac

# kyriakon.com, the defensive registration. relayd.conf names its own keypair for
# it, and deploy-relayd.sh refuses to install without both halves of the pair, so
# a fresh box would come up with 443 down until the 03:00 renewal ran. Warns
# rather than exits, like the two above: the name only redirects to the apex, and
# the mail stack does not depend on it.
acme_rc=0
acme-client -v kyriakon.com || acme_rc=$?
case "$acme_rc" in
	0) printf 'kyriakon.com certificate issued or renewed\n' ;;
	2) printf 'kyriakon.com certificate already current\n' ;;
	*) printf 'warning: acme-client failed for kyriakon.com (exit %s); relayd has no\n' "$acme_rc" >&2
	   printf '  pair to present for the redirector until that succeeds, and\n' >&2
	   printf '  scripts/deploy-relayd.sh refuses to run without it.\n' >&2 ;;
esac
fi

# --- Gemini --------------------------------------------------------------

# The same content tree httpd serves, to a second protocol (issue #95). gmid -n
# validates the config the way httpd -n does, before anything restarts.
#
# The capsule pair first, because the config below names it and gmid refuses to
# start on a certificate it cannot read. The pair step generates both halves when
# either is missing and leaves a complete pair alone: a rotated pair is a
# certificate every reader's client has to trust again, so this repairs a lost
# pair and never renews a live one. Refusing here rather than at gmid -n is what
# keeps an unstartable config off the disk, since that check runs after the
# install and a box that reboots in between would come up with no capsules at all.
if ! ksh "$repo_dir/scripts/provision-member-capsule.sh" --pair; then
	printf 'refusing to install %s: the capsules present the pair this step looks after,\n' \
		"/etc/gmid.conf" >&2
	printf '  and it is not there, so gmid would not start.\n' >&2
	exit 1
fi

install_validated "$repo_dir/openbsd/etc/gmid.conf" /etc/gmid.conf gmid -n -c
start_service gmid

# The capsule block needs one live request, because gmid accepts a mistyped
# FastCGI socket path at config time and fails only when a request arrives: the
# gmid -n above cannot tell the socket in the block from one that is not there.
#
# Both halves of the answer are checked, and both are read back from
# /var/log/daemon. Its line count is taken first, so an older deploy's line
# cannot be read as this request's. The reply has to be the handler's, and gmid
# can answer by itself: a connect it cannot make is answered by gmid with a
# status of its own, and gmid has no 20 to send, so a 20 is the capsule
# rendering and the handler's own line carries the same route and code. And
# gmid's log must hold no access line for the request, because that line carries
# the request URI, and a URI on this hostname carries a draft token and an
# applicant's answer, which is what `log off` in the block is for. The handler's
# line carries the route, the reply code and the client address, and never the
# query or the body.
#
# The responder is another script's, and the order is stated rather than assumed:
# scripts/deploy-control.sh creates the socket directory inside gmid's chroot,
# installs the unit and starts kyriakon_control, and this script does none of
# that. With no responder behind the block there is nothing to ask, so this stops
# here and names the script to run first. A version of this that skipped a
# missing responder would pass on the one box the check exists for.
if ! rcctl check kyriakon_control >/dev/null 2>&1; then
	printf 'the capsule: kyriakon_control is not running, so the block just installed\n' >&2
	printf '  answers nothing. Run scripts/deploy-control.sh first, which creates the\n' >&2
	printf '  socket directory and starts the responder.\n' >&2
	exit 1
fi

gemini_url='gemini://signup.kyriakon.net/'
log_before=$(wc -l < /var/log/daemon)

# 1965 is gmid's port, spelled in the block above and in the pf fragment that
# opens it. -quiet takes the handshake off the answer; it implies -ign_eof, and
# this ends where the handler closes the connection. timeout is the bound on a
# gmid that accepts and then waits on a socket that never answers.
#
# The retry is for gmid's own start rather than for the socket: gmid creates its
# listeners in the server processes, which start after the parent has written its
# pidfile, so rcctl check can pass a moment before the port is open. A socket
# nothing ever answers on is what is left after the retries, with no reply at all.
gemini_reply=
gemini_try=0
while [ "$gemini_try" -lt 5 ] && [ -z "$gemini_reply" ]; do
	gemini_reply=$(printf '%s\r\n' "$gemini_url" \
		| timeout 10 openssl s_client -quiet -connect 127.0.0.1:1965 \
			-servername signup.kyriakon.net 2>/dev/null \
		| tr -d '\r' | awk 'NR == 1 { first = $0 } END { print first }') || true
	[ -n "$gemini_reply" ] || sleep 1
	gemini_try=$((gemini_try + 1))
done
gemini_code=${gemini_reply%% *}

if [ "$gemini_code" != 20 ]; then
	printf 'the capsule: %s answered %s, wanted a 20 from the handler.\n' \
		"$gemini_url" "${gemini_reply:-nothing at all}" >&2
	printf '  A 4x here is gmid answering for a socket it could not reach, and gmid logs\n' >&2
	printf '  the path it tried. Check that the block in /etc/gmid.conf and gemini_socket\n' >&2
	printf '  in /etc/onboard/onboard.toml name the same socket.\n' >&2
	tail -n "+$((log_before + 1))" /var/log/daemon | grep -F gmid >&2 || true
	exit 1
fi

# The handler's line, waited for rather than assumed present, because rc.subr's
# daemon_logger is a second process and the line reaches syslog a moment after
# the reply does. The address is the one gmid saw, which for this request is
# loopback, and gmid sends the numeric address with no port on it.
gemini_line="kyriakon-control: gemini / $gemini_code 127.0.0.1"
gemini_log=
gemini_try=0
while [ "$gemini_try" -lt 5 ]; do
	gemini_log=$(tail -n "+$((log_before + 1))" /var/log/daemon)
	case "$gemini_log" in
	*"$gemini_line"*) break ;;
	esac
	sleep 1
	gemini_try=$((gemini_try + 1))
done

case "$gemini_log" in
*"$gemini_line"*) ;;
*)
	printf 'the capsule: %s answered %s and the handler wrote no line for it.\n' \
		"$gemini_url" "$gemini_reply" >&2
	gemini_seen=$(printf '%s\n' "$gemini_log" | grep -F kyriakon-control | tail -1)
	printf '  wanted %s, where this run holds: %s\n' \
		"$gemini_line" "${gemini_seen:-nothing from the handler}" >&2
	exit 1
	;;
esac

# The other half: no access line of gmid's for the request. The URI is what is
# looked for rather than the shape of the line, because the URI is what `log off`
# exists to keep out of the log and what gmid writes verbatim when the block logs.
case "$gemini_log" in
*"$gemini_url"*)
	printf 'the capsule: gmid logged a line carrying %s, so the block is not\n' \
		"$gemini_url" >&2
	printf '  keeping the request URI out of /var/log/daemon. See log off in the block.\n' >&2
	printf '%s\n' "$gemini_log" | grep -F "$gemini_url" >&2
	exit 1
	;;
esac

printf 'gemini: %s answered %s, so the block reaches the handler\n' "$gemini_url" "$gemini_reply"
printf '  handler log: %s\n' "$(printf '%s\n' "$gemini_log" | grep -F "$gemini_line" | tail -1)"
printf '  gmid log: no access line for the request, so its URI is not in the log\n'

# --- Finger --------------------------------------------------------------

# A static page on port 79, spawned per connection by inetd rather than run as a
# daemon, which is why there is no rc.d entry for it here. Everything it serves
# is already public: gen-finger-page.sh derives the endpoint list from the httpd
# and gmid configs installed above, so adding a vhost is the only edit needed for
# it to appear, and the page cannot advertise something the box does not serve.
#
# Deliberately not fingerd's default provider, which answers with login names,
# real names and .plan contents, and -p only removes part of that; -P replaces it
# outright. -s stops a query being forwarded to another host. -l is left off
# because it logs the requesting host and the query, which would make this the
# one service on the box keeping a record of who looked. This is a finger service
# for an easter egg, not a directory of the box's users.
say "finger"
install -d -m 0755 /etc/kyriakon
install -d -m 0755 /usr/local/libexec
finger_tmp=$(mktemp)
ksh "$repo_dir/scripts/gen-finger-page.sh" > "$finger_tmp"
install -m 0644 "$finger_tmp" /etc/kyriakon/finger.txt
rm -f "$finger_tmp"
install -m 0755 "$repo_dir/openbsd/etc/kyriakon-finger" /usr/local/libexec/kyriakon-finger

# The page and the provider are read by the _fingerd account, so both have to stay
# world-readable. The service is spawned by inetd, and OpenBSD's base install
# ships no /etc/inetd.conf at all, only a commented example under /etc/examples,
# so this creates the file.
#
# Two lines, not one. inetd takes the socket family from the protocol field, so a
# lone `tcp` entry listens on IPv4 only and the box refuses connections on its IPv6
# address: `finger @kyriakon.net` then works or not depending on which address the
# resolver returns first, which is how the first deploy looked healthy while being
# half-open. The shipped example carries both lines for this reason. Each family is
# guarded separately so that adding the missing one works on a box where the other
# is already installed, which is exactly the state the first deploy left behind.
inetd_conf=/etc/inetd.conf
for proto in tcp tcp6; do
	if grep -Eq "^[[:space:]]*finger[[:space:]]+stream[[:space:]]+${proto}[[:space:]]" "$inetd_conf" 2>/dev/null; then
		printf 'inetd: finger/%s already configured\n' "$proto"
	else
		printf '%s\n' "finger stream ${proto} nowait _fingerd /usr/libexec/fingerd fingerd -s -P /usr/local/libexec/kyriakon-finger" >> "$inetd_conf"
		printf 'inetd: finger/%s line added to %s\n' "$proto" "$inetd_conf"
	fi
done
start_service inetd

# --- 3. smtpd + dovecot configs -----------------------------------------

say "configs"
# The queue key is only ever written whole: queue_key_ensure generates into a
# sibling file and renames it, and refuses an existing key it cannot read or that
# is the wrong length rather than rotating over it. Replacing the key is the
# operator's decision, made by removing the file.
queue_key_ensure "$queue_key_file" || exit 1

# The two tables smtpd.conf reads. Both are generated on the box: this deploy
# seeds only the platform's own entries and leaves the rest of each file alone,
# because the drain that provisions a body appends to these same files and a
# redeploy must not wipe what it wrote.
#
# Seeded before the reload below, not after: a file: table is opened when the LKA
# process starts rather than when the configuration is parsed, so smtpd -n passes
# on a config naming a table the box does not have and it is the running daemon
# that fails.
#
# The drain hooks in here. Its group-provision step appends one line to
# /etc/mail/mail_domains per body domain, a "full-address account" line to
# /etc/mail/virtuals per body address, and that address to the delivering
# mailbox's list in /etc/mail/mail_from, then runs reload-smtpd.sh, which
# re-expands the filter's -d list and restarts smtpd. The mail_from generation
# below is the same table's other writer, under the same lock.
# The platform's own domain. Every account under /home answers for it, and it is
# the one line this deploy owns in mail_domains.
platform_domain=kyriakon.net
mail_domains_table=/etc/mail/mail_domains
virtuals_table=/etc/mail/virtuals
if [ "$key_seed" != restore ]; then
if [ -s "$mail_domains_table" ]; then
	require_mail_domains "$mail_domains_table" "$platform_domain" || exit 1
	printf 'kept existing %s\n' "$mail_domains_table"
else
	printf '%s\n' "$platform_domain" > "$mail_domains_table"
	chmod 0644 "$mail_domains_table"
	printf 'seeded %s with the platform domain\n' "$mail_domains_table"
fi
[ -e "$virtuals_table" ] || : > "$virtuals_table"
chmod 0644 "$virtuals_table"
else
	require_mail_domains "$mail_domains_table" "$platform_domain" || exit 1
fi

# The DKIM filter's domain list, one domain per line, generated on the box the way
# the two tables above are. The single filter process signs every domain in it
# with the one key, choosing the domain that matches the message's From header and
# falling back to the first domain given, so the platform's own domain is first: a
# list whose first line was a body's domain would sign every name the filter does
# not know with that body's domain, its d= would not match its From domain, and
# DMARC alignment would fail. This deploy writes only that first line; the drain
# that provisions a body appends the body's domain, and removing a body is
# removing its line.
#
# The first domain is asserted rather than rewritten, because reordering a list
# this deploy shares with the drain is how the fallback would move by accident.
# The list is not a secret, only the domains the box sends as.
#
# The drain writes the file too, and a line here is not enough on its own: the -d
# list is spliced into /etc/mail/smtpd.conf. Whoever appends a domain re-runs
# that splice, which is why this deploy installs the template beside the live
# file and scripts/reload-smtpd.sh renders it on every restart.
dkim_domains_table=/etc/mail/dkim_domains
if [ -s "$dkim_domains_table" ]; then
	dkim_first=$(awk 'NF { print; exit }' "$dkim_domains_table")
	[ "$dkim_first" = "$platform_domain" ] || {
		printf 'first line of %s is "%s", not "%s": the filter falls back to the first domain, which must be the platform domain\n' \
			"$dkim_domains_table" "$dkim_first" "$platform_domain" >&2
		exit 1
	}
else
	dkim_domains_add "$dkim_domains_table" "$platform_domain"
	chmod 0644 "$dkim_domains_table"
fi

# Addresses the domain has to answer for. RFC 2142 requires every mail domain to
# accept postmaster@ and abuse@; docs/aup.md sends abuse reports to
# abuse@kyriakon.net; the DMARC record points aggregate reports at
# dmarc@kyriakon.net. On a fresh box none of them land anywhere useful: abuse
# and dmarc have no entry at all, and postmaster resolves to root, whose mailbox
# nobody reads. Delivering them to the operator account means they arrive in a
# mailbox that is read like any other delivery.
#
# These move into /etc/mail/virtuals as bare localparts rather than into
# /etc/mail/aliases. The virtual lookup tries user@domain, then user, so a bare
# localpart answers for every domain in mail_domains; the full-address entry the
# drain writes for a body's own secretary@ is a different key and does not
# collide with it. A body keeps no catch-all, because the ten-address cap counts
# what the platform provisions and a catch-all would answer for any number of
# them. security@ is absent on purpose, since the base aliases point it at root,
# which resolves here to oliver. hello@ is here because the landing site
# publishes it as the contact address, so mail to the platform bounces without
# it.
#
# A table line is "name: value" (table(5) allows whitespace or an optional colon
# between the columns; the colon is what the platform aliases have always used).
# The write is matched on the leading localpart, so the platform's bare hello
# does not touch a body's hello@parish.example, and every line the drain has
# already added survives.
#
# admin@ uses Dovecot's recipient_delimiter (+ in dovecot.conf) so it lands in
# the .Admin folder rather than the INBOX. It was previously an INBOX delivery
# with a Thunderbird filter expected to move it, and that filter matches on the
# sender being root@, so it filed machine mail and could never have caught
# correspondence addressed to admin@. Filing it at delivery means it works on
# every client, not only the one somebody configured, and the folder name here
# has to match the existing .Admin exactly, since the detail part is used as
# written.
virtual_entries="root: oliver
postmaster: oliver
abuse: oliver
dmarc: oliver
admin: oliver+Admin
hello: oliver"
if [ "$key_seed" = git ]; then
# Fed to each loop through a here-document rather than a here-string. OpenBSD's
# /bin/ksh is pdksh-derived and has no `<<<`, which fails at parse time with
# "syntax error: `< ' unexpected" and takes the whole deploy down with it. The
# delimiter is unquoted so the variable expands, one entry per line. Read line
# by line rather than split on whitespace: splitting would tear the "name: value"
# pair apart and write an entry with an empty value, which stops delivering mail
# to that address.
while IFS= read -r entry; do
	set_virtual "$virtuals_table" "${entry%%:*}" "$entry"
done <<EOF
$virtual_entries
EOF
while IFS= read -r entry; do
	grep -qxF "$entry" "$virtuals_table" \
		|| { printf 'virtual entry did not land in %s: %s\n' "$virtuals_table" "$entry" >&2; exit 1; }
done <<EOF
$virtual_entries
EOF

# One entry per local account, because the virtual table is the whole answer for
# this domain: a lookup that finds neither <user>@<domain> nor <user> has nothing
# to expand to, so an account whose address is missing is an account mail cannot
# reach, and the rejection happens at RCPT time where only the sender sees it.
# Every account whose home is under /home is one of ours, since the service
# accounts live in /var, and each entry is an identity mapping: the account
# delivers its own mail.
#
# The aliases above and these lines are both written here, and the drain writes
# the same file's body addresses, because a box deployed today has accounts that
# predate any drain. Only an absent line is added: one that already maps the
# address somewhere else is left alone, so an address deliberately aimed at
# another mailbox survives a redeploy. Nothing is removed here either, since an
# address can still be wanted after the account stops being used, and removing it
# is the drain's act.
while IFS= read -r acct; do
	[ -n "$acct" ] || continue
	ensure_virtual_address "$acct" "$virtuals_table" "$platform_domain" || exit 1
done <<EOF
$(awk -F: '$6 ~ /^\/home\// { print $1 }' /etc/passwd)
EOF

# The sender mapping the submission listener's `senders` option reads.
# Generated rather than appended, so an account deleted from /etc/passwd loses
# its submission identity at the next deploy. It is written in the same pass as
# the tables above, before smtpd -n and the restart, because smtpd fails to
# start on a file table it cannot open.
#
# Each line maps an account to the addresses it may submit as: its login
# identity first, then every full-address virtuals line that delivers into an
# account with a home under /home. A bare alias and an address aimed at a service
# account are not account identities and stay out. The generation covers
# everything the box holds at that moment; provision-member.sh and the drain's
# group transition add an address to the owning account's line as they make it,
# so a member provisioned after this deploy submits without waiting for the next
# one. The replacement runs under the same kernel lock those writers take: an
# append landing between the virtuals read and the rename would otherwise be
# dropped.
mail_from_table=/etc/mail/mail_from
mail_table regenerate "$mail_from_table" /etc/passwd "$virtuals_table" "$platform_domain" || exit 1
printf 'mail_from: %s entries\n' "$(grep -c . "$mail_from_table" || true)"
elif [ "$key_seed" = empty ]; then
	[ -e /etc/mail/mail_from ] || install -m 0644 /dev/null /etc/mail/mail_from
fi

# The table's /usr/local/libexec rows, installed before the configuration that
# names them: the member session shell on 2222 (the member login class names that
# path, and applying the class before the file is there would refuse every
# member's push). root:wheel 0755, which a member can read and execute and cannot
# write, and which is not in the PATH a member session is handed. The From-header
# filter is a compiled binary row whose route is control, so this deploy does not
# install it; the check below fails if the control deploy has not.
libexec_targets=$(manifest_targets_route "$install_set" /usr/local/libexec mail) \
	|| { printf 'cannot read %s\n' "$install_set" >&2; exit 1; }
[ -n "$libexec_targets" ] \
	|| { printf '%s names no /usr/local/libexec script\n' "$install_set" >&2; exit 1; }
install -d -m 0755 /usr/local/libexec
while IFS="$(printf '\t')" read -r s installed; do
	install_staged "$repo_dir/scripts/$s" "/usr/local/libexec/$installed" -m 0755
done <<EOF
$libexec_targets
EOF
printf 'member session shell installed into /usr/local/libexec\n'

# The From-header filter is a compiled program installed by deploy-control.sh.
# smtpd resolves `proc-exec` when the filter starts, so a missing one is a filter
# that never registers and a mail listener that cannot accept a message.
[ -x /usr/local/libexec/filter-fromcheck ] \
	|| die "missing /usr/local/libexec/filter-fromcheck: run scripts/deploy-control.sh first"

# The shipped template with both placeholders still in it, installed beside the
# live file. reload-smtpd.sh and provision-member.sh re-render from it whenever a
# body joins or leaves, so the filter's -d list follows /etc/mail/dkim_domains
# without waiting for a deploy.
install -m 0644 "$repo_dir/openbsd/etc/smtpd.conf" /etc/mail/smtpd.conf.template

# '|' delimits the s/// because base64 keys contain '/'. The deployed file holds
# the key, hence 0600. install_smtpd_conf stages beside the live file and parses
# the candidate with `smtpd -n -f` before the rename, so a failure leaves the
# running configuration whole and the live file untouched.
install_smtpd_conf /etc/mail/smtpd.conf.template "$dkim_domains_table" \
	"$queue_key_file" /etc/mail/smtpd.conf smtpd
for placeholder in REPLACE_ME_QUEUE_KEY REPLACE_ME_DKIM_DOMAINS; do
	grep -q "$placeholder" /etc/mail/smtpd.conf \
		&& { printf '%s was not substituted in /etc/mail/smtpd.conf\n' "$placeholder" >&2; exit 1; }
done

# The same order for Dovecot: the candidate is parsed before it takes the live
# path, so a typo costs a refused deploy rather than every IMAP session after
# the next restart.
install_validated "$repo_dir/openbsd/dovecot/dovecot.conf" \
	/etc/dovecot/dovecot.conf doveconf -n -c

# spamd.conf holds no blacklists, and greylisting needs no list to run: it is
# spamd's default mode, and <spamd-white> is maintained by spamd itself from
# /var/db/spamd rather than by spamd-setup. The file is installed because
# /etc/rc.d/spamd runs spamd-setup(8) on every start and spamd-setup refuses to
# run without an `all` tag, which would make `rcctl start spamd` return nonzero
# and take this script down with it.
install -m 0644 "$repo_dir/openbsd/etc/spamd.conf" /etc/mail/spamd.conf

# The greytrap destination allowlist. spamd reads this fixed path itself, and it
# is not a spamd.conf(5) list: a greylisted host sending to a destination whose
# domain matches none of these suffixes is blacklisted for 24 hours, so mail to a
# kyriakon.net address must not be what teaches spamd that a new sender is a
# spammer. It follows /etc/mail/mail_domains rather than the tracked copy: a
# body's domain is appended by the drain when its group is provisioned, and
# installing the tracked file over the live one would delete every one of those
# lines on each deploy.
merge_spamd_allowed "$repo_dir/openbsd/etc/spamd.alloweddomains" \
	"$mail_domains_table" /etc/mail/spamd.alloweddomains
printf 'spamd.alloweddomains: %s domains\n' \
	"$(grep -c '^@' /etc/mail/spamd.alloweddomains || true)"

# --- 4. DKIM -------------------------------------------------------------

say "DKIM"
if [ ! -s "$dkim_key" ]; then
	install -d -o _dkimsign -g _dkimsign -m 0700 /etc/mail/dkim
	openssl genrsa -out "$dkim_key" 2048
	chown _dkimsign:_dkimsign "$dkim_key"
	chmod 0600 "$dkim_key"
	printf 'generated %s\n' "$dkim_key"
fi
if [ "$key_seed" = git ]; then
dkim_pub=$(openssl rsa -in "$dkim_key" -pubout -outform DER | openssl base64 -A)
# The selector comes from the filter line, not a literal: after a rotation -s
# names the new selector and the old one is published only until its messages
# age out, so a fixed "mail" here would report a correct rotation as a mismatch
# and tell the operator to retire the old selector early.
dkim_zone_check /etc/mail/smtpd.conf || exit 1

say "SPF"
# The mail host is a sending identity of its own. Cron output, the daily
# security(8) mail and smtpd's own bounces leave here with mail.kyriakon.net as
# both their envelope and From domain, so SPF is checked against that name and
# not the apex. A missing record there returns "none" and gives those messages
# no SPF pass at all: Google's aggregate reports showed spf=fail on every row
# from this box, with DKIM the only thing carrying them.
#
# The record names the box's own IPv6 address. The mail host has no AAAA, so
# that address is not one the "a" mechanism can match, and an outbound message
# sent over IPv6 would find nothing authorizing it.
#
# Read from the env file, which is what deploy-nsd.sh substitutes into the zone,
# rather than from the interface. The interface is not that value: it is empty
# whenever the address is not up, so reading it here produced an expected record
# of "ip6:" with nothing after it, and reported a correct published record as
# wrong. Anchoring on the substitution's own source is what keeps the two in step,
# and the interface is one of the things the substitution changes.
env_file="${KYRIAKON_ENV:-/root/.kyriakon-env}"
# shellcheck disable=SC1090 # root's own env file, whose path resolves at runtime
box_v6=$(. "$env_file" 2>/dev/null; printf '%s' "${KYRIAKON_IPV6:-}")
if [ -z "$box_v6" ]; then
	printf 'mail SPF: no KYRIAKON_IPV6 in %s, so the zone would be published\n' "$env_file"
	printf 'with "ip6:" and no address after it. Set it in that file, then:\n'
	printf '  doas ksh %s/deploy-nsd.sh\n\n' "$(dirname "$0")"
else
	mail_spf="v=spf1 a ip6:${box_v6} -all"
	published_spf=$(dig +short @ns1.he.net mail.kyriakon.net TXT | tr -d '"')
	case "$published_spf" in
		*"$mail_spf"*) printf 'mail SPF record published: %s\n' "$published_spf" ;;
		*) printf 'mail SPF record missing or different (want "%s", got "%s").\n' \
			   "$mail_spf" "$published_spf"
		   printf 'That is what the zone template substitutes to. Redeploy it, which\n'
		   printf 'bumps the serial and derives the record from the same value:\n\n'
		   printf '  doas ksh %s/deploy-nsd.sh\n\n' "$(dirname "$0")" ;;
	esac
fi
fi

# --- 5. components ------------------------------------------------------

say "dovecot plugin"
# The Makefile defaults to the packaged layout; pass the values read from
# dovecot-config so a relocated layout still builds and installs correctly.
( cd "$repo_dir/dovecot-plugin" \
	&& make INCLUDEDIR="$dovecot_include_dir" MODULEDIR="$dovecot_module_dir" \
	&& make INCLUDEDIR="$dovecot_include_dir" MODULEDIR="$dovecot_module_dir" install )

say "kyriakon-encrypt"
( cd "$repo_dir/kyriakon-encrypt" && cargo build --release )
install -m 0755 "$repo_dir/kyriakon-encrypt/target/release/kyriakon-encrypt" "$encrypt_bin"

say "keyring"
if [ "$key_seed" = git ]; then
install -d -m 0755 "$keyring_dir"
for k in "$repo_dir"/keys/*.asc; do
	# A dangling symlink is matched by the glob but not by -e; it still reaches
	# install_keyring_key, whose refusal is the point. The refusal is one bad
	# tracked file, not a reason to abandon the rest of the deploy: the config
	# is already installed and the services still have to be restarted.
	[ -e "$k" ] || [ -L "$k" ] || continue
	install_keyring_key "$k" || continue
done
fi

# --- 6. services --------------------------------------------------------

say "services"
# Nothing to start for the encryptor: the Dovecot plugin runs the binary
# installed above, as the mailbox user, once per save. A box deployed while the
# encryptor was still a daemon keeps it and its socket until it is retired here.
rcctl stop kyriakon_encrypt >/dev/null 2>&1 || true
rcctl disable kyriakon_encrypt >/dev/null 2>&1 || true
rm -f /etc/rc.d/kyriakon_encrypt

start_service dovecot
start_service smtpd

# -v logs each greylist decision, which is what makes the deploy's own check
# below and a first-contact test readable. spamd ships in base, so there is no
# package to add. It is inert until the pf divert is applied: with no divert,
# nothing reaches it and no mail is greylisted.
#
# enable first, then set flags: rcctl refuses to write variables for a daemon
# that is not enabled yet, and under "set -e" that aborts the deploy before the
# daemon is ever started. The first run of this script did exactly that.
rcctl enable spamd
rcctl set spamd flags -v
start_service spamd
# spamlogd is not optional and is easy to miss. It reads the pflog interface and
# writes the whitelist entries in /var/db/spamd when it sees a connection pass to
# the real MTA on the SMTP port, which is the only way <spamd-white> ever gets
# populated. Without it greylisting never lets anyone through: the earlier deploy
# started only spamd, and three separate contacts from one host were all refused
# while the table stayed empty. The `log` keyword on the passthrough rule exists
# for this daemon to read.
start_service spamlogd
# The config test for this half: the greytrap allowlist is read by the daemon,
# and the blacklist loader is what the rc.d start path runs. Dry run, so nothing
# is shipped to spamd.
/usr/libexec/spamd-setup -n

# The list of senders that skip greylisting, read by pf as a table file. spamd
# promotes an address only when a retry arrives for the same tuple, and a tuple is
# keyed on the source IP, so a sender that rotates its outbound address between
# retries is never promoted and is deferred until it gives up. Outlook.com,
# Exchange Online and GitHub's own out-N.smtp.github.com pool do that; the pf
# rules that read this file are added by scripts/pf-apply.sh, and
# docs/planning/research/spamd-greylisting.md records each range and the SPF
# record it came from.
say "nospamd"
nospamd_src="$repo_dir/openbsd/etc/nospamd"
# A pf table file holds addresses only. A stray line here would fail the later
# load, which is a human-run step, so it is rejected at deploy time instead.
bad=$(grep -v -E '^([0-9]{1,3}\.){3}[0-9]{1,3}(/[0-9]{1,2})?$|^[0-9A-Fa-f:]+(/[0-9]{1,3})?$' "$nospamd_src" | head -3 || true)
[ -z "$bad" ] || {
	printf 'not an address or network in openbsd/etc/nospamd:\n%s\n' "$bad" >&2
	exit 1
}
install -m 0644 -o root -g wheel "$nospamd_src" /etc/mail/nospamd
printf 'installed /etc/mail/nospamd (%s networks)\n' "$(grep -c . /etc/mail/nospamd)"
# A persist file table is read only when the ruleset loads, so a fresh file
# changes nothing until the table is replaced. Done on every deploy rather than
# on a diff: a matching count is not a matching set, and a replace is cheap and
# idempotent. The check near the end still reports a table that disagrees.
/sbin/pfctl -t nospamd -T replace -f /etc/mail/nospamd \
	|| printf 'could not replace the nospamd table; the greylist exemption check at the end reports it\n' >&2

# --- 7. account ---------------------------------------------------------

# oliver is the operator account: it doubles as the admin login for the box,
# so it keeps an interactive shell. That is the deliberate difference from
# add-user.sh, which forces /sbin/nologin because standard-tier accounts must
# not have one. The Maildir is what the mail stack needs, and it is created
# either way.
if [ "$key_seed" = git ]; then
say "account oliver"
if id oliver >/dev/null 2>&1; then
	printf 'account exists: oliver\n'
else
	useradd -m -d /home/oliver -s /bin/ksh -g =uid oliver
	printf 'created oliver with an interactive shell\n'
	printf 'set the password with: doas passwd oliver\n'
fi
fi

# The members group is what openbsd/etc/sshd_config matches, to give member
# sessions the chrooted sftp server on 22 and git-shell on 2222 and to give the
# operator account neither. sshd refuses a configuration naming a group that does
# not exist, so the group has to be here before that fragment can be applied.
# add-user.sh puts each member into it; anyone created before this ran needs
# "doas usermod -G members <username>" once.
if getent group members >/dev/null 2>&1; then
	printf 'group exists: members\n'
else
	groupadd members
	printf 'created the members group\n'
fi

# Where the operator's cron scripts live. The crontab lines in backup.sh,
# abuse-monitor.sh, check-keyring-drift.sh, restore-standup.sh, renew-acme.sh and
# acme-queue.sh all call /root/bin/<script>,
# and nothing else creates the directory, so a fresh box fails on the first
# install with "install: /root/bin/INS@...: No such file or directory".
# 0755 inside /root, which is already 0700 root.
install -d -m 0755 /root/bin
install -d -m 0755 /root/bin/lib
# The scripts themselves, from the table's /root/bin rows. Nothing used to put
# them there, so every box had them copied by hand from the repo and each crontab
# line pasted by hand too, which is how the monitor spent a week unscheduled.
# cron-apply.sh puts the lines in; it can only do that if the files it names are
# deployed first.
root_bin=$(manifest_targets_route "$install_set" /root/bin mail) \
	|| { printf 'cannot read %s\n' "$install_set" >&2; exit 1; }
[ -n "$root_bin" ] \
	|| { printf '%s names no /root/bin script\n' "$install_set" >&2; exit 1; }
while IFS="$(printf '\t')" read -r s installed; do
	install_staged "$repo_dir/scripts/$s" "/root/bin/$installed" -m 0755
done <<EOF
$root_bin
EOF
# The pre-split copies the manifest marks retired. The installed set is active,
# so a name cannot be installed and removed in the same run.
for s in $(retired_copies /root/bin); do
	[ -e "/root/bin/$s" ] || continue
	rm -f "/root/bin/$s"
	printf 'removed the stale copy /root/bin/%s\n' "$s"
done
for s in $(retired_copies /usr/local/libexec); do
	[ -e "/usr/local/libexec/$s" ] || continue
	rm -f "/usr/local/libexec/$s"
	printf 'removed the stale copy /usr/local/libexec/%s\n' "$s"
done
printf 'cron scripts installed into /root/bin\n'

# The root-owned key directory the member sessions are proposed to read
# (AuthorizedKeysFile /etc/ssh/authorized_keys/%u inside the members Match
# block). It is on every run so the directory exists before a member is
# provisioned, and it sits under /etc/ssh where nothing a member can write is on
# the path. provision-member.sh writes one file per account.
install -d -m 0755 -o root -g wheel /etc/ssh/authorized_keys
printf 'member key directory installed at /etc/ssh/authorized_keys\n'

# hcloud is installed at the top from openbsd/packages.tsv; restore-standup.sh
# needs it to create the weekly test box.

# The box's values. setup-env.sh owns the install and is called rather than
# duplicated here, so a box gets the file whichever deploy runs first: this one
# needs nothing from it, but nsd and cron-apply do, and nsd runs before mail.
say "env"
env_dst=/root/.kyriakon-env
if [ -f "$env_dst" ]; then
	printf 'kept existing %s\n' "$env_dst"
	# A box installed before the PATH line existed still has a file without it,
	# and cron would go on finding no curl: the Healthchecks ping fails into
	# `|| true`, so the box reads as monitored while nothing is sent. Append the
	# line rather than rewriting the file, which must never lose its values.
	if ! grep -q '^PATH=' "$env_dst"; then
		# Quoted heredoc: $PATH here is the literal text to write, not this
		# script's value, which is what shellcheck's SC2016 would flag.
		cat >> "$env_dst" <<-'EOF'

			# cron(8) runs jobs with PATH=/usr/bin:/bin; packages live in
			# /usr/local and ifconfig in /sbin. Every cron line sources this.
			PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/sbin:$PATH"
			export PATH
		EOF
		printf 'added the cron PATH line to %s\n' "$env_dst"
	fi
else
	ksh "$repo_dir/scripts/setup-env.sh" \
		|| printf 'WARNING: fill in %s before deploy-nsd or cron-apply\n' "$env_dst"
fi

# A placeholder is not a value, and the failure it causes is silent by design:
# mail to REPLACE_ME_OFF_BOX_ADDRESS fails, notify_operator falls back to
# printing, and cron sends it under its own subject, so every alert loses the
# component and the event in the field an operator triages on. The same applies
# to a healthcheck URL this box reads as a dead-man's switch it is not pinging.
# This is the deploy that installs the cron scripts, so it is the one that says
# so; check-hygiene.sh reports the live value afterwards.
if grep -q 'REPLACE_ME' "$env_dst"; then
	printf '%s still carries a placeholder:\n' "$env_dst" >&2
	grep -n 'REPLACE_ME' "$env_dst" | sed -e 's/^/  /' >&2
	printf 'set it with scripts/setup-env.sh before deploying, or every alert goes out under cron own subject\n' >&2
	exit 1
fi

# --- 8. verify ----------------------------------------------------------

say "verify"
for s in dovecot smtpd httpd spamd inetd; do
	printf '%-18s %s\n' "$s" "$(rcctl check "$s" 2>&1 || true)"
done

verify_deploy_delivery "$key_seed" /etc/passwd

# The daemon being up says nothing about whether greylisting is on: the switch is
# the pf divert, which this script must not apply. Report which state the box is
# actually in rather than implying the enabled one.
#
# Match on "divert-to 127.0.0.1" alone. pfctl -sr renders the service name "spamd"
# as its port number, so a pattern containing "port spamd" never matches a loaded
# ruleset and the check reports OFF on a box where greylisting is running.
if pfctl -sr 2>/dev/null | grep -q 'divert-to 127.0.0.1'; then
	printf 'greylisting: on (%s greylisted host(s))\n' \
		"$(spamdb 2>/dev/null | grep -c '^GREY|' || true)"
else
	printf 'greylisting: OFF - inbound mail is not diverted to spamd.\n'
	printf '             Apply it with: doas ksh scripts/pf-apply.sh\n'
fi
# The exemption is reported separately because its absence is not visible in the
# greylisting line above: with the divert on and no exempt list, everything looks
# healthy while senders on rotating addresses are deferred until they give up.
if pfctl -sr 2>/dev/null | grep -q 'from <nospamd>'; then
	# Count what the kernel holds, not what the file says: a `persist file` table is
	# read at load time, so a list that was replaced after the last load leaves the
	# old entries in place while the file looks right. The first run of this check
	# counted the file and reported 19 networks while the kernel held 11.
	kernel_n=$(pfctl -t nospamd -T show 2>/dev/null | grep -c . || true)
	file_n=$(grep -c . /etc/mail/nospamd 2>/dev/null || true)
	printf 'greylist exemption: on (%s network(s) loaded)\n' "$kernel_n"
	if [ "$kernel_n" != "$file_n" ]; then
		printf '                    but /etc/mail/nospamd holds %s: the table is stale.\n' "$file_n"
		# A `persist file` table is read only when the ruleset is loaded, so the
		# file and the kernel can disagree. This replaces just the table;
		# pf-apply.sh would also do it, by reloading /etc/pf.conf.
		printf '                    Run: doas pfctl -t nospamd -T replace -f /etc/mail/nospamd\n'
	fi
else
	printf 'greylist exemption: OFF - senders that rotate their IP will be deferred until they give up.\n'
	printf '                    Apply it with: doas ksh scripts/pf-apply.sh\n'
fi
if [ "$key_seed" = git ]; then
printf 'MX:   %s\n' "$(dig +short @ns1.he.net kyriakon.net MX)"
printf 'mail: %s %s\n' "$(dig +short @ns1.he.net mail.kyriakon.net A)" \
	"$(dig +short @ns1.he.net mail.kyriakon.net AAAA)"
# The box's own addresses, read from the egress interface rather than written
# here: this repo is public and the addresses are host-specific, so the value
# belongs to the box. Same idiom as scripts/check-hygiene.sh.
ip4=$(ifconfig egress inet 2>/dev/null | awk '/inet / { print $2; exit }')
# The interface carries a link-local address too, and a PTR lookup for fe80::...
# is not the record the box publishes, so the first non-link-local one is the
# global address.
ip6=$(ifconfig egress inet6 2>/dev/null | awk '$1 == "inet6" && $2 !~ /^fe80/ { print $2; exit }')
printf 'PTR4: %s\n' "$(dig +short -x "$ip4")"
printf 'PTR6: %s\n' "$(dig +short -x "$ip6")"
fi


# The operator setup instructions below belong to the production deploy only.
if [ "$key_seed" != git ]; then
	printf 'isolated mail stack is up; see the recovery runbook for fixture checks\n'
	exit 0
fi
printf '\nmail stack is up. Remaining manual steps:\n'
printf '  1. doas passwd oliver, then configure your client:\n'
printf '     IMAP mail.kyriakon.net:993 (TLS), submission :465 (auth; port 25 is inbound only)\n'
printf '  2. inbound test from an external mailbox, then check the Maildir:\n'
printf '     ls -t /home/oliver/Maildir/new/* | head -1\n'
printf '  3. outbound test, then SPF/DKIM/DMARC and inbox placement at a public checker\n'
printf '  4. landing site: the vhosts serve it from /home/www/kyriakon.net/www, so\n'
printf '     a kyriakon-site checkout there is all it needs (git clone once, then\n'
printf '     git pull to update). No pf change is required for 443.\n'
printf '  5. personal site: same shape, at /home/www/oliver.kyriakon.net/www, from\n'
printf '     https://github.com/OliverBrotchie/oliver.kyriakon.net . The vhost\n'
printf '     blocks /.git, so keep it a checkout rather than a copy of the files:\n'
printf '     git clone once as root, then git pull to update. index.html goes in\n'
printf '     www/ and index.gmi in gemini/, which gmid serves for the same name.\n'
printf '  6. pf: the fragments, appended at the END of /etc/pf.conf (pf is\n'
printf '     last-match-wins, so they must follow the stock pass rule). Review\n'
printf '     the diff, then apply:\n'
printf '\n'
printf '\t\t doas ksh scripts/pf-apply.sh --check\n'
printf '\t\t doas ksh scripts/pf-apply.sh\n'
printf '\n'
printf '     It appends only what is missing, checks the candidate with\n'
printf '     "pfctl -n" before touching the live file, keeps a timestamped copy\n'
printf '     of that file, and loads nothing pfctl rejects. The fragments:\n'
printf '\n'
printf '\t\t table <spamd-white> persist\n'
printf '\t\t pass in on egress proto tcp to any port smtp \\\n'
printf '\t\t     divert-to 127.0.0.1 port spamd\n'
printf '\t\t pass in log on egress proto tcp from <spamd-white> to any port smtp\n'
printf '\n'
printf '\t\t table <nospamd> persist file "/etc/mail/nospamd"\n'
printf '\t\t pass in on egress proto tcp from <nospamd> to any port smtp\n'
printf '\n'
printf '     Rationale, including why the second one exists, and checks:\n'
printf '     docs/planning/research/spamd-greylisting.md\n'
printf '  7. cron: the monitoring, backup and renewal lines:\n'
printf '\n'
printf '\t\t doas ksh scripts/cron-apply.sh --check\n'
printf '\t\t doas ksh scripts/cron-apply.sh\n'
printf '\n'
printf '     Values come from /root/.kyriakon-env (mode 0600), which the nsd\n'
printf '     deploy reads too, so nothing is retyped. On a fresh box that file is\n'
printf '     created by scripts/setup-env.sh, before the nsd deploy rather than\n'
printf '     after it.\n'
printf '     The same script applies the generated vhost indexes, which is what\n'
printf '     gives a signup its vhost, in one pass and one reload per daemon:\n'
printf '\n'
printf '\t\t doas ksh scripts/cron-apply.sh --web --check\n'
printf '\t\t doas ksh scripts/cron-apply.sh --web\n'
printf '\n'
printf '  8. quarterly rehearsal: create a Healthchecks check with a ~90-day\n'
printf '     period, then run scripts/rehearsal.sh on a throwaway box. The check is\n'
printf '     the reminder: a skipped quarter leaves it stale and it alerts, which no\n'
printf '     cron entry on this box could do for you if the box is the problem.\n'
printf '  9. LMTP socket: leave it at the Dovecot default. smtpd mda runs as the\n'
printf '     recipient, not as root, so a root:wheel 0600 socket answers\n'
printf '     "mail.lmtp: connect: Permission denied" and mail queues.\n'
