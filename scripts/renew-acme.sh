#!/bin/ksh
# renew-acme.sh: renew every certificate this box has a domain block for,
# restarting only the daemons whose certificate changed, and making a renewal
# that does not happen visible.
#
# Runs ON the box as root (invoke under doas):
#
#   doas ksh renew-acme.sh
#
# crontab (root), daily, installed by scripts/cron-apply.sh rather than pasted in:
#
#   0 3 * * *  . /root/.kyriakon-env; /root/bin/renew-acme.sh
#
# The schedule, and what triggers a renewal. One daily run. acme-client asks the
# CA for a certificate only when less than a third of its lifetime is left, half
# of it when the lifetime is under 10 days, and exits 2 without asking for
# anything else (`man acme-client`, read on the box 2026-10-01). So a daily run
# renews within a day of a certificate becoming due and contacts the CA for
# nothing in between, which is why there is one line and no per-name timetable to
# keep in step with the certificates. This replaced two crontab one-liners that
# never ran: cron ends a command at the first unescaped '%', and their printf
# formats contained '%s', so every night handed /bin/sh a command cut in the
# middle of a quote. No '%' appears in this file.
#
# Exit codes carry the outcome, and the status also decides what the run's one
# mail is called. 0 means every certificate was renewed or was current; 1 means at
# least one was not, or was renewed into a daemon that did not come back. The
# report is mailed rather than printed, because cron mails what a job prints under
# a subject of its own and this job has something more specific to say: a clean
# run's body is one line per certificate carrying its expiry date, so this mail
# means the schedule ran and the dates say how much margin is left, and a failed
# run's body begins each failing line with the certificate name and carries the
# client's own words.
#
# A renewal that does not reach every daemon is not forgotten. The daemons that
# still need the certificate on disk are written to
# /var/db/kyriakon-acme-activation before the restart is attempted, and each run
# retries that line before asking the CA anything. OpenBSD acme-client exits 2
# when the certificate is already current, so without the record the next run
# would report success while a daemon served the old certificate or was stopped.
# The record is cleared only after every recorded daemon has restarted; a run
# that restarts some of them rewrites the line to name only the ones that failed,
# so one daemon's persistent failure does not bounce the healthy daemons daily.
#
# The issuance ceiling, and why renewals do not touch it. Let's Encrypt allows 50
# new certificates per registered domain per seven days, refilling one every 202
# minutes, and exempts an order that repeats the exact same set of identifiers as
# a renewal (docs/planning/research/cert-issuance-ceiling.md, section 2). Every
# block in the config renews with the set it was issued under, so this lane spends
# none of that budget and keeps running while the onboarding queue is waiting on
# it: a member who waits a day is an inconvenience, a certificate that lapses is
# an outage. Only a first issue for a new name spends budget, and that belongs to
# the queue (issue #166), along with ordering those requests oldest first, the
# wait, and the alert when the oldest one passes a stated age. None of that is
# duplicated here, and the queue's store (/var/db/kyriakon-acme-queue,
# scripts/acme-queue.sh) is never written from this lane: a renewal that queued
# would spend the slot a waiting first issue needs, which is the opposite of the
# exemption that keeps this lane running when the queue is backed up.
#
# The names come from /etc/acme-client.conf on every run, not from a list in this
# file. A list is how oliver.kyriakon.net went unrenewed while its domain block
# sat in the config and nothing presented its certificate over TLS. A handle with
# no entry in services_for below stops the run instead of being renewed into no
# daemon, so a name cannot be added to the config without this script being told
# what holds it.
# Generated certificates live in files acme-client.conf includes
# (acme-client.conf(5) documents `include`), so that neither lane inherits the
# other's domain list. The top-level parse below deliberately does not follow the
# include — those names are the queue's for a first issue — and reads the
# generated directory beside it instead, because a renewal is this lane's and
# spends none of the refill. That directory holds one file per member name and one
# per own-domain body, and both are renewed from here.
#
# A Retry-After cannot be honoured here. acme-client 7.9 does not read that
# header, and it prints the ACME problem detail only for some replies, so a
# refused new-order reaches this script as "bad HTTP: 429" and nothing more:
# `strings /usr/sbin/acme-client | grep -i retry` on the box finds nothing. That
# case is reported as a rate limit rather than as a broken name, and the next
# attempt is the next daily run, which is longer than the 202-minute refill.
#
# Depends on: /etc/acme-client.conf, the challenge directory it names (or
# /home/www/acme, the one the web chroot can see), openssl from base, and lib.sh
# installed beside this file.

set -euo pipefail

# cron(8) hands jobs PATH=/usr/bin:/bin; packages live in /usr/local and the
# rcctl(8) and openssl(1) this script uses do not. Same line as the other box
# scripts, so the PATH needed on this box is written in one shape.
PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/sbin:$PATH"
export PATH

script_dir="$(dirname "$0")"
if [ ! -f "$script_dir/lib.sh" ]; then
	printf '%s: lib.sh is not in %s. Install the two files together, as lib.sh describes.\n' \
		"$0" "$script_dir" >&2
	exit 1
fi

# shellcheck disable=SC1091 # lib.sh resolves at runtime from this script's dir
. "$script_dir/lib.sh"

# ACME_CONF and EXPIRY_WARN_DAYS are overridable so the script can be pointed at
# a copy of the config, and so the warning threshold is a stated number rather
# than one buried in a comparison.
acme_conf="${ACME_CONF:-/etc/acme-client.conf}"
expiry_warn_days="${EXPIRY_WARN_DAYS:-14}"
# The client and rcctl are overridable like acme-queue.sh's client, so the
# self-test can drive a renewal and a failed restart without the CA or a daemon.
acme_client="${ACME_CLIENT:-acme-client}"
rcctl_cmd="${ACME_RCTL:-rcctl}"

# Where a renewal that reached the disk but not every daemon is kept: one line
# per certificate, "<handle> <service>...". /var/db is the box's state beside
# /var/db/kyriakon-acme-queue, so the record survives a reboot as well as the
# night between runs, and the queue's own store is never written from this lane.
# ACME_ACTIVATION_FILE rebinds it for a self-test.
activation_file() {
	printf '%s' "${ACME_ACTIVATION_FILE:-/var/db/kyriakon-acme-activation}"
}

# activation_services <handle>: the daemons recorded as still needing a restart,
# or nothing.
activation_services() {
	typeset afile
	afile=$(activation_file)
	[ -f "$afile" ] || return 0
	awk -v h="$1" '$1 == h { $1 = ""; sub(/^[ \t]+/, ""); print; exit }' "$afile"
}

# activation_render: print the state file with activation_handle's line replaced
# by activation_line, or dropped when that is empty. write_atomic runs it in a
# subshell, so the two variables it reads are set by the callers below.
activation_render() {
	typeset afile
	afile=$(activation_file)
	[ -f "$afile" ] && awk -v h="$activation_handle" '$1 != h' "$afile"
	[ -z "$activation_line" ] || printf '%s\n' "$activation_line"
}

# activation_record <handle> <service>...: record that a successful renewal has
# not reached these daemons yet. Written before the restart is attempted, so a
# run killed mid-restart leaves the next run something to finish, and a repeat
# run replaces the line rather than adding a second one.
activation_record() {
	[ "$#" -ge 2 ] || return 1
	activation_handle="$1"
	shift
	activation_line="$activation_handle $*"
	write_atomic "$(activation_file)" "" 0644 activation_render
}

# activation_clear <handle>: drop the record once every daemon has restarted.
activation_clear() {
	typeset afile
	afile=$(activation_file)
	[ -f "$afile" ] || return 0
	activation_handle="$1"
	activation_line=""
	write_atomic "$afile" "" 0644 activation_render
}

# activation_restart <handle> <service>...: restart each daemon separately and
# leave the record naming only the ones that failed. One persistent failure then
# does not make every later run restart the daemons that already took the
# certificate. Returns 0 when every daemon restarted and the record was updated,
# non-zero when a restart failed or the remaining list could not be written.
activation_restart() {
	typeset ar_handle="$1" ar_service ar_failed=''
	shift
	for ar_service in "$@"; do
		if ! "$rcctl_cmd" restart "$ar_service"; then
			printf '%s: restarting %s failed, so it is still serving the old certificate or is stopped\n' \
				"$ar_handle" "$ar_service" >&2
			ar_failed="$ar_failed $ar_service"
		fi
	done
	ar_failed=${ar_failed# }
	if [ -z "$ar_failed" ]; then
		activation_clear "$ar_handle"
		return
	fi
	# shellcheck disable=SC2086 # ar_failed is a deliberate word list
	activation_record "$ar_handle" $ar_failed || return 1
	return 1
}

# One "<handle> <full chain path>" line per domain block. A block starts at
# column 0 and its settings are indented, so the two patterns cannot collide.
# Comment lines are skipped: a comment reading '("duplicate challengedir" is an
# error within one block)' was parsed as a challenge directory called
# "duplicate", which stopped the run before a single certificate was asked for.
domain_blocks() {
	awk '
		/^[ \t]*#/ { next }
		/^domain[ \t]/ { handle = $2; next }
		handle != "" && /domain full chain certificate/ {
			path = $5
			gsub(/"/, "", path)
			print handle, path
			handle = ""
		}
	' "$@"
}

# renewable_member_blocks <conf-dir>: the "<handle> <fullchain>" lines whose
# certificate is already on disk. A block written by provisioning before first
# issuance has no certificate and is the queue's, not this lane's.
renewable_member_blocks() {
	set -- "$1"/*.conf
	[ -e "$1" ] || return 0
	domain_blocks "$@" | while read -r renew_handle renew_cert; do
		[ -s "$renew_cert" ] || continue
		printf '%s %s\n' "$renew_handle" "$renew_cert"
	done
}

# --- reporting --------------------------------------------------------------
# expiry_of <fullchain> : the date the certificate stops working, in openssl's own
# words, or an admission that the file is not there. Every line carries it, so a
# run that reads "still current" also says until when.
expiry_of() {
	if [ ! -f "$1" ]; then
		printf 'no certificate file at %s' "$1"
		return 0
	fi
	end=$(openssl x509 -noout -enddate -in "$1" 2>/dev/null | cut -d= -f2) || end=""
	if [ -n "$end" ]; then
		printf 'expires %s' "$end"
	else
		printf 'unreadable certificate at %s' "$1"
	fi
}

# inside_warn_window <fullchain> : true when the certificate expires within
# expiry_warn_days. -checkend does the comparison, so no date is parsed here.
inside_warn_window() {
	[ -f "$1" ] || return 1
	! openssl x509 -checkend "$(( expiry_warn_days * 86400 ))" -noout -in "$1" >/dev/null 2>&1
}

# services_for <handle> : the daemons holding that certificate, in restart order.
# Dovecot before smtpd on the mail host because smtpd delivers to Dovecot over
# LMTP, so bringing smtpd back first leaves it a window with no delivery target
# and bounces anything arriving inside it. relayd terminates TLS for the web
# names and holds the certificates it presents, including the mail host's pair as
# an SNI keypair (openbsd/etc/relayd.conf), so a mail-only renewal has to restart
# it too. gmid is deliberately not among them: the capsules present the
# long-lived capsule pair rather than any certificate this lane renews, because a
# reader's client pins what it was shown and a ninety-day rotation would break
# every pin on the box at once. httpd is not one of them
# either, since the 443 vhosts moved to loopback behind the relay: it serves no
# certificate of its own. Neither rc.d defines a reload action, so all three are
# restarted rather than reloaded.
services_for() {
	cert_services "$1" "$member_conf_d"
}

total=0
failed=0

# renew <handle> <fullchain> <service>...
# The counter carries the outcome, not the return status: a failure on one
# certificate must not stop the others being attempted, and the run still exits
# non-zero so its report is mailed as a failure. A certificate counts once
# however many of its steps failed, so the closing count stays a certificate
# count.
renew() {
	handle="$1"
	cert="$2"
	shift 2
	renew_failed=0

	# Finish what an earlier run could not. The certificate on disk was already
	# renewed, so this restart does not depend on the CA issuing anything today.
	pending=$(activation_services "$handle")
	if [ -n "$pending" ]; then
		printf '%s: retrying the restart left pending by an earlier renewal\n' "$handle"
		# shellcheck disable=SC2086 # pending is a deliberate word list
		if ! activation_restart "$handle" $pending; then
			printf '%s: the pending restart in %s still names the daemons that need it\n' \
				"$handle" "$(activation_file)" >&2
			renew_failed=1
		else
			printf '%s: %s restarted with the renewed certificate\n' "$handle" "$pending"
		fi
	fi

	rc=0
	log=$("$acme_client" -v "$handle" 2>&1) || rc=$?
	case "$rc" in
	0)
		printf '%s: renewed, restarting %s (%s)\n' "$handle" "$*" "$(expiry_of "$cert")"
		# Record before restarting: a run killed between the two, or a start
		# that fails, leaves the next run something to finish. The next
		# acme-client call exits 2 and would otherwise call it current.
		if ! activation_record "$handle" "$@"; then
			printf '%s: could not record the pending restart in %s, so a failed restart will not be retried\n' \
				"$handle" "$(activation_file)" >&2
			renew_failed=1
		fi
		# Each daemon restarts alone and only the failures stay recorded, so a
		# persistent failure in one does not bounce the rest every day.
		if ! activation_restart "$handle" "$@"; then
			printf '%s: renewed, but not every daemon restarted; %s names the ones that still need it\n' \
				"$handle" "$(activation_file)" >&2
			renew_failed=1
		fi
		;;
	2)
		printf '%s: still current, no renewal (%s)\n' "$handle" "$(expiry_of "$cert")"
		;;
	*)
		printf '%s: acme-client exited %s (%s)\n%s\n' \
			"$handle" "$rc" "$(expiry_of "$cert")" "$log" >&2
		case "$log" in
		*"bad HTTP: 429"*)
			printf '%s: the CA rate limited this order. A refusal spends no budget, and\n  acme-client 7.9 prints no Retry-After, so the next daily run is the retry.\n  Repeat occurrences: docs/planning/research/cert-issuance-ceiling.md\n' \
				"$handle" >&2
			;;
		esac
		if inside_warn_window "$cert"; then
			printf '%s: %s, inside the %s-day warning window, so this needs a human now\n' \
				"$handle" "$(expiry_of "$cert")" "$expiry_warn_days" >&2
		fi
		renew_failed=1
		;;
	esac
	[ "$renew_failed" -eq 0 ] || failed=$(( failed + 1 ))
	return 0
}

# A generated block whose certificate is not on disk belongs to acme-queue.sh's
# first-issue lane (#928). The self-test proves the skip without touching the
# live config or running acme-client.
self_test() {
	self_test_begin
	# shellcheck disable=SC2154 # set by self_test_begin in lib.sh
	tree=$self_test_work
	mkdir -p "$tree/acme" "$tree/ssl"
	cert="$tree/ssl/alice.kyriakon.net.fullchain.pem"
	cat > "$tree/acme/alice.conf" <<EOF
domain alice.kyriakon.net {
	domain key "$tree/ssl/alice.kyriakon.net.key"
	domain full chain certificate "$cert"
}
EOF
	cat > "$tree/acme/bob.conf" <<EOF
domain bob.kyriakon.net {
	domain key "$tree/ssl/bob.kyriakon.net.key"
	domain full chain certificate "$tree/ssl/bob.kyriakon.net.fullchain.pem"
}
EOF
	check "a queued block with no certificate is skipped" \
		"$(renewable_member_blocks "$tree/acme"; printf x)" x
	printf 'certificate\n' > "$cert"
	check "an issued block is renewed" \
		"$(renewable_member_blocks "$tree/acme")" "alice.kyriakon.net $cert"
	check "and the unissued one is not in the list" \
		"$(renewable_member_blocks "$tree/acme" | grep -c bob.kyriakon.net || true)" 0
	check "a generated name is served by the relay" \
		"$(cert_services alice.kyriakon.net "$tree/acme")" relayd

	# A renewal whose restart fails must leave a record: the next run gets exit 2
	# for a current certificate and would otherwise report success while a daemon
	# still served the old one. The client and rcctl are stubs, so this drives
	# both runs without the CA or a daemon.
	mkdir -p "$tree/bin"
	cat > "$tree/bin/acme-client" <<STUB
#!/bin/sh
n=\$(cat "$tree/acme-calls" 2>/dev/null || printf 0)
printf '%s\n' \$((n + 1)) > "$tree/acme-calls"
[ "\$n" -eq 0 ] && exit 0
exit 2
STUB
	cat > "$tree/bin/rcctl" <<STUB
#!/bin/sh
[ -s "$tree/activation" ] && present=yes || present=no
printf '%s %s\n' "\$present" "\$*" >> "$tree/rcctl-calls"
[ -e "$tree/rcd-fail-\$2" ] && exit 1
exit 0
STUB
	chmod 0755 "$tree/bin/acme-client" "$tree/bin/rcctl"
	acme_client="$tree/bin/acme-client"
	rcctl_cmd="$tree/bin/rcctl"
	ACME_ACTIVATION_FILE="$tree/activation"
	export ACME_ACTIVATION_FILE

	# A mail-only renewal must activate all three consumers: relayd presents the
	# mail pair as an SNI keypair, so a renewal that restarts only Dovecot and
	# smtpd leaves HTTPS serving the old certificate. The client and rcctl are
	# shell functions, so this drives renew() without the CA or a daemon.
	check "the mail certificate is served by dovecot, smtpd and the relay" \
		"$(cert_services mail.kyriakon.net "$tree/acme")" "dovecot smtpd relayd"
	mail_cert="$tree/ssl/mail.kyriakon.net.fullchain.pem"
	printf 'certificate\n' > "$mail_cert"
	member_conf_d="$tree/acme"
	mail_rcctl_calls="$tree/mail-rcctl-calls"
	acme-client() { return 0; }
	rcctl() { printf '%s\n' "$*" >> "$mail_rcctl_calls"; }
	acme_client=acme-client
	rcctl_cmd=rcctl
	# shellcheck disable=SC2046 # services_for is a deliberate word list
	renew mail.kyriakon.net "$mail_cert" $(services_for mail.kyriakon.net) \
		> "$tree/mail-renewal.out" 2>&1
	check "a mail-only renewal restarts dovecot, smtpd and the relay" \
		"$(cut -d' ' -f2- "$mail_rcctl_calls" | paste -sd ' ' -)" "dovecot smtpd relayd"
	check "and names all three in its report" \
		"$(grep -c 'renewed, restarting dovecot smtpd relayd' "$tree/mail-renewal.out" || true)" 1
	check "and clears the activation record" \
		"$(activation_services mail.kyriakon.net)" ""
	acme_client="$tree/bin/acme-client"
	rcctl_cmd="$tree/bin/rcctl"

	# Only smtpd fails, so the successful dovecot restart is removed from the
	# record and the next run must not bounce it again.
	: > "$tree/rcd-fail-smtpd"
	failed=0
	renew alice.kyriakon.net "$cert" dovecot smtpd > "$tree/first.out" 2>&1
	check "a failed restart is counted as a failure" "$failed" 1
	check "and the record is written before the restart is tried" \
		"$(head -1 "$tree/rcctl-calls")" "yes restart dovecot"
	check "and each daemon is restarted on its own" \
		"$(sed -n '2p' "$tree/rcctl-calls")" "yes restart smtpd"
	check "and only the daemon that failed stays recorded" \
		"$(activation_services alice.kyriakon.net)" "smtpd"
	rm -f "$tree/rcd-fail-smtpd"
	failed=0
	renew alice.kyriakon.net "$cert" dovecot smtpd > "$tree/second.out" 2>&1
	check "the next run is told the certificate is current" \
		"$(grep -c 'still current' "$tree/second.out" || true)" 1
	check "and retries only the daemon that failed" \
		"$(sed -n '3p' "$tree/rcctl-calls")" "yes restart smtpd"
	check "and does not restart the one that already took the certificate" \
		"$(wc -l < "$tree/rcctl-calls" | tr -d ' ')" 3
	check "and clears the record once the restart succeeds" \
		"$(activation_services alice.kyriakon.net)" ""
	check "and a completed retry is not counted as a failure" "$failed" 0
	failed=0
	renew alice.kyriakon.net "$cert" dovecot smtpd > "$tree/third.out" 2>&1
	check "a current certificate with nothing pending restarts nothing" \
		"$(wc -l < "$tree/rcctl-calls" | tr -d ' ')" 3
	check "and still counts no failure" "$failed" 0

	# Two failures for one certificate in one run still count it once, so the
	# closing "N of M certificates" cannot be larger than M.
	cat > "$tree/bin/acme-renewed" <<STUB
#!/bin/sh
exit 0
STUB
	chmod 0755 "$tree/bin/acme-renewed"
	acme_client="$tree/bin/acme-renewed"
	: > "$tree/rcd-fail-dovecot"
	: > "$tree/rcd-fail-smtpd"
	failed=0
	renew alice.kyriakon.net "$cert" dovecot smtpd > "$tree/fourth.out" 2>&1
	check "a renewal whose restart fails again is counted once" "$failed" 1
	check "and its pending restart is kept" \
		"$(activation_services alice.kyriakon.net)" "dovecot smtpd"
	failed=0
	renew alice.kyriakon.net "$cert" dovecot smtpd > "$tree/fifth.out" 2>&1
	check "a run that fails both the pending retry and the renewal counts one certificate" \
		"$failed" 1
	check "and the pending restart is still kept" \
		"$(activation_services alice.kyriakon.net)" "dovecot smtpd"
	self_test_end
}

if [ "${1:-}" = --self-test ]; then
	[ "$#" -eq 1 ] || exit 2
	self_test
fi

[ "$(id -u)" -eq 0 ] || { printf 'run as root (doas ksh %s)\n' "$0" >&2; exit 1; }

# --- one run at a time ------------------------------------------------------
# The lock is shared with acme-queue.sh: a first issue and a renewal must never
# run acme-client for the same certificate pair at 03:00. A run already holding
# it is doing today's work and reports for itself, so this one says nothing and
# cron mails once.
lock=$(acme_lock_path)
lock_rc=0
lock_message=$(lock_dir "$lock" 1 2>&1) || lock_rc=$?
case "$lock_rc" in
0) ;;
1) exit 0 ;;
*)
	printf '%s\n' "$lock_message" >&2
	exit 1
	;;
esac

# --- the report, which is also the operator mail ----------------------------
# Everything this run writes goes to a file rather than to cron, and the trap
# below mails it under a subject naming the component and the event. cron mails
# what a job prints under a subject of its own, which would be the same report
# twice and the cron copy filed under nothing an operator can filter on. The
# lines below carry on being written exactly as they were: only their
# destination changes.
#
# The exit status decides the event, so a run that could not renew one name and a
# run that never got as far as asking are both mailed, with the client's own
# words and the certificate names in the body.
report=$(mktemp)
exec 3>&1 4>&2
exec >> "$report" 2>&1

# cleanup runs on every exit path. The report goes back out on the streams cron
# reads before the mail is sent, so an alert that could not be mailed is printed
# rather than written into the file this is about to delete: cron's copy is ugly
# and a silent failure is worse.
cleanup() {
	status=$?
	exec 1>&3 2>&4
	unlock_dir "$lock"
	if [ -s "$report" ]; then
		if [ "$status" -eq 0 ]; then
			notify_operator acme renewed "$(cat "$report")"
		else
			notify_operator acme "renewal failed" "$(cat "$report")" \
				"read the lines above in order. A certificate inside its warning window needs attention today; the rest can wait for the next daily run, which is the retry, and a refusal spends none of the issuance ceiling because a renewal carries the identifier set it was issued with."
		fi
	fi
	rm -f "$report"
	exit "$status"
}
trap cleanup EXIT

# --- what needs renewing ----------------------------------------------------
[ -r "$acme_conf" ] || {
	printf '%s: %s is missing or unreadable, so nothing can be renewed\n' "$0" "$acme_conf" >&2
	exit 1
}

# One "<handle> <full chain path>" line per domain block. A block starts at
# column 0 and its settings are indented, so the two patterns cannot collide.
#
# Comment lines are skipped in this parse and in the challenge directory one
# below, because the config's prose names the settings it explains and a parser
# that reads prose finds settings that are not there. A comment reading
# '("duplicate challengedir" is an error within one block)' was parsed as a
# challenge directory called "duplicate", which stopped the run before a single
# certificate was asked for, every night. A setting is a line that is not a
# comment.
domains=$(domain_blocks "$acme_conf")

# Generated blocks live in the directory acme-client.conf includes, one file per
# name, written by scripts/provision-member-acme.sh for a member and
# scripts/provision-group-acme.sh for an own-domain body. The include is not
# followed by the top-level parse above, because those are the queue's names for
# a first issue; a renewal is this lane's, spends none of the refill, and is the
# only thing that keeps a generated certificate from lapsing ninety days after
# provisioning. The same parse reads the files, so the two lanes cannot disagree
# about a block; index.conf yields no block and is harmless.
member_conf_d=${ACME_MEMBER_CONF_D:-/etc/acme-client.d}
# A generated block exists before its first certificate does: the queue owns that
# first issue and its rate-limit budget. Renewal only reads blocks whose
# certificate is already on disk, so this lane cannot first-issue a queued name or
# fail HTTP-01 for one whose DNS is not pointed yet (#928).
member_domains=$(renewable_member_blocks "$member_conf_d")
if [ -n "$member_domains" ]; then
	domains="$domains
$member_domains"
fi

if [ -z "$domains" ]; then
	# A config this script cannot parse must not read as a clean run: that is a
	# certificate quietly stopping being renewed.
	printf '%s: no domain blocks found in %s\n' "$0" "$acme_conf" >&2
	exit 1
fi

# The HTTP-01 challenge file is written into the block's challengedir, or into
# /home/www/acme when a block names none. The fallback has to be inside httpd's
# chroot: a file written under /var/www is no longer served once httpd chroots to
# /home/www, so a challenge written there would never be read and every name
# would fail validation. One missing directory fails every name at
# once, and each failure spends one of the five authorization attempts allowed per
# identifier per hour, so the run stops before asking rather than spending them.
challenge_dirs=$(awk -F'"' '!/^[ \t]*#/ && /challengedir/ { print $2 }' "$acme_conf")
[ -n "$challenge_dirs" ] || challenge_dirs=/home/www/acme
for dir in $challenge_dirs; do
	if [ ! -d "$dir" ]; then
		printf '%s: the ACME challenge directory %s does not exist.\n' "$0" "$dir" >&2
		printf '  httpd serves it at /.well-known/acme-challenge/, and every domain in\n' >&2
		printf '  %s is validated through it. install -d -m 0755 %s\n' "$acme_conf" "$dir" >&2
		exit 1
	fi
done

# Read from a here-document rather than a pipe: a piped loop runs in a subshell
# and the failure count would be lost with it, so a run where nothing renewed
# would exit 0.
while read -r handle cert; do
	total=$(( total + 1 ))
	if ! services=$(services_for "$handle"); then
		printf '%s: %s has no restart list in services_for, so it was not renewed.\n  A certificate renewed into no daemon is not a renewal; add the daemons that\n  serve it, then run this again.\n' \
			"$0" "$handle" >&2
		failed=$(( failed + 1 ))
		continue
	fi
	# shellcheck disable=SC2086 # services is a deliberate word list
	renew "$handle" "$cert" $services
done <<EOF
$domains
EOF

if [ "$failed" -ne 0 ]; then
	printf '%s: %s of %s certificates were not renewed, see above\n' "$0" "$failed" "$total" >&2
	exit 1
fi
printf '%s: %s certificates current or renewed\n' "$0" "$total"
