#!/bin/ksh
# acme-queue.sh - the certificate request queue: one request per name, worked
# oldest first, spaced against Let's Encrypt's refill rate.
#
# Usage:
#   doas ksh acme-queue.sh --add <name> [<site-owner>]
#                                          file one request (the signup path does this)
#   doas ksh acme-queue.sh --reconcile     refile names a restore left without a pair or request
#   doas ksh acme-queue.sh --status        pending requests, oldest first, with ages; no attempt
#   doas ksh acme-queue.sh --run           attempt at most one name this pass
#        ksh acme-queue.sh --self-test     exercise the ordering and spacing unprivileged
#
# Runs ON the box. --add, --reconcile and --run need root (they write the store,
# and --run runs acme-client and touches /etc/ssl); --status only reads.
#
# Why a queue. A member's name is issued its own certificate by HTTP-01, and a new
# certificate spends the registered domain's budget of 50 per seven days, which
# refills at one certificate every 202 minutes (docs/planning/research/
# cert-issuance-ceiling.md, section 2). So issuance is not immediate and signup has
# to tolerate a pending state. The queue is the platform's own: nothing on the CA
# side waits, a rate-limited request is simply refused, and acme-client 7.9 does
# not read the Retry-After header that would say when to come back (its strings
# carry no "retry"; renew-acme.sh records the same finding). The spacing therefore
# lives here.
#
# How it spaces. --run makes at most one attempt per pass and records the time of
# every *.kyriakon.net attempt in a seven-day log in the store. Fifty certificates
# per seven days is a burst allowance, not a wait after the first; so while fewer
# than 40 attempts sit in that window the next pending name is attempted on the
# next pass, and a signup day issues its certificates a quarter hour apart instead
# of a refill apart. Forty is the reserve below the CA's fifty. At 40 or more the
# bucket is treated as empty and a later pass will not attempt until 202 minutes
# have passed since the newest one. Two names can still never be attempted in the
# same pass.
#
# Attempts are counted, not issued certificates, and that is the conservative
# reading: a failed attempt spends none of the fifty but does spend the
# five-authorization-failures-per-identifier-per-hour budget, so counting it keeps
# the failure lane inside the safe count too. A failed name is left pending, so
# its age keeps showing in --status; while the burst window is open a retry comes
# on the next pass, at most four times an hour, which is under that per-identifier
# failure limit, and once the window fills the refill spacing is the retry.
#
# The budget, stated plainly because an own-domain body changes what a slot is
# spent from. A member name spends one of kyriakon.net's fifty, so every
# *.kyriakon.net attempt is written to the member log and gated by the burst and
# refill above. A group's domain order spends one of that domain's own fifty,
# because Let's Encrypt counts the registered domain (the eTLD+1) and the body's
# domain is its own; the platform's fifty is untouched. Own-domain attempts are
# therefore written to a log of their own and gated only by their own refill
# spacing: neither lane's attempts close the other's window. One attempt per pass
# holds across both, because --run works a single name.
#
# shortcut: the own-domain lane shares one log across domains rather than one per
# domain. A second group's first certificate waits behind the first's refill, and
# the CA's per-domain quota would allow it sooner; if own-domain volume ever makes
# that wait real, key the log by the domain instead.
#
# Why a name that does not resolve is held, not attempted. An HTTP-01 attempt
# against a name the world cannot resolve spends one of the five authorization
# failures allowed per identifier per hour, and 1,152 consecutive failures pause
# the identifier for the account until a human clears it (the same research
# section). So resolution is checked first, a name that does not resolve is left
# pending (held) and the next name that does resolve is attempted instead, so one
# member's missing record does not wedge the whole queue. If no pending name
# resolves, nothing is attempted and nothing is recorded. Every identifier in the
# order is checked, not only the name the request is filed under: an own-domain
# order carries www.<domain> beside the domain, and acme-client validates each
# one over port 80 before anything is issued.
#
# Renewals are exempt and never queue. An order that repeats the exact set of
# identifiers is a renewal and spends none of the 50, so scripts/renew-acme.sh
# renews on its own daily lane and never writes this store: a renewal does not wait
# behind the queue, and a lapsed certificate is worse than a slow signup. This
# script is first issues only.
#
# Values the spec leaves to the build, chosen boring, stated once here and once
# where each is read:
#   store          /var/db/kyriakon-acme-queue      (beside kyriakon-control and
#                                                    kyriakon-monitor under /var/db)
#   request file   <store>/pending/<name>           one per name; the mtime is when
#                                                    the request was filed and so its age
#   member log     <store>/attempts.kyriakon.net    one epoch line per member attempt,
#                                                    pruned to the last seven days
#   own log        <store>/attempts.own-domain      the same for own-domain attempts
#   burst limit    40 attempts per seven days       the reserve below the CA's fifty
#   run lock       /var/run/kyriakon-acme.lock      one pass at a time, shared
#                                                    with renew-acme.sh
#   spacing        202 minutes                      the CA's published refill
#   alert age      1440 minutes (24 hours)          read by scripts/abuse-monitor.sh
# The store and the client and resolver commands are overridable (ACME_QUEUE_DIR,
# ACME_CLIENT and ACME_RESOLVER) so the queue can be exercised against a copy or
# a stub without touching the live store or the CA.
#
# What a successful attempt triggers. A certificate on disk is the member's site
# half becoming due: scripts/provision-member-web.sh writes the block behind the
# relay, and scripts/cron-apply.sh --web rewrites the indexes and the relayd
# member keypair region, checks the configs and reloads what changed. The pass
# runs both before it closes the request, from the directory scripts/deploy-control.sh
# installs the drain's scripts in. That path is read from the `scripts` key of
# /etc/kyriakon/onboard/drain.toml, with the compiled-in default and a
# DRAIN_SCRIPTS override (which the self-test uses). A failure there is mailed and
# exits 1 while leaving the certificate and the request as they are, since those
# are the state and the apply is the step left undone; the next pass retries the
# apply from the certificate on disk rather than ordering it again.
#
# An own-domain lane runs against the site owner the drain's store names now, not
# the one recorded with the request. A transfer rewrites `groups/<domain>/group.json`
# after the order was filed, so the request's answer can name the departing member:
# the web lane would then write the responder's host map over that member's tree,
# and a later retry while the old tree still exists would serve the departed
# member's pages under the body's name. The record is read at apply time from the
# store root the same file's `store_root` key names (ONBOARD_DIR points it at a
# copy), and a missing or unreadable record refuses the lane rather than falling
# back to the request.
#
# acme-queue.sh notes its schedule here, as each scheduled script does, for
# scripts/cron-apply.sh to install rather than for an operator to paste in. Every
# fifteen minutes, so a slot that opens is used inside the quarter hour; a pass
# with the slot still closed exits without asking the CA. No '%' appears, because
# cron ends a command at the first unescaped one and renew-acme.sh records how that
# went:
#
#   */15 * * * *  . /root/.kyriakon-env; /root/bin/acme-queue.sh --run
#
# --run prints nothing on a pass that attempts nothing, because cron mails a job's
# output: read the queue with --status, and a request that has waited too long
# arrives as an age alert rather than as a line every fifteen minutes.
#
# What --reconcile is for. The backup deliberately leaves the ACME pairs out
# (scripts/backup.sh): acme-client mints a missing key again, so the pair is not
# data. The generated blocks and this store are backed up, so a clean restore can
# hold a block for a name whose request had already closed and whose pair is
# therefore absent: nothing in renew-acme.sh renews a block with no certificate,
# and nothing in --run refiles a name with no request. --reconcile closes that
# hole. It reads the names from the generated blocks, confirms from the restored
# control store that the site is still meant to be published, and queues a name
# only when its pair is incomplete (one half missing is not a pair relayd can
# serve) and no request is pending. A pending request is left in place, so its
# mtime and the age the monitor reads are untouched; the attempt logs are not
# written, so no issuance budget is spent; and the ordinary --run pass issues the
# refiled names under the same burst and refill gates. The capsule pair is never
# touched: it is a pinned self-signed certificate, is in the backup, and no
# acme-client block names it. The mode is idempotent and silent when it has
# nothing to file, so a second run after a restore prints nothing.
#
# Depends on: /etc/acme-client.conf including /etc/acme-client.d/index.conf (the
# generated index scripts/cron-apply.sh --web rewrites), the acme-client binary,
# a resolver command (host(1) from base), jq (openbsd/packages.tsv) for reading
# the control store's account records, and lib.sh installed beside this file,
# which is where notify_operator comes from. The apply step above needs the drain
# scripts, installed by scripts/deploy-control.sh.

set -euo pipefail

# cron(8) hands jobs PATH=/usr/bin:/bin; acme-client and the resolver live in
# /usr/local and base. The same line the other box scripts carry, so the PATH
# needed here is written in one shape.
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

# The shared ACME lock, released at script scope. A trap set inside run would be
# scoped to that function by pdksh and never run, so this one is set before any
# function and covers an errexit exit; run releases explicitly on normal returns.
acme_lock_held=''
release_acme_lock() {
	[ -n "$acme_lock_held" ] || return 0
	unlock_dir "$acme_lock_held"
	acme_lock_held=''
}
trap 'release_acme_lock' EXIT

queue_dir="${ACME_QUEUE_DIR:-/var/db/kyriakon-acme-queue}"
pending_dir="$queue_dir/pending"
# The generated acme-client blocks, one per member and one per own-domain body.
# Recovery reads these rather than the TLS directory: a filename there is not a
# fact about what the platform means to serve.
acme_d="${ACME_D:-/etc/acme-client.d}"
# The attempt logs: one epoch line per attempt, pruned to the seven-day window
# whenever an attempt is recorded. Member attempts and own-domain attempts are
# kept apart so neither lane waits on the other's refill (see the header).
member_log="$queue_dir/attempts.kyriakon.net"
own_log="$queue_dir/attempts.own-domain"
client="${ACME_CLIENT:-acme-client}"
resolver="${ACME_RESOLVER:-host}"
# Where the certificate lands, from the shared TLS directories so this lane
# honours the same SSL_DIR as the provisioning lanes.
tls_dirs

# The directory the drain's privileged scripts are installed in. The apply hook
# below runs the web lane and scripts/cron-apply.sh --web from there, because
# they are the drain's copies rather than /root/bin ones and this script runs
# both from cron and, now, on behalf of the drain's own script directory. The
# path is read from the drain's configuration rather than typed twice, with the
# compiled-in default for a box whose config cannot be read. DRAIN_SCRIPTS
# overrides it, which is what the self-test points at its stubs.
drain_toml="${DRAIN_TOML:-/etc/kyriakon/onboard/drain.toml}"
if [ -n "${DRAIN_SCRIPTS:-}" ]; then
	drain_scripts=$DRAIN_SCRIPTS
else
	drain_scripts=/usr/local/libexec/kyriakon/scripts
	if [ -r "$drain_toml" ]; then
		configured_scripts=$(awk -F'"' '/^scripts[[:space:]]*=/ { print $2; exit }' "$drain_toml")
		[ -z "$configured_scripts" ] || drain_scripts=$configured_scripts
	fi
fi

# store_root_of <drain.toml> : the store root that file names, one line, or
# nothing when it cannot be read or has no `store_root` key. One function so the
# key's spelling is tested rather than assumed: a typo here would silently keep
# the compiled-in default on a box whose store lives elsewhere.
store_root_of() {
	[ -r "$1" ] || return 0
	awk -F'"' '/^store_root[[:space:]]*=/ { print $2; exit }' "$1"
}

# The store root the drain owns, where one own-domain body's current site owner
# lives (`groups/<domain>/group.json`). Read from the same file's `store_root` key
# rather than typed twice, with the compiled-in default; ONBOARD_DIR still points
# a copy of the store at a test tree.
store_root="${ONBOARD_DIR:-}"
if [ -z "$store_root" ]; then
	store_root=/var/db/onboard
	configured_store=$(store_root_of "$drain_toml")
	[ -z "$configured_store" ] || store_root=$configured_store
fi

# The published refill: 50 new certificates per registered domain per seven days is
# one every 202 minutes. A constant rather than a tunable, because it is the CA's
# number and not ours to set.
REFILL_MINUTES=202

# The burst allowance: while fewer than this many member attempts sit in the
# seven-day window, the CA's bucket still has room and no spacing is applied. Ten
# below the CA's fifty, so a day of signups cannot empty the bucket.
BURST_LIMIT=40
BURST_WINDOW_SECONDS=$(( 7 * 24 * 60 * 60 ))

usage() {
	printf 'usage: doas ksh %s --add <name> [<site-owner>] | --reconcile | --status | --run\n       ksh %s --self-test\n' \
		"$0" "$0" >&2
	exit 2
}

die() {
	# A run that stops before it can ask for a certificate has no report of its
	# own, so it is mailed like any other failure. --add and --status are runs by
	# hand, where the message on the terminal is the report, and cron is not
	# involved.
	if [ "${mode:-}" = run ]; then
		notify_operator acme "queue failed" "$*" \
			"nothing is attempted until this is fixed, and the queue's age alert is what says so after 24 hours. --status reads it by hand."
	else
		printf 'acme-queue: %s\n' "$*" >&2
	fi
	exit 1
}

# name_ok <name> : true when the request can be named <name>. Two shapes reach
# the queue: a member's <localpart>.kyriakon.net, and an own-domain body's
# domain, which is any validated FQDN. Both become a filename here, so the check
# is also what keeps a request from being a path: lowercase labels of letters,
# digits and hyphens, at least two labels, no label starting or ending with a
# hyphen, and at most 253 characters.
name_ok() {
	[ "${#1}" -le 253 ] || return 1
	case "$1" in
	*.*) ;;
	*) return 1 ;;
	esac
	valid_domain "$1"
}

# minutes_until_slot <now> <last_attempt> : 0 when a slot is open, else the whole
# minutes still to wait. Rounded up, so the wait reported is never shorter than the
# real one.
minutes_until_slot() {
	typeset now="$1" last="$2" left
	if [ "$last" -le 0 ]; then
		printf '0'
		return 0
	fi
	left=$(( REFILL_MINUTES * 60 - (now - last) ))
	if [ "$left" -le 0 ]; then
		printf '0'
	else
		printf '%s' "$(( (left + 59) / 60 ))"
	fi
}

# attempts_in_window <log> <now> : the log's epoch lines less than seven days old,
# oldest first, one per line; nothing when the log is absent. Read-only, because
# --status calls it unprivileged; record_attempt prunes.
attempts_in_window() {
	typeset log="$1" now="$2" ts
	[ -f "$log" ] || return 0
	while read -r ts; do
		case "$ts" in '' | *[!0-9]*) continue ;; esac
		[ "$ts" -gt $(( now - BURST_WINDOW_SECONDS )) ] || continue
		printf '%s\n' "$ts"
	done < "$log"
}

# lane_log <name> : the log an attempt at <name> belongs in. Member names spend
# kyriakon.net's budget and own-domain names their own, so the two lanes never
# read or write each other's log.
lane_log() {
	case "$1" in
	*.kyriakon.net) printf '%s' "$member_log" ;;
	*) printf '%s' "$own_log" ;;
	esac
}

# record_attempt <log> <now> : drop the lines that have aged out of the window and
# append this attempt. A temporary file moved into place, so a killed pass leaves
# the old log rather than half a line. A failure is fatal and mailed: an attempt
# the log does not carry lets the next pass retry at once, outside the window.
record_attempt() {
	typeset log="$1" now="$2"
	if ! {
		attempts_in_window "$log" "$now"
		printf '%s\n' "$now"
	} > "$log.tmp" 2>/dev/null; then
		rm -f "$log.tmp"
		die "could not write the attempt to $log, so the spacing is not recorded and the next pass could retry at once. Fix the store, then run --status"
	fi
	if ! mv "$log.tmp" "$log"; then
		rm -f "$log.tmp"
		die "could not move the attempt into $log, so the spacing is not recorded and the next pass could retry at once. Fix the store, then run --status"
	fi
}

# minutes_until_member_slot <now> : 0 while fewer than BURST_LIMIT member attempts
# sit in the seven-day window, else the refill still owed since the newest one.
# See the header for the bucket this mirrors.
minutes_until_member_slot() {
	typeset now="$1" lines count last
	lines=$(attempts_in_window "$member_log" "$now")
	count=$(printf '%s\n' "$lines" | awk 'NF { n++ } END { print n + 0 }')
	if [ "$count" -lt "$BURST_LIMIT" ]; then
		printf '0'
		return 0
	fi
	last=$(printf '%s\n' "$lines" | awk 'NF { last = $1 } END { print last + 0 }')
	minutes_until_slot "$now" "$last"
}

# minutes_until_own_slot <now> : the refill still owed since the newest own-domain
# attempt in the window, or 0. This log never reads the member one: an own-domain
# order spends its own registered domain's budget (see the header).
minutes_until_own_slot() {
	typeset now="$1" last
	last=$(attempts_in_window "$own_log" "$now" | awk 'NF { last = $1 } END { print last + 0 }')
	minutes_until_slot "$now" "$last"
}

# pending_oldest_first : the request files as "<mtime> <path>" lines, oldest first.
# mtime is the queue time, so ordering by it is ordering by how long a name has
# waited. stat -f '%m %N' prints the mtime and the path; a validated name holds no
# space, so the caller can split the two on the last field.
pending_oldest_first() {
	typeset listing
	# A find that fails is a queue that cannot be seen, not an empty one: the
	# silent status it used to leave read as "nothing pending".
	if ! listing=$(find "$pending_dir" -type f -exec stat -f '%m %N' {} + 2>/dev/null); then
		die "could not read the pending requests in $pending_dir"
	fi
	[ -n "$listing" ] || return 0
	printf '%s\n' "$listing" | sort -n
}

# resolve_ok <name> : true when the name has an A record. See the header for why a
# name that does not resolve is held rather than attempted.
resolve_ok() {
	"$resolver" -t A "$1" >/dev/null 2>&1
}

# identifiers_resolve <name> : true when every identifier in the name's order has
# an A record. A member name is its own order. An own-domain name carries www in
# the generated acme block, and one unresolved identifier fails the whole attempt
# while spending the per-identifier failure budget, so both are checked.
identifiers_resolve() {
	resolve_ok "$1" || return 1
	case "$1" in
	*.kyriakon.net) return 0 ;;
	esac
	resolve_ok "www.$1"
}

# certificate_ready <name> : both halves of the pair relayd reads are present
# and non-empty. A zero-length fullchain is an interrupted acme-client write,
# and a fullchain with no private key is the half pair that stops
# relayd-members from writing the keypair; neither is an issued certificate, so
# neither is applied or closed as one. These are the two files
# scripts/relayd-members.sh calls a pair, so one half is a name the relay
# cannot serve.
certificate_ready() {
	[ -s "$ssl_dir/$1.fullchain.pem" ] && [ -s "$ssl_private/$1.key" ]
}

# next_attempt <list> [<member_wait> <own_wait>] : the oldest name in the
# "<mtime> <path>" list whose lane is open and whose records resolve, or nothing
# when none is. The waits default to 0, so a caller that does not gate gets the
# oldest resolving name. A name whose lane is closed is skipped, so an own-domain
# order inside its refill does not hold a member name that could be issued now,
# and a member name at the burst limit does not hold an own-domain order. A name
# that does not resolve is skipped too, and the queue moves past one member's
# missing record rather than stopping on it (see the header). A name whose
# certificate pair is already complete and non-empty is an activation retry: it
# is remembered and used only when no name is waiting for a first issue, so one
# failed apply does not hold the requests behind it. A retry needs neither a lane
# slot nor a record lookup, because it orders nothing: it bypasses both gates so
# a closed refill window cannot stall an activation. Skipped silently, not
# announced: a pass that attempts nothing prints nothing, and a name that never
# resolves is reported by its age through the monitor. Returns 0 either way; the
# caller reads the printed name.
next_attempt() {
	typeset list="$1" member_wait="${2:-0}" own_wait="${3:-0}" retry=''
	while read -r mtime path; do
		[ -n "$path" ] || continue
		name=${path##*/}
		if certificate_ready "$name"; then
			[ -n "$retry" ] || retry="$name"
			continue
		fi
		case "$name" in
		*.kyriakon.net) [ "$member_wait" -eq 0 ] || continue ;;
		*) [ "$own_wait" -eq 0 ] || continue ;;
		esac
		identifiers_resolve "$name" || continue
		printf '%s' "$name"
		return 0
	done <<EOF
$list
EOF
	[ -z "$retry" ] || printf '%s' "$retry"
	return 0
}

# group_site_owner <domain> : the site owner the store's group record names, one
# line, or a non-zero return when there is no record or it cannot be read. The
# record is the current owner; see the header for why the request's answer is
# not used.
#
# shortcut: the record is read as the drain writes it, serde_json's pretty
# printer with one field per line. A hand-reformatted record is refused rather
# than guessed at; upgrade to jq(1) if anything ever writes it another way.
group_site_owner() {
	typeset record owner
	record="$store_root/groups/$1/group.json"
	[ -r "$record" ] || return 1
	owner=$(awk -F'"' '$2 == "site_owner" { print $4; found = 1; exit } END { exit !found }' "$record") || return 1
	valid_localpart "$owner" || return 1
	printf '%s' "$owner"
}

# generated_name <conf> : the domain a generated block names, one line, or nothing
# when the file holds no block (the index that lists the other files does not).
# A comment is skipped like every other config parser here: the prose in these
# files names the settings it explains.
generated_name() {
	awk '
		/^[ \t]*#/ { next }
		/^domain[ \t]/ { print $2; exit }
	' "$1"
}

# member_site_configured <username> : the restored account says its own site is
# published. An unrecorded lane on an account with an upload key is on, the same
# derivation Kyriakon's Account::serving makes, and a suspension or hold masks it
# off. A lapsed or closing account keeps its site until the deletion pass, so it
# is still a name whose certificate has to exist.
member_site_configured() {
	typeset record="$store_root/accounts/$1/account.json"
	[ -r "$record" ] || return 1
	jq -e '((.state // "") != "suspended" and (.state // "") != "held")
		and ((.upload_keys // []) | length > 0)
		and (.site_served != false)' "$record" >/dev/null 2>&1
}

# owner_account_live <username> : the account that roots an own-domain site is
# still there and not under the operator's takedown. The group's own site is not
# one of the account's two serving toggles, so the owner's site_served is not
# consulted; the group block exists only after its upload key did.
owner_account_live() {
	typeset record="$store_root/accounts/$1/account.json"
	[ -r "$record" ] || return 1
	jq -e '(.state // "") != "suspended" and (.state // "") != "held"' \
		"$record" >/dev/null 2>&1
}

# queue_missing <name> [<site-owner>] : file the request only when this recovery
# is the thing that is missing. A complete pair is left alone, and a pending
# request keeps its file and its mtime so its age and place in the queue do not
# move. add_request is idempotent, but calling it for a pending name would still
# print, and a second reconcile must be silent.
queue_missing() {
	typeset missing_name="$1" missing_owner="${2:-}"
	certificate_ready "$missing_name" && return 0
	[ -e "$pending_dir/$missing_name" ] && return 0
	add_request "$missing_name" "$missing_owner"
}

# reconcile : refile the names a restore left with a generated block but neither
# a complete pair nor a pending request. The names come from the blocks, and the
# store decides whether the site is still published, so a TLS directory left
# over from an account that is gone queues nothing. See the header.
reconcile() {
	typeset conf recover_name recover_user recover_owner
	[ -d "$acme_d" ] || die "no generated ACME configuration at $acme_d, so there is no block to recover a name from. Restore /etc/acme-client.d or run the provisioning lanes."
	# The account predicates read the store's JSON with jq. Without it they fail
	# closed like a non-serving account, so reconcile would exit 0 having filed
	# nothing; say why instead.
	command -v jq >/dev/null || die "jq is not on PATH (pkg_add jq)"
	install -d -m 0700 "$queue_dir" "$pending_dir"
	for conf in "$acme_d"/*.conf; do
		[ -f "$conf" ] || continue
		recover_name=$(generated_name "$conf")
		[ -n "$recover_name" ] || continue
		name_ok "$recover_name" || die "the generated block $conf names $recover_name, which is not a certificate name"
		case "$recover_name" in
		*.kyriakon.net)
			recover_user="${recover_name%.kyriakon.net}"
			member_site_configured "$recover_user" || continue
			queue_missing "$recover_name"
			;;
		*)
			[ -r "$store_root/groups/$recover_name/group.json" ] || continue
			recover_owner=$(group_site_owner "$recover_name") || continue
			owner_account_live "$recover_owner" || continue
			queue_missing "$recover_name" "$recover_owner"
			;;
		esac
	done
}

# apply_member <name> : the two steps a new certificate makes due, run from the
# drain's script directory. The web lane is what writes the member's block behind
# the relay, and cron-apply.sh --web is what regenerates the indexes and the
# relayd keypair region, checks the three configs and reloads what changed. Until
# both have run the name still answers with the relay's default certificate, so a
# failure here is mailed rather than swallowed: the certificate and the pending
# request are the state, and this is the step left undone.
#
# Silent on success, because cron mails a job's output and the queue's own notice
# is the report. On failure the failing step's output is printed, which is what
# the operator needs and the notice cannot carry.
apply_member() {
	typeset apply_name="$1" apply_owner="" apply_web_lane="" apply_apply step step_out
	case "$apply_name" in
	*.kyriakon.net)
		apply_web_lane="$drain_scripts/provision-member-web.sh"
		set -- "${apply_name%.kyriakon.net}"
		;;
	*)
		# An own-domain name's 443 vhost names the site owner's tree, and the
		# record names the owner now. A transfer rewrites it after the request was
		# filed, so a stale answer here writes the host map over the departing
		# member's tree; a record that is gone or unreadable refuses the lane
		# rather than guessing.
		if ! apply_owner=$(group_site_owner "$apply_name"); then
			printf 'acme-queue: no readable group record at %s/groups/%s/group.json, so %s has no current site owner and its 443 vhost cannot be written\n' \
				"$store_root" "$apply_name" "$apply_name" >&2
			return 1
		fi
		apply_web_lane="$drain_scripts/provision-group-web.sh"
		set -- "$apply_name" "$apply_owner"
		;;
	esac
	apply_apply="$drain_scripts/cron-apply.sh"
	for step in "$apply_web_lane" "$apply_apply"; do
		if [ ! -f "$step" ]; then
			printf 'acme-queue: no %s, so %s has a certificate and still no site: scripts/deploy-control.sh installs the drain scripts\n' \
				"$step" "$apply_name" >&2
			return 1
		fi
	done
	if ! step_out=$(ksh "$apply_web_lane" "$@" 2>&1); then
		printf '%s\n' "$step_out" >&2
		return 1
	fi
	if ! step_out=$(ksh "$apply_apply" --web 2>&1); then
		printf '%s\n' "$step_out" >&2
		return 1
	fi
	return 0
}

# attempt <name> : the one attempt of a pass. Records the attempt whatever happens,
# closes the request only once the vhost and keypair are applied, and mails the
# outcome on every path: cron mails a job's output under a subject of its own, so
# the report is the mail and nothing is printed. A complete certificate pair
# already on disk is the retry of an activation a previous pass could not finish,
# so it is applied without asking the CA again. On any outcome but success the
# request is left pending and the run exits 1, because a swallowed refusal is a
# member who waits for nothing.
attempt() {
	typeset apply_owner hint
	name="$1"
	cert="$ssl_dir/$name.fullchain.pem"
	key="$ssl_private/$name.key"
	rc=0
	if certificate_ready "$name"; then
		# The pair is already there, so the previous pass got as far as issuance
		# and failed the apply. Acme-client would answer 2 for a current
		# certificate without asking the CA; the same answer is taken here
		# without running it, so a retry never orders again or spends a slot.
		rc=2
		log=''
	else
		# A zero-length fullchain is an interrupted acme-client write, and a
		# fullchain with no key is the half pair the previous code applied and
		# then closed. Acme-client reads either as a current certificate and
		# never rewrites the missing half, so remove the orphan and order again.
		if [ -e "$cert" ] || [ -e "$key" ]; then
			rm -f "$cert" "$key"
		fi
		log=$("$client" "$name" 2>&1) || rc=$?
		# rc 2 means the certificate was already current, which is a renewal: it
		# spends none of the registered domain's fifty and no authorization failure,
		# so it is not an attempt the window should count.
		if [ "$rc" -ne 2 ]; then
			record_attempt "$(lane_log "$name")" "$(date +%s)"
		fi
	fi
	case "$rc" in
	0 | 2)
		# 0 issued or renewed; 2 still current. Either way the pair must be in
		# place and the request's remaining work is the apply. A missing or
		# empty half is a finding, not an issued certificate: applying it would
		# skip the relayd keypair and close the request with no renewal to
		# revisit it.
		[ -s "$cert" ] || die "$name: acme-client exited $rc but $cert is missing or empty"
		[ -s "$key" ] || die "$name: acme-client exited $rc but $key is missing or empty"
		# The certificate is the trigger for the name's two remaining pieces: the
		# vhost behind the relay and the relayd keypair line. Both are applied
		# here rather than left for a human, because nothing else runs on a new
		# certificate and the page would otherwise promise a padlock that never
		# arrives. The request stays pending until both have run, so a failed
		# apply is retried rather than lost.
		if ! apply_member "$name"; then
			found=$(printf '%s: issued or current, and %s is in place, so the request stays pending.\nThe web lane or the web apply then failed, so %s still answers with the default certificate. The next pass retries the apply from that certificate and does not order it again.' \
				"$name" "$cert" "$name")
			case "$name" in
			*.kyriakon.net)
				hint="run doas ksh scripts/provision-member-web.sh ${name%.kyriakon.net}, then doas ksh scripts/cron-apply.sh --web, on the box: the first writes the vhost and the second the indexes, the relayd keypair and the reload. The request stays queued and the next pass retries the apply."
				;;
			*)
				# The hint names the current owner, so it can only name a command
				# when the record can be read; otherwise it says what is wrong.
				if apply_owner=$(group_site_owner "$name"); then
					hint="run doas ksh scripts/provision-group-web.sh $name $apply_owner, then doas ksh scripts/cron-apply.sh --web, on the box: the first writes the vhost and the second the indexes, the relayd keypair and the reload. The request stays queued and the next pass retries the apply."
				else
					hint="the group record at $store_root/groups/$name/group.json is missing or unreadable, so $name has no current site owner to write the vhost from. A removed group leaves its request behind: remove $pending_dir/$name, or repair the record and run doas ksh scripts/provision-group-web.sh $name <account>, then doas ksh scripts/cron-apply.sh --web"
				fi
				;;
			esac
			notify_operator acme "apply failed" "$found" "$hint"
			exit 1
		fi
		# Both steps are in place, so the request is met. Removing it is the last
		# act of the pass: until here a failure leaves it for the next pass.
		rm -f "$pending_dir/$name"
		[ ! -e "$pending_dir/$name" ] || die "$name: the request file is still there"
		# The two outcomes get different events, so a list of subjects says which
		# one happened: a first issue spends one of the five per registered
		# domain, and a renewal that was already current spends none.
		if [ "$rc" -eq 0 ]; then
			case "$name" in
			*.kyriakon.net)
				notify_operator acme issued "$(printf '%s: issued, and %s is in place, so the request is closed.\nThe vhost and keypair are applied. This one spent a slot of the registered domain refill: the next member name is attempted on the next pass while fewer than %s attempts sit in the last seven days, and %s minutes apart once the window fills.' \
					"$name" "$cert" "$BURST_LIMIT" "$REFILL_MINUTES")"
				;;
			*)
				notify_operator acme issued "$(printf '%s: issued, and %s is in place, so the request is closed.\nThe vhost and keypair are applied. Own-domain attempts keep a timer of their own, so the next own-domain attempt is %s minutes out at the earliest.' \
					"$name" "$cert" "$REFILL_MINUTES")"
				;;
			esac
		else
			case "$name" in
			*.kyriakon.net)
				notify_operator acme current "$(printf '%s: already had a valid certificate, so the request is closed (%s).\nThe vhost and keypair are applied. A certificate that was already current spends no refill slot, so the next member name is attempted on the next pass while fewer than %s attempts sit in the last seven days, and %s minutes apart once the window fills.' \
					"$name" "$cert" "$BURST_LIMIT" "$REFILL_MINUTES")"
				;;
			*)
				notify_operator acme current "$(printf '%s: already had a valid certificate, so the request is closed (%s).\nThe vhost and keypair are applied. A certificate that was already current spends no refill slot, and own-domain attempts keep a timer of their own, so the next own-domain attempt is %s minutes out at the earliest.' \
					"$name" "$cert" "$REFILL_MINUTES")"
				;;
			esac
		fi
		;;
	*)
		# The client's own words are the finding, and they are what has to arrive.
		found=$(printf '%s: acme-client exited %s\n%s' "$name" "$rc" "$log")
		case "$log" in
		*"bad HTTP: 429"*)
			found="$found$(printf '\n%s: the CA rate limited this order. A refusal spends no budget, but\n  acme-client 7.9 prints no Retry-After, so the queue spacing is the retry.\n  Repeat occurrences: docs/planning/research/cert-issuance-ceiling.md' \
				"$name")"
			;;
		esac
		notify_operator acme "attempt failed" "$found" \
			"$name is left pending, so its age keeps saying how long the wait is. The next pass tries it again while the burst window is open, and $REFILL_MINUTES minutes after the newest attempt once $BURST_LIMIT attempts sit in the last seven days. --status reads the queue by hand."
		exit 1
		;;
	esac
	return 0
}

add_request() {
	name="$1"
	owner="${2:-}"
	name_ok "$name" || die "not a certificate name: $name (expect an FQDN, such as <name>.kyriakon.net or <domain>)"
	case "$name" in
	*.kyriakon.net) ;;
	*)
		# An own-domain name needs the account the 443 vhost will root, and the
		# queue is where it is kept between provisioning and issuance.
		[ -n "$owner" ] || die "the own-domain name $name needs its site owner account, so the 443 vhost can be written when the certificate lands"
		valid_localpart "$owner" || die "not an account name: $owner"
		;;
	esac
	install -d -m 0700 "$queue_dir" "$pending_dir"
	req="$pending_dir/$name"
	if [ -e "$req" ]; then
		printf 'already queued: %s (age %s minutes)\n' \
			"$name" "$(( ( $(date +%s) - $(stat -f '%m' "$req") ) / 60 ))"
		return 0
	fi
	# The file is written once and never rewritten: its mtime is the queue time,
	# and rewriting it would reset the age and let a name that had waited jump back
	# to the head of the queue. Its content is the site owner the order was filed
	# with, and empty for a member's; the apply reads the group record for the
	# owner, so this is what was filed rather than who owns the site now.
	printf '%s\n' "$owner" > "$req"
	[ -f "$req" ] || die "could not file a request for $name"
	printf 'queued: %s\n' "$name"
}

status() {
	# An absent or unreadable store is not an empty queue. The store is 0700 root,
	# so an unprivileged --status sees exactly this while requests are waiting, and
	# "no pending certificate requests" is the one answer it must not give.
	if [ ! -d "$pending_dir" ] || [ ! -r "$pending_dir" ] || [ ! -x "$pending_dir" ]; then
		printf 'cannot read the queue store at %s\n' "$pending_dir" >&2
		return 2
	fi
	list=$(pending_oldest_first)
	if [ -z "$list" ]; then
		printf 'no pending certificate requests\n'
		return 0
	fi
	now=$(date +%s)
	printf 'pending certificate requests, oldest first:\n'
	printf '%s\n' "$list" | while read -r mtime path; do
		printf '%6s minutes  %s\n' "$(( (now - mtime) / 60 ))" "${path##*/}"
	done
	member_lines=$(attempts_in_window "$member_log" "$now")
	member_count=$(printf '%s\n' "$member_lines" | awk 'NF { n++ } END { print n + 0 }')
	if [ "$member_count" -lt "$BURST_LIMIT" ]; then
		printf 'member attempts in the last seven days: %s of %s (burst window open, so the next name is attempted on the next pass)\n' \
			"$member_count" "$BURST_LIMIT"
	else
		printf 'member attempts in the last seven days: %s (at the %s limit)\n' \
			"$member_count" "$BURST_LIMIT"
		printf 'next member attempt in %s minutes (%s-minute refill)\n' \
			"$(minutes_until_member_slot "$now")" "$REFILL_MINUTES"
	fi
	printf 'next own-domain attempt in %s minutes (%s-minute refill, its own log)\n' \
		"$(minutes_until_own_slot "$now")" "$REFILL_MINUTES"
}

run() {
	install -d -m 0700 "$queue_dir" "$pending_dir"

	# One pass at a time, with the same lock renew-acme.sh takes: the two lanes
	# must never run acme-client for one certificate pair at the same moment. A
	# pass that loses the lock prints nothing, like every other pass with nothing
	# to do; the holder reports its own outcome.
	lock=$(acme_lock_path)
	lock_rc=0
	lock_message=$(lock_dir "$lock" 1 2>&1) || lock_rc=$?
	case "$lock_rc" in
	0) ;;
	1) return 0 ;;
	*) die "$lock_message" ;;
	esac
	# The pass body stays in this function and under errexit: it is not called
	# in a tested list, so a failed substitution stops the pass. The lock is
	# released before every normal return, and the script-scope EXIT trap above
	# releases it when errexit ends the process.
	acme_lock_held=$lock

	now=$(date +%s)
	# Each lane has its own window, and next_attempt skips a name whose lane is
	# closed before its DNS lookup, so a pass that can order nothing costs no
	# resolver traffic. An activation retry is exempt from both windows: its
	# certificate is already issued, so it waits on nothing but a pass.
	# A pass with nothing to do prints nothing. cron mails the output of a job, so
	# a line here is a line in the operator's inbox every fifteen minutes: this
	# queue is empty or inside a refill window for almost every pass it makes.
	# --status is the reading for a human, and a request that has waited too long
	# is reported by its age through the monitor, which is a signal rather than a
	# running commentary.
	member_wait=$(minutes_until_member_slot "$now")
	own_wait=$(minutes_until_own_slot "$now")

	list=$(pending_oldest_first)
	if [ -z "$list" ]; then
		release_acme_lock
		return 0
	fi

	# The one attempt this pass makes: the oldest pending name whose lane is open
	# and whose records resolve. Two attempts in a pass are impossible by
	# construction, and attempt() records the attempt in its lane's log, so the
	# next pass cannot come back before that lane's window allows it.
	# Silent for the same reason: a name that does not resolve yet is held, and that
	# is a normal state for a name whose records were asked for minutes ago. The age
	# alert is what reports one that stays that way.
	candidate=$(next_attempt "$list" "$member_wait" "$own_wait")
	if [ -z "$candidate" ]; then
		release_acme_lock
		return 0
	fi
	attempt "$candidate"
	release_acme_lock
	return 0
}

# --self-test runs the ordering and spacing checks in a temporary store and leaves
# before any mode reads the live store or runs as root, so it is safe unprivileged
# on any machine (the same shape as scripts/abuse-monitor.sh --self-test).
self_test() {
	# The fixture address stands in for the one cron inherits from
	# /root/.kyriakon-env; self_test_begin must drop it before any attempt mails.
	ALERT_EMAIL=fixture@example.invalid
	self_test_begin
	check "a self-test drops the operator address" "${ALERT_EMAIL:-}" ""
	# shellcheck disable=SC2154 # set by self_test_begin in lib.sh
	work=$self_test_work
	ACME_LOCK_DIR="$work/acme.lock"
	export ACME_LOCK_DIR

	check "a member name is accepted" "$(name_ok foo.kyriakon.net && printf yes)" "yes"
	check "an own-domain FQDN is accepted" "$(name_ok parish.example && printf yes || printf no)" "yes"
	check "a name with a bad character is refused" "$(name_ok Foo.kyriakon.net && printf yes || printf no)" "no"
	check "a bare localpart is refused" "$(name_ok foo && printf yes || printf no)" "no"
	check "a single-label domain is refused" "$(name_ok localhost && printf yes || printf no)" "no"
	check "a leading hyphen is refused" "$(name_ok -parish.example && printf yes || printf no)" "no"
	check "a path is refused" "$(name_ok ../etc/passwd.kyriakon.net && printf yes || printf no)" "no"
	check "a newline is refused" \
		"$(name_ok "$(printf 'alice.kyriakon.net\nbob.kyriakon.net')" && printf yes || printf no)" "no"
	check "a site owner is a member account name" "$(valid_localpart parish-secretary && printf yes || printf no)" "yes"
	check "and a path is not a site owner" "$(valid_localpart ../parish && printf yes || printf no)" "no"
	# The shell implication of the contract: every name valid_localpart accepts
	# must name a site name_ok accepts. The Rust username_shape unit test and
	# lib.sh --self-test carry the same boundary table; this pins the join here.
	for name in a 7 a-b a1-2b aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa; do
		check "the boundary name $name is a localpart and a site" \
			"$(valid_localpart "$name" && name_ok "$name.kyriakon.net" && printf yes || printf no)" yes
	done
	check "32 characters is not a username" \
		"$(valid_localpart aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa && printf yes || printf no)" no
	check "a dotted username is not a localpart" \
		"$(valid_localpart a.b && printf yes || printf no)" no
	check "an underscore does not name a site" \
		"$(name_ok a_b.kyriakon.net && printf yes || printf no)" no
	check "a trailing hyphen does not name a site" \
		"$(name_ok a-.kyriakon.net && printf yes || printf no)" no
	check "an empty label does not name a site" \
		"$(name_ok a..kyriakon.net && printf yes || printf no)" no

	base=2000000000
	check "no attempt yet means an open slot" "$(minutes_until_slot "$base" 0)" "0"
	check "a just-made attempt waits the full refill" "$(minutes_until_slot "$base" $(( base - 1 )))" "202"
	check "a full refill past is open" "$(minutes_until_slot "$base" $(( base - 202 * 60 )))" "0"
	check "a partly waited refill reports the remainder" "$(minutes_until_slot "$base" $(( base - 101 * 60 )))" "101"

	# The burst window: fewer than BURST_LIMIT member attempts in seven days opens
	# the lane, and the fortieth closes it to the refill. Synthetic timestamps
	# against a fixed "now", so no clock, DNS or CA is involved.
	member_log="$work/attempts.kyriakon.net"
	own_log="$work/attempts.own-domain"
	: > "$member_log"
	check "an empty member log leaves the burst open" \
		"$(minutes_until_member_slot "$base")" "0"
	i=1
	while [ "$i" -lt 40 ]; do
		printf '%s\n' $(( base - 86400 + i )) >> "$member_log"
		i=$(( i + 1 ))
	done
	check "39 attempts in seven days still leave the burst open" \
		"$(minutes_until_member_slot "$base")" "0"
	printf '%s\n' "$base" >> "$member_log"
	check "the fortieth attempt closes the burst" \
		"$(minutes_until_member_slot "$base")" "202"
	check "and the refill counts from the newest attempt" \
		"$(minutes_until_member_slot $(( base + 101 * 60 )))" "101"
	check "an attempt older than seven days does not count" \
		"$(attempts_in_window "$member_log" $(( base + 8 * 86400 )) | wc -l | tr -d ' ')" "0"

	# Own-domain attempts are their own bucket: their log never closes the member
	# window, and the member log never closes theirs.
	: > "$own_log"
	printf '%s\n' "$base" > "$own_log"
	: > "$member_log"
	check "a recent own-domain attempt does not close the member burst" \
		"$(minutes_until_member_slot "$base")" "0"
	printf '%s\n' "$base" >> "$member_log"
	check "and a recent member attempt does not open the own-domain refill" \
		"$(minutes_until_own_slot $(( base + 60 )))" "201"

	# Recording an attempt prunes the lines that have aged out, so the log is the
	# seven-day window rather than everything ever attempted.
	: > "$own_log"
	printf '%s\n' $(( base - 8 * 86400 )) > "$own_log"
	record_attempt "$own_log" "$base"
	check "recording an attempt drops the lines past the window" \
		"$(wc -l < "$own_log" | tr -d ' ')" "1"
	check "and keeps the new one" "$(cat "$own_log")" "$base"

	# Three requests filed 30, 20 and 10 minutes ago must list oldest first, which
	# is the order the queue works them in.
	pending_dir="$work/pending"
	mkdir -p "$pending_dir"
	now=$(date +%s)
	age=30
	for n in c.kyriakon.net b.kyriakon.net a.kyriakon.net; do
		: > "$pending_dir/$n"
		touch -t "$(date -r $(( now - age * 60 )) '+%Y%m%d%H%M.%S')" "$pending_dir/$n"
		age=$(( age - 10 ))
	done
	check "requests list oldest first" \
		"$(pending_oldest_first | awk '{ n = $2; sub(".*/", "", n); print n }' | tr '\n' ' ')" \
		"c.kyriakon.net b.kyriakon.net a.kyriakon.net "

	# A store it cannot read is a finding, not an empty queue, and --status is by
	# hand so the message on stderr is the report.
	pending_dir="$work/no-store/pending"
	if ( status ) >"$work/status.out" 2>"$work/status.err"; then absent_rc=0; else absent_rc=$?; fi
	check "an absent store is not an empty queue" "$absent_rc" "2"
	check "and the diagnostic names the path" \
		"$(grep -c "cannot read the queue store at $pending_dir" "$work/status.err")" "1"

	# The same store present but mode 000: stat-able, so it exists, and not
	# listable, so the queue cannot be seen. Root reads a 000 directory anyway, so
	# this half proves nothing there and says so rather than passing silently.
	pending_dir="$work/locked/pending"
	mkdir -p "$pending_dir"
	chmod 000 "$pending_dir"
	if [ "$(id -u)" -eq 0 ]; then
		printf 'ok: an unreadable store is a finding (not exercised: root reads mode 000)\n'
	else
		if ( status ) >"$work/status.out" 2>"$work/status.err"; then locked_rc=0; else locked_rc=$?; fi
		check "an unreadable store is not an empty queue" "$locked_rc" "2"
		check "and names the store it could not read" \
			"$(grep -c "cannot read the queue store at $pending_dir" "$work/status.err")" "1"
	fi
	chmod 0700 "$pending_dir"

	# Under that gate, a find that fails is still fatal and named rather than an
	# empty list: the silent abort was the other half of the same bug.
	mkdir -p "$work/bin"
	cat > "$work/bin/find" <<'STUB'
#!/bin/sh
printf 'find: %s: Permission denied\n' "$2" >&2
exit 1
STUB
	chmod 0700 "$work/bin/find"
	saved_path=$PATH
	PATH="$work/bin:$PATH"
	pending_dir="$work/locked/pending"
	if ( pending_oldest_first ) >/dev/null 2>"$work/find.err"; then find_rc=0; else find_rc=$?; fi
	PATH=$saved_path
	pending_dir="$work/pending"
	check "a find failure is fatal" "$find_rc" "1"
	check "and names the directory it could not read" \
		"$(grep -c "could not read the pending requests in $work/locked/pending" "$work/find.err")" "1"

	# The resolver is stubbed so the selection rule is checkable without DNS: a
	# name without an A record is held and the next oldest name that resolves is
	# the one attempted, so one member's missing record does not stop the queue.
	mkdir -p "$work/bin"
	cat > "$work/bin/host" <<'STUB'
#!/bin/sh
# args: -t A <name>
case "$3" in
ok.kyriakon.net | a.kyriakon.net | parish.example | www.both.example | both.example | empty-retry.kyriakon.net | keyless-retry.kyriakon.net) exit 0 ;;
*) exit 1 ;;
esac
STUB
	chmod 0700 "$work/bin/host"
	resolver="$work/bin/host"
	check "the oldest name that resolves is chosen" \
		"$(next_attempt "10 $pending_dir/c.kyriakon.net
20 $pending_dir/ok.kyriakon.net" 2>/dev/null)" "ok.kyriakon.net"
	check "the oldest of two that resolve wins" \
		"$(next_attempt "10 $pending_dir/ok.kyriakon.net
20 $pending_dir/a.kyriakon.net" 2>/dev/null)" "ok.kyriakon.net"
	check "nothing is chosen when no pending name resolves" \
		"$(next_attempt "10 $pending_dir/c.kyriakon.net
20 $pending_dir/b.kyriakon.net" 2>/dev/null)" ""
	# An own-domain order carries www beside the domain, so a body whose apex
	# resolves and whose www does not is held rather than attempted.
	check "an own-domain name whose www does not resolve is held" \
		"$(next_attempt "10 $pending_dir/parish.example" 2>/dev/null)" ""
	check "one whose two identifiers both resolve is chosen" \
		"$(next_attempt "10 $pending_dir/both.example" 2>/dev/null)" "both.example"
	# A lane that is closed is skipped, not waited on: an own-domain order inside
	# its refill does not hold a member name that could be issued now, and a member
	# name at the burst limit does not hold an own-domain order.
	check "a name whose lane is closed is skipped for the next lane" \
		"$(next_attempt "10 $pending_dir/parish.example
20 $pending_dir/ok.kyriakon.net" 0 120 2>/dev/null)" "ok.kyriakon.net"
	check "and a closed member lane does not hold an own-domain order" \
		"$(next_attempt "10 $pending_dir/ok.kyriakon.net
20 $pending_dir/both.example" 120 0 2>/dev/null)" "both.example"
	check "a name whose lane is closed is not attempted alone" \
		"$(next_attempt "10 $pending_dir/parish.example" 0 120 2>/dev/null)" ""

	# The apply hook, exercised through attempt() rather than through its own
	# function: what has to hold is that a pass which issues a certificate runs the
	# web lane and then the web apply, so removing the call from attempt() or either
	# step from the hook fails here. The client and both drain scripts are stubs,
	# and the certificate lands in a throwaway ssl directory.
	ssl_dir="$work/ssl"
	ssl_private="$work/ssl-private"
	ACME_TEST_SSL="$ssl_dir"
	ACME_TEST_SSL_PRIVATE="$ssl_private"
	export ACME_TEST_SSL ACME_TEST_SSL_PRIVATE
	member_log="$work/attempts.kyriakon.net"
	own_log="$work/attempts.own-domain"
	: > "$member_log"
	: > "$own_log"
	pending_dir="$work/apply-pending"
	drain_scripts="$work/drain"
	mkdir -p "$ssl_dir" "$ssl_private" "$pending_dir" "$drain_scripts"
	cat > "$work/bin/acme-client" <<STUB
#!/bin/sh
printf 'certificate\n' > "\$ACME_TEST_SSL/\$1.fullchain.pem"
printf 'key\n' > "\$ACME_TEST_SSL_PRIVATE/\$1.key"
STUB
	cat > "$drain_scripts/provision-member-web.sh" <<STUB
#!/bin/sh
printf 'web %s\n' "\$*" >> '$work/calls'
STUB
	cat > "$drain_scripts/provision-group-web.sh" <<STUB
#!/bin/sh
printf 'web %s\n' "\$*" >> '$work/calls'
STUB
	cat > "$drain_scripts/cron-apply.sh" <<STUB
#!/bin/sh
printf 'apply %s\n' "\$1" >> '$work/calls'
STUB
	chmod 0700 "$work/bin/acme-client" "$drain_scripts/provision-member-web.sh" \
		"$drain_scripts/provision-group-web.sh" "$drain_scripts/cron-apply.sh"
	client="$work/bin/acme-client"
	# A retry needs both halves: an empty or keyless fullchain is still a first
	# issue, and a complete pair bypasses a closed lane because it orders nothing.
	: > "$ssl_dir/empty-retry.kyriakon.net.fullchain.pem"
	check "an empty fullchain is not an activation retry" \
		"$(next_attempt "10 $pending_dir/empty-retry.kyriakon.net
20 $pending_dir/ok.kyriakon.net")" "empty-retry.kyriakon.net"
	printf 'certificate\n' > "$ssl_dir/keyless-retry.kyriakon.net.fullchain.pem"
	check "a fullchain with no key is not an activation retry" \
		"$(next_attempt "10 $pending_dir/keyless-retry.kyriakon.net
20 $pending_dir/ok.kyriakon.net")" "keyless-retry.kyriakon.net"
	printf 'certificate\n' > "$ssl_dir/retry.kyriakon.net.fullchain.pem"
	printf 'key\n' > "$ssl_private/retry.kyriakon.net.key"
	check "a complete pair is retried though its lane is closed" \
		"$(next_attempt "10 $pending_dir/retry.kyriakon.net" 120 120)" "retry.kyriakon.net"
	: > "$pending_dir/alice.kyriakon.net"
	mode=run
	attempt alice.kyriakon.net > "$work/attempt.out" 2>&1
	check "an issued certificate closes its request" \
		"$([ -e "$pending_dir/alice.kyriakon.net" ] && printf yes || printf no)" no
	check "and runs the web lane then the web apply, in that order" \
		"$(cat "$work/calls")" "web alice
apply --web"
	check "an issued member certificate records its attempt in the member log" \
		"$(wc -l < "$member_log" | tr -d ' ')" "1"
	check "and leaves the own-domain log alone" \
		"$(wc -l < "$own_log" | tr -d ' ')" "0"

	# An own-domain request carries the site owner it was filed with, and the web
	# lane runs with the owner the store's record names now. The record here
	# names parish-office and the request says parish-secretary, which is the
	# stale answer a transfer leaves: the lane must use the record's account and
	# never the request's, because the host map it writes names that account's
	# tree.
	store_root="$work/store"
	mkdir -p "$store_root/groups/parish.example"
	cat > "$store_root/groups/parish.example/group.json" <<JSON
{
  "version": 1,
  "domain": "parish.example",
  "name": "Parish",
  "kind": "community",
  "accounts": ["parish-office"],
  "site_owner": "parish-office"
}
JSON
	# The lane-gating checks below attempt both.example, so it has a record too.
	mkdir -p "$store_root/groups/both.example"
	printf '{\n  "version": 1,\n  "site_owner": "parish-secretary"\n}\n' \
		> "$store_root/groups/both.example/group.json"
	rm -f "$work/calls"
	printf 'parish-secretary\n' > "$pending_dir/parish.example"
	attempt parish.example > "$work/domain.out" 2>&1
	check "an issued own-domain certificate closes its request" \
		"$([ -e "$pending_dir/parish.example" ] && printf yes || printf no)" no
	check "and runs the domain's web lane with the record's owner, then the web apply" \
		"$(cat "$work/calls")" "web parish.example parish-office
apply --web"
	check "and never the owner the request was filed with" \
		"$(grep -c 'parish-secretary' "$work/calls" 2>/dev/null || true)" "0"
	check "an issued own-domain certificate records its attempt in the own-domain log" \
		"$(wc -l < "$own_log" | tr -d ' ')" "1"
	check "and leaves the member log alone" \
		"$(wc -l < "$member_log" | tr -d ' ')" "1"

	# rc 2 is "already current": a renewal spends no refill slot and no
	# authorization failure, so it closes the request without entering the log
	# the burst count reads.
	cat > "$work/bin/acme-current" <<STUB
#!/bin/sh
printf 'certificate\n' > "\$ACME_TEST_SSL/\$1.fullchain.pem"
printf 'key\n' > "\$ACME_TEST_SSL_PRIVATE/\$1.key"
exit 2
STUB
	chmod 0700 "$work/bin/acme-current"
	client="$work/bin/acme-current"
	member_before=$(wc -l < "$member_log" | tr -d ' ')
	: > "$pending_dir/carol.kyriakon.net"
	attempt carol.kyriakon.net > "$work/current.out" 2>&1
	check "an already-current renewal closes its request" \
		"$([ -e "$pending_dir/carol.kyriakon.net" ] && printf yes || printf no)" no
	check "and is not counted as a member attempt" \
		"$(wc -l < "$member_log" | tr -d ' ')" "$member_before"
	client="$work/bin/acme-client"

	# An empty fullchain is an interrupted acme-client write, and a fullchain
	# with no key is the half pair that must be reissued rather than applied and
	# closed. Both are orphans: the client is called and writes the full pair,
	# so a pass that treats either as already issued fails the call count.
	: > "$work/pair-calls"
	cat > "$work/bin/acme-pair" <<STUB
#!/bin/sh
printf 'client %s\n' "\$1" >> '$work/pair-calls'
printf 'certificate\n' > "\$ACME_TEST_SSL/\$1.fullchain.pem"
printf 'key\n' > "\$ACME_TEST_SSL_PRIVATE/\$1.key"
STUB
	chmod 0700 "$work/bin/acme-pair"
	client="$work/bin/acme-pair"
	: > "$pending_dir/empty.kyriakon.net"
	: > "$ssl_dir/empty.kyriakon.net.fullchain.pem"
	: > "$ssl_dir/empty.kyriakon.net.key"
	attempt empty.kyriakon.net > "$work/empty.out" 2>&1
	check "an empty fullchain is not treated as issued" \
		"$(wc -l < "$work/pair-calls" | tr -d ' ')" 1
	check "and the client's pair closes its request" \
		"$([ -e "$pending_dir/empty.kyriakon.net" ] && printf yes || printf no)" no
	check "and the fullchain is non-empty after the order" \
		"$([ -s "$ssl_dir/empty.kyriakon.net.fullchain.pem" ] && printf yes || printf no)" yes
	: > "$pending_dir/keyless.kyriakon.net"
	printf 'certificate\n' > "$ssl_dir/keyless.kyriakon.net.fullchain.pem"
	rm -f "$ssl_private/keyless.kyriakon.net.key"
	attempt keyless.kyriakon.net > "$work/keyless.out" 2>&1
	check "a fullchain with no key is reissued, not applied" \
		"$(wc -l < "$work/pair-calls" | tr -d ' ')" 2
	check "and the client's key closes its request" \
		"$([ -e "$pending_dir/keyless.kyriakon.net" ] && printf yes || printf no)" no
	check "and the missing key is written" \
		"$([ -s "$ssl_private/keyless.kyriakon.net.key" ] && printf yes || printf no)" yes
	client="$work/bin/acme-client"

	# A transient apply failure must not close the request. The first pass issues
	# the certificate and hits a busy --web lock; the next pass has to retry the
	# activation from the certificate on disk, without ordering again or spending
	# a second issuance slot, and only then close the request. The client stub
	# counts its calls and answers 2 like acme-client does for a current
	# certificate, so a pass that orders again fails the second-call check.
	: > "$work/web-busy"
	: > "$work/client-calls"
	cat > "$work/bin/acme-once" <<STUB
#!/bin/sh
printf 'client %s\n' "\$1" >> '$work/client-calls'
if [ -f "\$ACME_TEST_SSL/\$1.fullchain.pem" ]; then
	exit 2
fi
printf 'certificate\n' > "\$ACME_TEST_SSL/\$1.fullchain.pem"
printf 'key\n' > "\$ACME_TEST_SSL_PRIVATE/\$1.key"
STUB
	cat > "$drain_scripts/cron-apply.sh" <<STUB
#!/bin/sh
if [ -e '$work/web-busy' ]; then
	printf 'another --web pass holds %s (pid 1); retry when it has finished\n' '$work/web-busy' >&2
	exit 1
fi
printf 'apply %s\n' "\$1" >> '$work/calls'
STUB
	chmod 0700 "$work/bin/acme-once" "$drain_scripts/cron-apply.sh"
	client="$work/bin/acme-once"
	queue_dir="$work/retry-queue"
	pending_dir="$queue_dir/pending"
	member_log="$queue_dir/attempts.kyriakon.net"
	own_log="$queue_dir/attempts.own-domain"
	ssl_dir="$work/ssl-retry"
	ssl_private="$work/ssl-retry-private"
	ACME_TEST_SSL="$ssl_dir"
	ACME_TEST_SSL_PRIVATE="$ssl_private"
	export ACME_TEST_SSL ACME_TEST_SSL_PRIVATE
	mkdir -p "$pending_dir" "$ssl_dir" "$ssl_private"
	: > "$pending_dir/ok.kyriakon.net"
	code=0
	# self_test_begin replaced the script's lock-release trap with its cleanup,
	# so a failing pass here sets the production trap itself.
	( trap 'release_acme_lock' EXIT; run ) > "$work/retry-first.out" 2>&1 || code=$?
	check "a busy --web lock fails the pass" "$code" "1"
	check "and leaves the request pending for the next pass" \
		"$([ -e "$pending_dir/ok.kyriakon.net" ] && printf yes || printf no)" yes
	check "and the certificate is on disk" \
		"$([ -f "$ssl_dir/ok.kyriakon.net.fullchain.pem" ] && printf yes || printf no)" yes
	check "and the notice carries the busy lock's own words" \
		"$(grep -c 'another --web pass holds' "$work/retry-first.out")" 1
	check "and says the request stays pending" \
		"$(grep -c 'request stays pending' "$work/retry-first.out")" 1
	check "and the pass spent its one issuance slot" \
		"$(wc -l < "$member_log" | tr -d ' ')" 1
	rm -f "$work/web-busy" "$work/calls"
	code=0
	( trap 'release_acme_lock' EXIT; run ) > "$work/retry-second.out" 2>&1 || code=$?
	check "the next pass exits cleanly" "$code" 0
	check "and closes the request" \
		"$([ -e "$pending_dir/ok.kyriakon.net" ] && printf yes || printf no)" no
	check "and applies the vhost and the relayd keypair region" \
		"$(cat "$work/calls")" "web ok
apply --web"
	check "and does not order the certificate again" \
		"$(wc -l < "$work/client-calls" | tr -d ' ')" 1
	check "and spends no second issuance slot" \
		"$(wc -l < "$member_log" | tr -d ' ')" 1
	# A name waiting to be issued goes before an activation retry, so one stuck
	# apply does not hold the requests behind it; the retry is still chosen when
	# nothing else is waiting.
	: > "$pending_dir/ok.kyriakon.net"
	: > "$pending_dir/a.kyriakon.net"
	touch -t "$(date -r $(( $(date +%s) - 600 )) '+%Y%m%d%H%M.%S')" \
		"$pending_dir/ok.kyriakon.net"
	check "a first issue goes before a pending activation retry" \
		"$(next_attempt "10 $pending_dir/ok.kyriakon.net
20 $pending_dir/a.kyriakon.net")" "a.kyriakon.net"
	check "and the retry is chosen when it is the only request" \
		"$(next_attempt "10 $pending_dir/ok.kyriakon.net")" "ok.kyriakon.net"

	# run() gates each lane on its own window. A full member count must not stop
	# an own-domain order, and a recent own-domain attempt must not stop a member
	# name. Both names are pending with the blocked lane's name older, so a gate
	# that stopped the whole pass, or that ignored the lane when choosing, fails
	# here. Each pass runs in a subshell so its lock trap and globals stay put.
	now=$(date +%s)
	run_queue="$work/run-member-closed"
	queue_dir="$run_queue"
	pending_dir="$run_queue/pending"
	member_log="$run_queue/attempts.kyriakon.net"
	own_log="$run_queue/attempts.own-domain"
	ssl_dir="$work/ssl-run-member-closed"
	ssl_private="$work/ssl-run-member-closed-private"
	ACME_TEST_SSL="$ssl_dir"
	ACME_TEST_SSL_PRIVATE="$ssl_private"
	export ACME_TEST_SSL ACME_TEST_SSL_PRIVATE
	mkdir -p "$pending_dir" "$ssl_dir" "$ssl_private"
	i=0
	while [ "$i" -lt 40 ]; do
		printf '%s\n' "$now" >> "$member_log"
		i=$(( i + 1 ))
	done
	: > "$own_log"
	: > "$pending_dir/ok.kyriakon.net"
	touch -t "$(date -r $(( now - 600 )) '+%Y%m%d%H%M.%S')" "$pending_dir/ok.kyriakon.net"
	printf 'parish-secretary\n' > "$pending_dir/both.example"
	touch -t "$(date -r $(( now - 300 )) '+%Y%m%d%H%M.%S')" "$pending_dir/both.example"
	( run ) > "$work/run-member-closed.out" 2>&1
	check "a full member window does not stop an own-domain order" \
		"$([ -f "$ssl_dir/both.example.fullchain.pem" ] && printf yes || printf no)" yes
	check "and the member name behind it is not attempted" \
		"$([ -f "$ssl_dir/ok.kyriakon.net.fullchain.pem" ] && printf yes || printf no)" no
	check "and the attempt is recorded in the own-domain log" \
		"$(wc -l < "$own_log" | tr -d ' ')" "1"

	run_queue="$work/run-own-closed"
	queue_dir="$run_queue"
	pending_dir="$run_queue/pending"
	member_log="$run_queue/attempts.kyriakon.net"
	own_log="$run_queue/attempts.own-domain"
	ssl_dir="$work/ssl-run-own-closed"
	ssl_private="$work/ssl-run-own-closed-private"
	ACME_TEST_SSL="$ssl_dir"
	ACME_TEST_SSL_PRIVATE="$ssl_private"
	export ACME_TEST_SSL ACME_TEST_SSL_PRIVATE
	mkdir -p "$pending_dir" "$ssl_dir" "$ssl_private"
	: > "$member_log"
	printf '%s\n' "$now" > "$own_log"
	printf 'parish-secretary\n' > "$pending_dir/both.example"
	touch -t "$(date -r $(( now - 600 )) '+%Y%m%d%H%M.%S')" "$pending_dir/both.example"
	: > "$pending_dir/ok.kyriakon.net"
	touch -t "$(date -r $(( now - 300 )) '+%Y%m%d%H%M.%S')" "$pending_dir/ok.kyriakon.net"
	( run ) > "$work/run-own-closed.out" 2>&1
	check "a recent own-domain attempt does not stop a member name" \
		"$([ -f "$ssl_dir/ok.kyriakon.net.fullchain.pem" ] && printf yes || printf no)" yes
	check "and the own-domain name behind it is not attempted" \
		"$([ -f "$ssl_dir/both.example.fullchain.pem" ] && printf yes || printf no)" no
	check "and the attempt is recorded in the member log" \
		"$(wc -l < "$member_log" | tr -d ' ')" "1"

	run_queue="$work/run-both-closed"
	queue_dir="$run_queue"
	pending_dir="$run_queue/pending"
	member_log="$run_queue/attempts.kyriakon.net"
	own_log="$run_queue/attempts.own-domain"
	ssl_dir="$work/ssl-run-both-closed"
	ssl_private="$work/ssl-run-both-closed-private"
	ACME_TEST_SSL="$ssl_dir"
	ACME_TEST_SSL_PRIVATE="$ssl_private"
	export ACME_TEST_SSL ACME_TEST_SSL_PRIVATE
	mkdir -p "$pending_dir" "$ssl_dir" "$ssl_private"
	i=0
	while [ "$i" -lt 40 ]; do
		printf '%s\n' "$now" >> "$member_log"
		i=$(( i + 1 ))
	done
	printf '%s\n' "$now" > "$own_log"
	: > "$pending_dir/ok.kyriakon.net"
	touch -t "$(date -r $(( now - 600 )) '+%Y%m%d%H%M.%S')" "$pending_dir/ok.kyriakon.net"
	printf 'parish-secretary\n' > "$pending_dir/both.example"
	touch -t "$(date -r $(( now - 300 )) '+%Y%m%d%H%M.%S')" "$pending_dir/both.example"
	( run ) > "$work/run-both-closed.out" 2>&1
	check "both windows closed attempts no member name" \
		"$([ -f "$ssl_dir/ok.kyriakon.net.fullchain.pem" ] && printf yes || printf no)" no
	check "and no own-domain name" \
		"$([ -f "$ssl_dir/both.example.fullchain.pem" ] && printf yes || printf no)" no

	# An activation retry does not spend a refill slot, so both closed windows must
	# not stop it: the pair is already issued and only the apply is left.
	run_queue="$work/run-retry-closed"
	queue_dir="$run_queue"
	pending_dir="$run_queue/pending"
	member_log="$run_queue/attempts.kyriakon.net"
	own_log="$run_queue/attempts.own-domain"
	ssl_dir="$work/ssl-run-retry-closed"
	ssl_private="$work/ssl-run-retry-closed-private"
	ACME_TEST_SSL="$ssl_dir"
	ACME_TEST_SSL_PRIVATE="$ssl_private"
	export ACME_TEST_SSL ACME_TEST_SSL_PRIVATE
	mkdir -p "$pending_dir" "$ssl_dir" "$ssl_private"
	i=0
	while [ "$i" -lt 40 ]; do
		printf '%s\n' "$now" >> "$member_log"
		i=$(( i + 1 ))
	done
	printf '%s\n' "$now" > "$own_log"
	printf 'certificate\n' > "$ssl_dir/ok.kyriakon.net.fullchain.pem"
	printf 'key\n' > "$ssl_private/ok.kyriakon.net.key"
	: > "$pending_dir/ok.kyriakon.net"
	: > "$work/client-calls"
	rm -f "$work/calls"
	( run ) > "$work/run-retry-closed.out" 2>&1
	check "a retry with an issued pair ignores both closed windows" \
		"$([ -e "$pending_dir/ok.kyriakon.net" ] && printf yes || printf no)" no
	check "and applies the vhost and the keypair region" \
		"$(cat "$work/calls")" "web ok
apply --web"
	check "and orders nothing" \
		"$(wc -l < "$work/client-calls" | tr -d ' ')" 0

	# Back to the apply fixture's store for the remaining checks.
	ssl_dir="$work/ssl"
	ssl_private="$work/ssl-private"
	ACME_TEST_SSL="$ssl_dir"
	ACME_TEST_SSL_PRIVATE="$ssl_private"
	export ACME_TEST_SSL ACME_TEST_SSL_PRIVATE
	member_log="$work/attempts.kyriakon.net"
	own_log="$work/attempts.own-domain"
	pending_dir="$work/apply-pending"
	client="$work/bin/acme-client"

	# An own-domain request whose group record is gone cannot name a document
	# root, so the hook refuses rather than writing a vhost from the request's
	# stale answer.
	code=0
	( apply_member gone.example ) > "$work/norecord.out" 2>&1 || code=$?
	check "an own-domain name with no group record is refused" "$code" 1
	check "and the refusal names the record it could not read" \
		"$(grep -c "no readable group record at $store_root/groups/gone.example/group.json" "$work/norecord.out")" 1

	# A record that cannot be read is refused for the same reason: a guess here
	# writes the host map over whichever account the guess names.
	mkdir -p "$store_root/groups/broken.example"
	printf '{"domain":"broken.example"}\n' > "$store_root/groups/broken.example/group.json"
	code=0
	( apply_member broken.example ) > "$work/brokenrecord.out" 2>&1 || code=$?
	check "a group record with no site owner is refused" "$code" 1
	check "and the refusal names that record" \
		"$(grep -c "no readable group record at $store_root/groups/broken.example/group.json" "$work/brokenrecord.out")" 1

	# The notice a failed apply sends carries the same finding, and names no
	# command against the owner the request was filed with.
	printf 'parish-secretary\n' > "$pending_dir/gone.example"
	code=0
	( attempt gone.example ) > "$work/norecord-notice.out" 2>&1 || code=$?
	check "an apply with no group record fails the attempt" "$code" 1
	check "and the notice names the record it could not read" \
		"$(grep -c "the group record at $store_root/groups/gone.example/group.json is missing or unreadable" "$work/norecord-notice.out")" 1
	check "and names no web-lane command against the request's owner" \
		"$(grep -c 'provision-group-web.sh gone.example parish-secretary' "$work/norecord-notice.out")" 0

	# A web lane that fails stops the hook, and the notice names the command an
	# operator runs to finish the job by hand.
	rm -f "$work/calls"
	printf '#!/bin/sh\necho "the vhost did not write" >&2\nexit 1\n' \
		> "$drain_scripts/provision-member-web.sh"
	chmod 0700 "$drain_scripts/provision-member-web.sh"
	: > "$pending_dir/bob.kyriakon.net"
	code=0
	( attempt bob.kyriakon.net ) > "$work/attempt-failed.out" 2>&1 || code=$?
	check "a failed web lane fails the attempt" "$([ "$code" -ne 0 ] && printf yes || printf no)" yes
	check "and the web apply is not reached" \
		"$([ -e "$work/calls" ] && printf yes || printf no)" no
	check "and the notice names both commands that finish it" \
		"$(grep -c 'provision-member-web.sh bob' "$work/attempt-failed.out")" 1
	check "and the web apply after it" \
		"$(grep -c 'doas ksh scripts/cron-apply.sh --web' "$work/attempt-failed.out")" 1
	check "and carries the lane's own words" \
		"$(grep -c 'the vhost did not write' "$work/attempt-failed.out")" 1

	# A request filed through the parser records the site owner, and a second
	# filing leaves the age alone.
	queue_dir="$work/add-queue"
	pending_dir="$queue_dir/pending"
	add_request parish.example parish-secretary > "$work/add.out"
	check "an own-domain request is queued" "$(grep -c '^queued: parish.example$' "$work/add.out")" 1
	check "and records the owner the order was filed with" \
		"$(cat "$pending_dir/parish.example")" "parish-secretary"
	before=$(stat -f '%i %m' "$pending_dir/parish.example")
	add_request parish.example parish-secretary > "$work/add-again.out"
	check "a second filing says it is already queued" \
		"$(grep -c '^already queued: parish.example' "$work/add-again.out")" 1
	check "and leaves the request alone" "$(stat -f '%i %m' "$pending_dir/parish.example")" "$before"
	code=0
	( add_request other.example ) > "$work/add-noowner.out" 2>&1 || code=$?
	check "an own-domain request with no owner is refused at filing" "$code" 1
	check "and nothing was filed for it" \
		"$([ -e "$pending_dir/other.example" ] && printf yes || printf no)" no

	# A hook whose scripts the deploy never installed fails rather than reporting a
	# vhost it did not write.
	rm -f "$drain_scripts/cron-apply.sh"
	code=0
	( apply_member alice.kyriakon.net ) > "$work/attempt-missing.out" 2>&1 || code=$?
	check "a missing drain script fails the hook" "$code" 1
	check "and the refusal names the deploy that installs it" \
		"$(grep -c 'scripts/deploy-control.sh' "$work/attempt-missing.out")" 1

	# The store root comes from drain.toml's own key; a wrong key name would
	# otherwise keep /var/db/onboard on a box whose store moved.
	printf 'store_root = "/srv/store"\nscripts = "/srv/scripts"\n' > "$work/drain.toml"
	check "the store root is read from drain.toml" \
		"$(store_root_of "$work/drain.toml")" /srv/store
	printf 'scripts = "/srv/scripts"\n' > "$work/nodrain.toml"
	check "and an absent key reads as nothing" \
		"$(store_root_of "$work/nodrain.toml"; printf x)" x
	check "and a missing file reads as nothing" \
		"$(store_root_of "$work/absent.toml"; printf x)" x

	# Recovery (#1151): the backup leaves the ACME pairs out, so a restored box
	# can hold a generated block for a name whose request has already closed.
	# The fixtures are the managed blocks and the restored store, never files
	# dropped into a TLS directory. A disabled site, an already-pending request
	# and a complete pair must all be left alone, and a second run must file
	# nothing.
	reconcile_work="$work/reconcile"
	acme_d="$reconcile_work/acme-client.d"
	ssl_dir="$reconcile_work/ssl"
	ssl_private="$ssl_dir/private"
	store_root="$reconcile_work/store"
	queue_dir="$reconcile_work/queue"
	pending_dir="$queue_dir/pending"
	member_log="$queue_dir/attempts.kyriakon.net"
	own_log="$queue_dir/attempts.own-domain"
	install -d -m 0755 "$acme_d" "$ssl_private" "$queue_dir" "$pending_dir"
	install -d -m 0755 "$store_root/accounts/alice" \
		"$store_root/accounts/parish-secretary" "$store_root/accounts/dave" \
		"$store_root/accounts/bob" "$store_root/accounts/carol" \
		"$store_root/groups/parish.example"

	# These account records are synthetic: an unprivileged self-test has no
	# control store to take a drain-written record from. They pin only the fields
	# the serving predicate reads (state, upload_keys, site_served), so this
	# proves the reconciler reads those fields, not that the drain still writes
	# them; the Rust Account type owns that shape.
	write_account() {
		typeset a_user="$1" a_state="$2" a_tail="${3:-}"
		printf '{\n  "version": 1,\n  "username": "%s",\n  "state": "%s",\n  "upload_keys": [{"fingerprint": "SHA256:fixture", "added_at": "2026-10-01T09:00:00Z"}]%s\n}\n' \
			"$a_user" "$a_state" "$a_tail" \
			> "$store_root/accounts/$a_user/account.json"
	}
	write_conf() {
		printf 'domain %s {\n\tdomain key "%s/%s.key"\n\tdomain full chain certificate "%s/%s.fullchain.pem"\n\tsign with letsencrypt\n}\n' \
			"$1" "$ssl_private" "$1" "$ssl_dir" "$1" > "$acme_d/$1.conf"
	}

	# An active hosting member, and the site owner of an own-domain body.
	write_account alice active
	write_account parish-secretary active
	# A member whose site toggle is off: the block and key stay for a renewal,
	# but nothing here is meant to be published.
	write_account dave active ', "site_served": false'
	# A request that was waiting when the snapshot was taken.
	write_account bob active
	# A pair that came back complete.
	write_account carol active
	printf '{\n  "version": 1,\n  "domain": "parish.example",\n  "name": "Parish",\n  "kind": "community",\n  "accounts": ["parish-secretary"],\n  "site_owner": "parish-secretary"\n}\n' \
		> "$store_root/groups/parish.example/group.json"

	for recover_fixture in alice.kyriakon.net dave.kyriakon.net bob.kyriakon.net \
		carol.kyriakon.net parish.example orphan.kyriakon.net; do
		write_conf "$recover_fixture"
	done
	# The index the include parses first names no domain and must be ignored.
	printf '# generated by scripts/cron-apply.sh --web\n' > "$acme_d/index.conf"
	# Files in the TLS directory are not a reason to queue anything.
	: > "$ssl_dir/unmanaged.example.fullchain.pem"
	: > "$ssl_private/unmanaged.example.key"

	now=$(date +%s)
	: > "$pending_dir/bob.kyriakon.net"
	touch -t "$(date -r $(( now - 900 )) '+%Y%m%d%H%M.%S')" "$pending_dir/bob.kyriakon.net"
	bob_age=$(stat -f '%m' "$pending_dir/bob.kyriakon.net")
	printf 'certificate\n' > "$ssl_dir/carol.kyriakon.net.fullchain.pem"
	printf 'key\n' > "$ssl_private/carol.kyriakon.net.key"

	# A missing jq must not read as "no account is serving": that path exits 0
	# having filed nothing, which is the silent recovery hole again. The empty
	# bin keeps printf (die's own external here) so the message can be written.
	mkdir -p "$work/no-jq-bin"
	ln -s "$(command -v printf)" "$work/no-jq-bin/printf"
	no_jq_path=$PATH
	# shellcheck disable=SC2123 # deliberately search a PATH with no jq
	PATH="$work/no-jq-bin"
	code=0
	( reconcile ) > "$work/no-jq.out" 2>&1 || code=$?
	PATH=$no_jq_path
	check "a missing jq fails the reconcile" "$code" 1
	check "and names the package to install" \
		"$(grep -cF 'jq is not on PATH (pkg_add jq)' "$work/no-jq.out")" 1

	reconcile > "$reconcile_work/first.out" 2>&1
	check "the active member's missing pair is filed" \
		"$([ -f "$pending_dir/alice.kyriakon.net" ] && printf yes || printf no)" yes
	check "the own-domain body's missing pair is filed" \
		"$([ -f "$pending_dir/parish.example" ] && printf yes || printf no)" yes
	check "and records the site owner from the restored group record" \
		"$(cat "$pending_dir/parish.example")" parish-secretary
	check "a disabled site is not filed" \
		"$([ -e "$pending_dir/dave.kyriakon.net" ] && printf yes || printf no)" no
	check "an already-pending name is not refiled" \
		"$(grep -c 'bob.kyriakon.net' "$reconcile_work/first.out" || true)" 0
	check "a complete pair is not filed" \
		"$([ -e "$pending_dir/carol.kyriakon.net" ] && printf yes || printf no)" no
	check "a block with no account record is not filed" \
		"$([ -e "$pending_dir/orphan.kyriakon.net" ] && printf yes || printf no)" no
	check "a TLS file with no block is not filed" \
		"$([ -e "$pending_dir/unmanaged.example" ] && printf yes || printf no)" no
	check "only the two missing eligible names are filed" \
		"$(grep -c '^queued: ' "$reconcile_work/first.out")" 2

	reconcile > "$reconcile_work/second.out" 2>&1
	check "a second reconciliation files nothing" \
		"$(wc -c < "$reconcile_work/second.out" | tr -d ' ')" 0
	check "and leaves the three requests as they were" \
		"$(find "$pending_dir" -type f | wc -l | tr -d ' ')" 3
	check "including the pending request's age" \
		"$(stat -f '%m' "$pending_dir/bob.kyriakon.net")" "$bob_age"

	# Once the ordinary lane has issued, the pair is complete and stays put.
	rm -f "$pending_dir/alice.kyriakon.net"
	printf 'certificate\n' > "$ssl_dir/alice.kyriakon.net.fullchain.pem"
	printf 'key\n' > "$ssl_private/alice.kyriakon.net.key"
	reconcile > "$reconcile_work/issued.out" 2>&1
	check "an issued pair is not filed again" \
		"$(grep -c 'alice.kyriakon.net' "$reconcile_work/issued.out" || true)" 0
	link_cert "$ssl_dir" "$ssl_private" alice.kyriakon.net >/dev/null
	check "and relayd's link names the issued full chain" \
		"$(readlink "$ssl_dir/alice.kyriakon.net.crt")" alice.kyriakon.net.fullchain.pem

	self_test_end
}

mode=""
name=""
owner=""
while [ "$#" -gt 0 ]; do
	case "$1" in
	--add)
		mode=add
		[ "$#" -ge 2 ] || usage
		name="$2"
		shift 2
		# The site owner is optional and follows the name, for an own-domain
		# order. A member name needs none.
		if [ "$#" -gt 0 ] && [ "${1#-}" = "$1" ]; then
			owner="$1"
			shift
		fi
		;;
	--reconcile) mode=reconcile; shift ;;
	--status) mode=status; shift ;;
	--run) mode=run; shift ;;
	--self-test) mode=self-test; shift ;;
	*) usage ;;
	esac
done
[ -n "$mode" ] || usage

if [ "$mode" = self-test ]; then
	self_test
fi

if [ "$mode" = add ] || [ "$mode" = reconcile ] || [ "$mode" = run ]; then
	[ "$(id -u)" -eq 0 ] || die "run --add, --reconcile and --run as root (doas ksh $0)"
fi

case "$mode" in
add) add_request "$name" "$owner" ;;
reconcile) reconcile ;;
status) status ;;
run) run ;;
esac
