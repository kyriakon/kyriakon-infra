#!/bin/ksh
# collect-key-inventory.sh: watch the mail box's delivery key inventory from
# off the box, and keep the comparison point and its history there.
#
# check-keyring-inventory.sh (on the box) writes a private report of the keys
# the delivery keyring actually holds, one account and one fingerprint each.
# This collector is the other half: it fetches that report over a read-only
# path, checks that it is complete and fresh, and compares it with the last
# good point it accepted. It records additions, replacements and removals in a
# history the box cannot write, and alerts on a change or on a report it cannot
# trust. Nothing here changes delivery, the keyring or the account records.
#
# Fetch path
#
# The mail box runs one read-only command for a dedicated SSH key.
# Keep PermitRootLogin off. On the mail box, create a non-wheel account named
# keyinventory with a locked password and /bin/ksh as its shell.
#
#   on the operator host:
#     ssh-keygen -t ed25519 -N '' -f ~/.ssh/kyriakon-inventory
#
#   in the account's root-managed .ssh/authorized_keys:
#     restrict,from="<operator address>",command="/usr/bin/doas -n /bin/cat /var/db/kyriakon/key-inventory.json" ssh-ed25519 AAAA... inventory@operator
#
#   in /etc/doas.conf, after any broader rules:
#     permit nopass keyinventory as root cmd /bin/cat args /var/db/kyriakon/key-inventory.json
#
#   Keep the account home and .ssh root-owned and not group- or world-writable.
#   Check the doas rule with doas -C and pin the mail box's verified host key in
#   the operator's known_hosts before the first run.
#
#   in the operator's environment file:
#     export INVENTORY_HOST='keyinventory@mail.kyriakon.net'
#     export INVENTORY_SSH_ARGS='-i /home/operator/.ssh/kyriakon-inventory'
#
# `restrict` is OpenBSD sshd's shorthand for no pty, no forwarding, no agent, no
# user rc. The forced command ignores whatever the client asks for, so the
# client's request is replaced by the fixed command. The key cannot write the store
# below, and the box holds no credential for the operator host at all. A
# different transport is INVENTORY_FETCH_CMD, a shell command that prints the
# report on stdout; the self-test uses it, and an operator whose box is reached
# another way can too. Both are trusted configuration, not data.
#
# Store
#
# INVENTORY_STORE (default $HOME/.kyriakon-key-inventory, which is
# /home/operator/.kyriakon-key-inventory in the crontab below) belongs to the
# operator account that runs this script: directory 0700, every file 0600,
# root-owned when the operator runs it as root. The mail box has no path or
# credential into it. It holds:
#
#   last-good.json   the last complete report accepted, canonical and sorted:
#                    {"version":1,"complete":true,"observed_at":N,"accounts":[...]}
#   history.jsonl    one line per initial observation or change, newest last,
#                    accounts and fingerprints only
#   last-run         the epoch of the last collect run, for --check-liveness
#   pending/         alerts recorded but not yet handed to the mailer
#   observation.json an observation being committed after an interrupted run
#
# A run that cannot fetch, parse, validate or trust a report alerts and returns
# 1 without touching last-good.json. The first complete report is recorded as a
# baseline, not as a change. A later report is compared with the last good
# point; changes are appended to history and the alert is written to pending/
# before last-good.json advances, so a change is never lost to a failed alert.
# A run interrupted between those writes resumes that observation first.
# Reprocessing the same report is a no-op: identical observations add neither
# history nor alerts, and a pending alert is retried. A report older than the
# last good point is treated as stale rather than compared backwards.
#
# history.jsonl keeps at most HISTORY_KEEP lines (default 200), oldest dropped.
# Records carry account names, fingerprints, observed/recorded epochs and the
# change kinds: no key bodies, User IDs, addresses, payments or request bodies.
#
# Alerts
#
# notify_operator from lib.sh is the default route, so the subject is the same
# `kyriakon: keyring: <event>` shape every scheduled script uses. The notifier
# is deliberately best-effort, so a fallback (no ALERT_EMAIL, or sendmail
# failing) is detected from its stderr and leaves the alert pending for the next
# run. INVENTORY_ALERT_CMD replaces it with a command that receives the body on
# stdin and must exit 0; the self-test uses it to fail and then succeed.
# Healthy runs print nothing.
#
# Liveness
#
# --check-liveness compares last-run with MAX_RUN_AGE (default 129600s) and
# alerts when the scheduled collector has stopped. Run it from a second cron
# line; it never updates the marker, so it cannot hide the collector's absence.
# A normal run updates last-run before fetching, because "the collector ran" is
# distinct from "the report was trustworthy".
#
# Recovery
#
#   Fetch or report failure: last-good.json is unchanged. Check the forced
#   command, the SSH host key, the doas rule, the daily inventory check at
#   04:15, and the report's 0600 mode. Rerun collection by hand.
#
#   Failed alert: the change is in history.jsonl and pending/. Rerun the same
#   report (or wait for the next scheduled run) and the pending alert is
#   retried; the history is not duplicated.
#
#   Missing or damaged last-good.json with history present: the collector exits
#   2 rather than silently re-baselining. The last observation in history.jsonl
#   is enough to restore it:
#     tail -n 1 "$INVENTORY_STORE/history.jsonl" |
#       jq '{version:1,complete:true,observed_at,accounts}' \
#         > "$INVENTORY_STORE/last-good.json"
#     chmod 0600 "$INVENTORY_STORE/last-good.json"
#   To start a fresh baseline deliberately, move the whole store aside and run
#   once; the first verified report records a new baseline.
#
# Env:
#   INVENTORY_STORE        operator store (default $HOME/.kyriakon-key-inventory)
#   INVENTORY_HOST         ssh destination (default keyinventory@mail.kyriakon.net)
#   INVENTORY_SSH          ssh binary (default ssh)
#   INVENTORY_SSH_ARGS     extra trusted ssh arguments (word-split)
#   INVENTORY_FETCH_CMD    command that prints the report, instead of ssh (tests, other transports)
#   INVENTORY_ALERT_CMD    command that receives an alert body on stdin and must exit 0
#   MAX_REPORT_AGE         oldest accepted report, seconds (default 129600)
#   MAX_CLOCK_SKEW         future tolerance for observed_at, seconds (default 600)
#   MAX_RUN_AGE            --check-liveness threshold, seconds (default 129600)
#   HISTORY_KEEP           history lines retained (default 200)
#   ALERT_EMAIL, ALERT_FROM, SENDMAIL   notify_operator/lib.sh, as on the box
#
# Exit: 0 the report was trusted and nothing changed (or the baseline was set);
#       1 a change, an untrusted report, a fetch failure, or an undelivered
#         alert; 2 the collector itself could not run (store, jq, configuration).
#
# Install beside lib.sh and lib/ as the other operator checks do. Operator
# crontab, with /home/operator/.kyriakon-inventory-env holding ALERT_EMAIL and
# the INVENTORY_* values:
#   20 4 * * * . /home/operator/.kyriakon-inventory-env; /home/operator/bin/collect-key-inventory.sh
#   0 9 * * * . /home/operator/.kyriakon-inventory-env; /home/operator/bin/collect-key-inventory.sh --check-liveness
#
# Run the collector once by hand after installing it: that records the baseline
# and the first run marker, so the first liveness check has something to compare.
#
# --self-test builds throwaway fixtures under TMPDIR and needs ksh, jq and
# coreutils only: no network, no root and no mail.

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

store=${INVENTORY_STORE:-${HOME:-/home/operator}/.kyriakon-key-inventory}
ssh_host=${INVENTORY_HOST:-keyinventory@mail.kyriakon.net}
ssh_cmd=${INVENTORY_SSH:-ssh}
ssh_args=${INVENTORY_SSH_ARGS:-}
fetch_cmd=${INVENTORY_FETCH_CMD:-}
alert_cmd=${INVENTORY_ALERT_CMD:-}
max_report_age=${MAX_REPORT_AGE:-129600}
max_clock_skew=${MAX_CLOCK_SKEW:-600}
max_run_age=${MAX_RUN_AGE:-129600}
history_keep=${HISTORY_KEEP:-200}

tmp=$(mktemp -d "${TMPDIR:-/tmp}/key-inventory-collect.XXXXXX") || exit 2
locked=no
trap '[ "$locked" != yes ] || unlock_dir "$store/.lock"; rm -rf "$tmp"' EXIT
trap 'exit 2' HUP INT TERM

usage() {
	cat <<'EOF'
usage: collect-key-inventory.sh [--check-liveness | --self-test]

  (no argument)      fetch, validate and compare the box's key inventory
  --check-liveness   alert when the scheduled collector has stopped running
  --self-test        run the local fixtures (needs jq, writes only under TMPDIR)

The header documents the ssh provisioning, the store, the alerts, the exit
codes and the operator crontab.
EOF
}

fatal() {
	printf 'collect-key-inventory: %s\n' "$1" >&2
	exit 2
}

is_uint() {
	case "${1:-}" in
	'' | *[!0-9]*) return 1 ;;
	esac
	return 0
}

validate_config() {
	command -v jq >/dev/null 2>&1 || fatal "jq is not on PATH (pkg_add jq)"
	is_uint "$max_report_age" && [ "$max_report_age" -gt 0 ] ||
		fatal "MAX_REPORT_AGE is not a positive integer: $max_report_age"
	is_uint "$max_clock_skew" ||
		fatal "MAX_CLOCK_SKEW is not a non-negative integer: $max_clock_skew"
	is_uint "$max_run_age" && [ "$max_run_age" -gt 0 ] ||
		fatal "MAX_RUN_AGE is not a positive integer: $max_run_age"
	is_uint "$history_keep" && [ "$history_keep" -gt 0 ] ||
		fatal "HISTORY_KEEP is not a positive integer: $history_keep"
}

# --- store ------------------------------------------------------------------

ensure_store() {
	typeset file
	[ -L "$store" ] && fatal "the inventory store is a symlink: $store"
	if [ -e "$store" ]; then
		[ -d "$store" ] || fatal "the inventory store is not a directory: $store"
	else
		mkdir -p "$store" || fatal "cannot create the inventory store: $store"
	fi
	chmod 0700 "$store" || fatal "cannot set the inventory store mode: $store"
	[ -L "$store/pending" ] && fatal "the pending alerts path is a symlink: $store/pending"
	if [ -e "$store/pending" ]; then
		[ -d "$store/pending" ] || fatal "the pending alerts path is not a directory"
	else
		mkdir "$store/pending" || fatal "cannot create the pending alerts directory"
	fi
	chmod 0700 "$store/pending" || fatal "cannot set the pending alerts mode"
	for file in last-good.json history.jsonl last-run observation.json; do
		[ -L "$store/$file" ] && fatal "the store file is a symlink: $store/$file"
		[ -e "$store/$file" ] || continue
		[ -f "$store/$file" ] || fatal "the store file is not regular: $store/$file"
		chmod 0600 "$store/$file" || fatal "cannot set the store file mode: $store/$file"
	done
}

# append_history <line>: bounded retention, written whole so a crash cannot
# leave a half record that the next run would read as a change.
append_history() {
	typeset line="$1" source="$tmp/history.new"
	{
		if [ -f "$store/history.jsonl" ]; then
			cat "$store/history.jsonl"
		fi
		printf '%s\n' "$line"
	} | tail -n "$history_keep" >"$source" || return 1
	write_atomic "$store/history.jsonl" "" 0600 "$source"
}

# Resume the history, outbox and comparison writes from one private record.
finish_observation() {
	typeset record="$store/observation.json" last line kind body
	[ -f "$record" ] || return 0
	line=$(cat "$record") || fatal "cannot read the interrupted observation"
	kind=$(jq -er '.kind | select(. == "baseline" or . == "change")' "$record") ||
		fatal "cannot read the interrupted observation's kind"
	last=''
	if [ -f "$store/history.jsonl" ]; then
		last=$(tail -n 1 "$store/history.jsonl") || fatal "cannot read the inventory history"
	fi
	if [ "$last" != "$line" ]; then
		append_history "$line" || fatal "cannot record the observation in history"
	fi
	if [ "$kind" = change ]; then
		body=$(jq -r '
			def row: "  \(.account) \(.fingerprint)";
			(
				["delivery key inventory changed (observed_at \(.observed_at))."]
				+ (if (.added | length) > 0 then ["added:"] + [.added[] | row] else [] end)
				+ (if (.removed | length) > 0 then ["removed:"] + [.removed[] | row] else [] end)
				+ (if (.replaced | length) > 0 then
					["replaced:"] + [.replaced[] | "  \(.account) \(.from) -> \(.to)"]
					else [] end)
			) | join("\n")
		' "$record") || fatal "cannot build the change alert"
		printf '%s\n' "$body" >&2
		queue_alert "delivery keys changed" "$body" \
			"Check whether these changes were expected. If not, compare with the approved accounts and reconcile the keyring." ||
			fatal "cannot record the change alert; the comparison point was not advanced"
	fi
	jq -cS '{version:1, complete:true, observed_at, accounts}' "$record" >"$tmp/advance.json" ||
		fatal "cannot prepare the comparison point"
	write_atomic "$store/last-good.json" "" 0600 "$tmp/advance.json" ||
		fatal "cannot advance the comparison point"
	rm -f "$record" || fatal "cannot remove the completed observation"
}

record_observation() {
	printf '%s\n' "$1" >"$tmp/observe.json" || fatal "cannot prepare the observation"
	write_atomic "$store/observation.json" "" 0600 "$tmp/observe.json" ||
		fatal "cannot stage the observation"
	finish_observation
}

lock_store() {
	lock_dir "$store/.lock" 1 || return 1
	locked=yes
}

# --- alerts -----------------------------------------------------------------

# queue_alert <event> <body> <todo>: the durable half. Called before last-good
# advances; delivery is a separate step so a mail failure cannot lose it.
queue_alert() {
	typeset event="$1" body="$2" todo="$3" id file
	id=$(printf '%s\n%s\n%s\n' "$event" "$body" "$todo" | cksum | awk '{print $1}') ||
		return 1
	file="$store/pending/$id.json"
	[ -L "$file" ] && return 1
	[ -e "$file" ] && return 0
	jq -cS -n --arg event "$event" --arg body "$body" --arg todo "$todo" \
		'{event:$event, body:$body, todo:$todo}' >"$tmp/alert.json" ||
		return 1
	write_atomic "$file" "" 0600 "$tmp/alert.json"
}

# deliver_alert <event> <body> <todo>: 0 when the mailer accepted it. The house
# notifier never fails its caller, so its stderr fallback is the failure signal;
# a configured command reports failure through its exit status.
deliver_alert() {
	typeset event="$1" body="$2" todo="$3" err="$tmp/alert.err" rc=0
	: >"$err"
	if [ -n "$alert_cmd" ]; then
		printf '%s\n' "$body" | sh -c "$alert_cmd" >/dev/null 2>"$err" || rc=1
	else
		notify_operator keyring "$event" "$body" "$todo" 2>"$err" || rc=1
		if [ -s "$err" ]; then
			rc=1
		fi
	fi
	if [ "$rc" -ne 0 ]; then
		printf 'collect-key-inventory: alert delivery failed; kept for retry: %s\n' \
			"$event" >&2
		if [ -s "$err" ]; then
			cat "$err" >&2
		fi
	fi
	return "$rc"
}

# deliver_pending: retry everything recorded but not yet accepted. A delivered
# alert is removed; a failed one stays for the next run, which is what makes a
# mail outage recoverable without losing the change.
deliver_pending() {
	typeset file event body todo failed=0
	for file in "$store"/pending/*.json; do
		[ -e "$file" ] || continue
		if [ -L "$file" ] || [ ! -f "$file" ]; then
			printf 'collect-key-inventory: pending alert is not a regular file: %s\n' \
				"$file" >&2
			failed=1
			continue
		fi
		chmod 0600 "$file" 2>/dev/null || true
		event=$(jq -r '.event // ""' "$file" 2>/dev/null) || event=''
		body=$(jq -r '.body // ""' "$file" 2>/dev/null) || body=''
		todo=$(jq -r '.todo // ""' "$file" 2>/dev/null) || todo=''
		if [ -z "$event" ] || [ -z "$body" ]; then
			printf 'collect-key-inventory: pending alert is unreadable: %s\n' "$file" >&2
			failed=1
			continue
		fi
		if deliver_alert "$event" "$body" "$todo"; then
			rm -f "$file" || failed=1
		else
			failed=1
		fi
	done
	return "$failed"
}

raise_alert() {
	typeset event="$1" body="$2" todo="$3"
	# A finding is also cron output, so a mailer problem cannot hide it. A
	# retry of a pending alert does not pass through here, so this prints once.
	printf 'collect-key-inventory: %s\n%s\n' "$event" "$body" >&2
	if ! queue_alert "$event" "$body" "$todo"; then
		printf 'collect-key-inventory: cannot record the alert: %s\n' "$event" >&2
		return 1
	fi
	deliver_pending || true
	return 0
}

report_problem() {
	typeset event="$1" body="$2"
	raise_alert "$event" "$body" \
		"inspect the box's check-keyring-inventory.sh run and this collector's store; the last good point was kept, so the next run retries"
	exit 1
}

# --- fetch and validation ---------------------------------------------------

fetch_report() {
	typeset err="$tmp/fetch.err"
	: >"$err"
	if [ -n "$fetch_cmd" ]; then
		if sh -c "$fetch_cmd" >"$tmp/report.raw" 2>"$err"; then
			return 0
		fi
		return 1
	fi
	case "$ssh_host" in
	'' | -* | *[!A-Za-z0-9._:@-]*)
		fatal "INVENTORY_HOST is not a plain ssh destination: $ssh_host"
		;;
	esac
	# shellcheck disable=SC2086 # INVENTORY_SSH_ARGS is a word list by contract
	if "$ssh_cmd" -o BatchMode=yes -o ConnectTimeout=15 -o StrictHostKeyChecking=yes \
		-o ServerAliveInterval=15 -o ServerAliveCountMax=2 $ssh_args "$ssh_host" 'read-inventory' \
		>"$tmp/report.raw" 2>"$err"; then
		return 0
	fi
	return 1
}

# validate_report <path>: JSON, version 1, complete, integer observed_at and
# account/fingerprint shapes with no repeated account. Sets observed_at.
validate_report() {
	typeset report="$1" verdict shape
	verdict=$(jq -rs '
		if length != 1 then "bad:the input must contain one report only"
		else .[0] |
		if type != "object" then "bad:the report is not a JSON object"
		elif (.version | type) != "number" or .version != 1 then
			"bad:version is not 1"
		elif (.complete | type) != "boolean" then
			"bad:complete is not a boolean"
		elif .complete != true then
			"incomplete:the box reported an incomplete inventory"
		elif (.observed_at | type) != "number" or
			(.observed_at | floor) != .observed_at or .observed_at < 0 then
			"bad:observed_at is not a non-negative whole number"
		elif (.accounts | type) != "array" then
			"bad:accounts is not an array"
		else "ok:" end end
	' "$report" 2>/dev/null) ||
		report_problem "inventory report malformed" \
			"The report does not parse as JSON. The last good point was kept."
	case "$verdict" in
	ok:*) ;;
	incomplete:*)
		report_problem "inventory report incomplete" \
			"The box reported complete=false, so no rows were compared. The last good point was kept."
		;;
	bad:*)
		report_problem "inventory report malformed" \
			"The report did not validate: ${verdict#*:}. The last good point was kept."
		;;
	*)
		report_problem "inventory report malformed" \
			"The report did not produce a verdict. The last good point was kept."
		;;
	esac

	shape=$(jq -r '
		.accounts |
		if any(.[]; type != "object") then
			"bad:an account row is not an object"
		elif any(.[]; (.account | type) != "string") then
			"bad:an account name is not a string"
		elif any(.[];
			(.account | test("\\A[a-z0-9]([a-z0-9-]{0,29}[a-z0-9])?\\z") | not)) then
			"bad:an account name has an unexpected shape"
		elif any(.[]; (.fingerprint | type) != "string") then
			"bad:a fingerprint is not a string"
		elif any(.[];
			((.fingerprint | test("^[0-9A-Fa-f]{40}$|^[0-9A-Fa-f]{64}$")) | not)
			or (((.fingerprint | length) != 40) and ((.fingerprint | length) != 64))) then
			"bad:a fingerprint is not 40 or 64 hexadecimal characters"
		elif ([.[].account] | length) != ([.[].account] | unique | length) then
			"bad:the report repeats an account"
		else "ok:" end
	' "$report" 2>/dev/null) ||
		report_problem "inventory report malformed" \
			"The account rows could not be read. The last good point was kept."
	case "$shape" in
	ok:*) ;;
	bad:*)
		report_problem "inventory report malformed" \
			"The report did not validate: ${shape#*:}. The last good point was kept."
		;;
	*)
		report_problem "inventory report malformed" \
			"The account rows did not produce a verdict. The last good point was kept."
		;;
	esac

	observed_at=$(jq -r '.observed_at' "$report") || fatal "cannot read observed_at"
	is_uint "$observed_at" ||
		report_problem "inventory report malformed" "The observation time is not usable."
}

# check_freshness <report>: plausible relative to now, and not older than the
# configured age. A future timestamp is malformed; an old one is stale.
check_freshness() {
	typeset report="$1" freshness
	freshness=$(jq -r --argjson max_age "$max_report_age" --argjson skew "$max_clock_skew" '
		now as $now | .observed_at as $at |
		if $at < 0 then "bad:observed_at is before the epoch"
		elif $at > ($now + $skew) then "bad:observed_at is in the future"
		elif $at < ($now - $max_age) then
			"stale:observed_at \($at) is older than the \($max_age)-second limit"
		else "ok:" end
	' "$report" 2>/dev/null) ||
		report_problem "inventory report malformed" \
			"The report freshness could not be read. The last good point was kept."
	case "$freshness" in
	ok:*) ;;
	stale:*)
		report_problem "inventory report stale" \
			"The report's ${freshness#*:}. The last good point was kept; the box's own inventory check is the thing to look at."
		;;
	bad:*)
		report_problem "inventory report malformed" \
			"The report was rejected: ${freshness#*:}. The last good point was kept."
		;;
	*)
		report_problem "inventory report malformed" \
			"The report freshness did not produce a verdict. The last good point was kept."
		;;
	esac
}

# --- modes ------------------------------------------------------------------

collect() {
	typeset report="$tmp/report.raw" new="$tmp/new.json" line change body
	typeset last_at=-1 detail

	validate_config
	ensure_store
	lock_store || fatal "another collection or alert delivery holds the store lock"
	finish_observation
	printf '%s\n' "$(date +%s)" >"$tmp/last-run" ||
		fatal "cannot record the run marker"
	write_atomic "$store/last-run" "" 0600 "$tmp/last-run" ||
		fatal "cannot install the run marker"

	if ! fetch_report; then
		detail=''
		if [ -s "$tmp/fetch.err" ]; then
			detail=$(sed -n '1,3p' "$tmp/fetch.err")
		fi
		body="The read-only fetch of the box's key inventory failed."
		if [ -n "$detail" ]; then
			body="$body

$detail"
		fi
		report_problem "inventory fetch failed" "$body"
	fi
	if [ ! -s "$report" ]; then
		report_problem "inventory fetch failed" \
			"The fetch returned an empty report. The last good point was kept."
	fi

	validate_report "$report"
	check_freshness "$report"

	# The comparison point must move forward only. A replay of an older report
	# is stale, not a difference to compare backwards.
	if [ -f "$store/last-good.json" ]; then
		last_at=$(jq -r '.observed_at' "$store/last-good.json" 2>/dev/null) ||
			fatal "the last good point is unreadable; see the recovery section in the header"
		is_uint "$last_at" ||
			fatal "the last good point has no usable observed_at; see the recovery section in the header"
		if [ "$observed_at" -lt "$last_at" ]; then
			report_problem "inventory report stale" \
				"The report observed_at $observed_at is older than the last good point $last_at. A replayed report does not displace it."
		fi
	fi

	# Canonical form: only the fields the comparison uses, sorted by account, so
	# a reordered or reformatted report is the same observation.
	jq -cS '{
		version: 1,
		complete: true,
		observed_at: .observed_at,
		accounts: (.accounts
			| map({account: .account, fingerprint: (.fingerprint | ascii_upcase)})
			| sort_by(.account))
	}' "$report" >"$new" || fatal "cannot canonicalise the report"
	chmod 0600 "$new" 2>/dev/null || true

	if [ -f "$store/last-good.json" ] && cmp -s "$store/last-good.json" "$new"; then
		# Identical observation: the same report reprocessed. Retry anything a
		# previous run could not deliver, but add no history and no alert.
		if ! deliver_pending; then
			exit 1
		fi
		exit 0
	fi
	if [ "$observed_at" -eq "$last_at" ]; then
		report_problem "inventory report malformed" \
			"Two different inventories have the same observation time. The last good point was kept."
	fi

	if [ ! -f "$store/last-good.json" ]; then
		[ -s "$store/history.jsonl" ] &&
			fatal "history exists but last-good.json does not; see the recovery section in the header"
		line=$(jq -cS -n --argjson recorded_at "$(date +%s)" \
			--slurpfile new "$new" '
			{recorded_at: $recorded_at, kind: "baseline",
			 observed_at: $new[0].observed_at, accounts: $new[0].accounts,
			 added: [], removed: [], replaced: []}
		') || fatal "cannot build the baseline history record"
		record_observation "$line"
		if ! deliver_pending; then
			exit 1
		fi
		exit 0
	fi

	change="$tmp/change.json"
	jq -cS -n --slurpfile old "$store/last-good.json" --slurpfile new "$new" '
		($old[0].accounts) as $o | ($new[0].accounts) as $n |
		INDEX($o[]; .account) as $old_by_name |
		INDEX($n[]; .account) as $new_by_name |
		{
			added: [$n[] | select($old_by_name[.account] == null)],
			removed: [$o[] | select($new_by_name[.account] == null)],
			replaced: [
				$n[] | . as $row | $old_by_name[.account] |
				select(. != null and .fingerprint != $row.fingerprint) |
				{account: .account, from: .fingerprint, to: $row.fingerprint}
			]
		}
	' >"$change" || fatal "cannot compare the report with the last good point"

	if jq -e '.added == [] and .removed == [] and .replaced == []' \
		"$change" >/dev/null; then
		# A newer observation with the same accounts. Move the comparison point
		# so freshness keeps moving, but this is not a change to report.
		write_atomic "$store/last-good.json" "" 0600 "$new" ||
			fatal "cannot advance the comparison point"
		if ! deliver_pending; then
			exit 1
		fi
		exit 0
	fi

	line=$(jq -cS -n --argjson recorded_at "$(date +%s)" \
		--slurpfile new "$new" --slurpfile change "$change" '
		{recorded_at: $recorded_at, kind: "change",
		 observed_at: $new[0].observed_at, accounts: $new[0].accounts}
		+ {added: $change[0].added, removed: $change[0].removed,
		   replaced: $change[0].replaced}
	') || fatal "cannot build the change history record"
	record_observation "$line"
	deliver_pending || true
	exit 1
}

report_missing_run() {
	typeset event='inventory run missing'
	typeset todo='Check the operator crontab and its environment file, then run the collector by hand.'
	if lock_store; then
		raise_alert "$event" "$1" "$todo"
	else
		printf 'collect-key-inventory: %s\n%s\n' "$event" "$1" >&2
		deliver_alert "$event" "$1" "$todo" || true
	fi
	exit 1
}

check_liveness() {
	typeset last now age
	validate_config
	ensure_store
	if [ ! -f "$store/last-run" ]; then
		report_missing_run "No run marker exists at $store/last-run. The scheduled collector has never run, or its store was moved. The last good point is unchanged."
	fi
	last=$(cat "$store/last-run") || fatal "cannot read the run marker"
	is_uint "$last" || fatal "the run marker is not an epoch: $store/last-run"
	now=$(date +%s)
	age=$((now - last))
	if [ "$age" -gt "$max_run_age" ]; then
		report_missing_run "The scheduled collector has not run since $last, over the ${max_run_age}s limit. The last good point is unchanged."
	fi
	# An active collection owns the outbox. It can finish it without this run.
	lock_store || return 0
	finish_observation
	if ! deliver_pending; then
		exit 1
	fi
	exit 0
}

# --- self-test --------------------------------------------------------------
#
# Throwaway stores and reports under TMPDIR. The fetch is a cat of a fixture
# and the alert is a stub, so no network, root or mail is involved. jq builds
# and checks the fixtures; coreutils does the rest.

self_test() {
	typeset work case_dir case_alert_cmd case_fetch_cmd case_max_age case_keep
	typeset case_max_run_age fpr_a fpr_b fpr_c fpr_d now later alert_count rc
	typeset last_good_before history_before file fpr_choice pending_file

	command -v jq >/dev/null 2>&1 || {
		printf 'self-test: jq is not on PATH (pkg_add jq)\n' >&2
		exit 1
	}
	work="$tmp/self-test"
	mkdir -p "$work"
	export KYRIAKON_ENV=/dev/null
	export ALERT_EMAIL='' ALERT_FROM=''
	unset INVENTORY_STORE INVENTORY_FETCH_CMD INVENTORY_ALERT_CMD
	unset INVENTORY_HOST INVENTORY_SSH INVENTORY_SSH_ARGS
	unset MAX_REPORT_AGE MAX_CLOCK_SKEW MAX_RUN_AGE HISTORY_KEEP

	fpr_a=$(printf '%40s' '' | tr ' ' A)
	fpr_b=$(printf '%40s' '' | tr ' ' B)
	fpr_c=$(printf '%40s' '' | tr ' ' C)
	fpr_d=$(printf '%40s' '' | tr ' ' D)

	fail() {
		printf 'self-test: %s\n' "$1" >&2
		if [ -n "${case_dir:-}" ] && [ -f "$case_dir/out" ]; then
			cat "$case_dir/out" >&2
		fi
		exit 1
	}

	mode_of() {
		stat -c '%a' "$1" 2>/dev/null || stat -f '%Lp' "$1"
	}

	write_report() {
		typeset file="$1" at="$2" complete="$3" version="$4"
		shift 4
		if [ "$complete" = true ]; then
			printf '%s\n' "$@" |
				jq -Rn --argjson at "$at" --argjson version "$version" '
					{version: $version, complete: true, observed_at: $at,
					 accounts: [inputs
						| select(length > 0)
						| split(":")
						| {account: .[0], fingerprint: .[1]}]}
				' >"$file"
		else
			printf '{"version":%s,"complete":false,"observed_at":%s}\n' \
				"$version" "$at" >"$file"
		fi
	}

	new_case() {
		case_dir="$work/$1"
		mkdir -p "$case_dir"
		: >"$case_dir/alerts"
		case_alert_cmd="printf 'ALERT\\n' >> '$case_dir/alerts'; cat >> '$case_dir/alerts'"
		case_fetch_cmd="cat '$case_dir/report.json'"
		case_max_age=129600
		case_keep=200
		case_max_run_age=129600
	}

	# run_collect <wanted exit> <label> [mode]
	run_collect() {
		typeset want="$1" label="$2" mode="${3:-}"
		set +e
		# shellcheck disable=SC2086 # mode is empty or one flag; empty must vanish
		env INVENTORY_STORE="$case_dir/store" \
			INVENTORY_FETCH_CMD="$case_fetch_cmd" \
			INVENTORY_ALERT_CMD="$case_alert_cmd" \
			MAX_REPORT_AGE="$case_max_age" \
			MAX_CLOCK_SKEW=600 \
			MAX_RUN_AGE="$case_max_run_age" \
			HISTORY_KEEP="$case_keep" \
			KYRIAKON_ENV=/dev/null ALERT_EMAIL='' \
			ksh "$0" $mode >"$case_dir/out" 2>&1
		rc=$?
		set -e
		if [ "$rc" != "$want" ]; then
			printf 'self-test: %s exited %s, wanted %s\n' "$label" "$rc" "$want" >&2
			cat "$case_dir/out" >&2
			for file in report.json store/last-good.json store/history.jsonl; do
				if [ -f "$case_dir/$file" ]; then
					printf '%s:\n' "$file" >&2
					cat "$case_dir/$file" >&2
				fi
			done
			exit 1
		fi
		return 0
	}

	# --- baseline, permission and sorting assertions ---
	new_case baseline
	# A store left loose by a hand edit or an old install is tightened on the
	# next run rather than trusted as it is.
	mkdir -p "$case_dir/store"
	chmod 0755 "$case_dir/store"
	printf '0\n' >"$case_dir/store/last-run"
	chmod 0644 "$case_dir/store/last-run"
	now=$(date +%s)
	write_report "$case_dir/report.json" "$now" true 1 "zoe:$fpr_c" "alice:$fpr_a"
	run_collect 0 'baseline'
	[ -f "$case_dir/store/last-good.json" ] ||
		fail 'the baseline did not write last-good.json'
	[ "$(mode_of "$case_dir/store")" = 700 ] ||
		fail 'the store is not mode 0700'
	[ "$(mode_of "$case_dir/store/pending")" = 700 ] ||
		fail 'the pending directory is not mode 0700'
	for file in last-good.json history.jsonl last-run; do
		[ -f "$case_dir/store/$file" ] || fail "the run did not write $file"
		[ ! -L "$case_dir/store/$file" ] || fail "$file is a symlink"
		[ "$(mode_of "$case_dir/store/$file")" = 600 ] ||
			fail "$file is not mode 0600"
	done
	jq -e --arg a "$fpr_a" --arg c "$fpr_c" '
		.complete == true and .accounts ==
		[{account:"alice",fingerprint:$a},{account:"zoe",fingerprint:$c}]
	' "$case_dir/store/last-good.json" >/dev/null ||
		fail 'the baseline is not canonical and sorted'
	[ "$(wc -l <"$case_dir/store/history.jsonl")" -eq 1 ] ||
		fail 'the baseline is not one explicit history record'
	jq -e '.kind == "baseline" and (.accounts | length) == 2 and
		.added == [] and .removed == [] and .replaced == []
	' "$case_dir/store/history.jsonl" >/dev/null ||
		fail 'the baseline record is wrong'
	[ ! -s "$case_dir/alerts" ] ||
		fail 'a baseline produced a change alert'

	# --- addition ---
	later=$((now + 1))
	write_report "$case_dir/report.json" "$later" true 1 \
		"zoe:$fpr_c" "alice:$fpr_a" "bob:$fpr_b"
	run_collect 1 'addition'
	jq -e '.kind == "change" and (.added | length) == 1 and
		.added[0].account == "bob" and .added[0].fingerprint != "" and
		.removed == [] and .replaced == []
	' "$case_dir/store/history.jsonl" >/dev/null ||
		fail 'the addition was not recorded'
	[ "$(grep -c '^ALERT$' "$case_dir/alerts")" -eq 1 ] ||
		fail 'the addition did not produce exactly one alert'
	grep -q 'bob' "$case_dir/alerts" ||
		fail 'the addition alert does not name the account'

	# --- duplicate reprocess ---
	last_good_before=$(cksum "$case_dir/store/last-good.json")
	history_before=$(cksum "$case_dir/store/history.jsonl")
	alert_count=$(grep -c '^ALERT$' "$case_dir/alerts")
	run_collect 0 'duplicate reprocess'
	[ "$(cksum "$case_dir/store/last-good.json")" = "$last_good_before" ] ||
		fail 'a duplicate observation moved the comparison point'
	[ "$(cksum "$case_dir/store/history.jsonl")" = "$history_before" ] ||
		fail 'a duplicate observation duplicated history'
	[ "$(grep -c '^ALERT$' "$case_dir/alerts")" -eq "$alert_count" ] ||
		fail 'a duplicate observation duplicated the alert'

	# --- replacement ---
	later=$((now + 2))
	write_report "$case_dir/report.json" "$later" true 1 \
		"zoe:$fpr_c" "alice:$fpr_a" "bob:$fpr_d"
	run_collect 1 'replacement'
	jq -e --arg b "$fpr_b" --arg d "$fpr_d" '
		.kind == "change" and (.replaced | length) == 1 and
		.replaced[0].account == "bob" and
		.replaced[0].from == $b and .replaced[0].to == $d and
		.added == [] and .removed == []
	' "$case_dir/store/history.jsonl" >/dev/null ||
		fail 'the replacement was not recorded'
	grep -q 'replaced:' "$case_dir/alerts" ||
		fail 'the replacement alert does not say replaced'

	# --- removal ---
	later=$((now + 3))
	write_report "$case_dir/report.json" "$later" true 1 "alice:$fpr_a"
	run_collect 1 'removal'
	jq -e '.kind == "change" and (.removed | length) == 2 and
		.added == [] and .replaced == []
	' "$case_dir/store/history.jsonl" >/dev/null ||
		fail 'the removal was not recorded'

	# --- stale report: kept out of last-good, history and comparison ---
	last_good_before=$(cksum "$case_dir/store/last-good.json")
	history_before=$(cksum "$case_dir/store/history.jsonl")
	case_max_age=3600
	write_report "$case_dir/report.json" "$((now - 7200))" true 1 "alice:$fpr_a"
	run_collect 1 'stale report'
	grep -q 'stale' "$case_dir/out" ||
		fail 'the stale report did not say stale'
	[ "$(cksum "$case_dir/store/last-good.json")" = "$last_good_before" ] ||
		fail 'the stale report displaced the last good point'
	[ "$(cksum "$case_dir/store/history.jsonl")" = "$history_before" ] ||
		fail 'the stale report changed history'
	case_max_age=129600

	# --- incomplete report ---
	last_good_before=$(cksum "$case_dir/store/last-good.json")
	history_before=$(cksum "$case_dir/store/history.jsonl")
	write_report "$case_dir/report.json" "$(date +%s)" false 1
	run_collect 1 'incomplete report'
	grep -q 'incomplete' "$case_dir/out" ||
		fail 'the incomplete report did not say incomplete'
	[ "$(cksum "$case_dir/store/last-good.json")" = "$last_good_before" ] ||
		fail 'the incomplete report displaced the last good point'
	[ "$(cksum "$case_dir/store/history.jsonl")" = "$history_before" ] ||
		fail 'the incomplete report changed history'

	# --- invalid JSON ---
	printf '{\n' >"$case_dir/report.json"
	run_collect 1 'invalid JSON'
	grep -q 'parse as JSON' "$case_dir/out" ||
		fail 'the invalid JSON was not named'
	[ "$(cksum "$case_dir/store/last-good.json")" = "$last_good_before" ] ||
		fail 'invalid JSON displaced the last good point'

	# --- malformed reports: version, repeated account, bad fingerprint ---
	write_report "$case_dir/report.json" "$(date +%s)" true 2 "alice:$fpr_a"
	run_collect 1 'wrong version'
	grep -q 'version is not 1' "$case_dir/out" ||
		fail 'the wrong version was not named'
	write_report "$case_dir/report.json" "$(date +%s)" true 1 \
		"alice:$fpr_a" "alice:$fpr_b"
	run_collect 1 'repeated account'
	grep -q 'repeats an account' "$case_dir/out" ||
		fail 'the repeated account was not named'
	write_report "$case_dir/report.json" "$(date +%s)" true 1 "alice:nothex"
	run_collect 1 'bad fingerprint'
	grep -q 'fingerprint' "$case_dir/out" ||
		fail 'the bad fingerprint was not named'
	[ "$(cksum "$case_dir/store/last-good.json")" = "$last_good_before" ] ||
		fail 'a malformed report displaced the last good point'
	write_report "$case_dir/report.json" "$later" true 1 "alice:$fpr_b"
	run_collect 1 'different report at the same observation time'
	grep -q 'same observation time' "$case_dir/out" || fail 'same-time conflict was not named'
	write_report "$case_dir/report.json" "$((later + 1))" true 1 "alice:$fpr_b"
	printf '%s\n' '{}' >>"$case_dir/report.json"
	run_collect 1 'multiple JSON reports'
	[ "$(cksum "$case_dir/store/last-good.json")" = "$last_good_before" ] ||
		fail 'ambiguous observations displaced the last good point'

	# --- fetch failure ---
	last_good_before=$(cksum "$case_dir/store/last-good.json")
	history_before=$(cksum "$case_dir/store/history.jsonl")
	case_fetch_cmd='exit 7'
	run_collect 1 'fetch failure'
	grep -q 'fetch failed' "$case_dir/out" ||
		fail 'the fetch failure was not named'
	[ "$(cksum "$case_dir/store/last-good.json")" = "$last_good_before" ] ||
		fail 'a fetch failure displaced the last good point'
	[ "$(cksum "$case_dir/store/history.jsonl")" = "$history_before" ] ||
		fail 'a fetch failure changed history'

	# --- failed alert, then retry without duplicating history ---
	new_case retry
	now=$(date +%s)
	write_report "$case_dir/report.json" "$now" true 1 "alice:$fpr_a"
	run_collect 0 'retry baseline'
	case_alert_cmd='false'
	later=$((now + 1))
	write_report "$case_dir/report.json" "$later" true 1 "alice:$fpr_a" "bob:$fpr_b"
	run_collect 1 'change with a failed alert'
	[ "$(find "$case_dir/store/pending" -name "*.json" | wc -l)" -eq 1 ] ||
		fail 'the failed alert was not left pending'
	pending_file=$(find "$case_dir/store/pending" -name '*.json' | head -n 1)
	[ "$(mode_of "$pending_file")" = 600 ] ||
		fail 'the pending alert is not mode 0600'
	jq -e '.kind == "change" and (.added | length) == 1' \
		"$case_dir/store/history.jsonl" >/dev/null ||
		fail 'the change was lost when its alert failed'
	jq -e --arg b "$fpr_b" '.accounts | map(select(.account == "bob")) | length == 1' \
		"$case_dir/store/last-good.json" >/dev/null ||
		fail 'the comparison point did not advance after a failed alert'
	case_alert_cmd="printf 'ALERT\\n' >> '$case_dir/alerts'; cat >> '$case_dir/alerts'"
	run_collect 0 'retry the same report'
	[ "$(find "$case_dir/store/pending" -name "*.json" | wc -l)" -eq 0 ] ||
		fail 'the pending alert was not delivered on retry'
	grep -q 'bob' "$case_dir/alerts" ||
		fail 'the retried alert does not name the change'
	[ "$(wc -l <"$case_dir/store/history.jsonl")" -eq 2 ] ||
		fail 'the retry duplicated history'
	# Recreate the files a killed collector leaves after history, before outbox
	# or last-good. The following report is newer and does not repeat the addition.
	tail -n 1 "$case_dir/store/history.jsonl" >"$case_dir/store/observation.json"
	head -n 1 "$case_dir/store/history.jsonl" |
		jq -cS '{version:1, complete:true, observed_at, accounts}' >"$case_dir/store/last-good.json"
	: >"$case_dir/alerts"
	write_report "$case_dir/report.json" "$((later + 1))" true 1 "alice:$fpr_a"
	run_collect 1 'resume interrupted observation before a newer report'
	if ! grep -q 'added:' "$case_dir/alerts" || ! grep -q 'removed:' "$case_dir/alerts"; then
		fail 'the interrupted addition or following removal did not alert'
	fi
	jq -se '[.[].kind] == ["baseline","change","change"] and .[2].removed[0].account == "bob"' \
		"$case_dir/store/history.jsonl" >/dev/null ||
		fail 'the interrupted observation was duplicated or the removal was missed'

	# --- retention ---
	new_case retention
	case_keep=3
	now=$(date +%s)
	write_report "$case_dir/report.json" "$now" true 1 "alice:$fpr_a"
	run_collect 0 'retention baseline'
	later=$now
	while [ "$later" -lt $((now + 4)) ]; do
		later=$((later + 1))
		case $(((later - now) % 4)) in
		1 | 0) fpr_choice=$fpr_b ;;
		2) fpr_choice=$fpr_c ;;
		3) fpr_choice=$fpr_d ;;
		esac
		write_report "$case_dir/report.json" "$later" true 1 "alice:$fpr_choice"
		run_collect 1 "retention change $((later - now))"
	done
	[ "$(wc -l <"$case_dir/store/history.jsonl")" -eq 3 ] ||
		fail 'history retention is not the configured line count'
	jq -s -e 'length == 3 and .[0].kind == "change" and .[2].kind == "change"' \
		"$case_dir/store/history.jsonl" >/dev/null ||
		fail 'retention did not drop the oldest records'

	# --- liveness ---
	new_case liveness
	now=$(date +%s)
	write_report "$case_dir/report.json" "$now" true 1 "alice:$fpr_a"
	run_collect 0 'liveness baseline'
	last_good_before=$(cksum "$case_dir/store/last-run")
	run_collect 0 'fresh liveness' --check-liveness
	[ "$(cksum "$case_dir/store/last-run")" = "$last_good_before" ] ||
		fail '--check-liveness moved the run marker'
	new_case liveness-missing
	run_collect 1 'missing run marker' --check-liveness
	grep -q 'No run marker' "$case_dir/out" ||
		fail 'the missing run marker was not named'
	new_case liveness-old
	mkdir -p "$case_dir/store"
	printf '%s\n' "$((now - 7200))" >"$case_dir/store/last-run"
	chmod 0600 "$case_dir/store/last-run"
	case_max_run_age=3600
	run_collect 1 'old run marker' --check-liveness
	grep -q 'has not run since' "$case_dir/out" ||
		fail 'the old run marker was not named'

	# --- privacy: extra report fields never reach history or alerts ---
	new_case private
	now=$(date +%s)
	cat >"$case_dir/report.json" <<EOF
{"version":1,"complete":true,"observed_at":$now,
 "accounts":[{"account":"alice","fingerprint":"$fpr_a",
              "user_id":"Alice Example <alice@example.invalid>",
              "address":"alice@example.invalid","payment":"secret"}],
 "request_body":"should not be stored"}
EOF
	run_collect 0 'private baseline'
	! grep -q 'Alice Example\|alice@example.invalid\|secret\|request_body' \
		"$case_dir/store/last-good.json" "$case_dir/store/history.jsonl" ||
		fail 'a report field outside the contract reached the store'

	printf 'collect-key-inventory: self-test passed\n'
}

if [ "$#" -gt 1 ]; then
	usage >&2
	exit 2
fi

case "${1:-}" in
'') collect ;;
--check-liveness) check_liveness ;;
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
