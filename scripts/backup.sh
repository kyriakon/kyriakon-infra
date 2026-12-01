#!/bin/ksh
# backup.sh — nightly encrypted restic backup to the Hetzner storage box.
#
# restic reads its config from the environment (it natively honours
# RESTIC_REPOSITORY and RESTIC_PASSWORD_FILE), so nothing is hardcoded here.
# Required env (set from root's crontab or a mode-0600 wrapper — see bottom):
#   RESTIC_REPOSITORY       sftp://uXXXXX@uXXXXX.your-storagebox.de:23/kyriakon-backup
#                           Storage Box SSH is on port 23, not 22 — the
#                           sftp://…:23/… URL form is required; the scp-style
#                           sftp:user@host:path form has no port and dials 22.
#   RESTIC_PASSWORD_FILE    path to the repo password file, mode 0600, root-only.
#                           The password IS the key — restic has no keyfile, so
#                           keep an offline copy (proposal §5.5), never the only
#                           copy on the box.
#
# Usage:
#   backup.sh                        take tonight's snapshot, then prune
#   backup.sh --retention-inventory  print existing groups and planned removals;
#                                    changes nothing (read-only, run as root)
#   backup.sh --self-test            exercise the retention scope on a throwaway
#                                    local repository
#
# Payload is /home plus every piece of state a rebuild from git cannot recreate.
# /home carries Maildir (/home/<u>/Maildir), git repos (/home/<u>/repos) and web
# roots (/home/<u>/www, /home/<u>/gemini) under each user's home (proposal
# §5.3, §6.9), so one tree covers every user-data path. The research note's
# /var/www /var/gemini /var/git predates §6.9's per-user-under-/home layout, so
# /home is the authoritative, current path. The rest is the list BACKUP_PATHS in
# lib.sh, which restore-test.sh reads too, and each is there for the reason git
# does not hold it:
#
#   /etc/mail             the DKIM signing key and smtpd's queue key. Without them
#                         a rebuild comes back unable to sign mail or read an
#                         existing queue. The whole directory is taken rather than
#                         those two files by name, so a rotation cannot silently
#                         escape the backup.
#   /var/db/onboard       the control store: every member's account.json
#                         (paid_until, payment token, subscription, outside
#                         address, pinned certificates), every group's group.json,
#                         the payment ledger (kept for tax accounting), tokens/,
#                         journal.jsonl, holds/ and applications/.
#   /etc/kyriakon         the box keyring /etc/kyriakon/keys, including keys
#                         rotated on the box and not yet merged to git, and the
#                         drain's root-only secrets under /etc/kyriakon/onboard.
#   /etc/master.passwd    every account add-user.sh created: its uid and gid, the
#   /etc/passwd           bcrypt mail password hash set by set-mail-password.sh,
#   /etc/group            and its member or lapsed login class. Without them a
#                         restored /home sits under unmapped numeric uids and no
#                         member can authenticate to IMAP, SMTP, SFTP or git.
#                         passwd and group are taken with master.passwd because
#                         pwd_mkdb derives them from it: half a database is a box
#                         whose login names and whose login classes disagree.
#   /etc/httpd.d          the generated per-member and per-group vhosts and the
#   /etc/gmid.d           index each hand-written config includes, which the
#   /etc/acme-client.d    drain rewrites as members and domains change. git holds
#                         the empty index only, so the generated files are data.
#   /etc/onboard/static-hosts
#                         one root-owned map per own-domain site, naming the site
#                         owner's member tree the responder serves under the
#                         body's domain. The directory is created by the control
#                         deploy; the rows are written by the group lanes on the
#                         box and exist nowhere in git. A rebuild without them
#                         answers 404 for every own-domain site, and a removed
#                         site's row is gone from the snapshot because removal
#                         deletes it.
#   /var/db/kyriakon-acme-queue
#                         the certificate request queue: which names were waiting,
#                         whose site each is for, and when it was filed. Losing
#                         it forgets the queue and restarts every wait.
#
# The hand-written config is deliberately NOT backed up: it is the git-tracked
# public repo, not data, and a copy in the repository would drift from it. The
# three generated directories above are the exception, because their contents are
# written on the box and exist nowhere in git.
#
# The ACME TLS keys stay out, but not for the reason once given here.
# acme-client generates a key only when the file is missing, so a renewal reuses
# the key it finds and a lost key is rebuilt. The file is regenerable if it goes
# missing, not reissued on renewal, and that is why the pair is not data.
#
# A capsule's pair is the opposite. A capsule serves a long-lived self-signed
# certificate, generated once with a ten-year life and never renewed, so nothing
# mints its key again: the file is the only copy. Losing the platform pair, which
# serves kyriakon.net and *.kyriakon.net, changes every capsule's certificate at
# once; an own-domain pair serves only that capsule, so losing it changes that
# one certificate. Every reader then trusts once more, since a gemini client pins
# the certificate on first use. The fingerprint on the help page is what a reader
# checks against, and a regeneration is a runbook step that updates it. Both
# halves enter the backup: the platform pair at /etc/ssl/capsule-*.crt and
# /etc/ssl/private/capsule-*.key, and an own-domain pair at
# /etc/ssl/capsule-<domain>.crt with its key. Only pairs present are passed,
# since restic exits on a path that does not exist.
#
# The canary: a fixed-content file written before each run and included in the
# snapshot. restore-test.sh asserts it returns byte-identical, so a backup job
# that silently stops including /home fails the restore test even though
# snapshots/check/restore would still run green on whatever it did back up.

set -euo pipefail

script_dir="$(dirname "$0")"
if [ ! -f "$script_dir/lib.sh" ]; then
	printf '%s: lib.sh is not in %s. Install the two files together, as lib.sh describes.\n' \
		"$0" "$script_dir" >&2
	exit 1
fi

# shellcheck disable=SC1091 # lib.sh resolves at runtime from this script's dir
. "$script_dir/lib.sh"

# fail <found> <to do>: stop before restic runs at all, and mail it. The failure is
# mailed like every other, so it is not printed as well: cron mails a job's output
# under a subject of its own, which is the second copy this avoids.
fail() {
	notify_operator backup "snapshot failed" "$1" "$2"
	exit 1
}

# The logical backup's retention identity. restic groups forget by host and paths
# by default, and a capsule's certificate and key are separate top-level paths,
# so creating or removing an own-domain capsule changed the path list and
# started a new retention group. The old group then had no later snapshot to age
# it out, and keep-daily kept its newest snapshot forever. One constant host
# keeps every night in a single history; the box's hostname joins the selection
# because snapshots taken before this line existed carry restic's default host.
# Snapshots of any other host in the repository are outside the selection.
BACKUP_HOST=kyriakon

# restic_forget_scope [flags] — run restic forget against this logical backup
# alone. The --host list is the explicit selection scope; --group-by '' applies
# one policy to that selection, and is not a repository-wide grouping override.
restic_forget_scope() {
	restic forget --group-by '' \
		--host "$BACKUP_HOST" --host "$(hostname)" \
		--keep-daily 30 --keep-weekly 8 --keep-monthly 6 "$@"
}

# retention_inventory — show the groups that exist in the repository and the
# removals the policy plans, without removing anything. Run it once before the
# first deploy prunes: the old path groups it lists are the ones the scope above
# folds into one history.
retention_inventory() {
	printf 'Snapshots by host and path — the groups restic applies a policy to without the scoped forget:\n\n'
	restic snapshots --group-by host,paths
	printf '\nSnapshots selected as this logical backup (%s, plus the legacy host %s):\n\n' \
		"$BACKUP_HOST" "$(hostname)"
	restic snapshots --host "$BACKUP_HOST" --host "$(hostname)" --group-by ''
	printf '\nPlanned removals under --keep-daily 30 --keep-weekly 8 --keep-monthly 6 (dry run):\n\n'
	restic_forget_scope --dry-run
}

# The fixtures enforce the retention scope in a disposable repository: a
# 30-day-old path group (capsule-a) that the default grouping keeps in full,
# a newer path set (capsule-b) after the capsule list changed, and a second
# host whose history must not be selected.
self_test() {
	self_test_begin
	# shellcheck disable=SC2154 # set by self_test_begin
	tree=$self_test_work
	if ! command -v restic >/dev/null 2>&1; then
		check "restic is installed, so the retention scope can be exercised" missing present
		self_test_end
	fi
	export RESTIC_REPOSITORY="$tree/repo" RESTIC_PASSWORD_FILE="$tree/pass"
	export RESTIC_CACHE_DIR="$tree/cache"
	mkdir -p "$RESTIC_REPOSITORY" "$RESTIC_CACHE_DIR"
	printf 'self-test\n' > "$RESTIC_PASSWORD_FILE"
	chmod 600 "$RESTIC_PASSWORD_FILE"
	restic init >/dev/null
	# A fixed sentinel, not the box's hostname: on a box named kyriakon the
	# fixture would alias BACKUP_HOST and its snapshots would count as current.
	# Shadow hostname so the scope selects this legacy host exactly as it selects
	# the box's real hostname in production.
	legacy_host=legacy.invalid
	hostname() { printf '%s\n' "$legacy_host"; }
	src="$tree/src"
	mkdir -p "$src/home/alice" "$src/etc/ssl/private" "$src/srv/other"
	# Six months of five snapshot days each is exactly the default keep-daily
	# window, so the old path group is kept whole and nothing in it expires.
	n=0
	for month in 01 02 03 04 05 06; do
		for day in 01 07 13 19 25; do
			n=$((n + 1))
			printf 'legacy %s\n' "$n" > "$src/home/alice/file"
			printf 'capsule-a %s\n' "$n" > "$src/etc/ssl/private/capsule-a.key"
			restic backup --host "$legacy_host" --time "2026-$month-$day 02:30:00" \
				"$src/home" "$src/etc/ssl/private/capsule-a.key" >/dev/null
		done
	done
	for month in 07 08 09 10 11; do
		for day in 01 07 13 19 25; do
			n=$((n + 1))
			printf 'new %s\n' "$n" > "$src/home/alice/file"
			printf 'capsule-b %s\n' "$n" > "$src/etc/ssl/private/capsule-b.key"
			restic backup --host "$BACKUP_HOST" --time "2026-$month-$day 02:30:00" \
				"$src/home" "$src/etc/ssl/private/capsule-b.key" >/dev/null
		done
	done
	for stamp in 2026-03-01 2026-03-15 2026-10-01 2026-10-15; do
		printf 'other %s\n' "$stamp" > "$src/srv/other/file"
		restic backup --host otherhost --time "$stamp 03:00:00" "$src/srv/other" >/dev/null
	done

	scoped=$(restic_forget_scope --dry-run --json)
	check "the whole logical backup is one retention group" \
		"$(printf '%s\n' "$scoped" | jq 'length')" 1
	check "the recent 30 days are kept" \
		"$(printf '%s\n' "$scoped" | jq '[.[].keep[]?] | length')" 30
	check "the aged old-capsule group is no longer pinned" \
		"$(printf '%s\n' "$scoped" | jq --arg h "$legacy_host" '[.[].remove[]? | select(.hostname == $h)] | length')" 25
	check "no snapshot in the current path set is removed" \
		"$(printf '%s\n' "$scoped" | jq --arg h "$BACKUP_HOST" '[.[].remove[]? | select(.hostname == $h)] | length')" 0
	check "the other host's history is untouched" \
		"$(printf '%s\n' "$scoped" | jq '[.[].remove[]? | select(.hostname == "otherhost")] | length')" 0
	# The hole the scope closes: under restic's default grouping the same policy
	# removes nothing from the abandoned path group.
	defaulted=$(restic forget --dry-run --json --keep-daily 30 --keep-weekly 8 --keep-monthly 6)
	check "default grouping is what left the old group pinned" \
		"$(printf '%s\n' "$defaulted" | jq --arg h "$legacy_host" '[.[].remove[]? | select(.hostname == $h)] | length')" 0
	self_test_end
}

# --self-test and --retention-inventory run before the live checks, so the test
# needs no repository or password file and the inventory is the operator's
# read-only view.
mode=backup
case "${1:-}" in
--self-test) self_test ;;
--retention-inventory) mode=inventory ;;
'') ;;
*)
	printf 'usage: %s [--self-test|--retention-inventory]\n' "$0" >&2
	exit 2
	;;
esac

if [ -z "${RESTIC_REPOSITORY:-}" ]; then
	fail "RESTIC_REPOSITORY is not set, so there is no repository to back up to." \
		"set it in /root/.kyriakon-env, which the crontab line sources: the storage box's sftp url, port 23 included."
fi
if [ -z "${RESTIC_PASSWORD_FILE:-}" ]; then
	fail "RESTIC_PASSWORD_FILE is not set, so there is no key to the repository." \
		"set it in /root/.kyriakon-env, and keep an offline copy of that password: it is the only thing that can decrypt the snapshots."
fi

# restic caches repository metadata under $HOME, and cron hands these scripts
# HOME=/var/log, so the cache would sit in the log directory instead. All three
# run as root.
: "${RESTIC_CACHE_DIR:=/root/.cache/restic}"
export RESTIC_CACHE_DIR

pw_file="$RESTIC_PASSWORD_FILE"
[ -f "$pw_file" ] || fail "the password file $pw_file is not there, so nothing can be decrypted or written." \
	"check RESTIC_PASSWORD_FILE in /root/.kyriakon-env against the file on disk."

# The password is the decryption key: enforce owner-only perms so it cannot leak
# to another user on the box. 600 is the criterion; 400 (read-only) is accepted.
perm=$(stat -f '%Lp' "$pw_file")
if [ "$perm" != "600" ] && [ "$perm" != "400" ]; then
	fail "the password file $pw_file is mode $perm, so it is not owner-only." \
		"run: chmod 600 $pw_file. The password is the only thing between a copy of the repository and every member's mail."
fi

if [ "$mode" = inventory ]; then
	retention_inventory
	exit 0
fi

# Canary path + content are single-sourced in lib.sh (cross-machine contract with
# restore-test.sh, which asserts byte-identity).
printf '%s\n' "$CANARY_TEXT" > "$CANARY_PATH"

# Whole /home tree (Maildir + git repos + web roots), then the state that exists
# only on this box: the /etc/mail secrets, the control store, the keyring, the
# OS account database and the generated daemon directories. The list is
# BACKUP_PATHS in lib.sh, so the restore test asserts the same set. A path the
# box has not created yet is skipped rather than failing the whole night's
# backup, because restic exits on a path that does not exist. The here-doc keeps
# the loop in this shell, which a pipeline would not: `set --` has to accumulate
# outside a subshell.
set --
while read -r p; do
	[ -e "$p" ] || continue
	set -- "$@" "$p"
done <<EOF
$BACKUP_PATHS
EOF
for f in /etc/ssl/capsule-*.crt /etc/ssl/private/capsule-*.key; do
	[ -f "$f" ] || continue
	set -- "$@" "$f"
done

# The two restic runs are the job's work, and their output is its report: it is
# mailed under a subject naming the component and the event rather than printed for
# cron to wrap in a subject of its own. restic's own words are the body either way,
# so a failure needs no paraphrase.
if ! snapshot=$(restic backup --host "$BACKUP_HOST" "$@" 2>&1); then
	notify_operator backup "snapshot failed" "$snapshot" \
		"nothing was backed up tonight. restic's own words are above: the repository and its password come from /root/.kyriakon-env, and whether last night's snapshot is there is what the monitor's stale-snapshot alert reads."
	exit 1
fi

# Retention is the purge mechanism: a content-addressed repo cannot target-delete
# a file, so the keep-* window bounds how long a deleted account's data survives
# (proposal §5.5). Window from docs/planning/research/encrypted-backup-restore.md.
# The scope is what keeps a changed capsule path list from starting a new group.
if ! forget=$(restic_forget_scope --prune 2>&1); then
	notify_operator backup "retention failed" "$forget" \
		"the snapshot above is taken and safe, so nothing is lost yet. Retention is what bounds how long a deleted account's data survives, so run this again before the next backup: tonight's window is still in place, and tomorrow's would leave it a night too long."
	exit 1
fi

notify_operator backup "snapshot taken" "$(printf '%s\n%s' "$snapshot" "$forget")" \
	"nothing: this is the nightly report. Its age is what the monitor's stale-snapshot alert reads, and the weekly restore test is what proves it can be restored."

# crontab (root) — nightly after mail's quiet hours. Install it with
# scripts/cron-apply.sh, which takes the values from /root/.kyriakon-env so
# the tab holds no secrets:
#   30 2 * * * . /root/.kyriakon-env; /root/bin/backup.sh
