#!/bin/ksh
# rehearsal.sh — quarterly full-dress restore rehearsal (spec §28/29).
#
# restore-test.sh proves the repo is restorable into a scratch dir. This proves a
# restored copy BECOMES A WORKING MAIL SERVER — the step that actually discharges
# "unforgivable mail loss"; everything else is detection (proposal §5.5).
#
# Run on a THROWAWAY box provisioned from the §6.1 snapshot (never the live box),
# with restic + jq installed and read-only storage credentials:
#   RESTIC_REPOSITORY          sftp:…
#   RESTIC_PASSWORD_FILE       mode-0600 password file
#   RESTORE_SNAPSHOT_ID      full ID of the selected snapshot
#   RESTORE_RECOVERY_RECORD  private current fingerprint observation
#   RESTORE_RECOVERY_MANIFEST   independent operator attestation for that snapshot
#   REHEARSAL_HEALTHCHECKS_URL   Healthchecks ping URL for the quarterly check
#
# The script restores the whole snapshot into the box's live paths, /home and the
# state beside it (/etc/mail, /etc/kyriakon, the account database, the generated
# daemon configs and the control store), then prints the manual checklist. Daemon
# start-up and the round-trip check stay manual on purpose (research §5): they
# need a real DNS/MX hand-off and a human watching.
#
# Reminder (the automation, since the run itself is manual): a Healthchecks check
# with a ~90-day grace. This script pings /fail if the scripted restore fails;
# after you confirm the manual steps below, ping the success URL (step 6) to mark
# the quarter done. A quarter skipped entirely leaves the check stale → alerts.

set -euo pipefail

script_dir="$(dirname "$0")"
if [ ! -f "$script_dir/lib.sh" ]; then
	printf '%s: lib.sh is not in %s. Install the two files together, as lib.sh describes.\n' \
		"$0" "$script_dir" >&2
	exit 1
fi

# shellcheck disable=SC1091 # lib.sh resolves at runtime from this script's dir
. "$script_dir/lib.sh"

: "${RESTIC_REPOSITORY:?RESTIC_REPOSITORY is required}"
: "${RESTIC_PASSWORD_FILE:?RESTIC_PASSWORD_FILE is required}"
: "${RESTORE_SNAPSHOT_ID:?RESTORE_SNAPSHOT_ID is required}"
: "${RESTORE_RECOVERY_RECORD:?RESTORE_RECOVERY_RECORD is required}"
: "${RESTORE_RECOVERY_MANIFEST:?RESTORE_RECOVERY_MANIFEST is required}"
case "$RESTORE_SNAPSHOT_ID" in *[!0-9a-f]*) exit 2 ;; esac
[ "${#RESTORE_SNAPSHOT_ID}" -eq 64 ] || exit 2
export RESTORE_SNAPSHOT_ID RESTORE_RECOVERY_RECORD RESTORE_RECOVERY_MANIFEST

for pkg in gpg jq; do
	command -v "$pkg" >/dev/null || { printf '%s is required (pkg_add gnupg jq)\n' "$pkg" >&2; exit 1; }
done
for service in smtpd dovecot httpd relayd kyriakon_control kyriakon_control_static; do
	if rcctl check "$service" >/dev/null 2>&1; then
		printf 'stop and disable %s on the isolated restore box first\n' "$service" >&2
		exit 1
	fi
done
if crontab -l 2>/dev/null | awk '
	!/^[[:space:]]*#/ && /kyriakon-control-drain|\/kyriakon-drain([[:space:]]|$)/ { found = 1 }
	END { exit !found }'; then
	printf 'remove the drain cron entry on the isolated restore box first\n' >&2
	exit 1
fi
recovery_path -f "$RESTORE_RECOVERY_RECORD" root 600
recovery_path -f "$RESTORE_RECOVERY_MANIFEST" root 600

# restic caches repository metadata under $HOME, and cron hands these scripts
# HOME=/var/log, so the cache would sit in the log directory instead. All three
# run as root.
: "${RESTIC_CACHE_DIR:=/root/.cache/restic}"
export RESTIC_CACHE_DIR

# Same guard as restore-test.sh: the trap expands when it runs, and an unset
# variable under `set -u` would make the error handler die instead of reporting.
trap 'hc_fail "${REHEARSAL_HEALTHCHECKS_URL:-}"' ERR

# --target / puts /home/... back under the box's real /home paths.
restic restore "$RESTORE_SNAPSHOT_ID" --target / --no-lock

# libc reads /etc/pwd.db and /etc/spwd.db, not /etc/master.passwd, so the restored
# account database is invisible to sshd, dovecot and smtpd until it is rebuilt.
# -p writes the /etc/passwd that carries no password hashes.
recovery_path -f /etc/master.passwd root 600
pwd_mkdb -p /etc/master.passwd
printf 'password databases rebuilt from the restored /etc/master.passwd\n'

# The drain and responders must not run against an unverified restore.
KYRIAKON_ENV=/dev/null ksh "$script_dir/seed-keyring.sh" --reconcile

# Do not replay the production certificate queue during an isolated rehearsal.
printf 'verified restored snapshot %s\n' "$RESTORE_SNAPSHOT_ID"

printf '\nrestore complete — now the manual full-dress steps:\n'
cat <<'EOF'
1. deploy the isolated mail stack with --no-git-seed=restore as in docs/runbook.md
2. git repos:      ssh -T git@<box> and clone a test pass repo (git-shell path)
3. mail round-trip: send to you@example.invalid from an EXTERNAL mailbox, read it
   back over IMAP with a PGP client — ciphertext on disk, decrypt client-side
4. confirm MX/PTR still point at THIS box for the rehearsal window, then revert
5. record the run: date, the pinned snapshot ID printed above, and what passed
6. mark the quarter done: curl the REHEARSAL_HEALTHCHECKS_URL (only after all
   of the above pass — this is what stops the ~90-day reminder)
EOF
