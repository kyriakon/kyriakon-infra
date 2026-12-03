#!/bin/ksh
# restore-standup.sh — run the weekly restore test on a box that exists for the run.
#
# Runs ON the mail box, weekly from cron, installed into /root/bin by
# scripts/deploy-mail.sh.
#
# The test used to run on a second box that was always on, which cost more per month than
# the mail box itself. Nothing about it needs a permanent machine: it needs a box for the
# minutes the restore takes, and it needs that box to not be the mail box. So this applies
# the hcloud CLI to create one, runs restore-test.sh on it over ssh, and destroys it on
# every exit path.
#
# The API by CLI rather than terraform, because the hcloud provider publishes no OpenBSD
# build. `terraform init` on a root using it fails on this platform at every provider
# version, so terraform cannot drive this box from here at all. The CLI is packaged for
# OpenBSD, which the provider is not.
#
# What terraform was there for was the destroy being unable to reach the mail box, since
# destroy only removes what is in the state it runs against. The same property holds here
# by a narrower route: the server is created once, its id captured, and everything after
# that in this script refers to that id and never to a name or a list. A delete cannot
# resolve to anything but the box this run made. The mail box keeps its own protection
# besides, the live root's prevent_destroy and Hetzner's delete_protection, both unchanged.
#
# Requires, in /root/.kyriakon-env:
#   HCLOUD_TOKEN                    the Hetzner Cloud token the hcloud CLI reads
#   RESTORE_TEST_REPOSITORY         READ-ONLY sub-account url, not the backup one
#   RESTORE_TEST_HEALTHCHECKS_URL   the restore check, whose period is weekly
#   RESTORE_RECOVERY_RECORD         optional off-box key inventory to compare
#                                   with the snapshot (the operator's
#                                   last-good.json from collect-key-inventory.sh)
#
# Also requires the hcloud CLI and jq (doas pkg_add hcloud jq), a private key at
# /root/.ssh/kyriakon-standup whose public half is in the template's
# /root/.ssh/authorized_keys, and two files this box already has: the restic password at
# /root/.restic-pass, and the READ-ONLY storage sub-account's private key.
#
# The test verifies the restored delivery keyring with gpg, which the plain template
# does not carry for the restore itself, so gnupg is installed on the throwaway after
# boot and before the test. It is not part of the payload.
#
# The test script is not taken from the image as the source of truth: this copies the
# checkout's scripts/restore-test.sh, scripts/lib.sh and the six modules under
# scripts/lib/ over after every boot, so a fix to the test takes effect on the next
# weekly run without rebuilding a snapshot. RESTORE_TEST_SCRIPT_DIR overrides where
# that checkout is.
#
# The template is a plain box, and that is forced rather than chosen. A softraid crypto
# root stops at the passphrase prompt, and nobody is at the console at 03:45 on the
# morning the test runs, so a template built from an encrypted box never reaches ssh and
# the run dies on its own timeout every week without testing anything. The template
# therefore carries no softraid at all, and the credentials it needs arrive after every
# boot: this script copies the restic password and the read-only key over ssh before the
# test runs. Nothing secret is baked into the image, which is also the better
# arrangement, since an image outlives the box it was made from.
#
# The cost of that is the throwaway's disk, which is plaintext for the minutes the run
# takes and is not wiped when Hetzner frees it. The restored mail is PGP ciphertext and
# the read-only key cannot write to the repository, but the same restore carries the
# control store (the payment ledger and every member's account record) and the drain's
# secrets under /etc/kyriakon, so the restore target and the credentials are kept in a
# memory filesystem sized from the snapshot itself, rather than on that disk. The one
# exception is a payload larger than the box's swap: there the target falls back to disk
# and only the credentials stay in memory, which is the residue #111 records. What a
# future holder of the disk could then read is the restored site and git content plus
# read access to the backups. An encrypted scratch volume would remove that, and is a
# follow-up rather than part of this: it needs a throwaway box to prove the unlock works
# on, and there is no spare box.
#
# The read-only sub-account is the point rather than a detail: the test restores from the
# repository and must not be able to write to it, so a fault on a throwaway box cannot
# damage the backup it is testing.
#
# Usage:
#   ksh restore-standup.sh              # apply, test, destroy
#   ksh restore-standup.sh --dry-run    # print what it would run, touch nothing
#   ksh restore-standup.sh --self-test  # staging and teardown cases, with stubs
#
# The exit status is nonzero when the test or the teardown fails, so cron and the
# healthcheck see a real failure. The weekly check is signalled as good only after
# the box is confirmed deleted. The destroy lives in an EXIT trap rather than at the
# end of the script, because a box created and not destroyed bills by the month,
# which is the cost this exists to avoid.

set -euo pipefail
umask 077

die() {
	printf 'restore-standup: %s\n' "$*" >&2
	exit 1
}

# Only --dry-run and --self-test are recognised, and anything else stops the run
# before it reads the env file. The test was a single exact match, so every other
# word fell through to the live path: a hand run of `restore-standup.sh --dryrun`
# created a cx23 and pushed the restic password and the read-only key to it, which
# is the one thing the flag is there to prevent.
[ "$#" -le 1 ] || die "one argument at most: --dry-run or --self-test (got: $*)"
dry_run=no
self_test_mode=no
case "${1:-}" in
'') ;;
--dry-run) dry_run=yes ;;
--self-test) self_test_mode=yes ;;
*) die "unknown argument: $1 (known: --dry-run, --self-test, or nothing for a live run)" ;;
esac

server_id=''

# The EXIT trap runs this after the test. Two outcomes decide the run's result:
# the test's status and whether the box was actually deleted. A good restore whose
# box cannot be deleted is a failed run, and the healthcheck is not told otherwise.
# The report goes back out on the streams cron reads before the mail is sent, so
# an alert that could not be mailed is printed rather than written into the file
# this is about to delete: cron's copy is ugly and a silent failure is worse.
# shellcheck disable=SC2317,SC2329 # invoked by the trap below; reported differently by old shellcheck
cleanup() {
	cleanup_status=$?
	teardown_status=0
	exec 1>&3 2>&4
	if [ -n "$server_id" ]; then
		printf 'deleting server %s\n' "$server_id"
		if hcloud server delete "$server_id"; then
			# The one point at which the box is known to be gone.
			gone="and the box it ran on has been destroyed"
		else
			teardown_status=1
			gone="and the box $server_id could not be deleted: it is still there and bills until it is gone. delete it: hcloud server delete $server_id"
			printf 'restore-standup: server %s could not be deleted. It is still there and bills until it is gone.\n' "$server_id" >&2
			notify_operator backup "restore server left behind" \
				"the throwaway box $server_id was created and could not be deleted, and it bills until it is gone." \
				"delete it: hcloud server delete $server_id"
		fi
	else
		# A create whose reply never arrived leaves no id. Never claim that box is gone.
		gone="and no box was created by this run, or one was created and this run cannot name it: check for one that bills with hcloud server list -o noheader -o columns=id,name"
	fi
	if [ "$cleanup_status" -ne 0 ]; then
		# Every line the run produced, which is what cron used to mail under its own
		# subject, and what the operator needs to see beside the failure.
		notify_operator backup "restore test failed" "$(cat "$report")" \
			"read the lines above: the test's own output is there, $gone. The weekly healthcheck stays unpinned for a run that never got this far, so it is the channel that covers a failure of this one."
	elif [ "$teardown_status" -ne 0 ]; then
		# The restore passed, but the run is not green: the stranded box bills and
		# the healthcheck must not be pinged as though the whole job succeeded.
		printf 'restore-standup: the restore test passed, but server %s could not be deleted\n' "$server_id" >&2
		[ -z "${healthchecks:-}" ] || ping_url "$healthchecks/fail"
	else
		# Only now, with the box confirmed gone, is the weekly check green.
		[ -z "${healthchecks:-}" ] || ping_url "$healthchecks"
	fi
	rm -f "$report"
	[ "$cleanup_status" -eq 0 ] || exit "$cleanup_status"
	exit "$teardown_status"
}

# lib.sh holds notify_operator, the one way a scheduled script mails the operator,
# and the self-test helpers. Installed beside this script, as its header says. It
# must be sourced before self_test is defined: lib.sh carries a fallback self_test
# that would otherwise replace this one.
script_dir="$(dirname "$0")"
if [ ! -f "$script_dir/lib.sh" ]; then
	printf '%s: lib.sh is not in %s. Install the two files together, as lib.sh describes.\n' \
		"$0" "$script_dir" >&2
	exit 1
fi
# shellcheck disable=SC1091 # lib.sh resolves at runtime from this script's dir
. "$script_dir/lib.sh"

# ConnectTimeout covers only the connection being established. The restore runs for
# minutes, and a silently dropped path (a NAT idle timeout, a blip) would otherwise leave
# ssh waiting forever, the EXIT trap unrun, and the billable box holding the credentials
# until someone notices. The keepalive ends such a path after about two minutes, so the
# failure reaches the trap and the box is deleted.
remote() {
	ssh -i "$ssh_key" -o BatchMode=yes -o ConnectTimeout=10 \
		-o ServerAliveInterval=30 -o ServerAliveCountMax=4 \
		-o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$known_hosts" \
		"root@$server_ip" "$@"
}

# Copy one local file to the box, for the credentials the template cannot carry. Written
# as a redirect rather than scp so it travels down the same ssh invocation as everything
# else, with the same key and the same host-key pin.
push() {
	remote "cat > $1 && chmod ${3:-600} $1" <"$2"
}

# stage_test_scripts <destination> <source dir>: the test and the library it sources.
# lib.sh resolves its modules from the calling script's own directory, so lib/ has to
# exist beside it. A clean throwaway has none of these files, and the template installs
# nothing into /root/bin.
stage_test_scripts() {
	typeset dest="$1" src="$2" module
	remote "mkdir -p -m 0755 $dest $dest/lib"
	push "$dest/restore-test.sh" "$src/restore-test.sh" 755
	push "$dest/lib.sh" "$src/lib.sh" 755
	for module in atomic-fs tls-acme identity manifest paths recovery; do
		push "$dest/lib/$module.sh" "$src/lib/$module.sh" 755
	done
}

# One entry point for both jobs. The staging half checks a destination that held nothing:
# the failure it covers is a run that only works because a previous run or a hand-built
# snapshot left a file behind. The cleanup half checks the cases a failed delete must not
# fool: a good restore with a good delete, a good restore with a failed delete, and a
# failed restore both ways. The hcloud, mail and ping helpers are stubs, so no server or
# mail is touched.
self_test() {
	self_test_begin
	# shellcheck disable=SC2154 # set by self_test_begin in lib.sh
	work=$self_test_work
	src=$(cd "$script_dir" && pwd) || exit 1
	dest="$work/empty/bin"
	# The live path's remote is ssh. Here the same command string runs locally, so
	# the real push() writes into a fresh directory rather than a stub of its own.
	remote() { sh -c "$1"; }
	check "the destination holds nothing before staging" \
		"$([ -e "$dest" ] && printf present || printf absent)" absent
	stage_test_scripts "$dest" "$src"
	for f in restore-test.sh lib.sh lib/atomic-fs.sh lib/tls-acme.sh \
		lib/identity.sh lib/manifest.sh lib/paths.sh lib/recovery.sh; do
		check "$f reached the empty destination" \
			"$([ -f "$dest/$f" ] && printf yes || printf no)" yes
		check "$f keeps mode 755" "$(stat -f '%Lp' "$dest/$f" 2>/dev/null)" 755
	done
	# The failure in #1063 was restore-test.sh exiting while it sourced lib.sh, so
	# run the staged copy. Its own self-test needs no repository and reaches lib.sh's
	# module loop first, which also catches a module added here but not staged.
	staged_status=0
	"$dest/restore-test.sh" --self-test >"$work/staged-restore.out" 2>&1 ||
		staged_status=$?
	check "the staged restore-test.sh runs from the empty destination" \
		"$([ "$staged_status" -eq 0 ] && printf yes || printf no)" yes
	[ "$staged_status" -eq 0 ] || cat "$work/staged-restore.out" >&2

	# The teardown cases. The hcloud, mail and ping helpers are stubs, so no server
	# or mail is touched.
	unset ALERT_EMAIL
	# shellcheck disable=SC2154 # set by self_test_begin
	tree=$self_test_work
	mkdir -p "$tree/bin"
	cat >"$tree/bin/hcloud" <<'STUB'
#!/bin/sh
printf '%s\n' "$*" >> "$HCLOUD_CALLS"
exit "${HCLOUD_DELETE_STATUS:-0}"
STUB
	chmod 0755 "$tree/bin/hcloud"
	PATH="$tree/bin:$PATH"
	export PATH
	HCLOUD_CALLS="$tree/hcloud-calls"
	export HCLOUD_CALLS

	# cleanup calls these two; a self-test must neither send mail nor ping.
	# shellcheck disable=SC2329 # invoked by cleanup
	notify_operator() {
		printf '%s|%s|%s|%s\n' "$1" "$2" "$3" "${4:-}" >> "$MAIL_LOG"
	}
	# shellcheck disable=SC2329 # invoked by cleanup
	ping_url() {
		printf '%s\n' "$1" >> "$PING_LOG"
	}
	MAIL_LOG="$tree/mail"
	PING_LOG="$tree/ping"
	healthchecks='https://health.example/restore'

	# run_cleanup <case> <test status> <delete status>: the real cleanup in a
	# subshell, with the fds its report redirection expects.
	run_cleanup() {
		printf 'test output\n' >"$tree/$1.report"
		: >"$HCLOUD_CALLS"
		: >"$MAIL_LOG"
		: >"$PING_LOG"
		HCLOUD_DELETE_STATUS=$3
		export HCLOUD_DELETE_STATUS
		(
			exec 3>&1 4>&2
			server_id=4242
			report=$tree/$1.report
			set +e
			( exit "$2" )
			cleanup
		) >"$tree/$1.out" 2>&1
	}

	code=0
	run_cleanup good-good 0 0 || code=$?
	check "a good restore with a good delete exits 0" "$code" 0
	check "and deletes the box by the id it created" "$(cat "$HCLOUD_CALLS")" "server delete 4242"
	check "and only then signals success" "$(cat "$PING_LOG")" "$healthchecks"
	check "and sends no failure mail" "$(wc -l <"$MAIL_LOG" | tr -d ' ')" 0
	check "and removes its report" \
		"$([ -e "$tree/good-good.report" ] && printf exists || printf gone)" gone

	code=0
	run_cleanup good-bad 0 1 || code=$?
	check "a good restore with a failed delete fails the run" \
		"$([ "$code" -ne 0 ] && printf yes || printf no)" yes
	check "and success is not signalled" \
		"$(grep -c '^https://health.example/restore$' "$PING_LOG" || true)" 0
	check "and the healthcheck is told the job failed" "$(cat "$PING_LOG")" "$healthchecks/fail"
	check "and the left-behind mail names the server" \
		"$(grep -c 'restore server left behind.*4242' "$MAIL_LOG" || true)" 1
	check "and the run says the box is still there" \
		"$(grep -c 'still there' "$tree/good-bad.out" || true)" 1
	check "and removes its report" \
		"$([ -e "$tree/good-bad.report" ] && printf exists || printf gone)" gone

	code=0
	run_cleanup bad-bad 1 1 || code=$?
	check "a failed restore with a failed delete fails the run" \
		"$([ "$code" -ne 0 ] && printf yes || printf no)" yes
	check "and no success is signalled" \
		"$(grep -c '^https://health.example/restore$' "$PING_LOG" || true)" 0
	check "and the failure mail names the stranded server" \
		"$(grep -c '4242 could not be deleted: it is still there' "$MAIL_LOG" || true)" 1
	check "and no mail claims the box was destroyed" \
		"$(grep -c 'has been destroyed' "$MAIL_LOG" || true)" 0

	code=0
	run_cleanup bad-good 1 0 || code=$?
	check "a failed restore with a good delete fails with the test's status" "$code" 1
	check "and success is not signalled" "$(cat "$PING_LOG")" ""
	check "and the failure mail says the box was destroyed" \
		"$(grep -c 'has been destroyed' "$MAIL_LOG" || true)" 1

	self_test_end
}

# Before any live check, so a self-test needs neither the env file nor root.
if [ "$self_test_mode" = yes ]; then
	self_test
	exit 0
fi

env_file="${KYRIAKON_ENV:-/root/.kyriakon-env}"
if [ ! -f "$env_file" ]; then
	printf '%s: no %s\n' "$0" "$env_file" >&2
	exit 1
fi
# shellcheck disable=SC1090 # the path is the box's, not this repo's
. "$env_file"

: "${HCLOUD_TOKEN:?HCLOUD_TOKEN is required, in $env_file}"
: "${RESTORE_TEST_REPOSITORY:?RESTORE_TEST_REPOSITORY is required, in $env_file}"

image_label="${RESTORE_TEST_IMAGE_LABEL:-kind=restore}"
server_name="${RESTORE_TEST_SERVER_NAME:-kyriakon-restore-test}"
server_type="${RESTORE_TEST_SERVER_TYPE:-cx23}"
location="${RESTORE_TEST_LOCATION:-fsn1}"
ssh_key="${RESTORE_TEST_SSH_KEY:-/root/.ssh/kyriakon-standup}"
known_hosts="${RESTORE_TEST_KNOWN_HOSTS:-/root/.ssh/known_hosts.standup}"
ro_key="${RESTORE_TEST_RO_KEY:-/root/.ssh/kyriakon-restore-readonly}"
ro_password="${RESTORE_TEST_PASSWORD_FILE:-/root/.restic-pass}"
recovery_record="${RESTORE_RECOVERY_RECORD:-}"
test_script_dir="${RESTORE_TEST_SCRIPT_DIR:-/usr/local/src/kyriakon-infra/scripts}"
healthchecks="${RESTORE_TEST_HEALTHCHECKS_URL:-}"
server_ip=''

# The two values that travel to the far side inside a shell command line. A single quote
# would end that quoting early and run the rest as a command, so refuse them rather than
# escaping: setup-env.sh refuses them for the same reason.
case "${RESTORE_TEST_REPOSITORY}${healthchecks}" in
*"'"*) die "a repository url or healthcheck url contains a single quote" ;;
esac

[ -f "$ssh_key" ] || die "no ssh key at $ssh_key"
[ -f "$ro_key" ] || die "no read-only storage key at $ro_key"
[ -f "$ro_password" ] || die "no restic password file at $ro_password"
if [ -n "$recovery_record" ] && [ ! -f "$recovery_record" ]; then
	die "RESTORE_RECOVERY_RECORD=$recovery_record is not a file"
fi
# lib.sh exits unless all six modules are beside the script that sources it, so a
# checkout missing one is a run that would die on the throwaway after the box was
# created. Check the whole set here, on the terminal, before anything is billed.
for s in restore-test.sh lib.sh \
	lib/atomic-fs.sh lib/tls-acme.sh lib/identity.sh lib/manifest.sh lib/paths.sh lib/recovery.sh; do
	[ -f "$test_script_dir/$s" ] \
		|| die "no $test_script_dir/$s: the weekly test runs the checkout's script, and the checkout is what this box deploys from"
done

# Nothing is mailed, cleaned up or redirected before this point: the checks above
# are the ones that stop a hand run before it touches anything, and they say so on
# the terminal. Everything after it is the run's report.
if [ "$dry_run" = yes ]; then
	printf 'dry-run: hcloud image list -t snapshot -l %s -o noheader -o columns=id\n' "$image_label"
	printf 'dry-run: hcloud server create --name %s --type %s --image <id> --location %s -o json\n' "$server_name" "$server_type" "$location"
	printf 'dry-run: hcloud server ip <id>\n'
	printf 'dry-run: restic snapshots --json then stats <id> --json against %s, to pin one snapshot and size the scratch from it\n' "$RESTORE_TEST_REPOSITORY"
	printf 'dry-run: mount_mfs -s <snapshot size + restic cache headroom> swap /root/scratch, with the credentials inside it; the restore target and the cache go there too when they fit, else the target goes to /home/restore-test and only the credentials stay in memory\n'
	printf 'dry-run: ssh -i %s root@<address> mkdir -p /root/.ssh\n' "$ssh_key"
	printf 'dry-run: scp-equivalent: %s -> root@<address>:/root/.ssh/id_ed25519\n' "$ro_key"
	printf 'dry-run: scp-equivalent: %s -> root@<address>:/root/scratch/restic-pass\n' "$ro_password"
	if [ -n "$recovery_record" ]; then
		printf 'dry-run: scp-equivalent: %s -> root@<address>:/root/scratch/recovery-record.json, compared with the snapshot\n' "$recovery_record"
	fi
	printf 'dry-run: copy %s/restore-test.sh, %s/lib.sh and %s/lib/{atomic-fs,tls-acme,identity,manifest,paths,recovery}.sh to root@<address>:/root/bin, the modules under /root/bin/lib\n' \
		"$test_script_dir" "$test_script_dir" "$test_script_dir"
	printf 'dry-run: ssh -i %s root@<address> RESTIC_REPOSITORY=... /root/bin/restore-test.sh\n' "$ssh_key"
	printf 'dry-run: hcloud server delete <id>       # the id this run created, never a name\n'
	printf 'dry-run: nothing was created, nothing was destroyed\n'
	exit 0
fi

# --- the report, which is also the operator mail ----------------------------
# From here every line the run produces goes to a file, and the trap below mails it
# under a subject naming the component and the event. cron mails what a job prints
# under a subject of its own, so printing the same words would send the operator the
# good mail and the guff. Nothing is mailed for a run that succeeded: the weekly
# healthcheck is the signal for that, as the header says. The lines below carry on
# being written exactly as they were, and only their destination changes.
report=$(mktemp)
exec 3>&1 4>&2
exec >> "$report" 2>&1

trap cleanup EXIT
# A signal re-exits rather than running cleanup itself, so the EXIT trap above runs once
# and the teardown cannot be skipped by the way the run was stopped.
trap 'exit 1' HUP INT TERM

command -v hcloud >/dev/null 2>&1 || die "no hcloud on this box, run: doas pkg_add hcloud"
command -v jq >/dev/null 2>&1 || die "no jq on this box, run: doas pkg_add jq"
command -v restic >/dev/null 2>&1 || die "no restic on this box, run: doas pkg_add restic"

# The scratch's size comes from the snapshot rather than a constant, because the payload
# is unbounded: a fixed 128 MB stopped proving a restore as soon as one member's mail
# exceeded it, and the failure read as ENOSPC mid-restore rather than "this box is too
# small". The query runs here, on the mail box, against the same read-only repository the
# test restores from. It cannot run on the throwaway, because the throwaway has no
# credentials until the scratch exists, and the repository password is the one thing that
# must not reach its disk.
#
# The id is resolved once and read in both calls below, then handed to the test. A
# nightly backup that lands while the drill runs must not size the scratch from one
# snapshot and have the test restore the next one, whose data and node count the scratch
# was never checked against.
ro_restic() {
	RESTIC_REPOSITORY="$RESTORE_TEST_REPOSITORY" \
	RESTIC_PASSWORD_FILE="$ro_password" \
	RESTIC_CACHE_DIR="${RESTIC_CACHE_DIR:-/root/.cache/restic}" \
	restic -o "sftp.args=-i $ro_key -o IdentitiesOnly=yes" "$@"
}

snapshots_json=$(ro_restic snapshots --json --no-lock) \
	|| die "could not list snapshots in $RESTORE_TEST_REPOSITORY; restic's own words are above"
snapshot_id=$(printf '%s' "$snapshots_json" | jq -r 'max_by(.time).id')
case "${snapshot_id:-}" in
''|null) die "restic snapshots returned no snapshot id for $RESTORE_TEST_REPOSITORY: $snapshots_json" ;;
*[!0-9a-fA-F]*) die "restic returned an unexpected snapshot id: $snapshot_id" ;;
esac
stats_json=$(ro_restic stats "$snapshot_id" --json --no-lock) \
	|| die "could not read snapshot $snapshot_id's size from $RESTORE_TEST_REPOSITORY; restic's own words are above"
snapshot_bytes=$(printf '%s' "$stats_json" | jq -r '.total_size // empty')
case "${snapshot_bytes:-}" in
''|*[!0-9]*) die "restic stats returned no total_size for snapshot $snapshot_id: $stats_json" ;;
esac
snapshot_mb=$(( (snapshot_bytes + 1048575) / 1048576 ))
# The restic cache and the restore target share the scratch, so the scratch carries a
# tenth of the payload again for the cache, and never less than the 128 MB this used to
# be fixed at.
headroom_mb=$(( snapshot_mb / 10 ))
[ "$headroom_mb" -ge 128 ] || headroom_mb=128
required_mb=$(( snapshot_mb + headroom_mb ))
printf 'snapshot %s is %s MB; scratch needs %s MB, cache headroom included\n' \
	"$snapshot_id" "$snapshot_mb" "$required_mb"

# The image is looked up by label rather than pinned by id, so rebuilding the template is
# snapshot and label with nothing to edit here. An empty answer stops the run, because
# creating from a missing image gives a box that cannot boot and a waste of a month's
# billing to notice.
image_ids=$(hcloud image list -t snapshot -l "$image_label" -o noheader -o columns=id)
[ -n "$image_ids" ] || die "no snapshot labelled $image_label; build the template, or set RESTORE_TEST_IMAGE_LABEL"
# Exactly one. hcloud lists oldest first, so taking the first match would quietly
# boot the oldest of a set, and a repaired template sitting beside the one it
# replaced is the ordinary way to end up with two. Which of them runs the test is
# a decision for a person, not for the order of an API reply.
image_count=$(printf '%s\n' "$image_ids" | grep -c .)
[ "$image_count" -eq 1 ] \
	|| die "$image_count snapshots are labelled $image_label, so which one boots the test is a coin toss; remove or relabel all but one: $(printf '%s' "$image_ids" | tr '\n' ' ')"
image_id=$image_ids

# The id is captured here and used for every later reference. That is the whole safety
# argument: no name lookup, no list, nothing that could resolve to another server.
printf 'creating %s from image %s\n' "$server_name" "$image_id"
# The status is caught rather than left to set -e, because the API can accept a
# create and the reply be lost: a dropped connection or a timeout aborted here
# with no id captured, so the exit path had nothing to delete and the failure
# mail said the box had been destroyed. The id is what the whole safety argument
# rests on, so a create that did not report one is the case that has to be loud.
create_rc=0
create_out=$(hcloud server create --name "$server_name" --type "$server_type" \
	--image "$image_id" --location "$location" -o json) || create_rc=$?
[ "$create_rc" -eq 0 ] \
	|| die "hcloud server create exited $create_rc, so a server named $server_name \
may have been created with no id this run can delete. Check for it and remove it by hand: \
hcloud server list -o noheader -o columns=id,name, then hcloud server delete <id>. \
hcloud said: ${create_out:-<nothing>}"
# This reply has come back wrapped as {"server": {...}, "root_password": "..."}, and
# older hcloud reported a bare object or a one-element array. Accept all three, and keep
# the expression total: anything else yields an empty id rather than a jq error under
# set -e, so every unexpected shape reaches the message below instead of dying at the
# assignment.
server_id=$(printf '%s' "$create_out" \
	| jq -r '.server?.id? // .id? // .[0]?.id? // ""' 2>/dev/null || true)
case "${server_id:-}" in
''|null)
	# Blank it, so the exit path cannot fall back to a name: without an id there is no
	# way to be sure which server a delete would reach, and a name may be one that
	# already existed. The box created above is the operator's to find and remove.
	server_id=''
	# The reply carries root_password for the new box, and this message reaches both the
	# operator and the alert mail, so the password is removed from it here. It is not
	# rendered at all next to an id, since that path never prints the reply.
	said=$(printf '%s' "$create_out" | jq -c 'del(.root_password)' 2>/dev/null \
		|| printf '%s' "${create_out:-<nothing>}")
	die "hcloud reported no server id for $server_name, so this run may not delete it. \
That server now exists and bills until it is gone; remove it by hand. \
$(hcloud version) said: $said"
	;;
esac
printf 'server id %s\n' "$server_id"

server_ip=$(hcloud server ip "$server_id")
[ -n "$server_ip" ] || die "hcloud reported no ipv4_address for server $server_id"
printf 'box is at %s\n' "$server_ip"

# The box is new, so its host key is unknown by definition. accept-new pins it on this
# first connection, and the file is truncated at the start of every run, so the pin lasts
# exactly as long as the box: no growing file, and no second chance for a key that changes
# mid-run.
: >"$known_hosts"

# hcloud server create returns once the API has the server, which is before it has
# finished booting, so this is a short wait for ssh rather than for the API. A refusal is
# different from a slow boot: sshd starts early and a template built without the response
# file's `Allow root ssh login? = prohibit-password` refuses the standup key immediately,
# then forever. Waiting the full 450 s for it is how the weekly run came to report "restore
# test failed" every week without ever testing a restore.
attempt=0
while :; do
	ssh_err=$(remote true 2>&1) && break
	case "$ssh_err" in
	*"Permission denied"*)
		die "the template image $image_id refuses the standup key on $server_ip: $ssh_err
The image labelled $image_label must answer 'Allow root ssh login? = prohibit-password'
at install, and 'sshd -T | grep permitrootlogin' must say prohibit-password before it is
snapshotted. ssh reports 'Server accepts key' and then refuses the login for the wrong
policy, which is the failure this message names."
		;;
	esac
	attempt=$((attempt + 1))
	if [ "$attempt" -ge 45 ]; then
		die "no ssh on $server_ip after $((attempt * 10))s: ${ssh_err:-<no output>}"
	fi
	sleep 10
done
printf 'ssh answered after %ss\n' "$((attempt * 10))"

# The scratch everything sensitive lands in is a memory filesystem. Hetzner frees a
# deleted server's disk without wiping it, so anything written to that disk may be read by
# whoever gets the physical device next, and what a run writes is the restored mail
# with the DKIM keys in it, the control store with the payment ledger and every
# member's account record, the drain's secrets and the box keyring under
# /etc/kyriakon, and the backup repository's password. mount_mfs builds a file
# system in virtual memory, backed by swap when memory runs low, and OpenBSD encrypts swap
# with keys generated fresh at every boot and held only in memory, so its contents do not
# outlive the box that held them. One mount is enough: the restore target lives inside it,
# and the test's own wipe of that target cannot reach the password sitting beside it.
#
# It is mfs and not tmpfs. mount_tmpfs is still installed, but tmpfs was removed from the
# kernel years ago, so the binary existing proves nothing and the mount fails with
# "Operation not supported". On mount_mfs the -m flag is the minfree percentage rather than
# a mode, so the mount point's own mode is what the filesystem inherits, and it is set
# there. -s takes a size with a multiplier, or sectors.
#
# mount_mfs draws its space from swap, so the size derived from the snapshot is compared
# with what this box can give before anything is mounted. Nothing is mounted undersized:
# that is the ENOSPC mid-restore this replaces. When the payload does not fit, it goes to
# disk and only the credentials stay in memory, which is the fallback #111 records.
scratch='/root/scratch'
target_root="$scratch/restore"
cache_dir="$scratch/restic-cache"
tmp_dir="$scratch"

swap_out=$(remote 'swapctl -sk' 2>&1) \
	|| die "could not read the swap size on $server_ip: $swap_out"
# `total: N 1K-blocks allocated, M used, K available`: K is what this mount can
# take. The configured total is not free space; a box with most of its swap in
# use would pass a total-based check and still die with ENOSPC mid-restore.
swap_kb=$(printf '%s\n' "$swap_out" | awk '/^total:/ {print $7; exit}')
case "${swap_kb:-}" in
''|*[!0-9]*) die "swapctl on $server_ip reported no available swap: $swap_out" ;;
esac
available_mb=$(( swap_kb / 1024 ))

if [ "$required_mb" -le "$available_mb" ]; then
	remote "mkdir -p -m 0700 $scratch && mount_mfs -s ${required_mb}M swap $scratch" \
		|| die "could not mount the ${required_mb} MB scratch memory filesystem on $server_ip, which has ${available_mb} MB of swap available"
	printf 'scratch is a %s MB memory filesystem (the box has %s MB of swap available)\n' \
		"$required_mb" "$available_mb"
else
	target_root=/home/restore-test
	cache_dir=/home/restic-cache
	tmp_dir=/home/tmp
	printf 'refusing a %s MB memory filesystem: the scratch needs %s MB and the box has %s MB of swap available\n' \
		"$required_mb" "$required_mb" "$available_mb"
	printf 'restoring the payload to /home on disk instead, with only the credentials in memory. That disk is plaintext and is not wiped when Hetzner frees it, and the payload carries the DKIM keys and the control store: this is the #111 tradeoff. More swap, through RESTORE_TEST_SERVER_TYPE, keeps the payload in memory\n'
	disk_out=$(remote 'df -k /home' 2>&1) \
		|| die "could not read the free space on /home of $server_ip: $disk_out"
	disk_free_kb=$(printf '%s\n' "$disk_out" | awk 'NR == 2 {print $4}')
	case "${disk_free_kb:-}" in
	''|*[!0-9]*) die "df on $server_ip reported no free space for /home: $disk_out" ;;
	esac
	disk_free_mb=$(( disk_free_kb / 1024 ))
	[ "$required_mb" -le "$disk_free_mb" ] \
		|| die "the snapshot needs ${required_mb} MB but $server_ip has ${available_mb} MB of swap and ${disk_free_mb} MB free on /home, so it does not fit either way"
	remote "mkdir -p -m 0700 $scratch && mount_mfs -s 64M swap $scratch" \
		|| die "could not mount the credentials memory filesystem on $server_ip"
	remote "mkdir -p -m 0700 $target_root $cache_dir $tmp_dir"
fi
remote "mount | grep ' $scratch '"
# That the tmpfs is safe rests on one assumption: pages pushed out to swap are encrypted
# with a key the kernel made at boot and keeps only in memory. If encryption were off, the
# same pages would sit in the clear on a disk that outlives the box, which is precisely
# what putting them in memory was for, so it is checked rather than assumed.
remote 'sysctl vm.swapencrypt.enable' | grep -q '=1' \
	|| die "swap encryption is off on $server_ip, so the scratch memory filesystem would not keep the secrets off the disk"
printf 'swap is encrypted, so anything paged out is unreadable once this box is gone\n'

# The credentials, after the boot and before the test. The mailbox's own known_hosts
# comes along because restic's sftp backend shells out to sftp, which has none of the
# flags above and would otherwise refuse the storage host as unknown.
remote 'mkdir -p /root/.ssh'
push /root/.ssh/id_ed25519 "$ro_key"
push /root/.ssh/known_hosts /root/.ssh/known_hosts
# The key stays where ssh looks for it, because restic's sftp backend shells out to ssh
# and only a change to the test script could point it elsewhere. On its own that key is
# read-only against one sub-account and reveals ciphertext, since the repository is
# encrypted; the password is what makes it readable, which is why that one has to be
# somewhere the box does not keep.
push "$scratch/restic-pass" "$ro_password"
if [ -n "$recovery_record" ]; then
	push "$scratch/recovery-record.json" "$recovery_record"
	printf 'recovery record in place\n'
fi
printf 'credentials in place\n'

# The restored keyring is compared with the account records by gpg, which the
# plain template does not carry. It runs on the throwaway, not the backup, and
# installs nothing into the restore target.
remote 'pkg_info -q -e gnupg >/dev/null 2>&1 || pkg_add -I gnupg' \
	|| die "could not install gnupg on $server_ip, which the restored-key verification needs"
printf 'gnupg present for the key verification\n'

# The test script and the library come from this box's checkout, not from the
# image. A copy in an image drifts: the weekly run would test whatever the template
# was built from, which is how a fix to the test reaches nobody until someone
# rebuilds a snapshot. The checkout is the deploy's own source, so this is the file
# the deploy names. lib.sh resolves its modules from restore-test.sh's directory, so
# lib/ travels beside it; a clean throwaway has no /root/bin at all.
stage_test_scripts /root/bin "$test_script_dir"
printf 'test scripts in place, from %s at revision %s\n' \
	"$test_script_dir" "$(git -C "$test_script_dir/.." rev-parse --short HEAD 2>/dev/null || printf unknown)"

# The healthcheck URL is deliberately not passed to the test: it would ping success
# before this run deletes the box. A failed test is reported to the healthcheck here,
# and a good one only by cleanup, after the delete returns success.
set +e
remote "RESTIC_REPOSITORY='$RESTORE_TEST_REPOSITORY' \
RESTIC_PASSWORD_FILE=$scratch/restic-pass \
RESTORE_SNAPSHOT_ID='$snapshot_id' \
RESTORE_TARGET_ROOT=$target_root \
RESTIC_CACHE_DIR=$cache_dir \
TMPDIR=$tmp_dir \
${recovery_record:+RESTORE_RECOVERY_RECORD=$scratch/recovery-record.json} \
/root/bin/restore-test.sh"
test_status=$?
set -e

if [ "$test_status" -ne 0 ]; then
	printf 'restore-standup: the restore test failed with status %s\n' "$test_status" >&2
	[ -z "$healthchecks" ] || ping_url "$healthchecks/fail"
	exit "$test_status"
fi
# The restore passed. cleanup deletes the box and only then signals success; the exit
# status it chooses is the run's.
exit 0
