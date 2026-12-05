#!/bin/ksh
# Root, isolated OpenBSD CI only. Inputs are the retained --with-hosting fixture roots.
set -euo pipefail
umask 077
export PATH=/usr/local/bin:/usr/local/sbin:/usr/bin:/usr/sbin:/bin:/sbin LC_ALL=C TZ=UTC

fail() { printf 'WKD restore: %s\n' "$*" >&2; exit 1; }
[ "$#" -eq 2 ] && [ "$(uname -s)" = OpenBSD ] && [ "$(id -u)" -eq 0 ] ||
	fail 'usage on the isolated OpenBSD VM: ksh .github/rehearse-wkd-restore.sh DRAIN_WORK CHROOT_DIR'
for family in inet inet6; do
	route -n show "-$family" | awk '$1 == "default" { found=1 } END { exit found }' ||
		fail "a $family default route is visible; run in the fixture routing domain"
done
repo=$(cd "$(dirname "$0")/.." && pwd)
fixture=$(cd "$1" && pwd)
public=$(cd "$2" && pwd)
case "$fixture" in
/var/db/verify-hosting.*/drain) [ "$public" = "${fixture%/drain}/www" ] || fail 'hosting inputs have different roots' ;;
*) fail 'inputs must be the temporary drain and www directories created by verify-hosting' ;;
esac
[ -f "$fixture/group-tree/store/groups/parish.example/group.json" ] && [ -d "$public/wkd/parish.example" ] ||
	fail 'the hosted drain pass did not leave the recovery inputs'
[ ! -e "$repo/keys" ] || fail 'tracked key exports must be absent'
revision=${WKD_CANDIDATE_REVISION:-0cfe96f111ae99c916cb117f4501f6ba40782a08}
drain=${KYRIAKON_DRAIN_BIN:-$repo/control/target/release/kyriakon-control-drain}
static=${KYRIAKON_STATIC_BIN:-$repo/control/target/release/kyriakon-control-static}
check=${KYRIAKON_KEYGEN_CHECK:-/usr/local/libexec/keygen-check}
encrypt=${KYRIAKON_ENCRYPT_BIN:-$repo/kyriakon-encrypt/target/release/kyriakon-encrypt}
plugin=${KYRIAKON_DOVECOT_PLUGIN:-$repo/dovecot-plugin/libkyriakon_encrypt_plugin.so}
lda=/usr/local/libexec/dovecot/dovecot-lda
for file in "$drain" "$static" "$check" "$encrypt" "$plugin" "$lda"; do
	[ -f "$file" ] || fail "missing delivery or drain build input: $file"
done
for cmd in restic gpg jq python3; do command -v "$cmd" >/dev/null || fail "missing $cmd"; done

# /var is mounted nodev in the guest, and executing a staged binary needs a
# filesystem that allows it. The scratch tree lives in /tmp instead.
work=$(mktemp -d "${TMPDIR:-/tmp}/wkd-restore.XXXXXX")
static_pid=''
jail_roots=$work/jail-roots
mfs_mounts=$work/mfs-mounts
: > "$jail_roots"
: > "$mfs_mounts"
export GNUPGHOME="$work/gpg"
cleanup() {
	[ -z "$static_pid" ] || kill "$static_pid" 2>/dev/null || true
	gpgconf --kill all 2>/dev/null || true
	while IFS= read -r root; do
		jail "$root" gpgconf --kill all 2>/dev/null || true
	done < "$jail_roots"
	while IFS= read -r path; do
		umount "$path" 2>/dev/null || umount -f "$path" 2>/dev/null ||
			printf 'WKD restore: could not unmount %s\n' "$path" >&2
	done < "$mfs_mounts"
	rm -rf "$work"
}
trap 'cleanup' EXIT
trap 'exit 1' HUP INT TERM
mkdir -m 0700 "$GNUPGHOME" "$work/home"
source=$work/source
operator=$work/operator
helper=$repo/.github/rehearse-wkd-restore.py
mailbox=parish-secretary
recipient=secretary@parish.example
alias=office@parish.example
removed=rector@parish.example

printf 'WKD restore candidate %s; OpenBSD %s; fixture parish.example, other.example\n' "$revision" "$(uname -r)"
mount | grep -E ' on /(var|tmp) ' || true
restic version
gpg --version | sed -n '1p'
dovecot --version

# Only commands and their libraries are staged, never host configuration, Git, or credentials.
stage() {
	typeset root=$1 src=$2 dest=${3:-$2} lib dir
	# umask 077 would otherwise leave every intermediate directory 0700, and
	# the LDA's nobody cannot traverse /usr/local/lib or /usr/libexec even
	# though the file it needs is readable.
	dir=${dest%/*}
	while [ -n "$dir" ]; do
		install -d -m 0755 "$root$dir"
		dir=${dir%/*}
	done
	install -m 0755 "$src" "$root$dest"
	ldd "$src" 2>/dev/null | awk '$NF ~ /\/lib[^/]*\.so(\.[0-9]+)*$/ { print $NF }' > "$work/libs" || true
	while IFS= read -r lib; do
		[ -f "$root$lib" ] && continue
		install -d -m 0755 "$root${lib%/*}"
		install -m 0755 "$lib" "$root$lib"
	done < "$work/libs"
}

runtime() {
	typeset root=$1 cmd
	install -d -m 0755 "$root" "$root/dev" "$root/root" "$root/rehearsal"
	mkdir -m 0700 "$root/rehearsal/gpg"
	install -d -m 1777 "$root/tmp"
	# /var is mounted nodev in the guest, so a device node created there cannot
	# be opened. The fixture's /dev is an in-memory filesystem instead.
	mount_mfs -s 4m -o nosuid,noexec swap "$root/dev" || return 1
	printf '%s\n' "$root" >> "$jail_roots"
	printf '%s\n' "$root/dev" >> "$mfs_mounts"
	(cd "$root/dev" && /bin/sh /dev/MAKEDEV std random)
	install -d -m 0755 "$root/usr/libexec"
	install -m 0755 /usr/libexec/ld.so "$root/usr/libexec/ld.so"
	for cmd in ksh sh awk cat chmod chown cksum cmp cp cut date dirname env find git grep head hostname id \
		install join jq mkdir mktemp mv openssl rm sed sha256 sort stat tail tr wc gpg gpgconf gpg-agent; do
		stage "$root" "$(command -v "$cmd")"
	done
	stage "$root" /usr/bin/printf
	jail "$root" /bin/ksh -c 'cat /dev/null && : > /dev/null' || return 1
	cp "$repo/scripts/backup.sh" "$repo/scripts/lib.sh" "$repo/scripts/seed-keyring.sh" \
		"$repo/scripts/check-keyring-inventory.sh" "$root/rehearsal/"
	cp -R "$repo/scripts/lib" "$root/rehearsal/lib"
}

# scratch_mount <dir>: an exec-capable filesystem for a restored tree. The
# guest mounts /var and /tmp nodev, so a staged binary under them cannot run
# once the tree is a chroot.
scratch_mount() {
	install -d -m 0755 "$1" || return 1
	mount_mfs -s 64m -o exec,nosuid swap "$1" || return 1
	printf '%s\n' "$1" >> "$mfs_mounts"
}

jail() {
	typeset root=$1
	shift
	env -i PATH="$PATH" LC_ALL=C TZ=UTC HOME=/root TMPDIR=/tmp GNUPGHOME=/rehearsal/gpg \
		LD_LIBRARY_PATH=/usr/local/lib:/usr/local/lib/dovecot:/usr/X11R6/lib \
		KYRIAKON_ENV=/dev/null KYRIAKON_REVISION="$revision" \
		/usr/sbin/chroot "$root" /usr/bin/env "$@"
}

# Log actual outcomes, including expected failures, without dumping key files or fixture submissions.
expect() {
	typeset want=$1 label=$2 got=0
	shift 2
	"$@" > "$work/$label.log" 2>&1 || got=$?
	printf '\n--- %s: exit %s (expected %s) ---\n' "$label" "$got" "$want"
	cat "$work/$label.log"
	[ "$got" -eq "$want" ] || fail "$label returned $got"
}

stage_source() {
	typeset store=$source/var/db/onboard domain user uid gid
	install -d -m 0755 "$source/home/www/wkd" "$source/etc/kyriakon/keys" "$source/etc/onboard" \
		"$source/etc/ssh/authorized_keys" "$source/etc/gmid.d" "$source/etc/acme-client.d" \
		"$source/etc/mail/dkim" "$source/var/db/kyriakon-acme-queue" "$store"
	# install -d fixes the leaf only; umask 077 leaves /etc and /etc/kyriakon
	# 0700. unveil reports a path it cannot traverse as ENOENT, so the member
	# encryptor would fail to find its keyring inside the restored jail.
	chmod 0755 "$source/etc" "$source/etc/kyriakon"
	install -d -m 0755 "$store/accounts" "$store/groups" "$store/intents" "$store/sessions" \
		"$store/wkd-refresh" "$store/rates" "$store/mail/new" "$store/bounce/new"
	cp -R "$fixture/group-tree/httpd.d" "$source/etc/httpd.d"
	cp -R "$public/static-hosts" "$source/etc/onboard/static-hosts"
	install -d -m 0755 "$source/home/www/alice.kyriakon.net/www"
	install -m 0644 "$public/alice.kyriakon.net/www/index.html" "$source/home/www/alice.kyriakon.net/www/index.html"
	cp "$fixture/fixture/etc/mail/"{mail_domains,mail_from,dkim_domains,spamd.alloweddomains} "$source/etc/mail/"
	awk '$2 == "parish-secretary" || $2 == "curate" || $2 == "other-secretary"' \
		"$fixture/fixture/etc/mail/virtuals" > "$source/etc/mail/virtuals"
	grep -qxF "$removed: $mailbox" "$source/etc/mail/virtuals" || fail 'old input is missing the route to remove'
	install -d -m 0755 "$source/home/www/wkd/kyriakon.net"
	install -m 0644 /dev/null "$source/home/www/wkd/kyriakon.net/enabled"
	for domain in parish.example other.example; do
		install -d -m 0755 "$store/groups/$domain" "$source/home/www/wkd/$domain"
		install -m 0640 "$fixture/group-tree/store/groups/$domain/group.json" "$store/groups/$domain/group.json"
		install -m 0644 /dev/null "$source/home/www/wkd/$domain/enabled"
	done
	uid=$(id -u nobody)
	gid=$(id -g nobody)
	printf 'wheel:*:0:root\nfixture:*:%s:\n' "$gid" > "$source/etc/group"
	printf 'root:*:0:0::0:0:Fixture root:/root:/bin/ksh\n' > "$source/etc/master.passwd"
	printf 'fixture-auth:*:4001:%s::0:0:Fixture auth:/nonexistent:/sbin/nologin\n' "$gid" >> "$source/etc/master.passwd"
	printf 'fixture-login:*:4002:%s::0:0:Fixture login:/nonexistent:/sbin/nologin\n' "$gid" >> "$source/etc/master.passwd"
	for user in "$mailbox" other-secretary curate; do
		install -d -m 0755 "$store/accounts/$user"
		install -m 0640 "$fixture/group-tree/store/accounts/$user/account.json" "$store/accounts/$user/account.json"
		install -m 0644 "$fixture/fixture/keyring/$user.asc" "$source/etc/kyriakon/keys/$user.asc"
		printf '%s:*:%s:%s::0:0:Fixture:/home/%s:/sbin/nologin\n' "$user" "$uid" "$gid" "$user" >> "$source/etc/master.passwd"
		uid=$((uid - 1))
	done
	chmod 0600 "$source/etc/master.passwd"
	pwd_mkdb -p -d "$source/etc" "$source/etc/master.passwd"
	# /home itself must be traversable: umask 077 leaves an install -d parent
	# 0700 and the LDA's nobody then cannot reach its own mailbox.
	install -d -m 0755 "$source/home"
	install -d -m 0700 -o "$(id -u nobody)" -g "$gid" "$source/home/$mailbox"
	printf '# SMTP is not started by this fixture\n' > "$source/etc/mail/smtpd.conf"
	openssl genrsa -out "$source/etc/mail/dkim/private.rsa.key" 2048 >/dev/null 2>&1
}

prepare_drain() {
	typeset root=$1 runtime_dir gpg_bin
	runtime_dir=$root/rehearsal
	gpg_bin=$(command -v gpg)
	install -d -m 0755 "$runtime_dir/bin" "$runtime_dir/logins"
	printf 'fixture-only approval key\n' > "$runtime_dir/key"
	printf 'fixture-only stripe secret\n' > "$runtime_dir/stripe-secret"
	printf 'root\n' > "$runtime_dir/reserved"
	cat > "$runtime_dir/bin/rates" <<'RATES'
#!/bin/ksh
printf '{"monero":{"gbp":409.44,"last_updated_at":%s}}\n' "$(date +%s)"
RATES
	chmod 0755 "$runtime_dir/bin/rates"
	sed -E -e "s#\"(/var/db/onboard/[^\"]*|/var/db/onboard|/etc/mail/[^\"]*|/etc/passwd|/etc/httpd.d|/etc/kyriakon/keys|/home/www|/home)\"#\"$root\\1\"#" \
		-e "s|^reserved = .*|reserved = \"$runtime_dir/reserved\"|" \
		-e "s|^scripts = .*|scripts = \"$runtime_dir/bin\"|" \
		-e 's#^(resolver|repquota|sendmail) = .*#\1 = "/usr/bin/true"#' \
		-e "s|^approval_key = .*|approval_key = \"$runtime_dir/key\"|" \
		-e "s|^stripe_webhook_secret = .*|stripe_webhook_secret = \"$runtime_dir/stripe-secret\"|" \
		-e "s|^stripe_api_key = .*|stripe_api_key = \"$runtime_dir/stripe-secret\"|" \
		-e "s|^rates_fetch = .*|rates_fetch = \"$runtime_dir/bin/rates\"|" \
		-e "s|^proof_dir = .*|proof_dir = \"$runtime_dir/logins\"|" \
		-e "s|^gpg = .*|gpg = \"$gpg_bin\"|" \
		-e "s|^keygen_check = .*|keygen_check = \"$check\"|" \
		"$repo/openbsd/etc/onboard/drain.toml" > "$root/rehearsal/drain.toml"
}

backup() {
	jail "$source" RESTIC_REPOSITORY=/rehearsal/repository RESTIC_PASSWORD_FILE=/rehearsal/pass \
		RESTIC_CACHE_DIR=/rehearsal/cache /bin/ksh /rehearsal/backup.sh
}

snapshot() {
	env -i PATH="$PATH" TZ=UTC RESTIC_PASSWORD_FILE="$source/rehearsal/pass" \
		restic -r "$1" --no-cache snapshots --json | jq -er 'max_by(.time).id'
}

inventory() {
	jail "$source" KEYRING_INVENTORY=/rehearsal/inventory /bin/ksh /rehearsal/check-keyring-inventory.sh
}

collect() {
	env -i PATH="$PATH" KYRIAKON_ENV=/dev/null HOME="$work/home" INVENTORY_STORE="$operator" \
		INVENTORY_FETCH_CMD="cat '$source/rehearsal/inventory'" \
		INVENTORY_ALERT_CMD="test ! -e '$work/alert-down' && cat >> '$work/alerts'" \
		/bin/ksh "$repo/scripts/collect-key-inventory.sh" "$@"
}

restore() {
	env -i PATH="$PATH" TZ=UTC HOME="$work/home" GNUPGHOME="$GNUPGHOME" KYRIAKON_ENV=/dev/null \
		RESTIC_REPOSITORY="$1" RESTIC_PASSWORD_FILE="$source/rehearsal/pass" \
		RESTIC_CACHE_DIR="$work/restore-cache" RESTORE_SNAPSHOT_ID="$2" RESTORE_TARGET_ROOT="$3" \
		RESTORE_TEST_REVISION="$revision" RESTORE_RECOVERY_RECORD="$operator/last-good.json" \
		/bin/ksh "$repo/scripts/restore-test.sh"
}

attest() {
	jail "$source" RESTORE_SNAPSHOT_ID="$1" /bin/ksh /rehearsal/seed-keyring.sh --attest "/rehearsal/$2"
}

reconcile() {
	install -m 0600 "$operator/last-good.json" "$1/rehearsal/observation"
	install -m 0600 "$source/rehearsal/$3" "$1/rehearsal/attestation"
	jail "$1" RESTORE_SNAPSHOT_ID="$2" RESTORE_RECOVERY_RECORD=/rehearsal/observation \
		RESTORE_RECOVERY_MANIFEST=/rehearsal/attestation /bin/ksh /rehearsal/seed-keyring.sh --reconcile
}

report_has() {
	jq -e --arg name "$mailbox" --arg fpr "$1" '.complete and any(.accounts[]; .account == $name and .fingerprint == $fpr)' \
		"$operator/last-good.json" >/dev/null
}

start_static() {
	typeset root=$1 socket_dir tries=0
	socket_dir=$root/rehearsal
	cat > "$socket_dir/static.toml" <<EOF
root = "$root/home/www"
httpd_socket = "$socket_dir/http.sock"
gemini_socket = "$socket_dir/gemini.sock"
hosts = "$root/etc/onboard/static-hosts"
[wkd]
virtuals = "$root/etc/mail/virtuals"
keyring_dir = "$root/etc/kyriakon/keys"
EOF
	"$static" --config "$socket_dir/static.toml" > "$work/static.log" 2>&1 &
	static_pid=$!
	until [ -S "$socket_dir/http.sock" ]; do
		tries=$((tries + 1))
		if [ "$tries" -ge 30 ] || ! kill -0 "$static_pid" 2>/dev/null; then
			cat "$work/static.log" >&2
			fail 'restored static responder did not bind'
		fi
		sleep 0.1
	done
}

stop_static() {
	kill "$static_pid"
	wait "$static_pid" || true
	static_pid=''
}

query() { python3 "$helper" query "$1/rehearsal/http.sock" "$2" "$3" "$work/answer.pgp"; }

runtime "$source"
stage "$source" "$(command -v restic)"
stage_source
prepare_drain "$source"
restic_repo=$source/rehearsal/repository
openssl rand -hex 32 > "$source/rehearsal/pass"
jail "$source" RESTIC_REPOSITORY=/rehearsal/repository RESTIC_PASSWORD_FILE=/rehearsal/pass restic --no-cache init
old_fpr=$(jq -er '.mail_key' "$source/var/db/onboard/accounts/$mailbox/account.json")
expect 0 original-drain "$drain" --config "$source/rehearsal/drain.toml"
start_static "$source"
query "$source" "$removed" 200
stop_static
expect 0 original-inventory inventory
expect 0 collector-baseline collect
report_has "$old_fpr"
expect 0 original-backup backup
old_id=$(snapshot "$restic_repo")
# Retention may prune today's earlier snapshot. Preserve the first encrypted repo before the next nightly run.
cp -R "$restic_repo" "$work/older-repo"
printf 'Older encrypted snapshot %s; %s %s\n' "$old_id" "$mailbox" "$old_fpr"

# Advance the source, not the restore. The delivery certificate has no office UID;
# only the signed refresh will make that alias discoverable.
gpg --batch --no-options --pinentry-mode loopback --passphrase '' \
	--quick-generate-key "Restore fixture <$recipient>" ed25519 sign,cert 0 > "$work/keygen.log" 2>&1 || {
	cat "$work/keygen.log" >&2; fail 'could not generate fixture key';
}
new_fpr=$(gpg --batch --no-options --with-colons --list-keys "$recipient" |
	awk -F: '$1 == "fpr" && !found++ { print $10 }')
[ -n "$new_fpr" ] && [ "$new_fpr" != "$old_fpr" ] || fail 'fixture rotation did not change the fingerprint'
gpg --batch --no-options --pinentry-mode loopback --passphrase '' --quick-add-key "$new_fpr" cv25519 encr 0
keyring=$source/etc/kyriakon/keys
store=$source/var/db/onboard
routes=$source/etc/mail/virtuals
account=$store/accounts/$mailbox/account.json
gpg --batch --no-options --armor --export "$new_fpr" > "$keyring/$mailbox.asc"
jq --arg fpr "$new_fpr" '.mail_key = $fpr' "$account" > "$work/account"
install -m 0640 "$work/account" "$account"
awk -v removed="$removed:" '$1 != removed' "$routes" > "$work/virtuals"
install -m 0644 "$work/virtuals" "$routes"
expect 0 changed-drain "$drain" --config "$source/rehearsal/drain.toml"
start_static "$source"
query "$source" "$alias" 404
query "$source" "$removed" 404
stop_static
gpg --batch --no-options --pinentry-mode loopback --passphrase '' --quick-add-uid "$new_fpr" "Restore alias <$alias>"
gpg --batch --no-options --armor --export "$new_fpr" > "$work/refresh.asc"
request=$(python3 "$helper" refresh "$store" "$routes" "$work/refresh.asc" "$mailbox" "$alias" \
	"$source/rehearsal/logins")
expect 0 signed-refresh-drain "$drain" --config "$source/rehearsal/drain.toml"
refresh=$store/accounts/$mailbox/wkd-refresh.json
jq -e --arg request "$request" --arg fpr "$new_fpr" --arg addr "$alias" \
	'.request == $request and .primary == $fpr and .addresses == [$addr] and .authorization != null' "$refresh" >/dev/null || {
	tail -n 10 "$store/journal.jsonl" >&2; fail 'the drain did not accept the signed refresh';
}
gen=$(jq -er '.generation' "$source/home/www/wkd/parish.example/active")
jq -e --arg request "$request" '.wkd_refresh.request == $request' "$account" >/dev/null
refresh_published() {
	jq -se --arg request "$request" --arg name "$mailbox" \
		'any(.[]; .refresh == $request and .account == $name)' \
		"$1/home/www/wkd/parish.example/$2/"*.json >/dev/null
}
refresh_published "$source" "$gen"
start_static "$source"
query "$source" "$alias" 200
query "$source" "$removed" 404
stop_static
# No pending challenge/session belongs in the evidence relied on at recovery.
rm -f "$store/sessions/"*.json "$store/wkd-refresh/"*.result

sleep 1
expect 0 changed-inventory inventory
: > "$work/alert-down"
expect 1 collector-change-alert-unavailable collect
grep -q 'alert delivery failed; kept for retry' "$work/collector-change-alert-unavailable.log"
report_has "$new_fpr"
rm "$work/alert-down"
expect 0 collector-change-alert-retry collect
grep -q 'delivery key inventory changed' "$work/alerts"
jq -se --arg name "$mailbox" --arg old "$old_fpr" --arg new "$new_fpr" '
	length == 2 and .[0].kind == "baseline" and
	any(.[1].replaced[]; .account == $name and .from == $old and .to == $new)' "$operator/history.jsonl" >/dev/null
cp "$operator/last-good.json" "$work/saved-observation"
mv "$source/rehearsal/inventory" "$work/available-report"
expect 1 collector-missed-report collect
grep -q 'inventory fetch failed' "$work/collector-missed-report.log"
cmp -s "$operator/last-good.json" "$work/saved-observation"
mv "$work/available-report" "$source/rehearsal/inventory"
expect 0 collector-report-recovered collect
cmp -s "$operator/last-good.json" "$work/saved-observation"
printf 'Collector retained and retried alert and preserved last good observation across a missed fetch; no baseline edits.\n'

expect 0 changed-backup backup
new_id=$(snapshot "$restic_repo")
[ "$new_id" != "$old_id" ] || fail 'the second encrypted snapshot did not change'
printf 'Current encrypted snapshot %s; observed %s %s\n' "$new_id" "$mailbox" "$new_fpr"
jq -r '.accounts[] | "Observed mailbox \(.account): \(.fingerprint)"' "$operator/last-good.json"
expect 0 source-attests-older-selection attest "$old_id" old-attestation
expect 0 source-attests-current-selection attest "$new_id" current-attestation

scratch_mount "$work/old-test" || fail 'could not mount the older-restore scratch'
expect 1 older-production-restore-refusal restore "$work/older-repo" "$old_id" "$work/old-test"
grep -q 'the snapshot differs from the recovery record' "$work/older-production-restore-refusal.log"
old_root=$work/old-test/$(date +%F)
runtime "$old_root"
pwd_mkdb -p -d "$old_root/etc" "$old_root/etc/master.passwd"
[ -f "$old_root/home/www/wkd/parish.example/active" ] || fail 'older snapshot did not carry a stale active pointer'
expect 1 older-no-git-reconcile-refusal reconcile "$old_root" "$old_id" old-attestation
grep -Fq 'mail/virtuals: restored authority differs' "$work/older-no-git-reconcile-refusal.log"
grep -Fq "$mailbox: the recovery record names $new_fpr and the restored keyring holds $old_fpr" "$work/older-no-git-reconcile-refusal.log"
[ ! -e "$old_root/home/www/wkd/parish.example/active" ] || fail 'older reconciliation kept an active pointer'
start_static "$old_root"
query "$old_root" "$removed" 503
stop_static

scratch_mount "$work/new-test" || fail 'could not mount the restored scratch'
expect 0 current-production-restore restore "$restic_repo" "$new_id" "$work/new-test"
restored=$work/new-test/$(date +%F)
[ ! -e "$restored/home/www/wkd/parish.example/active" ] && [ ! -e "$restored/home/www/wkd/parish.example/$gen" ] ||
	fail 'production restore did not invalidate the previous WKD generation'
runtime "$restored"
pwd_mkdb -p -d "$restored/etc" "$restored/etc/master.passwd"
expect 0 current-no-git-reconcile reconcile "$restored" "$new_id" current-attestation
prepare_drain "$restored"
start_static "$restored"
query "$restored" "$alias" 503
expect 0 restored-drain "$drain" --config "$restored/rehearsal/drain.toml"
new_gen=$(jq -er '.generation' "$restored/home/www/wkd/parish.example/active")
[ "$new_gen" != "$gen" ] || fail 'restore reused the old WKD generation'
query "$restored" "$alias" 200
actual=$(gpg --batch --no-options --with-colons --show-keys "$work/answer.pgp" 2>/dev/null |
	awk -F: '$1 == "fpr" && !found++ { print $10 }')
[ "$actual" = "$new_fpr" ] || fail 'restored alias served the wrong key'
refresh_published "$restored" "$new_gen"
query "$restored" "$removed" 404
stop_static
printf 'Regenerated signed refresh %s: %s -> %s (%s)\n' "$request" "$gen" "$new_gen" "$actual"

# Probe local drift without permitting an invalid key to reach Dovecot or WKD.
keys=$restored/etc/kyriakon/keys
mv "$keys/$mailbox.asc" "$work/correct.asc"
install -m 0644 "$work/correct.asc" "$keys/unexpected.asc"
mv "$keys/curate.asc" "$work/curate.asc"
install -m 0644 "$keys/other-secretary.asc" "$keys/$mailbox.asc"
expect 1 restored-local-drift jail "$restored" KEYRING_INVENTORY=/rehearsal/drift /bin/ksh /rehearsal/check-keyring-inventory.sh
grep -q '^curate: the applied key .* is missing' "$work/restored-local-drift.log"
grep -q "^$mailbox: the account records $new_fpr, the keyring holds" "$work/restored-local-drift.log"
grep -q '^unexpected: the keyring holds a key for a mailbox with no applied record' "$work/restored-local-drift.log"
expect 1 invalid-keyring-reconcile-refusal reconcile "$restored" "$new_id" current-attestation
grep -q 'not reconciled; do not enable mail, WKD or the drain' "$work/invalid-keyring-reconcile-refusal.log"
mv "$work/correct.asc" "$keys/$mailbox.asc"
mv "$work/curate.asc" "$keys/curate.asc"
rm "$keys/unexpected.asc"
expect 0 repaired-local-inventory jail "$restored" KEYRING_INVENTORY=/rehearsal/drift /bin/ksh /rehearsal/check-keyring-inventory.sh
expect 0 repaired-no-git-reconcile reconcile "$restored" "$new_id" current-attestation

install -d -m 0755 "$work/empty/etc/kyriakon" "$work/empty/var/db/onboard/accounts"
printf 'root:*:0:0:Fixture:/root:/bin/ksh\n' > "$work/empty/etc/passwd"
expect 0 genuinely-empty-no-git-install env -i PATH="$PATH" KYRIAKON_ENV=/dev/null GNUPGHOME="$GNUPGHOME" \
	KYRIAKON_REVISION="$revision" STORE_ROOT="$work/empty/var/db/onboard" \
	KEYRING_DIR="$work/empty/etc/kyriakon/keys" KYRIAKON_PASSWD="$work/empty/etc/passwd" \
	/bin/ksh "$repo/scripts/seed-keyring.sh" --empty
[ "$(stat -f '%Su:%Lp' "$work/empty/etc/kyriakon/keys")" = root:755 ] && \
	[ -z "$(ls -A "$work/empty/etc/kyriakon/keys")" ] || fail 'clean install did not create a valid empty keyring'

# A staged binary that will not execute says nothing about delivery, so prove
# the jail can run one as the account the LDA drops to before blaming the LDA.
probe_jail_exec() {
	typeset root=$1 user=$2 ok=0
	printf 'WKD probe: mount flags for the scratch\n' >&2
	mount | grep -F "$work" >&2 || true
	printf 'WKD probe: host exec of the staged env: ' >&2
	if "$root/usr/bin/env" true; then
		printf 'ok\n' >&2
	else
		printf 'failed %s\n' "$?" >&2
	fi
	printf 'WKD probe: ksh inside the jail: ' >&2
	if chroot "$root" /bin/ksh -c 'id'; then
		printf 'ksh ok\n' >&2
	else
		printf 'ksh failed %s\n' "$?" >&2
	fi
	ls -ld "$root/usr/libexec" >&2 2>&1 || true
	if [ -n "$user" ]; then
		chroot -u "$user" "$root" /usr/bin/env /usr/bin/printf '' || ok=1
	else
		chroot "$root" /usr/bin/env /usr/bin/printf '' || ok=1
	fi
	[ "$ok" -eq 0 ] && return 0
	printf 'WKD restore: %s cannot execute /usr/bin/env in the restored tree\n' "${user:-root}" >&2
	stat -f '%Sp %Su:%Sg %z %N' "$root/usr/bin/env" "$root/usr/libexec/ld.so" >&2 2>&1 || true
	ls -ld "$root" "$root/usr" "$root/usr/bin" >&2 2>&1 || true
	mount | grep -F " $root" >&2 || true
	return 1
}

# The real LDA enters the same storage-save plugin as LMTP, but needs no inbound network listener.
stage "$restored" "$lda"
stage "$restored" "$(command -v doveconf)"
stage "$restored" "$encrypt" /usr/local/sbin/kyriakon-encrypt
install -d -m 0755 "$restored/rehearsal/plugins"
install -m 0644 "$plugin" "$restored/rehearsal/plugins/libkyriakon_encrypt_plugin.so"
cat > "$restored/rehearsal/dovecot.conf" <<'DOVECOT'
ssl = no
hostname = delivery.fixture
protocols = none
default_internal_user = fixture-auth
default_login_user = fixture-login
mail_location = maildir:~/Maildir
mail_plugin_dir = /rehearsal/plugins
mail_plugins = kyriakon_encrypt
postmaster_address = postmaster@delivery.fixture
log_path = /dev/stderr
info_log_path = /dev/stderr
DOVECOT
chmod 0644 "$restored/rehearsal/dovecot.conf"
(cd "$restored/dev" && /bin/sh /dev/MAKEDEV fd)
marker='This disposable inbound message must only be present inside the encrypted Maildir envelope.'
printf 'From: sender@delivery.fixture\r\nTo: %s\r\nSubject: recovery rehearsal\r\n\r\n%s\r\n' \
	"$recipient" "$marker" > "$work/message"
probe_jail_exec "$restored" '' || fail 'the restored tree cannot execute a staged binary as root'
probe_jail_exec "$restored" nobody || fail 'the restored tree cannot execute a staged binary as nobody'
printf 'WKD probe: restored keyring on the host:\n' >&2
ls -ld "$restored/etc/kyriakon" "$restored/etc/kyriakon/keys" >&2 2>&1 || true
ls -l "$restored"/etc/kyriakon/keys/*.asc >&2 2>&1 || true
printf 'WKD probe: restored keyring inside the jail as nobody:\n' >&2
chroot -u nobody "$restored" /bin/ksh -c \
	'ls -ld /etc /etc/kyriakon /etc/kyriakon/keys; ls -l /etc/kyriakon/keys' >&2 2>&1 || true
expected_route=$(awk -v addr="$recipient:" '$1 == addr { print $2 }' "$restored/etc/mail/virtuals")
[ "$expected_route" = "$mailbox" ] || fail 'delivered fixture alias did not resolve from restored virtuals'
expect 0 restored-inbound-dovecot env -i PATH="$PATH" /usr/sbin/chroot -u nobody "$restored" \
	/usr/bin/env -i PATH="$PATH" HOME="/home/$mailbox" USER="$mailbox" LOGNAME="$mailbox" \
	LD_LIBRARY_PATH=/usr/local/lib:/usr/local/lib/dovecot:/usr/X11R6/lib \
	"$lda" -k -e -c /rehearsal/dovecot.conf \
	-f sender@delivery.fixture -a "$recipient" -r "$mailbox@delivery.fixture" < "$work/message"
set -- "$restored/home/$mailbox/Maildir/new/"*
[ "$#" -eq 1 ] && [ -f "$1" ] || fail 'Dovecot did not save exactly one fixture message'
if grep -qF "$marker" "$1"; then fail 'plaintext appeared in Maildir'; fi
python3 "$helper" ciphertext "$1" "$work/ciphertext.asc"
gpg --batch --no-options --status-fd 3 --decrypt "$work/ciphertext.asc" \
	> "$work/decrypted" 2> "$work/decrypt.log" 3> "$work/decrypt.status" || {
	cat "$work/decrypt.log" >&2; fail 'fixture private key could not decrypt the stored message';
}
grep -Eq "^\[GNUPG:\] DECRYPTION_KEY [0-9A-F]+ $new_fpr " "$work/decrypt.status"
grep -qF "$marker" "$work/decrypted"
printf 'Restored inbound Maildir ciphertext decrypted with expected fixture fingerprint %s.\n' "$new_fpr"
printf 'WKD restore rehearsal passed. Collector ran outside the mail chroot on the same VM; delivery used LDA, not SMTP/LMTP.\n'
