#!/bin/ksh
# shellcheck disable=SC2034 # Shared variables consumed by the pinned fixture helpers.
# Ephemeral OpenBSD VM, private routing domain. No pf changes or external recipients.
set -euo pipefail
umask 077
export PATH=/usr/local/bin:/usr/local/sbin:/usr/bin:/usr/sbin:/bin:/sbin LC_ALL=C TZ=UTC
fail() { echo "$*" >&2; exit 1; }
[ "$(uname -s)" = OpenBSD ] && [ "$(id -u)" = 0 ] && [ "$(id -R)" = 66 ] || fail 'Expected isolated guest'
for family in inet inet6; do
    routes=$(route -n show "-$family")
    printf '%s\n' "$routes" | awk '$1 == "default" {exit 1}' || fail 'Default route in test network'
done
repo=$PWD
revision=cb2a0fd175ae20870790d6d5ea3e0494bec893b6
work=$(mktemp -d /tmp/inbound.XXXXXXXX)
restored=$work/mail
jail_roots=$work/roots
mfs_mounts=$work/mounts
: > "$mfs_mounts"
export GNUPGHOME="$work/gpg"
mkdir "$GNUPGHOME"
encrypt=$repo/kyriakon-encrypt/target/release/kyriakon-encrypt
plugin=$repo/dovecot-plugin/libkyriakon_encrypt_plugin.so
# shellcheck disable=SC1091
. .github/stage.inc
# shellcheck disable=SC1091
. .github/daemons.inc
grey=''
cleanup() {
    stop_restored_mail
    if [ -n "$grey" ]; then kill "$grey" 2>/dev/null || true; fi
    gpgconf --kill all || true
    tail -r "$mfs_mounts" | while read -r p; do umount "$p" || exit 1; done || return 1
    rm -rf "$work"
}
trap cleanup EXIT
echo "Guest $(uname -r), Dovecot $(dovecot --version)"
# A direct connection to spamd models the non-exempt first-contact branch.
# Leave its timing defaults intact. No firewall redirect or whitelist manipulation.
[ ! -e /etc/mail/spamd.alloweddomains ] || fail 'Unexpected nonempty guest configuration'
/usr/libexec/spamd -d -l 192.0.2.66 -p 18025 >"$work/spamd.log" 2>&1 &
grey=$!
sleep 2
kill -0 "$grey" || { tail -5 "$work/spamd.log"; fail 'spamd failed'; }
python3 .github/inbound.py grey
scratch_mount "$restored"
runtime "$restored"
mailbox=fixture-reader
recipient=reader@inbox.example
install -d -m 0755 "$restored/home" "$restored/etc/mail" "$restored/etc/kyriakon" "$restored/etc/kyriakon/keys"
gid=$(id -g nobody)
install -d -m 0700 -o 4101 -g "$gid" "$restored/home/$mailbox"
printf 'wheel:*:0:root\nfixture:*:%s:\n' "$gid" > "$restored/etc/group"
printf 'root:*:0:0::0:0:Fixture root:/root:/bin/ksh\nfixture-reader:*:4101:%s::0:0:Fixture:/home/fixture-reader:/sbin/nologin\n' "$gid" > "$restored/etc/master.passwd"
printf 'inbox.example\n' > "$restored/etc/mail/mail_domains"
printf '%s: fixture-reader\n' "$recipient" office@inbox.example > "$restored/etc/mail/virtuals"
chmod 0755 "$restored/etc" "$restored/home"
chmod 0644 "$restored/etc/group"
pwd_mkdb -p -d "$restored/etc" "$restored/etc/master.passwd"
chmod 0644 "$restored/etc/mail/"{mail_domains,virtuals}
gpg --batch --pinentry-mode loopback --passphrase '' --quick-generate-key "Fixture <$recipient>" ed25519 sign,cert 0
fpr=$(gpg --batch --with-colons --list-keys "$recipient" | awk -F: '$1=="fpr"{print $10;exit}')
gpg --batch --pinentry-mode loopback --passphrase '' --quick-add-key "$fpr" cv25519 encr 0
gpg --batch --armor --export "$fpr" > "$restored/etc/kyriakon/keys/fixture-reader.asc"
chmod 0644 "$restored/etc/kyriakon/keys/fixture-reader.asc"
prove_restored_mail
python3 .github/inbound.py direct "$work" || restored_mail_failure 'direct route failed'
grep -q 'result=Ok stat=Delivered' "$work/restored-smtpd.log" || fail 'No LMTP delivery'
