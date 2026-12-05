#!/bin/ksh
# Sourced by rehearse-wkd-restore.sh on the isolated OpenBSD VM.
# shellcheck disable=SC2154 # The caller provides the fixture paths and account.
set -euo pipefail

restored_smtpd_pid=''
restored_dovecot_pid=''

stop_restored_mail() {
	typeset pid
	for pid in "$restored_smtpd_pid" "$restored_dovecot_pid"; do
		[ -n "$pid" ] || continue
		kill "$pid" 2>/dev/null || true
		wait "$pid" 2>/dev/null || true
	done
	restored_smtpd_pid=''
	restored_dovecot_pid=''
}

restored_mail_failure() {
	typeset log
	for log in "$work/restored-smtpd.log" "$work/restored-dovecot.log"; do
		printf '\n--- %s ---\n' "${log##*/}" >&2
		cat "$log" >&2
	done
	fail "$1"
}

prove_restored_mail() {
	typeset bin password queue_key smtp_port=25266 imap_port=14366 actual
	typeset marker account uid gid
	marker="WKD-restore-plaintext-$(openssl rand -hex 16)"
	stage "$restored" /usr/sbin/smtpd
	# Releases sharing the smtpd executable have no separate subprocess binaries.
	for bin in /usr/libexec/smtpd-*; do
		[ -e "$bin" ] || continue
		stage "$restored" "$bin"
	done
	stage "$restored" /usr/libexec/mail.lmtp
	stage "$restored" /usr/local/sbin/dovecot
	stage "$restored" /usr/local/bin/doveconf
	# Dovecot validates helpers for its default services at startup,
	# including the health-check script even with only IMAP and LMTP enabled.
	for bin in /usr/local/libexec/dovecot/*; do
		[ -f "$bin" ] || continue
		stage "$restored" "$bin"
	done
	stage "$restored" /usr/local/lib/dovecot/libssl_iostream_openssl.so
	stage "$restored" "$encrypt" /usr/local/sbin/kyriakon-encrypt
	stage "$restored" /sbin/ldconfig
	install -d -m 0755 "$restored/rehearsal/plugins" "$restored/var/run" "$restored/var/spool"
	install -d -m 0555 "$restored/var/empty"
	chmod 0755 "$restored/var" "$restored/etc/mail"
	# The daemon drops LD_LIBRARY_PATH before starting its child services.
	jail "$restored" /sbin/ldconfig /usr/local/lib /usr/local/lib/dovecot
	install -m 0644 "$plugin" "$restored/rehearsal/plugins/libkyriakon_encrypt_plugin.so"
	(cd "$restored/dev" && /bin/sh /dev/MAKEDEV fd)
	# Default sockets refer to the package accounts, independently of login settings.
	for account in _smtpd _smtpq _dovecot _dovenull; do
		uid=$(id -u "$account")
		gid=$(id -g "$account")
		printf '%s:*:%s:%s::0:0:Fixture service:/var/empty:/sbin/nologin\n' "$account" "$uid" "$gid" \
			>> "$restored/etc/master.passwd"
		printf '%s:*:%s:\n' "$account" "$gid" >> "$restored/etc/group"
	done
	pwd_mkdb -p -d "$restored/etc" "$restored/etc/master.passwd"
	printf '127.0.0.1 delivery.fixture localhost\n' > "$restored/etc/hosts"
	printf 'delivery.fixture\n' > "$restored/etc/mail/mailname"

	queue_key=$(openssl rand -hex 16)
	{
		printf 'listen on 127.0.0.1 port %s\n' "$smtp_port"
		grep -E '^table (mail_domains|virtuals) |^action "local_mail" |^match from any for domain <mail_domains> action "local_mail"$' \
			"$repo/openbsd/etc/smtpd.conf"
		printf 'queue encryption "%s"\n' "$queue_key"
	} > "$restored/rehearsal/smtpd.conf"
	password=$(openssl rand -hex 24)
	printf '%s\n' "$password" > "$work/imap.password"
	printf '%s:%s\n' "$mailbox" "$password" > "$restored/rehearsal/imap.passwd"
	chown _dovecot "$restored/rehearsal/imap.passwd"
	# Keep passwd userdb, the LMTP socket and the storage settings; use only fixture IMAP credentials.
	awk '/^ssl/ { next }
		/^[[:space:]]*driver = bsdauth$/ {
			print "  driver = passwd-file\n  args = scheme=PLAIN /rehearsal/imap.passwd"
			next
		}
		{ print }' "$repo/openbsd/dovecot/dovecot.conf" > "$restored/rehearsal/dovecot.conf"
	cat >> "$restored/rehearsal/dovecot.conf" <<DOVECOT
hostname = delivery.fixture
listen = 127.0.0.1
ssl = no
disable_plaintext_auth = no
mail_plugin_dir = /rehearsal/plugins
postmaster_address = postmaster@delivery.fixture
log_path = /dev/stderr
info_log_path = /dev/stderr
service imap-login {
  inet_listener imap {
    port = $imap_port
  }
  inet_listener imaps {
    port = 0
  }
}
DOVECOT
	expect 0 restored-smtpd-config jail "$restored" /usr/sbin/smtpd -n -f /rehearsal/smtpd.conf
	expect 0 restored-dovecot-config jail "$restored" /usr/local/bin/doveconf -c /rehearsal/dovecot.conf -n
	# Direct startup does not inherit the packaged dovecot login class.
	(
		ulimit -n 1024 || fail 'cannot set the Dovecot package descriptor limit'
		exec env -i PATH="$PATH" LC_ALL=C TZ=UTC \
			/usr/sbin/chroot "$restored" /usr/local/sbin/dovecot -F -c /rehearsal/dovecot.conf
	) > "$work/restored-dovecot.log" 2>&1 &
	restored_dovecot_pid=$!
	env -i PATH="$PATH" LC_ALL=C TZ=UTC /usr/sbin/chroot "$restored" \
		/usr/sbin/smtpd -dv -f /rehearsal/smtpd.conf > "$work/restored-smtpd.log" 2>&1 &
	restored_smtpd_pid=$!
	python3 "$repo/.github/rehearse-wkd-mail.py" "$smtp_port" "$imap_port" "$recipient" "$mailbox" \
		"$marker" "$restored/home/$mailbox/Maildir" "$work" || restored_mail_failure 'SMTP/LMTP/IMAP proof failed'
	python3 "$helper" ciphertext "$work/maildir-message" "$work/maildir-ciphertext.asc" ||
		restored_mail_failure 'Maildir did not contain the expected encrypted envelope'
	python3 "$helper" ciphertext "$work/imap-message" "$work/imap-ciphertext.asc" ||
		restored_mail_failure 'IMAP did not return the expected encrypted envelope'
	tr -d '\r' < "$work/imap-ciphertext.asc" > "$work/imap-ciphertext.lf"
	tr -d '\r' < "$work/maildir-ciphertext.asc" > "$work/maildir-ciphertext.lf"
	cmp "$work/maildir-ciphertext.lf" "$work/imap-ciphertext.lf" ||
		restored_mail_failure 'IMAP ciphertext differs from Maildir ciphertext'
	gpg --batch --no-options --status-fd 3 --decrypt "$work/imap-ciphertext.asc" \
		> "$work/decrypted" 2> "$work/decrypt.log" 3> "$work/decrypt.status" || {
		cat "$work/decrypt.log" >&2
		fail 'fixture private key could not decrypt the IMAP ciphertext'
	}
	actual=$(awk '$1 == "[GNUPG:]" && $2 == "DECRYPTION_KEY" { print $4 }' "$work/decrypt.status")
	[ "$actual" = "$new_fpr" ] || fail "IMAP decryption fingerprint $actual (expected $new_fpr)"
	tr -d '\r' < "$work/decrypted" > "$work/decrypted.lf"
	grep -qFx "$marker" "$work/decrypted.lf" ||
		fail 'fixture body was not recovered from the encrypted IMAP message'
	printf 'IMAP and Maildir ciphertext match; decrypted with restored primary fingerprint %s.\n' "$actual"
	grep -F "user=$mailbox " "$work/restored-smtpd.log" | grep -F 'result=Ok stat=Delivered' ||
		restored_mail_failure "smtpd did not report successful LMTP delivery for $mailbox"
	stop_restored_mail
}
