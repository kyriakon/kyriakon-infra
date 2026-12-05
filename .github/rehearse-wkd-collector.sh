#!/bin/ksh
# Sourced by the OpenBSD restore rehearsal. Only the two coordination sockets use rtable 0.
# shellcheck disable=SC2154 # globals come from rehearse-wkd-restore.sh
set -euo pipefail

collector_account=''
collector_group=''
collector_sshd_pid=''

collector_request() {
	typeset endpoint=$1
	shift
	route -T 0 exec curl --silent --show-error --fail --noproxy '*' \
		--connect-timeout 5 --max-time 70 --request POST "$@" "http://${WKD_COLLECTOR_HOST:?}:41666/$endpoint"
}

start_offbox_collector() {
	typeset kind key home=$work/collector-home
	case "$source" in
	*"'"* | *$'\n'*) fail 'unsupported inventory path for the fixture SSH command' ;;
	esac
	groupadd wkdcollector || fail 'could not add the inventory SSH group'
	collector_group=wkdcollector
	# OpenSSH invokes the login executable with -c; it must never interpret client commands.
	# The SSH account can cross the scratch root, but cannot list it.
	chgrp "$collector_group" "$work"
	chmod 0710 "$work"
	install -d -m 0750 -g "$collector_group" "$home"
	printf '%s\n' '#!/bin/sh' "exec /bin/cat '$source/rehearsal/inventory'" > "$work/collector-command"
	install -m 0550 -g "$collector_group" "$work/collector-command" "$home/read-inventory"
	useradd -d "$home" -g "$collector_group" -p '*' -s "$home/read-inventory" wkdcollector ||
		fail 'could not add the inventory SSH account'
	collector_account=wkdcollector
	ssh-keygen -q -t ed25519 -N '' -C wkd-rehearsal -f "$work/collector-host"
	collector_request register --data-binary "@$work/collector-host.pub" > "$work/collector-client.pub" ||
		fail 'could not pin the guest host key on the runner'
	read -r kind key _ < "$work/collector-client.pub" || fail 'runner did not provide a client key'
	[ "$kind" = ssh-ed25519 ] || fail 'runner did not provide an Ed25519 public key'
	ssh-keygen -lf "$work/collector-client.pub" >/dev/null || fail 'invalid client public key from the runner'
	printf 'restrict,from="%s" %s %s\n' "$WKD_COLLECTOR_HOST" "$kind" "$key" > "$home/authorized_keys"
	chgrp "$collector_group" "$home/authorized_keys"
	chmod 0640 "$home/authorized_keys"
	su -s /bin/test "$collector_account" -r "$home/authorized_keys" ||
		fail 'inventory SSH account cannot read its authorized key'

	# Ignore system sshd config and credentials; this daemon serves only the fixture report.
	route -T 0 exec /usr/sbin/sshd -4 -D -e -f /dev/null -p 41667 -h "$work/collector-host" \
		-o "PidFile=$work/collector-sshd.pid" -o "AuthorizedKeysFile=$home/authorized_keys" \
		-o AllowUsers=wkdcollector -o PermitRootLogin=no -o AuthenticationMethods=publickey \
		-o DisableForwarding=yes -o PermitTTY=no -o PermitUserRC=no \
		-o "ForceCommand=$home/read-inventory" > "$work/collector-sshd.log" 2>&1 &
	collector_sshd_pid=$!
	for _ in 1 2 3 4 5; do
		[ ! -s "$work/collector-sshd.pid" ] || return 0
		kill -0 "$collector_sshd_pid" 2>/dev/null || break
		sleep 1
	done
	[ ! -s "$work/collector-sshd.pid" ] || return 0
	cat "$work/collector-sshd.log" >&2
	fail 'fixture inventory SSH daemon did not start'
}

collect() {
	typeset alert=up snapshot file destination result reply=$work/collector-response.json
	[ ! -e "$work/alert-down" ] || alert=down
	snapshot=$source/rehearsal/inventory
	if [ -f "$snapshot" ]; then
		chgrp "$collector_group" "$snapshot" || fail 'could not set the fixture report group'
		chmod 0640 "$snapshot" || fail 'could not grant read-only access to the fixture report'
	fi
	collector_request "collect/alert-$alert" > "$reply" || fail 'could not run the collector on the runner'
	result=$(jq -er '.exit | select(. == 0 or . == 1 or . == 2)' "$reply") || fail 'invalid off-box collector exit status'
	jq -erj '.output | strings' "$reply" || fail 'invalid off-box collector output'
	mkdir -p "$operator" || fail 'could not create the evidence snapshot directory'
	for file in last-good.json history.jsonl alerts; do
		case "$file" in
		alerts) destination=$work/$file ;;
		*) destination=$operator/$file ;;
		esac
		if jq -e --arg file "$file" '.files[$file] == null' "$reply" >/dev/null; then
			rm -f "$destination" || fail "could not remove the old snapshot: $file"
		else
			jq -erj --arg file "$file" '.files[$file] | strings' "$reply" > "$destination.new" ||
				fail "could not extract off-box collector evidence: $file"
			chmod 0400 "$destination.new" || fail "could not make off-box collector evidence read-only: $file"
			mv -f "$destination.new" "$destination" || fail "could not refresh off-box collector evidence: $file"
		fi
	done
	return "$result"
}

stop_offbox_collector() {
	if [ -n "$collector_sshd_pid" ]; then
		kill "$collector_sshd_pid" 2>/dev/null || true
		wait "$collector_sshd_pid" 2>/dev/null || true
		collector_sshd_pid=''
	fi
	if [ -n "$collector_account" ]; then
		userdel -p false "$collector_account" || printf 'WKD restore: could not remove the inventory SSH account\n' >&2
		collector_account=''
	fi
	if [ -n "$collector_group" ]; then
		groupdel "$collector_group" || printf 'WKD restore: could not remove the inventory SSH group\n' >&2
		collector_group=''
	fi
}
