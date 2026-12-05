#!/bin/ksh
# check-wkd-readiness.sh: report which mail domains can serve direct WKD now.
#
# Runs ON the box as root, by hand, before an operator enables a WKD scope. It
# changes nothing. Production stays disabled until the release checklist in
# docs/runbook.md is recorded, so this is the read-only check that says which
# scopes are ready and why the rest are not.
#
# The applicable set is the platform apex and every hosted group domain the
# store names. Each domain is decided on its own: a group whose advanced name
# resolves, whose vhost has not landed or whose TLS is not current is reported
# and the next domain is still checked. One not-ready group never gates another.
#
# Per domain, four facts:
#
#   dns        the apex has an A or AAAA record, so TLS has somewhere to go.
#   advanced   openpgpkey.<domain> has no A or AAAA. Advanced WKD answers from
#              that name; a wildcard or a stale record would make clients try it
#              and get the platform's catch-all instead of this domain's keys.
#              The apex zone excludes it with an explicit `openpgpkey TXT ""`
#              node. A hosted domain's zone is the customer's, so a wildcard
#              there is the collision this check names for the operator.
#   vhost      a hosted domain's generated block exists and listens on the
#              loopback, which is what the drain's own readiness gate reads.
#              The apex is the tracked httpd.conf and is not re-checked here.
#   reserved   /.well-known/openpgpkey is still the responder's path, not the
#              member site's. The tracked apex httpd.conf and every generated
#              group vhost carry the two location blocks unconditionally, so a
#              marker withdrawal (a scoped or global WKD rollback) returns the
#              namespace to 404 and leaves it reserved. This check verifies
#              those blocks are present and that the live answer is an empty
#              binary policy or an empty miss, with Cache-Control: no-store.
#
# Env (defaults are the box's own):
#   STORE_ROOT              group records (default /var/db/onboard)
#   KYRIAKON_PUBLIC_ROOT    WKD trees (default /home/www)
#   KYRIAKON_GROUP_CONF_DIR generated group vhosts (default /etc/httpd.d)
#   KYRIAKON_HTTPD_CONF     apex httpd config (default /etc/httpd.conf)
#   KYRIAKON_RESOLVER       dig(1) (default dig)
#   KYRIAKON_CURL           curl(1) (default curl)
#   WKD_HTTP_TIMEOUT        seconds per request (default 10)
#
# Usage:
#   doas ksh check-wkd-readiness.sh
#   ksh check-wkd-readiness.sh --self-test
#
# Exit: 0 every applicable domain is ready; 1 at least one is not ready;
#       2 the check could not run.

set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
if [ ! -f "$script_dir/lib.sh" ]; then
	printf '%s: lib.sh is not in %s. Install the two files together.\n' \
		"$0" "$script_dir" >&2
	exit 2
fi
# shellcheck disable=SC1091 # resolves at runtime from this script's directory
. "$script_dir/lib.sh"

store_root="${STORE_ROOT:-$KYRIAKON_STORE_ROOT}"
public_root="${KYRIAKON_PUBLIC_ROOT:-/home/www}"
group_conf_dir="${KYRIAKON_GROUP_CONF_DIR:-/etc/httpd.d}"
httpd_conf="${KYRIAKON_HTTPD_CONF:-/etc/httpd.conf}"
resolver="${KYRIAKON_RESOLVER:-dig}"
curl_bin="${KYRIAKON_CURL:-curl}"
timeout_s="${WKD_HTTP_TIMEOUT:-10}"
platform=kyriakon.net
namespace='/.well-known/openpgpkey'

usage() {
	cat <<'EOF'
usage: check-wkd-readiness.sh [--self-test]

  (no argument)  report per-domain DNS, TLS and namespace readiness
  --self-test    run the local fixtures (no network, writes only under TMPDIR)
EOF
}

die() {
	printf '%s: %s\n' "$0" "$1" >&2
	exit 2
}

# valid_domain mirrors the drain's hosted-domain grammar. A name the store should
# never hold is skipped rather than reported as a domain to enable.
valid_domain() {
	printf '%s' "$1" | grep -Eq '^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$' &&
		[ "${#1}" -le 253 ]
}

# DNS errors are not evidence that an advanced name has no address.
lookup() {
	typeset out status
	if ! out=$("$resolver" +noall "$1" "$2" +comments +answer +time=2 +tries=1); then
		printf '  dns: the %s lookup for %s failed\n' "$1" "$2" >&2
		return 1
	fi
	status=$(printf '%s\n' "$out" | awk '/^;; ->>HEADER<<-/ { sub(/,$/, "", $6); print $6; exit }')
	case "$status" in
	NOERROR|NXDOMAIN) ;;
	*)
		printf '  dns: the %s lookup for %s returned %s\n' "$1" "$2" "${status:-no status}" >&2
		return 1
		;;
	esac
	printf '%s\n' "$out" | awk -v type="$1" '$3 == "IN" && $4 == type { print $5 }'
}

# reserved_blocks <file>: the two location blocks the namespace needs are
# present. httpd uses the first matching location, so their absence is the site's
# catch-all answering instead.
reserved_blocks() {
	typeset file="$1"
	[ -f "$file" ] || return 1
	grep -qF "location \"$namespace\"" "$file" &&
		grep -qF "location \"$namespace/*\"" "$file"
}

# ready_domain <domain>: 0 when every applicable fact holds. Prints one line per
# failure so the operator sees all of them, not the first.
ready_domain() {
	typeset domain="$1" rc=0 url body headers code http_rc enabled_dir expected
	typeset apex advanced conf

	if ! apex=$(lookup A "$domain" && lookup AAAA "$domain"); then
		rc=1
	elif [ -z "$apex" ]; then
		printf '  dns: %s has no A or AAAA record\n' "$domain"
		rc=1
	fi

	if ! advanced=$(lookup A "openpgpkey.$domain" && lookup AAAA "openpgpkey.$domain"); then
		rc=1
	elif [ -n "$advanced" ]; then
		printf '  advanced: openpgpkey.%s resolves (%s), and direct WKD needs it absent\n' \
			"$domain" "$(printf '%s\n' "$advanced" | paste -sd ' ' -)"
		if [ "$domain" = "$platform" ]; then
			# shellcheck disable=SC2016 # the TXT value is literal text
			printf '    the apex zone excludes it with `openpgpkey IN TXT ""`; keep that node and remove any wildcard that answers the name\n'
		else
			# shellcheck disable=SC2016 # the TXT value is literal text
			printf '    the domain owner must publish an explicit `openpgpkey TXT ""` node (or remove the wildcard) before this scope is enabled\n'
		fi
		rc=1
	fi

	if [ "$domain" != "$platform" ]; then
		conf="$group_conf_dir/$domain.conf"
		if [ ! -f "$conf" ]; then
			printf '  vhost: %s does not exist; run scripts/provision-group-web.sh after the certificate lands\n' "$conf"
			rc=1
		elif ! grep -qF 'listen on 127.0.0.1 port 8080' "$conf"; then
			printf '  vhost: %s has no loopback block; the certificate has not landed\n' "$conf"
			rc=1
		fi
	fi

	if [ "$domain" = "$platform" ]; then conf="$httpd_conf"; else conf="$group_conf_dir/$domain.conf"; fi
	if ! reserved_blocks "$conf"; then
		printf '  reserved: %s does not carry both %s location blocks, so the site catch-all could answer\n' \
			"$conf" "$namespace"
		rc=1
	fi

	enabled_dir="$public_root/wkd/$domain"
	expected=404
	if [ -f "$public_root/wkd/$platform/enabled" ] && [ -f "$enabled_dir/enabled" ] &&
		[ ! -f "$enabled_dir/disabled" ]; then
		expected=200
	fi
	url="https://$domain$namespace/policy"
	body="$tmp/$domain.body"
	headers="$tmp/$domain.headers"
	if code=$("$curl_bin" -q -sS --noproxy '*' -o "$body" -D "$headers" -w '%{http_code}' \
		--max-time "$timeout_s" "$url" 2>"$tmp/$domain.err"); then
		http_rc=0
	else
		http_rc=$?
	fi
	if [ "$http_rc" -ne 0 ]; then
		printf '  tls: %s did not answer over HTTPS (curl exit %s): %s\n' \
			"$domain" "$http_rc" "$(tr -d '\n' <"$tmp/$domain.err")"
		rc=1
	elif [ "$code" != "$expected" ] || [ -s "$body" ] || ! awk '
		tolower($1) == "content-type:" && tolower($2) ~ /^application\/octet-stream\r?$/ { binary = 1 }
		tolower($1) == "cache-control:" && tolower($2) ~ /^no-store\r?$/ { uncached = 1 }
		END { exit !(binary && uncached) }
	' "$headers"; then
		printf '  reserved: %s returned HTTP %s; expected an empty binary %s with Cache-Control: no-store\n' \
			"$namespace" "$code" "$expected"
		rc=1
	fi
	return "$rc"
}

check() {
	typeset domains domain rc=0 failures=0 dir
	domains="$tmp/domains"
	: >"$domains"
	printf '%s\n' "$platform" >>"$domains"
	for dir in "$store_root"/groups/*/group.json; do
		[ -e "$dir" ] || continue
		domain=${dir%/group.json}
		domain=${domain##*/}
		[ "$domain" = "$platform" ] && continue
		valid_domain "$domain" || continue
		if ! out=$(jq -er '.domain' "$dir") || [ "$out" != "$domain" ]; then
			printf 'NOT READY %s\n  group record does not name this domain: %s\n' "$domain" "$dir"
			failures=$((failures + 1))
			continue
		fi
		printf '%s\n' "$domain" >>"$domains"
	done
	while read -r domain; do
		if [ -f "$public_root/wkd/$domain/disabled" ]; then
			# Still check it so the operator can tell when it is safe to re-enable.
			printf 'disabled %s\n' "$domain"
		fi
		if out=$(ready_domain "$domain" 2>&1); then
			printf 'ready %s\n' "$domain"
		else
			printf 'NOT READY %s\n%s\n' "$domain" "$out"
			failures=$((failures + 1))
		fi
	done <"$domains"
	[ "$failures" -eq 0 ] || rc=1
	return "$rc"
}

# --- self-test: the decisions against a stubbed resolver and client -----------
self_test() {
	typeset fix="$tmp/self"
	mkdir -p "$fix/bin" "$fix/dig" "$fix/curl" "$fix/store/groups" "$fix/host" "$fix/public/wkd"

	# Each fixture query reports a DNS status and any answer records.
	cat >"$fix/bin/dig" <<'EOF'
#!/bin/ksh
# +noall <type> <name> +comments +answer +time=2 +tries=1
type=$2
name=$3
status=NOERROR
[ ! -f "$SELFTEST_DIG/status.$name" ] || status=$(cat "$SELFTEST_DIG/status.$name")
printf ';; ->>HEADER<<- opcode: QUERY, status: %s, id: 1\n' "$status"
if [ -f "$SELFTEST_DIG/$type.$name" ]; then
	printf '%s. 60 IN %s %s\n' "$name" "$type" "$(cat "$SELFTEST_DIG/$type.$name")"
fi
exit 0
EOF
	# curl answers from a file per domain: code, exit status, headers and body.
	cat >"$fix/bin/curl" <<'EOF'
#!/bin/ksh
out=/dev/null
headers=/dev/null
url=""
while [ "$#" -gt 0 ]; do
	case "$1" in
	-o) out=$2; shift ;;
	-D) headers=$2; shift ;;
	--max-time) shift ;;
	-w) shift ;;
	-*) ;;
	*) url=$1 ;;
	esac
	shift
done
host=${url#https://}
host=${host%%/*}
cp "$SELFTEST_CURL/$host.body" "$out" 2>/dev/null || : >"$out"
cp "$SELFTEST_CURL/$host.headers" "$headers" 2>/dev/null ||
	printf 'Content-Type: application/octet-stream\r\nCache-Control: no-store\r\n' >"$headers"
[ -f "$SELFTEST_CURL/$host.rc" ] && exit "$(cat "$SELFTEST_CURL/$host.rc")"
cat "$SELFTEST_CURL/$host.code" 2>/dev/null || printf '404'
exit 0
EOF
	chmod 755 "$fix/bin/dig" "$fix/bin/curl"
	export SELFTEST_DIG="$fix/dig" SELFTEST_CURL="$fix/curl"
	store_root="$fix/store"
	public_root="$fix/public"
	group_conf_dir="$fix/host"
	httpd_conf="$fix/httpd.conf"
	resolver="$fix/bin/dig"
	curl_bin="$fix/bin/curl"

	# The apex is served by the tracked httpd.conf, whose namespace blocks are
	# present; the group vhosts are the generated shape.
	cat >"$fix/httpd.conf" <<EOF
server "kyriakon.net" {
	location "$namespace" { no log }
	location "$namespace/*" { no log }
}
EOF
	typeset d
	for d in parish.example other.example pending.example site.example; do
		mkdir -p "$fix/store/groups/$d" "$fix/public/wkd/$d"
		printf '{"domain":"%s"}\n' "$d" >"$fix/store/groups/$d/group.json"
		printf '203.0.113.12' >"$fix/dig/A.$d"
		cat >"$fix/host/$d.conf" <<EOF
server "$d" {
	listen on 127.0.0.1 port 8080
	location "$namespace" { no log }
	location "$namespace/*" { no log }
}
EOF
		printf '404' >"$fix/curl/$d.code"
	done
	rm -f "$fix/host/pending.example.conf"
	printf '203.0.113.9' >"$fix/dig/A.openpgpkey.other.example"
	printf '2001:db8::9' >"$fix/dig/AAAA.openpgpkey.other.example"
	printf '%s' '203.0.113.10' >"$fix/dig/A.kyriakon.net"
	printf '200' >"$fix/curl/site.example.code"
	printf 'Content-Type: text/html\r\n' >"$fix/curl/site.example.headers"

	fail=0
	assert_eq() {
		if [ "$2" = "$3" ]; then
			printf 'ok: %s\n' "$1"
		else
			printf 'FAIL: %s: expected [%s], got [%s]\n' "$1" "$2" "$3"
			fail=1
		fi
	}
	assert_has() {
		case "$3" in
		*"$2"*)
			printf 'ok: %s\n' "$1"
			;;
		*)
			printf 'FAIL: %s: does not contain [%s]:\n%s\n' "$1" "$2" "$3"
			fail=1
			;;
		esac
	}
	assert_hasnt() {
		case "$3" in
		*"$2"*)
			printf 'FAIL: %s: should not contain [%s]:\n%s\n' "$1" "$2" "$3"
			fail=1
			;;
		*)
			printf 'ok: %s\n' "$1"
			;;
		esac
	}
	run() {
		: >"$fix/out"
		if ( check ) >"$fix/out" 2>&1; then rc=0; else rc=$?; fi
		out=$(cat "$fix/out")
	}

	run
	assert_eq 'one colliding group is a failure' 1 "$rc"
	assert_has 'the ready group is still reported ready' 'ready parish.example' "$out"
	assert_has 'the colliding group is named' 'NOT READY other.example' "$out"
	assert_has 'and the exclusion the owner must publish' 'openpgpkey TXT ""' "$out"
	assert_has 'A and AAAA records print separately' '203.0.113.9 2001:db8::9' "$out"
	assert_has 'a missing vhost is named' 'NOT READY pending.example' "$out"
	assert_hasnt 'the colliding group does not gate the ready one' \
		'NOT READY parish.example' "$out"

	# The apex alone is ready: its advanced name is excluded by the zone.
	rm -rf "$fix/store/groups"/* "$fix/host/other.example.conf"
	mkdir -p "$fix/store/groups"
	printf '203.0.113.10' >"$fix/dig/A.kyriakon.net"
	rm -f "$fix/dig/A.openpgpkey.other.example"
	run
	assert_eq 'the apex alone is ready' 0 "$rc"
	assert_has 'and is reported' 'ready kyriakon.net' "$out"

	# A working enabled policy uses mixed-case HTTP headers on base awk.
	mkdir -p "$fix/public/wkd/kyriakon.net"
	: >"$fix/public/wkd/kyriakon.net/enabled"
	printf '200' >"$fix/curl/kyriakon.net.code"
	run
	assert_eq 'an enabled scope with a valid policy is ready' 0 "$rc"
	assert_has 'an enabled scope is named' 'ready kyriakon.net' "$out"

	printf '404' >"$fix/curl/kyriakon.net.code"
	run
	assert_eq 'an enabled scope cannot pass with a policy miss' 1 "$rc"
	printf '200' >"$fix/curl/kyriakon.net.code"

	printf 'SERVFAIL' >"$fix/dig/status.openpgpkey.kyriakon.net"
	run
	assert_eq 'a DNS error does not prove the advanced name is absent' 1 "$rc"
	assert_has 'and names the resolver failure' 'returned SERVFAIL' "$out"
	rm "$fix/dig/status.openpgpkey.kyriakon.net"

	: >"$fix/public/wkd/kyriakon.net/disabled"
	printf '404' >"$fix/curl/kyriakon.net.code"
	run
	assert_eq 'a disabled apex can be checked before re-enable' 0 "$rc"
	assert_has 'and is reported as disabled' 'disabled kyriakon.net' "$out"

	# A 404 from a catch-all is not evidence that the responder owns the path.
	printf 'Content-Type: text/html\r\n' >"$fix/curl/kyriakon.net.headers"
	run
	assert_eq 'a bare site 404 is not a passing disabled policy' 1 "$rc"
	rm "$fix/curl/kyriakon.net.headers"

	mkdir "$fix/store/groups/broken.example"
	printf 'broken json\n' >"$fix/store/groups/broken.example/group.json"
	run
	assert_eq 'a malformed group record is not silently ignored' 1 "$rc"
	assert_has 'the malformed group is named' 'NOT READY broken.example' "$out"
	rm -r "$fix/store/groups/broken.example"

	# A namespace answered by the site is a collision, not a ready scope.
	mkdir -p "$fix/store/groups/site.example"
	printf '{"domain":"site.example"}\n' >"$fix/store/groups/site.example/group.json"
	printf '203.0.113.11' >"$fix/dig/A.site.example"
	run
	assert_eq 'an HTML answer is a failure' 1 "$rc"
	assert_has 'and names the namespace collision' 'expected an empty binary 404' "$out"

	# A TLS failure is named from curl's own status and stderr.
	printf '1' >"$fix/curl/site.example.rc"
	run
	assert_has 'a TLS failure is named' 'did not answer over HTTPS' "$out"

	if [ "$fail" -ne 0 ]; then
		printf '\nself-test: FAILED\n' >&2
		return 1
	fi
	printf '\nself-test: all cases passed\n'
	return 0
}

tmp=$(mktemp -d "${TMPDIR:-/tmp}/wkd-readiness.XXXXXX") || exit 2
trap 'rm -rf "$tmp"' EXIT HUP INT TERM

case "${1:-}" in
--self-test)
	command -v jq >/dev/null || die "jq is not on PATH (pkg_add jq)"
	if self_test; then exit 0; else exit 1; fi
	;;
-h | --help)
	usage
	exit 0
	;;
'') ;;
*)
	usage >&2
	exit 2
	;;
esac

command -v jq >/dev/null || die "jq is not on PATH (pkg_add jq)"
command -v "$resolver" >/dev/null 2>&1 || [ -x "$resolver" ] ||
	die "no resolver at $resolver"
command -v "$curl_bin" >/dev/null 2>&1 || [ -x "$curl_bin" ] ||
	die "no curl at $curl_bin"
[ -d "$store_root" ] || die "no store at $store_root"

check
