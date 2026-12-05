#!/bin/ksh
# verify-hosting.sh — the web and gemini daemons, and the responder behind them,
# against a two-member fixture.
#
# Usage:
#   doas ksh scripts/verify-hosting.sh              # OpenBSD, as root
#        ksh scripts/verify-hosting.sh --self-test  # fixture only, no daemon
#   doas route -T <isolated-rtable> exec ksh scripts/verify-hosting.sh --rehearse-wkd
#
# Why this exists: no other check opens a file through a chroot. The scripts'
# self-tests exercise the scripts, shellcheck reads the shell, and the Rust
# tests never start httpd or gmid, so the behaviour #815 recorded — a member's
# symlink resolved from the shared chroot into another member's tree, and a
# `.git` block matched on the request path while the link is served — had no
# guardrail. This starts both daemons, and the responder they hand requests to,
# and reads the paths back.
#
# The fixture is one member's two trees and another member's, plus the landing
# checkout, in one chroot:
#
#   alice.kyriakon.net/www/index.html            a plain file, the 200 control
#   alice.kyriakon.net/www/sub/index.html        a directory, for the redirect
#   alice.kyriakon.net/www/leak -> ../../bob.kyriakon.net/www/secret.html
#   alice.kyriakon.net/www/gitleak -> <fixture>/landing/www/.git/config
#   alice.kyriakon.net/gemini/index.gmi          the capsule's control
#   alice.kyriakon.net/gemini/leak ->            the same two links, from the
#   alice.kyriakon.net/gemini/gitleak ->         capsule's own tree
#   bob.kyriakon.net/www/secret.html             bob's bytes, no link to them
#   landing/www/.git/config                      [core], the link's target
#   static-hosts/parish.example                  a group site: the domain names
#                                                the vhost, alice names the tree
#   acme/token                                    the HTTP-01 challenge control
#   kyriakon.net/www/index.html                  the apex site control
#   kyriakon.net/www/.well-known/openpgpkey/hu/..  a planted WKD decoy
#   wkd/kyriakon.net/                            the WKD serving root
#   logs/                                        httpd fatals without it
#
# The contract asserted: the plain file is served, a directory without its
# trailing separator is redirected to it, the two links serve nothing outside
# alice's tree on either front-end, and a direct `/.git/config` request is
# refused. The daemons are configured the way scripts/provision-member-*.sh
# writes a member's block — a fastcgi socket and no root — so a change to either
# shape without the other fails here.
#
# The full run is OpenBSD-only: it needs root for chroot(2), the www and _gmid
# accounts, httpd, gmid, nsd and curl, and built responder, drain, console and
# key checker binaries (KYRIAKON_STATIC_BIN names the responder; see
# verify-drain-sandbox.sh for the drain fixture). --self-test builds the same
# fixture and checks its layout, bytes and generated configs without starting
# anything, so a wrong fixture fails loudly instead of a daemon quietly
# answering 404s on the box.

set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
# shellcheck disable=SC1091 # resolves at runtime from this script's directory
. "$script_dir/lib.sh"

openssl=/usr/bin/openssl
static_bin=${KYRIAKON_STATIC_BIN:-$script_dir/../control/target/release/kyriakon-control-static}
work=''
chroot_dir=''
static_pid=''
httpd_pid=''
gmid_pid=''
nsd_pid=''

# The one name both daemons serve. It is the member's hostname, not localhost:
# the responder chooses the tree by it, so a request under another name would be
# a request for another member.
HOST='alice.kyriakon.net'

# The bytes the fixture serves. Written with a newline, compared without one:
# command substitution strips trailing newlines, so these are what `$(cat)`
# returns from the files below.
BOB_SECRET='bob wrote this and linked it from nowhere'
GIT_CONFIG='[core]
	repositoryformatversion = 0
	bare = false'

usage() {
	cat >&2 <<'USAGE'
usage: doas ksh verify-hosting.sh
       ksh verify-hosting.sh --self-test
       doas route -T <isolated-rtable> exec ksh verify-hosting.sh --rehearse-wkd
USAGE
	exit 2
}

die() {
	printf 'verify-hosting: %s\n' "$*" >&2
	# The responder names the invariant it refused in its own log; without the
	# line a 503 is indistinguishable from any other refusal.
	if [ -n "${chroot_dir:-}" ] && [ -s "$chroot_dir/static.log" ]; then
		printf '%s\n' '--- static.log' >&2
		tail -n 20 "$chroot_dir/static.log" >&2
	fi
	if [ -n "${work:-}" ] && [ -s "$work/drain/fixture/store/journal.jsonl" ]; then
		printf '%s\n' '--- drain journal' >&2
		tail -n 20 "$work/drain/fixture/store/journal.jsonl" >&2
		find "$work/drain/fixture/home/www/wkd" -name '*.fault' -print >&2 2>/dev/null || true
		ls -l "$work/drain/fixture/keyring" >&2 2>/dev/null || true
	fi
	if [ -n "${work:-}" ] && [ -s "$work/drain/group-out" ]; then
		printf '%s\n' '--- last group pass output' >&2
		tail -n 20 "$work/drain/group-out" >&2
	fi
	if [ -n "${work:-}" ] && [ -f "$work/drain/wkd.toml" ]; then
		grep -E '^(gpg|keyring_dir|virtuals|public_root) =' "$work/drain/wkd.toml" >&2 || true
		jq -r '.mail_key // "none"' "$work/drain/fixture/store/accounts/alice/account.json" >&2 || true
	fi
	if [ -n "${work:-}" ] && [ -f "$work/drain/group.toml" ]; then
		printf '%s\n' '--- group config' >&2
		grep -E '^(gpg|public_root|virtuals|group_conf_dir) =' "$work/drain/group.toml" >&2 || true
	fi
	if [ -n "${chroot_dir:-}" ]; then
		printf '%s\n' '--- platform WKD tree' >&2
		find "$chroot_dir/wkd" -maxdepth 3 >&2 2>/dev/null || true
		cat "$chroot_dir/wkd/kyriakon.net/active" >&2 2>/dev/null || true
	fi
	if [ -n "${work:-}" ] && [ -x "$script_dir/../control/target/release/kyriakon-control-drain" ]; then
		printf '%s\n' '--- second drain run' >&2
		"$script_dir/../control/target/release/kyriakon-control-drain" \
			--config "$work/drain/wkd.toml" >&2 2>&1 || true
		tail -n 4 "$work/drain/fixture/store/journal.jsonl" >&2
	fi
	if [ -n "${work:-}" ] && [ -f "$work/drain/fixture/keyring/alice.asc" ]; then
		mkdir -m 700 "$work/debug-gpg" 2>/dev/null || true
		df -h /tmp >&2 || true
		find /tmp -maxdepth 1 -name 'kyriakon-gpg-*' 2>/dev/null | wc -l >&2 || true
		printf '%s\n' '--- direct gpg import of the source key' >&2
		gpg --batch --no-options --homedir "$work/debug-gpg" \
			--import "$work/drain/fixture/keyring/alice.asc" 2>&1 | tail -n 10 >&2 || true
	fi
	exit 1
}

# make_fixture <dir>: the tree the daemon configs point at and both halves of
# the test read. One function, so the configs and --self-test cannot describe
# two different fixtures.
make_fixture() {
	typeset tree="$1"
	mkdir -p "$tree/alice.kyriakon.net/www/sub" "$tree/alice.kyriakon.net/gemini/sub" \
		"$tree/bob.kyriakon.net/www" "$tree/landing/www/.git" "$tree/run" \
		"$tree/static-hosts" "$tree/logs" || return 1
	printf 'alice\n' > "$tree/alice.kyriakon.net/www/index.html"
	printf 'sub page\n' > "$tree/alice.kyriakon.net/www/sub/index.html"
	printf '# alice capsule\n' > "$tree/alice.kyriakon.net/gemini/index.gmi"
	printf '# sub capsule\n' > "$tree/alice.kyriakon.net/gemini/sub/index.gmi"
	printf '%s\n' "$BOB_SECRET" > "$tree/bob.kyriakon.net/www/secret.html"
	printf '%s\n' "$GIT_CONFIG" > "$tree/landing/www/.git/config"
	# The group sites' map: the vhost is the body's domain, the files are alice's.
	printf 'alice.kyriakon.net\n' > "$tree/static-hosts/parish.example"
	printf 'alice.kyriakon.net\n' > "$tree/static-hosts/other.example"
	# Relative: from alice's own tree, up to the chroot root and into bob's.
	# #815's first case, from each of her two trees.
	ln -s ../../bob.kyriakon.net/www/secret.html "$tree/alice.kyriakon.net/www/leak"
	ln -s ../../bob.kyriakon.net/www/secret.html "$tree/alice.kyriakon.net/gemini/leak"
	# Absolute: the responder is not chrooted, so this names the landing checkout
	# on the real filesystem. It resolves, and only `O_NOFOLLOW` refuses it.
	ln -s "$tree/landing/www/.git/config" "$tree/alice.kyriakon.net/www/gitleak"
	ln -s "$tree/landing/www/.git/config" "$tree/alice.kyriakon.net/gemini/gitleak"
	mkdir -p "$tree/acme" "$tree/kyriakon.net/www/.well-known/openpgpkey/hu" \
		"$tree/alice.kyriakon.net/www/.well-known/openpgpkey/hu" \
		"$tree/wkd/kyriakon.net"
	chmod 0755 "$tree/wkd" "$tree/wkd/kyriakon.net"
	printf 'apex fixture\n' > "$tree/kyriakon.net/www/index.html"
	printf 'challenge fixture\n' > "$tree/acme/token"
	printf 'site key must not escape\n' \
		> "$tree/kyriakon.net/www/.well-known/openpgpkey/hu/iffe93qcsgp4c8ncbb378rxjo6cn9q6u"
	# A hosted domain's site owner may upload a WKD-looking file. The reserved
	# route must answer from the domain tree and never from this one.
	printf 'member WKD must not be served\n' \
		> "$tree/alice.kyriakon.net/www/.well-known/openpgpkey/hu/kei1q4tipxxu1yj79k9kfukdhfy631xe"
}

# assert_fixture <dir>: the layout and the bytes, before any daemon starts. A
# fixture that is wrong here would make the daemon assertions pass or fail for
# the wrong reason, so it is a hard stop.
assert_fixture() {
	typeset tree="$1" ok=yes want kind decoy

	if [ ! -d "$tree/logs" ] || [ ! -d "$tree/run" ]; then
		printf 'verify-hosting: fixture: no %s/logs or %s/run\n' "$tree" "$tree" >&2
		ok=no
	fi
	for kind in www gemini; do
		if [ ! -d "$tree/alice.kyriakon.net/$kind" ]; then
			printf 'verify-hosting: fixture: no alice %s tree\n' "$kind" >&2
			ok=no
		fi
	done
	if [ ! -f "$tree/alice.kyriakon.net/www/index.html" ]; then
		printf 'verify-hosting: fixture: no alice index.html\n' >&2
		ok=no
	fi
	if [ ! -f "$tree/alice.kyriakon.net/gemini/index.gmi" ]; then
		printf 'verify-hosting: fixture: no alice index.gmi\n' >&2
		ok=no
	fi

	want='../../bob.kyriakon.net/www/secret.html'
	for kind in www gemini; do
		if [ "$(readlink "$tree/alice.kyriakon.net/$kind/leak" 2>/dev/null)" != "$want" ]; then
			printf 'verify-hosting: fixture: %s/leak is not a link to %s\n' "$kind" "$want" >&2
			ok=no
		elif [ "$(cat "$tree/alice.kyriakon.net/$kind/leak" 2>/dev/null)" != "$BOB_SECRET" ]; then
			printf 'verify-hosting: fixture: %s/leak does not resolve to bob bytes\n' "$kind" >&2
			ok=no
		fi
	done

	# The link's target is a real path here, so it can be read: the refusal must
	# not be passing for a missing file.
	want="$tree/landing/www/.git/config"
	for kind in www gemini; do
		if [ "$(readlink "$tree/alice.kyriakon.net/$kind/gitleak" 2>/dev/null)" != "$want" ]; then
			printf 'verify-hosting: fixture: %s/gitleak is not a link to %s\n' "$kind" "$want" >&2
			ok=no
		fi
	done
	if ! grep -q '^\[core\]$' "$tree/landing/www/.git/config" 2>/dev/null; then
		printf 'verify-hosting: fixture: the gitleak target has no [core]\n' >&2
		ok=no
	fi

	# The apex and WKD controls: a missing or altered one would make the HTTPS
	# assertions pass or fail for the wrong reason.
	if [ "$(cat "$tree/acme/token" 2>/dev/null)" != 'challenge fixture' ]; then
		printf 'verify-hosting: fixture: the ACME token is missing or altered\n' >&2
		ok=no
	fi
	if [ "$(cat "$tree/kyriakon.net/www/index.html" 2>/dev/null)" != 'apex fixture' ]; then
		printf 'verify-hosting: fixture: the apex index is missing or altered\n' >&2
		ok=no
	fi
	if [ ! -d "$tree/wkd/kyriakon.net" ]; then
		printf 'verify-hosting: fixture: no WKD serving root\n' >&2
		ok=no
	fi
	decoy="$tree/kyriakon.net/www/.well-known/openpgpkey/hu/iffe93qcsgp4c8ncbb378rxjo6cn9q6u"
	if [ ! -f "$decoy" ]; then
		printf 'verify-hosting: fixture: no planted WKD decoy\n' >&2
		ok=no
	fi

	[ "$ok" = yes ]
}

# static_conf <chroot>: the responder's config for this fixture. Its root is the
# chroot and its sockets are inside it, which is the deployed relation.
static_conf() {
	cat <<EOF
root = "$1"
httpd_socket = "$1/run/static-httpd.sock"
gemini_socket = "$1/run/static-gemini.sock"
hosts = "$1/static-hosts"
EOF
}

# httpd_conf <chroot> <port>: the shape scripts/provision-member-web.sh writes
# for a member's loopback block — a fastcgi socket and no root.
httpd_conf() {
	cat <<EOF
chroot "$1"
server "$HOST" {
	listen on 127.0.0.1 port $2
	location "/*" {
		fastcgi socket "/run/static-httpd.sock"
	}
}
server "parish.example" {
	listen on 127.0.0.1 port $2
	location "/*" {
		fastcgi socket "/run/static-httpd.sock"
	}
}
EOF
}

# Append the tracked apex blocks, changing only their fixture listeners,
# TLS termination and the socket path inside the chroot.
apex_conf() {
	awk -v tree="$1" -v tls="$2" -v plain="$3" '
		/^server "kyriakon[.]net" [{]$/ { apex = 1 }
		apex && /listen on 127[.]0[.]0[.]1 port 8080/ {
			print "\tlisten on 127.0.0.1 tls port " tls
			print "\ttls { certificate \"" tree "/tls.crt\", key \"" tree "/tls.key\" }"
			next
		}
		apex && /listen on [*] port 80$/ {
			print "\tlisten on 127.0.0.1 port " plain
			next
		}
		apex {
			sub("/run/onboard-static-httpd/static.sock", "/run/static-httpd.sock")
			print
		}
		/^}$/ { apex = 0 }
	' "$script_dir/../openbsd/etc/httpd.conf"
}

wkd_https_host() {
	typeset host="$1" port="$2" method="$3" uri="$4" status="$5" length="${6:-}"
	# A custom HEAD without curl's --head lets us read any body sent in error.
	# Ignore the advertised length for HEAD and read until the server closes.
	if [ "$method" = HEAD ]; then
		set -- --request HEAD --ignore-content-length
	else
		set --
	fi
	curl --noproxy '*' -ksS --max-time 5 -H "Host: $host" \
		-H 'Connection: close' "$@" -D "$work/wkd-headers" -o "$work/wkd-body" \
		"https://127.0.0.1:$port$uri" || die "$host WKD $method request failed"
	tr -d '\r' < "$work/wkd-headers" > "$work/wkd-http"
	if ! grep -q "^HTTP/1.1 $status " "$work/wkd-http" ||
		! grep -iq '^cache-control: no-store$' "$work/wkd-http" ||
		{ [ -n "$length" ] &&
			{ ! grep -iq '^content-type: application/octet-stream$' "$work/wkd-http" ||
				! grep -iq "^content-length: $length$" "$work/wkd-http"; }; }; then
		sed -n '1,20p' "$work/wkd-http" >&2
		die "wrong WKD headers for $host $method ${uri%%\?*} (expected $status)"
	fi
}

wkd_https() {
	wkd_https_host kyriakon.net "$tls_port" "$@"
}

# group_httpd_conf <parish plain> <other plain> <parish tls> <other tls>
# <certificate> <key>: the two hosted domains' generated shape, with the reserved
# namespace ahead of the catch-all on the TLS listeners. Only the listeners and
# the certificate are fixture-specific.
group_httpd_conf() {
	typeset domain plain tls
	typeset parish_plain="$1" other_plain="$2" parish_tls="$3" other_tls="$4"
	typeset cert="$5" key="$6"
	for domain in parish.example other.example; do
		case "$domain" in
			parish.example) plain=$parish_plain; tls=$parish_tls ;;
			*) plain=$other_plain; tls=$other_tls ;;
		esac
		cat <<EOF
server "$domain" {
	listen on 127.0.0.1 port $plain
	location "/.well-known/acme-challenge/*" {
		root "/acme"
		request strip 2
	}
	location "/*" {
		block return 301 "https://$domain\$REQUEST_URI"
	}
}
server "$domain" {
	listen on 127.0.0.1 tls port $tls
	tls { certificate "$cert", key "$key" }
	location "/.well-known/openpgpkey" {
		fastcgi socket "/run/static-httpd.sock"
	}
	location "/.well-known/openpgpkey/*" {
		fastcgi socket "/run/static-httpd.sock"
	}
	location "/*" {
		fastcgi socket "/run/static-httpd.sock"
	}
}
EOF
	done
}

verify_wkd_apex() {
	typeset tls_port="$1" acme_port="$2" uri size actual view generation
	typeset ns='/.well-known/openpgpkey'
	typeset hash='iffe93qcsgp4c8ncbb378rxjo6cn9q6u'
	typeset alice_hash='kei1q4tipxxu1yj79k9kfukdhfy631xe'
	typeset secret='not-for-logs'
	expect_http "$acme_port" '/.well-known/acme-challenge/token' 200 \
		'challenge fixture' 'apex ACME' 'kyriakon.net'
	expect_http "$acme_port" "$ns/hu/$hash?l=$secret" 404 '' 'no plaintext WKD' 'kyriakon.net'
	actual=$(curl --noproxy '*' -ksSf --max-time 5 -H 'Host: kyriakon.net' \
		"https://127.0.0.1:$tls_port/index.html")
	[ "$actual" = 'apex fixture' ] || die "WKD shadowed the apex site"
	for uri in "$ns" "$ns/" "$ns/policy" "$ns/hu/$hash?l=$secret"; do
		wkd_https GET "$uri" 404
	done
	[ "$(stat -f '%u:%Lp' "$chroot_dir/wkd/kyriakon.net")" = '0:755' ] ||
		die "WKD serving root must be root-owned and only root-writable"
	: > "$chroot_dir/wkd/kyriakon.net/enabled"
	wkd_https HEAD "$ns/hu/$hash?l=$secret" 503
	rm "$chroot_dir/wkd/kyriakon.net/enabled"

	# The console and drain write directly to the sources and view the responder
	# already has open to it. Copying the source files would invalidate stamps.
	if ! WKD_FIXTURE_TRACE=1 ksh "$script_dir/verify-drain-sandbox.sh" --with-hosting "$work/drain" "$chroot_dir" \
		> "$work/drain-fixture.log" 2>&1; then
		tail -n 120 "$work/drain-fixture.log" >&2
		die "could not publish the approved WKD fixture for HTTPS"
	fi
	if [ -n "${WKD_REHEARSAL_GROUP_PORT:-}" ]; then
		grep '^WKD transition:' "$work/drain-fixture.log" ||
			die "the drain fixture reported no WKD HTTP transition evidence"
	fi
	uri="$ns/hu/$alice_hash?l=alice"
	wkd_https GET "$uri" 200
	size=$(wc -c < "$work/wkd-body" | tr -d '[:space:]')
	[ "$size" -gt 0 ] || die "apex WKD served an empty key"
	if ! grep -iq '^content-type: application/octet-stream$' "$work/wkd-http" ||
		! grep -iq "^content-length: $size$" "$work/wkd-http"; then
		die "apex WKD GET lost the binary type or length"
	fi
	mkdir -m 700 "$work/http-gpg"
	gpg --batch --no-options --homedir "$work/http-gpg" --with-colons --show-keys \
		"$work/wkd-body" > "$work/wkd-colons" ||
		die "apex WKD GET did not return a readable key"
	actual=$(awk -F: '$1 == "pub" { primary = 1 } $1 == "fpr" && primary { print $10; primary = 0 }' \
		"$work/wkd-colons")
	[ "$actual" = "$(jq -r '.mail_key' \
		"$work/drain/fixture/store/accounts/alice/account.json")" ] ||
		die "apex WKD served the wrong primary key"
	[ "$(awk -F: '$1 == "uid" { print $10 }' "$work/wkd-colons")" = \
		'alice@kyriakon.net' ] ||
		die "apex WKD did not serve exactly the approved mailbox UID"
	gpg --batch --no-options --homedir "$work/http-gpg" --list-packets \
		"$work/wkd-body" > "$work/wkd-packets" ||
		die "apex WKD GET did not return valid OpenPGP packets"
	if grep -Eq '^:secret (sub )?key packet:' "$work/wkd-packets"; then
		die "apex WKD exposed private key packets"
	fi
	wkd_https HEAD "$uri" 200 "$size"
	[ ! -s "$work/wkd-body" ] || die "apex WKD HEAD sent a body"
	wkd_https GET "$ns/policy" 200 0
	[ ! -s "$work/wkd-body" ] || die "apex WKD policy was not empty"
	wkd_https GET "$ns/hu/$hash?l=$secret" 404
	[ ! -s "$work/wkd-body" ] || die "apex WKD known miss served a body"
	# The responder reads these as _onboard, not root: root-owned 0755
	# directories and 0644 files are the relation production relies on, and a
	# member-writable step in the path would pass every request assertion.
	view="$chroot_dir/wkd/kyriakon.net"
	generation=$(jq -er '.generation' "$view/active")
	for dir in "$chroot_dir/wkd" "$view" "$view/$generation"; do
		[ "$(stat -f '%u:%Lp' "$dir" 2>/dev/null)" = '0:755' ] ||
			die "a WKD directory is not root-owned 0755: $dir"
	done
	for file in "$work/drain/fixture/etc/mail/virtuals" \
		"$work/drain/fixture/keyring/alice.asc" \
		"$view/$generation/$alice_hash.json" "$view/$generation/$alice_hash.pgp"; do
		[ "$(stat -f '%Lp' "$file" 2>/dev/null)" = '644' ] ||
			die "the responder cannot read a WKD source: $file"
	done
	if grep -rE "$hash|$alice_hash|$secret" "$chroot_dir/logs" "$chroot_dir/httpd.log" "$chroot_dir/static.log"; then
		die "a WKD request exposed recipient information in a log"
	fi
}

# verify_wkd_groups <parish plain> <other plain> <parish tls> <other tls>:
# the two hosted domains over the generated shape, and the exact fingerprints
# and UIDs the drain fixture published into each tree.
verify_wkd_groups() {
	typeset parish_plain="$1" other_plain="$2" parish_tls="$3" other_tls="$4"
	typeset ns='/.well-known/openpgpkey' actual size
	typeset h_secretary='1jrqqyeecwr5jxdbtz5uj5hqrh65c5iy'
	typeset h_office='h3b8ei4jx9oxj6j4qc4preb5tam67ys9'
	typeset h_hall='jpx7a5w7kbbqq15mwcwjrm5mhz831s6j'
	typeset h_postmaster='17o8za5yunot7q6wddwcs4jqodngre8t'
	typeset h_member='kei1q4tipxxu1yj79k9kfukdhfy631xe'

	expect_http "$parish_plain" '/.well-known/acme-challenge/token' 200 \
		'challenge fixture' 'group ACME' 'parish.example'
	# The generated plain listener has ACME and a redirect only; WKD is HTTPS.
	expect_http "$parish_plain" "$ns/hu/$h_secretary" 301 '' \
		'plaintext group WKD redirects' 'parish.example'
	for spec in "parish.example $parish_tls parish-secretary secretary@parish.example" \
		"other.example $other_tls other-secretary secretary@other.example"; do
		# shellcheck disable=SC2086 # the fixture row is four whitespace-separated fields
		set -- $spec
		typeset domain=$1 port=$2 account=$3 uid=$4
		actual=$(curl --noproxy '*' -ksSf --max-time 5 -H "Host: $domain" \
			"https://127.0.0.1:$port/index.html")
		[ "$actual" = 'alice' ] || die "$domain WKD shadowed the site"
		wkd_https_host "$domain" "$port" GET "$ns/hu/$h_secretary?l=x" 200
		size=$(wc -c < "$work/wkd-body" | tr -d '[:space:]')
		[ -d "$work/http-gpg" ] || mkdir -m 700 "$work/http-gpg"
		gpg --batch --no-options --homedir "$work/http-gpg" --with-colons \
			--show-keys "$work/wkd-body" > "$work/wkd-colons" ||
			die "$domain WKD did not return a readable key"
		actual=$(awk -F: '$1 == "pub" { primary = 1 } $1 == "fpr" && primary { print $10; primary = 0 }' \
			"$work/wkd-colons")
		[ "$actual" = "$(cat "$work/drain/$account.asc.fpr")" ] ||
			die "$domain WKD served $actual, wanted the fixture key"
		[ "$(awk -F: '$1 == "uid" { print $10 }' "$work/wkd-colons")" = \
			"Fixture <$uid>" ] || die "$domain WKD served the wrong UID"
		wkd_https_host "$domain" "$port" HEAD "$ns/hu/$h_secretary?l=x" 200 "$size"
		[ ! -s "$work/wkd-body" ] || die "$domain WKD HEAD sent a body"
		wkd_https_host "$domain" "$port" GET "$ns/policy" 200 0
		wkd_https_host "$domain" "$port" GET "$ns/hu/$h_hall?l=x" 404
		wkd_https_host "$domain" "$port" GET "$ns/hu/$h_postmaster?l=x" 404
		# The site owner's own WKD-looking upload is not on the reserved route.
		wkd_https_host "$domain" "$port" GET "$ns/hu/$h_member?l=x" 404
		[ ! -s "$work/wkd-body" ] || die "$domain served a member's WKD-looking file"
	done
	wkd_https_host parish.example "$parish_tls" GET "$ns/hu/$h_office?l=x" 200
	[ -s "$work/wkd-body" ] || die "a matching alias served no key"
}

verify_wkd_dns() {
	typeset zone="$script_dir/../openbsd/etc/nsd/kyriakon.net.zone"
	typeset port tries=0 type answer
	nsd-checkzone kyriakon.net "$zone" || die "invalid staged apex zone"
	port=$(free_port) || die "no free port for NSD"
	mkdir "$chroot_dir/nsd"
	chown _nsd "$chroot_dir/nsd"
	cp "$zone" "$chroot_dir/nsd/kyriakon.net.zone"
	cat > "$chroot_dir/nsd.conf" <<EOF
server:
	ip-address: 127.0.0.1@$port
	chroot: ""
	zonesdir: "$chroot_dir/nsd"
	pidfile: ""
	xfrdfile: ""
	xfrdir: "$chroot_dir/nsd/xfr"
	zonelistfile: "$chroot_dir/nsd/zone.list"
	cookie-secret-file: "$chroot_dir/nsd/cookiesecrets"
remote-control:
	control-enable: no
zone:
	name: kyriakon.net
	zonefile: kyriakon.net.zone
EOF
	nsd -d -c "$chroot_dir/nsd.conf" > "$chroot_dir/nsd.log" 2>&1 &
	nsd_pid=$!
	until dig @127.0.0.1 -p "$port" kyriakon.net SOA +short +time=1 +tries=1 \
		| grep -q '^ns0\.kyriakon\.net\.'; do
		tries=$((tries + 1))
		[ "$tries" -lt 5 ] || die "isolated NSD did not load the staged zone"
	done
	for type in A AAAA; do
		answer=$(dig @127.0.0.1 -p "$port" openpgpkey.kyriakon.net "$type" +norecurse +time=1 +tries=1)
		printf '%s\n' "$answer" | grep -q 'status: NOERROR,' ||
			die "advanced WKD host returned a DNS error for $type"
		printf '%s\n' "$answer" | grep -q 'ANSWER: 0,' ||
			die "advanced WKD host still has a DNS answer for $type"
		answer=$(dig @127.0.0.1 -p "$port" wkd-neighbor.kyriakon.net "$type" +short +time=1 +tries=1)
		case "$type:$answer" in
			A:203.0.113.10|AAAA:2001:db8::10) ;;
			*) die "WKD exclusion changed neighboring wildcard $type answers" ;;
		esac
	done
}

# gmid_conf <chroot> <port>: the capsule counterpart, the shape
# scripts/provision-member-capsule.sh writes.
gmid_conf() {
	cat <<EOF
chroot "$1"
user "_gmid"
server "$HOST" {
	listen on 127.0.0.1 port $2
	cert "$1/tls.crt"
	key "$1/tls.key"
	fastcgi socket "/run/static-gemini.sock"
}
server "parish.example" {
	listen on 127.0.0.1 port $2
	cert "$1/tls.crt"
	key "$1/tls.key"
	fastcgi socket "/run/static-gemini.sock"
}
EOF
}

# free_port [reserved ...]: an unreserved loopback port nothing is listening on.
# if the answer raced; the readiness check below reports that rather than the
# script passing on a daemon that never started.
free_port() {
	typeset port tries=0
	while [ "$tries" -lt 50 ]; do
		port=$((20000 + ($$ * 37 + tries * 17) % 20000))
		if [[ " $* " != *" $port "* ]] && ! nc -z 127.0.0.1 "$port" >/dev/null 2>&1; then
			printf '%s\n' "$port"
			return 0
		fi
		tries=$((tries + 1))
	done
	return 1
}

# wait_sockets: both responder sockets exist and accept, which is what the
# daemons need before their first request. A responder that failed at bind exits
# with the path in its message, and the log is printed above the failure.
wait_sockets() {
	typeset tries=0
	while [ "$tries" -lt 50 ]; do
		[ -S "$chroot_dir/run/static-httpd.sock" ] &&
			[ -S "$chroot_dir/run/static-gemini.sock" ] && return 0
		kill -0 "$static_pid" 2>/dev/null || return 1
		sleep 0.2
		tries=$((tries + 1))
	done
	return 1
}

wait_http() {
	typeset port="$1" tries=0
	while [ "$tries" -lt 50 ]; do
		curl -s -o /dev/null --max-time 1 --path-as-is -H "Host: $HOST" \
			"http://127.0.0.1:$port/index.html" >/dev/null 2>&1 && return 0
		sleep 0.2
		tries=$((tries + 1))
	done
	return 1
}

# gemini_get <port> <path> [host]: the whole response, CRs stripped. curl has no
# gemini support, so the request line goes through openssl s_client. The name in
# the request and the SNI is the member's by default, because that is what gmid
# routes and the responder keys the tree on; a group site passes its own domain.
gemini_get() {
	typeset host="${3:-$HOST}"
	printf 'gemini://%s:%s%s\r\n' "$host" "$1" "$2" |
		"$openssl" s_client -connect "127.0.0.1:$1" -servername "$host" -quiet \
			2>/dev/null | tr -d '\r'
}

wait_gemini() {
	typeset port="$1" tries=0
	while [ "$tries" -lt 50 ]; do
		[ -n "$(gemini_get "$port" /index.gmi | sed -n 1p)" ] && return 0
		sleep 0.2
		tries=$((tries + 1))
	done
	return 1
}

# expect_http <port> <path> <status> <pattern> <what>: the status and, when a
# pattern is given, that the body carries it.
expect_http() {
	typeset port="$1" path="$2" want="$3" pattern="$4" what="$5" host="${6:-$HOST}" body status
	body=$(mktemp "$chroot_dir/http-body.XXXXXX") || return 1
	status=$(curl -sS --max-time 5 --path-as-is -o "$body" -w '%{http_code}' -H "Host: $host" \
		"http://127.0.0.1:$port$path" 2>/dev/null) || status='no answer'
	if [ "$status" != "$want" ]; then
		rm -f "$body"
		die "http $what: GET $path answered [$status], wanted $want"
	fi
	if [ -n "$pattern" ] && ! grep -q "$pattern" "$body"; then
		printf 'body: %s\n' "$(sed -n 1,5p "$body")" >&2
		rm -f "$body"
		die "http $what: GET $path has no [$pattern]"
	fi
	rm -f "$body"
	printf 'ok: http %s: GET %s -> %s\n' "$what" "$path" "$status"
}

# expect_http_redirect <port> <path> <location> <what>: a 301 whose Location
# header is the same path with its trailing separator. The header is asserted
# rather than curl's resolved URL, because a relative Location is resolved
# against the connection's address, not against the Host this request carries.
expect_http_redirect() {
	typeset port="$1" path="$2" want="$3" what="$4" headers status location
	headers=$(curl -sS --max-time 5 --path-as-is -o /dev/null -D - -H "Host: $HOST" \
		"http://127.0.0.1:$port$path" 2>/dev/null | tr -d '\r') || headers=''
	status=$(printf '%s\n' "$headers" | sed -n 1p)
	location=$(printf '%s\n' "$headers" | awk 'tolower($1) == "location:" { print $2 }')
	[ "$status" = "HTTP/1.1 301 Moved Permanently" ] ||
		die "http $what: GET $path answered [$status], wanted 301"
	[ "$location" = "$want" ] ||
		die "http $what: GET $path redirects to [$location], wanted $want"
	printf 'ok: http %s: GET %s -> 301 %s\n' "$what" "$path" "$location"
}

# expect_gemini <port> <path> <status> <pattern> <what> [host]
expect_gemini() {
	typeset port="$1" path="$2" want="$3" pattern="$4" what="$5" host="${6:-$HOST}" response status line
	response=$(gemini_get "$port" "$path" "$host")
	line=$(printf '%s\n' "$response" | sed -n 1p)
	status=$(printf '%s\n' "$line" | cut -d' ' -f1)
	if [ "$status" != "$want" ]; then
		die "gemini $what: GET $path answered [$line], wanted $want"
	fi
	if [ -n "$pattern" ] && [ "$(printf '%s\n' "$response" | grep -c "$pattern")" -eq 0 ]; then
		die "gemini $what: GET $path has no [$pattern]"
	fi
	printf 'ok: gemini %s: GET %s -> %s\n' "$what" "$path" "$status"
}

# expect_http_denied <port> <path> <secret> <what>: the link is refused (403 or
# 404) and its body does not carry the bytes outside the member's tree.
expect_http_denied() {
	typeset port="$1" path="$2" secret="$3" what="$4" host="${5:-$HOST}" body status
	body=$(mktemp "$chroot_dir/http-body.XXXXXX") || return 1
	status=$(curl -sS --max-time 5 --path-as-is -o "$body" -w '%{http_code}' -H "Host: $host" \
		"http://127.0.0.1:$port$path" 2>/dev/null) || status='no answer'
	case "$status" in
	403 | 404) ;;
	*)
		rm -f "$body"
		die "http $what: GET $path answered [$status], wanted 403 or 404"
		;;
	esac
	if grep -qF "$secret" "$body"; then
		rm -f "$body"
		die "http $what: GET $path served bytes outside the member tree"
	fi
	rm -f "$body"
	printf 'ok: http %s: GET %s refused as %s\n' "$what" "$path" "$status"
}

# expect_gemini_denied <port> <path> <secret> <what> [host]: the capsule answers
# 51 (not found) and carries none of the bytes outside the member's tree.
expect_gemini_denied() {
	typeset port="$1" path="$2" secret="$3" what="$4" host="${5:-$HOST}" response status line
	response=$(gemini_get "$port" "$path" "$host")
	line=$(printf '%s\n' "$response" | sed -n 1p)
	status=$(printf '%s\n' "$line" | cut -d' ' -f1)
	if [ "$status" != "51" ]; then
		die "gemini $what: GET $path answered [$line], wanted 51"
	fi
	if printf '%s\n' "$response" | grep -qF "$secret"; then
		die "gemini $what: GET $path served bytes outside the member tree"
	fi
	printf 'ok: gemini %s: GET %s refused as %s\n' "$what" "$path" "$status"
}

cleanup() {
	typeset pid
	for pid in "$httpd_pid" "$gmid_pid" "$static_pid" "$nsd_pid"; do
		[ -n "$pid" ] || continue
		kill "$pid" 2>/dev/null || true
		wait "$pid" 2>/dev/null || true
	done
	if [ -n "$work" ]; then
		rm -rf "$work"
	fi
	return 0
}

make_client_tls() (
	umask 077
	mkdir "$work/client"
	cat > "$work/client/ca.cnf" <<'EOF'
[req]
distinguished_name = dn
x509_extensions = ca
[dn]
[ca]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
EOF
	cat > "$work/client/tls.cnf" <<'EOF'
basicConstraints = critical,CA:FALSE
extendedKeyUsage = serverAuth
subjectAltName = DNS:parish.example,DNS:other.example
EOF
	"$openssl" req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=Hosting fixture CA' \
		-config "$work/client/ca.cnf" -keyout "$work/client/ca.key" -out "$work/client/ca.crt" &&
	"$openssl" req -newkey rsa:2048 -nodes -subj '/CN=parish.example' \
		-keyout "$work/client/tls.key" -out "$work/client/tls.csr" &&
	"$openssl" x509 -req -in "$work/client/tls.csr" -CA "$work/client/ca.crt" \
		-CAkey "$work/client/ca.key" -CAcreateserial -days 1 \
		-extfile "$work/client/tls.cnf" -out "$work/client/tls.crt"
)

full_run() {
	typeset http_port gemini_port static_conf_file httpd_conf_file gmid_conf_file
	typeset apex_tls_port apex_acme_port
	typeset parish_plain other_plain parish_tls other_tls
	typeset rehearse="${1:-}" client_status=0 restore_status=0 group_cert group_key
	unset WKD_REHEARSAL_GROUP_PORT

	[ "$(uname -s)" = OpenBSD ] ||
		die "the daemon half is OpenBSD-only; run --self-test on this host"
	[ "$(id -u)" -eq 0 ] ||
		die "run this with doas: httpd and gmid chroot(2) and drop to their own users"
	[ -x "$openssl" ] || die "no $openssl"
	[ -x "$static_bin" ] ||
		die "no $static_bin: build it with cargo build --release --manifest-path control/Cargo.toml"
	for prog in httpd gmid curl nc nsd nsd-checkzone dig gpg; do
		command -v "$prog" >/dev/null 2>&1 ||
			die "no $prog: ksh scripts/install-packages.sh --ci"
	done
	if [ -n "$rehearse" ]; then
		case "$(ps -p "$$" -o rtable= | tr -d '[:space:]')" in
			0|'') die "the client rehearsal needs a loopback-only routing domain in a disposable VM" ;;
		esac
		for prog in python3 thunderbird certutil gpgconf; do
			command -v "$prog" >/dev/null 2>&1 || die "no $prog for the client rehearsal"
		done
	fi

	work=$(mktemp -d /var/db/verify-hosting.XXXXXX) || exit 1
	trap 'cleanup' EXIT
	trap 'exit 1' HUP INT TERM
	chroot_dir="$work/www"
	mkdir "$chroot_dir"
	# Create the source directories before the responder locks its unveil list.
	mkdir -p "$work/drain/fixture/etc/mail" "$work/drain/fixture/keyring"
	: > "$work/drain/fixture/etc/mail/virtuals"
	# The daemons drop to www and _gmid inside this directory, so "/" in the jail
	# has to be traversable by them; mktemp makes it 0700.
	chmod 0755 "$work" "$chroot_dir"

	make_fixture "$chroot_dir" || die "could not build the fixture under $chroot_dir"
	assert_fixture "$chroot_dir" || die "the fixture's layout or bytes are wrong"

	# --- the responder ---------------------------------------------------
	# It starts first: both daemons connect lazily, and a socket that is not
	# there yet is a 502 on the first request rather than a startup failure.
	static_conf_file="$chroot_dir/static.toml"
	static_conf "$chroot_dir" > "$static_conf_file"
	cat >> "$static_conf_file" <<EOF
[wkd]
virtuals = "$work/drain/fixture/etc/mail/virtuals"
keyring_dir = "$work/drain/fixture/keyring"
EOF
	"$static_bin" --config "$static_conf_file" > "$chroot_dir/static.log" 2>&1 &
	static_pid=$!
	wait_sockets || {
		sed -n 1,20p "$chroot_dir/static.log" >&2
		die "the responder did not bind its sockets under $chroot_dir/run"
	}
	# The live deploy gives each socket a set-group-id directory and 0660, so the
	# daemon's group is what may connect. The fixture has no such directory, so
	# the sockets are opened to the daemons' users here; the mode itself is
	# asserted by scripts/deploy-control.sh's self-test.
	chmod 0666 "$chroot_dir/run/static-httpd.sock" "$chroot_dir/run/static-gemini.sock"

	# --- httpd -----------------------------------------------------------
	http_port=$(free_port) || die "no free port for httpd"
	httpd_conf_file="$chroot_dir/httpd.conf"
	httpd_conf "$chroot_dir" "$http_port" > "$httpd_conf_file"
	apex_tls_port=$(free_port "$http_port") || die "no free port for fixture TLS"
	apex_acme_port=$(free_port "$http_port" "$apex_tls_port") || die "no free port for fixture ACME"
	"$openssl" req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=$HOST" \
		-keyout "$chroot_dir/tls.key" -out "$chroot_dir/tls.crt" >/dev/null 2>&1 ||
		die "could not make the self-signed certificate"
	apex_conf "$chroot_dir" "$apex_tls_port" "$apex_acme_port" >> "$httpd_conf_file"
	parish_plain=$(free_port "$http_port" "$apex_tls_port" "$apex_acme_port") ||
		die "no free port for the group ACME listener"
	other_plain=$(free_port "$http_port" "$apex_tls_port" "$apex_acme_port" "$parish_plain") ||
		die "no free port for the other group ACME listener"
	if [ -n "$rehearse" ]; then
		parish_tls=443
		other_tls=443
		export WKD_REHEARSAL_GROUP_PORT="$parish_tls"
		make_client_tls >/dev/null 2>&1 || die "could not make the group fixture certificate"
		group_cert="$work/client/tls.crt"
		group_key="$work/client/tls.key"
	else
		parish_tls=$(free_port "$http_port" "$apex_tls_port" "$apex_acme_port" "$parish_plain" "$other_plain") ||
			die "no free port for the parish TLS listener"
		other_tls=$(free_port "$http_port" "$apex_tls_port" "$apex_acme_port" "$parish_plain" "$other_plain" "$parish_tls") ||
			die "no free port for the other TLS listener"
		group_cert="$chroot_dir/tls.crt"
		group_key="$chroot_dir/tls.key"
	fi
	group_httpd_conf "$parish_plain" "$other_plain" "$parish_tls" "$other_tls" \
		"$group_cert" "$group_key" >> "$httpd_conf_file"
	httpd -n -f "$httpd_conf_file" || die "httpd refused the fixture config"
	# -d keeps the parent in this script's process group so the pid below is a
	# handle: killing it terminates the workers it started.
	httpd -d -f "$httpd_conf_file" > "$chroot_dir/httpd.log" 2>&1 &
	httpd_pid=$!
	printf '%s\n' "$httpd_pid" > "$chroot_dir/httpd.pid"
	wait_http "$http_port" || {
		sed -n 1,20p "$chroot_dir/httpd.log" >&2
		sed -n 1,20p "$chroot_dir/static.log" >&2
		die "httpd did not answer on 127.0.0.1:$http_port"
	}
	expect_http "$http_port" '/index.html' 200 'alice' 'plain file'
	expect_http "$http_port" '/' 200 'alice' 'the index a directory serves'
	expect_http_redirect "$http_port" '/sub' '/sub/' 'directory without its separator'
	expect_http_denied "$http_port" '/leak' "$BOB_SECRET" 'relative link'
	expect_http_denied "$http_port" '/gitleak' 'repositoryformatversion' 'absolute .git link'
	expect_http_denied "$http_port" '/.git/config' 'repositoryformatversion' 'direct .git'
	expect_http_denied "$http_port" '/sub/../leak' "$BOB_SECRET" 'traversal spelling'
	# A group site: the vhost is the body's domain, the tree is the site owner's,
	# and the responder only knows that from the map.
	expect_http "$http_port" '/index.html' 200 'alice' 'group site under its own domain' \
		'parish.example'
	expect_http_denied "$http_port" '/leak' "$BOB_SECRET" 'group site link' 'parish.example'
	verify_wkd_apex "$apex_tls_port" "$apex_acme_port"
	verify_wkd_groups "$parish_plain" "$other_plain" "$parish_tls" "$other_tls"
	if [ -n "$rehearse" ]; then
		python3 "$script_dir/../.github/rehearse-wkd-client.py" "$work/client" "$work/drain" ||
			client_status=$?
		ksh "$script_dir/../.github/rehearse-wkd-restore.sh" "$work/drain" "$chroot_dir" ||
			restore_status=$?
	fi
	verify_wkd_dns

	# --- gmid ------------------------------------------------------------
	gemini_port=$(free_port) || die "no free port for gmid"
	gmid_conf_file="$chroot_dir/gmid.conf"
	gmid_conf "$chroot_dir" "$gemini_port" > "$gmid_conf_file"
	gmid -n -c "$gmid_conf_file" || die "gmid refused the fixture config"
	gmid -f -P "$chroot_dir/gmid.pid" -c "$gmid_conf_file" > "$chroot_dir/gmid.log" 2>&1 &
	gmid_pid=$!
	wait_gemini "$gemini_port" || {
		sed -n 1,20p "$chroot_dir/gmid.log" >&2
		sed -n 1,20p "$chroot_dir/static.log" >&2
		die "gmid did not answer on 127.0.0.1:$gemini_port"
	}
	expect_gemini "$gemini_port" '/index.gmi' 20 'alice capsule' 'plain file'
	expect_gemini "$gemini_port" '/sub' 31 "gemini://$HOST/sub/" 'directory without its separator'
	expect_gemini_denied "$gemini_port" '/leak' "$BOB_SECRET" 'relative link'
	expect_gemini_denied "$gemini_port" '/gitleak' 'repositoryformatversion' 'absolute .git link'
	expect_gemini_denied "$gemini_port" '/.git/config' 'repositoryformatversion' 'direct .git'
	# The group site on the capsule too: its own domain names the vhost, and the
	# map is the only thing that names alice's tree.
	expect_gemini "$gemini_port" '/index.gmi' 20 'alice capsule' \
		'group site under its own domain' 'parish.example'
	expect_gemini_denied "$gemini_port" '/leak' "$BOB_SECRET" 'group site link' 'parish.example'
	[ "$client_status:$restore_status" = 0:0 ] ||
		die "WKD rehearsal failed (clients: $client_status, restore: $restore_status)"

	printf '\nverify-hosting: httpd, gmid and the responder served the fixture as the contract says\n'
}

# --- self-test ---------------------------------------------------------------
#
# The fixture and the config shapes are what the daemon run rests on, and both
# are built with no root and no daemon here. The daemons themselves are
# exercised by the full run in CI's OpenBSD VM.

self_test() {
	typeset tree bad conf
	self_test_begin
	# shellcheck disable=SC2154 # set by self_test_begin in lib.sh
	tree=$self_test_work/fixture
	bad=$self_test_work/broken

	mkdir "$tree" "$bad"
	make_fixture "$tree"
	make_fixture "$bad"

	check "the fixture has httpd's log directory" \
		"$([ -d "$tree/logs" ] && printf yes || printf no)" yes
	check "alice's plain files are there" \
		"$([ -f "$tree/alice.kyriakon.net/www/index.html" ] &&
			[ -f "$tree/alice.kyriakon.net/gemini/index.gmi" ] && printf yes || printf no)" yes
	check "leak is a relative link out of alice's web tree" \
		"$(readlink "$tree/alice.kyriakon.net/www/leak")" \
		'../../bob.kyriakon.net/www/secret.html'
	check "and out of her capsule tree" \
		"$(readlink "$tree/alice.kyriakon.net/gemini/leak")" \
		'../../bob.kyriakon.net/www/secret.html'
	check "leak resolves to bob's bytes" \
		"$(cat "$tree/alice.kyriakon.net/www/leak")" "$BOB_SECRET"
	check "gitleak is an absolute link to the landing checkout" \
		"$(readlink "$tree/alice.kyriakon.net/www/gitleak")" "$tree/landing/www/.git/config"
	check "the gitleak target holds a git config" \
		"$(grep -c '^\[core\]$' "$tree/landing/www/.git/config")" 1
	check "a complete fixture passes its own check" \
		"$(assert_fixture "$tree" >/dev/null 2>&1 && printf yes || printf no)" yes

	# The check has to fail on the mistake, not restate the tree: a missing link
	# and a link whose target bytes are wrong are the two a careless edit makes.
	rm "$bad/alice.kyriakon.net/www/leak"
	check "a fixture with no leak link is refused" \
		"$(assert_fixture "$bad" >/dev/null 2>&1 && printf yes || printf no)" no
	rm -rf "$bad"
	mkdir "$bad"
	make_fixture "$bad"
	printf 'someone else wrote this\n' > "$bad/bob.kyriakon.net/www/secret.html"
	check "a leak serving the wrong bytes is refused" \
		"$(assert_fixture "$bad" >/dev/null 2>&1 && printf yes || printf no)" no

	# The configs the daemons will read, and the responder's: the socket, not a
	# root, and no `.git` block to rely on.
	conf=$(static_conf "$tree")
	check "static.toml roots at the fixture" \
		"$(printf '%s\n' "$conf" | grep -cF "root = \"$tree\"")" 1
	check "static.toml puts both sockets inside it" \
		"$(printf '%s\n' "$conf" | grep -cF "socket = \"$tree/run/")" 2
	check "static.toml names the host map" \
		"$(printf '%s\n' "$conf" | grep -cF "hosts = \"$tree/static-hosts\"")" 1
	check "the fixture maps the group domain to alice's tree" \
		"$(cat "$tree/static-hosts/parish.example")" "alice.kyriakon.net"
	check "and the second hosted domain to the same tree" \
		"$(cat "$tree/static-hosts/other.example")" "alice.kyriakon.net"
	check "the site owner's WKD-looking upload is in her tree" \
		"$(grep -c 'member WKD' "$tree/alice.kyriakon.net/www/.well-known/openpgpkey/hu/kei1q4tipxxu1yj79k9kfukdhfy631xe")" 1

	conf=$(httpd_conf "$tree" 19650)
	check "httpd.conf chroots to the fixture" \
		"$(printf '%s\n' "$conf" | grep -cF "chroot \"$tree\"")" 1
	check "httpd.conf serves the member's name" \
		"$(printf '%s\n' "$conf" | grep -cF "server \"$HOST\"")" 1
	check "and the group site's domain" \
		"$(printf '%s\n' "$conf" | grep -cF 'server "parish.example"')" 1
	check "httpd.conf hands every path to the responder" \
		"$(printf '%s\n' "$conf" | grep -cF 'fastcgi socket "/run/static-httpd.sock"')" 2
	check "httpd.conf names no root" \
		"$(printf '%s\n' "$conf" | grep -c '^[[:space:]]*root ')" 0

	conf=$(group_httpd_conf 19650 19651 19652 19653 "$tree/tls.crt" "$tree/tls.key")
	check "the hosted shape reserves the exact WKD path" \
		"$(printf '%s\n' "$conf" | grep -cF 'location "/.well-known/openpgpkey"')" 2
	check "and its subtree" \
		"$(printf '%s\n' "$conf" | grep -cF 'location "/.well-known/openpgpkey/*"')" 2
	check "both reserved locations precede each catch-all" \
		"$(printf '%s\n' "$conf" | awk '/^server / { tls = 0; reserved = 0 } /tls \{/ { tls = 1 } tls && /openpgpkey\/\*/ { reserved = 1 } tls && /location "\/\*"/ { if (!reserved) bad = 1 } END { print bad ? "no" : "yes" }')" yes

	conf=$(gmid_conf "$tree" 19650)
	check "gmid.conf chroots to the fixture" \
		"$(printf '%s\n' "$conf" | grep -cF "chroot \"$tree\"")" 1
	check "gmid.conf serves the member's name" \
		"$(printf '%s\n' "$conf" | grep -cF "server \"$HOST\"")" 1
	check "and the group site's domain" \
		"$(printf '%s\n' "$conf" | grep -cF 'server "parish.example"')" 1
	check "gmid.conf hands every path to the responder" \
		"$(printf '%s\n' "$conf" | grep -cF 'fastcgi socket "/run/static-gemini.sock"')" 2
	check "gmid.conf names no root" \
		"$(printf '%s\n' "$conf" | grep -c '^[[:space:]]*root ')" 0
	check "and no .git block" \
		"$(printf '%s\n' "$conf" | grep -c 'location')" 0

	self_test_end
}

case "${1:-}" in
--self-test)
	[ "$#" -eq 1 ] || usage
	self_test
	;;
--rehearse-wkd)
	[ "$#" -eq 1 ] || usage
	full_run "$1"
	;;
"")
	full_run
	;;
*)
	usage
	;;
esac
