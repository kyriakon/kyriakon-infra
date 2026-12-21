# Runbook

This is the public half of the operational runbook for kyriakon.net. Each section below is a procedure for something that happens on this platform, written in the order the steps run, or a record of what was decided or checked where there is no step to run. The procedures live here, beside the configuration they describe, so a reader can check them against it.

The other half stays off the repository. It holds who holds the second root credential, where the offline copy of the backup repository lives and what unlocks it, how to reach the operator when the operator is unreachable, and the dates the tokens were rotated. `docs/operations/private-half.md` lists the headings that half needs and what belongs under each.

## How to read this

Every command runs on the mail box as root unless the step says otherwise. `doas` is how an admin reaches root, because root over SSH is disabled (`openbsd/etc/sshd_config`, `PermitRootLogin no`) and each admin logs in with a personal key as an unprivileged user. Every root action then has a name on it.

Three paths appear throughout:

- `/usr/local/src/kyriakon-infra` is the box's checkout. It is owned by root and readable by everyone, so the operator can read it and run what is in it through `doas` without a root login, while root stays the only account that can change it. Update it with `doas git -C /usr/local/src/kyriakon-infra pull --ff-only`.

  A box whose checkout is still under `/root` cannot be read by the operator at all, because `/root` is mode 0700. Move it once:

		doas install -d -m 0755 -o root -g wheel /usr/local/src
		doas mv /root/src/kyriakon-infra /usr/local/src/kyriakon-infra
		doas chown -R root:wheel /usr/local/src/kyriakon-infra
		ls /usr/local/src/kyriakon-infra   # as the operator, this should list
- `/root/bin` holds the copies that cron runs. `scripts/deploy-mail.sh` installs the `/root/bin` rows of `scripts/install-set.tsv` there, and `scripts/cron-apply.sh` writes the crontab lines that call them. Four rows have the `checkout` destination instead and are run from `/usr/local/src/kyriakon-infra/scripts`: `check-hygiene.sh`, `self-test-all.sh`, `gen-finger-page.sh` and `render-docs.sh`, which read the tree they are in and so have no installed copy. The compiled programs live at `/usr/local/sbin`, and the drain binary there is the scheduled row that cron runs every minute.
- `/root/.kyriakon-env` holds the box's values, mode 0600, one `export VAR=value` per line. `scripts/setup-env.sh` installs and merges it, and every cron line sources it, so no value is typed twice.

Deploy the configuration with `doas ksh /usr/local/src/kyriakon-infra/scripts/deploy-mail.sh`. It is idempotent, it installs the mail and web configuration, it rebuilds the Dovecot plugin and the encryptor, it creates the empty delivery keyring, and it restarts the daemons. It prints the firewall and `sshd_config` steps instead of taking them, because both are propose-only changes that a human applies.

The web half of that configuration now ends behind `scripts/deploy-relayd.sh`, which owns 443 and terminates TLS for every web name. On a box that has not run it, run it after the mail deploy; after that, a change to `/etc/relayd.conf` is that script on its own.

		doas ksh /usr/local/src/kyriakon-infra/scripts/deploy-relayd.sh

### The Titan upload port

The Titan upload listener has a public port of its own because gmid holds 1965 and cannot pass a Titan request to the handler. `scripts/pf-apply.sh` proposes the inbound rule for it when `TITAN_PORT` is set in `/root/.kyriakon-env`; `scripts/setup-env.sh` records that value, and the tracked template carries 1966. The handler's own listener is loopback only and is the forward target in `openbsd/etc/relayd.conf`.

Both changes are propose-only. The relayd listener block stays commented in the tracked file, and `pf-apply.sh` only prints the candidate diff until an operator runs it without `--check`. No agent runs the firewall step or turns the relay on. A run with no `TITAN_PORT`, or with the matching rule already present, changes nothing.

Run `doas ksh scripts/check-hygiene.sh` when you want the state of the box without changing anything. It reports permission drift against mtree, the blocklist verdict for the box's address, whether a cron job can still reach the tools it needs, whether the finger service is intact, whether the deployed catalogue matches the tracked one, whether the terraform guard and the restore snapshot are still in place, whether the restore installer's response file served from the site matches the tracked one, and whether the two files naming the mail domains agree. It exits non-zero when something is wrong.

## Test on the OpenBSD VM

The `script self-tests` job in `.github/workflows/checks.yml` boots a real OpenBSD
8.0 machine with `vmactions/openbsd-vm` and runs
`scripts/install-packages.sh --ci`, `scripts/install-packages.sh --check`,
`scripts/self-test-all.sh`, then builds `kyriakon-control-static` and runs
`scripts/verify-hosting.sh`, which starts that responder and both daemons against
a fixture chroot. This is the authoritative check for the shell and tools the box
runs; macOS and Linux are only proxies, and neither can run the daemon half.

Push a branch and open a PR, then read the job's log. To exercise something the
suite does not cover, add a step to that job on the branch and remove it before
merge. The VM runs its commands as root, has 30 minutes, and installs only the
rows marked `yes` in `openbsd/packages.tsv`; a test that needs another tool adds
a row there. It holds no deployed configuration or credentials for kyriakon.net,
and `terraform apply`/`destroy` remain human-only.

## Fuzz the parsers

Eight `cargo-fuzz` targets cover the parsers that read input the box does not
control: the encryptor's message and envelope parsers, the handler's FastCGI
reader and form decoder, the member path resolver, which asserts that a served
file is always one inside the member's own root, the From-header filter's
protocol and policy, the shared header, address and MIME parsers in
`mailparse/fuzz`, and the armour, packet and subkey walk `keygen-check` runs on
a submitted key in `keygen/fuzz`. The `fuzz` workflow in
`.github/workflows/fuzz.yml` runs each for two minutes every Monday and on
demand. That is coverage over time, not a merge gate: a crash is filed as a bug
with a regression test, not treated as a blocked PR.

Run one for as long as you want, by hand. The paths below are relative to the
`fuzz` directory the first command enters:

	cd kyriakon-encrypt/fuzz     # or control/fuzz, mailparse/fuzz, or keygen/fuzz
	cargo +nightly fuzz list     # the targets in this crate
	cargo +nightly fuzz run message -- -max_total_time=300

Nightly is required, because libFuzzer needs rustc's `-Zsanitizer`; install
`cargo-fuzz` once with `cargo install cargo-fuzz --locked --version 0.13.2`. The
workflow pins the nightly it uses, in its `nightly toolchain` step, because a
nightly that renames one of those flags fails every target at once; bump the date
there on purpose. A by-hand run can use whichever nightly is installed.

The seeds in `corpus/` are committed, so a fresh clone starts from the same cases,
and the corpus a run grows is kept between CI runs by the cache. The exception is
the FastCGI reader: its seeds are the wire format, which is bytes, and this
repository tracks no binaries. From `control/fuzz`, this writes a request the
reader accepts, up to and including its parameter pairs:

	mkdir -p corpus/request
	printf '%b' \
	  '\x01\x01\x00\x01\x00\x08\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00' \
	  '\x01\x04\x00\x01\x00\x14\x00\x00\x0b\x07REQUEST_URI/signup' \
	  '\x01\x05\x00\x01\x00\x00\x00\x00' > corpus/request/request

A crash or a hang is written to `artifacts/<target>/` in that same `fuzz`
directory. The file alone reproduces it:

	cargo +nightly fuzz run message artifacts/message/crash-<hash>

Treat it as a bug like any other: it gets a test in the crate it came from, and
the input that found it is added beside the seeds with `git add -f`, because
`corpus` is ignored. That works for text only: the pre-commit hook refuses a
tracked binary, so a FastCGI crash becomes a test with the bytes written out in
the test rather than a corpus file. The encryptor's targets call the pure parsers
only; the gpg packet listings they gate on are covered by unit tests, not by
libFuzzer.

## Deploy a merged change

`scripts/deploy.sh` is the normal deploy. It reads the last deployed commit from
`/var/db/kyriakon/deployed`, diffs it to the checkout's `HEAD`, and runs only the
deploy scripts that diff needs, in this order: `deploy-control.sh`,
`deploy-nsd.sh`, `deploy-mail.sh`, `deploy-relayd.sh`. The control plane
goes first because `deploy-mail.sh` refuses to finish unless
`kyriakon_control` is running, and `deploy-relayd.sh` refuses unless the handler
answers `signup.kyriakon.net` with 200. Each script is idempotent, so a second
run after a fix is safe.

From the workstation, one command updates the checkout and prints the plan:

	ssh -t kyriakon 'cd /usr/local/src/kyriakon-infra && doas git pull --ff-only && doas ksh scripts/deploy.sh --check'

The gold image installs `git` and `openbsd/packages.tsv` assigns it to `deploy.sh` and `deploy-control.sh`. A box built before that change needs `doas pkg_add git` once, because the pull above cannot run without it. `scripts/deploy.sh` installs its own row when it starts without `git`, so a checkout that already exists recovers without the manual step.

Run the same command without `--check` to apply the plan. A later run can be
narrowed with `--since <commit>`. The first run on a box with no marker is
`--all`, which runs every script and does not record, because with no diff it
cannot see a `pf.conf` or `sshd_config` change. After the manual checks, record
it:

	ssh -t kyriakon 'cd /usr/local/src/kyriakon-infra && doas ksh scripts/deploy.sh --record'

The script never applies `pf.conf`, `sshd_config`, a login class or the control rule in `openbsd/etc/doas.conf.control`. It prints the commands for each, and it does not advance the marker while one of them remains in the range. Apply the diff by hand, then run `--record`. A
`kyriakon.env` change also needs `doas ksh scripts/setup-env.sh` to merge the new
value, a `cron-apply.sh` change needs `doas ksh scripts/cron-apply.sh`, and a
terraform change needs the plan and apply you already run from the workstation.

The marker is `/var/db/kyriakon/deployed`, one line holding the commit and the
UTC time it was recorded. It is written by `--record`, or by a run whose range
had no manual step.

A deploy rewrites only what a script writes unconditionally. A generated member
or group vhost is rewritten when its own lane runs, so after a change to the
vhost shape, run each site's lane once (`scripts/provision-member-web.sh <user>`
and `scripts/provision-member-capsule.sh <user>`, or the group pair) and then
`scripts/cron-apply.sh --web`. `ksh scripts/check-hygiene.sh` reports any
generated vhost that still serves its tree from a `root` inside the chroot.

## The network edge

There is no provider-level firewall. Reachability is decided by which daemon binds where, over the stock `block return all` / `pass all` `pf.conf` that `scripts/pf-apply.sh` appends its pass rules to. That is the intended posture, decided in #703: the public mail and web surface is the product, and there is no stable operator source address to restrict 22 and 2222 to.

Open to the world by design: 22, 25, 53, 79, 80, 143, 443, 465, 993, 1965, and 1966 when the Titan upload is enabled, plus 2222 for the member git-shell and the onboarding TUI's `TUI_PORT` while the portal runs. `scripts/pf-apply.sh` appends the rules for 79 (the finger service `scripts/deploy-mail.sh` installs into `inetd`), 1965, 1966, 2222 and `TUI_PORT`; the rest are daemons listening under the stock `pass all`. 143 is Dovecot's STARTTLS listener (`ssl = required` in `openbsd/dovecot/dovecot.conf`, so it refuses a plaintext login). Ports 22 and 2222 are reachable from anywhere as well; their bound is key authentication and, on 2222, the confinement in `scripts/member-git-shell.sh`, not a source address.

`pf.conf` and `sshd_config` stay propose-only: `scripts/deploy.sh` prints the commands and never applies them, and a host rule change is made by hand after review. A provider firewall was considered and declined; the second-host and second-jurisdiction trigger in ADR 0007 is the point to revisit the layering, so it is not decided twice.

Loopback is filtered for one port. `scripts/pf-apply.sh` comments out the stock `set skip on lo` and appends a block-then-pass pair for `127.0.0.1:8080`, the signup vhost: a connection to it is blocked unless the sending socket belongs to root or `_relayd`; `_relayd` is the account relayd's relay workers drop to before they connect, and root is the deploy's direct probe. So the client address under a relayed request is trustworthy at last, because no unprivileged local process can reach the vhost to forge the header (#758). Nothing else on loopback changes: the stock `pass` still matches every other packet, and the block is limited to connection setup (`flags S/SA`), so replies ride the state the pass rule creates. The one thing that stops the change working is a `set skip on lo` spelling the script does not rewrite, and that stops the run rather than being ignored.

Check it after applying:

	# as a normal user: must fail, so the direct path is gone
	curl -sS -o /dev/null -H 'Host: signup.kyriakon.net' http://127.0.0.1:8080/apply || printf 'blocked\n'
	# through relayd: must serve the page
	curl -sS -o /dev/null -w '%{http_code}\n' https://signup.kyriakon.net/apply
	# loopback DNS is untouched
	dig +short @127.0.0.1 kyriakon.net.
	# both rules are loaded, in this order
	doas pfctl -sr | grep 'port = 8080'

The handler's log line for an ordinary application must then carry the client's address, never `127.0.0.1`.

## Publish the governance documents

The terms, the acceptable use policy and the privacy notice are `docs/terms.md`,
`docs/aup.md` and `docs/privacy.md`. The tracked copies carry `REPLACE_ME`
because this repository is public. The site build, `kyriakon-site` #3, runs this
command over them and renders the output:

	ksh scripts/render-docs.sh --out <the site build's docs directory>

It reads `/root/.kyriakon-env` (override with `--env <file>`). `POSTAL_ADDRESS`
is both the cash-by-post address and the published trading address, by decision
(#397), so the two cannot disagree: `scripts/deploy-control.sh` writes the same
value into `postal_address` in both the drain's config and the handler's, which
are the two copies the approval email and the account page read it from.

The card rail needs two live Stripe Payment Link URLs, one for a person's year and one for an own-domain group's year. `scripts/setup-env.sh --stripe-payment-link` and `--stripe-group-payment-link` write them, or fill `STRIPE_PAYMENT_LINK` and `STRIPE_GROUP_PAYMENT_LINK` in `/root/.kyriakon-env` by hand. `deploy-control.sh` refuses an unset or placeholder value.

The same deploy writes the public DNS values every body's recipe is generated
from. `KYRIAKON_IPV4` and `KYRIAKON_IPV6` come from `/root/.kyriakon-env`, and
`dkim_public_key` is read from `openbsd/etc/nsd/kyriakon.net.zone`, so the zone
stays the one copy of the key. The deploy stops on an unset or placeholder
value rather than installing a recipe that names an address the box does not
answer on.

`ICO_REFERENCE`, `EU_REPRESENTATIVE` and `EU_REPRESENTATIVE_CONTACT` belong to
separate decisions. Set them with the same script when those decisions are made:

	doas ksh scripts/setup-env.sh --ico-reference '...' \
	  --eu-representative '...' --eu-representative-contact '...'

The render step refuses when a document names one and the value is absent. It
also refuses when any `REPLACE_ME` remains in an output, so a placeholder cannot
reach the public web.

Run the script from the site build rather than by hand, so a change to a document
or to a value cannot leave the served pages stale.

`scripts/deploy-control.sh` runs the same script with `--gemini` to stage the
capsule's copies under the directory `/etc/onboard/onboard.toml` names, so the
same values are required for a control plane deploy. The deploy refuses when a
page would carry a placeholder, and the handler refuses to start when a staged
page is missing.

## What is not built yet

These procedures name the pieces that exist at this commit, and mark the ones that do not:

- The control plane is decided in #156 and partly built: the handler is a FastCGI responder, the member content responder (`kyriakon-control-static`) serves what members publish, and the drain, `kyriakon-admin` and the portal (`kyriakon-control-tui`, the program an applicant's ssh session runs) are built and installed by `scripts/deploy-control.sh`. The portal reads an application's stage from the handler, holds one address to two concurrent sessions and the box to a small total, with its session files under `/var/db/kyriakon-onboard-tui`; a clean exit removes a session's file and a killed one is pruned by the next start. The account page, the portal's application flow and its member path are still to come, so provisioning a member is manual until they land.
- The portal's stage events (a status read, an abandoned session) go to `authlog` at facility `AUTH`, and carry no address and no answer. The handler's own line in `/var/log/daemon` carries the route, its token and the address, and no answer.
- The portal's account is `hello`, as the TUI spec names it. The live box still has it as `onboard`, so rename it before the portal is enabled: `doas usermod -l hello onboard` (the rename leaves the group named `onboard`; `deploy-control.sh` uses `id -gn hello`, so no group rename is needed), install `openbsd/etc/login.conf.d/hello`, `doas usermod -L hello hello`, `doas cap_mkdb /etc/login.conf`, remove `/etc/login.conf.d/onboard`, then install the tracked `sshd_config.onboard` with its port substituted and run `doas sshd -t -f /etc/ssh/sshd_config.onboard`. It is locked with `usermod -p '*'` while unreleased; at release restore the empty field with `usermod -p '' hello`.
- The per-member hosting configuration is merged into the repository and not applied: the chroot under `/home/www`, the generated vhost indexes, the port split that separates git from the chrooted sftp server. Applying it is a sequence of propose-only steps rather than a script, so it is done once, by hand, and the order is in the pull request that added it (#160).
- The quota is scripted and has been applied: `scripts/quota-apply.sh --enable` turns quotas on and `--all` applies the 5 GB allowance to the accounts that already exist. `scripts/add-user.sh` sets it at creation.

  `/home` carries user quotas only, since every account has its own group of the same name. The boot-time check in `/etc/rc` runs `quotaon -a` without that restriction, so it prints one line about the missing `/home/quota.group` on every boot before it reports user quotas turned on. That line is expected, and it is the only place it appears, because `--enable` passes `-u` and stays quiet.
- Per-member certificates and the queue that holds them against the Let's Encrypt refill rate are decided in #166 and not built. A member's own vhost has no certificate to serve yet.
- The offline copy of the backup repository is #109 and #116, both open.
- `scripts/deploy-mail.sh` installs `check-keyring-inventory.sh`. `scripts/cron-apply.sh` schedules it and removes the retired Git drift job. The off-box collector is `scripts/collect-key-inventory.sh`.

## Provision a member

Provisioning is manual today. The service that will take it over is covered in the next section.

1. Create the account.

		doas ksh scripts/add-user.sh <username>
		doas passwd <username>

   `add-user.sh` creates the OS account with `/sbin/nologin` as its shell and an empty Maildir at `/home/<username>/Maildir`. The account starts with no password, which is why `passwd` follows.

   It also sets the account's 5 GB allowance, and joins it to the `members` group that the sshd configuration matches for sftp and git. `doas ksh scripts/quota-apply.sh --clear <username>` removes an account's allowance and leaves everything else about it alone, where an account without a limit is unlimited: that is the way to exempt one account from the 5 GB, not a way to stop it using disk. If either is missing on the box it prints a note instead of failing, because neither is needed for mail: `doas ksh scripts/quota-apply.sh --enable` turns quotas on, and `doas ksh scripts/deploy-mail.sh` creates the group. An account created before either ran needs `doas usermod -G members <username>` and `doas ksh scripts/quota-apply.sh <username>`.

2. Install the member's public key in the box keyring. Delivery reads `/etc/kyriakon/keys/<localpart>.asc`; install the ASCII-armored key there, root-owned and `0644`. Do not commit the key to the repository or copy one from Git history.

		doas install -m 0644 -o root -g wheel <key-file> /etc/kyriakon/keys/<localpart>.asc
		doas ksh /usr/local/src/kyriakon-infra/scripts/deploy-mail.sh

   Delivery reads the keyring per message, and the encryptor fails closed when the key is missing. The Dovecot plugin returns `MAIL_ERROR_TEMP` for every encrypt failure, so nothing is bounced at once: the LMTP delivery answers a temporary failure, smtpd keeps the message in its queue and retries for the four-day queue lifetime, and the sender defers it until its own queue expires. What the operator sees is repeated deferrals in `/var/log/maillog`, the message in `doas smtpctl show queue`, and `kyriakon-encrypt: no public key for "<localpart>" in keyring` in `/var/log/maillog` from the encryptor. Installing the key ends the retries, and the queued mail is delivered on the next pass.

3. Check the account.

		id <username>
		stat -f '%Su' /home/<username>/Maildir
		doas ksh scripts/check-hygiene.sh

   The first command must show `/sbin/nologin` as the shell, and the second must print the username. A Maildir owned by root lets the account authenticate while every IMAP session fails.

4. Check delivery with a message from an address outside the platform, then read the stored file.

		ls -t /home/<username>/Maildir/new/* | head -1
		doas gpg --list-packets /home/<username>/Maildir/new/<the file> | head

   The message must be PGP ciphertext in the Maildir. Plaintext, or a quoted copy of one, is a fault in the delivery path and not something to work around.

5. Provision their hosting: the public tree, the upload key, the site and the capsule.

		doas ksh scripts/provision-member.sh <username> /path/to/their-upload-key.pub

   It builds the public root at `/home/www/<username>.kyriakon.net`, hands `www/` and `gemini/` to the member, creates `/home/<username>/repos` and the bare `pass.git` repository inside it, installs `/usr/local/libexec/member-git-shell.sh` and the login class that runs it on port 2222 (so the password entry keeps `/sbin/nologin`), and writes the upload key to `/etc/ssh/authorized_keys/<username>` (root:wheel 0644) and to `.ssh/authorized_keys` (root:<group> 0640 inside a `root:<group>` 0750 `.ssh`). Each key line in both copies carries the `restrict` option, so a lapse that empties the `members` group does not fall back to sshd's default forwarding. The managed copy is the one sshd reads for members once the `AuthorizedKeysFile /etc/ssh/authorized_keys/%u` line is applied to the `Match Group members` block of `/etc/ssh/sshd_config`; see the PR for that diff and the `sshd -t` and reload steps. The home copy keeps the session working until then, and after it is defence in depth only, because `/home/<username>` stays member-owned and the member can rename `.ssh` away. The shell accepts only the three git commands, only a repository under `/home/<username>/repos/<name>.git`, and passes `core.hooksPath=/dev/null`, `core.fsmonitor=false` and `GIT_CONFIG_GLOBAL=/dev/null`, so neither a repository uploaded through sftp nor a `~/.gitconfig` can run a command on a push or fetch. It then runs three lanes: `scripts/provision-member-web.sh` writes the member's `httpd` file, `scripts/provision-member-capsule.sh` writes the member's `gmid` file and generates the platform's self-signed capsule pair the first time it runs, and `scripts/provision-member-acme.sh` writes the member's `acme-client` block and files the certificate request with the queue.

   The upload key is the applicant's, so it is a file and only the public half goes in: pass it as the second argument. With none, the script reads `/var/db/onboard/keys/<username>.pub`, where the drain will put it, and stops before building anything when nothing is there.

   The member files are not served until the indexes are rewritten and the daemons reloaded, which is the same command the deploy uses:

		doas ksh scripts/cron-apply.sh --web --check
		doas ksh scripts/cron-apply.sh --web

   A published file is reached through `kyriakon-control-static`, not through a `root` in the member's vhost: both daemons hand every path to it over a socket, and it opens the path one component at a time with `O_NOFOLLOW` from the member's own tree. Two things an operator will meet because of that. A symlink is refused as a 404 wherever it points, including into the member's own `www/` or `gemini/`: the member's tree is theirs to arrange, but not with links, and `scripts/verify-hosting.sh` asserts that on both front-ends. A file over 16 MiB is refused (413 on the web, 59 on the capsule), so a member who uploads a video should be told the limit rather than left wondering why it does not appear; one under the cap is sent as it is read, so a large image does not cost a copy per download.

   The certificate is issued later. The queue attempts a name on the next fifteen-minute pass while fewer than 40 `kyriakon.net` attempts sit in the last seven days, and one name every 202 minutes once the count reaches 40. `doas ksh scripts/acme-queue.sh --status` shows the request and its age. On the pass that issues it, the queue itself runs the web lane and `cron-apply.sh --web` again, which writes the member's block behind the relay, adds its keypair to `/etc/relayd.conf` and reloads. `curl -sI https://<username>.kyriakon.net/` reads 200 only after that has happened.

   Then the checks that matter. `doas sshd -T -f /etc/ssh/sshd_config -C user=<username>,lport=22` reports the chroot, the forced sftp and `authorizedkeysfile /etc/ssh/authorized_keys/<username>` once the hand step has landed. The same with `lport=2222` reports no chroot and `forcecommand /usr/local/libexec/member-git-shell.sh --force`, so the same key reaches the git session and every request on that port goes through the wrapper. An sftp client on 2222 must be refused rather than open a session:

		sftp -P 2222 <username>@mail.kyriakon.net

   It prints the wrapper's `kyriakon git shell: refusing a command that is not git-receive-pack or git-upload-pack` line and `Connection closed`, then exits non-zero. A prompt or a directory listing means the session is not going through the wrapper. The attempt cannot by itself show whether the ForceCommand landed, because sshd runs an external subsystem request through the login shell either way; the `sshd -T ... lport=2222` output above is what reports it. `httpd -n -f /etc/httpd.conf`, `gmid -n -c /etc/gmid.conf` and `relayd -n -f /etc/relayd.conf` are silent. An sftp session as the member on 22 puts a file into `www/`.

Do not give the account a shell. `chsh -s /bin/ksh <username>` undoes the platform's central safety property. The operator account is the one exception, and `deploy-mail.sh` flips it back to `/bin/ksh` on every run.

The per-member hosting design in #154 adds three things to this path: membership of the `members` group, the generated `httpd` and `gmid` files for the site, and the quota entry. `add-user.sh` does the group and the quota, and `provision-member.sh` does the rest of the hosting: it writes the member's own `httpd` and `gmid` files through its lanes, queues the certificate, and `scripts/cron-apply.sh --web` rewrites the indexes and the relayd member keypair region and reloads the daemons. Until the drain lands, this is the whole of provisioning a member.

## Provision own-domain hosting

An own-domain body's hosting is keyed by the body's domain, and it is served from the site owner's member tree. The upload session is chrooted to `/home/www/<site-account>.kyriakon.net`, and `sshd_config` is applied by hand, so a domain-named document root would need that file changed. Instead the vhost names the domain and the responder is told which tree that name belongs to: `scripts/provision-group-web.sh` writes `/etc/onboard/static-hosts/<domain>` holding `<site-account>.kyriakon.net`, and both front-ends' paths go to the responder. A body's upload path is the same as a member's. The map file is root-owned; without it the responder looks for a directory named after the domain and answers 404 for the whole site, so `provision-group-capsule.sh` refuses to run until the web lane has written it.

The drain applies the hosting from the group intent on approval. For a body already approved, or to repair a generated file, run the three lanes with the domain and the site owner's account:

	doas ksh scripts/provision-group-web.sh <domain> <site-account>
	doas ksh scripts/provision-group-capsule.sh <domain> <site-account>
	doas ksh scripts/provision-group-acme.sh <domain> <site-account>
	doas ksh scripts/cron-apply.sh --web

The site owner's tree has to exist first. `provision-member.sh <site-account> [upload-key-file]` builds it with or without a key, and a group whose site owner has no key has a tree and no site until they add one.

The three lanes write `/etc/httpd.d/<domain>.conf`, `/etc/gmid.d/<domain>.conf` and `/etc/acme-client.d/<domain>.conf`. `cron-apply.sh --web` rewrites the three indexes, fills the relayd keypair region and reloads what changed. The web lane writes the apex and `www` port 80 vhosts first, each with its challenge location before the redirect. The two loopback vhosts appear only once `/etc/ssl/<domain>.fullchain.pem` exists, so the name answers the challenge and serves nothing over TLS until the certificate lands. `relayd-members.sh` adds the domain's keypair line on the same pass.

The certificate is one order for the domain and `www.<domain>`. The body's A and AAAA records for `@` and `www` have to be live first, or the queue holds the name rather than spending an authorization failure. `doas ksh scripts/acme-queue.sh --status` reads the request and its age. The order joins the queue and is attempted once the own-domain timer allows it, which during a quiet week is the next pass. Own-domain attempts keep their own timer, so they neither spend nor wait on `kyriakon.net`'s burst window and refill. It spends one of the body's own registered-domain certificates, not `kyriakon.net`'s. On the pass that issues it, the queue runs the web lane and `cron-apply.sh --web` again, which writes the loopback vhosts, the relayd keypair and the reload.

The capsule gets its own self-signed pair at `/etc/ssl/capsule-<domain>.crt` and `/etc/ssl/private/capsule-<domain>.key`, with `/etc/ssl/capsule-<domain>.cnf` beside it. The pair is generated once, lasts ten years, carries the domain in its subject alternative names and is marked `CA:FALSE` critical. Its fingerprint is what the account page publishes. A lost half regenerates the pair, and every reader trusts it once.

`scripts/renew-acme.sh` reads the generated blocks in `/etc/acme-client.d`, so the domain certificate renews in the daily lane and restarts relayd. Renewals spend none of the refill.

The configuration parses are checked on the box, not by any self-test here:

	doas httpd -n -f /etc/httpd.conf
	doas gmid -n -c /etc/gmid.conf
	doas acme-client -n
	doas openssl x509 -in /etc/ssl/capsule-<domain>.crt -noout -text

The first three print nothing and exit 0. The last shows `DNS:<domain>` and `CA:FALSE` under a critical basic constraint. A live request for `http://<domain>/.well-known/acme-challenge/` is the only way to prove the challenge vhost is served, and `http://www.<domain>/` proves the second name.

No new environment value is needed. `ACME_D`, `PUBLIC_ROOT` and `ACME_QUEUE` are the same overrides the member lanes use, and only the self-tests set them.

To remove a body's domain, close it from the console:

	doas kyriakon-admin group remove <domain>

The drain removes the domain's lines from the mail tables, its generated vhosts, capsule block, certificate material and queued order, then closes every account in the group through the deletion path and deletes the group record. A card-paying group's subscription is stopped with `scripts/stripe-api.sh cancel <subscription-id> <key-file>` before its token goes, so the body is not billed again. The records in the body's own zone stay there, and the body removes them.

### Hand a site to a replacement owner

A site owner leaving the group hands the role to the replacement the removal intent names. The drain builds the replacement's tree, runs the three lanes at it, writes the replacement into `group.json`, and mails them once if they hold no key. It copies no key. The replacement adds their own upload key from the account page, re-entering the mail password, and that runs the three lanes again. Until then the site serves what is already in the tree and nothing can be uploaded.

Past handovers copied the departing owner's key into the replacement's key file, so compare the two when a site changes hands:

	doas grep -o '"fingerprint": "[^"]*"' /var/db/onboard/accounts/<username>/account.json
	ssh-keygen -lf /etc/ssh/authorized_keys/<username>

Every line of the key file has to match a fingerprint the record lists. Remove a line that matches none with an editor and run `ssh-keygen -lf` again. That key reaches the same sftp tree and the git session on 2222.

## Provision through the control plane

The service is decided in #156, and the drain it needs is built: `scripts/deploy-control.sh` installs it and `scripts/cron-apply.sh` schedules it. This section records the shape an operator will work with, so that the decisions are findable beside the procedures they change.

Two halves run with different privilege. The handler is a FastCGI responder, reached by httpd's `signup.kyriakon.net` vhost for the web form and by gmid's signup block for the capsule, with `relayd` terminating TLS ahead of both. It holds no secrets, writes the raw Stripe body and its signature header, files applications, and writes account-page intents. The drain is a one-minute cron job, with a second hourly job for the sweeps, and it owns provisioning, manual payment credits, key publication pull requests, certificate requests, the lifecycle transitions and their notices, the 90-day application purge and the grace sweeps. Notices leave through the local `smtpd` enqueuer, so `filter-dkimsign` signs them the way it signs everything else.

The state is flat files, one directory per account. `account.json` holds the state, the contact and recovery addresses, the upload-key fingerprints and dates, the rail and token reference, the paid-until date and the approval decision. `notices.jsonl` appends each notice with its timestamp, address and any permanent delivery failure a bounce reported. `application.json` holds the application answers and the purge deletes it. The root-only `reviewed/` and `verified/` records are purged with the application, and an upgrade folds the old `webhooks/processed.jsonl` into `verified/processed.jsonl` from `scripts/control-store.sh`. An own-domain body has `groups/<domain>/group.json` instead of one account record holding its payment state: it carries the domain, the body's name and kind, the payment block, the mailbox accounts and the site owner, and each mailbox's `account.json` carries a `group` reference and no paid-until date of its own. A top level `intents/` directory holds pending work, one file per item, and `journal.jsonl` records transitions. The drain appends the journal entry before it carries the transition out, so a crash leaves a record it can rerun. The build fixes the store's path, and the drain adds that path to the payload of `scripts/backup.sh`, which today copies `/home`, `/etc/mail` and the capsule certificate pair.

An account approved without charge has no `payment` block at all, so it has no token, no window and no paid-until date, and its approval writes no ledger line. It never lapses and no grace or deletion notice runs for it. The drain sends it one note a year, on the creation anniversary, and `kyriakon-admin free` prints how many such accounts the store holds. It ends by the member's request, a breach of the acceptable use policy, or the operator closing one that has been unreachable and unused for a year, and then takes the ordinary deletion path.

The account page logs a member in with the mail password and nothing else. `scripts/deploy-control.sh` installs `/usr/local/libexec/kyriakon-authcheck`, and the handler runs it through `doas`. The rule cannot name `doveadm auth test` itself, because `doas.conf(5)` matches arguments literally and the username would be refused. It names the checker, which takes one username, one proof directory and the source address the request came from, reads the password from stdin and runs only that subcommand. A name with no member account record in the control store is refused before `doveadm` runs, so a system account gets the wrong-password answer. Ten failed passwords for one member from one source inside fifteen minutes are refused with that same answer before `doveadm` runs, and that pair's record clears on a success or when the window passes. The count is per member and source, so a run of failures against a published localpart refuses the source that made it and not the member: a login from anywhere else for the same name still reaches `doveadm`. On success it writes a proof under `/var/db/kyriakon/logins` and prints its token. The handler stores that token in the session record it writes, and the drain reads the proof file back before it acts on a close or export, so a session the handler invented proves nothing. The deploy creates the proof directory root-owned 0700. Append the tracked line in `openbsd/etc/doas.conf.control` to `/etc/doas.conf`, then run `doas -C /etc/doas.conf`. The deploy prints both steps when the line is missing, and until it is there every login is refused. The handler reads only the signed-in member's account record, that member's group record and the notices it renders; every store path is built from the session's validated username, and it never opens another member's record, the journal, a request, the ledger or the mail spool.

`kyriakon-admin credit (--token <t> | --username <u>) --rail <cash|cash-hand|monero> --amount <gbp> --received <YYYY-MM-DD> [--rate <gbp-per-xmr>]` records one payment against the account's token. A body's group holds one token for the whole group, so `--username` naming any mailbox in the group resolves to that group's token and writes the one date every mailbox shares. The drain applies it on its next pass, sets the paid-until date, sends the receipt and appends the ledger line. A Monero credit records the rate in force on `--received`: `--rate` when the operator read it from the market, otherwise the fresh `rates/xmr-gbp.json` cache, in `rate_received`, `rate_received_source` and `rate_received_at`. With no fresh rate the row leaves those fields empty and names the gap in its note. The window quote that produced the amount stays in `rate_quoted`, `rate_source` and `rate_at`, and a renewal does not repeat a previous year's quote. A second credit on a token already credited needs `--confirm-double`, and a credit reaching more than 24 months past `--received` needs `--override <reason>`, whose reason is journalled. Thirty days before a prepaid account's paid-until date the drain sends the platform's own renewal notice, once for that date. A card account gets Stripe's upcoming-invoice reminder instead, and a body's group gets the same note to the address its application gave, naming the group's own price.

`kyriakon-admin prepaid list --window open [--expiring <days>]` is the first command of the weekly pass. It lists each open window's token, username, rail, close date and days left, sorted by close date, and `--expiring 3` narrows the list to the windows closing within three days. A body's group window is in the same list, with the site owner the token is indexed under as its username. Only `--window open` is accepted.

`kyriakon-admin window extend --token <t> --days 14 --reason <text>` gives an open window its one extension when the member says the money is in the post. The drain moves `closes_at` fourteen days on and increments the window's counter on its next pass. A second extension from the same window is refused and journalled. A window that reaches its close date with no credit recorded lapses the account. The sweep runs `scripts/lapse-user.sh`, so mail stays readable and published pages stay up while sending, uploading and pushing stop, and the forty-day grace starts. Lapse rewrites both key copies so each key line carries `restrict`; the option keeps forwarding and PTY allocation off on ports 22 and 2222 after emptying `members` removes the Match block that carried the ban. With thirty days of the grace left the drain sends the grace notice, at day 33 it sends the final notice, and at the end of the grace it runs the same deletion transition as a closed account. A credit recorded before the sweep reaches the closed window leaves the account active: the date is set, so the window closes as paid and nothing lapses. A body's group window takes the same one extension under the same rule, and a group that reaches its close date lapses whole: every mailbox stops sending, uploading and pushing, one notice goes to the body, and the group's forty-day grace starts from the sweep that lapsed it rather than from the old close date.

On the box, `doas sshd -T -f /etc/ssh/sshd_config -C user=<username>,lport=22` and the same with `lport=2222` report `disableforwarding no` and `permittty yes` for a lapsed account, because emptying `members` removes the Match block. The key option still refuses a forward: `grep '^restrict ' /etc/ssh/authorized_keys/<username> /home/<username>/.ssh/authorized_keys` must name each copy, and `ssh -N -L 9000:127.0.0.1:22 <username>@mail.kyriakon.net` must fail the forward while IMAP and inbound mail keep working. Restore leaves `restrict` in place, and the member Match applies the same ban to an active account. An account that was already lapsed before this change keeps a bare key until `lapse-user.sh` runs for it again, so run `doas ksh /usr/local/src/kyriakon-infra/scripts/lapse-user.sh <username>` once for each existing lapsed account after the scripts are deployed.

`kyriakon-admin monero address <username> <address>` records the subaddress the operator's own wallet made for a Monero member: one per account, permanent, never rotated or reused, and a second, different address is refused. Run it after `monero-wallet-cli` prints the address, once per member; until then the account page says the address is not ready rather than showing an empty field. It writes the account and the status page's copy, so both pages carry it at once.

The window opens with one quote, `price ÷ rate` rounded up to six decimal places, and that number is honoured for the window's fourteen days. The rate comes from CoinGecko's public price endpoint and is cached in `rates/xmr-gbp.json`; the drain refreshes it at most once every twenty-four hours and the handler renders the quote recorded on the account without asking the source anything. `doas cat /var/db/onboard/rates/xmr-gbp.json` shows the cached rate, its source and its fetch time. A source that cannot be reached with a cache present gives the cached rate marked stale, and the page shows no Monero block rather than a quote it cannot refresh; with no rate ever fetched the window opens with cash by post as the only prepaid rail. The fetch runs the `curl` named by `rates_fetch` in `drain.toml`, so a box without it logs `cannot run the rate fetch` on each attempt and quotes nothing; `scripts/deploy-control.sh` warns when that path is missing.

`kyriakon-admin credit --note <text> --rail <cash|monero> --amount <gbp> --received <YYYY-MM-DD>` records money that cannot be joined to an account: an envelope with no token, or Monero sent to the wallet's main address. The drain holds it in `ledger/unattributed.jsonl` marked `held`, with the rail, amount, date, note and any transaction id, and writes nothing against a member. The money is not income until it is attributed. `cash-hand` is refused with a note, because that rail is keyed by a username. A transaction id already held or credited is refused, naming the first date and id.

`kyriakon-admin reconcile list` prints every held item with its id, rail, amount, date and note. `kyriakon-admin reconcile attribute <UN-id> --token <t>` joins one item to an account as an ordinary credit: the next drain sets the paid-until date one year from the held date, sends the receipt and appends the ledger line keyed by the token, then marks the held line `attributed` with the token and never the username. An item that is not held, a token not in the index, and a token already credited are refused; a second payment on a credited token is attributed as a renewal with `kyriakon-admin reconcile attribute <UN-id> --token <t> --confirm-double`, and an old held date that would pass the 24-month ceiling takes `--override <reason>` the same way. `kyriakon-admin reconcile return <UN-id> --note "<evidence>"` closes an item that went back or was kept, appends the evidence to the note and writes no payment line. To close an unclaimed item as income at the tax year end, use `kyriakon-admin reconcile return <UN-id> --note "taken as income at the end of <YYYY-YY>"`. The item leaves the held queue and the export's `# unattributed` table, and the note is the accountant's record of the year it was recognised in.

`kyriakon-admin payment show --username <u>` prints the account's rail, paid-until date and every ledger line keyed by its token, including a refund's `refund_of` and `settled_on`. A group mailbox prints the group's one rail, token and date instead, because that is where the payment lives. It reads the ledger strictly, so a corrupt line is an error rather than a payment history that looks empty.
`kyriakon-admin reconcile list` prints every held item with its id, rail, amount, date and note. `kyriakon-admin reconcile attribute <UN-id> --token <t>` joins one item to an account as an ordinary credit: the next drain sets the paid-until date one year from the held date, sends the receipt and appends the ledger line keyed by the token, then marks the held line `attributed` with the token and never the username. An item that is not held, a token not in the index, and a token already credited are refused; a second payment on a credited token is recorded as a renewal with `kyriakon-admin credit --confirm-double`. `kyriakon-admin reconcile return <UN-id> --note "<evidence>"` closes an item that went back or was kept, appends the evidence to the note and writes no payment line. To close an unclaimed item as income at the tax year end, use `kyriakon-admin reconcile return <UN-id> --note "taken as income at the end of <YYYY-YY>"`. The item leaves the held queue and the export's `# unattributed` table, and the note is the accountant's record of the year it was recognised in. A transaction id already held is refused, naming the first date and id.
`kyriakon-admin refund (--token <t> | --username <u>) --rail <card|cash|cash-hand|monero> --amount <gbp> --reason <text> (--close | --excess) [--rate <gbp-per-xmr>]` records a refund against the most recent payment the token made. The drain appends a negative ledger line naming the `seq` it reverses, and sends the notice that states the date the refund will be settled. It refuses a rail the payment did not arrive on, an amount larger than that payment, and a second identical refund. `--close` is a cancellation inside the fourteen days: it must be the full amount, it sets the account closing, and it starts the seven-day closing window. `--excess` is an overpayment or a duplicate: it may return no more than the part of the payment that never bought time (`amount - applied_gbp`), so a full return is `--close`, and it leaves the account state and the paid-until date alone. A group's token takes `--excess` only, and a group's fee is one payment applied in full, so there is nothing unapplied to return: both `--close` and `--excess` are refused with the reason, and the transition that ends a group is `kyriakon-admin group remove <domain>`. A card refund prints the `refund-<seq>` `Idempotency-Key` for the Stripe refund the operator then issues. A Monero refund returns the XMR recorded on the receipt line, or with `--rate` the sterling price at the refund-date rate, and the ledger line records which. A posted-cash refund goes back by post, and no refund path holds a bank detail.

After posting the money, issuing the Stripe refund or sending the Monero, record the settlement against the same line:

`kyriakon-admin refund (--token <t> | --username <u>) --settled <YYYY-MM-DD> --seq <ledger seq>` completes the refund line the `seq` names. The sequence is the one `refund_of` shows on the refund, or the `seq` in `ledger export`; a settlement that omits it is refused, so a repeated command cannot settle a different refund.
`kyriakon-admin ledger export --tax-year <YYYY-YY|YYYY-YYYY> --format csv` prints the year's ledger for the accountant, ordered by `seq`. A payment, a window line and a settled refund appear in the year their own date falls in, between 6 April and the next 5 April: a settled refund uses `settled_on`, a cash-basis payout date, in place of `received_on`. Each row carries the token, the kind, the rail, the amount, the date and the rate fields, and none carries a username, an address or a note. A settled refund prints as a negative row and names the `seq` it reverses in `refund_of`; `refund_basis` says whether it gave back the recorded XMR or the sterling price, and `rate_refund` carries the refund-date rate when it was paid in sterling. Rows with a Monero receipt carry `rate_received`, `rate_received_source` and `rate_received_at` beside the window quote. After the keyed rows, a blank line and `# unsettled refunds` list the refund lines whose `settled_on` is empty, so a refund that has been filed but not paid is visible without counting as negative revenue. A second blank line and `# unattributed` introduce a second table, `id,rail,received_on,amount_gbp`, holding the payments in `ledger/unattributed.jsonl` still marked `held` and inside the year, because money with no token is not keyed and is not income until it is attributed. A missing ledger exports as headers and no rows. The command prints to stdout and writes nothing to the store, so redirect it where the accountant wants the file. The live files are never purged, so export an earlier year again by re-running the command.

Read a member's record by reading their `account.json`. The documents carry a version and the drain validates them on read, so a malformed file stops the drain with an error instead of being skipped.

When the drain is stuck, read in this order: the drain's log, the oldest file in `intents/`, then the last line of `journal.jsonl`. An intent that fails validation names its own file in the log, and a backlog of unapplied intents is what the monitoring signal in #173 alerts on. Rerunning the drain is safe. It verifies each event before acting, keys on the event id, and applies state through the repo-tracked scripts.

Do not edit `account.json` by hand. A hand edit that fails validation stops the transition rather than being repaired, and the journal then disagrees with the file.

### The application review mail

`drain.toml` names `admin@kyriakon.net` as the `reviewer`, and every filed
application is mailed there whole: the answers, the mail-key result, whether an
upload key was supplied, the rail, the no-charge flag and the three signed links
(`control/crates/drain/src/transitions/review.rs`). ADR 0005's ninety days cover
the store, not that mailbox. The drain purges `accounts/<username>/application.json`
and `applications/<token>.json` when the window ends, and it cannot reach a message
already delivered as ordinary mail.

The terminal form the mail prints names the application by its token:
`kyriakon-admin approve <username> <token>`, and the same for `approve-free` and
`decline`. The console signs the application that token names and refuses the
command when the record's username differs, so a second application filed for the
same name between the mail and the terminal is never what gets signed. Take the
token from the review mail. `kyriakon-admin show <username>` prints only the newest
application, so it cannot say which one the operator is deciding.

The console prints the fields the signature covers before it signs them, and
refuses a record whose fields are not the ones the review mail described: the
handler owns `applications/`, and a record rewritten after the mail is refused
with the changed field named instead of being signed. Re-read the application
against the mail and decide again.

Prune the review mail by hand. Delete each `Subject: kyriakon: control: application
filed (...)` message from `admin@kyriakon.net` once the decision is made, and no
later than the 90th day after the application was filed. The first exclusion in
`answer` (`control/crates/core/src/account/export.rs`) says ADR 0005's purge bounds
the text in the operator's mailbox, and that is only true while this is done.

### Where a member's key lives

An approval installs the member's public key at `/etc/kyriakon/keys/<localpart>.asc`, and an applied rotation replaces it. The encryptor reads that file on every delivery. A normal deploy leaves it alone. Verified recovery is the only source for a restored key, and no approval or rotation opens a repository change.

The application refuses a key it can inspect if the key advertises AEAD, expires, is revoked, or has no encryption-capable key or subkey. A well-framed block the parser cannot inspect proceeds with a warning. To remove AEAD preferences before submitting a key, run `scripts/rekey-mail-key.sh` on the workstation that holds the secret.

`scripts/check-keyring-inventory.sh` compares the keyring with the applied account records every day at 04:15 and alerts on a missing, unexpected or replaced delivery key. `scripts/collect-key-inventory.sh` runs off the box, fetches that report over the read-only ssh path, and keeps the comparison point and history where the box cannot write them. Both jobs are independent of GitHub and WKD, so neither outage hides a key change. Delivery does not change when a check alerts, because the box keyring is what encrypts.

### The drain's first run under unveil and pledge

The drain is the one program that runs as root from cron, and since #849 it cuts its own view before the first pass. `control/crates/drain/src/sandbox.rs` unveils every path a pass opens, locks the list with `unveil(NULL, NULL)`, probes every path a pass opens, then pledges `stdio rpath wpath cpath fattr chown flock proc exec`. `chown` is separate from `fattr` because fattr permits the syscall but refuses to change the owner. The file's comments name the call site for each entry. The probe runs after the lock, so an entry the list misses fails the pass at startup and names the path.

`scripts/deploy-control.sh` rebuilds the release and installs `/usr/local/sbin/kyriakon-control-drain`, so the ordinary deploy is the install step. The first run after it is the one to watch, because a path or promise the pass needs and the list misses fails there and not in a test:

	doas ksh scripts/deploy-control.sh
	doas /usr/local/sbin/kyriakon-control-drain --config /etc/kyriakon/onboard/drain.toml

A clean pass exits 0 and leaves the store as it found it. Its stderr is what cron would mail, and it carries a notice only for an intent that fails. Then read the journal and the kernel log:

	doas tail -n 3 /var/db/onboard/journal.jsonl
	doas grep 'kyriakon-control-drain' /var/log/messages | tail -n 5

A line naming `signal ABRT` means pledge stopped a syscall the pass attempted, so a promise is missing. If BSD accounting is enabled (`rcctl get accounting`), `doas lastcomm kyriakon-control-drain` marks the process with `U` when unveil refused an access it tried. A `U` line with exit 0 means the refused access is one the startup probe does not cover, such as a path only a child opens after `execve`; add that path to `sandbox.rs` with the mode its call site needs. A non-zero exit names the path and the errno text. `unveil /var/db/onboard/rates: No such file or directory` means a configured directory does not exist. `unveil <path> (probe): no rule covers this path after the list was locked, or the file does not exist` means the list omits a path the pass opens, or the configured file is absent. Unveil remembers a non-directory by name, so a missing file passes unveil and fails only at the probe. Fix the config, add the entry, or install the missing file; do not widen the list to make the error go away.

A promise the pass needs and the list lacks does not produce an error. The kernel sends `SIGABRT` at the first such syscall, so a pass that dies abruptly after the first intent is a promise problem, and the fix is one word in `PROMISES` beside the comment naming the operation that needs it.

`ksh scripts/verify-drain-sandbox.sh` runs the same contract on the OpenBSD VM in CI, over a fixture store, before any deploy is proposed.

### Retiring the Git key publisher at cutover

The release that enables WKD retires the public key publisher, its token and the auto-merge automation. Do the destructive half only after the release has deployed and the read-only checks in the WKD release checklist have passed. Until then the old credential stays valid, because the running box still uses it.

Revoke these in order, on the forge and on the box:

1. Remove `/etc/kyriakon/onboard/keyring-publish-token` from the box.
2. Delete the repository variable `KEY_PUBLISHER_LOGIN` and the secret `KEY_PUBLISHER_TOKEN`.
3. Remove `kyriakon-publisher` from the bypass list of the `Main` ruleset, then remove that account's access to the repository.
4. Turn off "Allow GitHub Actions to create and approve pull requests" if nothing else needs it.
5. Remove the owner's bypass entry only if the owner no longer needs it.

The release also deletes the tracked `keys/` files and `.github/workflows/auto-merge-key.yml`. Do not rewrite history and do not claim the previous public copies are erased: a key a correspondent already imported stays imported, and the Git history still contains what was published. Recovery never reads a key from Git again. It uses the encrypted backup, the delivery keyring and `scripts/seed-keyring.sh`.

## Direct WKD

The platform serves direct WKD under `https://<domain>/.well-known/openpgpkey`. Two kinds of scope answer there: the apex `kyriakon.net`, which covers eligible individual mailboxes and their approved aliases, and each hosted group domain, which covers the addresses that route into its mailboxes. `kyriakon-control-static` is the responder, httpd hands it the reserved path, and `scripts/provision-group-web.sh` writes the same two location blocks into every generated group vhost.

The apex `enabled` marker at `/home/www/wkd/kyriakon.net/enabled` is the release switch: without it, every scope answers 404. When it is present, the drain publishes the apex and each hosted domain whose own readiness passes. A root-owned `disabled` file at `/home/www/wkd/<domain>/disabled` makes only that domain answer 404, including the apex. The drain removes the scope's active view and leaves the release switch in place. The WKD namespace stays reserved in every state.

The drain rebuilds a domain from the delivery keyring, the exact `/etc/mail/virtuals` routes and applied account or group records. It writes a new generation, then moves the `active` pointer. The responder refuses an answer whose key or route changed during the lookup. A signed refresh supplies extra approved identities to WKD without modifying the delivery key. The drain withholds a batch that no longer matches the delivery key or mailbox instance.

Direct WKD answers an eligible `@kyriakon.net` address or a hosted address that routes into an approved mailbox and appears in the key's User IDs. Suspension and lapse do not withhold an otherwise eligible key while inbound mail continues. Bare SMTP fallback routes, aliases without an approved matching User ID, and domains hosted elsewhere do not qualify. WKD serves only the current key. Clients that use only advanced WKD will not use these answers.

`scripts/check-wkd-readiness.sh` reports the facts that decide one domain: apex DNS, TLS, the generated vhost and the reserved namespace. A group that fails is reported and the others are still checked. Run it before enabling a scope:

	doas ksh /usr/local/src/kyriakon-infra/scripts/check-wkd-readiness.sh

The apex zone excludes the advanced name with `openpgpkey IN TXT ""` in `openbsd/etc/nsd/kyriakon.net.zone`. A hosted domain belongs to the customer. If its zone carries a wildcard, `openpgpkey.<domain>` resolves to the box, the readiness check reports the collision, and the owner must publish an explicit `openpgpkey TXT ""` node or remove the wildcard before that scope is enabled.

### Release checklist

This is the operator's order for the release that turns on ready apex routes and retires Git publication. Production WKD stays disabled in the change itself; enabling is this checklist, run by a human.

1. Confirm the pre-release evidence and a fresh backup. The isolated OpenBSD record must name the candidate revision, fixture domains, GnuPG and Thunderbird versions, expected fingerprints, the restore snapshot and the failure and rollback results. Then record a new successful production snapshot from `scripts/backup.sh` and keep its id.

		doas ksh /root/bin/backup.sh
		doas ksh /root/bin/backup.sh --retention-inventory

2. Confirm the monitoring jobs are ready. On the mail host, run `/root/bin/check-keyring-inventory.sh`. Require exit 0 and a complete, current `/var/db/kyriakon/key-inventory.json`. A complete report can still contain drift. On the operator host, check that the collector's `last-good.json` has the same `observed_at` and `complete: true`. Check that both jobs have their own liveness checks. Drift or a missing or stale report blocks the release. `history.jsonl` records changes only, so its last row does not prove collection ran today.

3. Deploy the reviewed release without creating the apex `enabled` marker. This installs the control plane, the NSD zone and the readiness check, preserves existing delivery keys, and removes the retired publisher and drift check from the box.

		cd /usr/local/src/kyriakon-infra
		doas ksh scripts/deploy.sh --check
		doas ksh scripts/deploy.sh
		doas ksh scripts/cron-apply.sh

   Apply the reviewed manual steps printed by `deploy.sh` before recording the deploy.

4. From off the box, check both `A` and `AAAA` at the apex and the advanced name. Run these queries against each of `ns1.he.net` through `ns5.he.net`, then against a recursive resolver by omitting the server and `+norecurse`.

		dig @ns1.he.net +norecurse kyriakon.net A
		dig @ns1.he.net +norecurse openpgpkey.kyriakon.net A

   Repeat with `AAAA`. Require each secondary to show authoritative answers and require at least one address family at the apex from each server. The advanced name must return no address in either family, including through aliases. A timeout, refusal or `SERVFAIL` is not proof of absence. Leave WKD off if the zone has not transferred or the recursive resolver still returns an old wildcard answer.

5. Run readiness against the installed routes. Stop if the apex is not ready or if the check could not run. For each group marked `NOT READY`, create its `disabled` marker using the scoped rollback command below. Record DNS collisions on the release tracker and resolve them before enabling the affected scope.

		doas ksh /root/bin/check-wkd-readiness.sh

   Turn on the release switch, then run the drain and check its journal.

		doas install -d -o root -g wheel -m 0755 /home/www/wkd/kyriakon.net
		doas install -o root -g wheel -m 0644 /dev/null /home/www/wkd/kyriakon.net/enabled
		doas /usr/local/sbin/kyriakon-control-drain --config /etc/kyriakon/onboard/drain.toml
		doas tail -n 5 /var/db/onboard/journal.jsonl

6. Run the read-only production checks. Each is an observation, never a change.

		dig +short kyriakon.net A
		dig +short kyriakon.net AAAA
		openssl s_client -connect kyriakon.net:443 -servername kyriakon.net -verify_hostname kyriakon.net -verify_return_error </dev/null
		dig +short openpgpkey.kyriakon.net A
		dig +short openpgpkey.kyriakon.net AAAA
		curl -sS -o /dev/null -w '%{http_code}\n' https://kyriakon.net/.well-known/openpgpkey/policy
		curl -sS -o /dev/null -w '%{http_code}\n' https://kyriakon.net/.well-known/openpgpkey/hu/iffe93qcsgp4c8ncbb378rxjo6cn9q6u
		curl -sS -o /dev/null -w '%{http_code}\n' https://kyriakon.net/

   Expect an apex address, no advanced-name address, `200` on the empty policy, `404` for the known miss, and the ordinary landing page unchanged. For an eligible address that already exists, fetch its hash and confirm the served primary fingerprint against the account record without changing the mailbox.

7. Check root's crontab on the mail host and the collector's crontab on the operator host. After the next scheduled run, verify the 02:30 snapshot, the 04:15 on-box report, and the collector's 04:20 acceptance in `last-good.json`. The schedule alone does not prove the jobs ran.

8. Retire the publisher credentials using "Retiring the Git key publisher at cutover" above. Do not do this before the checks above pass.

Scoped rollback. Create a disable marker for the affected domain, then run the drain to remove its active view. This also works for the apex without disabling hosted groups. Remove the disable marker only after the drain has cleared the old view and readiness passes, then run the drain again.

		doas install -d -o root -g wheel -m 0755 /home/www/wkd/<domain>
		doas install -o root -g wheel -m 0644 /dev/null /home/www/wkd/<domain>/disabled
		doas /usr/local/sbin/kyriakon-control-drain --config /etc/kyriakon/onboard/drain.toml

Global rollback. If stale answers could belong to more than one domain, remove the apex marker. That turns every scope off. Keep the generated vhosts and the httpd location blocks in place, so `/.well-known/openpgpkey` stays reserved and answers 404 until the fault is understood.

		doas rm -f /home/www/wkd/kyriakon.net/enabled /home/www/wkd/kyriakon.net/active
		doas /usr/local/sbin/kyriakon-control-drain --config /etc/kyriakon/onboard/drain.toml

Rollback never restores Git publication or seeding. A key already imported by a correspondent cannot be withdrawn. Delivery keys come from the encrypted backup and the local keyring only. The old wording in the shared project proposal, in `docs/planning/specs/phase-1-foundations.md`, `own-domain-tier.md`, `signup-and-account-page.md` and `data-subject-requests.md`, and in the research notes `government-threat-actor.md`, `organisation-accounts.md` and `per-account-enforcement.md` still describes the Git-published set; align that wording at cutover rather than rewriting proposal history in this release.

## Replace a member's key

Rotation is self-service and never needs a signing key. The account page starts it; the new key applies after a confirmation from every address on the account and a 72-hour window in which any of them can cancel it, and a request signed by the current key skips the delay. Where the member gave no address outside the platform, the delay stands and the warning goes out encrypted to the old key, which only the holder can read. Decided in #155.

The service writes the new key into `/etc/kyriakon/keys/<localpart>.asc` and records the new fingerprint on the account in the same transition, so delivery keeps working. Nothing else publishes the key: no deploy replaces the file and no repository change carries it. The WKD view rebuilds from the keyring on the drain's next pass. An identity refresh batch accepted under the old key is withheld because it no longer matches the delivery key; ask the member for a fresh signed batch from the account page if they need extra addresses.

Check the installed key after the rotation:

1. Check the deployed key.

		doas gpg --list-packets /etc/kyriakon/keys/<localpart>.asc | grep -E 'tag=|features|pref-aead'

   A key that advertises AEAD makes GnuPG emit packet tag 20, which Thunderbird and RNP cannot read, so delivery would produce mail the member cannot open. The wanted shape is `features: 05` and no `pref-aead-algos` line.

2. Check the encrypt path a delivery uses.

		doas ksh -c 'd=$(mktemp -d); echo test | gpg --batch --no-tty --no-options \
			--encrypt --armor --no-encrypt-to \
			--recipient-file /etc/kyriakon/keys/<localpart>.asc \
			--homedir "$d" | gpg --list-packets | grep -E "tag=|mdc_method"; rm -rf "$d"'

   The save path runs gpg with `--recipient-file` and a fresh scratch homedir per message, so this is the same invocation. `tag=18` with `mdc_method: 2` is the pass. `tag=20` or an `aead` line means the old key is still deployed.

3. Send a message from an address outside the platform and ask the member to open it. Their client failing to decrypt is the signal that the key on the box is not the key they hold, and it arrives within a day.

`scripts/rekey-mail-key.sh` re-signs a public key without changing its fingerprint. It writes a local export for submission before approval. It does not install keys on the box.

Do not edit the keyring on the box by hand. A hand edit replaces the key the member holds, and the next rotation or restore reports the mismatch. Use the rotation path. If the member cannot use the account page, set a new password as described under "A member who has lost their key", then let them rotate.

### A member who has lost their key

A member who still holds the recovery phrase restores the same key from it, so the public half does not change and nothing needs doing on the box. That is the path the signup flow is built around, and it is why rotation never requires a signing key.

A member who has lost the private key and the phrase cannot read what is stored for them. The platform holds no key that opens mail and no account recovery that restores content, which `docs/refusals.md` states as a refusal rather than a limit. The account can still be made to work again: set a new password, and take a new key through the rotation path above. Mail delivered before the new key existed stays unreadable, and mail delivered after it becomes readable.

	doas passwd <username>

Decide how the member proves the account is theirs before you set that password, and record the decision on the account. Where the member gave no address outside the platform, the notice that a new key is in place can only reach them in the mailbox the new key opens, so tell them by whatever channel they used to ask.

## A member who has forgotten their mail password

Every mailbox gets a one-time link in the approval mail that made it, and the link lasts seven days. A mailbox an `add-mailbox` or `upgrade` intent makes gets its link in a mail of its own to the group's contact, sent when the intent applies. A group approved before this release has no link on its mailboxes, so issue one reset per mailbox. Once a link has been used, has expired, or was never received, issue a fresh one from the console. A member who still knows the password changes it on the account page; the console is the path when they do not.

1. Confirm the member is asking, and record how they did, the same way a data request is recorded. The link is a credential for the mailbox, so do not issue one on an unverified request.

2. Issue the link.

		doas kyriakon-admin password reset <username>

   The command refuses a name with no account, so a typo mints nothing. When the account carries a valid address outside the platform, the link is mailed there and the send is written to the account's `notices.jsonl`. Otherwise the command prints the link for you to pass on over a channel that reaches the member. Either way the new link replaces any link already on the account, so an earlier one stops working as soon as this runs.

3. The member opens the link on `/password/...` and sets the password. The drain hashes it and applies it within a minute, and the link stops working when it does. If the member cannot use the link, run the command again for a fresh one; there is no other expiry to wait out.

The link is signed for one mailbox and one purpose, so a link for one address cannot set another's password. The account record at `accounts/<username>/account.json` holds the token and its last day under `password_link`; it is cleared when the link is used.

## A lifecycle notice that bounces

A lifecycle notice goes to the one address the account records: the contact outside the platform when it validates as a mail header, and otherwise the member's platform mailbox. The drain records each send in `notices.jsonl` before the message leaves, with the Message-ID it minted. Every notice carries `bounce@kyriakon.net` as its envelope sender, so a hard bounce comes back as a delivery-status report. `openbsd/etc/smtpd.conf` delivers that address to the spool at `/var/db/onboard/bounce`, the drain reads it before the grace sweep, and the matching notice line gains a `delivery` status. The report must quote that recorded Message-ID; a report for a guessed address or subject moves nothing.

A permanent failure recorded for every address the lifecycle notices went to means no channel demonstrably reached the member. The drain does not stop the clock on that report alone: `smtpd` authenticates neither the sender nor the headers of a report, and anyone can quote a notice's Message-ID, so a report is evidence for the operator, never the decision. The sweep continues until the operator holds the account. A soft bounce records nothing: the sender's queue is still trying.

1. Read the failure.

		doas grep -h '"delivery"' /var/db/onboard/accounts/<username>/notices.jsonl
		doas grep <localpart> /var/log/maillog | tail -20
		mailq

   `/var/log/maillog` keeps seven days (`openbsd/etc/newsyslog.conf`), so read it before the record rotates away.

2. Read the addresses and the notice history in `account.json` and `notices.jsonl`.

3. Hold the clock, when the reports are credible.

		doas kyriakon-admin notice stop <username>

   The command refuses unless a permanent failure is recorded for every address the lifecycle notices went to. It latches the stop the sweep reads, so `grace_sweep` will not delete the account, or the group whose notices are recorded against its site owner, while it is set. `kyriakon-admin show <username>` prints the stopped line.

4. Send the notice again over a channel that works.

		doas kyriakon-admin notice resend <username> [--to <address>] [--group <domain>]

   The command records the new notice line before it enqueues, clears the stop, and moves the grace to forty days from today. Without `--to` it goes to the account's platform mailbox, which a lapsed or suspended account can still read. Name an outside address when the mailbox is the thing that failed. If the new address bounces too, its report is recorded and the clock stays running until you hold it again.

   A body's lifecycle notices are recorded against its site owner, so a stopped group is cleared by naming the owner and the body: `--group <domain>`. Without `--group`, the command uses the owner's own clock when it is lapsed or suspended, and otherwise the one lapsed body they own.

5. Check the account's grace date in `account.json`. The date is the one the command printed, so the account is not deleted before the member has had the notice.

The automated deletion path carries this safeguard. An operator who must delete anyway runs `kyriakon-admin delete <username>`, which runs the deletion transition directly rather than through the sweep. The command refuses while the account owns a group site, because the site is rooted in that account's tree. Hand the site to another mailbox first, with `kyriakon-admin address --domain <domain> --action remove --mailbox <username> --site-owner <replacement> --confirm-remove`, then delete the account.

## Suspend an account

The AUP ladder is detect, warn with 72 hours to respond, suspend, then delete after a 40-day grace (`docs/aup.md` section 5). Suspension follows the state contract in #153: outbound mail stops at once, the site and the Gemini capsule come down, the account page stays open so the member can read the reason and answer, and inbound mail keeps arriving. Refusing inbound mail is a case-by-case decision the operator records, not the default, so a third party's message is not lost during a suspension that may be the wrong call.

One case is automatic. `scripts/abuse-monitor.sh` counts the outbound recipients each authenticated account submits in its fifteen-minute run and, above 50 (`MAIL_SENDER_RCPT_MAX`), lapses the account with `scripts/lapse-user.sh` and mails the operator. Only authenticated egress sessions are counted, so a local enqueue, including a future mailing list on `/var/run/smtpd.sock`, cannot trip the cap. The action is the lapse, not the suspension: submission, sftp upload and git push stop, inbound mail and the site keep working, and the account state and notice are untouched. An account outside the `members` group, the operator mailbox included, and a member account in `wheel`, are alerted but never lapsed: `lapse-user.sh` empties every secondary group, which would take `doas` from a wheel account. Change the password, then run `doas ksh scripts/lapse-user.sh --restore <username>`. If the compromise is confirmed, start the suspension at step 1.

1. Take the site down. The per-member vhosts come from generated include files that `httpd.conf` and `gmid.conf` each read, so the site comes down by removing the member's include line and reloading.

		doas httpd -n -f /etc/httpd.conf
		doas gmid -n -c /etc/gmid.conf
		doas rcctl reload httpd gmid

   Keep the `/.well-known/acme-challenge` path served, or the certificate renewal for that name fails.

2. Record the reason and the date on the account, stop outbound mail, and send the notice with the reason and how to answer.

		doas kyriakon-admin suspend <username> --reason "<the reason the member reads>"

   The command moves the account into the login class that rejects submission through `scripts/lapse-user.sh`, so IMAP keeps working, and it stops the sftp upload and the git push with the same script. It sets the state to suspended, writes the reason where the account page reads it, and sends the suspension notice with the reason and the way to answer it. A second run with the same reason sends no second notice.

   The suspension starts the same forty-day grace as a lapse: the drain sends a final notice seven days before the deletion, naming the reason again, and an unanswered suspension runs the ordinary deletion transition. To lift one, run `doas kyriakon-admin resume <username>`: it restores the three access paths, clears the reason and the grace, and sets the account active again. If the payment window has already closed — or the mailbox's group has lapsed, since a group mailbox takes the group's window — it stays lapsed instead and the deletion clock keeps running; record the payment or restore the group first.

3. Check afterwards that submission fails for the account, that IMAP still works, and that the site is down while the certificate is still valid.

A body's site is one generated file per daemon. `httpd` reads `/etc/httpd.d/index.conf` and `gmid` reads `/etc/gmid.d/index.conf`, and `scripts/cron-apply.sh --web` rewrites both indexes from the files beside them. Suspending a group takes the body's site down and leaves its mail alone.

1. Stop outbound submission for every mailbox in the group with the same step an individual account takes, once per mailbox. IMAP keeps working.

		doas kyriakon-admin suspend <username> --reason "<the reason the member reads>"

2. Remove the domain's two generated files, run the index pass, and reload the daemons after checking their configuration.

		doas rm /etc/httpd.d/<domain>.conf /etc/gmid.d/<domain>.conf
		doas ksh /usr/local/src/kyriakon-infra/scripts/cron-apply.sh --web
		doas httpd -n -f /etc/httpd.conf
		doas gmid -n -c /etc/gmid.conf

3. Leave `/etc/mail/mail_domains` and `/etc/mail/virtuals` alone. The domain's line in either table is what makes inbound mail arrive, and the ladder does not refuse a third party's message during a suspension.

4. Each `suspend` in step 1 records the reason where that mailbox's account page reads it and sends the notice with the reason and the way to answer it. The group's own record carries no reason field, so the ticket keeps the date. Lift the suspension with `doas kyriakon-admin resume <username>` once per mailbox before restoring the generated files below.

The port 80 challenge vhosts are written into the same `<domain>.conf` file, so the certificate cannot renew while the site is down. `scripts/provision-group-web.sh <domain> <site-account>` and `scripts/provision-group-capsule.sh <domain> <site-account>` write both files back, and the index pass applies them, so restore a suspension that ends by running `kyriakon-admin resume` for each mailbox, then those two scripts, and then `cron-apply.sh --web`. A suspension that outlasts the certificate's remaining validity needs the renewal settled before it starts.

The generated include files are written by `scripts/provision-member-web.sh` and `scripts/provision-member-capsule.sh` for a member, and by `scripts/provision-group-web.sh` and `scripts/provision-group-capsule.sh` for a body, with `scripts/cron-apply.sh --web` listing them. The account page is built.

Do not refuse inbound mail as the default, and do not edit `pf.conf` or `sshd_config` on the box to enforce any of this. Both are propose-only changes; a pull request carries the diff and a human applies it.

## Record a data-subject request

Every request is recorded before it is answered. The identity rule is the one in
`docs/planning/specs/data-subject-requests.md`, section "How a request arrives and
who is asking": a request from the account page is checked against the system
account, and a request sent by mail is confirmed by the password or by a signed
message from the account's own address. The record names which route was used.

The password route is the account page, whose export and close controls are the
only two it has. They check the password against the real system account through
`doveadm auth test <username>`, and the drain records those intents with this
route; the service holds no copy of it. A rectification has no page action, so it
is established by the mail-key route or not at all.

The mail-key route is for a member who cannot log in but still holds the key. Ask
for a message from the account's own platform address, `<username>@<group
domain>` for a group mailbox and `<username>@kyriakon.net` otherwise, signed with
the key the platform already encrypts to. Check it here:

	doas kyriakon-admin request verify --username <username> --message <file> \
	  [--signature <file>]

`--message` is the saved message and `--signature` its detached signature. The
signature must be over that saved file itself, headers included: one made over
the body alone does not match a message that carries headers, so a client that
can sign only the body should send the message clearsigned instead. A message
saved clearsigned needs no `--signature`; the command reads the headers outside
the armour first and falls back to the ones inside it, and refuses a file that
carries anything but header lines between them and the armour. The signature
covers the armour, so unsigned text above it would be a request read from the
file and never sent by the member. PGP/MIME is not read, so export the
clearsigned message or the detached signature from the client. The
command checks the `From:` header is the account's own address and verifies the
signature against `/etc/kyriakon/keys/<username>.asc`, printing the verified
fingerprint and the signed text itself, which is what the evidence line records.
It writes nothing; the request is recorded afterwards.

	cat /etc/kyriakon/keys/<localpart>.asc

Where the message comes from the outside contact address, or the signature does
not verify, ask for the other route: the password through the page, or a signed
message from the account's own address. Where neither can be produced, identity
cannot be confirmed: say so, and do not answer as though it were.

Record the request once the relevant time is known. `--identity` is the route that
worked, `password` or `mail-key`. `--received` is the day it arrived, and
`--identity-at` or `--fee-at` is the day the identity information or a fee
arrived. The answer is due one calendar month after the latest of the three.

	doas kyriakon-admin request record --username <username> --identity mail-key \
	  --kind access --received <YYYY-MM-DD> \
	  --evidence "signed message from the account address" \
	  --identity-at <YYYY-MM-DD> --note "export filed"

`--kind` is `access`, `erasure` or `rectification`. A portability request is
recorded as `access`. The command prints the request id and the due date. If the
connection drops before it prints, run `request list` before recording again:
the line is there if the write landed.

	doas kyriakon-admin request list

The list prints every open request, earliest due first, and counts the ones
inside seven days and the overdue ones separately. It names the route each record
carries, or `unrecorded` on a line written before the field existed. An extended
request shows its extended date and the date it replaced.

	doas kyriakon-admin request extend <id> --reason "the export spans three mailboxes"

A complex request may be extended by two further months under Article 12A. The
extension runs from the current answer date, so the total is at most three
months from the relevant time, and the command prints the old and the new date.
`--extended-on <YYYY-MM-DD>` records the day the decision was made and defaults
to today. The command refuses a closed request, a request extended already, and
an empty reason.

	doas kyriakon-admin request close <id> --done <YYYY-MM-DD> --note "collected over sftp"

Closing writes what was done onto that request's own line. The record is the
member's data: it goes out with a later export and is removed with the account.

	doas kyriakon-admin export <username> [--by-mail] [--request <id>]

The export writes the platform's written record of the account into the member's
own sftp chroot, at `/home/www/<username>.kyriakon.net/export/<timestamp>/`,
owned by the member and recorded in `notices.jsonl` as `export.ready`. Over sftp
it appears beside the `www/` and `gemini/` they already upload to. The bundle
holds `account.json`, `notices.jsonl`, `application.json` while ADR 0005's
90-day purge still holds it, the account's `journal.jsonl` and `requests.jsonl`
lines, the keyring entry `keys/<localpart>.asc`, the token's `ledger/payments.jsonl`
lines, `MANIFEST.txt` and `answer.txt`. The member's Maildir, repositories and
published roots are named in the manifest as paths they pull; none is copied.
`--request <id>` records how the bundle was delivered on that request's line.

`--by-mail` is for a member who cannot log in but still holds their key: the
same written part leaves as one attachment encrypted to the public key in the
keyring, so nothing is written to a chroot they cannot reach. A member with
neither the key nor the password cannot be sent the encrypted attachment; the
command refuses and prints what is still reachable, which is the written part
from the operator and the login through the password path above.

## When a member has died

Nothing is released, and the ordinary paths apply. The rule in `docs/planning/specs/data-subject-requests.md` stands: a request from outside the account page is confirmed by the password or by a message from the account's own address signed with the member's key, and where neither can be produced the operator says so and does not answer as though identity were established. A bereaved family holds neither, so nothing can be handed over on their request.

The platform holds nothing readable to hand over in any case: the mail is ciphertext under a key only the member holds, and the written record is the member's own data, whose one route out is the export the account page runs. The reply says both, that nothing is released and that nothing readable exists to release.

The account then ends by an explicit operator step, not by a sweep. The operator tells every address the account holds, follows up with whoever answers, and decides when the account should go. No automatic lapse, grace period or deletion runs from the annual date on a paid account. Closure is the member's own act from the account page, or a refund that opens it, and a dead member cannot ask, so the operator uses the explicit path: `doas kyriakon-admin delete <username>` for a person, which runs the sequence below, or `doas kyriakon-admin group remove <domain>` for a body, which closes every mailbox in the group and deletes the group record. A free account never lapses, so it stays until the operator closes it under the rule for one that has been unreachable and unused for a year, or a breach of the acceptable use policy closes it sooner.

Decided in #276.

## Close an account and delete it

A member asks for closure from the account page, or a refund opens it. Closing is a seven-day window. The account works normally throughout so the member can retrieve everything, delivery continues, and the member can cancel the closure from the account page. Day seven ends the window, and the deletion is automated. Decided in #153, which supersedes the proposal's sentence about a human performing the final delete.

Deletion is a sequence, and the order stops access before anything is destroyed, so the window between the decision and the deletion is closed. The sequence is from the research in #168.

The automated path is `doas kyriakon-admin delete <username>`. It runs the sequence below as the lifecycle's one deletion transition, and the page's closing sweep calls the same transition when the seven days end. The numbered steps remain the operator's fallback when the service is not running.

An account that owns a group site cannot be deleted until the site has a replacement. The console delete and the closing sweep both refuse while the account is still the site owner, because the site is rooted in that account's tree. Hand the site over first with `doas kyriakon-admin address --domain <domain> --action remove --mailbox <username> --site-owner <replacement> --confirm-remove`, then delete the account.

A card payer's subscription is stopped first, before the token and the record that name it are removed. The drain calls `scripts/stripe-api.sh cancel <subscription-id> <key-file>` with the id in `accounts/<username>/account.json`, or in `groups/<domain>/group.json` for a body, which sets `cancel_at_period_end` so the member keeps the year they paid for and nothing is charged again. A failed call fails the pass and leaves the intent for the retry. In the fallback below, cancel the subscription the same way before step 1. Accounts closed or deleted before this behaviour existed still have a live subscription, so check each one in the Stripe dashboard and cancel it there.

1. Close access.

		doas usermod -Z <username>
		doas usermod -S '' <username>

   The empty second argument empties the account's secondary groups.

2. Remove the account and its home, which takes the Maildir, the git repositories and the web and Gemini roots with it.

		doas userdel -r <username>

   `userdel` rebuilds the password database itself. Once the account is gone, mail for it meets a permanent failure instead of queueing.

3. Remove the primary group, then confirm nothing else lists the account.

		doas groupdel <username>
		grep -F <username> /etc/group

   No output from the `grep` is the expected result. `add-user.sh` creates each account with `-g =uid`, which makes a group whose id matches the uid, and `userdel` does not remove it.

4. Remove the keyring entry on the box.

		doas rm /etc/kyriakon/keys/<localpart>.asc

   The drain does this after `delete-user.sh`. WKD refuses the old answer once the route or key changes, and the next drain pass rebuilds the view. The off-box inventory records the removal on its next run. There is no repository copy to update.

5. Remove the per-member vhost files and their include lines, then reload.

		doas rm /etc/httpd.d/<username>.conf /etc/gmid.d/<username>.kyriakon.net.conf
		doas vi /etc/httpd.d/index.conf
		doas vi /etc/gmid.d/index.conf
		doas httpd -n -f /etc/httpd.conf
		doas gmid -n -c /etc/gmid.conf
		doas rcctl reload httpd gmid

6. Revoke the certificate and remove its files. Removing the files alone does not un-issue anything, so the revocation is the step that matters.

		doas acme-client -r <username>.kyriakon.net
		doas rm /etc/ssl/<username>.kyriakon.net.fullchain.pem
		doas rm /etc/ssl/private/<username>.kyriakon.net.key

7. Clear the quota entry. `edquota` has no delete operation, and a limit of zero means no limit is imposed.

		doas ksh /usr/local/src/kyriakon-infra/scripts/quota-apply.sh --clear <username>
		doas repquota -u /home

   The allowance is read back before the command reports success, so a clear that did not take says so rather than passing quietly. Nothing about the account's files changes here: this removes the limit, and the deletion that follows removes the data.

8. Regenerate the finger page, which is derived from the httpd and gmid configuration. The page is generated into a `mktemp` file under `/etc/kyriakon`, which is root-owned and not writable by anyone else, so no local user can plant a symlink where root writes. The candidate is renamed over the live page only after the generator succeeds, so a failure leaves the served page as it was and does not leave the temp behind. `scripts/delete-user.sh` regenerates the page the same way.

		doas ksh -c 'f=$(mktemp /etc/kyriakon/finger.XXXXXX) || exit 1; ksh scripts/gen-finger-page.sh > "$f" || { rm -f "$f"; exit 1; }; chmod 0644 "$f" && mv "$f" /etc/kyriakon/finger.txt || rm -f "$f"'

DNS needs nothing. The zone answers every member subdomain from a wildcard, so there is no per-member record to remove.

Two things survive, and both are deliberate. The payment state dies with the account, while the financial ledger is keyed by the approval token and holds the amount, the date, the rail and the paid-until date with no username and no name (ADR 0009), so six years of records stop resolving to a person. The backup repository holds the home until the retention window ages it out, which is about seven months, and it cannot delete a single file because it is content addressed (`restic forget --keep-daily 30 --keep-weekly 8 --keep-monthly 6`). The retention window is the mechanism, and `docs/planning/research/encrypted-backup-restore.md` records the reasoning.

The username is held for 90 days and then released. A returning member applies as a new applicant, because the mailbox is gone.

Do not delete an account before its window ends, and do not delete by hand anything this sequence covers. The sequence exists so that a deletion is complete rather than mostly complete.

## Restore from backup

`scripts/backup.sh` writes an encrypted restic snapshot to the storage box every night, with retention of 30 daily, 8 weekly and 6 monthly snapshots. `scripts/cron-apply.sh` installs its cron line.

Hetzner's own server backups are declared off in `terraform/main.tf` (`backups = false`). The restic repository is the copy, and the weekly restore test is the proof it exists. Enabling backups in the console is corrected by the next apply on purpose: change the declaration instead of the console if that is ever wanted.

The snapshot holds the paths `BACKUP_PATHS` in `scripts/lib.sh` lists, plus the capsule certificate pairs. That is the user data under `/home`, the mail secrets, and the state a rebuild cannot recreate: the control store, the box keyring and drain secrets, the account database, the generated daemon directories, the responder's own-domain host maps under `/etc/onboard/static-hosts` and the certificate queue. `scripts/restore-test.sh` reads the same list, so the payload and its assertion cannot drift. A path that does not exist on the box is skipped rather than failing the run, because restic exits on a missing path. Hand-written config stays out: it is the git-tracked repository.

The weekly test runs on a box that exists for the length of the run. From the mail box:

	doas ksh /root/bin/restore-standup.sh
	doas ksh /root/bin/restore-standup.sh --dry-run

The first form creates a throwaway box from the snapshot labelled `kind=restore`, runs `scripts/restore-test.sh` on it over ssh, and destroys it on every exit path. The second prints what it would run and touches nothing. The test restores with a read-only storage sub-account, so a fault on the throwaway box cannot damage the repository it is testing.

The weekly drill verifies that a fresh snapshot can be restored into scratch. It checks the restored mail and control state, including delivery fingerprints and accepted WKD refreshes. It counts the restored nodes before deleting the scratch WKD generation. If `RESTORE_RECOVERY_RECORD` names the collector's latest `last-good.json`, the drill compares fingerprints against that observation. The drill does not authorize starting services.

### Rebuild without tracked key exports

Before #1213, use the no-Git seed options only on an isolated OpenBSD box. Stage the candidate code without `keys/`, and block the box's access to GitHub. Leave production DNS, mail routing and credentials untouched. Use fixture TLS certificates and the fixture network for this drill.

For a clean install, first run `scripts/deploy-control.sh` to initialize the store, then run `doas ksh scripts/deploy-mail.sh --no-git-seed=empty`. This creates `/etc/kyriakon/keys` as an empty, root-owned `0755` directory. A missing store or existing member mailbox is an error. The isolated options use the staged mail certificate instead of requesting certificates from the production ACME service.

For a rebuild, pin the full restic snapshot ID. Keep mail and web daemons stopped and the drain unscheduled until reconciliation succeeds. Stage two mode `0600` files owned by root outside the restored paths:

1. Copy the collector's current `last-good.json` as `/root/last-good.json`. Check that the collection is current. This is a fingerprint observation, not approval and not evidence of address ownership.
2. Obtain a separate `/root/recovery-manifest.json` from an operator who checked current routes, account and group instances, key approvals, accepted refreshes and pending intents against independent records. Run `doas env RESTORE_SNAPSHOT_ID=<id> ksh scripts/seed-keyring.sh --attest /root/recovery-manifest.json` on that checked authority, then transfer the manifest securely. An attestation expires after 24 hours. Do not attest from the snapshot under test or from the collector report. The manifest holds digests, not certificates or account payloads. If current authority cannot be established, stop.

The isolated empty mode does not configure an operator mailbox. For a new production operator mailbox, the reserved login `oliver` cannot use member approval. Before the normal mail deploy, stage its independently verified public key as `/etc/kyriakon/keys/oliver.asc` and its independently verified primary fingerprint as `/etc/kyriakon/operator-key.fingerprint`, both root-owned and mode `0644`. Do not obtain either from Git history. On an upgrade, keep the existing verified key and pin; a missing or unusable key fails the deploy's encryption probe.

Stop and disable the affected services on the isolated box before restoring. With read-only restic credentials, run:

	doas env RESTIC_REPOSITORY=... RESTIC_PASSWORD_FILE=... \
	  RESTORE_SNAPSHOT_ID=<id> RESTORE_RECOVERY_RECORD=/root/last-good.json \
	  RESTORE_RECOVERY_MANIFEST=/root/recovery-manifest.json ksh scripts/rehearsal.sh

The rehearsal restores the pinned snapshot, regenerates the password databases and checks both independent files before services start. On a hand restore, run `doas pwd_mkdb -p /etc/master.passwd` first and then run `scripts/seed-keyring.sh --reconcile` with the same three recovery variables. `--verify` and `--compare` alone do not authorize startup.

If the checks pass, deploy the control service and then run the isolated mail deploy with the same evidence. This deploy repeats the checks and leaves the restored mail routes unchanged. Keep the drain unscheduled until the checks pass.

Stage `/etc/ssl/mail.kyriakon.net.fullchain.pem` and `/etc/ssl/private/mail.kyriakon.net.key` with the fixture certificate and key. To exercise HTTPS WKD, stage the fixture TLS pairs named in `openbsd/etc/relayd.conf` and run `scripts/deploy-relayd.sh` after the mail deploy passes.

	doas ksh scripts/deploy-control.sh
	doas env RESTORE_SNAPSHOT_ID=<id> RESTORE_RECOVERY_RECORD=/root/last-good.json \
	  RESTORE_RECOVERY_MANIFEST=/root/recovery-manifest.json ksh scripts/deploy-mail.sh --no-git-seed=restore

On a refusal, do not enable the services. Fix the named source from trusted current evidence, then rerun reconciliation. Do not create a new attestation from what the restore happens to contain.

- A missing or mismatched key cannot deliver. Match the public key to the restored approval and the independently verified current fingerprint. Do not substitute a key from Git, another snapshot, another account or a WKD answer.
- A removed or reassigned address must match its current binding. Remove the stale route and withdraw any affected refresh using the verified removal or reassignment record. Do not add a route merely because an old refresh or a served file names it.
- A key without an applied mailbox record is unexpected. Quarantine it. The reserved `oliver` account predates account records; it may use only the fingerprint pinned in `/etc/kyriakon/operator-key.fingerprint`. For a snapshot taken before the pin existed, verify the operator's current fingerprint independently and install the pin as root with mode `0644`; never derive the pin from the proposed key alone.

On the isolated deployment, trigger the drain and check that the approved refresh is regenerated and that the removed address stays absent. Send a fixture message over SMTP and check the restored mailbox over IMAP. Decrypt the message with the intended fixture private key. Repeat with an older snapshot and current evidence for a later address or key change. It must refuse the restore without enabling mail or publishing a stale answer. Record the candidate revision, snapshot ID and results before marking the rehearsal complete.

After a real replacement has passed reconciliation, requeue the ACME certificates that are not in the backup. A restored site can have a configuration block without a certificate or a queued request. Do not run the production certificate queue during the isolated drill.

		doas /root/bin/acme-queue.sh --reconcile

   It reads the blocks in `/etc/acme-client.d` and the restored control store,
   files a request only for a name whose site is still published and whose pair
   is incomplete, and leaves a pending request where it is with its age intact.
   A second run prints nothing, which is the check that it is idempotent.
   `doas /root/bin/acme-queue.sh --status` shows the queue, and the ordinary
   fifteen-minute `--run` pass issues the names under the same burst and refill
   limits. The capsule pair is in the backup and is never touched.

The offline copy of the repository does not exist yet (#109 and #116). Until it does, the repository password is the only thing standing between a lost storage box and a lost archive, and the storage box sits with the same provider as the box itself. Keep the offline copy of the password where the private half says.

Do not restore over a live box's `/home` while the daemons are running, and do not give a test box write access to the repository. The weekly test holds a read-only sub-account for exactly that reason.

### Regenerate the capsule certificate pair

A capsule serves a long-lived self-signed certificate, generated once with a ten-year life and never renewed, so nothing mints its key again and the file is the only copy. Losing it changes every capsule's certificate at once and every reader's client trusts once more, because a gemini client pins the certificate on first use. The pair sits in the snapshot and a restore brings it back.

`scripts/deploy-mail.sh` looks after the pair rather than a person remembering it. It runs `ksh scripts/provision-member-capsule.sh --pair` before installing `/etc/gmid.conf`, which is the file that names the pair, and refuses to install a config whose certificate is missing. That step generates both halves when either is missing and leaves a complete pair alone, so a lost pair is repaired by the ordinary deploy and a pair that is still there is never rotated by accident. The same command is the repair on its own.

1. Remove both halves and run the deploy.

		doas rm /etc/ssl/capsule-kyriakon.net.crt /etc/ssl/private/capsule-kyriakon.net.key
		doas ksh scripts/deploy-mail.sh

2. Check the result. The deploy restarts gmid, and this is the check that the new pair is readable.

		doas gmid -n -c /etc/gmid.conf

3. Update the fingerprint the help page publishes. The deploy prints it from the certificate it generated.

An own-domain capsule has a pair of its own at `/etc/ssl/capsule-<domain>.crt` with its key under `/etc/ssl/private`, and the own-domain tier's provisioning owns that one. Nothing regenerates a pair on a schedule, because the fingerprint only changes when a human decides to change it.

## A failed certificate renewal

Renewal runs daily from cron.

	doas ksh /root/bin/renew-acme.sh

The script renews `mail.kyriakon.net` for Dovecot, smtpd and relayd, `kyriakon.net` and `oliver.kyriakon.net` for relayd, and `kyriakon.com` for relayd. relayd terminates TLS for every web name and presents the mail host's pair as an SNI keypair, so a mail renewal restarts it too. The capsules are not in this lane: gmid presents the capsule pair, which is self-signed, lasts ten years and is never renewed, so a renewal cannot change what a reader's client has pinned. It restarts only the daemons whose certificate changed, and it prints `still current` for a certificate that is not near expiry. It exits non-zero when a renewal fails, and cron mails that to root. A restart that fails is also written to `/var/db/kyriakon-acme-activation`, and the next run retries those daemons before it asks the CA, because `acme-client` exits 2 for a certificate that is already current. The record is removed once every listed daemon has restarted.

When it fails:

1. Read the reason.

		doas acme-client -v mail.kyriakon.net

2. Check that the web server is up and that the challenge directory exists.

		doas rcctl check httpd
		ls -d /home/www/acme

   `httpd.conf` serves the challenge from that directory, and `acme-client` writes the file there. `acme-client` implements the `http-01` challenge only, so a name that cannot be reached over port 80 cannot be validated.

3. Check that the name resolves here and that the port is open.

		doas dig +short @ns1.he.net mail.kyriakon.net A
		doas pfctl -sr | grep -E 'port (http|80)'

4. Check the daemons that hold the certificate, and read the expiry of what is installed.

		doas rcctl check dovecot smtpd relayd httpd
		openssl x509 -enddate -noout -in /etc/ssl/mail.kyriakon.net.fullchain.pem

Issuance is limited by Let's Encrypt's refill rate of one new certificate every 202 minutes for a registered domain, and renewals are exempt because they carry the same identifier set. A per-member certificate queue that drains oldest first and respects `Retry-After` is decided in #166 and belongs to the hosting build (#154). Today the limit binds only the three names in `openbsd/etc/acme-client.conf`.

Do not rerun the client in a loop. Five certificates are allowed for one exact set of identifiers in seven days, and five authorization failures for one identifier in an hour block new orders for that identifier. Repeated installation of the client or deletion of `/etc/acme/letsencrypt-privkey.pem` is the documented way to reach the first of those limits. Do not force a renewal with `-F` unless the installed certificate is known to be wrong.

## A disk filling up

Read the filesystems first.

	df -h

Then find where the space went.

	doas du -sh /home/*
	doas quota -u <username>
	doas repquota -a
	doas du -sh /var/log /var/spool/smtpd /var/nsd /root/.cache/restic

Mail keeps arriving for an account whose password is locked, because delivery resolves the recipient from the user database and never from the password, and the account's allowance is what bounds that. The allowance is live: `/home` is mounted with quotas, `/home/quota.user` holds the records, and each account is written a soft 5 GB and a hard 5.5 GB limit. Mail arriving after a suspension therefore fills an account to its limit and no further, which is what keeps the suspension recoverable instead of filling the disk.

On the root filesystem the likely places are the log directory, which `openbsd/etc/newsyslog.conf` bounds at seven days, the mail queue, and the restic cache. The root filesystem alert is one of the signals in #173 and does not exist yet.

Check what is queued before removing anything from the queue.

	doas smtpctl show queue
	doas smtpctl show stats

An account's allowance is a 32-byte record in `/home/quota.user`, and `scripts/quota-apply.sh` writes it directly. The kernel reads that record the first time it accounts for a user and keeps its own copy after that, so an account it has already seen does not pick up a changed allowance, and `quotaoff` followed by `quotaon` does not help: the release drops the reference while leaving the record in the cache. Changing an existing account's limits therefore takes the order the script prints, write with quotas off and then reboot. An account being created needs none of it, because nothing has read its record yet.

Do not delete files under `/home` to free space. The account lifecycle is the path that removes member data, and a hand deletion leaves the account, the keyring entry and the vhosts behind. Do not remove the DKIM key at `/etc/mail/dkim/private.rsa.key`, the queue key at `/etc/mail/queue.key`, or anything under the restic repository. The first two exist nowhere else, and the third is the backup.

### How much the box carries

The box is a Hetzner `cx23` in `hel1`: 2 vCPU, 3.9 GiB of memory, and one 40 GB disk divided into partitions, of which `/home` is 8.2 GB. Treat this as a recorded baseline. Verify the current layout before planning admissions or a resize. The membership design allows 5 GB per mailbox and up to ten mailboxes on one Organisation membership. A full Organisation can therefore need 50 GB before filesystem overhead. Even the entire baseline disk is smaller than that. Check where mail, publishing and Git data actually reside and how their quotas interact.

Before public admission, compare free space with outstanding quota commitments, expected new allocations and an operating reserve. Check actual usage and promised capacity separately. Include the effect of existing organisations activating additional mailboxes. Escalate a shortfall to the operator before approving more demand, even when current usage is low.

#### Capacity reminders and the upgrade path

The following dashboard checks are planned for launch. Until they are available, check resources during admission and after substantial changes as well as at the quarterly review. Record aggregate values, the last successful check and the next action. Mark missing or stale readings as unknown.

| Signal | Operator response |
| --- | --- |
| Filesystem space or quota headroom running low | Identify the affected mount. Plan additional encrypted storage or a migration to a larger disk. Verify partition size, mount options and quota enforcement after the change. |
| Sustained CPU pressure with growing queues or slow responses | Check for a stuck job, abuse or a scheduled workload first. If demand persists, select the next compatible tier with more vCPUs. |
| Sustained paging with service delays | Identify memory growth or a leaking process. For sustained legitimate demand, select a tier with more RAM. |
| Backup repository approaching capacity or backup duration threatening the next run | Expand backup capacity or review the backup window. Keep the approved retention and restore checks. |
| Queues growing while compute is healthy | Check worker failures, DNS, provider limits and certificate issuance budgets before buying compute. |

1. Record the current CPU, RAM, disk layout, available capacity, normal queue delay and the symptom to resolve. Choose a compatible same-architecture server in the current location using the available plans and costs at change time. Prefer keeping the disk unchanged for a compute-only upgrade where supported. For persistent contention, compare dedicated CPU with a larger shared tier.
2. If vertical growth cannot meet the requirement, plan a replacement host. Rehearse an isolated restore and controlled cutover before moving live traffic. Any split of mail, publishing or control services needs separate design review.
3. Before disruption, verify a recent encrypted backup, a successful restore exercise, console access and the operator's ability to unlock the system. Agree a maintenance window, notify affected members and set a rollback deadline. Confirm whether reversing the resize is possible. Prepare a recovery host if necessary.
4. Use the manual resize procedure below. For a migration, quiesce writes and reconcile the final changes before switching traffic. Keep a single writable authority.
5. After boot and unlock, verify mounts, quotas, mail delivery with a test account, keyring integrity, web, Gemini, Git, provisioning, monitoring and backups. Compare performance against the baseline. If checks fail, stop new writes, preserve changes and reconcile them before returning to the previous host or restoring. Record the outcome and update the baseline.

A move to a larger server type is made by hand in the Hetzner console, not by `terraform apply`: the provider's update path for a type change (1.68.0, `internal/server/resource.go`) powers the box off, changes the type, and does not power it back on, so an apply leaves the box off at the softraid passphrase prompt. `server_type` therefore sits in the resource's `ignore_changes`. After a console resize, `terraform plan` should show no `server_type` diff; a diff means that `ignore_changes` entry was removed or the state was edited by hand.

Check `/home` and the other data filesystems during the quarterly pass in `## Run the quarterly indirect-tax check`:

	df -h /home
	doas repquota -a

At the same time, look at the storage box's usage in its console, because it holds the nightly repository and it is the only place a deleted account outlives its retention window. Manual admission remains the capacity control agreed in #275.

## When mail is not flowing

Work inbound first, then outbound, and stop when you find it. `doas ksh scripts/check-hygiene.sh` reports the state of the box without changing anything.

1. Are the daemons up?

		doas rcctl check smtpd dovecot spamd spamlogd httpd gmid inetd

   `spamlogd` is easy to miss, and greylisting never releases a sender without it, because it is the daemon that writes the whitelist entries spamd reads.

2. What does the log say?

		doas tail -100 /var/log/maillog
		doas grep <localpart> /var/log/maillog | tail -20

   `/var/log/maillog` keeps seven days, so the record of an event from last week is gone.

3. What is queued, and where is it going?

		mailq
		doas smtpctl show queue
		doas smtpctl show stats

4. Is greylisting the cause? It stays off until the firewall fragments are applied, and the deploy reports which state the box is in.

		doas pfctl -sr | grep 'divert-to 127.0.0.1'
		doas spamdb | grep -c '^GREY|'
		doas spamdb | grep -c '^TRAP|'

5. Does the name still point here?

		doas dig +short @ns1.he.net kyriakon.net MX
		doas dig +short @ns1.he.net mail.kyriakon.net A

6. Is there a usable key for the recipient? Delivery fails closed, so a message with no key bounces at once rather than queueing.

		doas ls -l /etc/kyriakon/keys/<localpart>.asc
		doas gpg --list-packets /etc/kyriakon/keys/<localpart>.asc | grep -E 'tag=|features'

7. Can the mailbox user run the encryptor? Every save execs it, so a binary or keyring it cannot read is a save that fails closed. Its stderr carries the reason.

		doas ls -l /usr/local/sbin/kyriakon-encrypt /etc/kyriakon/keys
		doas grep kyriakon-encrypt /var/log/maillog | tail -20

8. Does authentication work?

		doas doveadm auth test <username>
		doas doveconf -n

9. If inbound is fine and outbound is not, check the outbound path. Submission is only on the smtps listener (port 465). It holds the mail host's certificate and runs the "sign" chain, so `filter-dkimsign` signs submission and local mail with the `mail` selector. The MX listener on port 25 offers no AUTH, so a client set to port 25 cannot submit and must be pointed at 465. SPF and DKIM decide whether the message lands.

		doas smtpctl show stats
		openssl x509 -enddate -noout -in /etc/ssl/mail.kyriakon.net.fullchain.pem
		doas dig +short @ns1.he.net mail.kyriakon.net TXT
		doas dig +short @ns1.he.net mail._domainkey.kyriakon.net TXT

10. Is the envelope sender allowed? `/etc/mail/mail_from` maps each account to the addresses it may submit as, and the submission listener carries `senders <mail_from>`, so an authenticated session can only use an address on its own line. `scripts/deploy-mail.sh` regenerates the mapping from `/etc/passwd` and the virtual table at every run; `scripts/provision-member.sh` and the drain's group transition add an address to the owning account's line through the same `mail-table` writer, which takes the kernel lock on the table, so an account provisioned after the last deploy submits without waiting for a redeploy. A member removed by `scripts/delete-user.sh` loses its line, and a body removed by `scripts/remove-group.sh` loses every address on its domain from every line. Separately, `match from local for any action "relay"` carries cron's own mail and every operator alert to the relay; without it they are refused at RCPT and never leave the box. There is no `listen on lo0`: local mail leaves through `sendmail(1)` and the socket listener. A submission refused at MAIL FROM usually means the address is not on the authenticating account's line, or the account has no line at all; check both before rerunning the deploy. The drain writes this mapping too, so a rollout that changes either the drain or the table runs `scripts/deploy.sh`, which runs `deploy-control.sh` before `deploy-mail.sh`. Running the mail deploy first leaves the installed drain writing the old table shape, which `senders` does not match.

The From header is the half `senders` cannot reach. It binds the envelope only, and `filter-dkimsign` signs whatever domain the header names, so `filter "fromcheck"` runs ahead of the signer in the "sign" chain and refuses at DATA a From the session may not use: the addresses mapped to the account that authenticated, or the platform's own domains for the local enqueuer, which has no account to map. A refusal is a 5xx at the end of DATA and a `reject` line from the filter in `/var/log/maillog`. `cargo test --manifest-path control/Cargo.toml -p kyriakon-control-fromcheck` exercises the decisions on any host, and the deploy self-test asserts the chain's order, because a chain in the other order would sign the spoofed header before refusing it.

		doas grep -n 'from local for any\|senders <mail_from>\|filter "fromcheck"' /etc/mail/smtpd.conf
		doas grep -n '^<username>:' /etc/mail/mail_from

Do not restart every daemon at once. It hides which one was broken, and the log that would have named it rotates with the restart. Do not turn greylisting off by editing `/etc/pf.conf` in place, because that file is reviewed line by line and `scripts/pf-apply.sh` only appends. Test with an ordinary message from an address outside the platform.

## When the blocklist check stops answering

`abuse-monitor.sh` asks four blocklists about this box's address every fifteen minutes, strongest first, and takes the first verdict any of them gives. When the strongest, `zen.spamhaus.org`, stops giving one, the alert says the address is clean on a weaker list only. That is a coverage report rather than a listing: nothing needs delisting, but a listing on the strongest list would go unnoticed, so the alert is worth acting on rather than muting.

The reason is in the alert, and the two reasons need different responses.

1. `refused` or `servfail`: the zone is reachable and the query reached it, and the fault is in how it answered. Spamhaus's DNSBL zones answer NS and SOA queries in a way that does not match RFC 1034, and QNAME minimisation, on by default in unbound, needs those answers. That makes the asymmetry worth recognising: a lookup that ends in a record resolves, while a lookup that ends clean does not, so a listed address is found and a clean one is not. Spamhaus's own write-up is at `spamhaus.org/resource-hub/dnsbl/qname-minimization-and-spamhaus-dnsbls/` and ISC's analysis at `kb.isc.org/qname-minimization-and-spamhaus`.

	Spamhaus recommends turning the feature off for this, which in unbound is one line in the `server:` section of `/var/unbound/etc/unbound.conf`:

		qname-minimisation: no

	That line is in the tracked `openbsd/etc/unbound.conf`, which is the base system's file plus this setting, and `scripts/deploy-mail.sh` installs it, validates it with `unbound-checkconf`, and restarts the resolver. Fixing it on a running box without a deploy is the same three steps:

		doas cp /usr/local/src/kyriakon-infra/openbsd/etc/unbound.conf /var/unbound/etc/unbound.conf
		doas unbound-checkconf /var/unbound/etc/unbound.conf
		doas rcctl restart unbound
		doas ksh /usr/local/src/kyriakon-infra/scripts/check-hygiene.sh

	Validate before restarting, always: this resolver is DNS for everything else on the box, so a config that is wrong on disk while the old one is still loaded is recoverable, and the reverse is not.

	The setting is global, because unbound has no per-zone form of it: every query from this box stops using QNAME minimisation, not only the blocklist ones. Spamhaus's argument for accepting that is that all queries in a blocklist lookup go to the same nameserver, so the privacy gain there is nil, and their measurement is that a lookup costing five queries costs one without it. ISC disagrees, holding that the resolver should not give up a privacy feature for a server's non-compliance. Treat it as a workaround with a decision attached, and revisit it if Spamhaus fixes the zone or unbound grows a per-zone setting.

	That line is in place on this box, so a `servfail` here needs the other reading as well. The zone's answers carry a ten-second negative time to live, so the check is a cold lookup almost every time, and a walk that Spamhaus's authoritative servers do not answer inside unbound's timeouts can surface as `servfail` rather than as silence. Run the check by hand before changing anything:

		doas ksh /usr/local/src/kyriakon-infra/scripts/check-hygiene.sh

	One `servfail` that does not repeat was that timeout, and nothing needs doing. A `refused` is Spamhaus's policy rather than a local fault, but it still says something about this box: the control answer comes back only after the query has left on the system resolver, so a refusal means the box's own resolver was not the one asked. The hand run prints which resolver answered.

2. `no-answer` or `silent`: nothing came back at all, which means the look-up timed out rather than being answered. The zone's answers live ten seconds, so the check is a cold walk nearly every time, and Spamhaus's servers are occasionally slower than the query's patience. Run the check by hand and see whether the silence repeats.

	A refusal is not this case, and neither is an unbound that has stopped: a query that leaves on the system resolver is answered with Spamhaus's control answer and recorded as `refused` above, so silence here means nothing answered in time rather than that the wrong resolver was asked.

	The monitor counts a downgrade rather than mailing on each one, and reports it once it has held for three consecutive runs, three quarters of an hour apart. A single `no-answer` therefore passes quietly, and an alert means the condition has lasted.

A clean verdict names the zone it came from and what it skipped, and `scripts/check-hygiene.sh` prints the same verdict on demand, along with whether the resolver on this box was the one asked, since querying `127.0.0.1` and querying a public resolver get different answers from Spamhaus.

## Rotate or revoke the DKIM signing key

The signing key is `/etc/mail/dkim/private.rsa.key`, the published record is at selector `mail` in `openbsd/etc/nsd/kyriakon.net.zone`, and the proposal records rotation yearly or on compromise.

A rotation that keeps sending unbroken needs a second selector, because a message signed under `mail` and verified after the key underneath `mail` changed fails.

1. Generate the new key on the box and print its public half.

		doas openssl genrsa -out /etc/mail/dkim/private.rsa.next 2048
		doas openssl rsa -in /etc/mail/dkim/private.rsa.next -pubout -outform DER | openssl base64 -A

2. Publish that value at a new selector in `openbsd/etc/nsd/kyriakon.net.zone`, splitting it into two quoted strings at 255 bytes the way the existing record does, and bump the SOA serial. `nsd` rejects a single longer character string and then serves nothing for the zone.

3. Install the new key where the filter reads it, with the ownership and mode `filter-dkimsign` needs, then point the filter at the new selector. `openbsd/etc/smtpd.conf` names `-k /etc/mail/dkim/private.rsa.key`, and `scripts/deploy-mail.sh` compares that key with the record under the selector the filter declares, so the new key takes that name rather than a new one. `install` sets the owner, group and mode in the same operation as the copy. Remove the staging copy once it is installed.

		doas install -o _dkimsign -g _dkimsign -m 0600 /etc/mail/dkim/private.rsa.next /etc/mail/dkim/private.rsa.key
		doas rm /etc/mail/dkim/private.rsa.next

   Change `-s mail` in the filter line to the new selector, commit and push, then deploy both files and wait for the new record to be served. The zone's default TTL is 3600 seconds.

		doas git -C /usr/local/src/kyriakon-infra pull --ff-only
		doas ksh /usr/local/src/kyriakon-infra/scripts/deploy-nsd.sh
		doas ksh scripts/deploy-mail.sh
		doas dig +short @ns1.he.net <newselector>._domainkey.kyriakon.net TXT

4. Confirm outbound mail still passes DKIM, then leave the old selector published until every message signed with it is older than the mail queue lifetime of four days, with a margin. A week is the practical figure.

5. Revoke the old selector by publishing an empty `p=` value at it, then bump the SOA serial and deploy the zone as in step 2.

		<oldselector>._domainkey	IN	TXT	"v=DKIM1; k=rsa; p="

   RFC 6376 section 3.6.1 says an empty `p=` means the key is revoked, and section 6.1.2 tells a verifier to treat a signature under it as a failed check and return `PERMFAIL (key revoked)`. The same standard records that there is no defined difference between a revoked key and a removed record, so leaving the record in place with an empty `p=` is the form that says the key is known and retired. The change takes effect when resolvers stop serving the old record, so it is bounded by the TTL and by any cache in the path, which is why step 4 waits before this one.

The `t=s` flag that the proposal names as the published revocation path is a flag on the same key record. RFC 6376 section 3.6.1 defines it: a signature whose `i=` domain does not match its `d=` domain exactly, with no subdomain, fails. The same section says to use the flag unless subdomain signing is needed, and this platform signs one domain.

The record published today carries no `t=` flag, so adding `t=s` is part of the next edit to that record rather than something the revocation depends on.

`scripts/deploy-mail.sh` compares the on-box public key with the record under the filter's current selector on every run and prints the correct record when the two disagree, which is the check to run after either step.

## Verify an OpenBSD release image

The release directory holds the image, `SHA256`, and `SHA256.sig`. `SHA256` catches a corrupted download. `SHA256.sig` is the release checksum list signed with the release key, and checking it catches a substituted image. That signature is what makes the hash in `openbsd/restore-template/prepare-disk.sh` a trust anchor.

`signify` and its keyring are part of the OpenBSD base system. The Hetzner rescue shell is Debian and has neither, so run this on an OpenBSD 8.0 host you already trust. The first build uses a local OpenBSD 8.0 VM, because the mail box is provisioned from the snapshot built here; a rebuild can use the mail box instead. On 8.0 the release key is `/etc/signify/openbsd-80-base.pub`. The release root also publishes the same key as `openbsd-80-base.pub`. Use that copy only after comparing it with the copy on a trusted OpenBSD system.

Download the three files into one directory and verify the image:

	mkdir -p /tmp/openbsd-80
	cd /tmp/openbsd-80
	ftp https://cdn.openbsd.org/pub/OpenBSD/8.0/amd64/miniroot80.img
	ftp https://cdn.openbsd.org/pub/OpenBSD/8.0/amd64/SHA256
	ftp https://cdn.openbsd.org/pub/OpenBSD/8.0/amd64/SHA256.sig
	signify -Cp /etc/signify/openbsd-80-base.pub -x SHA256.sig miniroot80.img

A good run prints `Signature Verified` and then `miniroot80.img: OK`, and exits with status 0. Any other result stops the build. Do not write that image to a disk.

Record the hash to give the rescue host:

	sha256 -q miniroot80.img

For the 8.0 release this prints `fe268f373dacf249b36306096404aa578e0ceb950d08c19c5a1117806997399a`, which is the default in `prepare-disk.sh`. A different value means the download is not the image that was verified, and `prepare-disk.sh` refuses to write it.

## Keep the base system and the packages current

The base system and the packages move on different clocks. `syspatch` carries base system security fixes, `sysupgrade` moves between releases, and `pkg_add -u` updates the packages, which follow their own upstream releases. Track the two separately, and record the date of each, because a snapshot freezes both at once.

1. Read what is outstanding.

		doas syspatch -c
		doas pkg_add -u -n
		doas sysupgrade -n

   `syspatch -c` lists the patches that are missing and `syspatch -l` lists the ones installed. `pkg_add -u -n` prints what it would change. `sysupgrade -n` fetches and verifies the sets, writes `/bsd.upgrade`, and does not reboot; it downloads into `/home/_sysupgrade`, so check free space first.

2. Apply the base patches, then the packages.

		doas syspatch
		doas pkg_add -u

3. Reboot if the base patches or the upgrade require it, then check that every service came back.

		doas rcctl check smtpd dovecot spamd spamlogd httpd gmid inetd nsd

4. Re-snapshot after a patch cycle, because a stale provisioning image reintroduces what the patch removed. Do not snapshot the live mail box for this: its root disk holds member mail and the DKIM key, and the pinned image is the source of every future box. Build the new image on a throwaway box instead, based on the image recorded in the table below.

   Take that ID from the table, not from a label. A label can be moved onto any snapshot, including a copy of the live box, so selecting by `kind=gold` here would rebuild the next image from whatever the label last pointed at. If the table still says `none`, stop; the first image is built by `terraform/README.md` section 1.

		. /root/.kyriakon-env
		image_id=REPLACE_WITH_RECORDED_IMAGE_ID
		if [ "$image_id" = REPLACE_WITH_RECORDED_IMAGE_ID ]; then
			echo "no pinned image recorded; build the first image by terraform/README.md section 1" >&2
			exit 1
		fi
		hcloud server create --name kyriakon-gold --type "${RESTORE_TEST_SERVER_TYPE:-cx23}" \
			--image "$image_id" --location "${RESTORE_TEST_LOCATION:-fsn1}" -o json | jq -r '.server.id'

   Match the type and the location to the live box in `terraform/terraform.tfvars` so the image is built on the same footing the box runs on. The image carries its own root `authorized_keys`, so reach the new box with the key it holds.

   On that box, apply the patches and shut it down, because a snapshot of a running filesystem can capture a write in progress.

		doas syspatch && doas pkg_add -u && doas shutdown -h now

   Then snapshot it and delete it.

		hcloud server create-image --type snapshot --label kind=gold --description "kyriakon-openbsd-<rev>" <gold-server-id>
		hcloud server delete <gold-server-id>

   Then pin the snapshot Terraform provisions from. `terraform/main.tf` reads `image_id`, not a label, and a precondition on the server refuses the plan when the image's description does not match `image_description`, or when the image is not x86. Set both in `terraform/terraform.tfvars` and record them here.

   | Image ID | Description | Recorded |
   | -------- | ----------- | -------- |
   | none     | none        | no reviewed image pinned yet |

   Until that pair is set, no image is pinned, and the image the live server was created from (425837263, `kyriakon-live-20260829-213209`) is a snapshot of the live box: never use it for provisioning. Build the first pinned image by `terraform/README.md` section 1 on a throwaway box.

   Labels remain an operator aid. Provisioning images carry `kind=gold` and point-in-time copies of the live box carry `kind=dr`, so `hcloud image list` can tell them apart, but a label grants no provisioning authority. The weekly restore test reads the snapshot labelled `kind=restore`, and the standup refuses to run when two snapshots carry that label, because which one boots the test would otherwise be decided by the order of an API reply. Remove or relabel the snapshot that a newer one replaces, and update the pinned pair with it.

5. Audit the snapshot's age against both clocks.

		hcloud image list -t snapshot -o columns=id,description,created,labels
		doas syspatch -l
		uname -a

   Compare the `created` value of the image recorded in step 4's table with the date of the last `syspatch` and `pkg_add -u` run on the box. An image older than the last patch run reprovisions a box without that patch, which is the failure the re-snapshot in step 4 prevents. Also check that this is the ID and description `terraform/terraform.tfvars` names, since the table and the variables have to move together.

## Operator actions before the first payment

These are operator actions, not code. They are tracked as a checklist in #175, and the dates and the rotation records belong in the private half rather than here.

1. Register with the ICO and pay the tier 1 fee as a data controller. The duty comes from the Data Protection (Charges and Information) Regulations 2018, and the fee is £52 a year, or £47 by direct debit, at tier 1. Decided in #152, and the privacy policy names the registration.

2. Rotate the Stripe signing secret yearly, and on any change of operator. Stripe rotates an endpoint signing secret with an overlap of up to 24 hours, during which it signs with both, so rotate the secret on the box inside that window. Record the date off the repository.

3. Put the second root credential in the second operator's hands at release, under the admin model already decided: root over SSH disabled, the second operator's own key as an unprivileged user, and escalation through `doas`. `openbsd/etc/sshd_config` already carries `PermitRootLogin no` and `PasswordAuthentication no`, and the file is applied by hand because it is a propose-only change. Decided in #157.

4. Create the Stripe objects and set the dashboard items listed in `docs/planning/research/stripe-rail-set.md`, section 6, and confirm the account verification before signup opens. The load-bearing ones are the live Product and yearly Price, the webhook endpoint with the named event list and its signing secret on the box, the restricted API key, the Payment Link, automatic receipts, the revenue recovery emails and the retry policy. The note records fifteen items and which of them are optional until a VAT registration exists.

5. Confirm the payment state store is inside the backup set and that the restore test's canary comes back. `/var/db/onboard` is in `BACKUP_PATHS`, and `scripts/restore-test.sh` asserts that it restored. The canary is `/home/.kyriakon-backup-canary`, and the weekly test asserts it returns byte-identical.

## Run the quarterly indirect-tax check

A worldwide release has to notice when a country's registration begins to bind. Eight jurisdictions outside the UK and the Union were examined, and each either sets a figure to watch or, like India, charges from the first sale. The figures are monitored numbers rather than things looked up once a member count starts to look large (decided in #249, from the research in #248). The card rail supplies the country evidence: Stripe reports a billing country for every card sale, so a member is attributed to the country they were billed in. The prepaid rail carries no country at all, so a prepaid sale cannot be attributed to any jurisdiction below and a prepaid member counts toward no country's figure. It still counts toward the two worldwide figures, because those are read on the whole business. That is a stated limit, left as it stands by the EU consumer decision in #163.

| jurisdiction | threshold | roughly | source |
| --- | --- | --- | --- |
| Norway | NOK 50,000 over twelve months | about 190 members | Norwegian VAT Act, section 2-1 (#248) |
| Canada | CAD 30,000 over twelve months | about 800 members | Excise Tax Act, section 211.12 (#248) |
| New Zealand | NZD 60,000 over twelve months | about 1,350 members | Inland Revenue, supplying remote services (#248) |
| Australia | AUD 75,000 of Australian-connected turnover | about 1,900 members | ATO, how Australian GST works (#248) |
| Japan | JPY 10,000,000 in the base period | about 2,600 members | National Tax Agency, cross-border supplies of services (#248) |
| Switzerland | CHF 100,000 | about 4,600, and measured against worldwide turnover rather than Swiss members | Swiss VAT Act, Article 10(2) (#248) |
| Singapore | SGD 1,000,000 global turnover and SGD 100,000 of Singapore sales | no member count in #249, and both limbs have to be exceeded | IRAS, overseas businesses (#248) |

The member counts are the rough distance at £20 a member, rounded. They count members in the country concerned except Switzerland, which counts the business and not the country, and Singapore, whose global-turnover limb also moves with the whole business. Japan counts business-to-consumer sales only, Australia leaves out sales to GST-registered businesses, and Canada counts only Canadian-facing supplies.

The check runs quarterly.

1. Read the card rail's billing countries over the last twelve months and count the members in each jurisdiction in the table, on the evidence the section opens with.

2. Read the whole business's turnover over the last twelve months for the two worldwide figures, Switzerland's CHF 100,000 and Singapore's SGD 1,000,000. Both limbs include prepaid sales and sales outside those countries, so neither is a count of members.

3. Compare each count, and each worldwide figure, against its threshold. Crossing one is a decision rather than an accident, and registration in that jurisdiction happens on crossing and not before. Norway adds filings only, because section 2-1(6) disapplies its representative duty for a business resident in the United Kingdom.

4. Look for a billing country outside the UK and the Union. India is the trigger line, because it sets no threshold: a single Indian card sale starts the registration. Rule 10(2) of the CGST Rules allows the application in FORM GST REG-10 within thirty days of the date online services begin in India, and backdates the registration to that date when the application reference number issues inside the window, so registering after the first Indian sale is on time and no pre-registration is needed. The registration is taken from the Indian portal, not by the operator, and the filings are done by an accountant or a compliance agent. Returns are monthly in FORM GSTR-5A by the 20th of the following month, and rule 64 states no nil exemption, so a month with no Indian sales still files. A supplier PAN is optional; an Indian authorised signatory holding a valid PAN is not. The registration is decided in #249 and the steps are researched in #264.

The list is a floor and not a ceiling. Only the eight jurisdictions named were examined, so a country outside them may charge from the first sale without appearing here at all, and absence from the table is not a statement that a country charges nothing. A billing country outside the UK, the Union and the table is unexamined, and nothing is claimed about it. The prepaid rail widens that gap, for the reason given above.

## Answer a data-protection breach

One sentence is the rule: notify the ICO and every authority whose country had affected members. The ICO comes first, on the 72-hour clock that Articles 33 and 34 of the UK GDPR set and the notice already states; then every authority below whose country had a member affected by the same breach. The operator sends each one, by hand.

The country evidence is the card rail's billing country, the same evidence the tax check reads, because the account holds no country. A member with no card sale cannot be placed in a country, so the rule reaches the members it can place and the notice's own breach paragraph covers the rest.

| authority | trigger | where it goes | who sends it | status |
| --- | --- | --- | --- | --- |
| Information Commissioner's Office | a breach of security that risks the rights of a member, within 72 hours of becoming aware, from Articles 33 and 34 of the UK GDPR | https://ico.org.uk/for-organisations/data-protection-fee/ | the operator sends it | settled |
| Office of the Privacy Commissioner of Canada | a breach of security safeguards that creates a real risk of significant harm, from section 10.1 of PIPEDA | not settled | the operator sends it | to verify |
| Swiss Federal Data Protection and Information Commissioner | the FADP breach duty, which has the shape of the UK GDPR duty; the research settled neither its article nor its risk test | not settled | the operator sends it | to verify |
| Brazil's Autoridade Nacional de Proteção de Dados | the LGPD breach duty, which the research did not settle | not settled | the operator sends it | to verify |
| Japan's Personal Information Protection Commission | a leak affecting more than 1,000 data subjects, which this release does not approach | www.ppc.go.jp/personalinfo/legal/leakAction/ | the operator sends it | settled |
| India's Data Protection Board | the DPDP breach duty, from commencement on 13 May 2027, which the research did not settle | not settled | the operator sends it | to verify |

A row marked to verify has no trigger or no address that the research settled, so confirm both with the authority before relying on the row. Until then the one-sentence rule above is what to act on. The research is in #248 and the decision is in #250.

## Revisit the notice on 13 May 2027

The DPDP's section 3 commences on or about 13 May 2027, under the commencement notification cited in #248, and it is the provision that reaches a UK business offering services to people in India. What is revisited then is the notice's consent and notice wording. The notice stays in English, which section 5(3) permits, with a support line offering help in another language on request. Decided in #250.

## What the data-protection review checked

The regimes below were read on 5 October 2026 and found not to reach this release, and each stays here with its reason so that a later reader meets the decision rather than repeating the reading (#248, decided in #250).

- The Swiss representative duty in FADP Article 14 fails, because it applies only where processing is on a large scale and tens of members fails that limb.
- The LGPD's small-agent relief is keyed to Brazilian legal forms, microempresas, empresas de pequeno porte and startups registered in Brazil, so a UK sole trader cannot use it and it relieves nothing here.
- The CCPA's three limbs are all out of reach, at USD 26,625,000 of revenue, 100,000 consumers or households, or 50 percent of revenue from selling or sharing, and the platform sells no personal information.
- The Australian section 6D exemption applies, because annual turnover is far below AUD 3,000,000 and none of the section 6D(4) carve-outs is known to apply. The section 6D(4)(c) question, whether routine disclosure to a processor counts as disclosing personal information "for a benefit, service or advantage", is flagged as a lawyer's read: if it does, the exemption falls away and the Australian Privacy Principles bind.
- The APPI's report above 1,000 data subjects is out of reach at this size.

## Sources

Read on 2026-10-01, unless the entry says otherwise.

- RFC 6376, DomainKeys Identified Mail (DKIM) Signatures, sections 3.6.1, 6.1.2 and 8.7. https://www.rfc-editor.org/rfc/rfc6376. The `p=` revocation rule, the `t=s` flag, and the limit on revoking a key that signs many addresses.
- Let's Encrypt, Rate Limits, last updated 5 August 2026. https://letsencrypt.org/docs/rate-limits/. The 50 certificates per registered domain per 7 days with a refill of one every 202 minutes, the 5 per exact set of identifiers with a refill of one every 34 hours, the 5 authorization failures per identifier per hour, and the 1,152 consecutive failures that pause an identifier.
- ICO, Data protection fee, https://ico.org.uk/for-organisations/data-protection-fee/. The duty under the Data Protection (Charges and Information) Regulations 2018. The tier 1 amount of £52, or £47 by direct debit, is quoted in `docs/planning/research/sole-trader-obligations.md` from the Regulations, Schedule, regulation 3(1).
- `docs/planning/research/worldwide-obligations.md`, the regimes that reach a worldwide seller, read 5 October 2026. Every threshold in the tax table, every breach trigger outside the UK and the Union, the 13 May 2027 commencement date and the checked list come from it, and each figure there cites the statute or the regulator's page it was read from. The note does not restate the UK and EU positions, so the ICO row's trigger is from Articles 33 and 34 of the UK GDPR instead.
- The Indian OIDAR registration steps: the CGST Rules, rules 10, 14 and 64, and the GST portal's OIDAR manual and FAQ, read on 7 October 2026. Recorded in #264, with the decision to register on the first Indian sale in #249.
- The box's own manual pages, read over ssh on 2026-10-01: `acme-client(1)` for the `http-01` challenge and the `-r` revocation flag, `syspatch(8)` for `-c` and `-l`, `sysupgrade(8)` for `-n`, and the `hcloud` command help for `server create-image` and `image list`.
- Repository documents that carry the decisions these procedures follow: `docs/planning/specs/phase-1-foundations.md`, `docs/planning/research/encrypted-backup-restore.md`, `docs/planning/research/per-account-enforcement.md`, `docs/planning/research/cert-issuance-ceiling.md`, `docs/planning/research/stripe-rail-set.md`, `docs/planning/research/sole-trader-obligations.md`, `docs/aup.md`, and `docs/refusals.md`.
- GitHub issues #148, #153, #154, #155, #156, #157, #158, #163, #166, #168, #171, #173, #175, #248, #249, #250 and #264 in this repository.
