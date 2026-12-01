# Terraform + snapshot procedure

One Hetzner Cloud server for the kyriakon.net mail box, provisioned from an
OpenBSD snapshot (proposal section 6.1, snapshot-first). The snapshot is the gold
image; Terraform only describes the box. Research: `docs/planning/research/openbsd-hetzner-snapshot.md`
(ticket #4).

## Prerequisites

- `HCLOUD_TOKEN` - Hetzner Cloud API token, environment variable only, never committed.
- `hcloud` CLI (snapshot procedure).
- `terraform` >= 1.5.

## 1. Create the snapshot (manual, one-time - ticket #21)

Hetzner has no native OpenBSD image, so install once by hand and snapshot it:

1. Provision a throwaway Cloud VPS (any Linux type, e.g. `cx22`/`cx32`). Its disk
   **must be <= the production `server_type` disk**, or the snapshot won't fit.
2. On an OpenBSD 8.0 host you already trust, download the release files and
   verify the image with `signify` before trusting it. The first build uses a
   local OpenBSD 8.0 VM, because the snapshot built here is what provisions the
   mail box; a rebuild can use the mail box instead. A substituted image is a
   compromised platform from first boot. The rescue shell cannot do this check.
   It is Debian, with no `signify` and no `/etc/signify`, and the invocation
   fails there. The runbook's "Verify an OpenBSD release image" gives the
   commands. A good run prints `Signature Verified` and `miniroot80.img: OK`.
   Record the output of `sha256 -q miniroot80.img` for the next step.
3. Enable rescue and reboot into it:
   ```sh
   hcloud server enable-rescue --type linux64 <server>
   hcloud server reset <server>
   ```
4. From the operator's checkout, copy the disk script to the rescue host:
   ```sh
   scp openbsd/restore-template/prepare-disk.sh root@<rescue-ip>:/root/
   ```
   Then in the rescue shell (SSH as root), write the verified image to the disk
   and extend its OpenBSD partition:
   ```sh
   bash /root/prepare-disk.sh <sha256>
   ```
   The argument is the hash recorded in step 2. With no argument, the script uses
   the hash it pins, which is the same value for 8.0. It fetches the image,
   refuses to write anything when the download does not match, writes the image,
   and extends the partition. Reboot when it finishes.
   (`miniroot` pulls file sets over the network; `install80.img` bundles them.
   Take the release the box runs, not whatever is newest: the response file and
   the restore rehearsal are both written for that release. `signify` catches
   tampering, `SHA256` only corruption.)
5. Complete the **interactive** installer over the VNC console. Choose **full-disk
   `softraid` encryption** when prompted - now-or-never, and required by the
   threat model (proposal section 2). Answer **no** at that prompt only when
   building the restore template, for the reason in "The restore template" below.
6. Post-install, before snapshotting:
   ```sh
   syspatch
   pkg_add dovecot git restic
   pkg_add -u
   ```
   Not `rspamd`: the spam and blocklist work is OpenBSD's `spamd` plus
   `filter-dkimsign`, and a box built from this list with `rspamd` on it boots a
   daemon nothing starts and nothing configures. The restore template's note below
   says the same, and the two disagreed until a test box was found carrying it.
7. Shut down cleanly (`shutdown -h now`), then snapshot with a label:
   ```sh
   hcloud server create-image --type snapshot \
     --description "kyriakon-openbsd-80-$(date +%Y%m%d)" \
     --label kind=gold \
     <server>
   ```
8. Record the returned numeric image ID and its description. Terraform pins that
   ID (`image_id`) and checks the description (`image_description`); a label is
   not a selector, so this pair is what a future box is built from. Both are
   recorded in `docs/runbook.md` as well, so a plan can be audited against the
   reviewed image.

## 2. Provision with Terraform (ticket #22 - apply is human-only)

```sh
cp terraform.tfvars.example terraform.tfvars   # set server_name, image_id, image_description
export HCLOUD_TOKEN=...
terraform init
terraform plan      # read the diff
terraform apply     # human-run propose-only step - never by an agent
```

**Patch-on-provision** - after `apply`, before the box serves traffic:

```sh
doas syspatch && doas pkg_add -u
```

This bounds the window where a fresh box boots stale binaries if the snapshot is
slightly behind (proposal section 6.10). Then re-snapshot (section 3).

## 3. Re-snapshot after every patch cycle

A snapshot freezes base + packages. After each `syspatch`/`pkg_add -u` cycle,
build the new image on a throwaway box, as the runbook's "Rebuild the gold
image" procedure does - never snapshot the live mail box: its root disk holds
member mail and the DKIM key, and the pinned image is the source of every
future box. A re-snapshot is a new ID, so Terraform picks it up only when
`image_id` and `image_description` are updated together; a precondition on the
server refuses the plan when they disagree. Never reprovision from a stale
image, or a rebuilt box boots vulnerable rspamd (section 6.10).

## Variables

| Variable            | Default        | Notes |
| ------------------- | -------------- | ----- |
| `server_name`       | -              | host-identifying; set in `terraform.tfvars` |
| `server_type`       | `cx23`         | disk >= snapshot's source disk; create-time only, later resizes are a hand step in the Hetzner console (runbook) |
| `location`          | `hel1`         | region the storage box is NOT in |
| `image_id`          | -              | numeric ID of the reviewed image; no default, so a plan cannot fall back to a mutable label |
| `image_description` | -              | that image's description, checked against the ID during plan |

## The restore template

The weekly test box comes from a snapshot labelled `kind=restore`, and that snapshot is
built by section 1 with **one answer changed**: no disk encryption.

This is forced rather than preferred. A softraid crypto root stops at the passphrase
prompt, ssh never answers while it waits, and cron at 03:45 has nobody to type it. The
snapshot research already recorded the shape of that failure: a box in that state reports
as running in the API and silently accepts no connections. Building the template from the
gold image in section 1 therefore produces a box that boots, waits, and is deleted again
by the standup's own timeout, every week, without ever testing a restore.

Declining encryption costs nothing here, because the template holds nothing worth
protecting: a base install, `restic jq git` and a public key. It carries no user data, no
repository password, and no storage key. Those two secrets are
copied to the throwaway after each boot by `scripts/restore-standup.sh`. What the
throwaway does hold, in plaintext for the minutes it runs, is the restored data, and that
residue is the open follow-up recorded in #111 rather than a property of this image.

Two things about the installed sshd cost real time here and are worth knowing.

The installer sets `PermitRootLogin` from its `Allow root ssh login?` answer, and the
tracked response file answers `prohibit-password`. That is the key-only posture the
standup needs: it logs in as root with the key in `authorized_keys`, and no password login
is offered. An image built without that answer falls through to the installer's default of
`no`, written uncommented, so a fresh install refuses root over ssh whatever is in
`authorized_keys`. Keys are read per connection and the policy is applied after, so sshd
answers `Server accepts key` and then refuses the login anyway, which reads like the key
being wrong. `sshd -T | grep permitrootlogin` reports what the daemon would use, and is
the check to make before snapshotting.

sshd reads that file only at startup. An edit changes nothing until the daemon restarts,
which looks the same as an edit that failed to apply. On a box being prepared by hand,
restart it with `/etc/rc.d/sshd restart` and read `sshd -T` afterwards.

So the template is section 1 with these differences:

- Answer **no** to disk encryption at the installer's prompt.
- Install `restic jq git` rather than `dovecot rspamd restic`.
- Nothing needs to be put in `/root/bin`. The standup copies `restore-test.sh`,
  `lib.sh` and the five `lib/` modules from the mail box's checkout after every boot,
  so the weekly run tests the script the deploy named rather than whatever an older
  snapshot carried. A box tested by hand still wants those files; the standup creates
  `/root/bin` and `/root/bin/lib`.
- Append the mail box's `/root/.ssh/kyriakon-standup.pub` to `/root/.ssh/authorized_keys`.
  The standup reaches the throwaway with it after every boot, since the template carries
  it into the snapshot.
- Snapshot with `--label kind=restore`, not the `kind=gold` label section 1 uses, so a
  test run can never pick up a provisioning image. Provisioning reads a pinned ID rather
  than a label, so no label can redirect it either.

The installer's answers live in `openbsd/restore-template/install.conf`, written against the
question text 8.0 actually uses, read out of the release's own `bsd.rd` ramdisk (re-checked
against 8.0 on 2026-11-23: every question it answers is still present with the same text, and
the 13-asterisk password sentinel is still accepted). The file
carries no comments and no blank lines, only `question = answer`, so that nothing about
parsing is left to chance. This section is where the reasoning lives.

That file is installed at `https://kyriakon.net/install.conf` by
`scripts/deploy-mail.sh`, which copies the tracked file into the landing site's
document root. `scripts/deploy.sh` routes a change to that file to the mail
deploy, and the `scripts/install-set.tsv` row names the source and the served
name, so the served copy follows the repository rather than a hand edit on the
box. `scripts/check-hygiene.sh` compares the served bytes with the tracked ones;
run it before building or refreshing a template. The URL is short because it is
typed into a VNC console. The name has to stay `install.conf`: the installer
reads install-versus-upgrade out of the URL's filename, and answering that
prompt is one more thing to type.

The prompts worth knowing, all read out of the ramdisk: the location prompt re-asks when the
answer is empty, so a mistyped URL costs a retry rather than a Ctrl-C, and the questions
this file answers are `System hostname? (short form, e.g. 'foo')`, `Public ssh key for root
account?`, `Password for root account?`, `Allow root ssh login? (yes, no,
prohibit-password)`, `What timezone are you in?`, `Location of sets?`,
`HTTP Server?`, and `Encrypt the root disk with a (p)assphrase or (k)eydisk?`. This matters: autoinstall matches questions
by their text and silently falls back to the installer's default when it cannot match an
answer, so a response file taken from an older write-up installs something other than what it
says. The prompts that bit are `Password for root account?` and `Use (A)uto layout, (E)dit
auto layout, or create (C)ustom layout?`, neither of which appears in older guides in that
form.

`Password for root account?` is answered with `*************`, the 13-asterisk sentinel
`autoinstall(8)` names: `encr_pwd()` writes it through unchanged, so root has no password and
is reached only by the SSH key above, with `PermitRootLogin prohibit-password`. The file
cannot simply leave the question out: autoinstall calls `ask_password` with no default, so an
unanswered question stops the run with "Question has no answer in response file" instead of
prompting. A real bcrypt verifier is password material this repository does not track; the
one that used to sit here is still in the public history and in any snapshot built before
this change, so treat that old template password as compromised.

Before any of that, the disk needs writing, and the rescue host is where that happens:
`openbsd/restore-template/prepare-disk.sh`, run as root there, fetches the miniroot, checks it
against the hash that was verified with `signify` on the mail box, writes it to the disk, and
extends the MBR's OpenBSD partition to the end of the disk. That last step is the one a person
performs interactively as `Use (W)hole disk MBR, whole disk (G)PT`; without it the installer
allocates its layout inside a 5 MB partition and the run stops with nowhere to prefetch.

Two ways to put that file in front of the installer.

Straightforward, and what the four differences above assume: choose **(A)utoinstall** at the
ramdisk's prompt. Hetzner's DHCP carries no `next-server`, so it then asks `Response file
location?`, and the answer is that file's URL. One prompt at the console instead of
twenty: the URL.

Fully unattended is not built yet, and the image's shape is why.

`miniroot80.img` has no disklabel. It is an MBR with x86 boot code at sector 0, an EFI FAT
partition at sector 64 whose OEM name is `BSD  4.4` and whose root holds a single `EFI`
directory, and an OpenBSD partition at sector 1024 of 10,368 sectors. That partition does
carry an FFS: the superblock magic `0x011954` sits at its usual offset in the 16 KiB-block
filesystem, and the installer kernel is an FFS file whose data begins at partition offset
180,224. The file is 299 blocks long, and it is not one contiguous run. Its first 12
blocks, 196,608 bytes, hold the start of the gzip stream. The next block is the indirect
block, so it holds block pointers rather than file data. After it come the remaining 287
blocks, from partition offset 393,216. The stream ends 4,897,648 bytes in, 1,168 bytes
before the end of the last block, and the rest of that block is zero padding.

Measured on 2026-11-23; 7.9's and 8.0's images have the same size and the same partition
geometry. Reading from 180,224 byte by byte therefore hits the indirect block after
196,608 bytes and `gunzip` fails there. Extract the three runs separately (the `skip`
values are whole-image 16 KiB blocks, and the last run is the first 15,216 bytes of block
342, the rest of the stream):

```sh
dd if=miniroot80.img of=bsd.rd.gz  bs=16384 skip=43 count=12
dd if=miniroot80.img of=bsd.rd.mid bs=16384 skip=56 count=286
dd if=miniroot80.img of=bsd.rd.end bs=1 skip=$((342*16384)) count=15216
cat bsd.rd.mid bsd.rd.end >> bsd.rd.gz
gunzip bsd.rd.gz
```

The result is the 11,005,898-byte installer kernel. This was run on an OpenBSD 8.0 host
against the downloaded image, whose SHA256 is the value `prepare-disk.sh` pins.

The first attempt at a patch script reported the image as carrying no FFS after mounting
`/dev/vnd0a` and `/dev/vnd0c` and finding nothing, and from that said the kernel was missing.
The kernel is not in the FAT. That script is deleted rather than left to be run.

The unattended route is worth having and needs the kernel patched rather than a filesystem
mounted for its own sake: the response file has to reach `/auto_install.conf` inside the
kernel's ramdisk, so the work is to lift the kernel out of the image's OpenBSD partition,
`gunzip` it, `rdsetroot -x` the ramdisk, add the file, put both back, and write the result
back into the same FFS blocks. The signature-verified `bsd.rd` from the release directory is
the same kernel under its release name, so it can be used directly instead of extracting from
the image, if the modified kernel can be written back where the boot loader looks for it.

Until that exists, the URL route is the one to use, and the URL is kept short:
`https://kyriakon.net/install.conf`, served from the landing site's document root.
The canonical copy is in this repo at `openbsd/restore-template/install.conf`, and
`scripts/deploy-mail.sh` installs it from there. `scripts/check-hygiene.sh` reports
whether the served copy still matches the tracked file.

The client's config is a trap of its own, found the hard way. `PermitRootLogin` is an
`sshd_config` directive. In `/etc/ssh/ssh_config`, which is the client's file, ssh refuses
to parse the file at all, so every outbound connection from the box fails, and the restore
test is one of them: it reaches the storage box over sftp. One build wrote that line into
the wrong file by hand, and the snapshot carried it until a test run failed with `Bad
configuration option: permitrootlogin`. Before a box is snapshotted, `ssh -G localhost`
has to parse.

Repairing a snapshot without rebuilding it: create a box from it, make the change, confirm
`sshd -T | grep permitrootlogin` and `ssh -G localhost`, snapshot that box under the same
`kind=restore` label, then delete the old image and the box. `scripts/restore-standup.sh`
refuses to run when more than one image carries the label, because which one boots the
test would otherwise be the order of an API reply. The old image therefore has to go, or
its label has to be removed.

## The weekly restore box

`scripts/restore-standup.sh` creates the box the weekly restore test runs on, runs the test over ssh, and deletes the box in an exit trap. It uses the `hcloud` CLI rather than terraform, because the hcloud provider publishes no OpenBSD build: `terraform init` against any provider version fails on this platform, so terraform cannot drive a box from the mail box at all.

What terraform was there for was that a destroy could not reach the mail box, since destroy only removes what is in the state it runs against. The CLI version keeps that property by a narrower route: the script creates the server once, captures its id, and uses only that id for every later reference. The delete cannot resolve to anything but the box that run made. The mail box keeps its own protection besides, the live root's `prevent_destroy` and Hetzner's `delete_protection`.

The box comes from a snapshot labelled `kind=restore`, a third label beside `kind=gold` for provisioning images and `kind=dr` for point-in-time copies, so neither of those can be picked up by a test run. The template is a plain box without softraid, because a crypto root stops at a passphrase prompt and nobody is at the console when cron runs. It holds the standup's public key. The test script, `lib.sh` and its five modules, the repository password and the read-only storage sub-account key are copied in after each boot, the scripts from the mail box's checkout.

## Discipline

- `terraform apply`/`destroy` against the live root are human-run, never by an agent and
  never unattended. The one automated path is `scripts/restore-standup.sh`, which creates
  and deletes the weekly test box with the `hcloud` CLI from cron on the mail box, and
  refers to that box only by the id it captured when creating it.
- The mail box has three refusals in front of a mistaken destroy: the standup's id
  discipline, which means it can only ask for the box it made this run; the live root's
  `prevent_destroy`, which stops a plan from proposing the removal at all; and Hetzner's
  `delete_protection`, which refuses the request even if it gets through.
- Terraform is never run automatically off the boxes: no cron, no launchd agent, nothing
  on a workstation that applies without someone at the keyboard.
- No secrets or host-identifying values in tracked files: `terraform.tfvars`,
  state, and `.terraform/` are gitignored.
