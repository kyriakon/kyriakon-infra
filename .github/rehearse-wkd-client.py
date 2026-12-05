"""Opt-in client rehearsal inside the isolated OpenBSD hosting VM."""

from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import subprocess
import sys
import time


DOMAINS = ("parish.example", "other.example")
WKD_PATH = "/.well-known/openpgpkey/hu/1jrqqyeecwr5jxdbtz5uj5hqrh65c5iy?l=secretary"


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def command(*args, stdin=None, check=True):
    result = subprocess.run(args, input=stdin, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, timeout=30)
    if check and result.returncode:
        detail = result.stderr.decode(errors="replace").strip().splitlines()[-6:]
        raise RuntimeError(f"{args[0]} exited {result.returncode}: {'; '.join(detail)}")
    return result


@contextmanager
def daemon(log, *args, env=None):
    with log.open("wb") as stream:
        process = subprocess.Popen(args, stdout=stream, stderr=stream, env=env)
        try:
            yield process
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


@contextmanager
def fixture_resolver(work):
    # An authoritative-only server: no advanced names, SRV, MX, or forwarding.
    dns = work.parent / "client-nsd"
    dns.mkdir()
    dns.chmod(0o755)
    shutil.chown(dns, user="_nsd")
    config = f'''server:
    ip-address: 127.0.0.1
    chroot: ""
    zonesdir: "{dns}"
    pidfile: ""
    xfrdfile: ""
    xfrdir: "{dns}/xfr"
    zonelistfile: "{dns}/zone.list"
    cookie-secret-file: "{dns}/cookiesecrets"
remote-control:
    control-enable: no
'''
    for domain in DOMAINS:
        zone = dns / f"{domain}.zone"
        zone.write_text(f'''$TTL 10
@ IN SOA ns.{domain}. hostmaster.{domain}. 1 60 60 60 10
@ IN NS ns.{domain}.
@ IN A 127.0.0.1
ns IN A 127.0.0.1
''')
        zone.chmod(0o644)
        config += f'zone:\n    name: {domain}\n    zonefile: "{zone.name}"\n'
    conf = dns / "nsd.conf"
    conf.write_text(config)
    conf.chmod(0o644)
    with daemon(work / "nsd.log", "nsd", "-d", "-c", conf) as server:
        for domain in DOMAINS:
            for _ in range(5):
                require(server.poll() is None, "fixture NSD exited before serving DNS")
                lookup = command("dig", "@127.0.0.1", domain, "A", "+short", "+time=1", "+tries=1", check=False)
                if lookup.returncode == 0 and lookup.stdout.strip() == b"127.0.0.1":
                    break
            else:
                raise RuntimeError(f"fixture NSD did not resolve {domain}")

        resolv_conf = Path("/etc/resolv.conf")
        ca_store = Path("/etc/ssl/cert.pem")
        resolver_original = resolv_conf.read_bytes()
        ca_original = ca_store.read_bytes()
        try:
            resolv_conf.write_text("nameserver 127.0.0.1\nlookup bind\n")
            # Dirmngr checks WKD TLS against the system trust store.
            with ca_store.open("ab") as stream:
                stream.write(b"\n" + (work / "ca.crt").read_bytes())
            yield
        finally:
            try:
                ca_store.write_bytes(ca_original)
            finally:
                resolv_conf.write_bytes(resolver_original)


def gpg(home, *args, **kwargs):
    return command("gpg", "--homedir", home, "--batch", "--no-options", "--no-tty", *args, **kwargs)


def decrypt_both(drain, address, client, ciphertext, plaintext):
    domain = address.split("@")[1]
    for test_domain in DOMAINS:
        home = drain / f"{test_domain.split('.')[0]}-secretary.asc.gnupg"
        result = gpg(home, "--pinentry-mode", "loopback", "--passphrase", "", "--decrypt",
                     stdin=ciphertext, check=False)
        if test_domain == domain:
            require(result.returncode == 0 and result.stdout == plaintext,
                    f"{client} {address}: fixture private key did not recover the original message")
        else:
            require(result.returncode != 0 and not result.stdout,
                    f"{client} {address}: the other domain's private key decrypted the message")


def prove_gnupg(work, drain, cases):
    home = work / "gpg"
    home.mkdir(mode=0o700)
    log = home / "dirmngr.log"
    (home / "dirmngr.conf").write_text(
        f"no-use-tor\nstandard-resolver\nresolver-timeout 5\nconnect-timeout 5\nverbose\nlog-file {log}\n")
    for case in cases:
        address = case["address"]
        mail = f"<{address}>"
        locate = ("--auto-key-locate", "clear,wkd", "--locate-external-keys")
        try:
            gpg(home, *locate, address)
        except RuntimeError as error:
            detail = "\n".join(log.read_text(errors="replace").splitlines()[-16:]) if log.exists() else "no dirmngr log"
            raise RuntimeError(f"{error}\n{detail}") from error
        listing = gpg(home, "--with-colons", "--fingerprint", "--list-keys", mail).stdout.decode()
        rows = [row.split(":") for row in listing.splitlines()]
        require([r[4] for r in rows if r[0] == "pub"] == [case["fpr"][-16:]] and
                next(r[9] for r in rows if r[0] == "fpr") == case["fpr"] and
                [r[9] for r in rows if r[0] == "uid"] == [f"Fixture {mail}"],
                f"GnuPG {address}: unexpected imported certificate")
        domain = address.split("@")[1]
        miss = gpg(home, *locate, f"hall@{domain}", check=False)
        require(miss.returncode != 0, f"GnuPG {domain}: an unpublished address resolved")
        plaintext = case["plaintext"].encode()
        encrypted = gpg(home, "--trust-model", "always", "--recipient", mail,
                        "--encrypt", stdin=plaintext).stdout
        decrypt_both(drain, address, "GnuPG", encrypted, plaintext)
        print(f"GnuPG {address}: WKD imported {case['fpr']}; encrypted to the correct fixture key", flush=True)


TB_SCRIPT = r'''
const [cases, done] = arguments;
(async () => {
  function require(test, message) {
    if (!test) throw new Error(message);
  }
  async function waitFor(test, message) {
    for (let i = 0; i < 100; i++) {
      const result = await test();
      if (result) return result;
      await new Promise(resolve => setTimeout(resolve, 100));
    }
    throw new Error(message);
  }
  function pgp(file) {
    return ChromeUtils.importESModule(`chrome://openpgp/content/modules/${file}.sys.mjs`);
  }
  const { BondOpenPGP } = ChromeUtils.importESModule("chrome://openpgp/content/BondOpenPGP.sys.mjs");
  await BondOpenPGP.init();
  const { EnigmailKeyRing } = pgp("keyRing");
  const { EnigmailEncryption } = pgp("encryption");
  const { EnigmailConstants } = pgp("constants");
  const { RNP } = pgp("RNP");
  const { MailServices } = ChromeUtils.importESModule("resource:///modules/MailServices.sys.mjs");
  const accounts = MailServices.accounts;
  const localAccount = accounts.accounts.find(a => a.incomingServer?.type === "none") ||
    accounts.createLocalMailAccount();
  const identity = accounts.createIdentity();
  identity.email = "sender@invalid.example";
  localAccount.addIdentity(identity);

  for (const {address, fpr} of cases) {
    require(!(await EnigmailKeyRing.getEncryptionKeyMeta(address)).length &&
      !EnigmailKeyRing.getKeyById(fpr), `recipient not fresh: ${address}`);
  }
  const params = Cc["@mozilla.org/messengercompose/composeparams;1"].createInstance(Ci.nsIMsgComposeParams);
  params.type = Ci.nsIMsgCompType.New;
  params.format = Ci.nsIMsgCompFormat.PlainText;
  params.identity = identity;
  params.composeFields = Cc["@mozilla.org/messengercompose/composefields;1"].createInstance(Ci.nsIMsgCompFields);
  params.composeFields.to = cases.map(c => c.address).join(", ");
  MailServices.compose.OpenComposeWindowWithParams(null, params);
  const compose = await waitFor(() => Array.from(Services.wm.getEnumerator(null)).find(
    w => w.gLoadingComplete && w.gKeyAssistant?.dialog), "compose did not load the Key Assistant");
  const doc = compose.document;
  const id = name => doc.getElementById(name);
  const issues = () => Array.from(doc.querySelectorAll("#keysListIssues .key-row"));
  // Open the real compose dialog, then exercise its normal button handlers.
  const recipients = compose.getEncryptionCompatibleRecipients();
  require(cases.every(c => recipients.includes(c.address)), "compose lost fixture recipient addresses");
  compose.gKeyAssistant.show(recipients, false);
  await waitFor(() => id("keyAssistant").open && issues().length === cases.length,
    "Key Assistant did not show missing recipients");
  doc.querySelector('#mainView [data-l10n-id="openpgp-key-assistant-discover-online-button"]').click();
  try {
    await waitFor(() => !id("mainView").hidden && issues().filter(r => r.querySelector("button")).length === cases.length,
      "Key Assistant online discovery did not find both recipients");
  } catch (error) {
    const { EnigmailWkdLookup } = pgp("wkdLookup");
    const direct = await Promise.all(cases.map(async ({address, url}) => ({
      address, bytes: (await EnigmailWkdLookup.downloadKey(url))?.length ?? 0,
      candidates: (await EnigmailKeyRing.getEncryptionKeyMeta(address)).map(key => key.readiness)
    })));
    throw new Error(`${error.message}: ${JSON.stringify(direct)}`);
  }

  const encrypted = [];
  for (const {address, fpr, url, plaintext} of cases) {
    const discovered = await EnigmailKeyRing.getEncryptionKeyMeta(address);
    require(discovered.length === 1 && discovered[0].readiness === "collected" &&
      discovered[0].keyObj.fpr.toUpperCase() === fpr &&
      discovered[0].collectedKey.sources.some(s => s.type.toLowerCase() === "wkd" && s.uri === url),
      `wrong or non-WKD discovery for ${address}`);
    const resolve = await waitFor(() => issues().find(r => r.querySelector("b")?.textContent === address)
      ?.querySelector("button"), `no resolve button for ${address}`);
    resolve.click();
    const radio = await waitFor(() => !id("resolveView").hidden &&
      doc.querySelector('#resolveValidKeysList input[name="valid-key"]'), `no selectable key for ${address}`);
    require(radio.value.toUpperCase() === fpr.slice(-16), `wrong selectable key for ${address}`);
    radio.click();
    require(!id("resolveViewAcceptKey").disabled, `recipient acceptance is disabled for ${address}`);
    id("resolveViewAcceptKey").click();
    await waitFor(async () => {
      const [key] = await EnigmailKeyRing.getEncryptionKeyMeta(address);
      return !id("mainView").hidden && key?.readiness === "accepted" &&
        key.keyObj.fpr.toUpperCase() === fpr && !key.keyObj.secretAvailable &&
        EnigmailKeyRing.getKeyById(fpr) && !issues().some(r => r.querySelector("b")?.textContent === address);
    }, `Key Assistant did not import and accept ${address}`);
    const error = {};
    const flags = EnigmailConstants.SEND_ENCRYPTED;
    const args = EnigmailEncryption.getCryptParams(identity.email, address, "", null, flags, 0, error);
    require(args, `no encryption parameters for ${address}`);
    const status = {};
    const armor = await RNP.encryptAndOrSign(plaintext, args, status);
    require(status.exitCode === 0 && armor?.startsWith("-----BEGIN PGP MESSAGE-----"),
      `Thunderbird OpenPGP encryption failed for ${address}: ${status.errorMsg}`);
    encrypted.push(armor);
  }
  return {encrypted};
})().then(done, error => done({error: String(error)}));
'''


def thunderbird_session(process, port):
    for _ in range(100):
        require(process.poll() is None, "Thunderbird exited before Marionette was ready")
        try:
            return socket.create_connection(("127.0.0.1", port), timeout=70)
        except ConnectionRefusedError:
            time.sleep(0.2)
    raise RuntimeError("timed out waiting for Thunderbird Marionette")


def marionette(conn, cases):
    with conn.makefile("rb") as stream:
        def receive():
            length = bytearray()
            while (byte := stream.read(1)) != b":":
                require(byte.isdigit() and len(length) < 8, "invalid Marionette frame")
                length.extend(byte)
            return json.loads(stream.read(int(length)))

        request_id = 0

        def send(name, params):
            nonlocal request_id
            request_id += 1
            payload = json.dumps([0, request_id, name, params]).encode()
            conn.sendall(str(len(payload)).encode() + b":" + payload)
            _, response_id, error, value = receive()
            require(response_id == request_id and not error, f"Marionette {name} failed: {error}")
            return value

        receive()
        send("WebDriver:NewSession", {})
        send("Marionette:SetContext", {"value": "chrome"})
        send("WebDriver:SetTimeouts", {"script": 65000})
        result = send("WebDriver:ExecuteAsyncScript", {"script": TB_SCRIPT, "args": [cases]})["value"]
        require("error" not in result, f"Thunderbird: {result.get('error')}")
        require(len(result["encrypted"]) == len(cases), "Thunderbird did not encrypt for both recipients")
        return result["encrypted"]


def prove_thunderbird(work, drain, cases):
    profile = work / "thunderbird"
    profile.mkdir(mode=0o700)
    command("certutil", "-N", "--empty-password", "-d", f"sql:{profile}")
    command("certutil", "-A", "-n", "WKD Fixture CA", "-t", "C,,", "-i", work / "ca.crt", "-d", f"sql:{profile}")
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    (profile / "user.js").write_text(f'''user_pref("marionette.port", {port});
user_pref("mail.openpgp.keyserver_list", "");
user_pref("mail.openpgp.allow_external_gnupg", false);
user_pref("mail.provider.enabled", false);
user_pref("network.trr.mode", 5);
user_pref("network.proxy.type", 0);
user_pref("mailnews.start_page.enabled", false);
''')
    env = os.environ | {"HOME": str(work), "MOZ_REMOTE_ALLOW_SYSTEM_ACCESS": "1"}
    with daemon(work / "thunderbird.log", "thunderbird", "--headless", "--marionette",
                "--remote-allow-system-access", "--no-remote", "--profile", profile, env=env) as process:
        with thunderbird_session(process, port) as conn:
            encrypted = marionette(conn, cases)
    for case, armor in zip(cases, encrypted):
        address = case["address"]
        decrypt_both(drain, address, "Thunderbird", armor.encode(), case["plaintext"].encode())
        print(f"Thunderbird {address}: Key Assistant discovered, imported and accepted {case['fpr']}; "
              "Thunderbird OpenPGP encrypted to the correct fixture key", flush=True)


def main(work, drain):
    cases = []
    for domain in DOMAINS:
        fpr = (drain / f"{domain.split('.')[0]}-secretary.asc.fpr").read_text().strip()
        require(re.fullmatch(r"[0-9A-F]{40}", fpr), f"missing fixture fingerprint for {domain}")
        cases.append({"address": f"secretary@{domain}", "fpr": fpr,
                      "url": f"https://{domain}{WKD_PATH}", "plaintext": f"WKD client proof for {domain}"})
    require(len({case["fpr"] for case in cases}) == len(DOMAINS), "fixture fingerprints are not distinct")
    errors = []
    with fixture_resolver(work):
        for case in cases:
            domain = case["address"].split("@")[1]
            # AI_ADDRCONFIG is what both clients pass, so the probe fails the
            # same way they would when the fixture domain has no address.
            addresses = {
                entry[4][0] for entry in socket.getaddrinfo(
                    domain, 443, type=socket.SOCK_STREAM, flags=socket.AI_ADDRCONFIG)
            }
            require(addresses == {"127.0.0.1"}, f"unexpected fixture apex DNS for {domain}: {addresses}")
            result = command("curl", "-q", "--noproxy", "*", "--cacert", work / "ca.crt",
                             "--fail", "--silent", "--show-error", "--max-time", "5", case["url"])
            require(result.stdout, f"trusted HTTPS returned an empty key for {case['address']}")
            print(f"Trusted direct HTTPS {case['address']}: {len(result.stdout)} bytes; expect {case['fpr']}", flush=True)
        for prove in (prove_gnupg, prove_thunderbird):
            try:
                prove(work, drain, cases)
            except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
                errors.append(str(error))
    require(not errors, "\n".join(errors))


def interrupted(signum, _frame):
    raise SystemExit(128 + signum)


if __name__ == "__main__":
    os.umask(0o077)
    for sig in (signal.SIGHUP, signal.SIGTERM):
        signal.signal(sig, interrupted)
    work, drain = map(Path, sys.argv[1:])
    try:
        main(work, drain)
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
        sys.exit(f"rehearse-wkd-client: {error}")
    finally:
        for home in [work / "gpg", *drain.glob("*-secretary.asc.gnupg")]:
            if home.is_dir():
                command("gpgconf", "--homedir", home, "--kill", "all", check=False)
