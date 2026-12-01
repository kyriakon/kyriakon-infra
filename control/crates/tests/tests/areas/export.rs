use crate::common::*;
use kyriakon_control_core::account::export;
use kyriakon_control_core::config::DrainConfig;
use kyriakon_control_core::store::Store;

/// The export prints the tax year's dated lines and nothing else: a credit
/// outside the year is absent, the approval's undated `window_open` row is
/// absent, and no row carries a name, an address or a free-text note.
#[test]
fn the_export_prints_only_the_tax_year_and_never_a_name() {
    let fix = Fix::new("ledger-export-year");
    let inside = approved_paid(&fix, "secretary", "cash");
    let out = fix.ctl(&[
        "credit",
        "--token",
        &inside,
        "--rail",
        "cash",
        "--amount",
        "20.00",
        "--received",
        "2026-10-04",
    ]);
    assert!(out.status.success(), "{}", body(&out));
    assert!(fix.drain().status.success());

    let outside = approved_paid(&fix, "treasurer", "cash-hand");
    let out = fix.ctl(&[
        "credit",
        "--token",
        &outside,
        "--rail",
        "cash-hand",
        "--amount",
        "20.00",
        "--received",
        "2026-04-05",
    ]);
    assert!(out.status.success(), "{}", body(&out));
    assert!(fix.drain().status.success());

    let out = fix.ctl(&[
        "ledger",
        "export",
        "--tax-year",
        "2026-27",
        "--format",
        "csv",
    ]);
    assert!(out.status.success(), "{}", body(&out));
    let csv = String::from_utf8_lossy(&out.stdout).into_owned();
    let keyed: Vec<&str> = csv.lines().take_while(|line| !line.is_empty()).collect();
    assert_eq!(keyed[0], EXPORT_HEADER, "{csv}");
    assert_eq!(
        keyed.len(),
        2,
        "one credit is in the year, one is not: {csv}"
    );

    let row: Vec<&str> = keyed[1].split(',').collect();
    assert_eq!(row[1], inside, "{csv}");
    assert_eq!(row[2], "payment", "{csv}");
    assert_eq!(row[3], "cash", "{csv}");
    assert_eq!(row[4], "2026-10-04", "{csv}");
    assert_eq!(row[5], "20.00", "{csv}");
    assert_eq!(row[6], "20.00", "{csv}");
    assert_eq!(row[7], "2027-10-04", "{csv}");

    assert!(!csv.contains(&outside), "{csv}");
    assert!(!csv.contains("secretary"), "{csv}");
    assert!(!csv.contains("treasurer"), "{csv}");
    assert!(!csv.contains('@'), "{csv}");
}

/// A refund is a negative line of its own, naming the `seq` it reverses, and
/// the free-text note stays out of the export.
#[test]
fn the_export_prints_a_refund_as_a_negative_row_naming_its_seq() {
    let fix = Fix::new("ledger-export-refund");
    let token = approved_paid(&fix, "secretary", "cash");
    let out = fix.ctl(&[
        "credit",
        "--token",
        &token,
        "--rail",
        "cash",
        "--amount",
        "20.00",
        "--received",
        "2026-10-04",
    ]);
    assert!(out.status.success(), "{}", body(&out));
    assert!(fix.drain().status.success());
    let credit_seq = payment_lines(&fix)[0]["seq"].as_u64().unwrap();

    let out = fix.ctl(&[
        "refund",
        "--token",
        &token,
        "--amount",
        "20.00",
        "--rail",
        "cash",
        "--reason",
        "secretary, cancelled inside 14 days",
        "--close",
    ]);
    assert!(out.status.success(), "{}", body(&out));
    assert!(fix.drain().status.success());
    let refund_seq = refund_lines(&fix)[0]["seq"].as_u64().unwrap();

    // Filed but not yet paid: the refund is listed apart, never as a deduction
    // in the year's takings.
    let out = fix.ctl(&[
        "ledger",
        "export",
        "--tax-year",
        "2026-27",
        "--format",
        "csv",
    ]);
    assert!(out.status.success(), "{}", body(&out));
    let csv = String::from_utf8_lossy(&out.stdout).into_owned();
    let (keyed, rest) = csv
        .split_once("\n\n# unsettled refunds\n")
        .expect("the unsettled section is after a blank line");
    assert!(
        !keyed
            .lines()
            .any(|line| line.starts_with(&format!("{refund_seq},"))),
        "an unpaid refund was taken as negative revenue: {csv}"
    );
    let unsettled = rest
        .split_once("\n\n# unattributed\n")
        .expect("the unattributed section follows")
        .0;
    assert!(
        unsettled
            .lines()
            .any(|line| line.starts_with(&format!("{refund_seq},"))),
        "the unpaid refund is not listed apart: {csv}"
    );

    let out = fix.ctl(&[
        "refund",
        "--token",
        &token,
        "--settled",
        "2026-11-05",
        "--seq",
        &refund_seq.to_string(),
    ]);
    assert!(out.status.success(), "{}", body(&out));
    assert!(fix.drain().status.success());

    let out = fix.ctl(&[
        "ledger",
        "export",
        "--tax-year",
        "2026-27",
        "--format",
        "csv",
    ]);
    assert!(out.status.success(), "{}", body(&out));
    let csv = String::from_utf8_lossy(&out.stdout).into_owned();
    let row = csv
        .lines()
        .find(|line| line.starts_with(&format!("{refund_seq},")))
        .expect("the refund's row");
    let cells: Vec<&str> = row.split(',').collect();
    assert_eq!(cells[1], token, "{csv}");
    assert_eq!(cells[2], "refund", "{csv}");
    assert_eq!(cells[5], "-20.00", "{csv}");
    assert_eq!(cells[10], credit_seq.to_string(), "refund_of: {csv}");
    assert_eq!(cells[11], "2026-11-05", "settled_on: {csv}");
    assert!(!csv.contains("cancelled"), "{csv}");
    assert!(!csv.contains("secretary"), "{csv}");
}

/// Held money is not income and is not keyed, so it follows the keyed rows
/// under its own marker and header. A returned line, and a held line outside
/// the year, stay out; no keyed row loses its token. The ids come from the
/// commands that produce them, never a hand-typed `UN-` string.
#[test]
fn the_export_puts_held_money_after_its_own_marker() {
    let fix = Fix::new("ledger-export-held");
    let token = approved_paid(&fix, "secretary", "cash");
    let out = fix.ctl(&[
        "credit",
        "--token",
        &token,
        "--rail",
        "cash",
        "--amount",
        "20.00",
        "--received",
        "2026-10-04",
    ]);
    assert!(out.status.success(), "{}", body(&out));
    assert!(fix.drain().status.success());

    // One held envelope, one returned envelope and one held payment from last
    // year. Each is filed and applied through the real console and drain.
    for (received, note) in [
        ("2026-10-08", "no token on the envelope"),
        ("2026-10-09", "returned envelope"),
        ("2026-04-05", "last year's post"),
    ] {
        let out = fix.ctl(&[
            "credit",
            "--rail",
            "cash",
            "--amount",
            "20.00",
            "--received",
            received,
            "--note",
            note,
        ]);
        assert!(out.status.success(), "{}", body(&out));
        assert!(fix.drain().status.success());
    }
    let held_id = held_lines(&fix)
        .iter()
        .find(|line| line["received_on"] == json!("2026-10-08"))
        .and_then(|line| line["id"].as_str())
        .expect("the held envelope has an id")
        .to_string();
    let returned_id = held_lines(&fix)
        .iter()
        .find(|line| line["received_on"] == json!("2026-10-09"))
        .and_then(|line| line["id"].as_str())
        .expect("the returned envelope has an id")
        .to_string();
    let out = fix.ctl(&[
        "reconcile",
        "return",
        &returned_id,
        "--note",
        "posted back 2026-10-10, receipt in book",
    ]);
    assert!(out.status.success(), "{}", body(&out));
    assert!(fix.drain().status.success());

    let out = fix.ctl(&[
        "ledger",
        "export",
        "--tax-year",
        "2026-27",
        "--format",
        "csv",
    ]);
    assert!(out.status.success(), "{}", body(&out));
    let csv = String::from_utf8_lossy(&out.stdout).into_owned();
    let (keyed, held) = csv
        .split_once("\n\n# unattributed\n")
        .expect("the held section is after a blank line");

    assert!(
        keyed.contains(&token),
        "the keyed row kept its token: {csv}"
    );
    assert!(!keyed.contains("UN-"), "held money is not keyed: {csv}");

    let mut lines = held.lines();
    assert_eq!(lines.next(), Some("id,rail,received_on,amount_gbp"));
    let rows: Vec<&str> = lines.collect();
    assert_eq!(
        rows,
        vec![format!("{held_id},cash,2026-10-08,20.00")],
        "a returned line and a held line from another year stay out: {csv}"
    );
    assert!(!csv.contains(&returned_id), "{csv}");
    assert!(!csv.contains("no token on the envelope"), "{csv}");
}

/// The export reads both ledgers strictly: a line that does not parse is a
/// failure, not a year with less money in it.
#[test]
fn the_export_refuses_a_ledger_it_cannot_read() {
    let fix = Fix::new("ledger-export-corrupt");
    let token = approved_paid(&fix, "secretary", "cash");
    let out = fix.ctl(&[
        "credit",
        "--token",
        &token,
        "--rail",
        "cash",
        "--amount",
        "20.00",
        "--received",
        "2026-10-04",
    ]);
    assert!(out.status.success(), "{}", body(&out));
    assert!(fix.drain().status.success());

    let export = |fix: &Fix| {
        fix.ctl(&[
            "ledger",
            "export",
            "--tax-year",
            "2026-27",
            "--format",
            "csv",
        ])
    };
    for rel in ["ledger/payments.jsonl", "ledger/unattributed.jsonl"] {
        let path = fix.dir.join("store").join(rel);
        let before = std::fs::read_to_string(&path).unwrap_or_default();
        std::fs::write(&path, format!("{before}{{not json}}\n")).unwrap();
        let out = export(&fix);
        assert!(!out.status.success(), "{rel} was read as empty");
        assert!(
            body(&out).contains("does not parse"),
            "{rel}: {}",
            body(&out)
        );
        std::fs::write(&path, before).unwrap();
    }
}

/// A year it cannot read and a format it does not print are refused; an empty
/// or missing ledger prints the headers and no rows.
#[test]
fn the_export_refuses_a_bad_year_and_a_format_that_is_not_csv() {
    let fix = Fix::new("ledger-export-refuses");
    for bad in ["2026-28", "2026-2028", "2026", "abcd-ef"] {
        let out = fix.ctl(&["ledger", "export", "--tax-year", bad, "--format", "csv"]);
        assert!(!out.status.success(), "{bad:?} was accepted");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("--tax-year"),
            "{bad:?}: {}",
            body(&out)
        );
    }
    let out = fix.ctl(&[
        "ledger",
        "export",
        "--tax-year",
        "2026-27",
        "--format",
        "json",
    ]);
    assert!(
        !out.status.success(),
        "a format that is not csv was accepted"
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("not csv"),
        "{}",
        body(&out)
    );
    let out = fix.ctl(&["ledger", "export", "--tax-year", "2026-27"]);
    assert!(!out.status.success(), "--format is required");

    let out = fix.ctl(&[
        "ledger",
        "export",
        "--tax-year",
        "2026-27",
        "--format",
        "csv",
    ]);
    assert!(out.status.success(), "{}", body(&out));
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        format!(
            "{EXPORT_HEADER}\n\n# unsettled refunds\nseq,token,rail,received_on,amount_gbp,refund_of\n\n# unattributed\nid,rail,received_on,amount_gbp\n"
        ),
        "a missing ledger reads as empty"
    );
}

/// A throwaway public key, generated for this suite and holding no private half
/// anywhere: the mailed path only needs something gpg will encrypt to. It is
/// public key material, not a secret.
pub(crate) const EXPORT_TEST_KEY: &str = "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n\
mDMEauZdXxYJKwYBBAHaRw8BAQdAUI2d9ahgJ7dCRCpMCpZuXkyAO3ODPjDTuo70\n\
294GsJW0Mkt5cmlha29uIEV4cG9ydCBUZXN0IDxleHBvcnQtdGVzdEBleGFtcGxl\n\
LmludmFsaWQ+iK8EExYKAFcWIQRH5ksicdvER5HUFAZXZl05+hflaQUCauZdXxsU\n\
gAAAAAAEAA5tYW51MiwyLjUrMS4xMiwwLDMCGwMFCwkIBwICIgIGFQoJCAsCBBYC\n\
AwECHgcCF4AACgkQV2ZdOfoX5WnvWwD+NSPNa/x07eUrmHEGFxGDON640u6H2orN\n\
oRfI1xBRF5oBAJiCWilPhDSebpBJsCtnASBIEBjkPv4Vp1Ig3tCTdXcHuDgEauZd\n\
XxIKKwYBBAGXVQEFAQEHQG8QQfkxLxrqCRhEzb70PZ5PlCo/ACtG/e0KVlpqHvxV\n\
AwEIB4iUBBgWCgA8FiEER+ZLInHbxEeR1BQGV2ZdOfoX5WkFAmrmXV8bFIAAAAAA\n\
BAAObWFudTIsMi41KzEuMTIsMCwzAhsMAAoJEFdmXTn6F+VpZBMA/i8hNEEptZ3x\n\
7q2OocvPeqicHB1aU/KqbDczZmlJYNJiAP0WKxBIoc9yaXgdqrBfPfovf/utdpsm\n\
C1OLsuAPT41dCg==\n\
=EW+s\n\
-----END PGP PUBLIC KEY BLOCK-----\n";

fn export_root(fix: &Fix, username: &str) -> PathBuf {
    fix.dir
        .join("home/www")
        .join(format!("{username}.kyriakon.net"))
        .join("export")
}

/// The bundle's directory, for the export just written. One export per second
/// names one directory, and the tests that take two wait out the second.
fn bundle(fix: &Fix, username: &str) -> PathBuf {
    let mut dirs: Vec<PathBuf> = std::fs::read_dir(export_root(fix, username))
        .expect("the export directory")
        .filter_map(|e| e.ok().map(|e| e.path()))
        .collect();
    dirs.sort();
    dirs.pop().expect("one export")
}

fn file(dir: &Path, rel: &str) -> String {
    std::fs::read_to_string(dir.join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// A live account-page session for `username`, as the login route makes one,
/// returning the id the export intent carries.
fn session_id(fix: &Fix, username: &str) -> String {
    let cookie = fix.open_session(username);
    cookie.split('.').next().unwrap().to_string()
}

/// Put the root-written proof behind a session in the past, as twelve hours
/// passing would. The record's own expiry is the handler's copy and is not
/// what the drain reads.
fn expire_session(fix: &Fix, id: &str) {
    fix.expire_session(&format!("{id}."));
}

/// The written part lands inside the chroot the member's sftp already sees,
/// beside `www/` and `gemini/`, and the account's own `notices.jsonl` records
/// the ready notice.
#[test]
fn the_bundle_lands_in_the_chroot_and_the_notice_is_recorded() {
    let fix = Fix::new("data-export-bundle");
    fix.member_tree("secretary");
    let token = approved_paid(&fix, "secretary", "cash");
    let out = fix.ctl(&[
        "request",
        "record",
        "--username",
        "secretary",
        "--kind",
        "access",
        "--received",
        "2026-10-01",
        "--evidence",
        "the account page",
        "--identity",
        "password",
    ]);
    assert!(out.status.success(), "{}", body(&out));

    let out = fix.ctl(&["export", "secretary"]);
    assert!(out.status.success(), "{}", body(&out));

    let dir = bundle(&fix, "secretary");
    // Beside the two directories the member already uploads to.
    let chroot = fix.dir.join("home/www/secretary.kyriakon.net");
    assert!(chroot.join("www").is_dir());
    assert!(chroot.join("gemini").is_dir());
    // The parent the member reads through is root's and never theirs to write.
    let export = chroot.join("export");
    let md = std::fs::symlink_metadata(&export).unwrap();
    assert!(md.file_type().is_dir());
    assert_eq!(md.uid(), unsafe { libc::geteuid() });
    assert_eq!(md.permissions().mode() & 0o777, 0o755);
    assert_eq!(
        dir.strip_prefix(&chroot).unwrap().components().count(),
        2,
        "{}",
        dir.display()
    );

    for rel in [
        "account.json",
        "notices.jsonl",
        "application.json",
        "journal.jsonl",
        "requests.jsonl",
        "keys/secretary.asc",
        "ledger/payments.jsonl",
        "MANIFEST.txt",
        "answer.txt",
    ] {
        assert!(dir.join(rel).is_file(), "{rel} is missing");
    }

    // The account's own document, not a summary of it.
    let account: Value = serde_json::from_str(&file(&dir, "account.json")).unwrap();
    assert_eq!(account["username"], "secretary");
    // The token's ledger line and no other account's.
    let ledger = file(&dir, "ledger/payments.jsonl");
    assert!(ledger.contains(&token), "{ledger}");
    assert_eq!(ledger.lines().count(), 1, "{ledger}");
    // The account's journal lines, one per transition.
    let journal = file(&dir, "journal.jsonl");
    assert!(!journal.is_empty());
    for line in journal.lines() {
        let entry: Value = serde_json::from_str(line).unwrap();
        assert_eq!(entry["application"]["username"], "secretary", "{line}");
    }
    // The request that asked for it.
    assert!(file(&dir, "requests.jsonl").contains("\"kind\":\"access\""));
    // The keyring entry, as the keyring holds it.
    let keyring = std::fs::read_to_string(fix.dir.join("keyring/secretary.asc")).unwrap();
    assert_eq!(file(&dir, "keys/secretary.asc"), keyring);

    // The whole tree is the member's. A non-root test runs as the tree's own
    // owner, which is the same rule `store::write_record_owned` applies; on the
    // box the chown does this to the account's uid and gid.
    let euid = unsafe { libc::geteuid() };
    let md = std::fs::metadata(&dir).unwrap();
    assert_eq!(md.uid(), euid);
    assert_eq!(md.permissions().mode() & 0o777, 0o700);
    for rel in ["account.json", "answer.txt", "keys/secretary.asc"] {
        let md = std::fs::metadata(dir.join(rel)).unwrap();
        assert_eq!(md.uid(), euid, "{rel}");
        assert_eq!(md.permissions().mode() & 0o777, 0o600, "{rel}");
    }

    // The ready notice is in the account's record and the mail left.
    assert!(fix
        .read("accounts/secretary/notices.jsonl")
        .contains("\"type\":\"export.ready\""));
    assert!(
        fix.sent()
            .contains("Subject: Your kyriakon.net data export is ready"),
        "{}",
        fix.sent()
    );
}

/// The application answers are in the bundle only inside ADR 0005's 90 days.
/// A copy past the window that the sweep has not reached yet is still held, so
/// the bundle carries it and the manifest says the purge is due; "purged" is
/// said only once the file has actually gone.
#[test]
fn the_application_is_in_the_bundle_only_inside_the_purge() {
    let fix = Fix::new("data-export-purge");
    fix.member_tree("secretary");
    approved_paid(&fix, "secretary", "cash");

    let out = fix.ctl(&["export", "secretary"]);
    assert!(out.status.success(), "{}", body(&out));
    let first = bundle(&fix, "secretary");
    assert!(first.join("application.json").is_file());
    assert!(file(&first, "MANIFEST.txt").contains("included"));

    // Age the retained copy past the window. The sweep has not run, so the file
    // is still on disk: the export must say so rather than claim it is gone.
    let path = fix.dir.join("store/accounts/secretary/application.json");
    let mut copy: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let old = OffsetDateTime::now_utc() - time::Duration::days(100);
    copy["filed_at"] = json!(old
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap());
    // The payment window an approval opens is not the export's subject; close
    // it so the ninety-day purge can take the answers.
    std::fs::write(&path, serde_json::to_vec_pretty(&copy).unwrap()).unwrap();
    close_payment_window(&fix, "accounts/secretary/application.json");
    close_payment_window(&fix, &format!("applications/{TOKEN}.json"));

    // One export per second names one directory.
    std::thread::sleep(std::time::Duration::from_secs(1));
    let out = fix.ctl(&["export", "secretary"]);
    assert!(out.status.success(), "{}", body(&out));
    let second = bundle(&fix, "secretary");
    assert!(
        second.join("application.json").is_file(),
        "the answers are still on disk, so the export still holds them"
    );
    let manifest = file(&second, "MANIFEST.txt");
    let ended = (old.date() + time::Duration::days(90)).to_string();
    assert!(manifest.contains("still held"), "{manifest}");
    assert!(manifest.contains("purge is due"), "{manifest}");
    assert!(manifest.contains(&ended), "{manifest}");
    assert!(!manifest.contains("no longer holds"), "{manifest}");

    // After the drain's sweep the file is gone, and only then does the same
    // request say purged.
    assert!(fix.drain().status.success());
    std::thread::sleep(std::time::Duration::from_secs(1));
    let out = fix.ctl(&["export", "secretary"]);
    assert!(out.status.success(), "{}", body(&out));
    let third = bundle(&fix, "secretary");
    assert!(!third.join("application.json").exists());
    let manifest = file(&third, "MANIFEST.txt");
    assert!(manifest.contains("no longer holds"), "{manifest}");
}

/// A filing date that cannot be read fails the purge rule closed: the answers
/// stay out of the bundle, and the manifest says why rather than staying silent.
#[test]
fn an_unreadable_filing_date_keeps_the_answers_out() {
    let fix = Fix::new("data-export-undated");
    fix.member_tree("secretary");
    approved_paid(&fix, "secretary", "cash");
    let path = fix.dir.join("store/accounts/secretary/application.json");
    let mut copy: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    copy["filed_at"] = json!("last Tuesday");
    std::fs::write(&path, serde_json::to_vec_pretty(&copy).unwrap()).unwrap();

    let out = fix.ctl(&["export", "secretary"]);
    assert!(out.status.success(), "{}", body(&out));
    let dir = bundle(&fix, "secretary");
    assert!(!dir.join("application.json").exists());
    let manifest = file(&dir, "MANIFEST.txt");
    assert!(manifest.contains("no readable filing date"), "{manifest}");
    assert!(manifest.contains("not included"), "{manifest}");
}

/// The manifest names the member's tree as paths they pull, copies none of it,
/// and the written answer names the three exclusions the spec states.
#[test]
fn the_manifest_and_the_answer_say_what_is_not_in_the_bundle() {
    let fix = Fix::new("data-export-wording");
    fix.member_tree("secretary");
    approved_paid(&fix, "secretary", "cash");
    let out = fix.ctl(&["export", "secretary"]);
    assert!(out.status.success(), "{}", body(&out));
    let dir = bundle(&fix, "secretary");

    let manifest = file(&dir, "MANIFEST.txt");
    assert!(manifest.contains("does not copy"), "{manifest}");
    assert!(manifest.contains("/home/secretary/Maildir"), "{manifest}");
    assert!(manifest.contains("/home/secretary/repos"), "{manifest}");
    assert!(
        manifest.contains("home/www/secretary.kyriakon.net/www"),
        "{manifest}"
    );
    assert!(
        manifest.contains("home/www/secretary.kyriakon.net/gemini"),
        "{manifest}"
    );

    let answer = file(&dir, "answer.txt");
    assert!(answer.contains("The operator's own mailbox"), "{answer}");
    assert!(answer.contains("log records"), "{answer}");
    assert!(answer.contains("Nothing about another member"), "{answer}");
    // And the member who can produce neither the key nor the password is told
    // what is still reachable.
    assert!(answer.contains("what is still reachable"), "{answer}");
    assert!(answer.contains("password path"), "{answer}");
}

/// The page's "Take my data out" is an intent carrying the account and the
/// session that asked for it; the drain proves the session, records the request
/// line, writes the same bundle and removes the intent.
#[test]
fn the_page_files_an_export_intent_and_the_drain_records_the_request() {
    let fix = Fix::new("data-export-intent");
    fix.member_tree("secretary");
    approved_paid(&fix, "secretary", "cash");
    let store = kyriakon_control_core::store::Store::new(&fix.path("store"));
    let session = session_id(&fix, "secretary");
    let id = runtime()
        .block_on(
            kyriakon_control_core::intent::Intent::Export(
                kyriakon_control_core::intent::ExportIntent {
                    username: "secretary".to_string(),
                    session: session.clone(),
                    ..Default::default()
                },
            )
            .file(&store),
        )
        .unwrap();

    let filed: Value = serde_json::from_str(&fix.read(&format!("intents/{id}.json"))).unwrap();
    let mut keys: Vec<&str> = filed
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort();
    assert_eq!(
        keys,
        ["filed_at", "id", "kind", "session", "username"],
        "{filed}"
    );
    assert_eq!(filed["kind"], "export");
    assert_eq!(filed["username"], "secretary");
    assert_eq!(filed["session"], session.as_str());

    assert!(fix.drain().status.success());
    assert!(bundle(&fix, "secretary").join("account.json").is_file());
    assert!(!fix
        .dir
        .join("store/intents")
        .join(format!("{id}.json"))
        .exists());
    assert!(fix.journal().contains("\"kind\":\"export\""));

    // One data-subject request line, keyed by the intent that asked for it.
    let record = fix.read("accounts/secretary/requests.jsonl");
    let line: Value = serde_json::from_str(record.lines().last().unwrap()).unwrap();
    assert_eq!(line["id"], id.as_str());
    assert_eq!(line["kind"], "access");
    assert_eq!(line["username"], "secretary");
    assert!(
        line["evidence"].as_str().unwrap().contains("account page"),
        "{line}"
    );
    assert_eq!(line["identity"], "password", "{line}");
    // And the bundle carries it.
    assert!(file(&bundle(&fix, "secretary"), "requests.jsonl").contains(&id));
}

/// A forged or expired session is refused before root writes anything: no
/// bundle, no request line, one refused line, and the intent's file removed.
/// The refusal is the handler's input, not a pass failure to retry.
#[test]
fn a_forged_or_expired_session_writes_nothing() {
    let fix = Fix::new("data-export-session");
    fix.member_tree("secretary");
    approved_paid(&fix, "secretary", "cash");
    let store = kyriakon_control_core::store::Store::new(&fix.path("store"));

    // A session that belongs to someone else, asking for this account's record.
    let wrong = session_id(&fix, "alice");
    let id = runtime()
        .block_on(
            kyriakon_control_core::intent::Intent::Export(
                kyriakon_control_core::intent::ExportIntent {
                    username: "secretary".to_string(),
                    session: wrong.clone(),
                    ..Default::default()
                },
            )
            .file(&store),
        )
        .unwrap();
    assert!(fix.drain().status.success());
    assert!(!export_root(&fix, "secretary").exists());
    assert!(
        !fix.dir
            .join("store/intents")
            .join(format!("{id}.json"))
            .exists(),
        "a refused export keeps its file"
    );
    assert!(
        fix.journal().contains("\"outcome\":\"refused\"")
            && fix.journal().contains("belongs to")
            && fix.journal().contains("alice"),
        "{}",
        fix.journal()
    );
    assert!(
        !fix.journal().contains("\"outcome\":\"failed\""),
        "a refused export is a pass failure: {}",
        fix.journal()
    );
    assert!(fix.read("accounts/secretary/requests.jsonl").is_empty());

    // The right account, on a session that has run out.
    let expired = session_id(&fix, "secretary");
    expire_session(&fix, &expired);
    let id = runtime()
        .block_on(
            kyriakon_control_core::intent::Intent::Export(
                kyriakon_control_core::intent::ExportIntent {
                    username: "secretary".to_string(),
                    session: expired.clone(),
                    ..Default::default()
                },
            )
            .file(&store),
        )
        .unwrap();
    assert!(fix.drain().status.success());
    assert!(!export_root(&fix, "secretary").exists());
    assert!(
        !fix.dir
            .join("store/intents")
            .join(format!("{id}.json"))
            .exists(),
        "a refused export keeps its file"
    );
    assert!(
        fix.journal().contains("\"outcome\":\"refused\"") && fix.journal().contains("expired"),
        "{}",
        fix.journal()
    );
    assert!(
        !fix.journal().contains("\"outcome\":\"failed\""),
        "a refused export is a pass failure: {}",
        fix.journal()
    );
    assert!(fix.read("accounts/secretary/requests.jsonl").is_empty());
}

/// One export is one bundle. A ready notice that cannot be enqueued leaves the
/// written bundle recorded on the request line, so the retry sends the notice
/// for that same bundle rather than writing the member's data a second time.
#[test]
fn a_failed_export_notice_reuses_the_one_bundle() {
    let fix = Fix::new("data-export-notice-retry");
    fix.member_tree("secretary");
    approved_paid(&fix, "secretary", "cash");
    fix.mail_key("secretary", EXPORT_TEST_KEY);

    fix.file_page_action("export", "secretary", json!({}));
    fix.enqueuer_fails();
    let out = fix.drain();
    assert!(out.status.success(), "{}", body(&out));

    let bundles = || -> Vec<PathBuf> {
        let mut found: Vec<PathBuf> = std::fs::read_dir(export_root(&fix, "secretary"))
            .map(|rd| rd.filter_map(|e| e.ok().map(|e| e.path())).collect())
            .unwrap_or_default();
        found.sort();
        found
    };
    let first = bundles();
    assert_eq!(first.len(), 1, "the bundle is written before the notice");
    let name = first[0].file_name().unwrap().to_string_lossy().into_owned();
    let record = fix.read("accounts/secretary/requests.jsonl");
    let line: Value = serde_json::from_str(record.lines().last().unwrap()).unwrap();
    assert_eq!(line["bundle"], json!(format!("export/{name}/")), "{line}");
    assert!(
        line.get("done").is_none(),
        "the notice did not go, so the request stays open: {line}"
    );
    assert_eq!(fix.intents().len(), 1, "{:?}", fix.intents());

    // The mail path is back and the backoff has run out: the next pass finishes
    // the one bundle's notice and closes the request.
    fix.enqueuer_works();
    fix.age_failures();
    let out = fix.drain();
    assert!(out.status.success(), "{}", body(&out));
    let after = bundles();
    assert_eq!(after.len(), 1, "a second copy was written: {after:?}");
    assert_eq!(after[0], first[0], "the retry reused the recorded bundle");
    let record = fix.read("accounts/secretary/requests.jsonl");
    let line: Value = serde_json::from_str(record.lines().last().unwrap()).unwrap();
    assert_eq!(line["bundle"], json!(format!("export/{name}/")), "{line}");
    assert!(line["done"].is_string(), "{line}");
    assert!(fix.intents().is_empty(), "{:?}", fix.intents());
    let sent = fix.sent();
    assert!(
        sent.contains(&format!("export/{name}/")),
        "the notice names the reused bundle: {sent}"
    );
    assert!(
        sent.contains("Subject: Your kyriakon.net data export is ready"),
        "{sent}"
    );
}

/// A recorded bundle the member has emptied is not reused. The notice must not
/// claim a directory that is gone or blank, so the retry writes a fresh bundle
/// and points the request line and the notice at it.
#[test]
fn a_retry_materialises_when_the_recorded_bundle_was_emptied() {
    let fix = Fix::new("data-export-bundle-emptied");
    fix.member_tree("secretary");
    approved_paid(&fix, "secretary", "cash");
    fix.mail_key("secretary", EXPORT_TEST_KEY);

    fix.file_page_action("export", "secretary", json!({}));
    fix.enqueuer_fails();
    let out = fix.drain();
    assert!(out.status.success(), "{}", body(&out));
    let first = bundle(&fix, "secretary");
    assert!(first.join("MANIFEST.txt").is_file());

    // The member owns the stamp directory after handoff, so they can remove
    // everything in it. The directory itself stays, because `export/` is root's.
    std::fs::remove_dir_all(&first).unwrap();
    std::fs::create_dir(&first).unwrap();
    std::thread::sleep(std::time::Duration::from_secs(1));

    fix.enqueuer_works();
    fix.age_failures();
    let out = fix.drain();
    assert!(out.status.success(), "{}", body(&out));
    let after = bundle(&fix, "secretary");
    assert_ne!(after, first, "the emptied bundle was reused");
    assert!(
        after.join("MANIFEST.txt").is_file(),
        "the fresh bundle is complete: {after:?}"
    );
    let name = after.file_name().unwrap().to_string_lossy().into_owned();
    let record = fix.read("accounts/secretary/requests.jsonl");
    let line: Value = serde_json::from_str(record.lines().last().unwrap()).unwrap();
    assert_eq!(line["bundle"], json!(format!("export/{name}/")), "{line}");
    assert!(line["done"].is_string(), "{line}");
    let sent = fix.sent();
    assert!(
        sent.contains(&format!("export/{name}/")),
        "the notice names the fresh bundle: {sent}"
    );
}

/// A planted `export` symlink is refused before anything is written through
/// it, and no ready notice claims a bundle exists.
#[test]
fn a_planted_export_symlink_is_refused() {
    let fix = Fix::new("data-export-symlink");
    fix.member_tree("secretary");
    approved_paid(&fix, "secretary", "cash");
    let chroot = fix.dir.join("home/www/secretary.kyriakon.net");
    let target = fix.dir.join("planted-target");
    std::fs::create_dir_all(&target).unwrap();
    std::os::unix::fs::symlink(&target, chroot.join("export")).unwrap();

    let out = fix.ctl(&["export", "secretary"]);
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("symlink"), "{err}");
    assert!(err.contains("refusing"), "{err}");
    assert_eq!(
        std::fs::read_dir(&target).unwrap().count(),
        0,
        "nothing was written through the symlink"
    );
    assert!(!fix
        .read("accounts/secretary/notices.jsonl")
        .contains("export.ready"));
}

/// A member who cannot log in but still holds their key gets the written part
/// as one attachment, encrypted to that public key.
#[test]
fn the_written_part_is_mailed_encrypted_to_the_members_key() {
    let fix = Fix::new("data-export-mail");
    fix.member_tree("secretary");
    approved_paid(&fix, "secretary", "cash");
    fix.mail_key("secretary", EXPORT_TEST_KEY);

    let out = fix.ctl(&["export", "secretary", "--by-mail"]);
    assert!(out.status.success(), "{}", body(&out));

    let sent = fix.sent();
    assert!(
        sent.contains("Content-Disposition: attachment; filename=\"export-"),
        "{sent}"
    );
    assert!(sent.contains("-----BEGIN PGP MESSAGE-----"), "{sent}");
    // The account document left only inside the ciphertext: the plain body is
    // the written answer, which names no record field.
    assert!(!sent.contains("\"username\": \"secretary\""), "{sent}");
    assert!(fix
        .read("accounts/secretary/notices.jsonl")
        .contains("\"type\":\"export.ready\""));
}

/// A member with neither the key nor the password is told what is reachable
/// rather than promised the whole; nothing is sent.
#[test]
fn a_member_with_no_key_is_told_what_is_still_reachable() {
    let fix = Fix::new("data-export-nokey");
    fix.member_tree("secretary");
    approved_paid(&fix, "secretary", "cash");
    std::fs::remove_file(fix.dir.join("keyring/secretary.asc")).unwrap();

    let out = fix.ctl(&["export", "secretary", "--by-mail"]);
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("no public key"), "{err}");
    assert!(err.contains("still reachable"), "{err}");
    assert!(err.contains("password path"), "{err}");
    assert!(err.contains("promising the whole"), "{err}");
}

/// A mail-only member has no sftp chroot and no upload key, so the page's export
/// cannot be written into a tree. It is mailed encrypted to their key instead,
/// and the intent and its request line settle rather than failing the pass.
#[test]
fn a_mail_only_members_page_export_is_mailed_and_settles() {
    let fix = Fix::new("data-export-mail-only");
    let record = fix.filed_with("secretary", "cash", &[("rail", "cash")], None, None);
    fix.file_application(&record);
    assert!(fix.drain().status.success());
    fix.decide("approve", "secretary");
    assert!(fix.drain().status.success());
    fix.mail_key("secretary", EXPORT_TEST_KEY);

    fix.file_page_action("export", "secretary", json!({}));
    let out = fix.drain();
    assert!(out.status.success(), "{}", body(&out));
    assert!(fix.intents().is_empty(), "{:?}", fix.intents());
    assert!(
        !fix.journal().contains("\"failed\""),
        "the pass backed off: {}",
        fix.journal()
    );

    let sent = fix.sent();
    assert!(sent.contains("To: secretary@kyriakon.net"), "{sent}");
    assert!(
        sent.contains("Content-Disposition: attachment; filename=\"export-"),
        "{sent}"
    );
    assert!(sent.contains("-----BEGIN PGP MESSAGE-----"), "{sent}");
    assert!(
        !fix.dir.join("home/www/secretary.kyriakon.net").exists(),
        "a mail-only member has no tree"
    );

    let requests = fix.read("accounts/secretary/requests.jsonl");
    let line: Value = serde_json::from_str(requests.lines().next().unwrap()).unwrap();
    assert!(line["done"].is_string(), "{line}");
    assert!(
        line["bundle"]
            .as_str()
            .is_some_and(|b| b.contains("mailed encrypted")),
        "{line}"
    );
}

/// A group mailbox that is not the site owner has no tree and no upload key of
/// its own, so its export is mailed to its address on the group's domain.
#[test]
fn a_group_mailbox_export_is_mailed_to_the_groups_domain() {
    let fix = Fix::new("data-export-group-mailbox");
    fix.file_group(
        "parish.example",
        "parish-secretary",
        &[("secretary", "parish-secretary")],
        &["parish-secretary", "parish-hall"],
        None,
    );
    let out = fix.drain();
    assert!(out.status.success(), "{}", body(&out));
    assert_eq!(fix.account("parish-hall")["group"], "parish.example");
    fix.mail_key("parish-hall", EXPORT_TEST_KEY);

    fix.file_page_action("export", "parish-hall", json!({}));
    let out = fix.drain();
    assert!(out.status.success(), "{}", body(&out));
    assert!(fix.intents().is_empty(), "{:?}", fix.intents());
    assert!(
        !fix.journal().contains("\"failed\""),
        "the pass backed off: {}",
        fix.journal()
    );

    let sent = fix.sent();
    assert!(sent.contains("To: parish-hall@parish.example"), "{sent}");
    assert!(!sent.contains("To: parish-hall@kyriakon.net"), "{sent}");
    assert!(sent.contains("-----BEGIN PGP MESSAGE-----"), "{sent}");
}

/// Both delivery paths address a group mailbox with no valid outside address at
/// its mailbox on the group's own domain, never the platform's naive
/// `<username>@kyriakon.net`.
#[test]
fn both_export_paths_address_a_group_mailbox_on_its_domain() {
    let fix = Fix::new("data-export-group-address");
    fix.file_group(
        "parish.example",
        "parish-secretary",
        &[("secretary", "parish-secretary")],
        &["parish-secretary"],
        None,
    );
    assert!(fix.drain().status.success());
    fix.amend_account("parish-secretary", |account| {
        account["outside_address"] = json!("warden at example.invalid");
    });
    fix.member_tree("parish-secretary");
    fix.mail_key("parish-secretary", EXPORT_TEST_KEY);

    let cfg = DrainConfig::load(Path::new(&fix.config())).unwrap();
    let store = Store::new_for_test(&cfg.store_root);
    runtime()
        .block_on(export::deliver(&cfg, &store, "parish-secretary"))
        .unwrap();

    fix.amend_account("parish-secretary", |account| {
        account["outside_address"] = Value::Null;
    });
    runtime()
        .block_on(export::deliver_by_mail(&cfg, &store, "parish-secretary"))
        .unwrap();

    let sent = fix.sent();
    // The first notice already addressed the group domain, so assert on the
    // mailed bundle's own message rather than the concatenated file.
    let mailed = sent
        .split("From: ")
        .find(|message| message.contains("Content-Disposition: attachment"))
        .unwrap_or_else(|| panic!("the mailed path sent no attachment: {sent}"));
    assert!(
        mailed.contains("To: parish-secretary@parish.example"),
        "{mailed}"
    );
    assert!(!sent.contains("parish-secretary@kyriakon.net"), "{sent}");
}

/// A page export for a member with no published mail key cannot be written to a
/// tree or mailed, and no retry can publish a key: the pass closes the request
/// with the text that says what is still reachable, so the docket settles
/// instead of retrying forever.
#[test]
fn a_page_export_with_no_mail_key_closes_with_what_is_reachable() {
    let fix = Fix::new("data-export-nokey-page");
    let record = fix.filed_with("secretary", "cash", &[("rail", "cash")], None, None);
    fix.file_application(&record);
    assert!(fix.drain().status.success());
    fix.decide("approve", "secretary");
    assert!(fix.drain().status.success());
    std::fs::remove_file(fix.dir.join("keyring/secretary.asc")).unwrap();

    fix.file_page_action("export", "secretary", json!({}));
    let out = fix.drain();
    assert!(out.status.success(), "{}", body(&out));
    assert!(fix.intents().is_empty(), "{:?}", fix.intents());
    assert!(
        !fix.journal().contains("\"failed\""),
        "the pass backed off: {}",
        fix.journal()
    );
    assert!(
        !fix.sent().contains("Content-Disposition: attachment"),
        "nothing can be encrypted without a key: {}",
        fix.sent()
    );

    let requests = fix.read("accounts/secretary/requests.jsonl");
    let line: Value = serde_json::from_str(requests.lines().next().unwrap()).unwrap();
    assert!(
        line["done"]
            .as_str()
            .is_some_and(|done| done.contains("still reachable")),
        "{line}"
    );
    let out = fix.ctl(&["request", "list"]);
    assert!(out.status.success(), "{}", body(&out));
    assert!(body(&out).contains("no open requests"), "{}", body(&out));
}

/// A lapsed or suspended member still has an upload key and a tree, but sftp is
/// refused because the account left the `members` group. The page's export must
/// use the mailed channel rather than close the request as delivered to a
/// directory the member cannot open, and it must not write a bundle into that
/// chroot.
#[test]
fn a_lapsed_or_suspended_members_page_export_is_mailed() {
    for (state, reason, name) in [
        ("lapsed", None, "data-export-lapsed"),
        (
            "suspended",
            Some("the acceptable use policy"),
            "data-export-suspended",
        ),
    ] {
        let fix = Fix::new(name);
        fix.member_tree("secretary");
        approved_paid(&fix, "secretary", "cash");
        fix.mail_key("secretary", EXPORT_TEST_KEY);
        fix.amend_account("secretary", |account| {
            account["state"] = json!(state);
            if let Some(reason) = reason {
                account["suspension_reason"] = json!(reason);
            }
        });
        assert!(
            !fix.account("secretary")["upload_keys"]
                .as_array()
                .unwrap_or(&Vec::new())
                .is_empty(),
            "the fixture must keep an upload key: {}",
            fix.account("secretary")
        );

        fix.file_page_action("export", "secretary", json!({}));
        let out = fix.drain();
        assert!(out.status.success(), "{}", body(&out));
        assert!(
            !export_root(&fix, "secretary").exists(),
            "{state} wrote a bundle into a chroot the member cannot open"
        );
        let requests = fix.read("accounts/secretary/requests.jsonl");
        let line: Value = serde_json::from_str(requests.lines().next().unwrap()).unwrap();
        assert!(
            line["done"]
                .as_str()
                .is_some_and(|done| done.contains("mailed encrypted")),
            "{state}: {line}"
        );
        assert!(
            fix.sent()
                .contains("Content-Disposition: attachment; filename=\"export-"),
            "{state}: {}",
            fix.sent()
        );
    }
}

/// A closure that began from a lapse keeps no sftp for its window: the member
/// could not open the chroot before it closed and cannot now, so the page's
/// export is mailed rather than written into that tree.
#[test]
fn a_closing_lapsed_members_page_export_is_mailed() {
    let fix = Fix::new("data-export-closing-lapsed");
    fix.member_tree("secretary");
    approved_paid(&fix, "secretary", "cash");
    fix.mail_key("secretary", EXPORT_TEST_KEY);
    fix.amend_account("secretary", |account| {
        account["state"] = json!("closing");
        account["closing_until"] = json!(kyriakon_control_core::util::date_after_days(7));
        account["closing_prior_state"] = json!("lapsed");
    });
    assert!(
        !fix.account("secretary")["upload_keys"]
            .as_array()
            .unwrap_or(&Vec::new())
            .is_empty(),
        "the fixture must keep an upload key: {}",
        fix.account("secretary")
    );

    fix.file_page_action("export", "secretary", json!({}));
    let out = fix.drain();
    assert!(out.status.success(), "{}", body(&out));
    assert!(
        !export_root(&fix, "secretary").exists(),
        "a closing lapsed account wrote a bundle into a chroot it cannot open"
    );
    let requests = fix.read("accounts/secretary/requests.jsonl");
    let line: Value = serde_json::from_str(requests.lines().next().unwrap()).unwrap();
    assert!(
        line["done"]
            .as_str()
            .is_some_and(|done| done.contains("mailed encrypted")),
        "{line}"
    );
    assert!(
        fix.sent()
            .contains("Content-Disposition: attachment; filename=\"export-"),
        "{}",
        fix.sent()
    );
}

/// A closing account still has sftp for its seven-day window, so it keeps the
/// directory path rather than being mailed a copy.
#[test]
fn a_closing_members_page_export_still_lands_in_the_tree() {
    let fix = Fix::new("data-export-closing");
    fix.member_tree("secretary");
    approved_paid(&fix, "secretary", "cash");
    fix.amend_account("secretary", |account| {
        account["state"] = json!("closing");
        account["closing_until"] = json!(kyriakon_control_core::util::date_after_days(7));
        account["closing_prior_state"] = json!("active");
    });

    fix.file_page_action("export", "secretary", json!({}));
    let out = fix.drain();
    assert!(out.status.success(), "{}", body(&out));
    assert!(
        export_root(&fix, "secretary").exists(),
        "a closing account lost its sftp export path"
    );
    let requests = fix.read("accounts/secretary/requests.jsonl");
    let line: Value = serde_json::from_str(requests.lines().next().unwrap()).unwrap();
    assert!(
        line["done"]
            .as_str()
            .is_some_and(|done| done.contains("export directory")),
        "{line}"
    );
}
