//! The console parsing and formatting tests.

use super::*;
use crate::payments::ledger::{csv_cell, export_section, payment_columns, tax_year, Section};
use crate::requests::signed_from;
use kyriakon_control_core::mail::pgp;
use kyriakon_control_core::payments::ledger::RefundTail;

fn args(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| s.to_string()).collect()
}

#[test]
fn flags_read_pairs_and_refuse_a_bad_shape() {
    let map = flags(
        &args(&["--username", "alice", "--kind", "access"]),
        &["username", "kind"],
    )
    .unwrap();
    assert_eq!(map["username"], "alice");
    assert_eq!(map["kind"], "access");

    assert!(matches!(
        flags(&args(&["--nope", "x"]), &["username"]).unwrap_err(),
        Error::UnknownFlag { flag } if flag == "--nope"
    ));
    assert!(matches!(
        flags(
            &args(&["--username", "a", "--username", "b"]),
            &["username"]
        )
        .unwrap_err(),
        Error::Duplicate { flag } if flag == "--username"
    ));
    assert!(matches!(
        flags(&args(&["--username"]), &["username"]).unwrap_err(),
        Error::NeedsValue { flag } if flag == "--username"
    ));
    assert!(matches!(
        flags(&args(&["alice"]), &["username"]).unwrap_err(),
        Error::UnexpectedArgument { argument } if argument == "alice"
    ));
}

/// A removal closes the mailbox, never one address. A command that names both
/// is refused, even confirmed, rather than closing the mailbox while the
/// `--address` it was given is silently discarded.
#[test]
fn a_removal_refuses_an_address_and_requires_confirmation() {
    let both = args(&[
        "--domain",
        "parish.example",
        "--action",
        "remove",
        "--address",
        "oldalias",
        "--mailbox",
        "alice",
        "--confirm-remove",
    ]);
    let err = crate::address::address_args(&both).unwrap_err();
    assert!(
        matches!(&err, Error::AddressOnRemoval { address, mailbox, domain }
            if address == "oldalias" && mailbox == "alice" && domain == "parish.example"),
        "{err}"
    );

    let unconfirmed = args(&[
        "--domain",
        "parish.example",
        "--action",
        "remove",
        "--mailbox",
        "alice",
    ]);
    let err = crate::address::address_args(&unconfirmed).unwrap_err();
    assert!(
        matches!(&err, Error::ConfirmRequired { mailbox, domain }
            if mailbox == "alice" && domain == "parish.example"),
        "{err}"
    );

    let confirmed = args(&[
        "--domain",
        "parish.example",
        "--action",
        "remove",
        "--mailbox",
        "alice",
        "--confirm-remove",
    ]);
    let parsed = crate::address::address_args(&confirmed).unwrap();
    assert_eq!(parsed.mailbox, "alice");
    assert_eq!(parsed.address, "");

    // The confirmation switch names the destructive action, so it is refused
    // on a change that only adds an alias.
    let wrong_action = args(&[
        "--domain",
        "parish.example",
        "--action",
        "add-alias",
        "--address",
        "office",
        "--mailbox",
        "alice",
        "--confirm-remove",
    ]);
    let err = crate::address::address_args(&wrong_action).unwrap_err();
    assert!(matches!(&err, Error::ConfirmOnlyForRemove), "{err}");
}

#[test]
fn one_username_takes_exactly_one_valid_name() {
    let show = args(&["show", "alice"]);
    assert_eq!(one_username(&show).unwrap(), "alice");
    assert!(one_username(&args(&["show"])).is_err());
    assert!(one_username(&args(&["show", "alice", "extra"])).is_err());
    assert!(matches!(
        one_username(&args(&["show", "Alice"])).unwrap_err(),
        Error::InvalidUsername { username, source }
            if username == "Alice"
                && matches!(source, kyriakon_control_core::flow::Reason::UsernameFirst)
    ));
}

#[test]
fn a_decision_takes_a_username_and_a_token() {
    let token = "0123456789abcdefghjkmnpqrs";
    let argv = args(&["approve", "alice", token]);
    let (username, parsed) = application_args(&argv).unwrap();
    assert_eq!((username, parsed), ("alice", token));
    // The token is not optional: the console will not guess which application
    // the operator read.
    assert!(application_args(&args(&["approve", "alice"])).is_err());
    assert!(application_args(&args(&["approve"])).is_err());
    assert!(application_args(&args(&["approve", "alice", token, "extra"])).is_err());
    assert!(matches!(
        application_args(&args(&["approve", "Alice", token])).unwrap_err(),
        Error::InvalidUsername { username, source }
            if username == "Alice"
                && matches!(source, kyriakon_control_core::flow::Reason::UsernameFirst)
    ));
}

#[test]
fn a_tax_year_is_six_april_to_five_april_in_either_spelling() {
    let (start, end) = tax_year("2026-27").unwrap();
    assert_eq!(start.to_string(), "2026-04-06");
    assert_eq!(end.to_string(), "2027-04-05");
    assert_eq!(tax_year("2026-2027").unwrap(), (start, end));

    // The two spellings agree across the century's end, where the
    // two-digit form wraps and the four-digit one does not.
    let (start, end) = tax_year("2099-00").unwrap();
    assert_eq!(start.to_string(), "2099-04-06");
    assert_eq!(end.to_string(), "2100-04-05");
    assert_eq!(tax_year("2099-2100").unwrap(), (start, end));

    for bad in [
        "2026-28",
        "2026-2026",
        "2026-26",
        "2026-2",
        "2026",
        "26-27",
        "2026-27-1",
        "abcd-ef",
    ] {
        assert!(tax_year(bad).is_err(), "{bad:?} was accepted");
    }
}

fn export_refund(received_on: &str, settled_on: Option<&str>) -> LedgerLine {
    let mut line = LedgerLine::empty("KYR-AAAA-BBBB-CCCC", "refund", "cash");
    line.received_on = Some(received_on.to_string());
    line.amount_gbp = Some("-20.00".to_string());
    line.applied_gbp = Some("-20.00".to_string());
    line.refund = Some(RefundTail {
        refund_of: Some(3),
        settled_on: settled_on.map(str::to_string),
        refund_basis: Some("recorded_xmr".to_string()),
        rate_refund: Some("410.00".to_string()),
    });
    line
}

#[test]
fn a_refund_is_taxed_in_the_year_it_was_paid_not_the_year_it_was_filed() {
    let refund = export_refund("2026-04-01", Some("2026-04-08"));
    let (start, end) = tax_year("2025-26").unwrap();
    assert_eq!(
        export_section(&refund, start, end),
        Section::Elsewhere,
        "a refund paid after 5 April is not a deduction in the closing year"
    );
    let (start, end) = tax_year("2026-27").unwrap();
    assert_eq!(export_section(&refund, start, end), Section::Takings);
}

#[test]
fn an_unsettled_refund_is_listed_apart_and_never_counts_as_takings() {
    let unsettled = export_refund("2026-04-01", None);
    for year in ["2025-26", "2026-27"] {
        let (start, end) = tax_year(year).unwrap();
        assert_ne!(
            export_section(&unsettled, start, end),
            Section::Takings,
            "{year} took an unpaid refund as a negative row"
        );
    }
    let (start, end) = tax_year("2025-26").unwrap();
    assert_eq!(
        export_section(&unsettled, start, end),
        Section::UnsettledRefund
    );
}

#[test]
fn the_export_carries_the_refund_basis_and_both_rates() {
    let columns = payment_columns();
    let names: Vec<&str> = columns.iter().map(|(name, _)| *name).collect();
    for name in [
        "refund_basis",
        "rate_refund",
        "rate_received",
        "rate_received_source",
        "rate_received_at",
    ] {
        assert!(names.contains(&name), "{name} is not an export column");
    }
    let value = |name: &str, line: &LedgerLine| {
        (columns
            .iter()
            .find(|(column, _)| *column == name)
            .unwrap()
            .1)(line)
    };
    let refund = export_refund("2026-04-01", Some("2026-04-08"));
    assert_eq!(value("refund_basis", &refund), "recorded_xmr");
    assert_eq!(value("rate_refund", &refund), "410.00");

    let mut payment = LedgerLine::empty("KYR-AAAA-BBBB-CCCC", "payment", "monero");
    payment.rate_received = Some("409.44".to_string());
    payment.rate_received_source = Some("coingecko".to_string());
    payment.rate_received_at = Some("2026-10-01T09:00:00Z".to_string());
    assert_eq!(value("rate_received", &payment), "409.44");
    assert_eq!(value("rate_received_source", &payment), "coingecko");
    assert_eq!(value("rate_received_at", &payment), "2026-10-01T09:00:00Z");
}

#[test]
fn a_csv_cell_is_quoted_only_when_it_has_to_be() {
    assert_eq!(csv_cell("cash"), "cash");
    assert_eq!(csv_cell("20.00"), "20.00");
    assert_eq!(csv_cell("a,b"), "\"a,b\"");
    assert_eq!(csv_cell("a\"b"), "\"a\"\"b\"");
    assert_eq!(csv_cell("a\nb"), "\"a\nb\"");
    assert_eq!(csv_cell("a\rb"), "\"a\rb\"");
    assert_eq!(csv_cell(""), "");
}

#[test]
fn an_outer_from_that_differs_from_the_armour_is_refused() {
    let err = signed_from(
        Some("attacker@evil.example".to_string()),
        Some("alice@kyriakon.net".to_string()),
    )
    .unwrap_err();
    assert!(
        matches!(&err, Error::FromMismatch { outer, armour }
            if outer == "attacker@evil.example" && armour == "alice@kyriakon.net"),
        "{err}"
    );
    // The verified plaintext's From is the one used when there is no outer one.
    assert_eq!(
        signed_from(None, Some("alice@kyriakon.net".to_string())).unwrap(),
        "alice@kyriakon.net"
    );
}

/// The `From:` of a delivered message is its sender's to write. It is kept as
/// sent, so the comparison with the account's address reads the real value, and
/// the escape is dropped when the refusal is printed.
#[test]
fn an_escape_in_a_from_header_never_reaches_the_terminal() {
    let hostile = "\x1b[2J\x1b]0;pwned\x07 attacker@evil.example";
    assert!(pgp::header_from(b"From: \x1b[2Jattacker@evil.example\n\n")
        .unwrap()
        .unwrap()
        .contains('\x1b'));
    let message = format!("From: {hostile}\r\nSubject: hi\r\n\r\nPlease.\r\n");
    let outer = pgp::outer_headers(message.as_bytes()).unwrap();
    let err = signed_from(
        pgp::header_from(outer).unwrap(),
        Some("alice@kyriakon.net".to_string()),
    )
    .unwrap_err();
    let printed = util::report_lines(&err, "verifying a request").join("\n");
    assert!(!printed.chars().any(char::is_control), "{printed:?}");
    assert!(printed.contains("attacker@evil.example"), "{printed:?}");
}

/// The settlement form names every flag the parser requires. `--settled`
/// without `--seq` is refused as `SettlementSeqMissing`, so the usage and that
/// refusal must both show the sequence.
#[test]
fn the_refund_settlement_usage_names_the_required_seq() {
    let text = usage();
    assert!(
        text.contains("--settled <YYYY-MM-DD> --seq <ledger seq>"),
        "the settlement form omits the seq the parser requires:\n{text}"
    );
    assert!(Error::SettlementSeqMissing
        .to_string()
        .contains("--seq <ledger seq>"));
}

/// `delete` accepts a journal line only when the id is `delete-<name>-` plus an
/// RFC 3339 time, the shape the transition writes. A hyphenated account's line
/// (`delete-bo-x-…`) must not make `delete bo` claim an erasure that never ran.
#[test]
fn a_deletion_line_owns_only_its_own_account() {
    assert!(account::owns_delete("delete-bo-2024-01-01T00:00:00Z", "bo"));
    assert!(!account::owns_delete(
        "delete-bo-x-2024-01-01T00:00:00Z",
        "bo"
    ));
    assert!(account::owns_delete(
        "delete-bo-x-2024-01-01T00:00:00Z",
        "bo-x"
    ));
    assert!(!account::owns_delete("delete-bo-", "bo"));
    assert!(!account::owns_delete("delete-bo-not-a-time", "bo"));
    assert!(!account::owns_delete("account:bo", "bo"));
}
