//! Tests for the status module.

use super::super::UNKNOWN_TOKEN;
use super::status_page;
use crate::responder::test_support::*;
use kyriakon_control_core::account::LAPSE_NOTE;
use kyriakon_control_core::store::Record;

/// A closed window is the same fact on both front ends: the handler reads the
/// record's payment block and the web page and the capsule say the closure, the
/// lapse's own words, and no amount. The token is a code and never a link.
#[tokio::test]
async fn a_lapsed_application_says_the_window_closed_on_both_front_ends() {
    let (app, dir) = handler("status-lapsed").await;
    let mut record = decided("approved: an account was made", None, None);
    record.rail = "cash".into();
    record.no_charge = false;
    record.payment = Some(
        serde_json::from_value(serde_json::json!({
            "token_ref": "KYR-4F2M-9QH7-XT3B",
            "window": {"opened_at": "2026-10-02T09:00:00Z",
                       "closes_at": "2026-10-16T09:00:00Z",
                       "state": "closed", "extensions": 0}
        }))
        .expect("a payment block the record could hold"),
    );
    stage_application(&dir, &record);

    let (code, html) = ask(&app, &httpd_get(&format!("status/{TOKEN}"), "")).await;
    assert_eq!(code, 200);
    let (_, gemtext) = ask(&app, &gmid_get(&format!("status/{TOKEN}"), "")).await;
    for body in [&html, &gemtext] {
        assert!(
            body.contains("Lapsed: the payment window closed on 2026-10-16"),
            "{body}"
        );
        assert!(body.contains(LAPSE_NOTE), "{body}");
        assert!(
            !body.contains("Amount: GBP"),
            "a closed window quotes no amount: {body}"
        );
    }
    // The token is a code and every link is somewhere else: no `href` in the
    // page names it, so a pay link carrying it in its query fails here.
    assert!(
        html.contains("<code>KYR-4F2M-9QH7-XT3B</code>"),
        "the token is shown as a code: {html}"
    );
    for attribute in html.split("href=\"").skip(1) {
        let target = attribute.split('"').next().unwrap_or("");
        assert!(
            !target.contains("KYR-4F2M-9QH7-XT3B"),
            "the payment token is never a link: {html}"
        );
    }
}

#[tokio::test]
async fn the_status_page_answers_for_seven_days_after_a_decision() {
    let (app, dir) = handler("status-window").await;
    stage_application(&dir, &decided("received", None, None));
    let (code, page) = ask(&app, &httpd_get(&format!("/status/{TOKEN}"), "")).await;
    assert_eq!(code, 200);
    assert!(page.contains("Cache-Control: no-store\r\n"), "{page}");
    assert!(page.contains("Referrer-Policy: no-referrer\r\n"), "{page}");
    assert!(page.contains("Stage</td><td>received"), "{page}");

    let (code, _) = ask(&app, &httpd_get("/status/not-a-token", "")).await;
    assert_eq!(
        code, 200,
        "a token that is not one reads as unknown, not as an error"
    );
}

#[test]
fn a_decided_application_answers_for_seven_days_and_then_reads_as_unknown() {
    let now = at("2026-10-05T09:00:00Z");
    // Filed and not yet decided: the link answers.
    let filed = status_page(Some(decided("received", None, None)), None, now);
    assert_eq!(filed.notice, "");
    assert_eq!(filed.stage, "received");

    // Decided inside the window: answers, with the drain's own word for the
    // stage, and the link it wrote.
    let inside = status_page(
        Some(decided(
            "decided: an account without charge",
            Some("2026-10-01T09:00:00Z"),
            Some("https://signup.kyriakon.net/password/abcdefghjkmnpqrstvwxyz"),
        )),
        None,
        now,
    );
    assert_eq!(inside.notice, "");
    assert_eq!(inside.stage, "decided: an account without charge");
    assert_eq!(
        inside.password_link.as_deref(),
        Some("https://signup.kyriakon.net/password/abcdefghjkmnpqrstvwxyz")
    );

    // A record without a password link renders none.
    let without = status_page(Some(decided("received", None, None)), None, now);
    assert_eq!(without.password_link, None);

    // Past the window the record's page is the unknown-token page, byte for byte,
    // so a live token cannot be told from a dead one.
    let password_link = Some("https://signup.kyriakon.net/password/abcdefghjkmnpqrstvwxyz");
    let expired = status_page(
        Some(decided(
            "decided: an account on the paid tier",
            Some("2026-10-01T09:00:00Z"),
            password_link,
        )),
        None,
        at("2026-10-08T09:00:01Z"),
    );
    let unknown = status_page(None, None, now);
    assert_eq!(expired.notice, UNKNOWN_TOKEN);
    assert_eq!(expired.stage, "");
    assert_eq!(expired.filed_at, "");
    assert_eq!(
        expired.password_link, None,
        "an expired link renders no password link either"
    );
    assert_eq!(
        (expired.notice, expired.stage, expired.filed_at),
        (unknown.notice, unknown.stage, unknown.filed_at)
    );
}

/// A held approval writes its own end for the status link, so the page still
/// answers when the hold ends and the password link appears. Without the field
/// the seven days from `decided_at` would have run out during the hold.
#[test]
fn a_held_application_keeps_its_status_link_past_the_decision_window() {
    let mut record = decided(
        "approved: the account is held until 2026-10-15",
        Some("2026-10-01T09:00:00Z"),
        None,
    );
    record.status_link_until = Some("2026-10-22T09:00:00Z".to_string());

    let during_hold = status_page(Some(record.clone()), None, at("2026-10-16T09:00:00Z"));
    assert_eq!(during_hold.notice, "", "the held page still answers");
    assert_eq!(
        during_hold.stage,
        "approved: the account is held until 2026-10-15"
    );

    let after = status_page(Some(record), None, at("2026-10-22T09:00:00Z"));
    assert_eq!(after.notice, UNKNOWN_TOKEN);
}

/// The status page shows the same keyed Payment Link the approval email carried,
/// on both front ends: a link a browser can follow and a gemtext link a client
/// can follow, not a bare URL in prose. The financial reference is not in it.
#[tokio::test]
async fn the_card_pages_carry_the_keyed_payment_link() {
    let (app, dir) = handler("card-link").await;
    let record: Record = serde_json::from_str(
        r#"{"username":"secretary","status_token":"abcdefghjkmnpqrstvwxyz0123",
            "filed_at":"2026-10-01T09:00:00Z","front_end":"web","stage":"decided",
            "answers":{},"mail_keys":[],"rail":"card","no_charge":false,
            "acceptances":[],"question_list":"2026-10-13 test",
            "payment":{"token_ref":"KYR-AAAA-BBBB-CCCC",
                       "token_issued_at":"2026-10-02T09:00:00Z","paid_until":null,
                       "window":{"opened_at":"2026-10-02T09:00:00Z",
                                 "closes_at":"2099-10-16T09:00:00Z",
                                 "state":"open","extensions":0}}}"#,
    )
    .unwrap();
    stage_application(&dir, &record);

    let (code, html) = ask(&app, &httpd_get(&format!("status/{TOKEN}"), "")).await;
    assert_eq!(code, 200);
    let (_, gemtext) = ask(&app, &gmid_get(&format!("status/{TOKEN}"), "")).await;
    let link = "https://buy.stripe.com/test_example?client_reference_id=abcdefghjkmnpqrstvwxyz0123";
    assert!(
        html.contains(&format!("<a href=\"{link}\">")),
        "the web page carries a usable card link: {html}"
    );
    assert!(
        gemtext.contains(&format!("=> {link} Pay by card")),
        "the capsule carries a usable card link: {gemtext}"
    );
    for body in [&html, &gemtext] {
        assert!(
            body.contains("The money must arrive before 2099-10-16"),
            "the page states the deadline: {body}"
        );
        assert!(
            !body.contains("subscription_data"),
            "only the supported Payment Link parameters are used: {body}"
        );
    }
    // The financial reference is shown as a code but never travels in a link.
    for attribute in html.split("href=\"").skip(1) {
        let target = attribute.split('"').next().unwrap_or("");
        assert!(
            !target.contains("KYR-"),
            "the payment token reached a link: {html}"
        );
    }
    for line in gemtext.lines().filter(|line| line.starts_with("=> ")) {
        assert!(
            !line.contains("KYR-"),
            "the payment token reached a link: {gemtext}"
        );
    }
}

/// A body's status page shows the group Payment Link, keyed to the group's
/// token. A record with a `domain` is a body's application, and a body's year is
/// its own price, so the account link would bill the wrong amount.
#[tokio::test]
async fn a_group_status_page_carries_the_group_payment_link() {
    let (app, dir) = handler("group-card-link").await;
    let record: Record = serde_json::from_str(
        r#"{"username":"warden","status_token":"abcdefghjkmnpqrstvwxyz0123",
            "filed_at":"2026-10-01T09:00:00Z","front_end":"web","stage":"decided",
            "domain":"parish.example",
            "answers":{},"mail_keys":[],"rail":"card","no_charge":false,
            "acceptances":[],"question_list":"2026-10-13 test",
            "payment":{"token_ref":"KYR-AAAA-BBBB-CCCC",
                       "token_issued_at":"2026-10-02T09:00:00Z","paid_until":null,
                       "window":{"opened_at":"2026-10-02T09:00:00Z",
                                 "closes_at":"2099-10-16T09:00:00Z",
                                 "state":"open","extensions":0}}}"#,
    )
    .unwrap();
    stage_application(&dir, &record);

    let (code, html) = ask(&app, &httpd_get(&format!("status/{TOKEN}"), "")).await;
    assert_eq!(code, 200);
    let (_, gemtext) = ask(&app, &gmid_get(&format!("status/{TOKEN}"), "")).await;
    for body in [&html, &gemtext] {
        assert!(
            body.contains(
                "https://buy.stripe.com/test_group_example?client_reference_id=abcdefghjkmnpqrstvwxyz0123"
            ),
            "the page carried the group link: {body}"
        );
        assert!(
            !body.contains("https://buy.stripe.com/test_example?client_reference_id="),
            "the page carried the account link: {body}"
        );
    }
}

/// A prepaid rail's instructions and the deadline belong on the status page
/// too: an approved applicant who owes money must learn where to send it.
#[tokio::test]
async fn a_cash_application_shows_the_instructions_and_deadline_on_both_front_ends() {
    let (app, dir) = handler("status-cash").await;
    let mut record = decided("approved: an account was made", None, None);
    record.rail = "cash".into();
    record.no_charge = false;
    record.payment = Some(
        serde_json::from_value(serde_json::json!({
            "token_ref": "KYR-4F2M-9QH7-XT3B",
            "window": {"opened_at": "2026-10-02T09:00:00Z",
                       "closes_at": "2099-10-16T09:00:00Z",
                       "state": "open", "extensions": 0}
        }))
        .expect("a payment block the record could hold"),
    );
    stage_application(&dir, &record);

    let (code, html) = ask(&app, &httpd_get(&format!("status/{TOKEN}"), "")).await;
    assert_eq!(code, 200);
    let (_, gemtext) = ask(&app, &gmid_get(&format!("status/{TOKEN}"), "")).await;
    for body in [&html, &gemtext] {
        assert!(body.contains("Post the money to:"), "{body}");
        assert!(body.contains("1 Example Street, Example"), "{body}");
        assert!(
            body.contains("Write the reference on the envelope"),
            "{body}"
        );
        assert!(
            body.contains("The money must arrive before 2099-10-16"),
            "the page states the deadline: {body}"
        );
    }
}
