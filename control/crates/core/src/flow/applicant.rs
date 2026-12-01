//! The applicant flow shared by the web form, the capsule and the terminal:
//! the page path, the answer rules, the cross-checks and the front-end label.
//!
//! The handler keeps the askama rendering and the route that starts the flow;
//! everything here is data and rules and depends on no front end.

use std::collections::{BTreeMap, HashSet};

use super::Error;
use crate::flow::questions::{self, Branch, Kind, Question, Rule};
use crate::flow::validate;
use crate::mail::keycheck::Inspected;
use crate::store::{draft, KeyRecord};

/// One page of the applicant's path. A mail key is one page per mailbox, with
/// the mailbox in the prompt: a body's key page would otherwise ask for every
/// key at once, and a status 10 answer cannot say which block is whose.
pub struct Page<'a> {
    pub q: &'a Question,
    /// Set on a key page, which is generated per mailbox rather than read from
    /// the question list.
    pub mailbox: Option<Mailbox>,
}

pub struct Mailbox {
    /// The account name the key is filed under, empty for a person.
    pub name: String,
    /// The address the page names.
    pub address: String,
}

/// The pages this applicant's path will ask, in file order: the branch the
/// `whose` answer selects, the blessing only once `orders` says monastic, and
/// one mail-key page per mailbox. The capsule and the terminal both walk it, so
/// the counter and the branches cannot disagree between the two.
pub fn flow_path<'a>(list: &'a [Question], answers: &BTreeMap<String, String>) -> Vec<Page<'a>> {
    let body = answers.get("whose").map(|v| v.trim()) == Some("body");
    let monastic = questions::is_monastic(answers.get("orders").map(String::as_str));
    let mut out = Vec::new();
    for q in questions::shown(list, !body) {
        if q.branch == Branch::Monastic && !monastic {
            continue;
        }
        if q.id == "mail_key" && !body {
            let name = answers.get("username").cloned().unwrap_or_default();
            let address = if name.is_empty() {
                "your address".to_string()
            } else {
                format!("{name}@kyriakon.net")
            };
            out.push(Page {
                q,
                mailbox: Some(Mailbox { name, address }),
            });
        } else if q.id == "body_mail_key" && body {
            let domain = answers.get("body_domain").cloned().unwrap_or_default();
            for name in questions::account_names(answers).unwrap_or_default() {
                let address = if domain.is_empty() {
                    name.clone()
                } else {
                    format!("{name}@{domain}")
                };
                out.push(Page {
                    q,
                    mailbox: Some(Mailbox { name, address }),
                });
            }
        } else {
            out.push(Page { q, mailbox: None });
        }
    }
    out
}

/// Whether one page has been answered: a key page by the key its mailbox has
/// filed, every other page by its id in the answers.
fn answered(page: &Page, record: &draft::Draft) -> bool {
    match &page.mailbox {
        Some(mailbox) => record.mail_keys.iter().any(|k| k.mailbox == mailbox.name),
        None => record.answers.contains_key(&page.q.id),
    }
}

/// The index of the next page to ask, from the answers. A stored cursor is an
/// index into the path, so a release that reorders the questions moves the page
/// under it and can re-ask an answered page or leave one unanswered behind the
/// cursor; the answers do not move. Every answered page is skipped.
pub fn next_page(path: &[Page], record: &draft::Draft) -> usize {
    let mut index = 0;
    while index < path.len() && answered(&path[index], record) {
        index += 1;
    }
    index
}

/// Why one page's answer cannot advance the flow, or `None`. The rules are the
/// web form's, `validate::reason` included, so the capsule refuses what the form
/// refuses; a key's per-mailbox checks and an address list's shape are added
/// here because `reason` proves one block and no list.
pub fn flow_problem(
    page: &Page,
    value: &str,
    reserved: &HashSet<String>,
    required: bool,
    answers: &BTreeMap<String, String>,
    inspected: Option<&[Inspected]>,
) -> Option<String> {
    let q = page.q;
    if page.mailbox.is_some() {
        if value.trim().is_empty() {
            return Some("a public key is needed".to_string());
        }
        // A key page must carry the inspection its caller took before the
        // draft lock. Running the helper here would run it under that lock.
        let Some(blocks) = inspected else {
            return Some("the key was not inspected".to_string());
        };
        if blocks.len() != 1 {
            return Some("one key for one mailbox".to_string());
        }
        return blocks[0].refusal();
    }
    // The key rules run before the generic shape rule so a body's list is
    // bounded before any per-key helper starts.
    if q.rule == Rule::MailKey && !value.trim().is_empty() {
        let Some(blocks) = inspected else {
            return Some("the key was not inspected".to_string());
        };
        return mail_key_errors_from(q, blocks, answers).into_iter().next();
    }
    if let Some(why) = validate::reason(q, value, reserved, required) {
        return Some(why.to_string());
    }
    if q.kind == Kind::Addresses {
        return validate::address_lines(value).map(|why| why.to_string());
    }
    None
}

/// The draft's answers with the key answer rebuilt from the keys the draft
/// holds, pasted and mailed alike. `build_record` pairs one block per mailbox in
/// account order, so a key the mail route filed and one pasted on the next page
/// cannot disagree about which mailbox they serve.
pub fn flow_answers(record: &draft::Draft, body: bool) -> BTreeMap<String, String> {
    let mut answers = record.answers.clone();
    let id = if body { "body_mail_key" } else { "mail_key" };
    let mut materials = Vec::new();
    for mailbox in &declared_mailboxes(record, body) {
        match record.mail_keys.iter().find(|k| k.mailbox == *mailbox) {
            Some(key) => materials.push(key.material.clone()),
            None => return answers,
        }
    }
    if !materials.is_empty() {
        answers.insert(id.to_string(), materials.join("\n\n"));
    }
    answers
}

/// The mailbox names the draft declares, in the order the answers name them.
/// Both stored forms of a key answer are built from this, so they cannot
/// disagree about which mailbox comes first.
fn declared_mailboxes(record: &draft::Draft, body: bool) -> Vec<String> {
    if body {
        questions::account_names(&record.answers).unwrap_or_default()
    } else {
        vec![record.answers.get("username").cloned().unwrap_or_default()]
    }
}

/// The draft's already-inspected key records in the declared mailbox order
/// `flow_answers` writes the answer in. A body can mail its keys in any order,
/// and the draft keeps them as they arrived; the filed record must name the
/// same sequence as the answer. No helper runs here.
pub fn flow_mail_keys(record: &draft::Draft, body: bool) -> Vec<KeyRecord> {
    let order = declared_mailboxes(record, body);
    let mut keys = record.mail_keys.clone();
    keys.sort_by_key(|key| {
        order
            .iter()
            .position(|mailbox| mailbox == &key.mailbox)
            .unwrap_or(usize::MAX)
    });
    keys
}

/// What a submission is read against.
pub struct Reading {
    /// Whether it is read as a body's, which decides which questions exist.
    pub body: bool,
    /// Whether the applicant has already been shown that branch's questions. False
    /// when the answer names a branch the page did not carry, which is a question
    /// the page had not opened and therefore answers it never showed.
    pub shown: bool,
}

/// The branch a submission is read against, and whether its own answers are the
/// page it was shown. The branch question's answer settles this, from the same
/// field whichever front-end filed the submission: the web form posts its select,
/// and the terminal and the capsule post the same answer.
pub fn reading(form: &BTreeMap<String, String>) -> Reading {
    let body = form.get("whose").map(|v| v.trim()) == Some("body");
    let shown = match form.get("branch") {
        // The web form posts the branch its page was rendered for. An answer
        // naming the other one means the applicant changed the select without
        // opening the block it asks for, so the page they were shown is not the
        // page their answer asks for.
        Some(page) => (page == "body") == body,
        // No page: a front-end that renders its own has already shown whatever its
        // answer asks for, so its answer is the page.
        None => true,
    };
    Reading { body, shown }
}

/// The front end that filed a submission: `web`, `tui` or `capsule`, and the web
/// form when the field is not sent at all, since the browser form does not carry
/// one. It is a label and nothing more, so nothing reads it but the reviewer and
/// the intent: that is also why an unknown value is refused rather than recorded,
/// because a value no reader recognises is a value that cannot be read at all.
pub fn label(form: &BTreeMap<String, String>) -> Result<&'static str, Error> {
    match form.get("front_end").map(String::as_str) {
        None | Some("web") => Ok("web"),
        Some("tui") => Ok("tui"),
        Some("capsule") => Ok("capsule"),
        Some(other) => Err(Error::UnknownFrontEnd {
            value: other.to_string(),
        }),
    }
}

/// The body's addresses against its account names: one name per owning row, at
/// most ten address lines, and each address line `localpart: own` or
/// `localpart: alias localpart`, which is the form the spec's community-block
/// table gives. An alias shares the mailbox its target names, so it asks for no
/// name and no key of its own; it still counts against the address cap.
pub fn body_cross_checks(form: &BTreeMap<String, String>, errors: &mut Vec<String>) {
    let addresses = form.get("body_addresses").map(String::as_str).unwrap_or("");
    let mailboxes = validate::address_rows(addresses)
        .iter()
        .filter(|row| row.alias.is_none())
        .count();
    match questions::account_names(form) {
        Ok(names) => {
            if mailboxes != names.len() {
                errors.push(format!(
                    "The addresses, one per line: {mailboxes} mailboxes and {} account names; there is one account name per mailbox",
                    names.len()
                ));
            }
        }
        Err(why) => errors.push(format!("The account names, one per line: {why}")),
    }
    if let Some(why) = validate::address_lines(addresses) {
        errors.push(format!("The addresses, one per line: {why}"));
    }
}

/// The refusals for one key answer already split and inspected. A person's key
/// is one block; a body's is one block per mailbox, paired with the account
/// names in the order given. No helper runs here.
pub fn mail_key_errors_from(
    q: &Question,
    blocks: &[Inspected],
    form: &BTreeMap<String, String>,
) -> Vec<String> {
    if blocks.is_empty() {
        return vec!["a public key is needed".to_string()];
    }
    if q.id == "body_mail_key" {
        let mailboxes = match questions::account_names(form) {
            Ok(names) => names.len(),
            Err(why) => return vec![why.to_string()],
        };
        if blocks.len() != mailboxes {
            return vec![format!(
                "one key per mailbox: {mailboxes} mailboxes and {} keys",
                blocks.len()
            )];
        }
        blocks.iter().filter_map(Inspected::refusal).collect()
    } else if blocks.len() > 1 {
        vec!["one key for one address".to_string()]
    } else {
        blocks[0].refusal().into_iter().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flow::questions::{Branch, Kind, Question, Rule};
    use crate::mail::keycheck;
    use crate::mail::keycheck::fixtures::{AEAD, CLEAN, EXPIRED_SUBKEY};

    fn mail_key_question() -> Question {
        Question {
            id: "mail_key".into(),
            prompt: "Your public key".into(),
            kind: Kind::Key,
            branch: Branch::Person,
            required: true,
            rule: Rule::MailKey,
        }
    }

    #[test]
    fn a_mail_key_that_cannot_deliver_is_refused() {
        let q = mail_key_question();
        let form = BTreeMap::new();
        assert!(mail_key_errors_from(&q, &keycheck::inspect(CLEAN), &form).is_empty());
        assert!(mail_key_errors_from(&q, &keycheck::inspect(AEAD), &form)
            .iter()
            .any(|why| why.contains("AEAD")));
        assert!(!mail_key_errors_from(&q, &keycheck::inspect(EXPIRED_SUBKEY), &form).is_empty());
    }

    /// A draft written when the address pages came after the key pages: its
    /// cursor is an index into that order, and the answers are what settle the
    /// page to ask under this one.
    #[test]
    fn a_cursor_from_before_the_address_pages_moved_is_read_from_the_answers() {
        use crate::mail::keycheck;

        let list = questions::shipped().unwrap();
        let mut record = draft::Draft::new("abcdefghjkmnpqrstvwxyz0123".into());
        for (id, value) in [
            ("username", "parish"),
            ("whose", "body"),
            ("body_name", "The Parish of Example"),
            ("body_kind", "parish"),
            ("vat", ""),
            ("body_domain", "example.invalid"),
            ("body_records", "yes"),
            ("body_addresses", "secretary: own\nhall: alias secretary"),
            ("body_account_names", "secretary\nhall"),
            ("body_upload_key", ""),
            ("body_dns_contact", ""),
        ] {
            record.answers.insert(id.into(), value.into());
        }
        for name in ["secretary", "hall"] {
            record
                .mail_keys
                .push(keycheck::mail_key(name.into(), name, CLEAN));
        }
        let path = flow_path(&list, &record.answers);
        assert_eq!(path[9].q.id, "address_outside");
        assert_eq!(path[15].q.id, "rail");

        // In the old order index 13 was the first address page, and index 14
        // the acknowledgement; the cursor does not decide either.
        record.cursor = 13;
        assert_eq!(next_page(&path, &record), 9);
        record
            .answers
            .insert("address_outside".into(), "postbox@example.invalid".into());
        assert_eq!(next_page(&path, &record), 10);

        // With both address pages answered, the pages this draft answered under
        // the old order are skipped: the key pages (11, 12), the body's upload
        // key (13) and its DNS contact (14), leaving the rail (15).
        record.answers.insert("address_ack".into(), "yes".into());
        assert_eq!(next_page(&path, &record), 15);
    }
}
