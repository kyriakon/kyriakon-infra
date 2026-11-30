//! The capsule's draft: the answers so far and the page cursor.
//!
//! A draft is `drafts/<token>.json`, and the token is the same 128-bit
//! capability the status link carries. The capsule writes one answer per request
//! and redirects to the next page with the query dropped, so the record is the
//! only place an answer is kept: the URL the client follows holds none.
//!
//! The record is deliberately open to fields later tickets add, as the account
//! record is. The key fingerprints and verdicts arrive with the key page; the
//! mail route writes them here too, because a key mailed to `apply@` must reach
//! the same draft the applicant is walking.

use std::collections::BTreeMap;

use crate::store::Error;
use crate::store::{self, KeyRecord, Store};
use crate::util;

/// `drafts/<token>.json`.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct Draft {
    pub version: u32,
    /// The draft's own token, and the token the filed application will carry.
    pub token: String,
    /// Every answer given so far, keyed by the question list's ids.
    pub answers: BTreeMap<String, String>,
    /// The mail keys filed against this draft, pasted or mailed, one per
    /// mailbox. Empty for a person until their key page is answered; a body's
    /// holds one entry per account name.
    #[serde(default)]
    pub mail_keys: Vec<KeyRecord>,
    /// The next page to ask, as an index into the applicant's own path. Zero is
    /// the first question; a value equal to the path's length means every page
    /// has been answered. The capsule recomputes it from the answers on every
    /// request, so a release that reorders the questions cannot move the page
    /// under a stored index.
    pub cursor: usize,
    /// The intent id the last-page filing drew before it wrote anything. It
    /// stays on the draft until the draft is removed, so a crash after the
    /// application or the intent write replays the same identity rather than
    /// enqueuing a second review.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filing_id: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

impl Draft {
    /// A new draft at the first page. The caller has already drawn the token.
    pub fn new(token: String) -> Draft {
        let now = util::filed_at();
        Draft {
            version: 1,
            token,
            answers: BTreeMap::new(),
            mail_keys: Vec::new(),
            cursor: 0,
            filing_id: None,
            created_at: now.clone(),
            updated_at: now,
        }
    }
}

/// The spec's bound on an untouched draft: seven days after its last answer.
/// The drain's sweep removes an older one; a draft saved while the applicant is
/// still walking the flow carries a fresh `updated_at` and is never swept.
pub const RETENTION_DAYS: i64 = 7;

/// Whether a path segment could name a draft. Checked before it is used as a
/// record name, so a token never becomes a path.
pub fn valid_token(token: &str) -> bool {
    store::is_status_token(token)
}

/// Read a draft, or `None` when the token names nothing that parses. A missing
/// draft and an expired one are the same to the caller, which is what keeps the
/// route from being a token oracle.
pub async fn load(store: &Store, token: &str) -> Result<Option<Draft>, Error> {
    if !valid_token(token) {
        return Ok(None);
    }
    let Some(draft) = store
        .typed_record::<Draft>(&format!("drafts/{token}.json"))
        .await?
    else {
        return Ok(None);
    };
    if draft.token != token {
        return Ok(None);
    }
    Ok(Some(draft))
}

/// Write the draft by rename, stamping `updated_at`. The directory is created
/// here so a first draft does not depend on the store script having run. The
/// file is handed to the directory's owner because the drain writes this record
/// too, as root: a root-owned 0600 draft would read as missing to the
/// unprivileged handler that is walking it.
///
/// A caller that reads and then writes takes the draft lock across both through
/// [`Store::update_draft`]: the handler advances a draft while the drain files a
/// mailed key into it, and one of the two saves would otherwise overwrite the
/// other.
pub async fn save(store: &Store, draft: &mut Draft) -> Result<(), Error> {
    let _lock = store.lock("drafts/.lock").await?;
    save_locked(store, draft).await
}

/// The write half of [`save`], for a caller that already holds the draft lock:
/// [`Store::update_draft`] and [`Store::purge_drafts`].
pub(crate) async fn save_locked(store: &Store, draft: &mut Draft) -> Result<(), Error> {
    draft.updated_at = util::filed_at();
    store.ensure_dir("drafts").await?;
    let bytes = serde_json::to_vec_pretty(draft).map_err(|source| Error::Encode {
        what: "the draft",
        source,
    })?;
    let owner = store.dir_owner("drafts");
    store
        .write_record_owned("drafts", &format!("{}.json", draft.token), &bytes, owner)
        .await
}

/// Remove a draft once it has become an application, under the draft lock so
/// the sweep and a save cannot unlink each other's work.
pub async fn remove(store: &Store, token: &str) -> Result<(), Error> {
    let _lock = store.lock("drafts/.lock").await?;
    remove_locked(store, token).await
}

/// The unlink half of [`remove`], for a caller that holds the draft lock.
pub(crate) async fn remove_locked(store: &Store, token: &str) -> Result<(), Error> {
    store.remove("drafts", &format!("{token}.json")).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_draft_round_trips_and_another_token_does_not_read_it() {
        let dir = std::env::temp_dir().join(format!("onboard-draft-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.to_str().unwrap());
        let token = "abcdefghjkmnpqrstvwxyz0123".to_string();
        let mut draft = Draft::new(token.clone());
        draft.answers.insert("username".into(), "secretary".into());
        draft.cursor = 1;
        save(&store, &mut draft).await.unwrap();

        let read = load(&store, &token).await.unwrap().expect("the draft");
        assert_eq!(read.answers["username"], "secretary");
        assert_eq!(read.cursor, 1);
        assert!(load(&store, "0123456789abcdefghjkmnpqrs")
            .await
            .unwrap()
            .is_none());
        assert!(!valid_token("../escape"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
