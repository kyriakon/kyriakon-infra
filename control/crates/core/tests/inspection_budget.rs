//! The submission-wide inspection budget: a slow helper and many keys must not
//! multiply the helper's own deadline.

use std::os::unix::fs::PermissionsExt;
use std::time::{Duration, Instant};

use kyriakon_control_core::mail::{keycheck, pgp};

const CLEAN: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../keygen/fixtures/generated-clean.asc"
));

/// A helper that records each spawn and then hangs, so the only thing that ends
/// an inspection is the submission's budget.
fn slow_helper(dir: &std::path::Path) -> (std::path::PathBuf, std::path::PathBuf) {
    let script = dir.join("slow-keygen-check");
    let marker = dir.join("runs");
    std::fs::write(
        &script,
        format!(
            "#!/bin/sh\nprintf 'run\\n' >> '{}'\ncat >/dev/null\nsleep 30\n",
            marker.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
    (script, marker)
}

#[tokio::test]
async fn ten_keys_share_one_budget_and_the_next_message_still_runs() {
    let dir =
        std::env::temp_dir().join(format!("kyriakon-inspection-budget-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (script, marker) = slow_helper(&dir);
    pgp::configure_keygen_check(script.to_str().unwrap()).unwrap();

    // Ten valid keys with one helper that never answers: a per-key deadline
    // would take ten helper deadlines; the submission's deadline ends it once.
    let budget = Duration::from_millis(750);
    let started = Instant::now();
    let inspected = keycheck::inspect_blocks_within([CLEAN; 10], budget).await;
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "ten keys took {:?}",
        started.elapsed()
    );
    assert_eq!(inspected.len(), 10);
    assert!(inspected.iter().all(|block| block.refusal().is_none()));
    assert!(inspected
        .iter()
        .all(|block| block.checked().and_then(pgp::Checked::advisory).is_some()));
    let runs = std::fs::read_to_string(&marker).unwrap_or_default();
    assert_eq!(
        runs.lines().count(),
        1,
        "one helper run, not one per key: {runs:?}"
    );

    // The next message still gets its own budget, and a block that is not a key
    // is refused locally even after the budget is spent.
    let inspected = keycheck::inspect_blocks_within([CLEAN, "not a key"], budget).await;
    assert!(inspected[0].refusal().is_none());
    assert!(matches!(&inspected[1], keycheck::Inspected::NotArmoured(_)));
    let runs = std::fs::read_to_string(&marker).unwrap_or_default();
    assert_eq!(runs.lines().count(), 2, "one more helper run: {runs:?}");

    let _ = std::fs::remove_dir_all(&dir);
}
