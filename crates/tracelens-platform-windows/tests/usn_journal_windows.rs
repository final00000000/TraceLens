#![cfg(windows)]

use tracelens_platform_windows::{query_usn_journal, read_usn_journal};

/// Read a real NTFS volume journal without creating, deleting, or resetting it.
///
/// Set `TRACELENS_TEST_NTFS_VOLUME` to a local drive root when `C:\` is not
/// the intended test volume. This test is ignored in the workspace suite
/// because volume access can require an elevated Windows token.
#[test]
#[ignore = "requires a real NTFS volume and may require elevated volume access"]
fn queries_and_reads_real_ntfs_journal_without_modifying_it() {
    let root = std::env::var("TRACELENS_TEST_NTFS_VOLUME").unwrap_or_else(|_| "C:\\".to_owned());
    let before = query_usn_journal(&root)
        .unwrap_or_else(|error| panic!("query real NTFS USN journal on {root}: {error}"));
    assert!(
        before.volume.filesystem.eq_ignore_ascii_case("NTFS"),
        "{} uses {}, not NTFS",
        before.volume.root,
        before.volume.filesystem
    );
    assert!(before.journal_id > 0, "NTFS journal ID must be nonzero");
    assert!(before.first_usn <= before.next_usn);

    let batch = read_usn_journal(&root, before.journal_id, before.first_usn, 64 * 1024)
        .unwrap_or_else(|error| panic!("read real NTFS USN journal on {root}: {error}"));
    assert!(batch.next_usn >= before.first_usn);
    assert!(
        batch
            .changes
            .iter()
            .all(|change| change.journal_id == before.journal_id)
    );

    let after = query_usn_journal(&root)
        .unwrap_or_else(|error| panic!("re-query real NTFS USN journal on {root}: {error}"));
    assert_eq!(after.journal_id, before.journal_id);
    assert!(after.next_usn >= before.next_usn);
}
