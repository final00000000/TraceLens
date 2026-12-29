#![cfg(windows)]

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::time::Duration;

use tracelens_collector::FileActivityCollector;
use tracelens_filesystem::FileOperation;

/// Exercises the live kernel FileIo provider using real filesystem operations.
/// The test deliberately uses no fabricated callback records.
#[test]
#[ignore = "requires a Windows token with kernel FileIo tracing rights"]
fn captures_real_file_create_read_write_rename_and_delete_activity() {
    let unique = format!("tracelens-file-etw-{}", std::process::id());
    let directory = std::env::temp_dir().join(unique);
    fs::create_dir_all(&directory).expect("create isolated test directory");
    let original = directory.join("source.bin");
    let renamed = directory.join("renamed.bin");

    let mut collector = FileActivityCollector::start(4096)
        .unwrap_or_else(|error| panic!("start real kernel FileIo session: {error}"));

    {
        let mut file = File::create(&original).expect("create real test file");
        file.write_all(b"TraceLens real ETW file activity test")
            .expect("write real test file");
        file.sync_all().expect("flush test file contents");
    }
    {
        let mut file = OpenOptions::new()
            .read(true)
            .open(&original)
            .expect("open real test file for read");
        let mut contents = Vec::new();
        file.read_to_end(&mut contents)
            .expect("read real test file");
        assert_eq!(contents, b"TraceLens real ETW file activity test");
    }
    fs::rename(&original, &renamed).expect("rename real test file");
    fs::remove_file(&renamed).expect("delete real test file");

    // Give the kernel logger a short interval to deliver the final name and
    // delete records before closing the session. The stop call joins its worker.
    std::thread::sleep(Duration::from_millis(100));
    collector
        .stop()
        .unwrap_or_else(|error| panic!("stop real kernel FileIo session: {error}"));

    let mut events = Vec::new();
    while let Ok(event) = collector.try_recv() {
        if event.process_id == Some(std::process::id()) {
            events.push(event);
        }
    }
    fs::remove_dir_all(&directory).expect("remove isolated test directory");

    for operation in [
        FileOperation::Created,
        FileOperation::Read,
        FileOperation::Written,
        FileOperation::Renamed,
        FileOperation::Deleted,
    ] {
        assert!(
            events.iter().any(|event| event.operation == operation),
            "real ETW did not report {operation:?}; observed {:?}",
            events
                .iter()
                .map(|event| event.operation)
                .collect::<Vec<_>>()
        );
    }
    assert!(
        events
            .iter()
            .all(|event| event.source == tracelens_filesystem::FileActivitySource::RealtimeEtw)
    );
}
