use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, UNIX_EPOCH};

use rusqlite::Connection;
use tracelens_model::{ProcessAction, ProcessEvent, TraceEvent, TraceEventKind};
use tracelens_storage::{
    IngestError, SessionState, SessionStatistics, StorageService, StorageServiceOptions,
};

static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

struct TempDirectory(PathBuf);

impl TempDirectory {
    fn new() -> Self {
        let sequence = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "tracelens-backpressure-{}-{sequence}",
            std::process::id()
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn event(process_id: u32) -> TraceEvent {
    TraceEvent {
        timestamp: UNIX_EPOCH + Duration::from_secs(1),
        kind: TraceEventKind::Process(ProcessEvent {
            action: ProcessAction::Started,
            process_id,
            parent_process_id: None,
            image_name: None,
            command_line: None,
        }),
    }
}

#[test]
fn queue_reports_full_and_blocking_submit_applies_backpressure_without_loss() {
    let directory = TempDirectory::new();
    let database_path = directory.0.join("backpressure.sqlite3");
    let service = StorageService::start(StorageServiceOptions {
        database_path: database_path.clone(),
        etl_directory: directory.0.join("etl"),
        ingest_queue_capacity: 1,
        collector_queue_capacity: 1,
        batch_size: 1,
        flush_interval: Duration::from_millis(5),
    })
    .unwrap();
    let session = service
        .create_session("queue pressure")
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();

    let lock = Connection::open(&database_path).unwrap();
    lock.execute_batch("BEGIN IMMEDIATE;").unwrap();
    service.try_submit(session.session_id, event(1)).unwrap();
    thread::sleep(Duration::from_millis(100));
    service.try_submit(session.session_id, event(2)).unwrap();
    let rejected = service
        .try_submit(session.session_id, event(3))
        .unwrap_err();
    assert!(matches!(rejected, IngestError::QueueFull { .. }));
    assert_eq!(service.stats().queue_saturated_events, 1);
    assert_eq!(service.stats().dropped_events, 1);

    let release_lock = thread::spawn(move || {
        thread::sleep(Duration::from_millis(100));
        lock.execute_batch("ROLLBACK;").unwrap();
    });
    service
        .submit_blocking(session.session_id, event(4))
        .unwrap();
    release_lock.join().unwrap();
    let flush = service.flush().unwrap().recv().unwrap().unwrap();
    assert_eq!(flush.persisted_events, 3);
    assert_eq!(flush.dropped_events, 1);
    assert_eq!(flush.write_failed_events, 0);
    assert_eq!(flush.backpressure_waits, 1);

    let finished = service
        .finish_session(
            session.session_id,
            SessionState::Completed,
            SessionStatistics::default(),
        )
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();
    assert_eq!(finished.event_count, 3);
    assert_eq!(finished.storage_queue_drops, 1);
    assert!(matches!(
        service.try_submit(session.session_id, event(5)),
        Err(IngestError::SessionNotAccepting { .. })
    ));
    assert_eq!(service.stats().dropped_events, 2);

    service.shutdown().unwrap();
}

#[test]
fn finish_drains_events_already_accepted_into_ingestion_queue() {
    let directory = TempDirectory::new();
    let service = StorageService::start(StorageServiceOptions::new(
        directory.0.join("finish-barrier.sqlite3"),
        directory.0.join("etl"),
    ))
    .unwrap();
    let session = service
        .create_session("finish barrier")
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();

    service.try_submit(session.session_id, event(1)).unwrap();
    let finished = service
        .finish_session(
            session.session_id,
            SessionState::Completed,
            SessionStatistics::default(),
        )
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();
    assert_eq!(finished.event_count, 1);

    service.shutdown().unwrap();
}
