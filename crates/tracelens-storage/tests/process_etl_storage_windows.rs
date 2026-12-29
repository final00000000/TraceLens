#![cfg(windows)]

use std::fs;
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use tracelens_model::{ProcessAction, TraceEventKind};
use tracelens_storage::{
    EventOrder, EventQuery, SessionState, StorageService, StorageServiceOptions,
};

#[test]
#[ignore = "requires Windows ETW process-provider tracing rights"]
fn persists_real_etw_process_events_and_reloads_native_etl() {
    if std::env::var_os("TRACELENS_ETW_CHILD_HELPER").is_some() {
        thread::sleep(Duration::from_millis(800));
        return;
    }

    let root =
        std::env::temp_dir().join(format!("tracelens-real-etl-storage-{}", std::process::id()));
    fs::create_dir_all(&root).unwrap();
    let service = StorageService::start(StorageServiceOptions::new(
        root.join("history.sqlite3"),
        root.join("etl"),
    ))
    .expect("start background SQLite worker");
    let session = service
        .start_live_session("real ETW integration")
        .unwrap()
        .recv()
        .unwrap()
        .expect("start a real ETW provider and ETL capture");
    let reload_while_live = service
        .reload_etl("must not block a live capture", root.join("unused.etl"))
        .unwrap()
        .recv()
        .unwrap();
    assert!(reload_while_live.is_err());

    let mut child = Command::new(std::env::current_exe().unwrap())
        .arg("--exact")
        .arg("persists_real_etw_process_events_and_reloads_native_etl")
        .arg("--ignored")
        .arg("--nocapture")
        .env("TRACELENS_ETW_CHILD_HELPER", "1")
        .spawn()
        .expect("spawn a child process while ETW is collecting");
    let child_pid = child.id();
    let child_status = child.wait().expect("wait for child process");
    assert!(child_status.success());
    thread::sleep(Duration::from_millis(300));

    let completed = service
        .stop_live_session(session.session_id)
        .unwrap()
        .recv()
        .unwrap()
        .expect("stop the real ETW session and flush SQLite batches");
    assert_eq!(completed.state, SessionState::Completed);
    assert!(completed.event_count > 0);
    let etl_path = completed.etl_path.clone().expect("record ETL archive path");
    assert!(fs::metadata(&etl_path).unwrap().len() > 0);

    let deadline = Instant::now() + Duration::from_secs(10);
    let events = loop {
        let events = service
            .query_events(EventQuery {
                session_id: session.session_id,
                after: None,
                from: None,
                through: None,
                process_id: Some(child_pid),
                order: EventOrder::OldestFirst,
                limit: 100,
            })
            .unwrap()
            .recv()
            .unwrap()
            .unwrap();
        let saw_start = events.iter().any(|event| {
            matches!(&event.event.kind, TraceEventKind::Process(process) if process.action == ProcessAction::Started)
        });
        let saw_exit = events.iter().any(|event| {
            matches!(&event.event.kind, TraceEventKind::Process(process) if process.action == ProcessAction::Exited)
        });
        if saw_start && saw_exit {
            break events;
        }
        assert!(
            Instant::now() < deadline,
            "timed out querying stored ETW events"
        );
        thread::sleep(Duration::from_millis(25));
    };
    assert!(events.iter().any(|event| {
        matches!(&event.event.kind, TraceEventKind::Process(process) if process.action == ProcessAction::Started)
    }));
    assert!(events.iter().any(|event| {
        matches!(&event.event.kind, TraceEventKind::Process(process) if process.action == ProcessAction::Exited)
    }));

    let (reloaded, replay) = service
        .reload_etl("reloaded ETL integration", &etl_path)
        .unwrap()
        .recv()
        .unwrap()
        .expect("replay real ETL through ferrisetw FileTrace");
    assert_eq!(reloaded.state, SessionState::Completed);
    assert!(replay.process_events_read > 0);
    assert!(reloaded.event_count > 0);

    service.shutdown().unwrap();
    fs::remove_dir_all(root).unwrap();
}
