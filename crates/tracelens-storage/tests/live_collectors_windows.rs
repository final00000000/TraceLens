#![cfg(windows)]

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::Command;
use std::thread;
use std::time::Duration;

use tracelens_filesystem::FileOperation;
use tracelens_model::{ProcessAction, TraceEventKind};
use tracelens_storage::{
    EventOrder, EventQuery, FileActivityQuery, NetworkEventQuery, SessionState, StorageService,
    StorageServiceOptions,
};

#[test]
#[ignore = "requires elevated Windows ETW tracing rights and a usable kernel logger"]
fn persists_process_file_and_network_events_from_real_etw() {
    if std::env::var_os("TRACELENS_LIVE_COLLECTOR_HELPER").is_some() {
        let path = std::env::var_os("TRACELENS_LIVE_COLLECTOR_FILE_PATH")
            .map(std::path::PathBuf::from)
            .expect("helper file path");
        fs::write(&path, b"TraceLens real ETW file activity").expect("create and write test file");
        let mut file = OpenOptions::new()
            .read(true)
            .open(&path)
            .expect("open test file for reading");
        let mut contents = Vec::new();
        file.read_to_end(&mut contents).expect("read test file");
        assert_eq!(contents, b"TraceLens real ETW file activity");
        drop(file);
        let renamed_path = path.with_extension("renamed.dat");
        fs::rename(&path, &renamed_path).expect("rename the test file");
        fs::remove_file(&renamed_path).expect("delete the test file");

        let address = std::env::var("TRACELENS_LIVE_COLLECTOR_NETWORK_ADDR")
            .expect("helper loopback address");
        let mut stream = TcpStream::connect(address).expect("connect over loopback");
        stream
            .write_all(b"TraceLens real ETW network activity")
            .expect("send loopback payload");
        drop(stream);
        thread::sleep(Duration::from_millis(800));
        return;
    }

    let root =
        std::env::temp_dir().join(format!("tracelens-live-collectors-{}", std::process::id()));
    fs::create_dir_all(&root).unwrap();
    let database_path = root.join("history.sqlite3");
    let service =
        StorageService::start(StorageServiceOptions::new(&database_path, root.join("etl")))
            .expect("start SQLite storage worker");

    let session = service
        .start_live_session_with_queue_capacity(
            "real process, file, and network ETW integration",
            65_536,
        )
        .unwrap()
        .recv()
        .unwrap()
        .expect("start real Process, FileIo, and Network ETW collectors");

    let path = root.join(format!("file-activity-{}.dat", std::process::id()));
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind loopback listener");
    let address = listener.local_addr().unwrap();
    let port = address.port();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept loopback connection");
        let mut payload = [0_u8; 64];
        stream.read(&mut payload).expect("read loopback payload")
    });

    let mut child = Command::new(std::env::current_exe().unwrap())
        .arg("--exact")
        .arg("persists_process_file_and_network_events_from_real_etw")
        .arg("--ignored")
        .arg("--nocapture")
        .env("TRACELENS_LIVE_COLLECTOR_HELPER", "1")
        .env("TRACELENS_LIVE_COLLECTOR_FILE_PATH", &path)
        .env("TRACELENS_LIVE_COLLECTOR_NETWORK_ADDR", address.to_string())
        .spawn()
        .expect("spawn a child process during ETW capture");
    let child_pid = child.id();
    assert!(child.wait().unwrap().success());
    assert!(server.join().unwrap() > 0);
    thread::sleep(Duration::from_millis(500));

    let completed = service
        .stop_live_session(session.session_id)
        .unwrap()
        .recv()
        .unwrap()
        .expect("stop all ETW collectors and flush SQLite");
    assert_eq!(completed.state, SessionState::Completed);

    let process_events = service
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
    assert!(process_events.iter().any(|event| {
        matches!(&event.event.kind, TraceEventKind::Process(process) if process.action == ProcessAction::Started)
    }), "SQLite must contain the real child ProcessStart event");
    assert!(process_events.iter().any(|event| {
        matches!(&event.event.kind, TraceEventKind::Process(process) if process.action == ProcessAction::Exited)
    }), "SQLite must contain the real child ProcessStop event");

    let file_events = service
        .query_file_activity(FileActivityQuery {
            session_id: Some(session.session_id),
            after: None,
            from: None,
            through: None,
            process_id: Some(child_pid),
            operation: None,
            path_contains: None,
            file_identity: None,
            source: None,
            order: EventOrder::OldestFirst,
            limit: 1_000,
        })
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();
    for operation in [
        FileOperation::Created,
        FileOperation::Written,
        FileOperation::Read,
        FileOperation::Renamed,
        FileOperation::Deleted,
    ] {
        assert!(
            file_events
                .iter()
                .any(|stored| stored.event.operation == operation),
            "SQLite must contain {operation:?} FileIo activity from child PID {child_pid}; observed {} rows",
            file_events.len()
        );
    }

    let network_events = service
        .query_network_events(NetworkEventQuery {
            session_id: Some(session.session_id),
            after: None,
            from: None,
            through: None,
            process_id: None,
            provider_guid: None,
            event_kind: None,
            order: EventOrder::OldestFirst,
            limit: 1_000,
        })
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();
    assert!(
        network_events.iter().any(|stored| {
            stored
                .event
                .tuple
                .as_ref()
                .is_some_and(|tuple| tuple.local.port == port || tuple.remote.port == port)
                && stored.event.process_id.is_some_and(|pid| pid == child_pid)
        }),
        "SQLite must contain a real TCPIP observation attributed to child PID {child_pid} for loopback port {port}; stored {} network rows",
        network_events.len()
    );

    println!(
        "real ETW evidence persisted: process_events={}, file_events={}, network_events={}, etw_lost={}, queue_drops={}, decode_errors={}",
        process_events.len(),
        file_events.len(),
        network_events.len(),
        completed.etw_events_lost,
        completed.collector_queue_drops + completed.storage_queue_drops,
        completed.decode_errors,
    );

    service.shutdown().unwrap();
    fs::remove_dir_all(root).unwrap();
}
