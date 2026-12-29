#![cfg(windows)]

use std::collections::HashSet;
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use tracelens_collector::ProcessCollector;
use tracelens_model::{ProcessAction, TraceEventKind};

#[test]
#[ignore = "requires an elevated Windows token with process-provider tracing rights"]
fn real_etw_observes_child_process_start_and_exit_and_stops_cleanly() {
    if std::env::var_os("TRACELENS_ETW_CHILD_HELPER").is_some() {
        thread::sleep(Duration::from_millis(800));
        return;
    }

    let mut collector =
        ProcessCollector::start(4096).expect("start a real Windows ETW process provider session");
    let child = Command::new(std::env::current_exe().expect("test executable path"))
        .arg("--exact")
        .arg("real_etw_observes_child_process_start_and_exit_and_stops_cleanly")
        .arg("--ignored")
        .arg("--nocapture")
        .env("TRACELENS_ETW_CHILD_HELPER", "1")
        .spawn()
        .expect("spawn a child process after ETW session startup");
    let child_pid = child.id();
    let mut child = child;
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut observed = HashSet::new();

    loop {
        while let Ok(event) = collector.try_recv() {
            if let TraceEventKind::Process(process) = event.kind
                && process.process_id == child_pid
            {
                observed.insert(process.action);
            }
        }

        if observed.contains(&ProcessAction::Started) && observed.contains(&ProcessAction::Exited) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for real ETW events for PID {child_pid}"
        );
        if let Some(status) = child.try_wait().expect("query child process status") {
            assert!(status.success(), "child test process exited with {status}");
        }
        thread::sleep(Duration::from_millis(20));
    }

    let stats = collector
        .stop()
        .expect("stop and join the real ETW session");
    assert!(observed.contains(&ProcessAction::Started));
    assert!(observed.contains(&ProcessAction::Exited));
    assert_eq!(
        stats.decode_errors, 0,
        "ETW schema decode error: {:?}",
        stats.last_decode_error
    );
    assert_eq!(stats.queue_saturated_events, 0);
    assert_eq!(stats.consumer_disconnected_drops, 0);
}
