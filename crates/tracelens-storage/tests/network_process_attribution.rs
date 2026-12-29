use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, UNIX_EPOCH};

use tracelens_correlation::ProcessInstance;
use tracelens_model::{ProcessAction, ProcessEvent, TraceEvent, TraceEventKind};
use tracelens_network::{
    NetworkDirection, NetworkEvent, NetworkEventKind, NetworkProvider, ProcessAttribution,
};
use tracelens_storage::{
    EventOrder, NetworkConnectionQuery, PROCESS_ANALYSIS_ALGORITHM_VERSION, ProcessInstanceQuery,
    SessionState, SessionStatistics, StorageService, StorageServiceOptions,
};

static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

struct TempDirectory(PathBuf);

impl TempDirectory {
    fn new() -> Self {
        let sequence = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "tracelens-network-process-attribution-{}-{sequence}",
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

fn process_event(seconds: u64, action: ProcessAction) -> TraceEvent {
    TraceEvent {
        timestamp: UNIX_EPOCH + Duration::from_secs(seconds),
        kind: TraceEventKind::Process(ProcessEvent {
            action,
            process_id: 44,
            parent_process_id: Some(4),
            image_name: Some("reused-pid.exe".to_owned()),
            command_line: None,
        }),
    }
}

fn network_event(
    seconds: u64,
    kind: NetworkEventKind,
    source_key: u64,
    process_id: Option<u32>,
) -> NetworkEvent {
    NetworkEvent {
        source_event_id: None,
        timestamp: UNIX_EPOCH + Duration::from_secs(seconds),
        provider: NetworkProvider::tcpip(),
        provider_event_id: 1013,
        provider_event_version: 0,
        kind,
        protocol: None,
        tuple: None,
        process_id,
        process_start_key: None,
        connection_source_key: Some(source_key),
        connection_state: None,
        status: None,
        bytes: None,
        reported_retransmission_count: None,
        timeout_kind: None,
        direction: NetworkDirection::Unknown,
        process_attribution: ProcessAttribution::unknown("awaiting process analysis"),
    }
}

fn query_instances(service: &StorageService, session_id: i64) -> Vec<ProcessInstance> {
    service
        .query_process_instances(ProcessInstanceQuery {
            session_id,
            after: None,
            from: None,
            through: None,
            process_id: Some(44),
            algorithm_version: Some(PROCESS_ANALYSIS_ALGORITHM_VERSION.to_owned()),
            limit: 20,
        })
        .unwrap()
        .recv()
        .unwrap()
        .unwrap()
}

#[test]
fn connection_pid_observed_after_reuse_is_matched_at_the_pid_observation_time() {
    let directory = TempDirectory::new();
    let service = StorageService::start(StorageServiceOptions::new(
        directory.0.join("trace.sqlite3"),
        directory.0.join("etl"),
    ))
    .unwrap();
    let session = service
        .create_session("network PID reuse regression")
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();

    for event in [
        process_event(1, ProcessAction::Started),
        process_event(2, ProcessAction::Exited),
        process_event(4, ProcessAction::Started),
        process_event(6, ProcessAction::Exited),
    ] {
        service.submit_blocking(session.session_id, event).unwrap();
    }
    service
        .try_submit_network(
            session.session_id,
            network_event(1, NetworkEventKind::Attempt, 100, None),
        )
        .unwrap();
    service
        .try_submit_network(
            session.session_id,
            network_event(5, NetworkEventKind::Established, 100, Some(44)),
        )
        .unwrap();
    service
        .try_submit_network(
            session.session_id,
            network_event(3, NetworkEventKind::Attempt, 200, Some(44)),
        )
        .unwrap();
    service
        .try_submit_network(
            session.session_id,
            network_event(5, NetworkEventKind::Established, 200, Some(44)),
        )
        .unwrap();
    service
        .finish_session(
            session.session_id,
            SessionState::Completed,
            SessionStatistics::default(),
        )
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();
    service
        .analyze_process_session(
            session.session_id,
            Arc::new(std::sync::atomic::AtomicBool::new(false)),
        )
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();

    let instances = query_instances(&service, session.session_id);
    assert_eq!(instances.len(), 2);
    let connections = service
        .query_network_connections(NetworkConnectionQuery {
            session_id: Some(session.session_id),
            after: None,
            from: None,
            through: None,
            process_id: Some(44),
            lifecycle: None,
            order: EventOrder::OldestFirst,
            limit: 20,
        })
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();
    assert_eq!(connections.len(), 2);

    assert!(matches!(
        &connections[0].process_attribution,
        ProcessAttribution::Resolved { process_instance_id, .. }
            if process_instance_id == &instances[1].id.to_string()
    ));
    assert!(matches!(
        connections[1].process_attribution,
        ProcessAttribution::Unknown { .. }
    ));

    service.shutdown().unwrap();
}
