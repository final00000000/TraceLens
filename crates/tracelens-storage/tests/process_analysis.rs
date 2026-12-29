use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, UNIX_EPOCH};

use rusqlite::Connection;
use tracelens_correlation::PROCESS_START_BURST_ALGORITHM_VERSION;
use tracelens_model::{ProcessAction, ProcessEvent, TraceEvent, TraceEventKind};
use tracelens_storage::{
    BurstQuery, EventOrder, EventQuery, PROCESS_ANALYSIS_ALGORITHM_VERSION, ProcessInstanceCursor,
    ProcessInstanceQuery, SessionState, SessionStatistics, StorageError, StorageService,
    StorageServiceOptions, UnmatchedExitQuery,
};

static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

struct TempDirectory(PathBuf);

impl TempDirectory {
    fn new() -> Self {
        let sequence = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "tracelens-process-analysis-{}-{sequence}",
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

fn event(index: u64, process_id: u32) -> TraceEvent {
    TraceEvent {
        timestamp: UNIX_EPOCH + Duration::from_millis(index),
        kind: TraceEventKind::Process(ProcessEvent {
            action: ProcessAction::Started,
            process_id,
            parent_process_id: Some(4),
            image_name: Some(format!("process-{process_id}.exe")),
            command_line: Some(format!("process-{process_id}.exe --fixture")),
        }),
    }
}

fn exit_event(index: u64, process_id: u32) -> TraceEvent {
    TraceEvent {
        timestamp: UNIX_EPOCH + Duration::from_millis(index),
        kind: TraceEventKind::Process(ProcessEvent {
            action: ProcessAction::Exited,
            process_id,
            parent_process_id: None,
            image_name: None,
            command_line: None,
        }),
    }
}

fn create_service(directory: &TempDirectory) -> StorageService {
    let mut options =
        StorageServiceOptions::new(directory.0.join("trace.sqlite3"), directory.0.join("etl"));
    options.batch_size = 32;
    StorageService::start(options).unwrap()
}

fn create_burst_session(service: &StorageService, loss: SessionStatistics) -> i64 {
    let session = service
        .create_session("process-start burst fixture")
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();
    for index in 0..20 {
        service
            .submit_blocking(session.session_id, event(index, 100 + index as u32))
            .unwrap();
    }
    service
        .finish_session(session.session_id, SessionState::Completed, loss)
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();
    session.session_id
}

#[test]
fn analysis_persists_bursts_with_loss_evidence_and_original_event_links() {
    let directory = TempDirectory::new();
    let service = create_service(&directory);
    let session_id = create_burst_session(
        &service,
        SessionStatistics {
            etw_events_lost: 2,
            etw_log_buffers_lost: 1,
            decode_errors: 3,
            ..SessionStatistics::default()
        },
    );

    let summary = service
        .analyze_process_session(session_id, Arc::new(AtomicBool::new(false)))
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();
    assert_eq!(summary.process_start_burst_count, 1);
    assert_eq!(
        summary.burst_algorithm_version,
        PROCESS_START_BURST_ALGORITHM_VERSION
    );

    let bursts = service
        .query_process_start_bursts(BurstQuery {
            session_id,
            after: None,
            from: None,
            through: None,
            algorithm_version: None,
            limit: 10,
        })
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();
    assert_eq!(bursts.len(), 1);
    assert!(matches!(
        bursts[0].completeness,
        tracelens_correlation::EvidenceCompleteness::Incomplete {
            lost_event_count: None
        }
    ));
    assert!(bursts[0].evidence_description.contains("ETW events lost=2"));
    assert!(
        bursts[0]
            .evidence_description
            .contains("ETW log buffers lost=1")
    );
    assert!(bursts[0].evidence_description.contains("decode errors=3"));
    assert!(
        bursts[0]
            .evidence_description
            .contains("Buffer counters are not an estimate of missed event count")
    );
    assert_eq!(bursts[0].source_event_ids.len(), 20);

    let source_id = bursts[0].source_event_ids[0];
    let source = service
        .query_event_by_id(session_id, source_id)
        .unwrap()
        .recv()
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(source.event_id, source_id);

    service
        .shutdown()
        .expect("explicit shutdown joins storage and analysis workers");
}

#[test]
fn cancelled_recompute_keeps_prior_results_and_shutdown_joins_the_worker() {
    let directory = TempDirectory::new();
    let service = create_service(&directory);
    let session_id = create_burst_session(&service, SessionStatistics::default());
    service
        .analyze_process_session(session_id, Arc::new(AtomicBool::new(false)))
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();

    let previous_bursts = service
        .query_process_start_bursts(BurstQuery {
            session_id,
            after: None,
            from: None,
            through: None,
            algorithm_version: None,
            limit: 10,
        })
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();
    assert_eq!(previous_bursts.len(), 1);
    let previous_instances = service
        .query_process_instances(ProcessInstanceQuery {
            session_id,
            after: None,
            from: None,
            through: None,
            process_id: None,
            algorithm_version: Some(PROCESS_ANALYSIS_ALGORITHM_VERSION.to_owned()),
            limit: 100,
        })
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();
    let previous_raw_events = service
        .query_events(EventQuery {
            session_id,
            after: None,
            from: None,
            through: None,
            process_id: None,
            order: EventOrder::OldestFirst,
            limit: 100,
        })
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();

    service
        .analyze_process_session(session_id, Arc::new(AtomicBool::new(false)))
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();
    let idempotent_bursts = service
        .query_process_start_bursts(BurstQuery {
            session_id,
            after: None,
            from: None,
            through: None,
            algorithm_version: None,
            limit: 10,
        })
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();
    assert_eq!(idempotent_bursts, previous_bursts);
    let idempotent_instances = service
        .query_process_instances(ProcessInstanceQuery {
            session_id,
            after: None,
            from: None,
            through: None,
            process_id: None,
            algorithm_version: Some(PROCESS_ANALYSIS_ALGORITHM_VERSION.to_owned()),
            limit: 100,
        })
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();
    assert_eq!(idempotent_instances, previous_instances);

    let cancellation = Arc::new(AtomicBool::new(true));
    let result = service
        .analyze_process_session(session_id, cancellation)
        .unwrap()
        .recv()
        .unwrap();
    assert!(matches!(result, Err(StorageError::AnalysisCancelled)));

    let preserved = service
        .query_process_start_bursts(BurstQuery {
            session_id,
            after: None,
            from: None,
            through: None,
            algorithm_version: None,
            limit: 10,
        })
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();
    assert_eq!(preserved, previous_bursts);

    let instances = service
        .query_process_instances(ProcessInstanceQuery {
            session_id,
            after: None,
            from: None,
            through: None,
            process_id: None,
            algorithm_version: Some(PROCESS_ANALYSIS_ALGORITHM_VERSION.to_owned()),
            limit: 100,
        })
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();
    assert_eq!(instances, previous_instances);

    let raw_events = service
        .query_events(EventQuery {
            session_id,
            after: None,
            from: None,
            through: None,
            process_id: None,
            order: EventOrder::OldestFirst,
            limit: 100,
        })
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();
    assert_eq!(raw_events, previous_raw_events);

    assert!(
        service
            .query_unmatched_exit_event_ids(UnmatchedExitQuery {
                session_id,
                algorithm_version: PROCESS_ANALYSIS_ALGORITHM_VERSION.to_owned(),
                after_event_id: None,
                limit: 10,
            })
            .unwrap()
            .recv()
            .unwrap()
            .unwrap()
            .is_empty()
    );

    service
        .shutdown()
        .expect("explicit shutdown waits for the cancelled reanalysis worker");
}

#[test]
fn zero_loss_counters_remain_unknown_instead_of_claiming_complete_collection() {
    let directory = TempDirectory::new();
    let service = create_service(&directory);
    let session_id = create_burst_session(&service, SessionStatistics::default());
    service
        .analyze_process_session(session_id, Arc::new(AtomicBool::new(false)))
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();

    let bursts = service
        .query_process_start_bursts(BurstQuery {
            session_id,
            after: None,
            from: None,
            through: None,
            algorithm_version: None,
            limit: 10,
        })
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();
    assert!(matches!(
        bursts[0].completeness,
        tracelens_correlation::EvidenceCompleteness::Unknown { .. }
    ));
    assert!(
        bursts[0]
            .evidence_description
            .contains("Aggregate reported counter units=0")
    );

    service.shutdown().unwrap();
}

#[test]
fn ambiguous_pid_exit_keeps_candidate_instances_without_choosing_one() {
    let directory = TempDirectory::new();
    let service = create_service(&directory);
    let session = service
        .create_session("ambiguous PID exit fixture")
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();
    for trace_event in [event(1, 77), event(2, 77), exit_event(3, 77)] {
        service
            .submit_blocking(session.session_id, trace_event)
            .unwrap();
    }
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

    let summary = service
        .analyze_process_session(session.session_id, Arc::new(AtomicBool::new(false)))
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();
    assert_eq!(summary.unmatched_exit_count, 1);

    let unmatched = service
        .query_unmatched_exits(UnmatchedExitQuery {
            session_id: session.session_id,
            algorithm_version: PROCESS_ANALYSIS_ALGORITHM_VERSION.to_owned(),
            after_event_id: None,
            limit: 10,
        })
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();
    assert_eq!(unmatched.len(), 1);
    assert_eq!(unmatched[0].process_id, 77);
    let tracelens_correlation::UnmatchedExitReason::NoUniqueActiveInstance {
        candidate_process_instance_ids,
    } = &unmatched[0].reason;
    assert_eq!(candidate_process_instance_ids.len(), 2);
    assert!(
        candidate_process_instance_ids
            .iter()
            .all(|candidate| candidate.session_id == session.session_id)
    );

    service.shutdown().unwrap();
}

#[test]
fn historical_analysis_streams_multiple_event_pages() {
    const EVENT_COUNT: u32 = 2_500;
    let directory = TempDirectory::new();
    let service = create_service(&directory);
    let session = service
        .create_session("multi-page process analysis fixture")
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();
    for index in 0..EVENT_COUNT {
        service
            .submit_blocking(session.session_id, event(u64::from(index), 10_000 + index))
            .unwrap();
    }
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

    let summary = service
        .analyze_process_session(session.session_id, Arc::new(AtomicBool::new(false)))
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();
    assert_eq!(summary.process_instance_count, u64::from(EVENT_COUNT));
    let instances = service
        .query_process_instances(ProcessInstanceQuery {
            session_id: session.session_id,
            after: None,
            from: None,
            through: None,
            process_id: None,
            algorithm_version: Some(PROCESS_ANALYSIS_ALGORITHM_VERSION.to_owned()),
            limit: 10,
        })
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();
    assert_eq!(instances.len(), 10);
    let next_page = service
        .query_process_instances(ProcessInstanceQuery {
            session_id: session.session_id,
            after: Some(ProcessInstanceCursor {
                start_timestamp: instances[9].start_timestamp,
                process_instance_id: instances[9].id.to_string(),
            }),
            from: None,
            through: None,
            process_id: None,
            algorithm_version: Some(PROCESS_ANALYSIS_ALGORITHM_VERSION.to_owned()),
            limit: 10,
        })
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();
    assert_eq!(next_page.len(), 10);
    assert_ne!(next_page[0].id, instances[9].id);

    let timestamp = UNIX_EPOCH + Duration::from_millis(1_000);
    let overlapping = service
        .query_process_instances(ProcessInstanceQuery {
            session_id: session.session_id,
            after: None,
            from: Some(timestamp),
            through: Some(timestamp),
            process_id: None,
            algorithm_version: Some(PROCESS_ANALYSIS_ALGORITHM_VERSION.to_owned()),
            limit: 1_500,
        })
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();
    assert_eq!(overlapping.len(), 1_001);

    service.shutdown().unwrap();
}

#[test]
fn shutdown_cancels_analysis_before_storage_checkpoint_and_join() {
    let directory = TempDirectory::new();
    let service = create_service(&directory);
    let session_id = create_burst_session(&service, SessionStatistics::default());

    let lock_connection = Connection::open(directory.0.join("trace.sqlite3")).unwrap();
    lock_connection.execute_batch("BEGIN IMMEDIATE;").unwrap();
    let cancellation = Arc::new(AtomicBool::new(false));
    let analysis = service
        .analyze_process_session(session_id, Arc::clone(&cancellation))
        .unwrap();
    let shutdown_worker = thread::spawn(move || service.shutdown());

    while !cancellation.load(Ordering::Acquire) {
        thread::yield_now();
    }
    lock_connection.execute_batch("ROLLBACK;").unwrap();

    shutdown_worker
        .join()
        .unwrap()
        .expect("shutdown joins analysis before checkpointing the storage database");
    assert!(matches!(
        analysis.recv().unwrap(),
        Err(StorageError::AnalysisCancelled)
    ));
}
