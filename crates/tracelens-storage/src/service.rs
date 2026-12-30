use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, SyncSender, TryRecvError, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime};

use tracelens_analysis::profiler::CpuProfileSample;
use tracelens_analysis::rules::{RuleDefinition, RuleExecution};
use tracelens_collector::{
    CollectorError, CollectorStats, FileActivityCollector, NetworkCollector, NetworkCollectorStats,
    ProcessCollector,
};
use tracelens_correlation::{
    ALGORITHM_VERSION, CancellationToken, PROCESS_START_BURST_ALGORITHM_VERSION, ProcessAnalyzer,
    ProcessEventRecord, ProcessStartBurst, ProcessStartBurstConfig, ProcessStartBurstDetector,
};
use tracelens_metrics::{
    MetricCollector, MetricSample, MetricSource, MetricSubmitError, SamplingSchedule,
};
use tracelens_model::TraceEvent;
use tracelens_network::NetworkEvent;

use crate::StorageError;
use crate::etl::{EtlReplayStats, import_etl_file_recording_stats};
use crate::store::knowledge::{
    DiagnosticHistoryQuery, KnowledgeCaseQuery, KnowledgeCursor, NewDiagnosticHistory,
    NewKnowledgeCase, NewKnowledgeExport, StoredDiagnosticHistory, StoredKnowledgeCase,
    StoredKnowledgeExport, UpdateDiagnosticHistory,
};
use crate::store::{
    AnalysisDatabase, AnalysisSummary, BurstQuery, DiagnosticTaskCursor, DiagnosticTaskUpdate,
    EventQuery, EventStore, FileActivityQuery, FileActivityRank, MetricQuery, MonitorRunState,
    NetworkAnomalyPage, NetworkAnomalyQuery, NetworkCollectionStatistics, NetworkConnectionQuery,
    NetworkEventQuery, NetworkProcessRank, NetworkProcessRankingQuery, ProcessInstanceQuery,
    ProfileSampleQuery, ProfilerRunState, RelationQuery, SessionCursor, SessionState,
    SessionStatistics, StoredDiagnosticTask, StoredEvent, StoredFileActivity, StoredMetricSample,
    StoredMonitorRun, StoredNetworkConnection, StoredNetworkEvent, StoredProfileSample,
    StoredProfilerRun, StoredSession, StoredUsnJournalState, UnmatchedExitQuery,
    UsnContinuityStatus,
};

const CONTROL_POLL_INTERVAL: Duration = Duration::from_millis(5);
const USN_SYNC_BUFFER_BYTES: usize = 1024 * 1024;
const METRIC_RETENTION_INTERVAL: Duration = Duration::from_secs(60);
const METRIC_RETENTION_PURGE_BATCH: usize = 4_096;
const METRIC_RETENTION_PURGE_ROW_BUDGET: u64 = 131_072;
const METRIC_RETENTION_PURGE_TIME_BUDGET: Duration = Duration::from_millis(10);
const CONTROL_QUERY_DRAIN_BATCHES: usize = 4;
type EtlReloadResult = (StoredSession, EtlReplayStats);

fn metric_queue_sample_limit(options: &StorageServiceOptions) -> u64 {
    options
        .ingest_queue_capacity
        .saturating_add(options.batch_size)
        .max(1) as u64
}
pub type MetricSourceFactory =
    Box<dyn FnOnce() -> Result<Box<dyn MetricSource>, String> + Send + 'static>;

/// Paths and bounded-queue/batch configuration for the storage worker.
#[derive(Debug, Clone)]
pub struct StorageServiceOptions {
    pub database_path: PathBuf,
    pub etl_directory: PathBuf,
    pub ingest_queue_capacity: usize,
    pub collector_queue_capacity: usize,
    pub batch_size: usize,
    pub flush_interval: Duration,
}

impl StorageServiceOptions {
    pub fn new(database_path: impl Into<PathBuf>, etl_directory: impl Into<PathBuf>) -> Self {
        Self {
            database_path: database_path.into(),
            etl_directory: etl_directory.into(),
            ingest_queue_capacity: 8192,
            collector_queue_capacity: 8192,
            batch_size: 512,
            flush_interval: Duration::from_millis(40),
        }
    }
}

/// Point-in-time event ingestion and persistence counters.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StorageStats {
    pub submitted_events: u64,
    pub persisted_events: u64,
    pub queue_saturated_events: u64,
    pub dropped_events: u64,
    pub backpressure_waits: u64,
    pub write_failed_events: u64,
    pub write_errors: u64,
    pub batches_committed: u64,
    pub last_error: Option<String>,
}

/// Point-in-time bounded metric-ingestion and persistence counters.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MetricStorageStats {
    pub submitted_samples: u64,
    pub persisted_samples: u64,
    pub queue_saturated_samples: u64,
    pub dropped_samples: u64,
    pub write_failed_samples: u64,
    pub batches_committed: u64,
    pub write_errors: u64,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NetworkStorageStats {
    pub submitted_events: u64,
    pub persisted_events: u64,
    pub queue_saturated_events: u64,
    pub dropped_events: u64,
    pub write_failed_events: u64,
    pub write_errors: u64,
    pub batches_committed: u64,
    pub last_error: Option<String>,
}

/// Non-blocking live view of the network ETW source and its storage path.
///
/// `available` is false when this Windows session could not start the network
/// provider. The process and file collectors may still remain usable.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NetworkCollectorLiveStatus {
    pub session_id: Option<i64>,
    pub available: bool,
    pub running: bool,
    pub collector: NetworkCollectorStats,
    pub storage: NetworkStorageStats,
    pub updated_at: Option<SystemTime>,
    pub last_error: Option<String>,
}

#[derive(Default)]
struct SharedNetworkStats {
    submitted_events: AtomicU64,
    persisted_events: AtomicU64,
    queue_saturated_events: AtomicU64,
    dropped_events: AtomicU64,
    write_failed_events: AtomicU64,
    write_errors: AtomicU64,
    batches_committed: AtomicU64,
    last_error: Mutex<Option<String>>,
}

impl SharedNetworkStats {
    fn snapshot(&self) -> NetworkStorageStats {
        NetworkStorageStats {
            submitted_events: self.submitted_events.load(Ordering::Relaxed),
            persisted_events: self.persisted_events.load(Ordering::Relaxed),
            queue_saturated_events: self.queue_saturated_events.load(Ordering::Relaxed),
            dropped_events: self.dropped_events.load(Ordering::Relaxed),
            write_failed_events: self.write_failed_events.load(Ordering::Relaxed),
            write_errors: self.write_errors.load(Ordering::Relaxed),
            batches_committed: self.batches_committed.load(Ordering::Relaxed),
            last_error: self.last_error.lock().ok().and_then(|value| value.clone()),
        }
    }

    fn record_error(&self, error: impl ToString, failed_events: usize) {
        self.write_errors.fetch_add(1, Ordering::Relaxed);
        self.write_failed_events
            .fetch_add(failed_events as u64, Ordering::Relaxed);
        if let Ok(mut last_error) = self.last_error.lock() {
            *last_error = Some(error.to_string());
        }
    }
}

#[derive(Default)]
struct SharedMetricStats {
    submitted_samples: AtomicU64,
    persisted_samples: AtomicU64,
    queue_saturated_samples: AtomicU64,
    dropped_samples: AtomicU64,
    write_failed_samples: AtomicU64,
    batches_committed: AtomicU64,
    write_errors: AtomicU64,
    queued_samples: AtomicU64,
    last_error: Mutex<Option<String>>,
}

impl SharedMetricStats {
    fn snapshot(&self) -> MetricStorageStats {
        MetricStorageStats {
            submitted_samples: self.submitted_samples.load(Ordering::Relaxed),
            persisted_samples: self.persisted_samples.load(Ordering::Relaxed),
            queue_saturated_samples: self.queue_saturated_samples.load(Ordering::Relaxed),
            dropped_samples: self.dropped_samples.load(Ordering::Relaxed),
            write_failed_samples: self.write_failed_samples.load(Ordering::Relaxed),
            batches_committed: self.batches_committed.load(Ordering::Relaxed),
            write_errors: self.write_errors.load(Ordering::Relaxed),
            last_error: self.last_error.lock().ok().and_then(|value| value.clone()),
        }
    }

    fn record_error(&self, error: impl ToString) {
        self.write_errors.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut last_error) = self.last_error.lock() {
            *last_error = Some(error.to_string());
        }
    }

    fn try_reserve_samples(&self, count: u64, limit: u64) -> bool {
        let mut current = self.queued_samples.load(Ordering::Relaxed);
        loop {
            let Some(next) = current.checked_add(count) else {
                return false;
            };
            // Always allow one group batch to enter an empty queue so a single
            // process-heavy sample interval is not rejected outright.
            let effective_limit = if current == 0 {
                limit.max(count)
            } else {
                limit
            };
            if next > effective_limit {
                return false;
            }
            match self.queued_samples.compare_exchange_weak(
                current,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(observed) => current = observed,
            }
        }
    }

    fn release_queued_samples(&self, count: u64) {
        let mut current = self.queued_samples.load(Ordering::Relaxed);
        loop {
            let next = current.saturating_sub(count);
            match self.queued_samples.compare_exchange_weak(
                current,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(observed) => current = observed,
            }
        }
    }
}

/// Returned reason when the bounded metric queue cannot accept a sample batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MetricIngestError {
    InvalidSample { run_id: i64, message: String },
    QueueFull { run_id: i64, sample_count: usize },
    WorkerStopped { run_id: i64, sample_count: usize },
    RunNotAccepting { run_id: i64, sample_count: usize },
}

impl std::fmt::Display for MetricIngestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidSample { run_id, message } => {
                write!(
                    f,
                    "invalid metric batch for monitor run {run_id}: {message}"
                )
            }
            Self::QueueFull {
                run_id,
                sample_count,
            } => write!(
                f,
                "metric queue is full for monitor run {run_id} ({sample_count} samples)"
            ),
            Self::WorkerStopped {
                run_id,
                sample_count,
            } => write!(
                f,
                "storage worker stopped before accepting {sample_count} samples for monitor run {run_id}"
            ),
            Self::RunNotAccepting {
                run_id,
                sample_count,
            } => write!(
                f,
                "monitor run {run_id} is not accepting {sample_count} samples"
            ),
        }
    }
}

impl std::error::Error for MetricIngestError {}

#[derive(Default)]
struct SharedStats {
    submitted_events: AtomicU64,
    persisted_events: AtomicU64,
    queue_saturated_events: AtomicU64,
    dropped_events: AtomicU64,
    backpressure_waits: AtomicU64,
    write_failed_events: AtomicU64,
    write_errors: AtomicU64,
    batches_committed: AtomicU64,
    last_error: Mutex<Option<String>>,
}

struct QueuedMetrics {
    run_id: i64,
    samples: Vec<MetricSample>,
}

struct QueuedNetworkEvent {
    session_id: i64,
    event: NetworkEvent,
}

#[derive(Default)]
struct MetricRunIngress {
    accepting_samples: bool,
    accepting_external: bool,
    queue_drops: u64,
    write_dropped_samples: u64,
}

impl SharedStats {
    fn snapshot(&self) -> StorageStats {
        StorageStats {
            submitted_events: self.submitted_events.load(Ordering::Relaxed),
            persisted_events: self.persisted_events.load(Ordering::Relaxed),
            queue_saturated_events: self.queue_saturated_events.load(Ordering::Relaxed),
            dropped_events: self.dropped_events.load(Ordering::Relaxed),
            backpressure_waits: self.backpressure_waits.load(Ordering::Relaxed),
            write_failed_events: self.write_failed_events.load(Ordering::Relaxed),
            write_errors: self.write_errors.load(Ordering::Relaxed),
            batches_committed: self.batches_committed.load(Ordering::Relaxed),
            last_error: self.last_error.lock().ok().and_then(|value| value.clone()),
        }
    }

    fn record_error(&self, error: impl ToString) {
        self.write_errors.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut last_error) = self.last_error.lock() {
            *last_error = Some(error.to_string());
        }
    }
}

/// Returned event and reason when a bounded ingestion queue cannot accept it.
#[derive(Debug)]
pub enum IngestError {
    QueueFull { session_id: i64, event: TraceEvent },
    WorkerStopped { session_id: i64, event: TraceEvent },
    SessionNotAccepting { session_id: i64, event: TraceEvent },
}

#[derive(Debug)]
/// Non-blocking network ingress failures, retaining the rejected observation in a box.
/// Boxing avoids inflating the success-result stack size with the full provider event.
pub enum NetworkIngestError {
    QueueFull {
        session_id: i64,
        event: Box<NetworkEvent>,
    },
    WorkerStopped {
        session_id: i64,
        event: Box<NetworkEvent>,
    },
    SessionNotAccepting {
        session_id: i64,
        event: Box<NetworkEvent>,
    },
}

impl std::fmt::Display for NetworkIngestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::QueueFull { session_id, .. } => {
                write!(f, "network storage queue is full for session {session_id}")
            }
            Self::WorkerStopped { session_id, .. } => write!(
                f,
                "storage worker stopped before accepting network event for session {session_id}"
            ),
            Self::SessionNotAccepting { session_id, .. } => write!(
                f,
                "trace session {session_id} is not accepting network events"
            ),
        }
    }
}

impl std::error::Error for NetworkIngestError {}

impl std::fmt::Display for IngestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::QueueFull { session_id, .. } => {
                write!(
                    f,
                    "storage ingestion queue is full for session {session_id}"
                )
            }
            Self::WorkerStopped { session_id, .. } => {
                write!(
                    f,
                    "storage worker stopped before session {session_id} event was accepted"
                )
            }
            Self::SessionNotAccepting { session_id, .. } => {
                write!(f, "trace session {session_id} is not accepting events")
            }
        }
    }
}

impl std::error::Error for IngestError {}

/// Errors that prevent a storage service worker from starting or joining.
#[derive(Debug)]
pub enum StorageWorkerError {
    InvalidOptions(String),
    Startup(StorageError),
    Spawn(std::io::Error),
    StartupChannelClosed,
    ShutdownChannelClosed,
    WorkerPanicked(String),
}

impl std::fmt::Display for StorageWorkerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidOptions(message) => write!(f, "invalid storage worker options: {message}"),
            Self::Startup(error) => write!(f, "start storage worker: {error}"),
            Self::Spawn(error) => write!(f, "spawn storage worker: {error}"),
            Self::StartupChannelClosed => f.write_str("storage worker startup channel closed"),
            Self::ShutdownChannelClosed => f.write_str("storage worker shutdown channel closed"),
            Self::WorkerPanicked(message) => write!(f, "storage worker panicked: {message}"),
        }
    }
}

impl std::error::Error for StorageWorkerError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Startup(error) => Some(error),
            Self::Spawn(error) => Some(error),
            _ => None,
        }
    }
}

/// Asynchronous facade for SQLite, historical queries and live ETW recording.
///
/// Its public requests never perform SQLite or ETW work on the caller's thread.
pub struct StorageService {
    controls: Sender<Control>,
    events: SyncSender<QueuedEvent>,
    metrics: SyncSender<QueuedMetrics>,
    network_events: SyncSender<QueuedNetworkEvent>,
    shared_stats: Arc<SharedStats>,
    shared_metric_stats: Arc<SharedMetricStats>,
    shared_network_stats: Arc<SharedNetworkStats>,
    shared_network_live_status: Arc<Mutex<NetworkCollectorLiveStatus>>,
    ingress: Arc<Mutex<HashMap<i64, IngressState>>>,
    metric_ingress: Arc<Mutex<HashMap<i64, MetricRunIngress>>>,
    metric_queue_sample_limit: u64,
    database_path: PathBuf,
    analysis_active: Arc<AtomicBool>,
    analysis_cancel: Arc<Mutex<Option<Arc<AtomicBool>>>>,
    analysis_worker: Arc<Mutex<Option<JoinHandle<()>>>>,
    worker: Option<JoinHandle<()>>,
}

struct QueuedEvent {
    session_id: i64,
    event: TraceEvent,
}

#[derive(Default)]
struct IngressState {
    accepting_events: bool,
    live_session: bool,
    queue_drops: u64,
}

enum Control {
    CreateSession {
        name: String,
        response: Sender<Result<StoredSession, StorageError>>,
    },
    StartLive {
        name: String,
        collector_queue_capacity: Option<usize>,
        response: Sender<Result<StoredSession, StorageError>>,
    },
    StopLive {
        session_id: i64,
        response: Sender<Result<StoredSession, StorageError>>,
    },
    QueryFileActivity {
        query: FileActivityQuery,
        response: Sender<Result<Vec<StoredFileActivity>, StorageError>>,
    },
    QueryFileActivityRankings {
        query: FileActivityQuery,
        response: Sender<Result<Vec<FileActivityRank>, StorageError>>,
    },
    QueryNetworkEvents {
        query: NetworkEventQuery,
        response: Sender<Result<Vec<StoredNetworkEvent>, StorageError>>,
    },
    QueryNetworkConnections {
        query: NetworkConnectionQuery,
        response: Sender<Result<Vec<StoredNetworkConnection>, StorageError>>,
    },
    QueryNetworkProcessRanking {
        query: NetworkProcessRankingQuery,
        response: Sender<Result<Vec<NetworkProcessRank>, StorageError>>,
    },
    QueryNetworkAnomalies {
        query: NetworkAnomalyQuery,
        response: Sender<Result<NetworkAnomalyPage, StorageError>>,
    },
    RecordNetworkStatistics {
        session_id: i64,
        statistics: NetworkCollectionStatistics,
        response: Sender<Result<(), StorageError>>,
    },
    GetNetworkStatistics {
        session_id: i64,
        response: Sender<Result<Option<NetworkCollectionStatistics>, StorageError>>,
    },
    GetUsnJournalState {
        volume_id: String,
        response: Sender<Result<Option<StoredUsnJournalState>, StorageError>>,
    },
    ListUsnJournalStates {
        limit: usize,
        response: Sender<Result<Vec<StoredUsnJournalState>, StorageError>>,
    },
    SyncUsnJournal {
        volume_root: String,
        response: Sender<Result<UsnJournalSyncResult, StorageError>>,
    },
    FinishSession {
        session_id: i64,
        state: SessionState,
        statistics: SessionStatistics,
        response: Sender<Result<StoredSession, StorageError>>,
    },
    QueryEvents {
        query: EventQuery,
        response: Sender<Result<Vec<StoredEvent>, StorageError>>,
    },
    QueryEventById {
        session_id: i64,
        event_id: i64,
        response: Sender<Result<Option<StoredEvent>, StorageError>>,
    },
    QueryRelations {
        query: RelationQuery,
        response: Sender<Result<Vec<tracelens_correlation::Relation>, StorageError>>,
    },
    QueryProcessInstances {
        query: ProcessInstanceQuery,
        response: Sender<Result<Vec<tracelens_correlation::ProcessInstance>, StorageError>>,
    },
    QueryUnmatchedExitEventIds {
        query: UnmatchedExitQuery,
        response: Sender<Result<Vec<i64>, StorageError>>,
    },
    QueryUnmatchedExits {
        query: UnmatchedExitQuery,
        response: Sender<Result<Vec<tracelens_correlation::UnmatchedProcessExit>, StorageError>>,
    },
    QueryProcessStartBursts {
        query: BurstQuery,
        response: Sender<Result<Vec<ProcessStartBurst>, StorageError>>,
    },
    CreateMonitorRun {
        name: String,
        response: Sender<Result<StoredMonitorRun, StorageError>>,
    },
    StartMetricRun {
        name: String,
        factory: MetricSourceFactory,
        schedule: SamplingSchedule,
        response: Sender<Result<StoredMonitorRun, StorageError>>,
    },
    CreateProfilerRun {
        name: String,
        depth: String,
        config_json: String,
        response: Sender<Result<StoredProfilerRun, StorageError>>,
    },
    InsertProfilerSamples {
        run_id: i64,
        samples: Vec<CpuProfileSample>,
        response: Sender<Result<u64, StorageError>>,
    },
    FinishProfilerRun {
        run_id: i64,
        state: ProfilerRunState,
        dropped_samples: u64,
        stats_json: String,
        last_error: Option<String>,
        response: Sender<Result<StoredProfilerRun, StorageError>>,
    },
    ListProfilerRuns {
        limit: usize,
        response: Sender<Result<Vec<StoredProfilerRun>, StorageError>>,
    },
    GetProfilerRun {
        run_id: i64,
        response: Sender<Result<StoredProfilerRun, StorageError>>,
    },
    QueryProfilerSamples {
        query: ProfileSampleQuery,
        response: Sender<Result<Vec<StoredProfileSample>, StorageError>>,
    },
    ListMonitorRuns {
        limit: usize,
        response: Sender<Result<Vec<StoredMonitorRun>, StorageError>>,
    },
    GetMonitorRun {
        run_id: i64,
        response: Sender<Result<StoredMonitorRun, StorageError>>,
    },
    FinishMonitorRun {
        run_id: i64,
        state: MonitorRunState,
        last_error: Option<String>,
        source_drops: u64,
        response: Sender<Result<StoredMonitorRun, StorageError>>,
    },
    StopMetricRun {
        run_id: i64,
        response: Sender<Result<StoredMonitorRun, StorageError>>,
    },
    QueryMetrics {
        query: MetricQuery,
        response: Sender<Result<Vec<StoredMetricSample>, StorageError>>,
    },
    PurgeMetrics {
        cutoff: SystemTime,
        limit: usize,
        response: Sender<Result<u64, StorageError>>,
    },
    SetMetricRetention {
        retention: Option<Duration>,
        response: Sender<Result<(), StorageError>>,
    },
    UpsertRuleDefinition {
        rule: RuleDefinition,
        response: Sender<Result<RuleDefinition, StorageError>>,
    },
    ListRuleDefinitions {
        enabled_only: bool,
        limit: usize,
        response: Sender<Result<Vec<RuleDefinition>, StorageError>>,
    },
    CreateDiagnosticTask {
        scenario_id: String,
        timeout: Duration,
        response: Sender<Result<StoredDiagnosticTask, StorageError>>,
    },
    UpdateDiagnosticTask {
        update: DiagnosticTaskUpdate,
        response: Sender<Result<StoredDiagnosticTask, StorageError>>,
    },
    GetDiagnosticTask {
        task_id: i64,
        response: Sender<Result<StoredDiagnosticTask, StorageError>>,
    },
    ListDiagnosticTasks {
        before: Option<DiagnosticTaskCursor>,
        limit: usize,
        response: Sender<Result<Vec<StoredDiagnosticTask>, StorageError>>,
    },
    CreateDiagnosticHistory {
        input: NewDiagnosticHistory,
        response: Sender<Result<StoredDiagnosticHistory, StorageError>>,
    },
    CreateDiagnosticHistoryFromReport {
        input: NewDiagnosticHistory,
        report: tracelens_analysis::root_cause::DiagnosticReport,
        response: Sender<Result<StoredDiagnosticHistory, StorageError>>,
    },
    UpdateDiagnosticHistory {
        update: UpdateDiagnosticHistory,
        response: Sender<Result<StoredDiagnosticHistory, StorageError>>,
    },
    GetDiagnosticHistory {
        history_id: i64,
        response: Sender<Result<StoredDiagnosticHistory, StorageError>>,
    },
    GetDiagnosticHistoryReport {
        history_id: i64,
        response: Sender<Result<tracelens_analysis::root_cause::DiagnosticReport, StorageError>>,
    },
    SearchDiagnosticHistory {
        query: DiagnosticHistoryQuery,
        response: Sender<Result<Vec<StoredDiagnosticHistory>, StorageError>>,
    },
    DeleteDiagnosticHistory {
        history_id: i64,
        response: Sender<Result<(), StorageError>>,
    },
    SaveKnowledgeCase {
        input: NewKnowledgeCase,
        response: Sender<Result<StoredKnowledgeCase, StorageError>>,
    },
    GetKnowledgeCase {
        case_id: i64,
        response: Sender<Result<StoredKnowledgeCase, StorageError>>,
    },
    ArchiveKnowledgeCase {
        case_id: i64,
        archived: bool,
        response: Sender<Result<StoredKnowledgeCase, StorageError>>,
    },
    SearchKnowledgeCases {
        query: KnowledgeCaseQuery,
        response: Sender<Result<Vec<StoredKnowledgeCase>, StorageError>>,
    },
    RecordKnowledgeExport {
        input: NewKnowledgeExport,
        response: Sender<Result<StoredKnowledgeExport, StorageError>>,
    },
    ListKnowledgeExports {
        before: Option<KnowledgeCursor>,
        limit: usize,
        response: Sender<Result<Vec<StoredKnowledgeExport>, StorageError>>,
    },
    SaveRuleExecution {
        task_id: i64,
        execution: RuleExecution,
        response: Sender<Result<(), StorageError>>,
    },
    ListRuleExecutions {
        task_id: i64,
        limit: usize,
        response: Sender<Result<Vec<RuleExecution>, StorageError>>,
    },
    ListSessions {
        before: Option<SessionCursor>,
        limit: usize,
        response: Sender<Result<Vec<StoredSession>, StorageError>>,
    },
    GetSession {
        session_id: i64,
        response: Sender<Result<StoredSession, StorageError>>,
    },
    ReloadEtl {
        name: String,
        path: PathBuf,
        response: Sender<Result<(StoredSession, EtlReplayStats), StorageError>>,
    },
    Flush {
        response: Sender<Result<StorageStats, StorageError>>,
    },
    Shutdown {
        response: Option<Sender<Result<(), StorageError>>>,
    },
}

struct LiveCapture {
    session_id: i64,
    collector: ProcessCollector,
    file_activity_collector: FileActivityCollector,
    network_collector: Option<NetworkCollector>,
    network_start_error: Option<String>,
    file_storage_drops: u64,
    storage_queue_drops: u64,
    network_storage_baseline: NetworkStorageStats,
}

/// One bounded incremental USN read and the continuity state committed with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsnJournalSyncResult {
    pub state: StoredUsnJournalState,
    pub parsed_records: usize,
    pub inserted_events: u64,
    /// True when this request found a journal replacement or expired cursor.
    pub gap_detected: bool,
}

impl StorageService {
    /// Start the storage worker and apply database recovery before returning.
    pub fn start(options: StorageServiceOptions) -> Result<Self, StorageWorkerError> {
        if options.ingest_queue_capacity == 0
            || options.collector_queue_capacity == 0
            || options.batch_size == 0
            || options.flush_interval.is_zero()
        {
            return Err(StorageWorkerError::InvalidOptions(
                "queue capacities, batch size and flush interval must be greater than zero"
                    .to_owned(),
            ));
        }
        let (events, event_receiver) = mpsc::sync_channel(options.ingest_queue_capacity);
        let (metrics, metric_receiver) = mpsc::sync_channel(options.ingest_queue_capacity);
        let (network_events, network_event_receiver) =
            mpsc::sync_channel(options.ingest_queue_capacity);
        let (controls, control_receiver) = mpsc::channel();
        let (startup_sender, startup_receiver) = mpsc::sync_channel(1);
        let shared_stats = Arc::new(SharedStats::default());
        let shared_metric_stats = Arc::new(SharedMetricStats::default());
        let shared_network_stats = Arc::new(SharedNetworkStats::default());
        let shared_network_live_status =
            Arc::new(Mutex::new(NetworkCollectorLiveStatus::default()));
        let ingress = Arc::new(Mutex::new(HashMap::new()));
        let metric_ingress = Arc::new(Mutex::new(HashMap::new()));
        let worker_stats = Arc::clone(&shared_stats);
        let worker_ingress = Arc::clone(&ingress);
        let worker_metric_stats = Arc::clone(&shared_metric_stats);
        let metric_queue_sample_limit = metric_queue_sample_limit(&options);
        let worker_network_stats = Arc::clone(&shared_network_stats);
        let worker_network_live_status = Arc::clone(&shared_network_live_status);
        let worker_metric_ingress = Arc::clone(&metric_ingress);
        let worker_metrics = metrics.clone();
        let database_path = options.database_path.clone();
        let worker = thread::Builder::new()
            .name("tracelens-storage".to_owned())
            .spawn(move || {
                storage_worker(
                    options,
                    event_receiver,
                    metric_receiver,
                    network_event_receiver,
                    worker_metrics,
                    control_receiver,
                    startup_sender,
                    worker_stats,
                    worker_ingress,
                    worker_metric_stats,
                    worker_network_stats,
                    worker_network_live_status,
                    worker_metric_ingress,
                );
            })
            .map_err(StorageWorkerError::Spawn)?;
        match startup_receiver.recv() {
            Ok(Ok(())) => Ok(Self {
                controls,
                events,
                metrics,
                network_events,
                shared_stats,
                shared_metric_stats,
                shared_network_stats,
                shared_network_live_status,
                ingress,
                metric_ingress,
                metric_queue_sample_limit,
                database_path,
                analysis_active: Arc::new(AtomicBool::new(false)),
                analysis_cancel: Arc::new(Mutex::new(None)),
                analysis_worker: Arc::new(Mutex::new(None)),
                worker: Some(worker),
            }),
            Ok(Err(error)) => {
                let _ = worker.join();
                Err(StorageWorkerError::Startup(error))
            }
            Err(_) => {
                let _ = worker.join();
                Err(StorageWorkerError::StartupChannelClosed)
            }
        }
    }

    /// Create a database session for synthetic, imported or externally collected events.
    pub fn create_session(
        &self,
        name: impl Into<String>,
    ) -> Result<Receiver<Result<StoredSession, StorageError>>, StorageError> {
        self.request(|response| Control::CreateSession {
            name: name.into(),
            response,
        })
    }

    /// Start a real ETW process session and native ETL file capture on the worker.
    pub fn start_live_session(
        &self,
        name: impl Into<String>,
    ) -> Result<Receiver<Result<StoredSession, StorageError>>, StorageError> {
        self.request(|response| Control::StartLive {
            name: name.into(),
            collector_queue_capacity: None,
            response,
        })
    }

    /// Request a live ETW session using a caller-selected bounded collector queue.
    /// The collector and storage workers still own all blocking startup and shutdown.
    pub fn start_live_session_with_queue_capacity(
        &self,
        name: impl Into<String>,
        collector_queue_capacity: usize,
    ) -> Result<Receiver<Result<StoredSession, StorageError>>, StorageError> {
        if collector_queue_capacity == 0 {
            return Err(StorageError::Configuration(
                "collector queue capacity must be greater than zero".to_owned(),
            ));
        }
        self.request(|response| Control::StartLive {
            name: name.into(),
            collector_queue_capacity: Some(collector_queue_capacity),
            response,
        })
    }

    /// Request a graceful stop for one live ETW session.
    pub fn stop_live_session(
        &self,
        session_id: i64,
    ) -> Result<Receiver<Result<StoredSession, StorageError>>, StorageError> {
        self.close_session_ingress(session_id, true);
        self.request(|response| Control::StopLive {
            session_id,
            response,
        })
    }

    /// Query one bounded page of live FileIo and historical USN observations.
    pub fn query_file_activity(
        &self,
        query: FileActivityQuery,
    ) -> Result<Receiver<Result<Vec<StoredFileActivity>, StorageError>>, StorageError> {
        self.request(|response| Control::QueryFileActivity { query, response })
    }

    /// Query bounded activity rankings for the supplied time/session filters.
    pub fn query_file_activity_rankings(
        &self,
        query: FileActivityQuery,
    ) -> Result<Receiver<Result<Vec<FileActivityRank>, StorageError>>, StorageError> {
        self.request(|response| Control::QueryFileActivityRankings { query, response })
    }

    pub fn query_network_events(
        &self,
        query: NetworkEventQuery,
    ) -> Result<Receiver<Result<Vec<StoredNetworkEvent>, StorageError>>, StorageError> {
        self.request(|response| Control::QueryNetworkEvents { query, response })
    }

    pub fn query_network_connections(
        &self,
        query: NetworkConnectionQuery,
    ) -> Result<Receiver<Result<Vec<StoredNetworkConnection>, StorageError>>, StorageError> {
        self.request(|response| Control::QueryNetworkConnections { query, response })
    }

    pub fn query_network_process_ranking(
        &self,
        query: NetworkProcessRankingQuery,
    ) -> Result<Receiver<Result<Vec<NetworkProcessRank>, StorageError>>, StorageError> {
        self.request(|response| Control::QueryNetworkProcessRanking { query, response })
    }

    pub fn query_network_anomalies(
        &self,
        query: NetworkAnomalyQuery,
    ) -> Result<Receiver<Result<NetworkAnomalyPage, StorageError>>, StorageError> {
        self.request(|response| Control::QueryNetworkAnomalies { query, response })
    }

    pub fn record_network_collection_statistics(
        &self,
        session_id: i64,
        statistics: NetworkCollectionStatistics,
    ) -> Result<Receiver<Result<(), StorageError>>, StorageError> {
        self.request(|response| Control::RecordNetworkStatistics {
            session_id,
            statistics,
            response,
        })
    }

    pub fn network_collection_statistics(
        &self,
        session_id: i64,
    ) -> Result<Receiver<Result<Option<NetworkCollectionStatistics>, StorageError>>, StorageError>
    {
        self.request(|response| Control::GetNetworkStatistics {
            session_id,
            response,
        })
    }

    /// Point-in-time queue and write counters for the bounded network ingress.
    pub fn network_stats(&self) -> NetworkStorageStats {
        self.shared_network_stats.snapshot()
    }

    /// Read current network ETW and storage status without querying SQLite or blocking.
    pub fn network_live_status(&self) -> NetworkCollectorLiveStatus {
        let mut status = self
            .shared_network_live_status
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        status.storage = self.shared_network_stats.snapshot();
        status
    }

    /// Submit a network event without blocking the caller. Queue saturation is
    /// returned explicitly and counted in `network_stats`.
    pub fn try_submit_network(
        &self,
        session_id: i64,
        event: NetworkEvent,
    ) -> Result<(), NetworkIngestError> {
        let ingress = self
            .ingress
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !ingress
            .get(&session_id)
            .is_some_and(|session| session.accepting_events)
        {
            self.shared_network_stats
                .dropped_events
                .fetch_add(1, Ordering::Relaxed);
            return Err(NetworkIngestError::SessionNotAccepting {
                session_id,
                event: Box::new(event),
            });
        }
        match self
            .network_events
            .try_send(QueuedNetworkEvent { session_id, event })
        {
            Ok(()) => {
                self.shared_network_stats
                    .submitted_events
                    .fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            Err(TrySendError::Full(queued)) => {
                self.shared_network_stats
                    .queue_saturated_events
                    .fetch_add(1, Ordering::Relaxed);
                self.shared_network_stats
                    .dropped_events
                    .fetch_add(1, Ordering::Relaxed);
                Err(NetworkIngestError::QueueFull {
                    session_id: queued.session_id,
                    event: Box::new(queued.event),
                })
            }
            Err(TrySendError::Disconnected(queued)) => {
                self.shared_network_stats
                    .dropped_events
                    .fetch_add(1, Ordering::Relaxed);
                Err(NetworkIngestError::WorkerStopped {
                    session_id: queued.session_id,
                    event: Box::new(queued.event),
                })
            }
        }
    }

    pub fn get_usn_journal_state(
        &self,
        volume_id: impl Into<String>,
    ) -> Result<Receiver<Result<Option<StoredUsnJournalState>, StorageError>>, StorageError> {
        self.request(|response| Control::GetUsnJournalState {
            volume_id: volume_id.into(),
            response,
        })
    }

    pub fn list_usn_journal_states(
        &self,
        limit: usize,
    ) -> Result<Receiver<Result<Vec<StoredUsnJournalState>, StorageError>>, StorageError> {
        self.request(|response| Control::ListUsnJournalStates { limit, response })
    }

    /// Read at most one bounded read batch from a volume's USN journal.
    ///
    /// This request runs on the storage worker. It only uses query/read APIs and
    /// never creates, deletes, or resets a journal. Repeated calls continue from
    /// the durable cursor, so other queued controls can run between batches.
    pub fn sync_usn_journal(
        &self,
        volume_root: impl Into<String>,
    ) -> Result<Receiver<Result<UsnJournalSyncResult, StorageError>>, StorageError> {
        self.request(|response| Control::SyncUsnJournal {
            volume_root: volume_root.into(),
            response,
        })
    }

    /// Finish a manually fed session with explicit loss statistics.
    pub fn finish_session(
        &self,
        session_id: i64,
        state: SessionState,
        statistics: SessionStatistics,
    ) -> Result<Receiver<Result<StoredSession, StorageError>>, StorageError> {
        self.close_session_ingress(session_id, false);
        self.request(|response| Control::FinishSession {
            session_id,
            state,
            statistics,
            response,
        })
    }

    /// Non-blocking submission into the bounded storage event queue.
    pub fn try_submit(&self, session_id: i64, event: TraceEvent) -> Result<(), IngestError> {
        let mut ingress = self
            .ingress
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(session) = ingress.get_mut(&session_id) else {
            self.shared_stats
                .dropped_events
                .fetch_add(1, Ordering::Relaxed);
            return Err(IngestError::SessionNotAccepting { session_id, event });
        };
        if !session.accepting_events {
            self.shared_stats
                .dropped_events
                .fetch_add(1, Ordering::Relaxed);
            return Err(IngestError::SessionNotAccepting { session_id, event });
        }
        let queued = QueuedEvent { session_id, event };
        match self.events.try_send(queued) {
            Ok(()) => {
                self.shared_stats
                    .submitted_events
                    .fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            Err(TrySendError::Full(queued)) => {
                self.shared_stats
                    .queue_saturated_events
                    .fetch_add(1, Ordering::Relaxed);
                self.shared_stats
                    .dropped_events
                    .fetch_add(1, Ordering::Relaxed);
                session.queue_drops = session.queue_drops.saturating_add(1);
                Err(IngestError::QueueFull {
                    session_id: queued.session_id,
                    event: queued.event,
                })
            }
            Err(TrySendError::Disconnected(queued)) => {
                self.shared_stats
                    .dropped_events
                    .fetch_add(1, Ordering::Relaxed);
                Err(IngestError::WorkerStopped {
                    session_id: queued.session_id,
                    event: queued.event,
                })
            }
        }
    }

    /// Blocking submission for background import and test workers. Never call this from UI code.
    ///
    /// The shared ingress lock is only held for the acceptance check and the
    /// non-blocking enqueue attempt. When the queue is full the guard is released
    /// before waiting so the single storage worker can acquire ingress, drain the
    /// queue, or process a finish/stop request that closes ingress.
    pub fn submit_blocking(&self, session_id: i64, event: TraceEvent) -> Result<(), IngestError> {
        let mut queued = QueuedEvent { session_id, event };
        let mut waited = false;
        let mut spins = 0_u32;
        loop {
            {
                let mut ingress = self
                    .ingress
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let Some(session) = ingress.get_mut(&session_id) else {
                    self.shared_stats
                        .dropped_events
                        .fetch_add(1, Ordering::Relaxed);
                    return Err(IngestError::SessionNotAccepting {
                        session_id,
                        event: queued.event,
                    });
                };
                if !session.accepting_events {
                    self.shared_stats
                        .dropped_events
                        .fetch_add(1, Ordering::Relaxed);
                    return Err(IngestError::SessionNotAccepting {
                        session_id,
                        event: queued.event,
                    });
                }
                match self.events.try_send(queued) {
                    Ok(()) => {
                        self.shared_stats
                            .submitted_events
                            .fetch_add(1, Ordering::Relaxed);
                        return Ok(());
                    }
                    Err(TrySendError::Full(returned)) => {
                        queued = returned;
                        if !waited {
                            waited = true;
                            self.shared_stats
                                .backpressure_waits
                                .fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    Err(TrySendError::Disconnected(returned)) => {
                        self.shared_stats
                            .dropped_events
                            .fetch_add(1, Ordering::Relaxed);
                        return Err(IngestError::WorkerStopped {
                            session_id: returned.session_id,
                            event: returned.event,
                        });
                    }
                }
            }
            // Release ingress while waiting for queue capacity. A finish/stop
            // request can therefore close ingress and reject this event instead
            // of deadlocking the storage worker.
            spins = spins.saturating_add(1);
            if spins.is_multiple_of(64) {
                thread::sleep(Duration::from_millis(1));
            } else {
                thread::yield_now();
            }
        }
    }

    /// Request one bounded historical event page.
    pub fn query_events(
        &self,
        query: EventQuery,
    ) -> Result<Receiver<Result<Vec<StoredEvent>, StorageError>>, StorageError> {
        self.request(|response| Control::QueryEvents { query, response })
    }

    /// Look up a raw event without blocking the calling thread.
    pub fn query_event_by_id(
        &self,
        session_id: i64,
        event_id: i64,
    ) -> Result<Receiver<Result<Option<StoredEvent>, StorageError>>, StorageError> {
        self.request(|response| Control::QueryEventById {
            session_id,
            event_id,
            response,
        })
    }

    /// Query one bounded page of persisted relations.
    pub fn query_relations(
        &self,
        query: RelationQuery,
    ) -> Result<Receiver<Result<Vec<tracelens_correlation::Relation>, StorageError>>, StorageError>
    {
        self.request(|response| Control::QueryRelations { query, response })
    }

    /// Query one bounded page of persisted process instances.
    pub fn query_process_instances(
        &self,
        query: ProcessInstanceQuery,
    ) -> Result<
        Receiver<Result<Vec<tracelens_correlation::ProcessInstance>, StorageError>>,
        StorageError,
    > {
        self.request(|response| Control::QueryProcessInstances { query, response })
    }

    /// Read unmatched process-exit event IDs produced by a stored analysis pass.
    pub fn query_unmatched_exit_event_ids(
        &self,
        query: UnmatchedExitQuery,
    ) -> Result<Receiver<Result<Vec<i64>, StorageError>>, StorageError> {
        self.request(|response| Control::QueryUnmatchedExitEventIds { query, response })
    }

    /// Query detailed unmatched-exit evidence, including unresolved PID
    /// candidates when the process instance is ambiguous.
    pub fn query_unmatched_exits(
        &self,
        query: UnmatchedExitQuery,
    ) -> Result<
        Receiver<Result<Vec<tracelens_correlation::UnmatchedProcessExit>, StorageError>>,
        StorageError,
    > {
        self.request(|response| Control::QueryUnmatchedExits { query, response })
    }

    /// Query one bounded page of process-start burst results.
    pub fn query_process_start_bursts(
        &self,
        query: BurstQuery,
    ) -> Result<Receiver<Result<Vec<ProcessStartBurst>, StorageError>>, StorageError> {
        self.request(|response| Control::QueryProcessStartBursts { query, response })
    }

    /// Reanalyze one session on a separate background thread using bounded event
    /// pages, then atomically replace derived process data for this algorithm version.
    pub fn analyze_process_session(
        &self,
        session_id: i64,
        cancellation: Arc<AtomicBool>,
    ) -> Result<Receiver<Result<AnalysisSummary, StorageError>>, StorageError> {
        self.analysis_active
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| StorageError::AnalysisAlreadyRunning)?;
        {
            let mut current = self
                .analysis_cancel
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *current = Some(Arc::clone(&cancellation));
        }
        let flush_receiver = match self.flush() {
            Ok(receiver) => receiver,
            Err(error) => {
                self.analysis_active.store(false, Ordering::Release);
                *self
                    .analysis_cancel
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
                return Err(error);
            }
        };
        let (sender, receiver) = mpsc::sync_channel(1);
        let database_path = self.database_path.clone();
        let active = Arc::clone(&self.analysis_active);
        let cancel_slot = Arc::clone(&self.analysis_cancel);
        let analysis_worker = Arc::clone(&self.analysis_worker);
        let worker_cancellation = Arc::clone(&cancellation);
        let previous_analysis = self
            .analysis_worker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        let spawn = thread::Builder::new()
            .name(format!("tracelens-analysis-{session_id}"))
            .spawn(move || {
                if let Some(previous) = previous_analysis {
                    let _ = previous.join();
                }
                let _guard = AnalysisTaskGuard {
                    active,
                    cancel_slot,
                    cancellation: Arc::clone(&worker_cancellation),
                };
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    flush_receiver
                        .recv()
                        .map_err(|_| StorageError::WorkerStopped)?
                        .map_err(|error| {
                            StorageError::Analysis(format!("flush before analysis: {error}"))
                        })?;
                    analyze_process_session(database_path, session_id, worker_cancellation)
                }))
                .unwrap_or_else(|_| {
                    Err(StorageError::Analysis(
                        "analysis worker panicked while processing the session".to_owned(),
                    ))
                });
                let _ = sender.send(result);
            });
        let analysis_handle = spawn.map_err(|error| {
            self.analysis_active.store(false, Ordering::Release);
            let mut current = self
                .analysis_cancel
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *current = None;
            StorageError::Io(format!("spawn historical process analysis worker: {error}"))
        })?;
        *analysis_worker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(analysis_handle);
        Ok(receiver)
    }

    /// Create a persisted metric monitor run on the storage worker.
    pub fn create_monitor_run(
        &self,
        name: impl Into<String>,
    ) -> Result<Receiver<Result<StoredMonitorRun, StorageError>>, StorageError> {
        self.request(|response| Control::CreateMonitorRun {
            name: name.into(),
            response,
        })
    }

    /// Start one persistent metric run and its sampling worker. Database work,
    /// sampler shutdown and joining all happen outside the UI thread.
    pub fn start_metric_run<F>(
        &self,
        name: impl Into<String>,
        factory: F,
        schedule: SamplingSchedule,
    ) -> Result<Receiver<Result<StoredMonitorRun, StorageError>>, StorageError>
    where
        F: FnOnce() -> Result<Box<dyn MetricSource>, String> + Send + 'static,
    {
        self.request(|response| Control::StartMetricRun {
            name: name.into(),
            factory: Box::new(factory),
            schedule,
            response,
        })
    }

    /// Submit metric records without waiting for SQLite. The queue has the same
    /// configured capacity as event ingestion and reports every rejected sample.
    pub fn try_submit_metrics(
        &self,
        run_id: i64,
        samples: Vec<MetricSample>,
    ) -> Result<(), MetricIngestError> {
        submit_metric_batch(
            run_id,
            &samples,
            &self.metrics,
            &self.shared_metric_stats,
            &self.metric_ingress,
            false,
            self.metric_queue_sample_limit,
        )
    }

    /// Stop sampling, join its worker off the UI thread, then flush and finish the run.
    pub fn stop_metric_run(
        &self,
        run_id: i64,
    ) -> Result<Receiver<Result<StoredMonitorRun, StorageError>>, StorageError> {
        if let Some(run) = self
            .metric_ingress
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get_mut(&run_id)
        {
            run.accepting_external = false;
        }
        self.request(|response| Control::StopMetricRun { run_id, response })
    }

    /// Create a run record for a real Windows ETW CPU profiler session.
    pub fn create_profiler_run(
        &self,
        name: impl Into<String>,
        depth: impl Into<String>,
        config_json: impl Into<String>,
    ) -> Result<Receiver<Result<StoredProfilerRun, StorageError>>, StorageError> {
        self.request(|response| Control::CreateProfilerRun {
            name: name.into(),
            depth: depth.into(),
            config_json: config_json.into(),
            response,
        })
    }

    /// Store one bounded batch from the profiler output queue.
    pub fn insert_profiler_samples(
        &self,
        run_id: i64,
        samples: Vec<CpuProfileSample>,
    ) -> Result<Receiver<Result<u64, StorageError>>, StorageError> {
        self.request(|response| Control::InsertProfilerSamples {
            run_id,
            samples,
            response,
        })
    }

    /// Finish a profiler run and persist its sampling-loss counters.
    pub fn finish_profiler_run(
        &self,
        run_id: i64,
        state: ProfilerRunState,
        dropped_samples: u64,
        stats_json: impl Into<String>,
        last_error: Option<String>,
    ) -> Result<Receiver<Result<StoredProfilerRun, StorageError>>, StorageError> {
        self.request(|response| Control::FinishProfilerRun {
            run_id,
            state,
            dropped_samples,
            stats_json: stats_json.into(),
            last_error,
            response,
        })
    }

    pub fn list_profiler_runs(
        &self,
        limit: usize,
    ) -> Result<Receiver<Result<Vec<StoredProfilerRun>, StorageError>>, StorageError> {
        self.request(|response| Control::ListProfilerRuns { limit, response })
    }

    pub fn get_profiler_run(
        &self,
        run_id: i64,
    ) -> Result<Receiver<Result<StoredProfilerRun, StorageError>>, StorageError> {
        self.request(|response| Control::GetProfilerRun { run_id, response })
    }

    pub fn query_profiler_samples(
        &self,
        query: ProfileSampleQuery,
    ) -> Result<Receiver<Result<Vec<StoredProfileSample>, StorageError>>, StorageError> {
        self.request(|response| Control::QueryProfilerSamples { query, response })
    }

    /// Finish a monitor run after draining its accepted batches.
    pub fn finish_monitor_run(
        &self,
        run_id: i64,
        state: MonitorRunState,
        last_error: Option<String>,
    ) -> Result<Receiver<Result<StoredMonitorRun, StorageError>>, StorageError> {
        if let Some(run) = self
            .metric_ingress
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get_mut(&run_id)
        {
            run.accepting_external = false;
        }
        self.request(|response| Control::FinishMonitorRun {
            run_id,
            state,
            last_error,
            source_drops: 0,
            response,
        })
    }

    /// Request one bounded historical metric page.
    pub fn query_metrics(
        &self,
        query: MetricQuery,
    ) -> Result<Receiver<Result<Vec<StoredMetricSample>, StorageError>>, StorageError> {
        self.request(|response| Control::QueryMetrics { query, response })
    }

    /// Request a bounded reverse-chronological monitor-run listing.
    pub fn list_monitor_runs(
        &self,
        limit: usize,
    ) -> Result<Receiver<Result<Vec<StoredMonitorRun>, StorageError>>, StorageError> {
        self.request(|response| Control::ListMonitorRuns { limit, response })
    }

    /// Fetch one persisted monitor run by ID without scanning history pages.
    pub fn get_monitor_run(
        &self,
        run_id: i64,
    ) -> Result<Receiver<Result<StoredMonitorRun, StorageError>>, StorageError> {
        self.request(|response| Control::GetMonitorRun { run_id, response })
    }

    /// Remove expired samples in a bounded batch.
    pub fn purge_metrics_before(
        &self,
        cutoff: SystemTime,
        limit: usize,
    ) -> Result<Receiver<Result<u64, StorageError>>, StorageError> {
        self.request(|response| Control::PurgeMetrics {
            cutoff,
            limit,
            response,
        })
    }

    /// Configure periodic bounded cleanup. `None` disables automatic retention.
    pub fn set_metric_retention(
        &self,
        retention: Option<Duration>,
    ) -> Result<Receiver<Result<(), StorageError>>, StorageError> {
        self.request(|response| Control::SetMetricRetention {
            retention,
            response,
        })
    }

    /// Validate and persist one versioned rule definition on the SQLite worker.
    pub fn upsert_rule_definition(
        &self,
        rule: RuleDefinition,
    ) -> Result<Receiver<Result<RuleDefinition, StorageError>>, StorageError> {
        self.request(|response| Control::UpsertRuleDefinition { rule, response })
    }

    /// List a bounded page of persisted rule definitions.
    pub fn list_rule_definitions(
        &self,
        enabled_only: bool,
        limit: usize,
    ) -> Result<Receiver<Result<Vec<RuleDefinition>, StorageError>>, StorageError> {
        self.request(|response| Control::ListRuleDefinitions {
            enabled_only,
            limit,
            response,
        })
    }

    /// Create a durable diagnostic workflow record with a finite timeout.
    pub fn create_diagnostic_task(
        &self,
        scenario_id: impl Into<String>,
        timeout: Duration,
    ) -> Result<Receiver<Result<StoredDiagnosticTask, StorageError>>, StorageError> {
        self.request(|response| Control::CreateDiagnosticTask {
            scenario_id: scenario_id.into(),
            timeout,
            response,
        })
    }

    /// Apply one validated state transition to a diagnostic workflow record.
    pub fn update_diagnostic_task(
        &self,
        update: DiagnosticTaskUpdate,
    ) -> Result<Receiver<Result<StoredDiagnosticTask, StorageError>>, StorageError> {
        self.request(|response| Control::UpdateDiagnosticTask { update, response })
    }

    /// Fetch one persisted diagnostic workflow record.
    pub fn get_diagnostic_task(
        &self,
        task_id: i64,
    ) -> Result<Receiver<Result<StoredDiagnosticTask, StorageError>>, StorageError> {
        self.request(|response| Control::GetDiagnosticTask { task_id, response })
    }

    /// List a bounded keyset page of diagnostic workflow history.
    pub fn list_diagnostic_tasks(
        &self,
        before: Option<DiagnosticTaskCursor>,
        limit: usize,
    ) -> Result<Receiver<Result<Vec<StoredDiagnosticTask>, StorageError>>, StorageError> {
        self.request(|response| Control::ListDiagnosticTasks {
            before,
            limit,
            response,
        })
    }

    pub fn create_diagnostic_history(
        &self,
        input: NewDiagnosticHistory,
    ) -> Result<Receiver<Result<StoredDiagnosticHistory, StorageError>>, StorageError> {
        self.request(|response| Control::CreateDiagnosticHistory { input, response })
    }

    pub fn create_diagnostic_history_from_report(
        &self,
        input: NewDiagnosticHistory,
        report: tracelens_analysis::root_cause::DiagnosticReport,
    ) -> Result<Receiver<Result<StoredDiagnosticHistory, StorageError>>, StorageError> {
        self.request(|response| Control::CreateDiagnosticHistoryFromReport {
            input,
            report,
            response,
        })
    }

    pub fn update_diagnostic_history(
        &self,
        update: UpdateDiagnosticHistory,
    ) -> Result<Receiver<Result<StoredDiagnosticHistory, StorageError>>, StorageError> {
        self.request(|response| Control::UpdateDiagnosticHistory { update, response })
    }

    pub fn get_diagnostic_history(
        &self,
        history_id: i64,
    ) -> Result<Receiver<Result<StoredDiagnosticHistory, StorageError>>, StorageError> {
        self.request(|response| Control::GetDiagnosticHistory {
            history_id,
            response,
        })
    }

    pub fn get_diagnostic_history_report(
        &self,
        history_id: i64,
    ) -> Result<
        Receiver<Result<tracelens_analysis::root_cause::DiagnosticReport, StorageError>>,
        StorageError,
    > {
        self.request(|response| Control::GetDiagnosticHistoryReport {
            history_id,
            response,
        })
    }

    pub fn search_diagnostic_history(
        &self,
        query: DiagnosticHistoryQuery,
    ) -> Result<Receiver<Result<Vec<StoredDiagnosticHistory>, StorageError>>, StorageError> {
        self.request(|response| Control::SearchDiagnosticHistory { query, response })
    }

    pub fn delete_diagnostic_history(
        &self,
        history_id: i64,
    ) -> Result<Receiver<Result<(), StorageError>>, StorageError> {
        self.request(|response| Control::DeleteDiagnosticHistory {
            history_id,
            response,
        })
    }

    pub fn save_knowledge_case(
        &self,
        input: NewKnowledgeCase,
    ) -> Result<Receiver<Result<StoredKnowledgeCase, StorageError>>, StorageError> {
        self.request(|response| Control::SaveKnowledgeCase { input, response })
    }

    pub fn get_knowledge_case(
        &self,
        case_id: i64,
    ) -> Result<Receiver<Result<StoredKnowledgeCase, StorageError>>, StorageError> {
        self.request(|response| Control::GetKnowledgeCase { case_id, response })
    }

    pub fn archive_knowledge_case(
        &self,
        case_id: i64,
        archived: bool,
    ) -> Result<Receiver<Result<StoredKnowledgeCase, StorageError>>, StorageError> {
        self.request(|response| Control::ArchiveKnowledgeCase {
            case_id,
            archived,
            response,
        })
    }

    pub fn search_knowledge_cases(
        &self,
        query: KnowledgeCaseQuery,
    ) -> Result<Receiver<Result<Vec<StoredKnowledgeCase>, StorageError>>, StorageError> {
        self.request(|response| Control::SearchKnowledgeCases { query, response })
    }

    pub fn record_knowledge_export(
        &self,
        input: NewKnowledgeExport,
    ) -> Result<Receiver<Result<StoredKnowledgeExport, StorageError>>, StorageError> {
        self.request(|response| Control::RecordKnowledgeExport { input, response })
    }

    pub fn list_knowledge_exports(
        &self,
        before: Option<KnowledgeCursor>,
        limit: usize,
    ) -> Result<Receiver<Result<Vec<StoredKnowledgeExport>, StorageError>>, StorageError> {
        self.request(|response| Control::ListKnowledgeExports {
            before,
            limit,
            response,
        })
    }

    /// Persist one rule result with its source evidence references.
    pub fn save_rule_execution(
        &self,
        task_id: i64,
        execution: RuleExecution,
    ) -> Result<Receiver<Result<(), StorageError>>, StorageError> {
        self.request(|response| Control::SaveRuleExecution {
            task_id,
            execution,
            response,
        })
    }

    /// Query a bounded priority-ordered page of results for one task.
    pub fn list_rule_executions(
        &self,
        task_id: i64,
        limit: usize,
    ) -> Result<Receiver<Result<Vec<RuleExecution>, StorageError>>, StorageError> {
        self.request(|response| Control::ListRuleExecutions {
            task_id,
            limit,
            response,
        })
    }

    /// Read metric queue and persistence counters.
    pub fn metric_stats(&self) -> MetricStorageStats {
        self.shared_metric_stats.snapshot()
    }

    /// Request a bounded reverse-chronological session listing.
    pub fn list_sessions(
        &self,
        limit: usize,
    ) -> Result<Receiver<Result<Vec<StoredSession>, StorageError>>, StorageError> {
        self.list_sessions_page(None, limit)
    }

    /// Fetch one persisted session by ID without scanning history pages.
    pub fn get_session(
        &self,
        session_id: i64,
    ) -> Result<Receiver<Result<StoredSession, StorageError>>, StorageError> {
        self.request(|response| Control::GetSession {
            session_id,
            response,
        })
    }

    /// Request one bounded reverse-chronological session page.
    pub fn list_sessions_page(
        &self,
        before: Option<SessionCursor>,
        limit: usize,
    ) -> Result<Receiver<Result<Vec<StoredSession>, StorageError>>, StorageError> {
        self.request(|response| Control::ListSessions {
            before,
            limit,
            response,
        })
    }

    /// Load supported process events from a native ETL file into a new completed session.
    pub fn reload_etl(
        &self,
        name: impl Into<String>,
        path: impl Into<PathBuf>,
    ) -> Result<Receiver<Result<EtlReloadResult, StorageError>>, StorageError> {
        self.request(|response| Control::ReloadEtl {
            name: name.into(),
            path: path.into(),
            response,
        })
    }

    /// Flush queued events and return counters without blocking the caller.
    pub fn flush(&self) -> Result<Receiver<Result<StorageStats, StorageError>>, StorageError> {
        self.request(|response| Control::Flush { response })
    }

    /// Read lock-free queue and worker counters.
    pub fn stats(&self) -> StorageStats {
        self.shared_stats.snapshot()
    }

    /// Ask workers to stop and join them. Run this from a background orchestration thread.
    /// Dropping the service only requests cooperative analysis cancellation so UI shutdown
    /// paths do not wait synchronously for a historical analysis task.
    pub fn shutdown(mut self) -> Result<(), StorageWorkerError> {
        if let Some(cancellation) = self
            .analysis_cancel
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
        {
            cancellation.store(true, Ordering::Release);
        }
        // Let the analysis thread observe cancellation and release its SQLite
        // connection before the storage worker checkpoints and closes its own.
        let analysis_worker = self
            .analysis_worker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        let mut join_error = analysis_worker.and_then(|worker| {
            worker.join().err().map(|payload| {
                StorageWorkerError::WorkerPanicked(format!(
                    "historical analysis worker: {}",
                    panic_message(payload)
                ))
            })
        });
        let (response, receiver) = mpsc::channel();
        let shutdown_sent = self
            .controls
            .send(Control::Shutdown {
                response: Some(response),
            })
            .is_ok();
        let shutdown_result = if shutdown_sent {
            receiver.recv()
        } else {
            Err(mpsc::RecvError)
        };
        if let Some(worker) = self.worker.take()
            && let Err(payload) = worker.join()
            && join_error.is_none()
        {
            join_error = Some(StorageWorkerError::WorkerPanicked(panic_message(payload)));
        }
        if let Some(error) = join_error {
            return Err(error);
        }
        match shutdown_result {
            Ok(Ok(())) => Ok(()),
            Ok(Err(error)) => Err(StorageWorkerError::Startup(error)),
            Err(_) if shutdown_sent => Err(StorageWorkerError::ShutdownChannelClosed),
            Err(_) => Err(StorageWorkerError::ShutdownChannelClosed),
        }
    }

    fn request<T>(
        &self,
        build: impl FnOnce(Sender<Result<T, StorageError>>) -> Control,
    ) -> Result<Receiver<Result<T, StorageError>>, StorageError> {
        let (response, receiver) = mpsc::channel();
        self.controls
            .send(build(response))
            .map_err(|_| StorageError::WorkerStopped)?;
        Ok(receiver)
    }

    fn close_session_ingress(&self, session_id: i64, live_only: bool) {
        if let Some(session) = self
            .ingress
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get_mut(&session_id)
            && ((live_only && session.live_session) || (!live_only && !session.live_session))
        {
            session.accepting_events = false;
        }
    }
}

impl Drop for StorageService {
    fn drop(&mut self) {
        // Do not join analysis here. Drop can run on the egui event loop during
        // window close, so only request cooperative cancellation and detach the
        // handle. Explicit shutdown is the deterministic join path.
        if let Some(cancellation) = self
            .analysis_cancel
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
        {
            cancellation.store(true, Ordering::Release);
        }
        if self.worker.is_some() {
            let _ = self.controls.send(Control::Shutdown { response: None });
        }
    }
}

struct AnalysisTaskGuard {
    active: Arc<AtomicBool>,
    cancel_slot: Arc<Mutex<Option<Arc<AtomicBool>>>>,
    cancellation: Arc<AtomicBool>,
}

impl Drop for AnalysisTaskGuard {
    fn drop(&mut self) {
        self.active.store(false, Ordering::Release);
        let mut slot = self
            .cancel_slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if slot
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(current, &self.cancellation))
        {
            *slot = None;
        }
    }
}

fn analyze_process_session(
    database_path: PathBuf,
    session_id: i64,
    cancellation: Arc<AtomicBool>,
) -> Result<AnalysisSummary, StorageError> {
    const PAGE_SIZE: usize = 1024;
    let mut database = AnalysisDatabase::open(&database_path)?;
    if cancellation.load(Ordering::Acquire) {
        return Err(StorageError::AnalysisCancelled);
    }
    let max_event_id = database.event_snapshot_max_id(session_id)?;
    let (completeness, collection_evidence) = database.event_completeness(session_id)?;
    let token = CancellationToken::from_shared(Arc::clone(&cancellation));
    let mut analyzer = ProcessAnalyzer::with_cancellation(token.clone());
    let burst_config = ProcessStartBurstConfig {
        completeness,
        ..ProcessStartBurstConfig::default()
    };
    let mut burst_detector =
        ProcessStartBurstDetector::with_cancellation(burst_config, token.clone()).map_err(
            |error| {
                StorageError::Analysis(format!("configure process-start burst detector: {error}"))
            },
        )?;
    let mut cursor = None;
    loop {
        if token.is_cancelled() {
            return Err(StorageError::AnalysisCancelled);
        }
        let page = database.query_process_page(session_id, max_event_id, cursor, PAGE_SIZE)?;
        if page.is_empty() {
            break;
        }
        for stored in &page {
            if let Some(record) =
                ProcessEventRecord::from_trace_event(stored.event_id, session_id, &stored.event)
            {
                analyzer.push(record.clone()).map_err(|error| match error {
                    tracelens_correlation::CorrelationError::Cancelled => {
                        StorageError::AnalysisCancelled
                    }
                    other => StorageError::Analysis(other.to_string()),
                })?;
                burst_detector.push(record).map_err(|error| match error {
                    tracelens_correlation::BurstDetectorError::Correlation(
                        tracelens_correlation::CorrelationError::Cancelled,
                    ) => StorageError::AnalysisCancelled,
                    other => StorageError::Analysis(format!(
                        "analyze process-start burst stream: {other}"
                    )),
                })?;
            }
        }
        let last = page.last().expect("non-empty analysis page");
        cursor = Some(crate::store::EventCursor {
            timestamp: last.event.timestamp,
            event_id: last.event_id,
        });
        if page.len() < PAGE_SIZE {
            break;
        }
    }
    if token.is_cancelled() {
        return Err(StorageError::AnalysisCancelled);
    }
    let analysis = analyzer.finish().map_err(|error| match error {
        tracelens_correlation::CorrelationError::Cancelled => StorageError::AnalysisCancelled,
        other => StorageError::Analysis(other.to_string()),
    })?;
    let mut bursts = burst_detector.finish().map_err(|error| match error {
        tracelens_correlation::BurstDetectorError::Correlation(
            tracelens_correlation::CorrelationError::Cancelled,
        ) => StorageError::AnalysisCancelled,
        other => StorageError::Analysis(format!("finish process-start burst analysis: {other}")),
    })?;
    for burst in &mut bursts {
        burst.evidence_description.push(' ');
        burst.evidence_description.push_str(&collection_evidence);
    }
    let summary = AnalysisSummary {
        session_id,
        algorithm_version: ALGORITHM_VERSION.to_owned(),
        burst_algorithm_version: PROCESS_START_BURST_ALGORITHM_VERSION.to_owned(),
        process_instance_count: u64::try_from(analysis.process_instances.len())
            .map_err(|_| StorageError::CorruptData("process instance count overflow".to_owned()))?,
        relation_count: u64::try_from(analysis.relations.len())
            .map_err(|_| StorageError::CorruptData("relation count overflow".to_owned()))?,
        unmatched_exit_count: u64::try_from(analysis.unmatched_exit_event_ids.len())
            .map_err(|_| StorageError::CorruptData("unmatched exit count overflow".to_owned()))?,
        process_start_burst_count: u64::try_from(bursts.len()).map_err(|_| {
            StorageError::CorruptData("process-start burst count overflow".to_owned())
        })?,
    };
    if token.is_cancelled() {
        return Err(StorageError::AnalysisCancelled);
    }
    database.persist_process_analysis(
        session_id,
        &analysis,
        &bursts,
        ALGORITHM_VERSION,
        PROCESS_START_BURST_ALGORITHM_VERSION,
        cancellation.as_ref(),
    )?;
    Ok(summary)
}

#[allow(clippy::too_many_arguments)]
fn storage_worker(
    options: StorageServiceOptions,
    event_receiver: Receiver<QueuedEvent>,
    metric_receiver: Receiver<QueuedMetrics>,
    network_event_receiver: Receiver<QueuedNetworkEvent>,
    metric_sender: SyncSender<QueuedMetrics>,
    control_receiver: Receiver<Control>,
    startup_sender: SyncSender<Result<(), StorageError>>,
    stats: Arc<SharedStats>,
    ingress: Arc<Mutex<HashMap<i64, IngressState>>>,
    metric_stats: Arc<SharedMetricStats>,
    network_stats: Arc<SharedNetworkStats>,
    network_live_status: Arc<Mutex<NetworkCollectorLiveStatus>>,
    metric_ingress: Arc<Mutex<HashMap<i64, MetricRunIngress>>>,
) {
    let mut store = match EventStore::open(&options.database_path) {
        Ok(store) => store,
        Err(error) => {
            let _ = startup_sender.send(Err(error));
            return;
        }
    };
    if let Err(error) = std::fs::create_dir_all(&options.etl_directory) {
        let _ = startup_sender.send(Err(StorageError::Io(format!(
            "create ETL archive directory {}: {error}",
            options.etl_directory.display()
        ))));
        return;
    }
    let _ = startup_sender.send(Ok(()));

    let mut batch = Vec::with_capacity(options.batch_size);
    let mut metric_batch = Vec::with_capacity(options.batch_size);
    let mut network_batch = Vec::with_capacity(options.batch_size);
    let mut active: Option<LiveCapture> = None;
    let mut metric_collectors = HashMap::<i64, MetricCollector>::new();
    let mut metric_retention: Option<Duration> = None;
    let mut last_retention = Instant::now();
    let mut retention_pending = false;
    let mut last_flush = Instant::now();
    let mut last_metric_flush = Instant::now();
    let mut metric_batch_samples = 0_usize;
    let mut running = true;
    while running {
        let mut did_work = false;
        while let Ok(control) = control_receiver.try_recv() {
            did_work = true;
            running = handle_control(
                control,
                &options,
                &event_receiver,
                &metric_receiver,
                &network_event_receiver,
                &mut store,
                &mut batch,
                &mut metric_batch,
                &mut network_batch,
                &mut active,
                &stats,
                &ingress,
                &metric_stats,
                &network_stats,
                &network_live_status,
                &metric_ingress,
                &metric_sender,
                &mut metric_collectors,
                &mut metric_retention,
            );
            last_flush = Instant::now();
            metric_batch_samples = metric_batch_sample_count(&metric_batch);
            if metric_batch.is_empty() {
                last_metric_flush = Instant::now();
            }
            if !running {
                break;
            }
        }
        if !running {
            break;
        }

        for _ in 0..options.batch_size {
            match event_receiver.try_recv() {
                Ok(event) => {
                    batch.push(event);
                    did_work = true;
                    if batch.len() >= options.batch_size {
                        flush_events_in_background(&mut store, &mut batch, &stats);
                        last_flush = Instant::now();
                    }
                }
                Err(TryRecvError::Empty | TryRecvError::Disconnected) => break,
            }
        }

        for _ in 0..options.batch_size {
            match network_event_receiver.try_recv() {
                Ok(event) => {
                    network_batch.push(event);
                    did_work = true;
                    if network_batch.len() >= options.batch_size {
                        flush_network_events(&mut store, &mut network_batch, &network_stats);
                        last_flush = Instant::now();
                    }
                }
                Err(TryRecvError::Empty | TryRecvError::Disconnected) => break,
            }
        }

        if let Some(capture) = active.as_mut() {
            // Bound work per worker tick so an always-full ETW collector queue
            // cannot starve stop/query/settings controls.
            for _ in 0..options.batch_size {
                match capture.collector.try_recv() {
                    Ok(event) => {
                        batch.push(QueuedEvent {
                            session_id: capture.session_id,
                            event,
                        });
                        stats.submitted_events.fetch_add(1, Ordering::Relaxed);
                        did_work = true;
                        if batch.len() >= options.batch_size {
                            flush_events_in_background(&mut store, &mut batch, &stats);
                            last_flush = Instant::now();
                        }
                    }
                    Err(TryRecvError::Empty | TryRecvError::Disconnected) => break,
                }
            }
            if let Err(error) =
                drain_file_activity_capture(capture, &mut store, options.batch_size, 1)
            {
                stats.record_error(&error);
            }
            drain_network_capture(
                capture,
                &mut network_batch,
                options.batch_size,
                &mut store,
                &network_stats,
            );
            publish_network_collector_status(capture, &network_live_status, &network_stats, true);
        }

        let mut received_metric_samples = 0_usize;
        for _ in 0..options.batch_size {
            match metric_receiver.try_recv() {
                Ok(metrics) => {
                    metric_stats.release_queued_samples(metrics.samples.len() as u64);
                    let sample_count = metrics.samples.len();
                    received_metric_samples = received_metric_samples.saturating_add(sample_count);
                    metric_batch_samples = metric_batch_samples.saturating_add(sample_count);
                    metric_batch.push(metrics);
                    did_work = true;
                    if metric_batch_samples >= options.batch_size {
                        flush_metrics_in_background(
                            &mut store,
                            &mut metric_batch,
                            &metric_stats,
                            &metric_ingress,
                            options.batch_size,
                        );
                        metric_batch_samples = 0;
                        last_metric_flush = Instant::now();
                    }
                    // Bound metric work per worker tick so a large group batch
                    // cannot delay controls behind many SQLite commits.
                    if received_metric_samples >= options.batch_size {
                        break;
                    }
                }
                Err(TryRecvError::Empty | TryRecvError::Disconnected) => break,
            }
        }
        if metric_batch.is_empty() {
            last_metric_flush = Instant::now();
        }

        if (!batch.is_empty() || !network_batch.is_empty())
            && last_flush.elapsed() >= options.flush_interval
        {
            flush_events_in_background(&mut store, &mut batch, &stats);
            flush_network_events(&mut store, &mut network_batch, &network_stats);
            last_flush = Instant::now();
            did_work = true;
        }
        // Metric flushing has its own deadline. Event/control activity must not
        // indefinitely postpone a pending metric batch.
        if !metric_batch.is_empty() && last_metric_flush.elapsed() >= options.flush_interval {
            flush_metrics_in_background(
                &mut store,
                &mut metric_batch,
                &metric_stats,
                &metric_ingress,
                options.batch_size,
            );
            metric_batch_samples = 0;
            last_metric_flush = Instant::now();
            did_work = true;
        }
        if let Some(retention) = metric_retention {
            if retention_pending || last_retention.elapsed() >= METRIC_RETENTION_INTERVAL {
                match SystemTime::now().checked_sub(retention) {
                    Some(cutoff) => {
                        let outcome = purge_expired_metrics(
                            &mut store,
                            cutoff,
                            METRIC_RETENTION_PURGE_BATCH,
                            METRIC_RETENTION_PURGE_ROW_BUDGET,
                            METRIC_RETENTION_PURGE_TIME_BUDGET,
                        );
                        if outcome.removed > 0 {
                            did_work = true;
                        }
                        let had_error = outcome.first_error.is_some();
                        if let Some(error) = outcome.first_error {
                            metric_stats.record_error(&error);
                        }
                        retention_pending = outcome.more_due && !had_error;
                        if retention_pending {
                            // The per-tick budget ended while a full batch was
                            // still deleted. Continue on the next worker loop
                            // after servicing pending controls/events.
                            did_work = true;
                        } else {
                            last_retention = Instant::now();
                        }
                    }
                    None => {
                        retention_pending = false;
                        last_retention = Instant::now();
                    }
                }
            }
        } else {
            retention_pending = false;
        }
        if !did_work {
            match control_receiver.recv_timeout(CONTROL_POLL_INTERVAL) {
                Ok(control) => {
                    running = handle_control(
                        control,
                        &options,
                        &event_receiver,
                        &metric_receiver,
                        &network_event_receiver,
                        &mut store,
                        &mut batch,
                        &mut metric_batch,
                        &mut network_batch,
                        &mut active,
                        &stats,
                        &ingress,
                        &metric_stats,
                        &network_stats,
                        &network_live_status,
                        &metric_ingress,
                        &metric_sender,
                        &mut metric_collectors,
                        &mut metric_retention,
                    );
                    last_flush = Instant::now();
                    metric_batch_samples = metric_batch_sample_count(&metric_batch);
                    if metric_batch.is_empty() {
                        last_metric_flush = Instant::now();
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    running = false;
                }
            }
        }
    }

    while let Ok(event) = event_receiver.try_recv() {
        batch.push(event);
        if batch.len() >= options.batch_size {
            flush_events_in_background(&mut store, &mut batch, &stats);
        }
    }
    while let Ok(metrics) = metric_receiver.try_recv() {
        metric_stats.release_queued_samples(metrics.samples.len() as u64);
        metric_batch.push(metrics);
        if metric_batch_sample_count(&metric_batch) >= options.batch_size {
            flush_metrics_in_background(
                &mut store,
                &mut metric_batch,
                &metric_stats,
                &metric_ingress,
                options.batch_size,
            );
        }
    }
    while let Ok(network_event) = network_event_receiver.try_recv() {
        network_batch.push(network_event);
        if network_batch.len() >= options.batch_size {
            flush_network_events(&mut store, &mut network_batch, &network_stats);
        }
    }
    flush_network_events(&mut store, &mut network_batch, &network_stats);
    // A process shutdown can happen before the UI has requested a normal stop.
    // Mark still-recording monitor runs interrupted after all accepted metrics drain.
    flush_metrics_in_background(
        &mut store,
        &mut metric_batch,
        &metric_stats,
        &metric_ingress,
        options.batch_size,
    );
    if let Err(error) = stop_active_metric_runs(
        &mut store,
        &mut metric_batch,
        &metric_receiver,
        &options,
        &metric_stats,
        &metric_ingress,
        &mut metric_collectors,
    ) {
        metric_stats.record_error(&error);
    }
    if let Err(error) = stop_active_capture(
        &mut store,
        &mut batch,
        &mut network_batch,
        &mut active,
        &options,
        &stats,
        &network_stats,
        &network_live_status,
        &ingress,
    ) {
        eprintln!("TraceLens storage worker shutdown could not stop live capture: {error}");
    }
    flush_events_in_background(&mut store, &mut batch, &stats);
    flush_network_events(&mut store, &mut network_batch, &network_stats);
    if let Err(error) = store.checkpoint() {
        stats.record_error(error);
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_control(
    control: Control,
    options: &StorageServiceOptions,
    event_receiver: &Receiver<QueuedEvent>,
    metric_receiver: &Receiver<QueuedMetrics>,
    network_event_receiver: &Receiver<QueuedNetworkEvent>,
    store: &mut EventStore,
    batch: &mut Vec<QueuedEvent>,
    metric_batch: &mut Vec<QueuedMetrics>,
    network_batch: &mut Vec<QueuedNetworkEvent>,
    active: &mut Option<LiveCapture>,
    stats: &Arc<SharedStats>,
    ingress: &Arc<Mutex<HashMap<i64, IngressState>>>,
    metric_stats: &Arc<SharedMetricStats>,
    network_stats: &Arc<SharedNetworkStats>,
    network_live_status: &Arc<Mutex<NetworkCollectorLiveStatus>>,
    metric_ingress: &Arc<Mutex<HashMap<i64, MetricRunIngress>>>,
    metric_sender: &SyncSender<QueuedMetrics>,
    metric_collectors: &mut HashMap<i64, MetricCollector>,
    metric_retention: &mut Option<Duration>,
) -> bool {
    match control {
        Control::CreateSession { name, response } => {
            let result = store
                .create_session(&name, SystemTime::now(), None)
                .and_then(|session_id| {
                    ingress
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .insert(
                            session_id,
                            IngressState {
                                accepting_events: true,
                                live_session: false,
                                queue_drops: 0,
                            },
                        );
                    store.get_session(session_id)
                });
            let _ = response.send(result);
        }
        Control::StartLive {
            name,
            collector_queue_capacity,
            response,
        } => {
            let result = start_live_capture(
                name,
                collector_queue_capacity,
                options,
                store,
                active,
                ingress,
                network_live_status,
                network_stats,
            );
            let _ = response.send(result);
        }
        Control::StopLive {
            session_id,
            response,
        } => {
            // Accumulate pre-stop drain/flush errors but always run the capture
            // teardown and terminal session update.
            let mut errors = Vec::new();
            if let Err(error) = drain_event_receiver(
                event_receiver,
                batch,
                options.batch_size,
                barrier_drain_limit(options),
                store,
                stats,
            ) {
                errors.push(format!("drain queued events before stop: {error}"));
            }
            if let Err(error) = drain_network_event_receiver(
                network_event_receiver,
                network_batch,
                options.batch_size,
                barrier_drain_limit(options),
                store,
                network_stats,
            ) {
                errors.push(format!("drain queued network events before stop: {error}"));
            }
            let result = stop_live_capture(
                session_id,
                store,
                batch,
                network_batch,
                active,
                options,
                stats,
                network_stats,
                network_live_status,
                ingress,
                errors,
            );
            let _ = response.send(result);
        }
        Control::QueryFileActivity { query, response } => {
            let result = drain_active_file_activity(active, store, options.batch_size)
                .and_then(|()| store.query_file_activity(&query));
            let _ = response.send(result);
        }
        Control::QueryFileActivityRankings { query, response } => {
            let result = drain_active_file_activity(active, store, options.batch_size)
                .and_then(|()| store.query_file_activity_rankings(&query));
            let _ = response.send(result);
        }
        Control::QueryNetworkEvents { query, response } => {
            let result = drain_network_event_receiver(
                network_event_receiver,
                network_batch,
                options.batch_size,
                query_drain_limit(options),
                store,
                network_stats,
            )
            .and_then(|()| store.query_network_events(&query));
            let _ = response.send(result);
        }
        Control::QueryNetworkConnections { query, response } => {
            let result = drain_network_event_receiver(
                network_event_receiver,
                network_batch,
                options.batch_size,
                query_drain_limit(options),
                store,
                network_stats,
            )
            .and_then(|()| store.query_network_connections(&query));
            let _ = response.send(result);
        }
        Control::QueryNetworkProcessRanking { query, response } => {
            let result = drain_network_event_receiver(
                network_event_receiver,
                network_batch,
                options.batch_size,
                query_drain_limit(options),
                store,
                network_stats,
            )
            .and_then(|()| store.query_network_process_ranking(&query));
            let _ = response.send(result);
        }
        Control::QueryNetworkAnomalies { query, response } => {
            let result = drain_network_event_receiver(
                network_event_receiver,
                network_batch,
                options.batch_size,
                query_drain_limit(options),
                store,
                network_stats,
            )
            .and_then(|()| store.query_network_anomalies(&query));
            let _ = response.send(result);
        }
        Control::RecordNetworkStatistics {
            session_id,
            statistics,
            response,
        } => {
            let _ =
                response.send(store.upsert_network_collection_statistics(session_id, &statistics));
        }
        Control::GetNetworkStatistics {
            session_id,
            response,
        } => {
            let _ = response.send(store.get_network_collection_statistics(session_id));
        }
        Control::GetUsnJournalState {
            volume_id,
            response,
        } => {
            let _ = response.send(store.get_usn_journal_state(&volume_id));
        }
        Control::ListUsnJournalStates { limit, response } => {
            let _ = response.send(store.list_usn_journal_states(limit));
        }
        Control::SyncUsnJournal {
            volume_root,
            response,
        } => {
            let result = sync_usn_journal_once(&volume_root, store);
            let _ = response.send(result);
        }
        Control::FinishSession {
            session_id,
            state,
            statistics,
            response,
        } => {
            let result = if active
                .as_ref()
                .is_some_and(|capture| capture.session_id == session_id)
            {
                Err(StorageError::Configuration(
                    "stop a live ETW capture with stop_live_session before finishing it".to_owned(),
                ))
            } else {
                let mut errors = Vec::new();
                if let Err(error) = drain_event_receiver(
                    event_receiver,
                    batch,
                    options.batch_size,
                    barrier_drain_limit(options),
                    store,
                    stats,
                ) {
                    errors.push(format!("drain queued events before finish: {error}"));
                }
                if let Err(error) = drain_network_event_receiver(
                    network_event_receiver,
                    network_batch,
                    options.batch_size,
                    barrier_drain_limit(options),
                    store,
                    network_stats,
                ) {
                    errors.push(format!(
                        "drain queued network events before finish: {error}"
                    ));
                }
                let mut statistics = statistics;
                statistics.storage_queue_drops = statistics
                    .storage_queue_drops
                    .saturating_add(session_queue_drops(ingress, session_id));
                let (state, statistics) = if errors.is_empty() {
                    (state, statistics)
                } else {
                    let message = errors.join("; ");
                    statistics.last_error = Some(match statistics.last_error.take() {
                        Some(existing) => format!("{existing}; {message}"),
                        None => message,
                    });
                    (SessionState::Failed, statistics)
                };
                store
                    .finish_session(session_id, state, SystemTime::now(), &statistics)
                    .and_then(|()| store.get_session(session_id))
            };
            let _ = response.send(result);
        }
        Control::QueryEvents { query, response } => {
            let result = drain_event_receiver(
                event_receiver,
                batch,
                options.batch_size,
                query_drain_limit(options),
                store,
                stats,
            )
            .and_then(|()| store.query_events(&query));
            let _ = response.send(result);
        }
        Control::QueryEventById {
            session_id,
            event_id,
            response,
        } => {
            let result = drain_event_receiver(
                event_receiver,
                batch,
                options.batch_size,
                query_drain_limit(options),
                store,
                stats,
            )
            .and_then(|()| store.query_event_by_id(session_id, event_id));
            let _ = response.send(result);
        }
        Control::QueryRelations { query, response } => {
            let _ = response.send(store.query_relations(&query));
        }
        Control::QueryProcessInstances { query, response } => {
            let _ = response.send(store.query_process_instances(&query));
        }
        Control::QueryUnmatchedExitEventIds { query, response } => {
            let _ = response.send(store.query_unmatched_exit_event_ids(&query));
        }
        Control::QueryUnmatchedExits { query, response } => {
            let _ = response.send(store.query_unmatched_exits(&query));
        }
        Control::QueryProcessStartBursts { query, response } => {
            let _ = response.send(store.query_process_start_bursts(&query));
        }
        Control::CreateMonitorRun { name, response } => {
            let result = store
                .create_monitor_run(&name, SystemTime::now())
                .and_then(|run_id| {
                    metric_ingress
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .insert(
                            run_id,
                            MetricRunIngress {
                                accepting_samples: true,
                                accepting_external: true,
                                queue_drops: 0,
                                write_dropped_samples: 0,
                            },
                        );
                    store.get_monitor_run(run_id)
                });
            let _ = response.send(result);
        }
        Control::StartMetricRun {
            name,
            factory,
            schedule,
            response,
        } => {
            let result = store
                .create_monitor_run(&name, SystemTime::now())
                .and_then(|run_id| {
                    metric_ingress
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .insert(
                            run_id,
                            MetricRunIngress {
                                accepting_samples: true,
                                accepting_external: true,
                                queue_drops: 0,
                                write_dropped_samples: 0,
                            },
                        );
                    let submit_sender = metric_sender.clone();
                    let submit_stats = Arc::clone(metric_stats);
                    let submit_ingress = Arc::clone(metric_ingress);
                    let submit_sample_limit = metric_queue_sample_limit(options);
                    match MetricCollector::start_with_factory(
                        run_id,
                        factory,
                        schedule,
                        move |run_id, samples| {
                            submit_metric_batch(
                                run_id,
                                samples,
                                &submit_sender,
                                &submit_stats,
                                &submit_ingress,
                                true,
                                submit_sample_limit,
                            )
                            .map_err(|error| {
                                let message = error.to_string();
                                if matches!(&error, MetricIngestError::QueueFull { .. }) {
                                    MetricSubmitError::Backpressure(message)
                                } else {
                                    MetricSubmitError::Fatal(message)
                                }
                            })
                        },
                    ) {
                        Ok(collector) => {
                            metric_collectors.insert(run_id, collector);
                            store.get_monitor_run(run_id)
                        }
                        Err(error) => {
                            let message = format!("start metric sampler: {error}");
                            if let Some(run) = metric_ingress
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .get_mut(&run_id)
                            {
                                run.accepting_samples = false;
                                run.accepting_external = false;
                            }
                            let finish_result = store.finish_monitor_run(
                                run_id,
                                MonitorRunState::Failed,
                                SystemTime::now(),
                                0,
                                Some(&message),
                            );
                            if let Err(finish_error) = finish_result {
                                Err(StorageError::Configuration(format!(
                                    "{message}; finishing the failed monitor run also failed: {finish_error}"
                                )))
                            } else {
                                Err(StorageError::Configuration(message))
                            }
                        }
                    }
                });
            let _ = response.send(result);
        }
        Control::CreateProfilerRun {
            name,
            depth,
            config_json,
            response,
        } => {
            let result = store
                .create_profiler_run(&name, &depth, &config_json, SystemTime::now())
                .and_then(|run_id| store.get_profiler_run(run_id));
            let _ = response.send(result);
        }
        Control::InsertProfilerSamples {
            run_id,
            samples,
            response,
        } => {
            let _ = response.send(store.insert_profiler_samples(run_id, &samples));
        }
        Control::FinishProfilerRun {
            run_id,
            state,
            dropped_samples,
            stats_json,
            last_error,
            response,
        } => {
            let result = store
                .finish_profiler_run(
                    run_id,
                    state,
                    SystemTime::now(),
                    dropped_samples,
                    &stats_json,
                    last_error.as_deref(),
                )
                .and_then(|()| store.get_profiler_run(run_id));
            let _ = response.send(result);
        }
        Control::ListProfilerRuns { limit, response } => {
            let _ = response.send(store.list_profiler_runs(limit));
        }
        Control::GetProfilerRun { run_id, response } => {
            let _ = response.send(store.get_profiler_run(run_id));
        }
        Control::QueryProfilerSamples { query, response } => {
            let _ = response.send(store.query_profiler_samples(&query));
        }
        Control::StopMetricRun { run_id, response } => {
            let result = stop_metric_run_worker(
                run_id,
                metric_receiver,
                store,
                metric_batch,
                options.batch_size,
                barrier_drain_limit(options),
                metric_stats,
                metric_ingress,
                metric_collectors,
            );
            let _ = response.send(result);
        }
        Control::FinishMonitorRun {
            run_id,
            state,
            last_error,
            source_drops,
            response,
        } => {
            let (state, last_error, source_drops) = match metric_collectors.remove(&run_id) {
                Some(mut collector) => {
                    collector.request_stop();
                    match collector.join() {
                        Ok(collector_stats) => {
                            let collector_drops = collector_stats
                                .samples_dropped
                                .saturating_add(collector_stats.source_records_rejected);
                            metric_stats
                                .dropped_samples
                                .fetch_add(collector_drops, Ordering::Relaxed);
                            (
                                state,
                                last_error.or(collector_stats.last_error),
                                source_drops.saturating_add(collector_drops),
                            )
                        }
                        Err(error) => (
                            MonitorRunState::Failed,
                            Some(error.to_string()),
                            source_drops,
                        ),
                    }
                }
                None => (state, last_error, source_drops),
            };
            let result = finish_metric_run_worker(
                run_id,
                state,
                last_error,
                source_drops,
                metric_receiver,
                store,
                metric_batch,
                options.batch_size,
                barrier_drain_limit(options),
                metric_stats,
                metric_ingress,
            );
            let _ = response.send(result);
        }
        Control::ListMonitorRuns { limit, response } => {
            let _ = response.send(store.list_monitor_runs(limit));
        }
        Control::GetMonitorRun { run_id, response } => {
            let result = drain_metric_receiver(
                metric_receiver,
                metric_batch,
                options.batch_size,
                query_drain_limit(options),
                store,
                metric_stats,
                metric_ingress,
            )
            .and_then(|()| store.get_monitor_run(run_id));
            let _ = response.send(result);
        }
        Control::QueryMetrics { query, response } => {
            let result = drain_metric_receiver(
                metric_receiver,
                metric_batch,
                options.batch_size,
                query_drain_limit(options),
                store,
                metric_stats,
                metric_ingress,
            )
            .and_then(|()| store.query_metrics(&query));
            let _ = response.send(result);
        }
        Control::PurgeMetrics {
            cutoff,
            limit,
            response,
        } => {
            let _ = response.send(store.purge_metrics_before(cutoff, limit));
        }
        Control::SetMetricRetention {
            retention,
            response,
        } => {
            if retention.is_some_and(|value| value.is_zero()) {
                let _ = response.send(Err(StorageError::InvalidInput(
                    "metric retention must be greater than zero or disabled".to_owned(),
                )));
            } else {
                *metric_retention = retention;
                let _ = response.send(Ok(()));
            }
        }
        Control::UpsertRuleDefinition { rule, response } => {
            let _ = response.send(store.upsert_rule_definition(&rule));
        }
        Control::ListRuleDefinitions {
            enabled_only,
            limit,
            response,
        } => {
            let _ = response.send(store.list_rule_definitions(enabled_only, limit));
        }
        Control::CreateDiagnosticTask {
            scenario_id,
            timeout,
            response,
        } => {
            let _ = response.send(store.create_diagnostic_task(&scenario_id, timeout));
        }
        Control::UpdateDiagnosticTask { update, response } => {
            let _ = response.send(store.update_diagnostic_task(&update));
        }
        Control::GetDiagnosticTask { task_id, response } => {
            let _ = response.send(store.get_diagnostic_task(task_id));
        }
        Control::ListDiagnosticTasks {
            before,
            limit,
            response,
        } => {
            let _ = response.send(store.list_diagnostic_tasks(before, limit));
        }
        Control::CreateDiagnosticHistory { input, response } => {
            let _ = response.send(store.create_diagnostic_history(&input));
        }
        Control::CreateDiagnosticHistoryFromReport {
            input,
            report,
            response,
        } => {
            let _ = response.send(store.create_diagnostic_history_from_report(&input, report));
        }
        Control::UpdateDiagnosticHistory { update, response } => {
            let _ = response.send(store.update_diagnostic_history(&update));
        }
        Control::GetDiagnosticHistory {
            history_id,
            response,
        } => {
            let _ = response.send(store.get_diagnostic_history(history_id));
        }
        Control::GetDiagnosticHistoryReport {
            history_id,
            response,
        } => {
            let _ = response.send(store.get_diagnostic_history_report(history_id));
        }
        Control::SearchDiagnosticHistory { query, response } => {
            let _ = response.send(store.search_diagnostic_history(&query));
        }
        Control::DeleteDiagnosticHistory {
            history_id,
            response,
        } => {
            let _ = response.send(store.delete_diagnostic_history(history_id));
        }
        Control::SaveKnowledgeCase { input, response } => {
            let _ = response.send(store.save_knowledge_case(&input));
        }
        Control::GetKnowledgeCase { case_id, response } => {
            let _ = response.send(store.get_knowledge_case(case_id));
        }
        Control::ArchiveKnowledgeCase {
            case_id,
            archived,
            response,
        } => {
            let _ = response.send(store.archive_knowledge_case(case_id, archived));
        }
        Control::SearchKnowledgeCases { query, response } => {
            let _ = response.send(store.search_knowledge_cases(&query));
        }
        Control::RecordKnowledgeExport { input, response } => {
            let _ = response.send(store.record_knowledge_export(&input));
        }
        Control::ListKnowledgeExports {
            before,
            limit,
            response,
        } => {
            let _ = response.send(store.list_knowledge_exports(before, limit));
        }
        Control::SaveRuleExecution {
            task_id,
            execution,
            response,
        } => {
            let _ = response.send(store.save_rule_execution(task_id, &execution));
        }
        Control::ListRuleExecutions {
            task_id,
            limit,
            response,
        } => {
            let _ = response.send(store.list_rule_executions(task_id, limit));
        }
        Control::GetSession {
            session_id,
            response,
        } => {
            let result = drain_event_receiver(
                event_receiver,
                batch,
                options.batch_size,
                query_drain_limit(options),
                store,
                stats,
            )
            .and_then(|()| store.get_session(session_id));
            let _ = response.send(result);
        }
        Control::ListSessions {
            before,
            limit,
            response,
        } => {
            let result = store
                .list_sessions_page(before, limit)
                .and_then(|mut sessions| {
                    if let Some(capture) = active.as_ref()
                        && let Some(session) = sessions
                            .iter_mut()
                            .find(|session| session.session_id == capture.session_id)
                    {
                        let collector_stats = capture.collector.stats().map_err(|error| {
                            StorageError::Etw(format!(
                                "read live collector statistics for session {}: {error}",
                                capture.session_id
                            ))
                        })?;
                        apply_live_statistics(
                            session,
                            &collector_stats,
                            capture
                                .storage_queue_drops
                                .saturating_add(capture.file_storage_drops),
                        );
                        let file_stats =
                            capture.file_activity_collector.stats().map_err(|error| {
                                StorageError::Etw(format!(
                                    "read live FileIo statistics for session {}: {error}",
                                    capture.session_id
                                ))
                            })?;
                        session.etw_events_lost = session
                            .etw_events_lost
                            .saturating_add(u64::from(file_stats.etw_events_lost));
                        session.etw_log_buffers_lost = session
                            .etw_log_buffers_lost
                            .saturating_add(u64::from(file_stats.log_buffers_lost));
                        session.etw_realtime_buffers_lost = session
                            .etw_realtime_buffers_lost
                            .saturating_add(u64::from(file_stats.realtime_buffers_lost));
                        session.collector_queue_drops = session
                            .collector_queue_drops
                            .saturating_add(file_stats.queue_drops);
                        session.decode_errors = session
                            .decode_errors
                            .saturating_add(file_stats.decode_errors);
                        session.callback_panics = session
                            .callback_panics
                            .saturating_add(file_stats.callback_panics);
                        if session.last_error.is_none() {
                            session.last_error = file_stats.last_error;
                        }
                    }
                    Ok(sessions)
                });
            let _ = response.send(result);
        }
        Control::ReloadEtl {
            name,
            path,
            response,
        } => {
            let result = if active.is_some() {
                Err(StorageError::Configuration(
                    "ETL replay is unavailable while a live ETW recording is active".to_owned(),
                ))
            } else {
                reload_etl(name, path, store, options)
            };
            let _ = response.send(result);
        }
        Control::Flush { response } => {
            let result = drain_event_receiver(
                event_receiver,
                batch,
                options.batch_size,
                barrier_drain_limit(options),
                store,
                stats,
            )
            .and_then(|()| {
                drain_network_event_receiver(
                    network_event_receiver,
                    network_batch,
                    options.batch_size,
                    barrier_drain_limit(options),
                    store,
                    network_stats,
                )
            })
            .and_then(|()| {
                drain_metric_receiver(
                    metric_receiver,
                    metric_batch,
                    options.batch_size,
                    barrier_drain_limit(options),
                    store,
                    metric_stats,
                    metric_ingress,
                )
            })
            .map(|()| stats.snapshot());
            let _ = response.send(result);
        }
        Control::Shutdown { response } => {
            let drain_result = drain_event_receiver(
                event_receiver,
                batch,
                options.batch_size,
                barrier_drain_limit(options),
                store,
                stats,
            );
            let network_drain_result = drain_network_event_receiver(
                network_event_receiver,
                network_batch,
                options.batch_size,
                barrier_drain_limit(options),
                store,
                network_stats,
            );
            let stop_result = stop_active_capture(
                store,
                batch,
                network_batch,
                active,
                options,
                stats,
                network_stats,
                network_live_status,
                ingress,
            );
            let metric_drain_result = drain_metric_receiver(
                metric_receiver,
                metric_batch,
                options.batch_size,
                barrier_drain_limit(options),
                store,
                metric_stats,
                metric_ingress,
            );
            let result = drain_result
                .and(stop_result)
                .and(network_drain_result)
                .and(metric_drain_result)
                .and_then(|()| store.checkpoint());
            if let Some(response) = response {
                let _ = response.send(result);
            }
            return false;
        }
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn start_live_capture(
    name: String,
    collector_queue_capacity: Option<usize>,
    options: &StorageServiceOptions,
    store: &mut EventStore,
    active: &mut Option<LiveCapture>,
    ingress: &Arc<Mutex<HashMap<i64, IngressState>>>,
    network_live_status: &Arc<Mutex<NetworkCollectorLiveStatus>>,
    network_stats: &Arc<SharedNetworkStats>,
) -> Result<StoredSession, StorageError> {
    if active.is_some() {
        return Err(StorageError::Configuration(
            "a live ETW recording is already active".to_owned(),
        ));
    }
    let session_id = store.create_session(&name, SystemTime::now(), None)?;
    let etl_path = options
        .etl_directory
        .join(format!("trace-session-{session_id}.etl"));
    if let Err(error) = store.set_etl_path(session_id, &etl_path) {
        let statistics = SessionStatistics {
            last_error: Some(error.to_string()),
            ..SessionStatistics::default()
        };
        let _ = store.finish_session(
            session_id,
            SessionState::Failed,
            SystemTime::now(),
            &statistics,
        );
        return Err(error);
    }
    let collector_queue_capacity =
        collector_queue_capacity.unwrap_or(options.collector_queue_capacity);
    match FileActivityCollector::start(collector_queue_capacity) {
        Ok(mut file_activity_collector) => {
            let collector = match ProcessCollector::start_with_etl(
                collector_queue_capacity,
                Some(etl_path),
            ) {
                Ok(collector) => collector,
                Err(error) => {
                    let cleanup = file_activity_collector.stop().err();
                    let message = match cleanup {
                        Some(cleanup) => format!(
                            "start process ETW collector: {error}; stop FileIo collector after startup failure: {cleanup}"
                        ),
                        None => error.to_string(),
                    };
                    let statistics = SessionStatistics {
                        last_error: Some(message.clone()),
                        ..SessionStatistics::default()
                    };
                    store.finish_session(
                        session_id,
                        SessionState::Failed,
                        SystemTime::now(),
                        &statistics,
                    )?;
                    return Err(StorageError::Etw(message));
                }
            };
            let (network_collector, network_start_error) =
                match NetworkCollector::start(collector_queue_capacity) {
                    Ok(collector) => (Some(collector), None),
                    Err(error) => (None, Some(error.to_string())),
                };
            let network_available = network_collector.is_some();
            let network_last_error = network_start_error.clone();
            *active = Some(LiveCapture {
                session_id,
                collector,
                file_activity_collector,
                network_collector,
                network_start_error,
                file_storage_drops: 0,
                storage_queue_drops: 0,
                network_storage_baseline: network_stats.snapshot(),
            });
            *network_live_status
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = NetworkCollectorLiveStatus {
                session_id: Some(session_id),
                available: network_available,
                running: network_available,
                storage: network_stats.snapshot(),
                updated_at: Some(SystemTime::now()),
                last_error: network_last_error,
                ..NetworkCollectorLiveStatus::default()
            };
            ingress
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(
                    session_id,
                    IngressState {
                        accepting_events: true,
                        live_session: true,
                        queue_drops: 0,
                    },
                );
            store.get_session(session_id)
        }
        Err(error) => {
            let statistics = SessionStatistics {
                last_error: Some(error.to_string()),
                ..SessionStatistics::default()
            };
            store.finish_session(
                session_id,
                SessionState::Failed,
                SystemTime::now(),
                &statistics,
            )?;
            Err(StorageError::Etw(error.to_string()))
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn stop_live_capture(
    session_id: i64,
    store: &mut EventStore,
    batch: &mut Vec<QueuedEvent>,
    network_batch: &mut Vec<QueuedNetworkEvent>,
    active: &mut Option<LiveCapture>,
    options: &StorageServiceOptions,
    stats: &Arc<SharedStats>,
    network_stats: &Arc<SharedNetworkStats>,
    network_live_status: &Arc<Mutex<NetworkCollectorLiveStatus>>,
    ingress: &Arc<Mutex<HashMap<i64, IngressState>>>,
    initial_errors: Vec<String>,
) -> Result<StoredSession, StorageError> {
    let Some(mut capture) = active.take() else {
        return Err(StorageError::Configuration(
            "no live ETW recording is active".to_owned(),
        ));
    };
    if capture.session_id != session_id {
        *active = Some(capture);
        return Err(StorageError::Configuration(format!(
            "live recording session does not match requested session {session_id}"
        )));
    }

    let mut errors = initial_errors;
    // Preserve the last in-memory network counters in case the native stop
    // query fails after closing the ETW session.
    let pre_stop_network_stats = capture
        .network_collector
        .as_ref()
        .and_then(|collector| collector.stats().ok());
    let previous_live_network_stats = {
        let status = network_live_status
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (status.session_id == Some(session_id)).then(|| status.collector.clone())
    };
    let network_collector_result = capture
        .network_collector
        .as_mut()
        .map(NetworkCollector::stop);
    let collector_result = capture.collector.stop();
    let file_collector_result = capture.file_activity_collector.stop();

    // Every failure is accumulated so teardown and session finalization always
    // complete with accurate loss counters and a terminal state.
    let mut process_batch_failures = 0_usize;
    let mut first_process_batch_error = None;
    while let Ok(event) = capture.collector.try_recv() {
        batch.push(QueuedEvent { session_id, event });
        stats.submitted_events.fetch_add(1, Ordering::Relaxed);
        if batch.len() >= options.batch_size
            && let Err(error) = flush_events(store, batch, stats)
        {
            process_batch_failures += 1;
            if first_process_batch_error.is_none() {
                first_process_batch_error = Some(error);
            }
        }
    }
    if let Some(error) = first_process_batch_error {
        errors.push(format!(
            "persist queued process events ({process_batch_failures} failed batch(es)): {error}"
        ));
    }
    if let Err(error) = flush_events(store, batch, stats) {
        errors.push(format!("persist queued process events: {error}"));
    }

    let mut network_batch_failures = 0_usize;
    let mut first_network_batch_error = None;
    if let Some(collector) = capture.network_collector.as_ref() {
        while let Ok(event) = collector.try_recv() {
            network_batch.push(QueuedNetworkEvent { session_id, event });
            network_stats
                .submitted_events
                .fetch_add(1, Ordering::Relaxed);
            if network_batch.len() >= options.batch_size
                && let Err(error) = flush_network_batch(store, network_batch, network_stats)
            {
                network_batch_failures += 1;
                if first_network_batch_error.is_none() {
                    first_network_batch_error = Some(error);
                }
            }
        }
    }
    if let Some(error) = first_network_batch_error {
        errors.push(format!(
            "persist queued network events ({network_batch_failures} failed batch(es)): {error}"
        ));
    }
    if let Err(error) = flush_network_batch(store, network_batch, network_stats) {
        errors.push(format!("persist queued network events: {error}"));
    }

    let file_flush_result =
        drain_file_activity_capture(&mut capture, store, options.batch_size, usize::MAX);

    let process_stats = match collector_result {
        Ok(value) => Some(value),
        Err(error) => {
            errors.push(format!("stop process collector: {error}"));
            None
        }
    };
    let file_stats = match file_collector_result {
        Ok(value) => Some(value),
        Err(error) => {
            errors.push(format!("stop FileIo collector: {error}"));
            None
        }
    };
    let network_collector_stats = match network_collector_result {
        Some(Ok(value)) => Some(value),
        Some(Err(error)) => {
            errors.push(format!("stop network collector: {error}"));
            None
        }
        None => None,
    };
    if let Err(error) = file_flush_result {
        errors.push(format!("persist queued FileIo events: {error}"));
    }
    let final_network_stats = network_collector_stats
        .or_else(|| {
            capture
                .network_collector
                .as_ref()
                .and_then(|collector| collector.stats().ok())
        })
        .or(pre_stop_network_stats)
        .or(previous_live_network_stats)
        .unwrap_or_default();
    let storage_delta =
        network_storage_delta(network_stats.snapshot(), &capture.network_storage_baseline);
    let network_statistics = NetworkCollectionStatistics {
        etw_events_lost: u64::from(final_network_stats.etw_events_lost),
        etw_log_buffers_lost: u64::from(final_network_stats.etw_log_buffers_lost),
        etw_realtime_buffers_lost: u64::from(final_network_stats.etw_realtime_buffers_lost),
        callbacks_seen: final_network_stats
            .kernel_network_callbacks_seen
            .saturating_add(final_network_stats.tcpip_callbacks_seen),
        queue_dropped_events: final_network_stats.queue_dropped_events,
        queue_saturated_events: final_network_stats.queue_saturated_events,
        consumer_disconnected_drops: final_network_stats.consumer_disconnected_drops,
        decode_errors: final_network_stats.decode_errors,
        callback_panics: final_network_stats.callback_panics,
        storage_queue_drops: storage_delta.dropped_events,
        storage_write_failed_events: storage_delta.write_failed_events,
        last_decode_error: final_network_stats
            .last_decode_error
            .clone()
            .or_else(|| capture.network_start_error.clone()),
        last_storage_error: storage_delta.last_error.clone(),
    };
    if let Err(error) = store.upsert_network_collection_statistics(session_id, &network_statistics)
    {
        errors.push(format!("persist network collector statistics: {error}"));
    }
    let mut combined = process_stats.clone().unwrap_or_default();
    if let Some(file) = file_stats.as_ref() {
        combined.etw_events_lost = combined
            .etw_events_lost
            .saturating_add(file.etw_events_lost);
        combined.etw_log_buffers_lost = combined
            .etw_log_buffers_lost
            .saturating_add(file.log_buffers_lost);
        combined.etw_realtime_buffers_lost = combined
            .etw_realtime_buffers_lost
            .saturating_add(file.realtime_buffers_lost);
        combined.queue_dropped_events = combined
            .queue_dropped_events
            .saturating_add(file.queue_drops);
        combined.decode_errors = combined.decode_errors.saturating_add(file.decode_errors);
        combined.callback_panics = combined
            .callback_panics
            .saturating_add(file.callback_panics);
        if combined.last_decode_error.is_none() {
            combined.last_decode_error = file.last_error.clone();
        }
    }
    if combined.last_decode_error.is_none() {
        combined.last_decode_error = network_statistics.last_decode_error.clone();
    }
    let state = if errors.is_empty() {
        SessionState::Completed
    } else {
        SessionState::Failed
    };
    let mut statistics = session_statistics(&combined, capture.storage_queue_drops);
    statistics.storage_queue_drops = statistics
        .storage_queue_drops
        .saturating_add(capture.file_storage_drops);
    if !errors.is_empty() {
        let mut message = errors.join("; ");
        if let Some(decode_error) = combined.last_decode_error.as_deref() {
            message.push_str("; ");
            message.push_str(decode_error);
        }
        statistics.last_error = Some(message);
    }
    *network_live_status
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = NetworkCollectorLiveStatus {
        session_id: Some(session_id),
        available: capture.network_start_error.is_none(),
        running: false,
        collector: final_network_stats,
        storage: network_stats.snapshot(),
        updated_at: Some(SystemTime::now()),
        last_error: capture
            .network_start_error
            .clone()
            .or_else(|| network_statistics.last_decode_error.clone())
            .or_else(|| network_statistics.last_storage_error.clone()),
    };
    statistics.storage_queue_drops = statistics
        .storage_queue_drops
        .saturating_add(session_queue_drops(ingress, session_id));
    store.finish_session(session_id, state, SystemTime::now(), &statistics)?;
    store.get_session(session_id)
}

#[allow(clippy::too_many_arguments)]
fn stop_active_capture(
    store: &mut EventStore,
    batch: &mut Vec<QueuedEvent>,
    network_batch: &mut Vec<QueuedNetworkEvent>,
    active: &mut Option<LiveCapture>,
    options: &StorageServiceOptions,
    stats: &Arc<SharedStats>,
    network_stats: &Arc<SharedNetworkStats>,
    network_live_status: &Arc<Mutex<NetworkCollectorLiveStatus>>,
    ingress: &Arc<Mutex<HashMap<i64, IngressState>>>,
) -> Result<(), StorageError> {
    if let Some(capture) = active.as_ref()
        && let Err(error) = stop_live_capture(
            capture.session_id,
            store,
            batch,
            network_batch,
            active,
            options,
            stats,
            network_stats,
            network_live_status,
            ingress,
            Vec::new(),
        )
    {
        stats.record_error(&error);
        return Err(error);
    }
    Ok(())
}

fn drain_active_file_activity(
    active: &mut Option<LiveCapture>,
    store: &mut EventStore,
    batch_size: usize,
) -> Result<(), StorageError> {
    if let Some(capture) = active.as_mut() {
        drain_file_activity_capture(capture, store, batch_size, 1)
    } else {
        Ok(())
    }
}

fn drain_file_activity_capture(
    capture: &mut LiveCapture,
    store: &mut EventStore,
    batch_size: usize,
    max_batches: usize,
) -> Result<(), StorageError> {
    let mut first_error = None;
    let mut batches_drained = 0;
    loop {
        let mut batch = Vec::with_capacity(batch_size);
        while batch.len() < batch_size {
            match capture.file_activity_collector.try_recv() {
                Ok(event) => batch.push(event),
                Err(TryRecvError::Empty | TryRecvError::Disconnected) => break,
            }
        }
        if batch.is_empty() {
            break;
        }
        let count = batch.len() as u64;
        match store.insert_file_activity(Some(capture.session_id), &batch) {
            Ok(_) => {}
            Err(error) => {
                capture.file_storage_drops = capture.file_storage_drops.saturating_add(count);
                if first_error.is_none() {
                    first_error = Some(error);
                }
            }
        }
        batches_drained += 1;
        // Bound work per worker tick so an always-full ETW queue cannot starve
        // stop/query/settings controls. Remaining events are drained next tick.
        if batches_drained >= max_batches {
            break;
        }
    }
    first_error.map_or(Ok(()), Err)
}

fn drain_network_capture(
    capture: &LiveCapture,
    batch: &mut Vec<QueuedNetworkEvent>,
    batch_size: usize,
    store: &mut EventStore,
    stats: &Arc<SharedNetworkStats>,
) {
    let Some(collector) = capture.network_collector.as_ref() else {
        return;
    };
    for _ in 0..batch_size {
        match collector.try_recv() {
            Ok(event) => {
                batch.push(QueuedNetworkEvent {
                    session_id: capture.session_id,
                    event,
                });
                stats.submitted_events.fetch_add(1, Ordering::Relaxed);
                if batch.len() >= batch_size {
                    flush_network_events(store, batch, stats);
                }
            }
            Err(TryRecvError::Empty | TryRecvError::Disconnected) => break,
        }
    }
}

fn publish_network_collector_status(
    capture: &LiveCapture,
    shared_status: &Arc<Mutex<NetworkCollectorLiveStatus>>,
    storage_stats: &Arc<SharedNetworkStats>,
    running: bool,
) {
    let (available, collector, last_error) = match capture.network_collector.as_ref() {
        Some(network_collector) => match network_collector.stats() {
            Ok(collector) => (true, collector.clone(), collector.last_decode_error),
            Err(error) => {
                // Keep the last successful in-memory snapshot for this session
                // instead of publishing zeroed loss counters and resetting the
                // UI callback-rate window on a transient stats query failure.
                let previous = shared_status
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let collector = if previous.session_id == Some(capture.session_id) {
                    previous.collector.clone()
                } else {
                    NetworkCollectorStats::default()
                };
                (true, collector, Some(error.to_string()))
            }
        },
        None => (
            false,
            NetworkCollectorStats::default(),
            capture.network_start_error.clone(),
        ),
    };
    *shared_status
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = NetworkCollectorLiveStatus {
        session_id: Some(capture.session_id),
        available,
        running: running && available,
        collector,
        storage: storage_stats.snapshot(),
        updated_at: Some(SystemTime::now()),
        last_error,
    };
}

fn network_storage_delta(
    current: NetworkStorageStats,
    baseline: &NetworkStorageStats,
) -> NetworkStorageStats {
    NetworkStorageStats {
        submitted_events: current
            .submitted_events
            .saturating_sub(baseline.submitted_events),
        persisted_events: current
            .persisted_events
            .saturating_sub(baseline.persisted_events),
        queue_saturated_events: current
            .queue_saturated_events
            .saturating_sub(baseline.queue_saturated_events),
        dropped_events: current
            .dropped_events
            .saturating_sub(baseline.dropped_events),
        write_failed_events: current
            .write_failed_events
            .saturating_sub(baseline.write_failed_events),
        write_errors: current.write_errors.saturating_sub(baseline.write_errors),
        batches_committed: current
            .batches_committed
            .saturating_sub(baseline.batches_committed),
        last_error: (current.write_errors > baseline.write_errors)
            .then_some(current.last_error)
            .flatten(),
    }
}

#[allow(clippy::too_many_arguments)]
fn usn_journal_state_from_read(
    volume_id: String,
    volume_root: String,
    journal_id: u64,
    first_usn: i64,
    observed_next_usn: i64,
    batch_next_usn: i64,
    continuity_status: UsnContinuityStatus,
    gap_message: Option<String>,
) -> StoredUsnJournalState {
    StoredUsnJournalState {
        volume_id,
        volume_root,
        journal_id,
        last_read_usn: batch_next_usn,
        first_usn,
        // The read response's NextUsn is observed later than the pre-read
        // query snapshot. NextUsn only advances, so the persisted upper bound
        // must cover the read-time cursor even when writes happened in between.
        next_usn: observed_next_usn.max(batch_next_usn),
        continuity_status,
        gap_message,
        updated_at: SystemTime::now(),
    }
}

fn sync_usn_journal_once(
    volume_root: &str,
    store: &mut EventStore,
) -> Result<UsnJournalSyncResult, StorageError> {
    #[cfg(not(windows))]
    {
        let _ = (volume_root, store);
        Err(StorageError::Etw(
            "NTFS USN journal sync is available only on Windows".to_owned(),
        ))
    }
    #[cfg(windows)]
    {
        use tracelens_platform_windows::{
            UsnJournalErrorKind, query_usn_journal, read_usn_journal,
        };

        let mut info = match query_usn_journal(volume_root) {
            Ok(info) => info,
            Err(error) => {
                let status = match error.kind {
                    UsnJournalErrorKind::UnsupportedFileSystem
                    | UsnJournalErrorKind::UnsupportedOperation => UsnContinuityStatus::Unsupported,
                    UsnJournalErrorKind::JournalRecreated | UsnJournalErrorKind::CursorExpired => {
                        UsnContinuityStatus::Gap
                    }
                    _ => UsnContinuityStatus::Unavailable,
                };
                let message = error.to_string();
                persist_usn_root_failure_state(store, volume_root, status, message.clone())?;
                return Err(StorageError::Etw(message));
            }
        };
        let volume_id = info
            .volume
            .volume_identity
            .as_ref()
            .ok_or_else(|| StorageError::Etw("volume has no stable identity".to_owned()))?
            .as_str()
            .to_owned();
        let prior = store.get_usn_journal_state(&volume_id)?;
        let mut gap_detected = false;
        let mut continuity_status = UsnContinuityStatus::Continuous;
        let mut gap_message = None;
        let start_usn = match prior.as_ref() {
            Some(prior) if prior.journal_id != info.journal_id => {
                gap_detected = true;
                continuity_status = UsnContinuityStatus::Gap;
                gap_message = Some(format!(
                    "USN journal ID changed from {} to {}. Reading resumes at retained USN {}",
                    prior.journal_id, info.journal_id, info.first_usn
                ));
                info.first_usn
            }
            Some(prior) if prior.last_read_usn < info.first_usn => {
                gap_detected = true;
                continuity_status = UsnContinuityStatus::Gap;
                gap_message = Some(format!(
                    "saved USN {} expired before retained USN {}. Reading resumes at the retained boundary",
                    prior.last_read_usn, info.first_usn
                ));
                info.first_usn
            }
            Some(prior) => prior.last_read_usn,
            None => info.first_usn,
        };

        let batch = match read_usn_journal(
            volume_root,
            info.journal_id,
            start_usn,
            USN_SYNC_BUFFER_BYTES,
        ) {
            Ok(batch) => batch,
            Err(error)
                if matches!(
                    error.kind,
                    UsnJournalErrorKind::JournalRecreated | UsnJournalErrorKind::CursorExpired
                ) =>
            {
                let refreshed = match query_usn_journal(volume_root) {
                    Ok(refreshed) => refreshed,
                    Err(refresh) => {
                        if let Some(prior) = prior.as_ref() {
                            persist_usn_failure_state(
                                store,
                                prior,
                                UsnContinuityStatus::Gap,
                                format!("{error}; journal refresh failed: {refresh}"),
                            )?;
                        }
                        return Err(StorageError::Etw(format!(
                            "{error}; journal refresh failed: {refresh}"
                        )));
                    }
                };
                let refreshed_volume_id = refreshed
                    .volume
                    .volume_identity
                    .as_ref()
                    .ok_or_else(|| StorageError::Etw("volume has no stable identity".to_owned()))?
                    .as_str();
                if refreshed_volume_id != volume_id {
                    if let Some(prior) = prior.as_ref() {
                        persist_usn_failure_state(
                            store,
                            prior,
                            UsnContinuityStatus::Gap,
                            format!(
                                "{error}; volume identity changed during journal recovery from {volume_id} to {refreshed_volume_id}"
                            ),
                        )?;
                    }
                    return Err(StorageError::Etw(format!(
                        "volume identity changed while recovering USN read from {volume_id} to {refreshed_volume_id}"
                    )));
                }
                gap_detected = true;
                continuity_status = UsnContinuityStatus::Gap;
                gap_message = Some(format!(
                    "{}; restarted at the current retained boundary {}",
                    error, refreshed.first_usn
                ));
                let retry = match read_usn_journal(
                    volume_root,
                    refreshed.journal_id,
                    refreshed.first_usn,
                    USN_SYNC_BUFFER_BYTES,
                ) {
                    Ok(retry) => retry,
                    Err(retry) => {
                        if let Some(prior) = prior.as_ref() {
                            persist_usn_failure_state(
                                store,
                                prior,
                                UsnContinuityStatus::Gap,
                                format!(
                                    "{error}; restart from USN {} failed: {retry}",
                                    refreshed.first_usn
                                ),
                            )?;
                        }
                        return Err(StorageError::Etw(format!(
                            "{error}; restart from USN {} failed: {retry}",
                            refreshed.first_usn
                        )));
                    }
                };
                info = refreshed;
                retry
            }
            Err(error) => {
                if let Some(mut prior) = prior {
                    prior.continuity_status = match error.kind {
                        UsnJournalErrorKind::UnsupportedFileSystem
                        | UsnJournalErrorKind::UnsupportedOperation => {
                            UsnContinuityStatus::Unsupported
                        }
                        _ => UsnContinuityStatus::Unavailable,
                    };
                    prior.gap_message = Some(error.to_string());
                    prior.updated_at = SystemTime::now();
                    store.upsert_usn_journal_state(&prior)?;
                }
                return Err(StorageError::Etw(error.to_string()));
            }
        };

        let parsed_records = batch.changes.len();
        let events = batch
            .changes
            .iter()
            .flat_map(|change| change.to_activity_events())
            .collect::<Vec<_>>();
        let state = usn_journal_state_from_read(
            volume_id,
            info.volume.root,
            batch.journal_id,
            info.first_usn,
            info.next_usn,
            batch.next_usn,
            continuity_status,
            gap_message,
        );
        // Persist records and cursor atomically. A crash can neither advance the
        // cursor beyond its rows nor leave those rows committed with an old cursor.
        let inserted_events = store.insert_usn_batch_and_advance(None, &state, &events)?;
        Ok(UsnJournalSyncResult {
            state,
            parsed_records,
            inserted_events,
            gap_detected,
        })
    }
}

fn persist_usn_failure_state(
    store: &mut EventStore,
    prior: &StoredUsnJournalState,
    continuity_status: UsnContinuityStatus,
    message: String,
) -> Result<(), StorageError> {
    let mut state = prior.clone();
    state.continuity_status = continuity_status;
    state.gap_message = Some(message);
    state.updated_at = SystemTime::now();
    store.upsert_usn_journal_state(&state)
}

fn persist_usn_root_failure_state(
    store: &mut EventStore,
    volume_root: &str,
    continuity_status: UsnContinuityStatus,
    message: String,
) -> Result<(), StorageError> {
    let normalized_root = normalize_usn_volume_root(volume_root);
    let prior = store
        .list_usn_journal_states(crate::store::MAX_QUERY_PAGE_SIZE)?
        .into_iter()
        .find(|state| normalize_usn_volume_root(&state.volume_root) == normalized_root);
    if let Some(prior) = prior {
        persist_usn_failure_state(store, &prior, continuity_status, message)?;
    }
    Ok(())
}

fn normalize_usn_volume_root(root: &str) -> String {
    root.trim()
        .trim_end_matches(['\\', '/'])
        .to_ascii_lowercase()
}

fn session_statistics(stats: &CollectorStats, storage_queue_drops: u64) -> SessionStatistics {
    SessionStatistics {
        etw_events_lost: u64::from(stats.etw_events_lost),
        etw_log_buffers_lost: u64::from(stats.etw_log_buffers_lost),
        etw_realtime_buffers_lost: u64::from(stats.etw_realtime_buffers_lost),
        collector_queue_drops: stats.queue_dropped_events,
        storage_queue_drops,
        decode_errors: stats.decode_errors,
        callback_panics: stats.callback_panics,
        last_error: stats.last_decode_error.clone(),
    }
}

fn apply_live_statistics(
    session: &mut StoredSession,
    stats: &CollectorStats,
    storage_queue_drops: u64,
) {
    let statistics = session_statistics(stats, storage_queue_drops);
    session.etw_events_lost = statistics.etw_events_lost;
    session.etw_log_buffers_lost = statistics.etw_log_buffers_lost;
    session.etw_realtime_buffers_lost = statistics.etw_realtime_buffers_lost;
    session.collector_queue_drops = statistics.collector_queue_drops;
    session.storage_queue_drops = statistics.storage_queue_drops;
    session.decode_errors = statistics.decode_errors;
    session.callback_panics = statistics.callback_panics;
    session.last_error = statistics.last_error;
}

fn reload_etl(
    name: String,
    path: PathBuf,
    store: &mut EventStore,
    options: &StorageServiceOptions,
) -> Result<(StoredSession, EtlReplayStats), StorageError> {
    let session_id = store.create_session(&name, SystemTime::now(), Some(&path))?;
    match import_etl_file_recording_stats(
        store,
        session_id,
        &path,
        options.ingest_queue_capacity.clamp(1, 4096),
        options.batch_size,
    ) {
        Ok((replay_stats, Ok(()))) => {
            let callback_panic_error = (replay_stats.callback_panics > 0).then(|| {
                format!(
                    "{} ETL replay callback panic(s) were isolated; later decoded records may be missing",
                    replay_stats.callback_panics
                )
            });
            let last_error = match (replay_stats.last_decode_error.clone(), callback_panic_error) {
                (Some(decode), Some(panic)) => Some(format!("{decode}; {panic}")),
                (Some(decode), None) => Some(decode),
                (None, Some(panic)) => Some(panic),
                (None, None) => None,
            };
            let statistics = SessionStatistics {
                decode_errors: replay_stats.decode_errors,
                callback_panics: replay_stats.callback_panics,
                last_error,
                ..SessionStatistics::default()
            };
            store.finish_session(
                session_id,
                SessionState::Completed,
                SystemTime::now(),
                &statistics,
            )?;
            Ok((store.get_session(session_id)?, replay_stats))
        }
        Ok((replay_stats, Err(error))) => {
            let unpersisted = replay_stats
                .write_failed_events
                .saturating_add(replay_stats.discarded_queued_events);
            let statistics = SessionStatistics {
                decode_errors: replay_stats.decode_errors,
                callback_panics: replay_stats.callback_panics,
                storage_queue_drops: unpersisted,
                last_error: Some(format!(
                    "{error}; ETL replay read {} event(s), persisted {}, write-failed {}, discarded {} queued event(s) after write failure",
                    replay_stats.process_events_read,
                    replay_stats.persisted_events,
                    replay_stats.write_failed_events,
                    replay_stats.discarded_queued_events
                )),
                ..SessionStatistics::default()
            };
            store.finish_session(
                session_id,
                SessionState::Failed,
                SystemTime::now(),
                &statistics,
            )?;
            Err(error)
        }
        Err(error) => {
            let statistics = SessionStatistics {
                last_error: Some(error.to_string()),
                ..SessionStatistics::default()
            };
            store.finish_session(
                session_id,
                SessionState::Failed,
                SystemTime::now(),
                &statistics,
            )?;
            Err(error)
        }
    }
}

fn barrier_drain_limit(options: &StorageServiceOptions) -> usize {
    options.ingest_queue_capacity.max(1)
}

fn query_drain_limit(options: &StorageServiceOptions) -> usize {
    options
        .batch_size
        .saturating_mul(CONTROL_QUERY_DRAIN_BATCHES)
        .max(1)
        .min(options.ingest_queue_capacity.max(1))
}

fn metric_batch_sample_count(batch: &[QueuedMetrics]) -> usize {
    batch.iter().fold(0_usize, |total, queued| {
        total.saturating_add(queued.samples.len())
    })
}

fn drain_event_receiver(
    receiver: &Receiver<QueuedEvent>,
    batch: &mut Vec<QueuedEvent>,
    batch_size: usize,
    max_events: usize,
    store: &mut EventStore,
    stats: &Arc<SharedStats>,
) -> Result<(), StorageError> {
    let mut first_error = None;
    for _ in 0..max_events {
        match receiver.try_recv() {
            Ok(event) => {
                batch.push(event);
                if batch.len() >= batch_size
                    && let Err(error) = flush_events(store, batch, stats)
                    && first_error.is_none()
                {
                    first_error = Some(error);
                }
            }
            Err(TryRecvError::Empty | TryRecvError::Disconnected) => break,
        }
    }
    if !batch.is_empty()
        && let Err(error) = flush_events(store, batch, stats)
        && first_error.is_none()
    {
        first_error = Some(error);
    }
    first_error.map_or(Ok(()), Err)
}

#[allow(clippy::too_many_arguments)]
fn submit_metric_batch(
    run_id: i64,
    samples: &[MetricSample],
    sender: &SyncSender<QueuedMetrics>,
    stats: &SharedMetricStats,
    ingress: &Arc<Mutex<HashMap<i64, MetricRunIngress>>>,
    collector: bool,
    max_queued_samples: u64,
) -> Result<(), MetricIngestError> {
    if samples.is_empty() {
        return Ok(());
    }
    for sample in samples {
        if let Err(error) = sample.validate() {
            if !collector {
                stats
                    .dropped_samples
                    .fetch_add(samples.len() as u64, Ordering::Relaxed);
            }
            return Err(MetricIngestError::InvalidSample {
                run_id,
                message: error.to_string(),
            });
        }
    }
    let mut ingress = ingress
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(run) = ingress.get_mut(&run_id) else {
        if !collector {
            stats
                .dropped_samples
                .fetch_add(samples.len() as u64, Ordering::Relaxed);
        }
        return Err(MetricIngestError::RunNotAccepting {
            run_id,
            sample_count: samples.len(),
        });
    };
    if !run.accepting_samples || (!collector && !run.accepting_external) {
        if !collector {
            stats
                .dropped_samples
                .fetch_add(samples.len() as u64, Ordering::Relaxed);
        }
        return Err(MetricIngestError::RunNotAccepting {
            run_id,
            sample_count: samples.len(),
        });
    }
    let sample_count = samples.len();
    // Count the queue limit in samples, not only in group-batch messages, so a
    // high-process-count host cannot queue unbounded metric payloads.
    if !stats.try_reserve_samples(sample_count as u64, max_queued_samples) {
        stats
            .queue_saturated_samples
            .fetch_add(sample_count as u64, Ordering::Relaxed);
        if !collector {
            run.queue_drops = run.queue_drops.saturating_add(sample_count as u64);
            stats
                .dropped_samples
                .fetch_add(sample_count as u64, Ordering::Relaxed);
        }
        return Err(MetricIngestError::QueueFull {
            run_id,
            sample_count,
        });
    }
    match sender.try_send(QueuedMetrics {
        run_id,
        samples: samples.to_vec(),
    }) {
        Ok(()) => {
            stats
                .submitted_samples
                .fetch_add(sample_count as u64, Ordering::Relaxed);
            Ok(())
        }
        Err(TrySendError::Full(queued)) => {
            stats.release_queued_samples(queued.samples.len() as u64);
            stats
                .queue_saturated_samples
                .fetch_add(queued.samples.len() as u64, Ordering::Relaxed);
            if !collector {
                run.queue_drops = run.queue_drops.saturating_add(queued.samples.len() as u64);
                stats
                    .dropped_samples
                    .fetch_add(queued.samples.len() as u64, Ordering::Relaxed);
            }
            Err(MetricIngestError::QueueFull {
                run_id: queued.run_id,
                sample_count: queued.samples.len(),
            })
        }
        Err(TrySendError::Disconnected(queued)) => {
            stats.release_queued_samples(queued.samples.len() as u64);
            if !collector {
                stats
                    .dropped_samples
                    .fetch_add(queued.samples.len() as u64, Ordering::Relaxed);
            }
            Err(MetricIngestError::WorkerStopped {
                run_id: queued.run_id,
                sample_count: queued.samples.len(),
            })
        }
    }
}

fn drain_metric_receiver(
    receiver: &Receiver<QueuedMetrics>,
    batch: &mut Vec<QueuedMetrics>,
    batch_size: usize,
    max_items: usize,
    store: &mut EventStore,
    stats: &Arc<SharedMetricStats>,
    ingress: &Arc<Mutex<HashMap<i64, MetricRunIngress>>>,
) -> Result<(), StorageError> {
    let mut first_error = None;
    let mut samples_in_batch = metric_batch_sample_count(batch);
    for _ in 0..max_items {
        match receiver.try_recv() {
            Ok(metrics) => {
                stats.release_queued_samples(metrics.samples.len() as u64);
                samples_in_batch = samples_in_batch.saturating_add(metrics.samples.len());
                batch.push(metrics);
                if samples_in_batch >= batch_size {
                    if let Err(error) = flush_metrics(store, batch, stats, ingress, batch_size)
                        && first_error.is_none()
                    {
                        first_error = Some(error);
                    }
                    samples_in_batch = 0;
                }
            }
            Err(TryRecvError::Empty | TryRecvError::Disconnected) => break,
        }
    }
    if !batch.is_empty()
        && let Err(error) = flush_metrics(store, batch, stats, ingress, batch_size)
        && first_error.is_none()
    {
        first_error = Some(error);
    }
    first_error.map_or(Ok(()), Err)
}

fn drain_network_event_receiver(
    receiver: &Receiver<QueuedNetworkEvent>,
    batch: &mut Vec<QueuedNetworkEvent>,
    batch_size: usize,
    max_events: usize,
    store: &mut EventStore,
    stats: &Arc<SharedNetworkStats>,
) -> Result<(), StorageError> {
    let mut first_error = None;
    for _ in 0..max_events {
        match receiver.try_recv() {
            Ok(event) => {
                batch.push(event);
                if batch.len() >= batch_size
                    && let Err(error) = flush_network_batch(store, batch, stats)
                    && first_error.is_none()
                {
                    first_error = Some(error);
                }
            }
            Err(TryRecvError::Empty | TryRecvError::Disconnected) => break,
        }
    }
    if !batch.is_empty()
        && let Err(error) = flush_network_batch(store, batch, stats)
        && first_error.is_none()
    {
        first_error = Some(error);
    }
    first_error.map_or(Ok(()), Err)
}

fn flush_network_batch(
    store: &mut EventStore,
    batch: &mut Vec<QueuedNetworkEvent>,
    stats: &SharedNetworkStats,
) -> Result<(), StorageError> {
    if batch.is_empty() {
        return Ok(());
    }
    let queued = std::mem::take(batch);
    let mut by_session = std::collections::BTreeMap::<i64, Vec<NetworkEvent>>::new();
    for item in queued {
        by_session
            .entry(item.session_id)
            .or_default()
            .push(item.event);
    }
    let mut first_error = None;
    let mut persisted = 0_u64;
    for (session_id, events) in by_session {
        match store.insert_network_events(session_id, &events) {
            Ok(written) => persisted = persisted.saturating_add(written),
            Err(error) => {
                stats.record_error(&error, events.len());
                if first_error.is_none() {
                    first_error = Some(error);
                }
            }
        }
    }
    stats
        .persisted_events
        .fetch_add(persisted, Ordering::Relaxed);
    if persisted > 0 {
        stats.batches_committed.fetch_add(1, Ordering::Relaxed);
    }
    match first_error {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

fn flush_network_events(
    store: &mut EventStore,
    batch: &mut Vec<QueuedNetworkEvent>,
    stats: &SharedNetworkStats,
) {
    if let Err(error) = flush_network_batch(store, batch, stats) {
        eprintln!("TraceLens network event persistence failed: {error}");
    }
}

fn flush_metrics(
    store: &mut EventStore,
    batch: &mut Vec<QueuedMetrics>,
    stats: &Arc<SharedMetricStats>,
    ingress: &Arc<Mutex<HashMap<i64, MetricRunIngress>>>,
    max_samples_per_batch: usize,
) -> Result<(), StorageError> {
    if batch.is_empty() {
        return Ok(());
    }
    let max_samples_per_batch = max_samples_per_batch.max(1);
    let mut by_run = BTreeMap::<i64, Vec<MetricSample>>::new();
    for queued in batch.drain(..) {
        by_run
            .entry(queued.run_id)
            .or_default()
            .extend(queued.samples);
    }
    let mut first_error = None;
    for (run_id, samples) in by_run {
        for chunk in samples.chunks(max_samples_per_batch) {
            let count = chunk.len() as u64;
            match store.insert_metrics(run_id, chunk) {
                Ok(inserted) => {
                    stats
                        .persisted_samples
                        .fetch_add(inserted, Ordering::Relaxed);
                    stats.batches_committed.fetch_add(1, Ordering::Relaxed);
                }
                Err(error) => {
                    stats
                        .write_failed_samples
                        .fetch_add(count, Ordering::Relaxed);
                    stats.dropped_samples.fetch_add(count, Ordering::Relaxed);
                    stats.record_error(&error);
                    if let Some(run) = ingress
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .get_mut(&run_id)
                    {
                        run.write_dropped_samples = run.write_dropped_samples.saturating_add(count);
                    }
                    if first_error.is_none() {
                        first_error = Some(error);
                    }
                }
            }
        }
    }
    first_error.map_or(Ok(()), Err)
}

fn flush_metrics_in_background(
    store: &mut EventStore,
    batch: &mut Vec<QueuedMetrics>,
    stats: &Arc<SharedMetricStats>,
    ingress: &Arc<Mutex<HashMap<i64, MetricRunIngress>>>,
    max_samples_per_batch: usize,
) {
    if let Err(error) = flush_metrics(store, batch, stats, ingress, max_samples_per_batch) {
        eprintln!("TraceLens background metric batch failed: {error}");
    }
}

#[derive(Default)]
struct MetricPurgeOutcome {
    removed: u64,
    batches: usize,
    more_due: bool,
    first_error: Option<StorageError>,
}

/// Delete expired metric rows in bounded batches until the expired backlog is
/// drained, the batch limit is not reached, or a row/time budget is exhausted.
fn purge_expired_metrics(
    store: &mut EventStore,
    cutoff: SystemTime,
    batch_size: usize,
    row_budget: u64,
    time_budget: Duration,
) -> MetricPurgeOutcome {
    let batch_size = batch_size.max(1);
    let row_budget = row_budget.max(1);
    let started = Instant::now();
    let mut outcome = MetricPurgeOutcome::default();
    loop {
        if outcome.removed >= row_budget {
            outcome.more_due = true;
            break;
        }
        if outcome.batches > 0 && started.elapsed() >= time_budget {
            outcome.more_due = true;
            break;
        }
        let remaining_budget = row_budget - outcome.removed;
        let limit = usize::try_from(remaining_budget)
            .unwrap_or(usize::MAX)
            .min(batch_size)
            .max(1);
        match store.purge_metrics_before(cutoff, limit) {
            Ok(removed) => {
                outcome.removed = outcome.removed.saturating_add(removed);
                outcome.batches += 1;
                if removed < limit as u64 {
                    break;
                }
            }
            Err(error) => {
                outcome.first_error = Some(error);
                break;
            }
        }
    }
    outcome
}

#[allow(clippy::too_many_arguments)]
fn finish_metric_run_worker(
    run_id: i64,
    state: MonitorRunState,
    last_error: Option<String>,
    source_drops: u64,
    receiver: &Receiver<QueuedMetrics>,
    store: &mut EventStore,
    batch: &mut Vec<QueuedMetrics>,
    batch_size: usize,
    max_drain_items: usize,
    stats: &Arc<SharedMetricStats>,
    ingress: &Arc<Mutex<HashMap<i64, MetricRunIngress>>>,
) -> Result<StoredMonitorRun, StorageError> {
    if let Some(run) = ingress
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get_mut(&run_id)
    {
        run.accepting_samples = false;
        run.accepting_external = false;
    }
    let mut errors = Vec::new();
    if let Err(error) = drain_metric_receiver(
        receiver,
        batch,
        batch_size,
        max_drain_items,
        store,
        stats,
        ingress,
    ) {
        errors.push(format!("drain queued metric samples: {error}"));
    }
    if let Err(error) = flush_metrics(store, batch, stats, ingress, batch_size) {
        errors.push(format!("persist queued metric samples: {error}"));
    }
    let (queue_drops, write_dropped_samples) = ingress
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&run_id)
        .map_or((0, 0), |run| (run.queue_drops, run.write_dropped_samples));
    let dropped_samples = queue_drops
        .saturating_add(write_dropped_samples)
        .saturating_add(source_drops);
    let (state, last_error) = if errors.is_empty() {
        (state, last_error)
    } else {
        let message = match last_error {
            Some(existing) => format!("{existing}; {}", errors.join("; ")),
            None => errors.join("; "),
        };
        (MonitorRunState::Failed, Some(message))
    };
    store.finish_monitor_run(
        run_id,
        state,
        SystemTime::now(),
        dropped_samples,
        last_error.as_deref(),
    )?;
    store.get_monitor_run(run_id)
}

#[allow(clippy::too_many_arguments)]
fn stop_metric_run_worker(
    run_id: i64,
    receiver: &Receiver<QueuedMetrics>,
    store: &mut EventStore,
    batch: &mut Vec<QueuedMetrics>,
    batch_size: usize,
    max_drain_items: usize,
    stats: &Arc<SharedMetricStats>,
    ingress: &Arc<Mutex<HashMap<i64, MetricRunIngress>>>,
    collectors: &mut HashMap<i64, MetricCollector>,
) -> Result<StoredMonitorRun, StorageError> {
    if let Some(run) = ingress
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get_mut(&run_id)
    {
        run.accepting_external = false;
    }
    let (state, last_error, source_drops) = match collectors.remove(&run_id) {
        Some(mut collector) => {
            collector.request_stop();
            match collector.join() {
                Ok(collector_stats) => {
                    let collector_drops = collector_stats
                        .samples_dropped
                        .saturating_add(collector_stats.source_records_rejected);
                    stats
                        .dropped_samples
                        .fetch_add(collector_drops, Ordering::Relaxed);
                    (
                        MonitorRunState::Completed,
                        collector_stats.last_error,
                        collector_drops,
                    )
                }
                Err(error) => (MonitorRunState::Failed, Some(error.to_string()), 0),
            }
        }
        None => (MonitorRunState::Completed, None, 0),
    };
    finish_metric_run_worker(
        run_id,
        state,
        last_error,
        source_drops,
        receiver,
        store,
        batch,
        batch_size,
        max_drain_items,
        stats,
        ingress,
    )
}

fn stop_active_metric_runs(
    store: &mut EventStore,
    batch: &mut Vec<QueuedMetrics>,
    receiver: &Receiver<QueuedMetrics>,
    options: &StorageServiceOptions,
    stats: &Arc<SharedMetricStats>,
    ingress: &Arc<Mutex<HashMap<i64, MetricRunIngress>>>,
    collectors: &mut HashMap<i64, MetricCollector>,
) -> Result<(), StorageError> {
    let run_ids = {
        let mut ingress = ingress
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        ingress
            .iter_mut()
            .filter_map(|(run_id, state)| {
                if state.accepting_samples {
                    state.accepting_external = false;
                    Some(*run_id)
                } else {
                    None
                }
            })
            .collect::<Vec<_>>()
    };
    let mut first_error = None;
    for run_id in run_ids {
        let collector = collectors.remove(&run_id);
        let (state, last_error, source_drops) = match collector {
            Some(mut collector) => {
                collector.request_stop();
                match collector.join() {
                    Ok(collector_stats) => {
                        let collector_drops = collector_stats
                            .samples_dropped
                            .saturating_add(collector_stats.source_records_rejected);
                        stats
                            .dropped_samples
                            .fetch_add(collector_drops, Ordering::Relaxed);
                        (
                            MonitorRunState::Interrupted,
                            collector_stats.last_error,
                            collector_drops,
                        )
                    }
                    Err(error) => (MonitorRunState::Failed, Some(error.to_string()), 0),
                }
            }
            None => (
                MonitorRunState::Interrupted,
                Some("storage service stopped before metric run completed".to_owned()),
                0,
            ),
        };
        if let Err(error) = finish_metric_run_worker(
            run_id,
            state,
            last_error,
            source_drops,
            receiver,
            store,
            batch,
            options.batch_size,
            barrier_drain_limit(options),
            stats,
            ingress,
        ) {
            stats.record_error(&error);
            if first_error.is_none() {
                first_error = Some(error);
            }
        }
    }
    for (_, mut collector) in collectors.drain() {
        collector.request_stop();
        let _ = collector.join();
    }
    first_error.map_or(Ok(()), Err)
}

fn session_queue_drops(ingress: &Arc<Mutex<HashMap<i64, IngressState>>>, session_id: i64) -> u64 {
    ingress
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&session_id)
        .map_or(0, |session| session.queue_drops)
}

fn flush_events(
    store: &mut EventStore,
    batch: &mut Vec<QueuedEvent>,
    stats: &Arc<SharedStats>,
) -> Result<(), StorageError> {
    if batch.is_empty() {
        return Ok(());
    }
    let mut by_session = BTreeMap::<i64, Vec<TraceEvent>>::new();
    for queued in batch.drain(..) {
        by_session
            .entry(queued.session_id)
            .or_default()
            .push(queued.event);
    }
    let mut first_error = None;
    for (session_id, events) in by_session {
        let count = events.len() as u64;
        match store.insert_events(session_id, &events) {
            Ok(inserted) => {
                stats
                    .persisted_events
                    .fetch_add(inserted, Ordering::Relaxed);
                stats.batches_committed.fetch_add(1, Ordering::Relaxed);
            }
            Err(error) => {
                stats
                    .write_failed_events
                    .fetch_add(count, Ordering::Relaxed);
                stats.dropped_events.fetch_add(count, Ordering::Relaxed);
                stats.record_error(&error);
                if first_error.is_none() {
                    first_error = Some(error);
                }
            }
        }
    }
    first_error.map_or(Ok(()), Err)
}

fn flush_events_in_background(
    store: &mut EventStore,
    batch: &mut Vec<QueuedEvent>,
    stats: &Arc<SharedStats>,
) {
    if let Err(error) = flush_events(store, batch, stats) {
        eprintln!("TraceLens background event batch failed: {error}");
    }
}

fn panic_message(payload: Box<dyn std::any::Any + Send>) -> String {
    if let Some(message) = payload.downcast_ref::<&str>() {
        (*message).to_owned()
    } else if let Some(message) = payload.downcast_ref::<String>() {
        message.clone()
    } else {
        "non-string panic payload".to_owned()
    }
}

impl From<CollectorError> for StorageError {
    fn from(error: CollectorError) -> Self {
        Self::Etw(error.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::{
        MetricRunIngress, NetworkCollectorLiveStatus, NetworkCollectorStats, NetworkStorageStats,
        QueuedMetrics, QueuedNetworkEvent, SharedMetricStats, SharedNetworkStats, StorageService,
        StorageServiceOptions, apply_live_statistics, drain_network_event_receiver,
        finish_metric_run_worker, flush_metrics, network_storage_delta, persist_usn_failure_state,
        persist_usn_root_failure_state, purge_expired_metrics, usn_journal_state_from_read,
    };
    use crate::store::EventStore;
    use crate::{
        DiagnosticTaskState, DiagnosticTaskUpdate, MetricOrder, MetricQuery, MonitorRunState,
        ProfileSampleQuery, ProfilerRunState, SessionState, SessionStatistics, StoredSession,
        StoredUsnJournalState, UsnContinuityStatus,
    };
    use rusqlite::Connection;
    use std::collections::HashMap;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex, mpsc};
    use std::thread;
    use std::time::{Duration, Instant, SystemTime};
    use tracelens_analysis::profiler::{CpuProfileSample, StackStatus, SymbolStatus};
    use tracelens_analysis::{
        Severity,
        rules::{RULE_DEFINITION_SCHEMA_VERSION, RuleCondition, RuleDataSource, RuleDefinition},
    };
    use tracelens_collector::CollectorStats;
    use tracelens_metrics::{MetricSample, MetricType};
    use tracelens_model::{ProcessAction, ProcessEvent, TraceEvent, TraceEventKind};
    use tracelens_network::{
        NetworkDirection, NetworkEvent, NetworkEventKind, NetworkProvider, ProcessAttribution,
    };

    fn temp_directory(label: &str) -> PathBuf {
        let directory = std::env::temp_dir().join(format!(
            "tracelens-{label}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        directory
    }

    fn process_event(process_id: u32) -> TraceEvent {
        TraceEvent {
            timestamp: std::time::UNIX_EPOCH + Duration::from_secs(1),
            kind: TraceEventKind::Process(ProcessEvent {
                action: ProcessAction::Started,
                process_id,
                parent_process_id: None,
                image_name: None,
                command_line: None,
            }),
        }
    }

    fn metric_sample(timestamp: SystemTime, value: f64) -> MetricSample {
        MetricSample::available(
            timestamp,
            MetricType::SystemCpuUtilizationPercent,
            value,
            "unit-test-metric-source",
            Some("system".to_owned()),
            None,
        )
    }

    fn network_event(sequence: u64) -> NetworkEvent {
        NetworkEvent {
            source_event_id: None,
            timestamp: std::time::UNIX_EPOCH + Duration::from_secs(sequence),
            provider: NetworkProvider::tcpip(),
            provider_event_id: 1013,
            provider_event_version: 0,
            kind: NetworkEventKind::Attempt,
            protocol: None,
            tuple: None,
            process_id: None,
            process_start_key: None,
            connection_source_key: Some(sequence),
            connection_state: None,
            status: None,
            bytes: None,
            reported_retransmission_count: None,
            timeout_kind: None,
            direction: NetworkDirection::Unknown,
            process_attribution: ProcessAttribution::unknown("unit test"),
        }
    }

    #[test]
    fn profiler_storage_service_exposes_async_run_sample_and_query_lifecycle() {
        let directory = std::env::temp_dir().join(format!(
            "tracelens-profiler-service-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let service = StorageService::start(StorageServiceOptions::new(
            directory.join("trace.sqlite3"),
            directory.join("etl"),
        ))
        .unwrap();
        let run = service
            .create_profiler_run("profile", "light", r#"{"queue_capacity":16}"#)
            .unwrap()
            .recv()
            .unwrap()
            .unwrap();
        let sample = CpuProfileSample {
            sample_id: "real-sample-1".to_owned(),
            qpc_timestamp: 991,
            pid: Some(50),
            tid: 51,
            process_instance_id: None,
            instruction_pointer: 0x1234,
            stack_id: None,
            stack_status: StackStatus::Missing,
            frames: Vec::new(),
            symbol_status: SymbolStatus::Unavailable,
            source: "Windows kernel SampledProfile ETW".to_owned(),
        };
        assert_eq!(
            service
                .insert_profiler_samples(run.run_id, vec![sample.clone()])
                .unwrap()
                .recv()
                .unwrap()
                .unwrap(),
            1
        );
        let stored = service
            .query_profiler_samples(ProfileSampleQuery {
                run_id: run.run_id,
                after: None,
                process_id: Some(50),
                thread_id: Some(51),
                from_qpc_ticks: Some(900),
                through_qpc_ticks: Some(1000),
                limit: 10,
            })
            .unwrap()
            .recv()
            .unwrap()
            .unwrap();
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].sample, sample);
        let completed = service
            .finish_profiler_run(run.run_id, ProfilerRunState::Completed, 0, "{}", None)
            .unwrap()
            .recv()
            .unwrap()
            .unwrap();
        assert_eq!(completed.sample_count, 1);
        assert_eq!(completed.state, ProfilerRunState::Completed);
        service.shutdown().unwrap();
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn overlays_current_collector_counters_on_live_session_snapshot() {
        let mut session = StoredSession {
            session_id: 7,
            name: "unit-test live session".to_owned(),
            state: SessionState::Recording,
            started_at: SystemTime::UNIX_EPOCH,
            ended_at: None,
            etl_path: Some(PathBuf::from("test-fixture.etl")),
            event_count: 12,
            etw_events_lost: 0,
            etw_log_buffers_lost: 0,
            etw_realtime_buffers_lost: 0,
            collector_queue_drops: 0,
            storage_queue_drops: 0,
            decode_errors: 0,
            callback_panics: 0,
            last_error: None,
        };
        let collector = CollectorStats {
            etw_events_lost: 2,
            etw_log_buffers_lost: 3,
            etw_realtime_buffers_lost: 4,
            process_callbacks_seen: 8,
            queue_dropped_events: 5,
            queue_saturated_events: 5,
            consumer_disconnected_drops: 0,
            decode_errors: 6,
            callback_panics: 1,
            last_decode_error: Some("unit-test decode diagnostic".to_owned()),
        };

        apply_live_statistics(&mut session, &collector, 9);

        assert_eq!(session.etw_events_lost, 2);
        assert_eq!(session.etw_log_buffers_lost, 3);
        assert_eq!(session.etw_realtime_buffers_lost, 4);
        assert_eq!(session.collector_queue_drops, 5);
        assert_eq!(session.storage_queue_drops, 9);
        assert_eq!(session.decode_errors, 6);
        assert_eq!(session.callback_panics, 1);
        assert_eq!(
            session.last_error.as_deref(),
            Some("unit-test decode diagnostic")
        );
    }

    #[test]
    fn live_network_status_reads_collector_and_storage_counters_without_sqlite_query() {
        let directory = std::env::temp_dir().join(format!(
            "tracelens-network-status-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let service = StorageService::start(StorageServiceOptions::new(
            directory.join("trace.sqlite3"),
            directory.join("etl"),
        ))
        .unwrap();
        *service
            .shared_network_live_status
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = NetworkCollectorLiveStatus {
            session_id: Some(12),
            available: true,
            running: true,
            collector: NetworkCollectorStats {
                tcpip_callbacks_seen: 19,
                ..NetworkCollectorStats::default()
            },
            ..NetworkCollectorLiveStatus::default()
        };
        service
            .shared_network_stats
            .submitted_events
            .store(23, Ordering::Relaxed);

        let status = service.network_live_status();
        assert_eq!(status.session_id, Some(12));
        assert!(status.available);
        assert!(status.running);
        assert_eq!(status.collector.tcpip_callbacks_seen, 19);
        assert_eq!(status.storage.submitted_events, 23);

        service.shutdown().unwrap();
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn network_storage_delta_reports_only_counters_since_capture_start() {
        let baseline = NetworkStorageStats {
            submitted_events: 5,
            persisted_events: 4,
            queue_saturated_events: 2,
            dropped_events: 3,
            write_failed_events: 1,
            write_errors: 1,
            batches_committed: 2,
            last_error: Some("older error".to_owned()),
        };
        let current = NetworkStorageStats {
            submitted_events: 15,
            persisted_events: 12,
            queue_saturated_events: 3,
            dropped_events: 5,
            write_failed_events: 4,
            write_errors: 2,
            batches_committed: 6,
            last_error: Some("current error".to_owned()),
        };

        let delta = network_storage_delta(current, &baseline);
        assert_eq!(delta.submitted_events, 10);
        assert_eq!(delta.persisted_events, 8);
        assert_eq!(delta.queue_saturated_events, 1);
        assert_eq!(delta.dropped_events, 2);
        assert_eq!(delta.write_failed_events, 3);
        assert_eq!(delta.write_errors, 1);
        assert_eq!(delta.batches_committed, 4);
        assert_eq!(delta.last_error.as_deref(), Some("current error"));
    }

    #[test]
    fn diagnostic_storage_service_apis_are_async_and_persist_task_history() {
        let directory = std::env::temp_dir().join(format!(
            "tracelens-diagnostic-service-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let service = StorageService::start(StorageServiceOptions::new(
            directory.join("trace.sqlite3"),
            directory.join("etl"),
        ))
        .unwrap();
        let rule = RuleDefinition {
            schema_version: RULE_DEFINITION_SCHEMA_VERSION,
            rule_id: "service.test".to_owned(),
            name: "Service test".to_owned(),
            description: "Exercise asynchronous storage controls".to_owned(),
            version: 1,
            priority: 1,
            enabled: true,
            conditions: RuleCondition::EventMatches {
                event_type: Some("process_start".to_owned()),
                provider: None,
                process_id: None,
            },
            data_sources: vec![RuleDataSource::ProcessEvents],
            severity: Severity::Informational,
            result_description: "A process start was observed".to_owned(),
            evidence_references: Vec::new(),
        };
        assert_eq!(
            service
                .upsert_rule_definition(rule.clone())
                .unwrap()
                .recv()
                .unwrap()
                .unwrap(),
            rule
        );
        let task = service
            .create_diagnostic_task("service.test", std::time::Duration::from_secs(60))
            .unwrap()
            .recv()
            .unwrap()
            .unwrap();
        let task = service
            .update_diagnostic_task(DiagnosticTaskUpdate {
                task_id: task.task_id,
                state: DiagnosticTaskState::CheckingSources,
                session_id: None,
                monitor_run_id: None,
                error_message: None,
                report: None,
            })
            .unwrap()
            .recv()
            .unwrap()
            .unwrap();
        let history = service
            .list_diagnostic_tasks(None, 5)
            .unwrap()
            .recv()
            .unwrap()
            .unwrap();
        assert_eq!(history, vec![task]);
        assert_eq!(
            service
                .list_rule_definitions(true, 5)
                .unwrap()
                .recv()
                .unwrap()
                .unwrap(),
            vec![rule]
        );
        service.shutdown().unwrap();
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn metadata_by_id_is_available_beyond_the_first_history_page() {
        let directory = std::env::temp_dir().join(format!(
            "tracelens-history-by-id-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let service = StorageService::start(StorageServiceOptions::new(
            directory.join("trace.sqlite3"),
            directory.join("etl"),
        ))
        .unwrap();
        let mut oldest_session = None;
        let mut oldest_run = None;
        for index in 0..105 {
            let session = service
                .create_session(format!("Synthetic history session {index}"))
                .unwrap()
                .recv()
                .unwrap()
                .unwrap();
            let run = service
                .create_monitor_run(format!("Synthetic history monitor {index}"))
                .unwrap()
                .recv()
                .unwrap()
                .unwrap();
            if oldest_session.is_none() {
                oldest_session = Some(session);
                oldest_run = Some(run);
            }
        }
        let oldest_session = oldest_session.unwrap();
        let oldest_run = oldest_run.unwrap();
        assert!(
            service
                .list_sessions(100)
                .unwrap()
                .recv()
                .unwrap()
                .unwrap()
                .iter()
                .all(|session| session.session_id != oldest_session.session_id)
        );
        assert!(
            service
                .list_monitor_runs(100)
                .unwrap()
                .recv()
                .unwrap()
                .unwrap()
                .iter()
                .all(|run| run.run_id != oldest_run.run_id)
        );
        assert_eq!(
            service
                .get_session(oldest_session.session_id)
                .unwrap()
                .recv()
                .unwrap()
                .unwrap(),
            oldest_session
        );
        assert_eq!(
            service
                .get_monitor_run(oldest_run.run_id)
                .unwrap()
                .recv()
                .unwrap()
                .unwrap(),
            oldest_run
        );
        assert!(
            service
                .get_session(i64::MAX)
                .unwrap()
                .recv()
                .unwrap()
                .is_err()
        );
        assert!(
            service
                .get_monitor_run(i64::MAX)
                .unwrap()
                .recv()
                .unwrap()
                .is_err()
        );
        service.shutdown().unwrap();
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn persists_usn_gap_and_volume_query_failure_state() {
        let directory = std::env::temp_dir().join(format!(
            "tracelens-usn-gap-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let mut store = EventStore::open(directory.join("usn-gap.sqlite3")).unwrap();
        let prior = StoredUsnJournalState {
            volume_id: "\\\\?\\Volume{gap-test}\\".to_owned(),
            volume_root: "C:\\".to_owned(),
            journal_id: 7,
            last_read_usn: 10,
            first_usn: 1,
            next_usn: 20,
            continuity_status: UsnContinuityStatus::Continuous,
            gap_message: None,
            updated_at: SystemTime::now(),
        };
        store.upsert_usn_journal_state(&prior).unwrap();

        persist_usn_failure_state(
            &mut store,
            &prior,
            UsnContinuityStatus::Gap,
            "journal recreated, retry failed".to_owned(),
        )
        .unwrap();
        let persisted = store
            .get_usn_journal_state(&prior.volume_id)
            .unwrap()
            .unwrap();
        assert_eq!(persisted.continuity_status, UsnContinuityStatus::Gap);
        assert_eq!(
            persisted.gap_message.as_deref(),
            Some("journal recreated, retry failed")
        );

        persist_usn_root_failure_state(
            &mut store,
            "c:",
            UsnContinuityStatus::Unavailable,
            "access denied".to_owned(),
        )
        .unwrap();
        let persisted = store
            .get_usn_journal_state(&prior.volume_id)
            .unwrap()
            .unwrap();
        assert_eq!(
            persisted.continuity_status,
            UsnContinuityStatus::Unavailable
        );
        assert_eq!(persisted.gap_message.as_deref(), Some("access denied"));
        drop(store);
        std::fs::remove_dir_all(directory).unwrap();
    }
    #[test]
    fn submit_blocking_releases_ingress_while_queue_is_full() {
        let directory = temp_directory("blocking-ingress");
        let database_path = directory.join("blocking.sqlite3");
        let service = Arc::new(
            StorageService::start(StorageServiceOptions {
                database_path: database_path.clone(),
                etl_directory: directory.join("etl"),
                ingest_queue_capacity: 1,
                collector_queue_capacity: 1,
                batch_size: 1,
                flush_interval: Duration::from_millis(5),
            })
            .unwrap(),
        );
        let session_a = service
            .create_session("session a")
            .unwrap()
            .recv()
            .unwrap()
            .unwrap();
        let session_b = service
            .create_session("session b")
            .unwrap()
            .recv()
            .unwrap()
            .unwrap();

        let lock = Connection::open(&database_path).unwrap();
        lock.execute_batch("BEGIN IMMEDIATE;").unwrap();
        service
            .try_submit(session_a.session_id, process_event(1))
            .unwrap();
        thread::sleep(Duration::from_millis(200));
        service
            .try_submit(session_b.session_id, process_event(2))
            .unwrap();

        let producer_service = Arc::clone(&service);
        let producer = thread::spawn(move || {
            producer_service.submit_blocking(session_b.session_id, process_event(3))
        });
        thread::sleep(Duration::from_millis(50));
        let release = thread::spawn(move || {
            thread::sleep(Duration::from_millis(100));
            lock.execute_batch("ROLLBACK;").unwrap();
        });

        let created = service
            .create_session("control while backpressure")
            .unwrap()
            .recv_timeout(Duration::from_secs(5))
            .expect("create_session must complete while submit_blocking waits for capacity")
            .unwrap();
        assert_eq!(created.name, "control while backpressure");
        release.join().unwrap();
        producer.join().unwrap().unwrap();

        let finished = service
            .finish_session(
                session_b.session_id,
                SessionState::Completed,
                SessionStatistics::default(),
            )
            .unwrap()
            .recv_timeout(Duration::from_secs(5))
            .unwrap()
            .unwrap();
        assert_eq!(finished.event_count, 2);

        let service = Arc::try_unwrap(service).ok().expect("unique service owner");
        service.shutdown().unwrap();
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn expired_metric_retention_drains_multiple_batches_with_budgets() {
        let directory = temp_directory("retention-budget");
        let mut store = EventStore::open(directory.join("retention.sqlite3")).unwrap();
        let run_id = store
            .create_monitor_run("retention", SystemTime::now())
            .unwrap();
        let old = SystemTime::UNIX_EPOCH + Duration::from_secs(10);
        let samples = (0..7)
            .map(|index| metric_sample(old, f64::from(index)))
            .collect::<Vec<_>>();
        store.insert_metrics(run_id, &samples).unwrap();
        let cutoff = SystemTime::UNIX_EPOCH + Duration::from_secs(100);

        let outcome = purge_expired_metrics(&mut store, cutoff, 2, 100, Duration::from_secs(1));
        assert!(outcome.first_error.is_none());
        assert_eq!(outcome.removed, 7);
        assert!(!outcome.more_due);
        assert!(outcome.batches >= 4);
        assert!(
            store
                .query_metrics(&MetricQuery {
                    run_id,
                    after: None,
                    from: None,
                    through: None,
                    metric_type: None,
                    process_id: None,
                    process_creation_time_100ns: None,
                    limit: 10,
                    order: MetricOrder::OldestFirst,
                })
                .unwrap()
                .is_empty()
        );

        let budgeted = (0..5)
            .map(|index| metric_sample(old, f64::from(index)))
            .collect::<Vec<_>>();
        store.insert_metrics(run_id, &budgeted).unwrap();
        let first = purge_expired_metrics(&mut store, cutoff, 2, 3, Duration::from_secs(1));
        assert!(first.first_error.is_none());
        assert_eq!(first.removed, 3, "row budget must bound one pass");
        assert!(first.more_due);
        let second = purge_expired_metrics(&mut store, cutoff, 2, 100, Duration::from_secs(1));
        assert!(second.first_error.is_none());
        assert_eq!(second.removed, 2);
        assert!(!second.more_due);

        let time_budgeted = (0..4)
            .map(|index| metric_sample(old, f64::from(index)))
            .collect::<Vec<_>>();
        store.insert_metrics(run_id, &time_budgeted).unwrap();
        let time_limited = purge_expired_metrics(&mut store, cutoff, 2, 100, Duration::ZERO);
        assert_eq!(time_limited.removed, 2);
        assert!(time_limited.more_due);
        let drained = purge_expired_metrics(&mut store, cutoff, 2, 100, Duration::from_secs(1));
        assert_eq!(drained.removed, 2);
        assert!(!drained.more_due);

        drop(store);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn usn_state_uses_read_time_next_usn_when_journal_advances() {
        let advanced = usn_journal_state_from_read(
            "\\\\?\\Volume{usn-advance}\\".to_owned(),
            "C:\\".to_owned(),
            9,
            1,
            100,
            120,
            UsnContinuityStatus::Continuous,
            None,
        );
        assert_eq!(advanced.last_read_usn, 120);
        assert_eq!(advanced.next_usn, 120);
        assert!(advanced.first_usn <= advanced.next_usn);

        let observed_ahead = usn_journal_state_from_read(
            "\\\\?\\Volume{usn-ahead}\\".to_owned(),
            "C:\\".to_owned(),
            10,
            1,
            150,
            120,
            UsnContinuityStatus::Continuous,
            None,
        );
        assert_eq!(observed_ahead.next_usn, 150);

        let directory = temp_directory("usn-advance");
        let mut store = EventStore::open(directory.join("usn.sqlite3")).unwrap();
        let inserted = store
            .insert_usn_batch_and_advance(None, &advanced, &[])
            .unwrap();
        assert_eq!(inserted, 0);
        let persisted = store
            .get_usn_journal_state(&advanced.volume_id)
            .unwrap()
            .unwrap();
        assert_eq!(persisted.last_read_usn, 120);
        assert_eq!(persisted.next_usn, 120);
        assert_eq!(persisted.journal_id, 9);

        drop(store);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn metric_flush_chunks_by_sample_count_and_reports_write_drops() {
        let directory = temp_directory("metric-flush");
        let mut store = EventStore::open(directory.join("metrics.sqlite3")).unwrap();
        let stats = Arc::new(SharedMetricStats::default());
        let ingress = Arc::new(Mutex::new(HashMap::<i64, MetricRunIngress>::new()));
        let timestamp = SystemTime::UNIX_EPOCH + Duration::from_secs(5);

        let run_id = store
            .create_monitor_run("chunked flush", SystemTime::now())
            .unwrap();
        ingress.lock().unwrap().insert(
            run_id,
            MetricRunIngress {
                accepting_samples: true,
                accepting_external: true,
                queue_drops: 0,
                write_dropped_samples: 0,
            },
        );
        let mut batch = vec![QueuedMetrics {
            run_id,
            samples: (0..5)
                .map(|index| metric_sample(timestamp, f64::from(index)))
                .collect(),
        }];
        flush_metrics(&mut store, &mut batch, &stats, &ingress, 2).unwrap();
        assert!(batch.is_empty());
        let snapshot = stats.snapshot();
        assert_eq!(snapshot.persisted_samples, 5);
        assert_eq!(snapshot.batches_committed, 3);
        assert_eq!(snapshot.dropped_samples, 0);
        assert_eq!(
            store
                .query_metrics(&MetricQuery {
                    run_id,
                    after: None,
                    from: None,
                    through: None,
                    metric_type: None,
                    process_id: None,
                    process_creation_time_100ns: None,
                    limit: 10,
                    order: MetricOrder::OldestFirst,
                })
                .unwrap()
                .len(),
            5
        );

        let failed_run_id = store
            .create_monitor_run("finished run", SystemTime::now())
            .unwrap();
        store
            .finish_monitor_run(
                failed_run_id,
                MonitorRunState::Completed,
                SystemTime::now(),
                0,
                None,
            )
            .unwrap();
        ingress.lock().unwrap().insert(
            failed_run_id,
            MetricRunIngress {
                accepting_samples: false,
                accepting_external: false,
                queue_drops: 1,
                write_dropped_samples: 0,
            },
        );
        let mut failed_batch = vec![QueuedMetrics {
            run_id: failed_run_id,
            samples: (0..4)
                .map(|index| metric_sample(timestamp, f64::from(index)))
                .collect(),
        }];
        assert!(flush_metrics(&mut store, &mut failed_batch, &stats, &ingress, 2).is_err());
        assert!(failed_batch.is_empty());
        let failed_snapshot = stats.snapshot();
        assert_eq!(failed_snapshot.write_failed_samples, 4);
        assert_eq!(failed_snapshot.dropped_samples, 4);
        assert_eq!(failed_snapshot.persisted_samples, 5);
        assert_eq!(
            ingress
                .lock()
                .unwrap()
                .get(&failed_run_id)
                .unwrap()
                .write_dropped_samples,
            4
        );

        let reported_run_id = store
            .create_monitor_run("reported drops", SystemTime::now())
            .unwrap();
        ingress.lock().unwrap().insert(
            reported_run_id,
            MetricRunIngress {
                accepting_samples: false,
                accepting_external: false,
                queue_drops: 1,
                write_dropped_samples: 4,
            },
        );
        let (sender, receiver) = mpsc::sync_channel::<QueuedMetrics>(1);
        let finished = finish_metric_run_worker(
            reported_run_id,
            MonitorRunState::Completed,
            None,
            2,
            &receiver,
            &mut store,
            &mut Vec::new(),
            4,
            8,
            &stats,
            &ingress,
        )
        .unwrap();
        assert_eq!(finished.state, MonitorRunState::Completed);
        assert_eq!(finished.dropped_samples, 7);
        drop(sender);

        drop(store);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn network_drain_is_bounded_under_continuous_producer() {
        let directory = temp_directory("network-fairness");
        let mut store = EventStore::open(directory.join("network.sqlite3")).unwrap();
        let session_id = store
            .create_session("network fairness", SystemTime::now(), None)
            .unwrap();
        let (sender, receiver) = mpsc::sync_channel::<QueuedNetworkEvent>(2);
        for sequence in 0..2 {
            sender
                .try_send(QueuedNetworkEvent {
                    session_id,
                    event: network_event(sequence),
                })
                .unwrap();
        }
        let stop = Arc::new(AtomicBool::new(false));
        let producer_stop = Arc::clone(&stop);
        let producer = thread::spawn(move || {
            let mut sequence = 2_u64;
            while !producer_stop.load(Ordering::Relaxed) {
                match sender.try_send(QueuedNetworkEvent {
                    session_id,
                    event: network_event(sequence),
                }) {
                    Ok(()) => sequence = sequence.saturating_add(1),
                    Err(mpsc::TrySendError::Full(_)) => thread::yield_now(),
                    Err(mpsc::TrySendError::Disconnected(_)) => break,
                }
            }
        });

        let consumer_stats = Arc::new(SharedNetworkStats::default());
        let (done_sender, done_receiver) = mpsc::channel();
        let consumer = thread::spawn(move || {
            let mut batch = Vec::new();
            let result = drain_network_event_receiver(
                &receiver,
                &mut batch,
                2,
                2,
                &mut store,
                &consumer_stats,
            );
            let _ = done_sender.send((
                result.map(|()| batch.len()),
                consumer_stats.persisted_events.load(Ordering::Relaxed),
            ));
        });
        let (result, persisted) = done_receiver
            .recv_timeout(Duration::from_secs(5))
            .expect("bounded network drain must return while a producer refills the queue");
        assert_eq!(result.unwrap(), 0);
        assert_eq!(persisted, 2);

        stop.store(true, Ordering::Relaxed);
        producer.join().unwrap();
        consumer.join().unwrap();
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn flush_control_returns_under_continuous_network_submission() {
        let directory = temp_directory("network-control-fairness");
        let service = Arc::new(
            StorageService::start(StorageServiceOptions {
                database_path: directory.join("network.sqlite3"),
                etl_directory: directory.join("etl"),
                ingest_queue_capacity: 2,
                collector_queue_capacity: 2,
                batch_size: 2,
                flush_interval: Duration::from_millis(5),
            })
            .unwrap(),
        );
        let session = service
            .create_session("network flood")
            .unwrap()
            .recv()
            .unwrap()
            .unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let producer_stop = Arc::clone(&stop);
        let producer_service = Arc::clone(&service);
        let producer = thread::spawn(move || {
            let mut sequence = 0_u64;
            while !producer_stop.load(Ordering::Relaxed) {
                match producer_service
                    .try_submit_network(session.session_id, network_event(sequence))
                {
                    Ok(()) => sequence = sequence.saturating_add(1),
                    Err(_) => thread::yield_now(),
                }
            }
        });
        let deadline = Instant::now() + Duration::from_secs(5);
        while service.network_stats().submitted_events == 0 {
            assert!(
                Instant::now() < deadline,
                "network producer did not submit an event in time"
            );
            thread::sleep(Duration::from_millis(5));
        }
        for _ in 0..10 {
            service
                .flush()
                .unwrap()
                .recv_timeout(Duration::from_secs(5))
                .expect("flush control must return while network ingress keeps refilling")
                .unwrap();
        }
        assert!(service.network_stats().persisted_events > 0);
        stop.store(true, Ordering::Relaxed);
        producer.join().unwrap();
        let service = Arc::try_unwrap(service).ok().expect("unique service owner");
        service.shutdown().unwrap();
        std::fs::remove_dir_all(directory).unwrap();
    }
}
