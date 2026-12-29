use std::collections::HashSet;
use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rusqlite::types::Value;
use rusqlite::{
    Connection, OpenFlags, OptionalExtension, TransactionBehavior, params, params_from_iter,
};
use tracelens_analysis::profiler::CpuProfileSample;
use tracelens_analysis::rules::{
    DiagnosticRunReport, MAX_RULES_PER_RUN, RuleDefinition, RuleError, RuleExecution, validate_rule,
};
use tracelens_correlation::{
    EvidenceCompleteness, ProcessAnalysis, ProcessInstance,
    ProcessInstanceId as CorrelatedProcessInstanceId, ProcessStartBurst, Relation,
    UnmatchedExitReason, UnmatchedProcessExit,
};
use tracelens_model::{ProcessAction, ProcessEvent, TraceEvent, TraceEventKind};

use crate::StorageError;
use tracelens_filesystem::{
    FileActivityEvent, FileActivitySource, FileIdentity, FileOperation, KernelFileObject,
    ObservationSemantic, OperationOutcome, USN_REASON_RENAME_NEW_NAME, USN_REASON_RENAME_OLD_NAME,
    UsnChange, VolumeFileId, VolumeFileIdValue, VolumeIdentity,
};
use tracelens_metrics::{
    CollectionStatus, MetricSample, MetricType, MetricsError, ProcessInstanceId,
};
use tracelens_network::{
    ConnectionInstanceId, ConnectionLifecycle, NetworkAnomaly, NetworkDirection, NetworkEndpoint,
    NetworkEvent, NetworkEventKind, NetworkProtocol, NetworkTuple, ProcessAttribution,
};

#[path = "knowledge.rs"]
pub(crate) mod knowledge;

const SCHEMA_VERSION: i64 = 8;
const MIGRATION_0001: &str = include_str!("../migrations/0001_initial.sql");
const MIGRATION_0002: &str = include_str!("../migrations/0002_metrics.sql");
const MIGRATION_0003: &str = include_str!("../migrations/0003_analysis.sql");
const MIGRATION_0004: &str = include_str!("../migrations/0004_file_activity.sql");
const MIGRATION_0005: &str = include_str!("../migrations/0005_network_analysis.sql");
const MIGRATION_0006: &str = include_str!("../migrations/0006_diagnostics.sql");
const MIGRATION_0007: &str = include_str!("../migrations/0007_profiler.sql");
const MIGRATION_0008: &str = include_str!("../migrations/0008_knowledge_base.sql");
pub const MAX_QUERY_PAGE_SIZE: usize = 10_000;
/// Maximum number of stored network events one bounded anomaly analysis scans
/// in chronological order before reporting incomplete window coverage.
const MAX_NETWORK_ANOMALY_SCAN_EVENTS: usize = 100_000;
const MAX_RULE_JSON_BYTES: usize = 256 * 1024;
const MAX_EXECUTION_JSON_BYTES: usize = 16 * 1024 * 1024;
const MAX_REPORT_JSON_BYTES: usize = 16 * 1024 * 1024;
const MAX_DIAGNOSTIC_TASK_TIMEOUT: Duration = Duration::from_secs(7 * 24 * 60 * 60);
const DIAGNOSTIC_RUN_REPORT_SCHEMA_VERSION: u32 = 1;

/// Durable state of one user-initiated diagnostic workflow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiagnosticTaskState {
    Pending,
    CheckingSources,
    AwaitingConsent,
    Collecting,
    Analyzing,
    Completed,
    Cancelled,
    TimedOut,
    Failed,
    Interrupted,
}

impl DiagnosticTaskState {
    fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::CheckingSources => "checking_sources",
            Self::AwaitingConsent => "awaiting_consent",
            Self::Collecting => "collecting",
            Self::Analyzing => "analyzing",
            Self::Completed => "completed",
            Self::Cancelled => "cancelled",
            Self::TimedOut => "timed_out",
            Self::Failed => "failed",
            Self::Interrupted => "interrupted",
        }
    }

    fn parse(value: &str) -> Result<Self, StorageError> {
        match value {
            "pending" => Ok(Self::Pending),
            "checking_sources" => Ok(Self::CheckingSources),
            "awaiting_consent" => Ok(Self::AwaitingConsent),
            "collecting" => Ok(Self::Collecting),
            "analyzing" => Ok(Self::Analyzing),
            "completed" => Ok(Self::Completed),
            "cancelled" => Ok(Self::Cancelled),
            "timed_out" => Ok(Self::TimedOut),
            "failed" => Ok(Self::Failed),
            "interrupted" => Ok(Self::Interrupted),
            other => Err(StorageError::CorruptData(format!(
                "unknown diagnostic task state {other:?}"
            ))),
        }
    }

    fn can_transition_to(self, next: Self) -> bool {
        use DiagnosticTaskState as State;
        matches!(
            (self, next),
            (
                State::Pending,
                State::CheckingSources | State::Cancelled | State::TimedOut | State::Failed
            ) | (
                State::CheckingSources,
                State::AwaitingConsent
                    | State::Collecting
                    | State::Analyzing
                    | State::Cancelled
                    | State::TimedOut
                    | State::Failed
            ) | (
                State::AwaitingConsent,
                State::Collecting | State::Cancelled | State::TimedOut | State::Failed
            ) | (
                State::Collecting,
                State::Analyzing | State::Cancelled | State::TimedOut | State::Failed
            ) | (
                State::Analyzing,
                State::Completed | State::Cancelled | State::TimedOut | State::Failed
            )
        )
    }
}

/// Keyset cursor for stable, bounded diagnostic-task history.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiagnosticTaskCursor {
    pub created_at: SystemTime,
    pub task_id: i64,
}

/// Persisted workflow state with validated, typed report data.
#[derive(Debug, Clone, PartialEq)]
pub struct StoredDiagnosticTask {
    pub task_id: i64,
    pub scenario_id: String,
    pub state: DiagnosticTaskState,
    pub created_at: SystemTime,
    pub updated_at: SystemTime,
    pub timeout_at: SystemTime,
    pub session_id: Option<i64>,
    pub monitor_run_id: Option<i64>,
    pub error_message: Option<String>,
    pub report: Option<DiagnosticRunReport>,
}

/// State and optional resource links recorded on one workflow transition.
#[derive(Debug, Clone, PartialEq)]
pub struct DiagnosticTaskUpdate {
    pub task_id: i64,
    pub state: DiagnosticTaskState,
    pub session_id: Option<i64>,
    pub monitor_run_id: Option<i64>,
    pub error_message: Option<String>,
    pub report: Option<DiagnosticRunReport>,
}

/// State of one persisted trace session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    Recording,
    Completed,
    Interrupted,
    Failed,
}

impl SessionState {
    fn as_str(self) -> &'static str {
        match self {
            Self::Recording => "recording",
            Self::Completed => "completed",
            Self::Interrupted => "interrupted",
            Self::Failed => "failed",
        }
    }

    fn parse(value: &str) -> Result<Self, StorageError> {
        match value {
            "recording" => Ok(Self::Recording),
            "completed" => Ok(Self::Completed),
            "interrupted" => Ok(Self::Interrupted),
            "failed" => Ok(Self::Failed),
            other => Err(StorageError::CorruptData(format!(
                "unknown persisted session state {other:?}"
            ))),
        }
    }
}

/// Persisted session metadata and loss counters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredSession {
    pub session_id: i64,
    pub name: String,
    pub state: SessionState,
    pub started_at: SystemTime,
    pub ended_at: Option<SystemTime>,
    pub etl_path: Option<PathBuf>,
    pub event_count: u64,
    pub etw_events_lost: u64,
    pub etw_log_buffers_lost: u64,
    pub etw_realtime_buffers_lost: u64,
    pub collector_queue_drops: u64,
    pub storage_queue_drops: u64,
    pub decode_errors: u64,
    pub callback_panics: u64,
    pub last_error: Option<String>,
}

/// Loss and callback counters committed with a session state transition.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionStatistics {
    pub etw_events_lost: u64,
    pub etw_log_buffers_lost: u64,
    pub etw_realtime_buffers_lost: u64,
    pub collector_queue_drops: u64,
    pub storage_queue_drops: u64,
    pub decode_errors: u64,
    pub callback_panics: u64,
    pub last_error: Option<String>,
}

/// Keyset cursor for stable event paging ordered by timestamp and row ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EventCursor {
    pub timestamp: SystemTime,
    pub event_id: i64,
}

/// Keyset cursor for stable reverse-chronological session pages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionCursor {
    pub started_at: SystemTime,
    pub session_id: i64,
}

/// Bounded historical process-event query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventQuery {
    pub session_id: i64,
    pub after: Option<EventCursor>,
    pub from: Option<SystemTime>,
    pub through: Option<SystemTime>,
    pub process_id: Option<u32>,
    pub order: EventOrder,
    pub limit: usize,
}

/// Stable ordering direction for bounded event pages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EventOrder {
    #[default]
    OldestFirst,
    NewestFirst,
}

/// A normalized event together with its persistent row identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredEvent {
    pub event_id: i64,
    pub session_id: i64,
    pub event: TraceEvent,
}

/// Keyset cursor for stable file activity paging.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileActivityCursor {
    pub timestamp: Option<SystemTime>,
    pub activity_id: i64,
}

/// Bounded historical file event/USN query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileActivityQuery {
    pub session_id: Option<i64>,
    pub after: Option<FileActivityCursor>,
    pub from: Option<SystemTime>,
    pub through: Option<SystemTime>,
    pub process_id: Option<u32>,
    pub operation: Option<FileOperation>,
    pub path_contains: Option<String>,
    pub file_identity: Option<FileIdentity>,
    pub source: Option<FileActivitySource>,
    pub order: EventOrder,
    pub limit: usize,
}

/// Process attribution retains unresolved and ambiguous PID/time matches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileProcessAssociation {
    Resolved(CorrelatedProcessInstanceId),
    Ambiguous { candidate_count: u64 },
    Unknown { reason: String },
}

/// Stored file observation with optional process-instance correlation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredFileActivity {
    pub activity_id: i64,
    pub session_id: Option<i64>,
    pub event: FileActivityEvent,
    pub file_name: Option<String>,
    pub raw_evidence: String,
    pub process_association: FileProcessAssociation,
    pub rename_pair: Option<StoredFileRenamePair>,
}

/// Keyset cursor for bounded network-event pages ordered by time and row ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetworkEventCursor {
    pub timestamp: SystemTime,
    pub network_event_id: i64,
}

/// Filtered, bounded query for stored provider network events.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkEventQuery {
    pub session_id: Option<i64>,
    pub after: Option<NetworkEventCursor>,
    pub from: Option<SystemTime>,
    pub through: Option<SystemTime>,
    pub process_id: Option<u32>,
    pub provider_guid: Option<u128>,
    pub event_kind: Option<NetworkEventKind>,
    pub order: EventOrder,
    pub limit: usize,
}

/// Canonical persisted network observation, linked to a provider-key-derived
/// connection identity when the source supplied a connection key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredNetworkEvent {
    pub network_event_id: i64,
    pub session_id: i64,
    pub event: NetworkEvent,
    pub connection_id: Option<ConnectionInstanceId>,
    pub process_attribution: ProcessAttribution,
}

/// Keyset cursor for connection lifecycle pages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetworkConnectionCursor {
    pub first_observed_at: SystemTime,
    pub network_connection_row_id: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkConnectionQuery {
    pub session_id: Option<i64>,
    pub after: Option<NetworkConnectionCursor>,
    pub from: Option<SystemTime>,
    pub through: Option<SystemTime>,
    pub process_id: Option<u32>,
    pub lifecycle: Option<ConnectionLifecycle>,
    pub order: EventOrder,
    pub limit: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredNetworkConnection {
    pub network_connection_row_id: i64,
    pub session_id: i64,
    pub id: ConnectionInstanceId,
    pub first_observed_at: SystemTime,
    pub last_observed_at: SystemTime,
    pub ended_at: Option<SystemTime>,
    pub lifecycle: ConnectionLifecycle,
    pub timeout_kind: Option<tracelens_network::TimeoutKind>,
    pub tuple: Option<NetworkTuple>,
    pub process_id: Option<u32>,
    pub process_start_key: Option<u64>,
    pub process_attribution: ProcessAttribution,
    pub transmitted_bytes: u64,
    pub received_bytes: u64,
    pub retransmitted_bytes: u64,
    pub retransmission_count: u64,
    /// Latest raw provider value. Its cumulative/delta semantics are not
    /// assumed because providers can define this counter differently.
    pub provider_reported_retransmission_count: Option<u64>,
    pub observation_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkProcessRankingQuery {
    pub session_id: Option<i64>,
    pub from: Option<SystemTime>,
    pub through: Option<SystemTime>,
    pub limit: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkProcessRank {
    pub process_id: Option<u32>,
    pub process_attribution: ProcessAttribution,
    pub connection_count: u64,
    pub event_count: u64,
    pub failed_connections: u64,
    pub reset_connections: u64,
    pub transmitted_bytes: u64,
    pub received_bytes: u64,
    pub retransmitted_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkAnomalyQuery {
    pub session_id: i64,
    pub from: SystemTime,
    pub through: SystemTime,
    pub process_id: Option<u32>,
    pub config: tracelens_network::NetworkAnalysisConfig,
    pub limit: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkAnomalyPage {
    pub anomalies: Vec<NetworkAnomaly>,
    /// Stored events actually scanned for this analysis.
    pub analyzed_event_count: usize,
    /// True when either stored-event scanning or the returned anomaly list was
    /// bounded. See the two specific flags for which limit applied.
    pub truncated: bool,
    /// True when more stored events matched the query than [`Self::scan_limit`].
    pub event_scan_truncated: bool,
    /// True when more anomalies were detected than the requested result limit.
    pub anomalies_truncated: bool,
    /// Maximum number of stored events this analysis was allowed to scan.
    pub scan_limit: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NetworkCollectionStatistics {
    pub etw_events_lost: u64,
    pub etw_log_buffers_lost: u64,
    pub etw_realtime_buffers_lost: u64,
    pub callbacks_seen: u64,
    pub queue_dropped_events: u64,
    pub queue_saturated_events: u64,
    pub consumer_disconnected_drops: u64,
    pub decode_errors: u64,
    pub callback_panics: u64,
    pub storage_queue_drops: u64,
    pub storage_write_failed_events: u64,
    pub last_decode_error: Option<String>,
    pub last_storage_error: Option<String>,
}

/// USN rename-old/new records paired by file identity and adjacent rename
/// evidence in journal order. Names are directory-entry names, not absolute
/// paths. Different parent IDs indicate a directory move.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredFileRenamePair {
    pub old_usn: i64,
    pub new_usn: i64,
    pub old_name: Option<String>,
    pub new_name: Option<String>,
    pub old_parent_file_id: VolumeFileId,
    pub new_parent_file_id: VolumeFileId,
    pub moved_between_directories: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UsnContinuityStatus {
    Continuous,
    Gap,
    Unsupported,
    Unavailable,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredUsnJournalState {
    pub volume_id: String,
    pub volume_root: String,
    pub journal_id: u64,
    pub last_read_usn: i64,
    pub first_usn: i64,
    pub next_usn: i64,
    pub continuity_status: UsnContinuityStatus,
    pub gap_message: Option<String>,
    pub updated_at: SystemTime,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileActivityRank {
    pub volume_id: Option<String>,
    pub file_identity: Option<FileIdentity>,
    pub path: Option<String>,
    pub file_name: Option<String>,
    pub total_observations: u64,
    pub read_observations: u64,
    pub write_observations: u64,
    pub process_count: u64,
}

/// Bounded query over persisted analysis relations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelationQuery {
    pub session_id: i64,
    pub after: Option<RelationCursor>,
    pub from: Option<SystemTime>,
    pub through: Option<SystemTime>,
    pub algorithm_version: Option<String>,
    pub limit: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelationCursor {
    pub timestamp: SystemTime,
    pub relation_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessInstanceCursor {
    pub start_timestamp: SystemTime,
    pub process_instance_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessInstanceQuery {
    pub session_id: i64,
    pub after: Option<ProcessInstanceCursor>,
    pub from: Option<SystemTime>,
    pub through: Option<SystemTime>,
    pub process_id: Option<u32>,
    pub algorithm_version: Option<String>,
    pub limit: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnalysisSummary {
    pub session_id: i64,
    pub algorithm_version: String,
    pub burst_algorithm_version: String,
    pub process_instance_count: u64,
    pub relation_count: u64,
    pub unmatched_exit_count: u64,
    pub process_start_burst_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnmatchedExitQuery {
    pub session_id: i64,
    pub algorithm_version: String,
    pub after_event_id: Option<i64>,
    pub limit: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BurstCursor {
    pub start_timestamp: SystemTime,
    pub cluster_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BurstQuery {
    pub session_id: i64,
    pub after: Option<BurstCursor>,
    pub from: Option<SystemTime>,
    pub through: Option<SystemTime>,
    pub algorithm_version: Option<String>,
    pub limit: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MonitorRunState {
    Recording,
    Completed,
    Interrupted,
    Failed,
}

impl MonitorRunState {
    fn as_str(self) -> &'static str {
        match self {
            Self::Recording => "recording",
            Self::Completed => "completed",
            Self::Interrupted => "interrupted",
            Self::Failed => "failed",
        }
    }

    fn parse(value: &str) -> Result<Self, StorageError> {
        match value {
            "recording" => Ok(Self::Recording),
            "completed" => Ok(Self::Completed),
            "interrupted" => Ok(Self::Interrupted),
            "failed" => Ok(Self::Failed),
            other => Err(StorageError::CorruptData(format!(
                "unknown persisted metric run state {other:?}"
            ))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredMonitorRun {
    pub run_id: i64,
    pub name: String,
    pub state: MonitorRunState,
    pub started_at: SystemTime,
    pub ended_at: Option<SystemTime>,
    pub sample_count: u64,
    pub dropped_samples: u64,
    pub last_error: Option<String>,
}

/// Durable lifecycle state for a real ETW CPU profiler run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfilerRunState {
    Recording,
    Completed,
    Failed,
    Interrupted,
}

impl ProfilerRunState {
    fn as_str(self) -> &'static str {
        match self {
            Self::Recording => "recording",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Interrupted => "interrupted",
        }
    }

    fn parse(value: &str) -> Result<Self, StorageError> {
        match value {
            "recording" => Ok(Self::Recording),
            "completed" => Ok(Self::Completed),
            "failed" => Ok(Self::Failed),
            "interrupted" => Ok(Self::Interrupted),
            other => Err(StorageError::CorruptData(format!(
                "unknown persisted profiler run state {other:?}"
            ))),
        }
    }
}

/// Metadata and collection-quality counters for a single raw-QPC profile run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredProfilerRun {
    pub run_id: i64,
    pub name: String,
    pub state: ProfilerRunState,
    pub depth: String,
    pub started_at: SystemTime,
    pub ended_at: Option<SystemTime>,
    pub config_json: String,
    pub stats_json: String,
    pub sample_count: u64,
    pub dropped_samples: u64,
    pub last_error: Option<String>,
}

/// Stable keyset cursor for one profile run's persisted samples.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProfileSampleCursor {
    pub sample_row_id: i64,
}

/// Bounded raw-QPC sample query. QPC filters are valid only within the run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileSampleQuery {
    pub run_id: i64,
    pub after: Option<ProfileSampleCursor>,
    pub process_id: Option<u32>,
    pub thread_id: Option<u32>,
    pub from_qpc_ticks: Option<i64>,
    pub through_qpc_ticks: Option<i64>,
    pub limit: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredProfileSample {
    pub sample_row_id: i64,
    pub sample: CpuProfileSample,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MetricCursor {
    pub timestamp: SystemTime,
    pub metric_id: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MetricOrder {
    #[default]
    OldestFirst,
    NewestFirst,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetricQuery {
    pub run_id: i64,
    pub after: Option<MetricCursor>,
    pub from: Option<SystemTime>,
    pub through: Option<SystemTime>,
    pub metric_type: Option<MetricType>,
    pub process_id: Option<u32>,
    pub process_creation_time_100ns: Option<u64>,
    pub limit: usize,
    pub order: MetricOrder,
}

#[derive(Debug, Clone, PartialEq)]
pub struct StoredMetricSample {
    pub metric_id: i64,
    pub run_id: i64,
    pub sample: MetricSample,
}

/// SQLite database owner. Keep this on a storage worker thread for UI use.
pub struct EventStore {
    path: PathBuf,
    _database_lock: File,
    connection: Connection,
}

/// Separate analysis connection. It takes a bounded event-ID snapshot so live
/// ingestion can continue while pages are analyzed without retaining all rows.
pub(crate) struct AnalysisDatabase {
    connection: Connection,
}

impl AnalysisDatabase {
    pub(crate) fn open(path: &Path) -> Result<Self, StorageError> {
        let connection = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|error| StorageError::sqlite("open analysis database connection", error))?;
        connection
            .busy_timeout(Duration::from_secs(5))
            .map_err(|error| StorageError::sqlite("configure analysis SQLite timeout", error))?;
        connection
            .execute_batch("PRAGMA foreign_keys = ON;")
            .map_err(|error| StorageError::sqlite("configure analysis foreign keys", error))?;
        Ok(Self { connection })
    }

    pub(crate) fn event_snapshot_max_id(&self, session_id: i64) -> Result<i64, StorageError> {
        let exists = self
            .connection
            .query_row(
                "SELECT 1 FROM sessions WHERE session_id = ?1",
                [session_id],
                |_| Ok(()),
            )
            .optional()
            .map_err(|error| StorageError::sqlite("check analysis session", error))?;
        if exists.is_none() {
            return Err(StorageError::SessionNotFound(session_id));
        }
        self.connection
            .query_row(
                "SELECT COALESCE(MAX(event_id), 0) FROM events WHERE session_id = ?1",
                [session_id],
                |row| row.get(0),
            )
            .map_err(|error| StorageError::sqlite("snapshot analysis event range", error))
    }

    pub(crate) fn event_completeness(
        &self,
        session_id: i64,
    ) -> Result<(EvidenceCompleteness, String), StorageError> {
        let (
            events,
            log_buffers,
            realtime_buffers,
            collector_drops,
            storage_drops,
            decode_errors,
            callback_panics,
        ): (i64, i64, i64, i64, i64, i64, i64) = self
            .connection
            .query_row(
                "SELECT etw_events_lost, etw_log_buffers_lost, etw_realtime_buffers_lost,
                        collector_queue_drops, storage_queue_drops, decode_errors, callback_panics
                 FROM sessions WHERE session_id = ?1",
                [session_id],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                        row.get(6)?,
                    ))
                },
            )
            .map_err(|error| match error {
                rusqlite::Error::QueryReturnedNoRows => StorageError::SessionNotFound(session_id),
                other => StorageError::sqlite("read session event loss counters", other),
            })?;
        let losses = [
            events,
            log_buffers,
            realtime_buffers,
            collector_drops,
            storage_drops,
            decode_errors,
            callback_panics,
        ]
        .into_iter()
        .try_fold(0_u64, |total, count| {
            u64::try_from(count)
                .ok()
                .and_then(|count| total.checked_add(count))
        })
        .ok_or_else(|| StorageError::CorruptData("invalid event loss counters".to_owned()))?;
        let evidence = if losses > 0 {
            EvidenceCompleteness::Incomplete {
                // Buffer loss counters count buffers, not events. Keep the
                // event count unavailable and include every raw counter below.
                lost_event_count: None,
            }
        } else {
            EvidenceCompleteness::Unknown {
                reason:
                    "loss counters are zero, but no affirmative completeness evidence is recorded"
                        .to_owned(),
            }
        };
        let explanation = format!(
            "Session collection counters: ETW events lost={events}, ETW log buffers lost={log_buffers}, ETW realtime buffers lost={realtime_buffers}, collector queue drops={collector_drops}, storage queue drops={storage_drops}, decode errors={decode_errors}, callback panics={callback_panics}. Aggregate reported counter units={losses}. Buffer counters are not an estimate of missed event count."
        );
        Ok((evidence, explanation))
    }

    pub(crate) fn query_process_page(
        &self,
        session_id: i64,
        max_event_id: i64,
        after: Option<EventCursor>,
        limit: usize,
    ) -> Result<Vec<StoredEvent>, StorageError> {
        let limit = checked_limit(limit)?;
        let mut sql = String::from(
            "SELECT event_id, session_id, timestamp_unix_ns, process_action, process_id,
                    parent_process_id, image_name, command_line
             FROM events WHERE session_id = ? AND event_id <= ?",
        );
        let mut values = vec![Value::Integer(session_id), Value::Integer(max_event_id)];
        if let Some(cursor) = after {
            let timestamp = system_time_to_unix_ns(cursor.timestamp)?;
            sql.push_str(
                " AND (timestamp_unix_ns > ? OR
                      (timestamp_unix_ns = ? AND event_id > ?))",
            );
            values.extend([
                Value::Integer(timestamp),
                Value::Integer(timestamp),
                Value::Integer(cursor.event_id),
            ]);
        }
        sql.push_str(" ORDER BY timestamp_unix_ns ASC, event_id ASC LIMIT ?");
        values.push(Value::Integer(limit));
        let mut statement = self
            .connection
            .prepare(&sql)
            .map_err(|error| StorageError::sqlite("prepare analysis event page", error))?;
        let rows = statement
            .query_map(params_from_iter(values.iter()), stored_event_from_row)
            .map_err(|error| StorageError::sqlite("query analysis event page", error))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|error| StorageError::sqlite("decode analysis event page", error))
    }

    pub(crate) fn persist_process_analysis(
        &mut self,
        session_id: i64,
        analysis: &ProcessAnalysis,
        bursts: &[ProcessStartBurst],
        algorithm_version: &str,
        burst_algorithm_version: &str,
        cancellation: &AtomicBool,
    ) -> Result<(), StorageError> {
        if analysis.relations.iter().any(|relation| {
            relation.session_id != session_id || relation.algorithm_version != algorithm_version
        }) {
            return Err(StorageError::CorruptData(
                "analysis contains relations for a different session or algorithm version"
                    .to_owned(),
            ));
        }
        let mut source_event_ids = HashSet::new();
        for instance in &analysis.process_instances {
            ensure_analysis_active(cancellation)?;
            if instance.id.session_id != session_id
                || instance
                    .parent_instance_id
                    .is_some_and(|id| id.session_id != session_id)
                || instance
                    .child_instance_ids
                    .iter()
                    .any(|id| id.session_id != session_id)
            {
                return Err(StorageError::CorruptData(
                    "process instance belongs to a different session".to_owned(),
                ));
            }
            source_event_ids.extend(instance.source_event_ids.iter().copied());
            source_event_ids.insert(instance.start_event_id);
            if let Some(end_event_id) = instance.end_event_id {
                source_event_ids.insert(end_event_id);
            }
        }
        for relation in &analysis.relations {
            ensure_analysis_active(cancellation)?;
            source_event_ids.extend(relation.source_event_ids.iter().copied());
        }
        for burst in bursts {
            ensure_analysis_active(cancellation)?;
            if burst.session_id != session_id || burst.algorithm_version != burst_algorithm_version
            {
                return Err(StorageError::CorruptData(
                    "burst result belongs to a different session or algorithm version".to_owned(),
                ));
            }
            if burst
                .process_instance_ids
                .iter()
                .any(|id| id.session_id != session_id)
            {
                return Err(StorageError::CorruptData(
                    "burst includes a process instance from another session".to_owned(),
                ));
            }
            source_event_ids.extend(burst.source_event_ids.iter().copied());
        }
        let mut detailed_exit_ids = Vec::with_capacity(analysis.unmatched_exits.len());
        for unmatched in &analysis.unmatched_exits {
            ensure_analysis_active(cancellation)?;
            if unmatched.session_id != session_id {
                return Err(StorageError::CorruptData(
                    "unmatched process exit belongs to a different session".to_owned(),
                ));
            }
            detailed_exit_ids.push(unmatched.event_id);
            source_event_ids.insert(unmatched.event_id);
            let UnmatchedExitReason::NoUniqueActiveInstance {
                candidate_process_instance_ids,
            } = &unmatched.reason;
            for candidate in candidate_process_instance_ids {
                if candidate.session_id != session_id {
                    return Err(StorageError::CorruptData(
                        "unmatched exit candidate belongs to a different session".to_owned(),
                    ));
                }
                source_event_ids.insert(candidate.start_event_id);
            }
        }
        let mut legacy_exit_ids = analysis.unmatched_exit_event_ids.clone();
        detailed_exit_ids.sort_unstable();
        legacy_exit_ids.sort_unstable();
        if detailed_exit_ids != legacy_exit_ids {
            return Err(StorageError::CorruptData(
                "unmatched exit IDs do not match their detailed evidence records".to_owned(),
            ));
        }
        self.validate_source_event_ids(session_id, &source_event_ids, cancellation)?;
        ensure_analysis_active(cancellation)?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| StorageError::sqlite("begin analysis result transaction", error))?;
        transaction
            .execute(
                "DELETE FROM analysis_process_instances
                 WHERE session_id = ?1 AND algorithm_version = ?2",
                params![session_id, algorithm_version],
            )
            .map_err(|error| StorageError::sqlite("replace prior process analysis", error))?;
        transaction
            .execute(
                "DELETE FROM analysis_relations
                 WHERE session_id = ?1 AND algorithm_version = ?2",
                params![session_id, algorithm_version],
            )
            .map_err(|error| StorageError::sqlite("replace prior relation analysis", error))?;
        transaction
            .execute(
                "DELETE FROM analysis_unmatched_events
                 WHERE session_id = ?1 AND algorithm_version = ?2",
                params![session_id, algorithm_version],
            )
            .map_err(|error| {
                StorageError::sqlite("replace prior unmatched-event analysis", error)
            })?;
        transaction
            .execute(
                "DELETE FROM analysis_process_start_bursts
                 WHERE session_id = ?1 AND algorithm_version = ?2",
                params![session_id, burst_algorithm_version],
            )
            .map_err(|error| {
                StorageError::sqlite("replace prior process-start burst analysis", error)
            })?;

        for instance in &analysis.process_instances {
            ensure_analysis_active(cancellation)?;
            insert_process_instance(&transaction, session_id, algorithm_version, instance)?;
        }
        for relation in &analysis.relations {
            ensure_analysis_active(cancellation)?;
            insert_relation(&transaction, relation)?;
        }
        for unmatched in &analysis.unmatched_exits {
            ensure_analysis_active(cancellation)?;
            let UnmatchedExitReason::NoUniqueActiveInstance {
                candidate_process_instance_ids,
            } = &unmatched.reason;
            let candidates =
                serde_json::to_string(candidate_process_instance_ids).map_err(|error| {
                    StorageError::CorruptData(format!(
                        "encode unmatched exit candidate process IDs: {error}"
                    ))
                })?;
            transaction
                .execute(
                    "INSERT INTO analysis_unmatched_events (
                        session_id, algorithm_version, event_id, process_id, reason,
                        candidate_process_instance_ids_json
                     ) VALUES (?1, ?2, ?3, ?4, 'no_unique_active_instance', ?5)",
                    params![
                        session_id,
                        algorithm_version,
                        unmatched.event_id,
                        i64::from(unmatched.process_id),
                        candidates
                    ],
                )
                .map_err(|error| StorageError::sqlite("persist unmatched process exit", error))?;
        }
        for burst in bursts {
            ensure_analysis_active(cancellation)?;
            insert_process_start_burst(&transaction, burst)?;
        }
        ensure_analysis_active(cancellation)?;
        transaction
            .commit()
            .map_err(|error| StorageError::sqlite("commit process analysis results", error))
    }

    fn validate_source_event_ids(
        &self,
        session_id: i64,
        source_event_ids: &HashSet<i64>,
        cancellation: &AtomicBool,
    ) -> Result<(), StorageError> {
        let event_ids = source_event_ids.iter().copied().collect::<Vec<_>>();
        for chunk in event_ids.chunks(500) {
            ensure_analysis_active(cancellation)?;
            let placeholders = std::iter::repeat_n("?", chunk.len())
                .collect::<Vec<_>>()
                .join(",");
            let sql = format!(
                "SELECT COUNT(*) FROM events WHERE session_id = ? AND event_id IN ({placeholders})"
            );
            let mut values = Vec::with_capacity(chunk.len() + 1);
            values.push(Value::Integer(session_id));
            values.extend(chunk.iter().copied().map(Value::Integer));
            let found: i64 = self
                .connection
                .query_row(&sql, params_from_iter(values.iter()), |row| row.get(0))
                .map_err(|error| StorageError::sqlite("validate analysis source events", error))?;
            if usize::try_from(found).ok() != Some(chunk.len()) {
                return Err(StorageError::CorruptData(
                    "analysis source event is missing or belongs to another session".to_owned(),
                ));
            }
        }
        Ok(())
    }
}

fn ensure_analysis_active(cancellation: &AtomicBool) -> Result<(), StorageError> {
    if cancellation.load(Ordering::Acquire) {
        Err(StorageError::AnalysisCancelled)
    } else {
        Ok(())
    }
}

impl EventStore {
    /// Open a database, configure WAL and migrate it. Previously recording sessions
    /// are marked interrupted as part of startup recovery.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StorageError> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|error| {
                StorageError::Io(format!(
                    "create database directory {}: {error}",
                    parent.display()
                ))
            })?;
        }

        let lock_path = PathBuf::from(format!("{}.lock", path.display()));
        let database_lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|error| {
                StorageError::Io(format!(
                    "open database lock file {}: {error}",
                    lock_path.display()
                ))
            })?;
        if let Err(error) = database_lock.try_lock() {
            return match error {
                std::fs::TryLockError::WouldBlock => Err(StorageError::DatabaseInUse(path)),
                std::fs::TryLockError::Error(error) => Err(StorageError::Io(format!(
                    "lock trace database {}: {error}",
                    path.display()
                ))),
            };
        }

        let connection = Connection::open(&path)
            .map_err(|error| StorageError::sqlite("open SQLite database", error))?;
        connection
            .busy_timeout(Duration::from_secs(5))
            .map_err(|error| StorageError::sqlite("configure SQLite busy timeout", error))?;

        let journal_mode: String = connection
            .query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))
            .map_err(|error| StorageError::sqlite("enable SQLite WAL mode", error))?;
        if !journal_mode.eq_ignore_ascii_case("wal") {
            return Err(StorageError::Configuration(format!(
                "SQLite refused WAL mode and selected {journal_mode:?}"
            )));
        }
        connection
            .pragma_update(None, "synchronous", "FULL")
            .map_err(|error| StorageError::sqlite("configure SQLite durability", error))?;
        connection
            .pragma_update(None, "foreign_keys", true)
            .map_err(|error| StorageError::sqlite("enable SQLite foreign keys", error))?;
        connection
            .pragma_update(None, "wal_autocheckpoint", 1000_i64)
            .map_err(|error| StorageError::sqlite("configure SQLite WAL checkpointing", error))?;

        migrate(&connection)?;
        recover_interrupted_sessions(&connection)?;
        Ok(Self {
            path,
            _database_lock: database_lock,
            connection,
        })
    }

    /// Path used to open this database.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Create a new persisted recording session.
    pub fn create_session(
        &mut self,
        name: &str,
        started_at: SystemTime,
        etl_path: Option<&Path>,
    ) -> Result<i64, StorageError> {
        if name.trim().is_empty() {
            return Err(StorageError::InvalidInput(
                "session name must not be empty".to_owned(),
            ));
        }
        let started_at = system_time_to_unix_ns(started_at)?;
        let etl_path = etl_path.map(|path| path.to_string_lossy().into_owned());
        self.connection
            .execute(
                "INSERT INTO sessions(name, state, started_at_unix_ns, etl_path)\n                 VALUES (?1, 'recording', ?2, ?3)",
                params![name, started_at, etl_path],
            )
            .map_err(|error| StorageError::sqlite("create trace session", error))?;
        Ok(self.connection.last_insert_rowid())
    }

    /// Set or replace the native ETL file path associated with a session.
    pub fn set_etl_path(&mut self, session_id: i64, path: &Path) -> Result<(), StorageError> {
        let changed = self
            .connection
            .execute(
                "UPDATE sessions SET etl_path = ?1 WHERE session_id = ?2 AND state = 'recording'",
                params![path.to_string_lossy(), session_id],
            )
            .map_err(|error| StorageError::sqlite("set session ETL path", error))?;
        if changed == 0 {
            return Err(self.session_not_recording_or_missing(session_id)?);
        }
        Ok(())
    }

    /// Insert a batch of normalized events in one SQLite transaction.
    pub fn insert_events(
        &mut self,
        session_id: i64,
        events: &[TraceEvent],
    ) -> Result<u64, StorageError> {
        if events.is_empty() {
            return Ok(0);
        }
        let transaction = self
            .connection
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|error| StorageError::sqlite("begin event batch transaction", error))?;
        let state = transaction
            .query_row(
                "SELECT state FROM sessions WHERE session_id = ?1",
                [session_id],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map_err(|error| StorageError::sqlite("check event session state", error))?;
        match state {
            None => return Err(StorageError::SessionNotFound(session_id)),
            Some(state) if state != "recording" => {
                return Err(StorageError::SessionNotRecording { session_id, state });
            }
            Some(_) => {}
        }
        {
            let mut insert = transaction
                .prepare_cached(
                    "INSERT INTO events(\n                        session_id, timestamp_unix_ns, kind, process_action, process_id,\n                        parent_process_id, image_name, command_line\n                    ) VALUES (?1, ?2, 1, ?3, ?4, ?5, ?6, ?7)",
                )
                .map_err(|error| StorageError::sqlite("prepare event batch insert", error))?;
            for event in events {
                let timestamp = system_time_to_unix_ns(event.timestamp)?;
                let TraceEventKind::Process(process) = &event.kind;
                let action = match process.action {
                    ProcessAction::Started => 1_i64,
                    ProcessAction::Exited => 2_i64,
                };
                insert
                    .execute(params![
                        session_id,
                        timestamp,
                        action,
                        process.process_id,
                        process.parent_process_id,
                        process.image_name,
                        process.command_line,
                    ])
                    .map_err(|error| StorageError::sqlite("insert process event", error))?;
            }
        }
        transaction
            .execute(
                "UPDATE sessions SET event_count = event_count + ?1 WHERE session_id = ?2",
                params![events.len() as i64, session_id],
            )
            .map_err(|error| StorageError::sqlite("update persisted event count", error))?;
        transaction
            .commit()
            .map_err(|error| StorageError::sqlite("commit event batch", error))?;
        Ok(events.len() as u64)
    }

    /// Persist a bounded batch of real-time FileIo observations or USN changes.
    /// USN uniqueness is enforced by `(volume, journal ID, USN)` so a replayed
    /// range can safely resume after a process interruption.
    pub fn insert_file_activity(
        &mut self,
        session_id: Option<i64>,
        events: &[FileActivityEvent],
    ) -> Result<u64, StorageError> {
        if events.is_empty() {
            return Ok(0);
        }
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| {
                StorageError::sqlite("begin file activity batch transaction", error)
            })?;
        if let Some(session_id) = session_id {
            ensure_recording_session(&transaction, session_id)?;
        }
        let inserted = insert_file_activity_rows(&transaction, session_id, events)?;
        transaction
            .commit()
            .map_err(|error| StorageError::sqlite("commit file activity batch", error))?;
        Ok(inserted)
    }

    /// Insert one USN read batch and advance its checkpoint in the same SQLite
    /// transaction. A crash cannot persist a cursor ahead of its records.
    /// Replaying the batch is safe because `(volume, journal ID, USN)` is unique.
    pub fn insert_usn_batch_and_advance(
        &mut self,
        session_id: Option<i64>,
        state: &StoredUsnJournalState,
        events: &[FileActivityEvent],
    ) -> Result<u64, StorageError> {
        validate_usn_batch_state(state, events)?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| StorageError::sqlite("begin USN batch transaction", error))?;
        if let Some(session_id) = session_id {
            ensure_recording_session(&transaction, session_id)?;
        }
        let inserted = insert_file_activity_rows(&transaction, session_id, events)?;
        upsert_usn_journal_state_tx(&transaction, state)?;
        transaction
            .commit()
            .map_err(|error| StorageError::sqlite("commit USN batch and cursor", error))?;
        Ok(inserted)
    }

    /// Read a stable bounded page of file activity with exact process-instance
    /// attribution only when one lifecycle interval uniquely matches PID/time.
    pub fn query_file_activity(
        &self,
        query: &FileActivityQuery,
    ) -> Result<Vec<StoredFileActivity>, StorageError> {
        let limit = checked_limit(query.limit)?;
        if query
            .from
            .zip(query.through)
            .is_some_and(|(from, through)| from > through)
        {
            return Err(StorageError::InvalidInput(
                "file activity query start is after its end".to_owned(),
            ));
        }
        if let Some(session_id) = query.session_id {
            self.ensure_session_exists(session_id)?;
        }
        let mut sql = String::from(
            "SELECT activity_id, session_id, source, timestamp_unix_ns, operation,
                    process_id, thread_id, volume_id, identity_scope, file_identity_kind,
                    file_identity, parent_file_identity, path, file_name, size_bytes,
                    journal_id, usn, reason_bits, usn_timestamp_filetime,
                    usn_name_utf16, evidence,
                    (SELECT COUNT(*) FROM analysis_process_instances p
                     WHERE p.session_id = file_activity.session_id
                       AND p.algorithm_version = ?1
                       AND p.process_id = file_activity.process_id
                       AND p.start_timestamp_unix_ns <= file_activity.timestamp_unix_ns
                       AND (p.end_timestamp_unix_ns IS NULL OR
                            p.end_timestamp_unix_ns >= file_activity.timestamp_unix_ns)),
                    (SELECT p.start_event_id FROM analysis_process_instances p
                     WHERE p.session_id = file_activity.session_id
                       AND p.algorithm_version = ?1
                       AND p.process_id = file_activity.process_id
                       AND p.start_timestamp_unix_ns <= file_activity.timestamp_unix_ns
                       AND (p.end_timestamp_unix_ns IS NULL OR
                            p.end_timestamp_unix_ns >= file_activity.timestamp_unix_ns)
                     ORDER BY p.start_timestamp_unix_ns DESC LIMIT 1)
             FROM file_activity WHERE 1 = 1",
        );
        let mut values = vec![Value::Text(
            tracelens_correlation::ALGORITHM_VERSION.to_owned(),
        )];
        if let Some(session_id) = query.session_id {
            sql.push_str(" AND session_id = ?");
            values.push(Value::Integer(session_id));
        }
        if let Some(from) = query.from {
            sql.push_str(" AND timestamp_unix_ns >= ?");
            values.push(Value::Integer(system_time_to_unix_ns(from)?));
        }
        if let Some(through) = query.through {
            sql.push_str(" AND timestamp_unix_ns <= ?");
            values.push(Value::Integer(system_time_to_unix_ns(through)?));
        }
        if let Some(process_id) = query.process_id {
            sql.push_str(" AND process_id = ?");
            values.push(Value::Integer(i64::from(process_id)));
        }
        if let Some(operation) = query.operation {
            sql.push_str(" AND operation = ?");
            values.push(Value::Integer(encode_file_operation(operation)));
        }
        if let Some(path) = query.path_contains.as_deref() {
            sql.push_str(
                " AND instr(lower(COALESCE(path, '') || ' ' || COALESCE(file_name, '')), lower(?)) > 0",
            );
            values.push(Value::Text(path.to_owned()));
        }
        if let Some(source) = query.source {
            sql.push_str(" AND source = ?");
            values.push(Value::Integer(encode_file_source(source)));
        }
        if let Some(identity) = &query.file_identity {
            let (volume, scope, kind, bytes) = encode_file_identity(Some(identity));
            sql.push_str(" AND volume_id IS ? AND identity_scope IS ? AND file_identity_kind IS ? AND file_identity IS ?");
            values.push(volume.map_or(Value::Null, Value::Text));
            values.push(scope.map_or(Value::Null, Value::Text));
            values.push(kind.map_or(Value::Null, Value::Integer));
            values.push(bytes.map_or(Value::Null, Value::Blob));
        }
        if let Some(cursor) = query.after {
            let comparator = match query.order {
                EventOrder::OldestFirst => ">",
                EventOrder::NewestFirst => "<",
            };
            match (query.order, cursor.timestamp) {
                (EventOrder::OldestFirst, Some(timestamp)) => {
                    sql.push_str(&format!(
                        " AND timestamp_unix_ns IS NOT NULL AND
                            (timestamp_unix_ns {comparator} ? OR
                             (timestamp_unix_ns = ? AND activity_id {comparator} ?))"
                    ));
                    let timestamp = system_time_to_unix_ns(timestamp)?;
                    values.extend([
                        Value::Integer(timestamp),
                        Value::Integer(timestamp),
                        Value::Integer(cursor.activity_id),
                    ]);
                }
                (EventOrder::OldestFirst, None) => {
                    sql.push_str(
                        " AND (timestamp_unix_ns IS NOT NULL OR
                              (timestamp_unix_ns IS NULL AND activity_id > ?))",
                    );
                    values.push(Value::Integer(cursor.activity_id));
                }
                (EventOrder::NewestFirst, Some(timestamp)) => {
                    sql.push_str(&format!(
                        " AND (timestamp_unix_ns IS NULL OR timestamp_unix_ns {comparator} ? OR
                              (timestamp_unix_ns = ? AND activity_id {comparator} ?))"
                    ));
                    let timestamp = system_time_to_unix_ns(timestamp)?;
                    values.extend([
                        Value::Integer(timestamp),
                        Value::Integer(timestamp),
                        Value::Integer(cursor.activity_id),
                    ]);
                }
                (EventOrder::NewestFirst, None) => {
                    sql.push_str(" AND timestamp_unix_ns IS NULL AND activity_id < ?");
                    values.push(Value::Integer(cursor.activity_id));
                }
            }
        }
        match query.order {
            EventOrder::OldestFirst => {
                sql.push_str(
                    " ORDER BY timestamp_unix_ns IS NOT NULL ASC,
                              timestamp_unix_ns ASC, activity_id ASC LIMIT ?",
                );
            }
            EventOrder::NewestFirst => {
                sql.push_str(
                    " ORDER BY timestamp_unix_ns IS NOT NULL DESC,
                              timestamp_unix_ns DESC, activity_id DESC LIMIT ?",
                );
            }
        }
        values.push(Value::Integer(limit));
        let mut statement = self
            .connection
            .prepare(&sql)
            .map_err(|error| StorageError::sqlite("prepare file activity query", error))?;
        let rows = statement
            .query_map(params_from_iter(values), stored_file_activity_from_row)
            .map_err(|error| StorageError::sqlite("query file activity page", error))?;
        let mut activities = rows
            .map(|row| row.map_err(|error| StorageError::sqlite("decode file activity row", error)))
            .collect::<Result<Vec<_>, _>>()?;
        attach_usn_rename_pairs(&self.connection, &mut activities)?;
        Ok(activities)
    }

    /// Top file identities/paths in a selected time interval. Counts describe
    /// recorded observations and do not imply successful I/O or content bytes.
    pub fn query_file_activity_rankings(
        &self,
        query: &FileActivityQuery,
    ) -> Result<Vec<FileActivityRank>, StorageError> {
        let limit = checked_limit(query.limit)?;
        if query
            .from
            .zip(query.through)
            .is_some_and(|(from, through)| from > through)
        {
            return Err(StorageError::InvalidInput(
                "file activity ranking start is after its end".to_owned(),
            ));
        }
        if let Some(session_id) = query.session_id {
            self.ensure_session_exists(session_id)?;
        }
        let mut sql = String::from(
            "SELECT volume_id, identity_scope, file_identity_kind, file_identity,
                    CASE WHEN COUNT(DISTINCT path) = 1 THEN MIN(path) END,
                    CASE WHEN COUNT(DISTINCT file_name) = 1 THEN MIN(file_name) END,
                    COUNT(*),
                    SUM(CASE WHEN operation = 3 THEN 1 ELSE 0 END),
                    SUM(CASE WHEN operation = 4 THEN 1 ELSE 0 END),
                    COUNT(DISTINCT process_id)
             FROM file_activity WHERE 1 = 1",
        );
        let mut values = Vec::new();
        if let Some(session_id) = query.session_id {
            sql.push_str(" AND session_id = ?");
            values.push(Value::Integer(session_id));
        }
        if let Some(from) = query.from {
            sql.push_str(" AND timestamp_unix_ns >= ?");
            values.push(Value::Integer(system_time_to_unix_ns(from)?));
        }
        if let Some(through) = query.through {
            sql.push_str(" AND timestamp_unix_ns <= ?");
            values.push(Value::Integer(system_time_to_unix_ns(through)?));
        }
        if let Some(process_id) = query.process_id {
            sql.push_str(" AND process_id = ?");
            values.push(Value::Integer(i64::from(process_id)));
        }
        if let Some(operation) = query.operation {
            sql.push_str(" AND operation = ?");
            values.push(Value::Integer(encode_file_operation(operation)));
        }
        if let Some(path) = query.path_contains.as_deref() {
            sql.push_str(
                " AND instr(lower(COALESCE(path, '') || ' ' || COALESCE(file_name, '')), lower(?)) > 0",
            );
            values.push(Value::Text(path.to_owned()));
        }
        if let Some(source) = query.source {
            sql.push_str(" AND source = ?");
            values.push(Value::Integer(encode_file_source(source)));
        }
        sql.push_str(
            " GROUP BY volume_id, identity_scope, file_identity_kind, file_identity,
                       CASE WHEN file_identity IS NULL THEN COALESCE(path, file_name) END
              ORDER BY COUNT(*) DESC, COALESCE(MIN(path), MIN(file_name), '') ASC LIMIT ?",
        );
        values.push(Value::Integer(limit));
        let mut statement = self
            .connection
            .prepare(&sql)
            .map_err(|error| StorageError::sqlite("prepare file activity rankings", error))?;
        let rows = statement
            .query_map(params_from_iter(values), |row| {
                let volume: Option<String> = row.get(0)?;
                let scope: Option<String> = row.get(1)?;
                let kind: Option<i64> = row.get(2)?;
                let identity: Option<Vec<u8>> = row.get(3)?;
                Ok(FileActivityRank {
                    volume_id: volume.clone(),
                    file_identity: decode_file_identity(volume, scope, kind, identity)?,
                    path: row.get(4)?,
                    file_name: row.get(5)?,
                    total_observations: to_u64(6, row.get(6)?)?,
                    read_observations: to_u64(7, row.get(7)?)?,
                    write_observations: to_u64(8, row.get(8)?)?,
                    process_count: to_u64(9, row.get(9)?)?,
                })
            })
            .map_err(|error| StorageError::sqlite("query file activity rankings", error))?;
        rows.map(|row| row.map_err(|error| StorageError::sqlite("decode file ranking row", error)))
            .collect()
    }

    /// Persist one bounded batch of normalized network observations. Connection
    /// identity uses provider key generations and never the reusable 4-tuple.
    pub fn insert_network_events(
        &mut self,
        session_id: i64,
        events: &[NetworkEvent],
    ) -> Result<u64, StorageError> {
        if events.is_empty() {
            return Ok(0);
        }
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| StorageError::sqlite("begin network event batch", error))?;
        ensure_recording_session(&transaction, session_id)?;
        let mut inserted = 0_u64;
        {
            let mut statement = transaction
                .prepare_cached(
                    "INSERT INTO network_events(
                        session_id, network_connection_row_id, timestamp_unix_ns,
                        provider_guid, provider_name, provider_event_id,
                        provider_event_version, event_kind, timeout_kind, protocol, local_address,
                        local_port, remote_address, remote_port, process_id,
                        process_start_key, connection_source_key, status, bytes,
                        reported_retransmission_count, direction, connection_state
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14,
                              ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22)",
                )
                .map_err(|error| StorageError::sqlite("prepare network event insert", error))?;
            for event in events {
                let connection_row_id =
                    persist_network_connection(&transaction, session_id, event)?;
                let (local_address, local_port, remote_address, remote_port) = event
                    .tuple
                    .as_ref()
                    .map_or((None, None, None, None), |tuple| {
                        (
                            Some(tuple.local.address.to_string()),
                            Some(i64::from(tuple.local.port)),
                            Some(tuple.remote.address.to_string()),
                            Some(i64::from(tuple.remote.port)),
                        )
                    });
                statement
                    .execute(params![
                        session_id,
                        connection_row_id,
                        system_time_to_unix_ns(event.timestamp)?,
                        format_provider_guid(event.provider.guid),
                        event.provider.name,
                        i64::from(event.provider_event_id),
                        i64::from(event.provider_event_version),
                        encode_network_event_kind(event.kind),
                        event.timeout_kind.map(encode_network_timeout_kind),
                        event.protocol.map(encode_network_protocol),
                        local_address,
                        local_port,
                        remote_address,
                        remote_port,
                        event.process_id.map(i64::from),
                        event.process_start_key.map(|value| value.to_string()),
                        event.connection_source_key.map(|value| value.to_string()),
                        event.status.map(i64::from),
                        event.bytes.map(u64_to_sql).transpose()?,
                        event
                            .reported_retransmission_count
                            .map(u64_to_sql)
                            .transpose()?,
                        encode_network_direction(event.direction),
                        event.connection_state.map(i64::from),
                    ])
                    .map_err(|error| {
                        StorageError::sqlite("insert normalized network event", error)
                    })?;
                inserted = inserted.saturating_add(1);
            }
        }
        transaction
            .commit()
            .map_err(|error| StorageError::sqlite("commit network event batch", error))?;
        Ok(inserted)
    }

    /// Query a stable, bounded network-event page with process attribution
    /// resolved only when one analyzed process lifetime covers PID and time.
    pub fn query_network_events(
        &self,
        query: &NetworkEventQuery,
    ) -> Result<Vec<StoredNetworkEvent>, StorageError> {
        let limit = checked_limit(query.limit)?;
        validate_time_range(query.from, query.through, "network event")?;
        if let Some(session_id) = query.session_id {
            self.ensure_session_exists(session_id)?;
        }
        let mut sql = String::from(
            "SELECT n.network_event_id, n.session_id, n.timestamp_unix_ns,
                    n.provider_guid, n.provider_name, n.provider_event_id,
                    n.provider_event_version, n.event_kind, n.protocol,
                    n.local_address, n.local_port, n.remote_address, n.remote_port,
                    n.process_id, n.process_start_key, n.connection_source_key,
                    n.status, n.bytes, n.reported_retransmission_count, n.direction,
                    c.provider_guid, c.connection_source_key, c.generation,
                    (SELECT COUNT(*) FROM analysis_process_instances p
                     WHERE p.session_id = n.session_id AND p.algorithm_version = ?1
                       AND p.process_id = n.process_id
                       AND p.start_timestamp_unix_ns <= n.timestamp_unix_ns
                       AND (p.end_timestamp_unix_ns IS NULL OR
                            p.end_timestamp_unix_ns >= n.timestamp_unix_ns)),
                    (SELECT p.process_instance_id FROM analysis_process_instances p
                     WHERE p.session_id = n.session_id AND p.algorithm_version = ?1
                       AND p.process_id = n.process_id
                       AND p.start_timestamp_unix_ns <= n.timestamp_unix_ns
                       AND (p.end_timestamp_unix_ns IS NULL OR
                            p.end_timestamp_unix_ns >= n.timestamp_unix_ns)
                     ORDER BY p.start_timestamp_unix_ns DESC LIMIT 1),
                    n.timeout_kind, n.connection_state
             FROM network_events n
             LEFT JOIN network_connections c
               ON c.network_connection_row_id = n.network_connection_row_id
             WHERE 1 = 1",
        );
        let mut values = vec![Value::Text(
            tracelens_correlation::ALGORITHM_VERSION.to_owned(),
        )];
        append_network_filters(&mut sql, &mut values, query)?;
        if let Some(cursor) = query.after {
            let op = match query.order {
                EventOrder::OldestFirst => ">",
                EventOrder::NewestFirst => "<",
            };
            sql.push_str(&format!(
                " AND (n.timestamp_unix_ns {op} ? OR
                       (n.timestamp_unix_ns = ? AND n.network_event_id {op} ?))"
            ));
            let timestamp = system_time_to_unix_ns(cursor.timestamp)?;
            values.extend([
                Value::Integer(timestamp),
                Value::Integer(timestamp),
                Value::Integer(cursor.network_event_id),
            ]);
        }
        match query.order {
            EventOrder::OldestFirst => {
                sql.push_str(" ORDER BY n.timestamp_unix_ns ASC, n.network_event_id ASC LIMIT ?");
            }
            EventOrder::NewestFirst => {
                sql.push_str(" ORDER BY n.timestamp_unix_ns DESC, n.network_event_id DESC LIMIT ?");
            }
        }
        values.push(Value::Integer(limit));
        let mut statement = self
            .connection
            .prepare(&sql)
            .map_err(|error| StorageError::sqlite("prepare network event query", error))?;
        let rows = statement
            .query_map(params_from_iter(values), stored_network_event_from_row)
            .map_err(|error| StorageError::sqlite("query network event page", error))?;
        rows.map(|row| row.map_err(|error| StorageError::sqlite("decode network event row", error)))
            .collect()
    }

    pub fn query_network_connections(
        &self,
        query: &NetworkConnectionQuery,
    ) -> Result<Vec<StoredNetworkConnection>, StorageError> {
        let limit = checked_limit(query.limit)?;
        validate_time_range(query.from, query.through, "network connection")?;
        if let Some(session_id) = query.session_id {
            self.ensure_session_exists(session_id)?;
        }
        let mut sql = String::from(
            "SELECT c.network_connection_row_id, c.session_id, c.provider_guid,
                    c.connection_source_key, c.generation, c.first_observed_at_unix_ns,
                    c.last_observed_at_unix_ns, c.ended_at_unix_ns, c.lifecycle,
                    c.protocol, c.local_address, c.local_port, c.remote_address,
                    c.remote_port, c.process_id, c.process_start_key,
                    c.transmitted_bytes, c.received_bytes, c.retransmitted_bytes,
                    c.retransmission_count, c.provider_reported_retransmission_count,
                    c.observation_count,
                    (SELECT COUNT(*) FROM analysis_process_instances p
                     WHERE p.session_id = c.session_id AND p.algorithm_version = ?1
                       AND p.process_id = c.process_id
                       AND p.start_timestamp_unix_ns <= COALESCE(c.process_attributed_at_unix_ns, c.first_observed_at_unix_ns)
                       AND (p.end_timestamp_unix_ns IS NULL OR
                            p.end_timestamp_unix_ns >= COALESCE(c.process_attributed_at_unix_ns, c.first_observed_at_unix_ns))),
                    (SELECT p.process_instance_id FROM analysis_process_instances p
                     WHERE p.session_id = c.session_id AND p.algorithm_version = ?1
                       AND p.process_id = c.process_id
                       AND p.start_timestamp_unix_ns <= COALESCE(c.process_attributed_at_unix_ns, c.first_observed_at_unix_ns)
                       AND (p.end_timestamp_unix_ns IS NULL OR
                            p.end_timestamp_unix_ns >= COALESCE(c.process_attributed_at_unix_ns, c.first_observed_at_unix_ns))
                     ORDER BY p.start_timestamp_unix_ns DESC LIMIT 1),
                    c.timeout_kind
             FROM network_connections c WHERE 1 = 1",
        );
        let mut values = vec![Value::Text(
            tracelens_correlation::ALGORITHM_VERSION.to_owned(),
        )];
        if let Some(session_id) = query.session_id {
            sql.push_str(" AND c.session_id = ?");
            values.push(Value::Integer(session_id));
        }
        // Interval-overlap semantics: retain a lifetime when any part of it was
        // observed in the requested window, including connections opened before
        // the window that were still active during it. Ordering and keyset
        // cursors remain on first_observed_at_unix_ns so paging stays stable.
        if let Some(from) = query.from {
            sql.push_str(" AND c.last_observed_at_unix_ns >= ?");
            values.push(Value::Integer(system_time_to_unix_ns(from)?));
        }
        if let Some(through) = query.through {
            sql.push_str(" AND c.first_observed_at_unix_ns <= ?");
            values.push(Value::Integer(system_time_to_unix_ns(through)?));
        }
        if let Some(process_id) = query.process_id {
            sql.push_str(" AND c.process_id = ?");
            values.push(Value::Integer(i64::from(process_id)));
        }
        if let Some(lifecycle) = query.lifecycle {
            sql.push_str(" AND c.lifecycle = ?");
            values.push(Value::Text(
                encode_connection_lifecycle(lifecycle).to_owned(),
            ));
        }
        if let Some(cursor) = query.after {
            let op = match query.order {
                EventOrder::OldestFirst => ">",
                EventOrder::NewestFirst => "<",
            };
            sql.push_str(&format!(
                " AND (c.first_observed_at_unix_ns {op} ? OR
                       (c.first_observed_at_unix_ns = ? AND c.network_connection_row_id {op} ?))"
            ));
            let timestamp = system_time_to_unix_ns(cursor.first_observed_at)?;
            values.extend([
                Value::Integer(timestamp),
                Value::Integer(timestamp),
                Value::Integer(cursor.network_connection_row_id),
            ]);
        }
        match query.order {
            EventOrder::OldestFirst => sql.push_str(
                " ORDER BY c.first_observed_at_unix_ns ASC, c.network_connection_row_id ASC LIMIT ?",
            ),
            EventOrder::NewestFirst => sql.push_str(
                " ORDER BY c.first_observed_at_unix_ns DESC, c.network_connection_row_id DESC LIMIT ?",
            ),
        }
        values.push(Value::Integer(limit));
        let mut statement = self
            .connection
            .prepare(&sql)
            .map_err(|error| StorageError::sqlite("prepare network connection query", error))?;
        let rows = statement
            .query_map(params_from_iter(values), stored_network_connection_from_row)
            .map_err(|error| StorageError::sqlite("query network connection page", error))?;
        rows.map(|row| {
            row.map_err(|error| StorageError::sqlite("decode network connection row", error))
        })
        .collect()
    }

    pub fn query_network_process_ranking(
        &self,
        query: &NetworkProcessRankingQuery,
    ) -> Result<Vec<NetworkProcessRank>, StorageError> {
        let limit = checked_limit(query.limit)?;
        validate_time_range(query.from, query.through, "network process ranking")?;
        if let Some(session_id) = query.session_id {
            self.ensure_session_exists(session_id)?;
        }
        let mut sql = String::from(
            "SELECT c.process_id,
                    (SELECT COUNT(*) FROM analysis_process_instances p
                     WHERE p.session_id = c.session_id AND p.algorithm_version = ?1
                       AND p.process_id = c.process_id
                       AND p.start_timestamp_unix_ns <= COALESCE(c.process_attributed_at_unix_ns, c.first_observed_at_unix_ns)
                       AND (p.end_timestamp_unix_ns IS NULL OR
                            p.end_timestamp_unix_ns >= COALESCE(c.process_attributed_at_unix_ns, c.first_observed_at_unix_ns))),
                    (SELECT p.process_instance_id FROM analysis_process_instances p
                     WHERE p.session_id = c.session_id AND p.algorithm_version = ?1
                       AND p.process_id = c.process_id
                       AND p.start_timestamp_unix_ns <= COALESCE(c.process_attributed_at_unix_ns, c.first_observed_at_unix_ns)
                       AND (p.end_timestamp_unix_ns IS NULL OR
                            p.end_timestamp_unix_ns >= COALESCE(c.process_attributed_at_unix_ns, c.first_observed_at_unix_ns))
                     ORDER BY p.start_timestamp_unix_ns DESC LIMIT 1),
                    COUNT(*), SUM(c.observation_count),
                    SUM(CASE WHEN c.lifecycle = 'failed' THEN 1 ELSE 0 END),
                    SUM(CASE WHEN c.lifecycle = 'reset' THEN 1 ELSE 0 END),
                    SUM(c.transmitted_bytes), SUM(c.received_bytes),
                    SUM(c.retransmitted_bytes)
             FROM network_connections c WHERE 1 = 1",
        );
        let mut values = vec![Value::Text(
            tracelens_correlation::ALGORITHM_VERSION.to_owned(),
        )];
        if let Some(session_id) = query.session_id {
            sql.push_str(" AND c.session_id = ?");
            values.push(Value::Integer(session_id));
        }
        // Interval-overlap semantics: retain a lifetime when any part of it was
        // observed in the requested window, including connections opened before
        // the window that were still active during it. Ordering and keyset
        // cursors remain on first_observed_at_unix_ns so paging stays stable.
        if let Some(from) = query.from {
            sql.push_str(" AND c.last_observed_at_unix_ns >= ?");
            values.push(Value::Integer(system_time_to_unix_ns(from)?));
        }
        if let Some(through) = query.through {
            sql.push_str(" AND c.first_observed_at_unix_ns <= ?");
            values.push(Value::Integer(system_time_to_unix_ns(through)?));
        }
        sql.push_str(
            " GROUP BY c.process_id, c.session_id,
                (SELECT COUNT(*) FROM analysis_process_instances p
                 WHERE p.session_id = c.session_id AND p.algorithm_version = ?1
                   AND p.process_id = c.process_id
                   AND p.start_timestamp_unix_ns <= COALESCE(c.process_attributed_at_unix_ns, c.first_observed_at_unix_ns)
                   AND (p.end_timestamp_unix_ns IS NULL OR
                        p.end_timestamp_unix_ns >= COALESCE(c.process_attributed_at_unix_ns, c.first_observed_at_unix_ns))),
                (SELECT p.process_instance_id FROM analysis_process_instances p
                 WHERE p.session_id = c.session_id AND p.algorithm_version = ?1
                   AND p.process_id = c.process_id
                   AND p.start_timestamp_unix_ns <= COALESCE(c.process_attributed_at_unix_ns, c.first_observed_at_unix_ns)
                   AND (p.end_timestamp_unix_ns IS NULL OR
                        p.end_timestamp_unix_ns >= COALESCE(c.process_attributed_at_unix_ns, c.first_observed_at_unix_ns))
                 ORDER BY p.start_timestamp_unix_ns DESC LIMIT 1)
              ORDER BY SUM(c.transmitted_bytes + c.received_bytes) DESC LIMIT ?",
        );
        values.push(Value::Integer(limit));
        let mut statement = self
            .connection
            .prepare(&sql)
            .map_err(|error| StorageError::sqlite("prepare network process ranking", error))?;
        let rows = statement
            .query_map(params_from_iter(values), |row| {
                let pid: Option<i64> = row.get(0)?;
                let matches: i64 = row.get(1)?;
                let instance_id: Option<String> = row.get(2)?;
                Ok(NetworkProcessRank {
                    process_id: pid
                        .map(|pid| {
                            u32::try_from(pid).map_err(|error| {
                                rusqlite::Error::FromSqlConversionFailure(
                                    0,
                                    rusqlite::types::Type::Integer,
                                    Box::new(error),
                                )
                            })
                        })
                        .transpose()?,
                    process_attribution: decode_process_attribution(matches, instance_id),
                    connection_count: to_u64(3, row.get(3)?)?,
                    event_count: to_u64(4, row.get(4)?)?,
                    failed_connections: to_u64(5, row.get(5)?)?,
                    reset_connections: to_u64(6, row.get(6)?)?,
                    transmitted_bytes: to_u64(7, row.get(7)?)?,
                    received_bytes: to_u64(8, row.get(8)?)?,
                    retransmitted_bytes: to_u64(9, row.get(9)?)?,
                })
            })
            .map_err(|error| StorageError::sqlite("query network process ranking", error))?;
        rows.map(|row| {
            row.map_err(|error| StorageError::sqlite("decode network process rank", error))
        })
        .collect()
    }

    pub fn query_network_anomalies(
        &self,
        query: &NetworkAnomalyQuery,
    ) -> Result<NetworkAnomalyPage, StorageError> {
        self.query_network_anomalies_bounded(query, MAX_NETWORK_ANOMALY_SCAN_EVENTS)
    }

    fn query_network_anomalies_bounded(
        &self,
        query: &NetworkAnomalyQuery,
        scan_limit: usize,
    ) -> Result<NetworkAnomalyPage, StorageError> {
        checked_limit(query.limit)?;
        if scan_limit == 0 {
            return Err(StorageError::InvalidInput(
                "network anomaly scan limit must be positive".to_owned(),
            ));
        }
        let limit = query.limit;
        validate_time_range(Some(query.from), Some(query.through), "network anomaly")?;
        let mut events = Vec::new();
        let mut cursor: Option<NetworkEventCursor> = None;
        while events.len() < scan_limit {
            let remaining = scan_limit - events.len();
            let page_limit = remaining.min(MAX_QUERY_PAGE_SIZE);
            let page = self.query_network_events(&NetworkEventQuery {
                session_id: Some(query.session_id),
                after: cursor,
                from: Some(query.from),
                through: Some(query.through),
                process_id: query.process_id,
                provider_guid: None,
                event_kind: None,
                order: EventOrder::OldestFirst,
                limit: page_limit,
            })?;
            let fetched = page.len();
            if let Some(last) = page.last() {
                cursor = Some(NetworkEventCursor {
                    timestamp: last.event.timestamp,
                    network_event_id: last.network_event_id,
                });
            }
            events.extend(page);
            if fetched < page_limit {
                break;
            }
        }
        let mut event_scan_truncated = false;
        if events.len() >= scan_limit {
            // Probe one row past the boundary so an interval containing exactly
            // the scan limit is not misreported as truncated.
            let probe = self.query_network_events(&NetworkEventQuery {
                session_id: Some(query.session_id),
                after: cursor,
                from: Some(query.from),
                through: Some(query.through),
                process_id: query.process_id,
                provider_guid: None,
                event_kind: None,
                order: EventOrder::OldestFirst,
                limit: 1,
            })?;
            event_scan_truncated = !probe.is_empty();
        }
        let tracker = network_connection_tracker_from_persisted(query.session_id, &events);
        let network_events = events
            .iter()
            .map(|stored| stored.event.clone())
            .collect::<Vec<_>>();
        let anomalies = tracelens_network::analyze_network_events(
            &network_events,
            &tracker,
            &query.config,
            &tracelens_network::CancellationToken::default(),
        )
        .map_err(|error| StorageError::Analysis(error.to_string()))?;
        let anomalies_truncated = anomalies.len() > limit;
        Ok(NetworkAnomalyPage {
            anomalies: anomalies.into_iter().take(limit).collect(),
            analyzed_event_count: network_events.len(),
            truncated: event_scan_truncated || anomalies_truncated,
            event_scan_truncated,
            anomalies_truncated,
            scan_limit,
        })
    }

    pub fn upsert_network_collection_statistics(
        &mut self,
        session_id: i64,
        statistics: &NetworkCollectionStatistics,
    ) -> Result<(), StorageError> {
        self.ensure_session_exists(session_id)?;
        self.connection
            .execute(
                "INSERT INTO network_collection_statistics(
                    session_id, etw_events_lost, etw_log_buffers_lost,
                    etw_realtime_buffers_lost, callbacks_seen, queue_dropped_events,
                    queue_saturated_events, consumer_disconnected_drops, decode_errors,
                    callback_panics, storage_queue_drops, storage_write_failed_events,
                    last_decode_error, last_storage_error, updated_at_unix_ns
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
                ON CONFLICT(session_id) DO UPDATE SET
                    etw_events_lost = excluded.etw_events_lost,
                    etw_log_buffers_lost = excluded.etw_log_buffers_lost,
                    etw_realtime_buffers_lost = excluded.etw_realtime_buffers_lost,
                    callbacks_seen = excluded.callbacks_seen,
                    queue_dropped_events = excluded.queue_dropped_events,
                    queue_saturated_events = excluded.queue_saturated_events,
                    consumer_disconnected_drops = excluded.consumer_disconnected_drops,
                    decode_errors = excluded.decode_errors,
                    callback_panics = excluded.callback_panics,
                    storage_queue_drops = excluded.storage_queue_drops,
                    storage_write_failed_events = excluded.storage_write_failed_events,
                    last_decode_error = excluded.last_decode_error,
                    last_storage_error = excluded.last_storage_error,
                    updated_at_unix_ns = excluded.updated_at_unix_ns",
                params![
                    session_id,
                    u64_to_sql(statistics.etw_events_lost)?,
                    u64_to_sql(statistics.etw_log_buffers_lost)?,
                    u64_to_sql(statistics.etw_realtime_buffers_lost)?,
                    u64_to_sql(statistics.callbacks_seen)?,
                    u64_to_sql(statistics.queue_dropped_events)?,
                    u64_to_sql(statistics.queue_saturated_events)?,
                    u64_to_sql(statistics.consumer_disconnected_drops)?,
                    u64_to_sql(statistics.decode_errors)?,
                    u64_to_sql(statistics.callback_panics)?,
                    u64_to_sql(statistics.storage_queue_drops)?,
                    u64_to_sql(statistics.storage_write_failed_events)?,
                    statistics.last_decode_error,
                    statistics.last_storage_error,
                    system_time_to_unix_ns(SystemTime::now())?,
                ],
            )
            .map_err(|error| {
                StorageError::sqlite("persist network collection statistics", error)
            })?;
        Ok(())
    }

    pub fn get_network_collection_statistics(
        &self,
        session_id: i64,
    ) -> Result<Option<NetworkCollectionStatistics>, StorageError> {
        self.connection
            .query_row(
                "SELECT etw_events_lost, etw_log_buffers_lost,
                        etw_realtime_buffers_lost, callbacks_seen, queue_dropped_events,
                        queue_saturated_events, consumer_disconnected_drops, decode_errors,
                        callback_panics, storage_queue_drops, storage_write_failed_events,
                        last_decode_error, last_storage_error
                 FROM network_collection_statistics WHERE session_id = ?1",
                [session_id],
                |row| {
                    Ok(NetworkCollectionStatistics {
                        etw_events_lost: to_u64(0, row.get(0)?)?,
                        etw_log_buffers_lost: to_u64(1, row.get(1)?)?,
                        etw_realtime_buffers_lost: to_u64(2, row.get(2)?)?,
                        callbacks_seen: to_u64(3, row.get(3)?)?,
                        queue_dropped_events: to_u64(4, row.get(4)?)?,
                        queue_saturated_events: to_u64(5, row.get(5)?)?,
                        consumer_disconnected_drops: to_u64(6, row.get(6)?)?,
                        decode_errors: to_u64(7, row.get(7)?)?,
                        callback_panics: to_u64(8, row.get(8)?)?,
                        storage_queue_drops: to_u64(9, row.get(9)?)?,
                        storage_write_failed_events: to_u64(10, row.get(10)?)?,
                        last_decode_error: row.get(11)?,
                        last_storage_error: row.get(12)?,
                    })
                },
            )
            .optional()
            .map_err(|error| StorageError::sqlite("read network collection statistics", error))
    }

    pub fn upsert_usn_journal_state(
        &mut self,
        state: &StoredUsnJournalState,
    ) -> Result<(), StorageError> {
        validate_usn_state(state)?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| StorageError::sqlite("begin USN cursor transaction", error))?;
        upsert_usn_journal_state_tx(&transaction, state)?;
        transaction
            .commit()
            .map_err(|error| StorageError::sqlite("commit USN journal cursor", error))
    }

    pub fn get_usn_journal_state(
        &self,
        volume_id: &str,
    ) -> Result<Option<StoredUsnJournalState>, StorageError> {
        self.connection
            .query_row(
                "SELECT volume_id, volume_root, journal_id, last_read_usn,
                        first_usn, next_usn, continuity_status, gap_message, updated_at_unix_ns
                 FROM usn_journal_state WHERE volume_id = ?1",
                [volume_id],
                |row| {
                    let journal_id: String = row.get(2)?;
                    let journal_id = journal_id.parse::<u64>().map_err(|error| {
                        rusqlite::Error::FromSqlConversionFailure(
                            2,
                            rusqlite::types::Type::Text,
                            error.into(),
                        )
                    })?;
                    let status: String = row.get(6)?;
                    let timestamp: i64 = row.get(8)?;
                    Ok(StoredUsnJournalState {
                        volume_id: row.get(0)?,
                        volume_root: row.get(1)?,
                        journal_id,
                        last_read_usn: row.get(3)?,
                        first_usn: row.get(4)?,
                        next_usn: row.get(5)?,
                        continuity_status: decode_usn_status(&status).map_err(|message| {
                            rusqlite::Error::FromSqlConversionFailure(
                                6,
                                rusqlite::types::Type::Text,
                                message.into(),
                            )
                        })?,
                        gap_message: row.get(7)?,
                        updated_at: unix_ns_to_system_time(timestamp).map_err(|error| {
                            rusqlite::Error::FromSqlConversionFailure(
                                8,
                                rusqlite::types::Type::Integer,
                                Box::new(error),
                            )
                        })?,
                    })
                },
            )
            .optional()
            .map_err(|error| StorageError::sqlite("read persisted USN journal cursor", error))
    }

    pub fn list_usn_journal_states(
        &self,
        limit: usize,
    ) -> Result<Vec<StoredUsnJournalState>, StorageError> {
        let limit = checked_limit(limit)?;
        let mut statement = self
            .connection
            .prepare(
                "SELECT volume_id, volume_root, journal_id, last_read_usn,
                        first_usn, next_usn, continuity_status, gap_message, updated_at_unix_ns
                 FROM usn_journal_state ORDER BY volume_id LIMIT ?1",
            )
            .map_err(|error| StorageError::sqlite("prepare USN journal state list", error))?;
        let rows = statement
            .query_map([limit], |row| {
                let journal_id: String = row.get(2)?;
                let journal_id = journal_id.parse::<u64>().map_err(|error| {
                    rusqlite::Error::FromSqlConversionFailure(
                        2,
                        rusqlite::types::Type::Text,
                        error.into(),
                    )
                })?;
                let status: String = row.get(6)?;
                let timestamp: i64 = row.get(8)?;
                Ok(StoredUsnJournalState {
                    volume_id: row.get(0)?,
                    volume_root: row.get(1)?,
                    journal_id,
                    last_read_usn: row.get(3)?,
                    first_usn: row.get(4)?,
                    next_usn: row.get(5)?,
                    continuity_status: decode_usn_status(&status).map_err(|message| {
                        rusqlite::Error::FromSqlConversionFailure(
                            6,
                            rusqlite::types::Type::Text,
                            message.into(),
                        )
                    })?,
                    gap_message: row.get(7)?,
                    updated_at: unix_ns_to_system_time(timestamp).map_err(|error| {
                        rusqlite::Error::FromSqlConversionFailure(
                            8,
                            rusqlite::types::Type::Integer,
                            Box::new(error),
                        )
                    })?,
                })
            })
            .map_err(|error| StorageError::sqlite("query USN journal states", error))?;
        rows.map(|row| row.map_err(|error| StorageError::sqlite("decode USN state row", error)))
            .collect()
    }

    pub fn create_monitor_run(
        &mut self,
        name: &str,
        started_at: SystemTime,
    ) -> Result<i64, StorageError> {
        if name.trim().is_empty() {
            return Err(StorageError::InvalidInput(
                "monitor run name must not be empty".to_owned(),
            ));
        }
        self.connection
            .execute(
                "INSERT INTO monitor_runs(name, state, started_at_unix_ns) VALUES (?1, 'recording', ?2)",
                params![name, system_time_to_unix_ns(started_at)?],
            )
            .map_err(|error| StorageError::sqlite("create metric monitor run", error))?;
        Ok(self.connection.last_insert_rowid())
    }

    pub fn finish_monitor_run(
        &mut self,
        run_id: i64,
        state: MonitorRunState,
        ended_at: SystemTime,
        dropped_samples: u64,
        last_error: Option<&str>,
    ) -> Result<(), StorageError> {
        if state == MonitorRunState::Recording {
            return Err(StorageError::InvalidInput(
                "finish_monitor_run requires a terminal state".to_owned(),
            ));
        }
        let changed = self
            .connection
            .execute(
                "UPDATE monitor_runs SET state = ?1, ended_at_unix_ns = ?2,
                    dropped_samples = dropped_samples + ?3,
                    last_error = COALESCE(?4, last_error)
                 WHERE run_id = ?5 AND state = 'recording'",
                params![
                    state.as_str(),
                    system_time_to_unix_ns(ended_at)?,
                    u64_to_sql(dropped_samples)?,
                    last_error,
                    run_id,
                ],
            )
            .map_err(|error| StorageError::sqlite("finish metric monitor run", error))?;
        if changed == 0 {
            let exists = self
                .connection
                .query_row(
                    "SELECT 1 FROM monitor_runs WHERE run_id = ?1",
                    [run_id],
                    |_| Ok(()),
                )
                .optional()
                .map_err(|error| StorageError::sqlite("inspect metric monitor run", error))?
                .is_some();
            return Err(if exists {
                StorageError::Configuration(format!(
                    "metric monitor run {run_id} is already terminal"
                ))
            } else {
                StorageError::Configuration(format!("metric monitor run {run_id} does not exist"))
            });
        }
        Ok(())
    }

    pub fn get_monitor_run(&self, run_id: i64) -> Result<StoredMonitorRun, StorageError> {
        self.connection
            .query_row(
                "SELECT run_id, name, state, started_at_unix_ns, ended_at_unix_ns,
                    sample_count, dropped_samples, last_error
                 FROM monitor_runs WHERE run_id = ?1",
                [run_id],
                monitor_run_from_row,
            )
            .optional()
            .map_err(|error| StorageError::sqlite("query metric monitor run", error))?
            .ok_or_else(|| {
                StorageError::Configuration(format!("metric monitor run {run_id} does not exist"))
            })
    }

    /// Return a bounded reverse-chronological monitor-run page.
    pub fn list_monitor_runs(&self, limit: usize) -> Result<Vec<StoredMonitorRun>, StorageError> {
        let limit = checked_limit(limit)?;
        let mut statement = self
            .connection
            .prepare(
                "SELECT run_id, name, state, started_at_unix_ns, ended_at_unix_ns,
                    sample_count, dropped_samples, last_error
                 FROM monitor_runs ORDER BY started_at_unix_ns DESC, run_id DESC LIMIT ?1",
            )
            .map_err(|error| StorageError::sqlite("prepare monitor run listing", error))?;
        let rows = statement
            .query_map([limit], monitor_run_from_row)
            .map_err(|error| StorageError::sqlite("query monitor runs", error))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|error| StorageError::sqlite("decode monitor run listing", error))
    }

    pub fn insert_metrics(
        &mut self,
        run_id: i64,
        samples: &[MetricSample],
    ) -> Result<u64, StorageError> {
        if samples.is_empty() {
            return Ok(0);
        }
        for sample in samples {
            sample
                .validate()
                .map_err(|error: MetricsError| StorageError::InvalidInput(error.to_string()))?;
        }
        let transaction = self
            .connection
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|error| StorageError::sqlite("begin metric batch transaction", error))?;
        let state = transaction
            .query_row(
                "SELECT state FROM monitor_runs WHERE run_id = ?1",
                [run_id],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map_err(|error| StorageError::sqlite("check metric monitor state", error))?;
        match state.as_deref() {
            None => {
                return Err(StorageError::Configuration(format!(
                    "metric monitor run {run_id} does not exist"
                )));
            }
            Some("recording") => {}
            Some(state) => {
                return Err(StorageError::Configuration(format!(
                    "metric monitor run {run_id} is {state} and does not accept samples"
                )));
            }
        }
        {
            let mut insert = transaction
                .prepare_cached(
                    "INSERT INTO metric_samples(
                        run_id, timestamp_unix_ns, metric_type, metric_value, unit, source,
                        scope, process_id, process_creation_time_100ns,
                        collection_status, error_message
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                )
                .map_err(|error| StorageError::sqlite("prepare metric batch insert", error))?;
            for sample in samples {
                let (process_id, creation_time) = sample
                    .process_instance_id
                    .map(|identity| {
                        Ok::<_, StorageError>((
                            i64::from(identity.process_id),
                            u64_to_sql(identity.creation_time_100ns)?,
                        ))
                    })
                    .transpose()?
                    .map_or((None, None), |(process_id, creation)| {
                        (Some(process_id), Some(creation))
                    });
                insert
                    .execute(params![
                        run_id,
                        system_time_to_unix_ns(sample.timestamp)?,
                        sample.metric_type.as_str(),
                        sample.metric_value,
                        sample.unit,
                        sample.source,
                        sample.scope,
                        process_id,
                        creation_time,
                        sample.collection_status.as_str(),
                        sample.error_message,
                    ])
                    .map_err(|error| StorageError::sqlite("insert metric sample", error))?;
            }
        }
        transaction
            .execute(
                "UPDATE monitor_runs SET sample_count = sample_count + ?1 WHERE run_id = ?2",
                params![
                    i64::try_from(samples.len()).map_err(|_| {
                        StorageError::InvalidInput(
                            "metric batch exceeds SQLite integer range".to_owned(),
                        )
                    })?,
                    run_id
                ],
            )
            .map_err(|error| StorageError::sqlite("update persisted metric count", error))?;
        transaction
            .commit()
            .map_err(|error| StorageError::sqlite("commit metric batch", error))?;
        Ok(samples.len() as u64)
    }

    pub fn query_metrics(
        &self,
        query: &MetricQuery,
    ) -> Result<Vec<StoredMetricSample>, StorageError> {
        let limit = checked_limit(query.limit)?;
        if query.process_creation_time_100ns.is_some() && query.process_id.is_none() {
            return Err(StorageError::InvalidInput(
                "process creation time filter requires a process ID".to_owned(),
            ));
        }
        let mut sql = String::from(
            "SELECT metric_id, run_id, timestamp_unix_ns, metric_type, metric_value,
                unit, source, scope, process_id, process_creation_time_100ns,
                collection_status, error_message
             FROM metric_samples WHERE run_id = ?",
        );
        let mut values = vec![Value::Integer(query.run_id)];
        if let Some(cursor) = query.after {
            let timestamp = system_time_to_unix_ns(cursor.timestamp)?;
            let comparison = match query.order {
                MetricOrder::OldestFirst => ">",
                MetricOrder::NewestFirst => "<",
            };
            sql.push_str(&format!(
                " AND (timestamp_unix_ns {comparison} ? OR (timestamp_unix_ns = ? AND metric_id {comparison} ?))"
            ));
            values.extend([
                Value::Integer(timestamp),
                Value::Integer(timestamp),
                Value::Integer(cursor.metric_id),
            ]);
        }
        if let Some(from) = query.from {
            sql.push_str(" AND timestamp_unix_ns >= ?");
            values.push(Value::Integer(system_time_to_unix_ns(from)?));
        }
        if let Some(through) = query.through {
            sql.push_str(" AND timestamp_unix_ns <= ?");
            values.push(Value::Integer(system_time_to_unix_ns(through)?));
        }
        if let Some(metric_type) = query.metric_type {
            sql.push_str(" AND metric_type = ?");
            values.push(Value::Text(metric_type.as_str().to_owned()));
        }
        if let Some(process_id) = query.process_id {
            sql.push_str(" AND process_id = ?");
            values.push(Value::Integer(i64::from(process_id)));
        }
        if let Some(creation_time) = query.process_creation_time_100ns {
            sql.push_str(" AND process_creation_time_100ns = ?");
            values.push(Value::Integer(u64_to_sql(creation_time)?));
        }
        match query.order {
            MetricOrder::OldestFirst => {
                sql.push_str(" ORDER BY timestamp_unix_ns ASC, metric_id ASC LIMIT ?");
            }
            MetricOrder::NewestFirst => {
                sql.push_str(" ORDER BY timestamp_unix_ns DESC, metric_id DESC LIMIT ?");
            }
        }
        values.push(Value::Integer(limit));
        let mut statement = self
            .connection
            .prepare(&sql)
            .map_err(|error| StorageError::sqlite("prepare historical metric query", error))?;
        let rows = statement
            .query_map(params_from_iter(values.iter()), stored_metric_from_row)
            .map_err(|error| StorageError::sqlite("query historical metrics", error))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|error| StorageError::sqlite("decode historical metrics", error))
    }

    /// Remove at most `limit` expired samples. Repeated bounded calls can
    /// enforce retention without one unbounded cleanup transaction.
    pub fn purge_metrics_before(
        &mut self,
        cutoff: SystemTime,
        limit: usize,
    ) -> Result<u64, StorageError> {
        let limit = checked_limit(limit)?;
        let removed = self
            .connection
            .execute(
                "DELETE FROM metric_samples WHERE metric_id IN (
                    SELECT metric_id FROM metric_samples
                    WHERE timestamp_unix_ns < ?1
                    ORDER BY timestamp_unix_ns, metric_id LIMIT ?2
                )",
                params![system_time_to_unix_ns(cutoff)?, limit],
            )
            .map_err(|error| StorageError::sqlite("purge expired metric samples", error))?;
        Ok(removed as u64)
    }

    /// Create one profiler run. Configuration is persisted locally for
    /// reproducibility, and sampling depth remains an explicit run property.
    pub fn create_profiler_run(
        &mut self,
        name: &str,
        depth: &str,
        config_json: &str,
        started_at: SystemTime,
    ) -> Result<i64, StorageError> {
        if name.trim().is_empty() || name.len() > 512 {
            return Err(StorageError::InvalidInput(
                "profiler run name must contain 1..=512 bytes".to_owned(),
            ));
        }
        if !matches!(depth, "light" | "deep") {
            return Err(StorageError::InvalidInput(
                "profiler depth must be 'light' or 'deep'".to_owned(),
            ));
        }
        if config_json.len() > 256 * 1024
            || serde_json::from_str::<serde_json::Value>(config_json).is_err()
        {
            return Err(StorageError::InvalidInput(
                "profiler configuration must be valid JSON no larger than 256 KiB".to_owned(),
            ));
        }
        self.connection
            .execute(
                "INSERT INTO profiler_runs(name, state, depth, started_at_unix_ns, config_json)
                 VALUES (?1, 'recording', ?2, ?3, ?4)",
                params![
                    name,
                    depth,
                    system_time_to_unix_ns(started_at)?,
                    config_json
                ],
            )
            .map_err(|error| StorageError::sqlite("create CPU profiler run", error))?;
        Ok(self.connection.last_insert_rowid())
    }

    /// Persist a bounded sample batch atomically. A repeated sample ID in the
    /// same run is ignored, allowing callers to retry a batch after an
    /// uncertain response without duplicating observations.
    pub fn insert_profiler_samples(
        &mut self,
        run_id: i64,
        samples: &[CpuProfileSample],
    ) -> Result<u64, StorageError> {
        if samples.is_empty() {
            return Ok(0);
        }
        if samples.len() > MAX_QUERY_PAGE_SIZE {
            return Err(StorageError::InvalidInput(format!(
                "profiler insert batch exceeds {MAX_QUERY_PAGE_SIZE} samples"
            )));
        }
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| StorageError::sqlite("begin profile sample batch", error))?;
        let state = transaction
            .query_row(
                "SELECT state FROM profiler_runs WHERE run_id = ?1",
                [run_id],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map_err(|error| StorageError::sqlite("check profiler run state", error))?;
        match state.as_deref() {
            None => {
                return Err(StorageError::Configuration(format!(
                    "profiler run {run_id} does not exist"
                )));
            }
            Some("recording") => {}
            Some(state) => {
                return Err(StorageError::Configuration(format!(
                    "profiler run {run_id} is already {state}"
                )));
            }
        }
        let mut inserted = 0_u64;
        {
            let mut statement = transaction
                .prepare_cached(
                    "INSERT INTO profiler_samples(
                        run_id, sample_id, qpc_timestamp, process_id, thread_id,
                        process_instance_id, stack_status, symbol_status, sample_json
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                    ON CONFLICT(run_id, sample_id) DO NOTHING",
                )
                .map_err(|error| StorageError::sqlite("prepare profile sample insert", error))?;
            for sample in samples {
                if sample.sample_id.trim().is_empty() || sample.sample_id.len() > 512 {
                    return Err(StorageError::InvalidInput(
                        "profile sample ID must contain 1..=512 bytes".to_owned(),
                    ));
                }
                let payload = serde_json::to_string(sample).map_err(|error| {
                    StorageError::InvalidInput(format!("serialize profile sample: {error}"))
                })?;
                if payload.len() > 1024 * 1024 {
                    return Err(StorageError::InvalidInput(format!(
                        "profile sample {} exceeds the 1 MiB payload limit",
                        sample.sample_id
                    )));
                }
                let changed = statement
                    .execute(params![
                        run_id,
                        sample.sample_id,
                        sample.qpc_timestamp,
                        sample.pid.map(i64::from),
                        i64::from(sample.tid),
                        sample.process_instance_id,
                        serde_json::to_string(&sample.stack_status).map_err(|error| {
                            StorageError::InvalidInput(format!(
                                "serialize profile stack status: {error}"
                            ))
                        })?,
                        serde_json::to_string(&sample.symbol_status).map_err(|error| {
                            StorageError::InvalidInput(format!(
                                "serialize profile symbol status: {error}"
                            ))
                        })?,
                        payload,
                    ])
                    .map_err(|error| StorageError::sqlite("insert profile sample", error))?;
                inserted = inserted.saturating_add(changed as u64);
            }
        }
        if inserted > 0 {
            transaction
                .execute(
                    "UPDATE profiler_runs SET sample_count = sample_count + ?1 WHERE run_id = ?2",
                    params![u64_to_sql(inserted)?, run_id],
                )
                .map_err(|error| StorageError::sqlite("update profile sample count", error))?;
        }
        transaction
            .commit()
            .map_err(|error| StorageError::sqlite("commit profile sample batch", error))?;
        Ok(inserted)
    }

    /// Finish a profile run with explicit collection counters and error state.
    pub fn finish_profiler_run(
        &mut self,
        run_id: i64,
        state: ProfilerRunState,
        ended_at: SystemTime,
        dropped_samples: u64,
        stats_json: &str,
        last_error: Option<&str>,
    ) -> Result<(), StorageError> {
        if state == ProfilerRunState::Recording {
            return Err(StorageError::InvalidInput(
                "finish_profiler_run requires a terminal state".to_owned(),
            ));
        }
        if stats_json.len() > 256 * 1024
            || serde_json::from_str::<serde_json::Value>(stats_json).is_err()
        {
            return Err(StorageError::InvalidInput(
                "profiler statistics must be valid JSON no larger than 256 KiB".to_owned(),
            ));
        }
        let changed = self
            .connection
            .execute(
                "UPDATE profiler_runs SET state = ?1, ended_at_unix_ns = ?2,
                    dropped_samples = ?3, stats_json = ?4, last_error = ?5
                 WHERE run_id = ?6 AND state = 'recording'",
                params![
                    state.as_str(),
                    system_time_to_unix_ns(ended_at)?,
                    u64_to_sql(dropped_samples)?,
                    stats_json,
                    last_error,
                    run_id,
                ],
            )
            .map_err(|error| StorageError::sqlite("finish CPU profiler run", error))?;
        if changed == 0 {
            let exists = self
                .connection
                .query_row(
                    "SELECT 1 FROM profiler_runs WHERE run_id = ?1",
                    [run_id],
                    |_| Ok(()),
                )
                .optional()
                .map_err(|error| StorageError::sqlite("inspect CPU profiler run", error))?
                .is_some();
            return Err(if exists {
                StorageError::Configuration(format!("profiler run {run_id} is already terminal"))
            } else {
                StorageError::Configuration(format!("profiler run {run_id} does not exist"))
            });
        }
        Ok(())
    }

    pub fn list_profiler_runs(&self, limit: usize) -> Result<Vec<StoredProfilerRun>, StorageError> {
        let limit = checked_limit(limit)?;
        let mut statement = self
            .connection
            .prepare(
                "SELECT run_id, name, state, depth, started_at_unix_ns, ended_at_unix_ns,
                    config_json, stats_json, sample_count, dropped_samples, last_error
                 FROM profiler_runs ORDER BY started_at_unix_ns DESC, run_id DESC LIMIT ?1",
            )
            .map_err(|error| StorageError::sqlite("prepare profiler run listing", error))?;
        let rows = statement
            .query_map([limit], profiler_run_from_row)
            .map_err(|error| StorageError::sqlite("query profiler run listing", error))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|error| StorageError::sqlite("decode profiler run listing", error))
    }

    pub fn get_profiler_run(&self, run_id: i64) -> Result<StoredProfilerRun, StorageError> {
        self.connection
            .query_row(
                "SELECT run_id, name, state, depth, started_at_unix_ns, ended_at_unix_ns,
                    config_json, stats_json, sample_count, dropped_samples, last_error
                 FROM profiler_runs WHERE run_id = ?1",
                [run_id],
                profiler_run_from_row,
            )
            .optional()
            .map_err(|error| StorageError::sqlite("query CPU profiler run", error))?
            .ok_or_else(|| {
                StorageError::Configuration(format!("profiler run {run_id} does not exist"))
            })
    }

    /// Query profile samples with stable row-ID keyset pagination. Raw QPC
    /// bounds are compared only inside the requested run.
    pub fn query_profiler_samples(
        &self,
        query: &ProfileSampleQuery,
    ) -> Result<Vec<StoredProfileSample>, StorageError> {
        let limit = checked_limit(query.limit)?;
        if query
            .from_qpc_ticks
            .zip(query.through_qpc_ticks)
            .is_some_and(|(from, through)| from > through)
        {
            return Err(StorageError::InvalidInput(
                "profile QPC lower bound must not exceed its upper bound".to_owned(),
            ));
        }
        let mut sql = String::from(
            "SELECT sample_row_id, sample_json FROM profiler_samples WHERE run_id = ?1",
        );
        let mut values = vec![Value::Integer(query.run_id)];
        if let Some(cursor) = query.after {
            sql.push_str(" AND sample_row_id > ?");
            values.push(Value::Integer(cursor.sample_row_id));
        }
        if let Some(process_id) = query.process_id {
            sql.push_str(" AND process_id = ?");
            values.push(Value::Integer(i64::from(process_id)));
        }
        if let Some(thread_id) = query.thread_id {
            sql.push_str(" AND thread_id = ?");
            values.push(Value::Integer(i64::from(thread_id)));
        }
        if let Some(from) = query.from_qpc_ticks {
            sql.push_str(" AND qpc_timestamp >= ?");
            values.push(Value::Integer(from));
        }
        if let Some(through) = query.through_qpc_ticks {
            sql.push_str(" AND qpc_timestamp <= ?");
            values.push(Value::Integer(through));
        }
        sql.push_str(" ORDER BY sample_row_id ASC LIMIT ?");
        values.push(Value::Integer(limit));
        let mut statement = self
            .connection
            .prepare(&sql)
            .map_err(|error| StorageError::sqlite("prepare profile sample query", error))?;
        let rows = statement
            .query_map(params_from_iter(values.iter()), |row| {
                let sample_json: String = row.get(1)?;
                let sample = serde_json::from_str(&sample_json).map_err(|error| {
                    rusqlite::Error::FromSqlConversionFailure(
                        1,
                        rusqlite::types::Type::Text,
                        Box::new(error),
                    )
                })?;
                Ok(StoredProfileSample {
                    sample_row_id: row.get(0)?,
                    sample,
                })
            })
            .map_err(|error| StorageError::sqlite("query profile samples", error))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|error| StorageError::sqlite("decode profile samples", error))
    }

    /// Update the state and final loss counters of a session.
    pub fn finish_session(
        &mut self,
        session_id: i64,
        state: SessionState,
        ended_at: SystemTime,
        statistics: &SessionStatistics,
    ) -> Result<(), StorageError> {
        if state == SessionState::Recording {
            return Err(StorageError::InvalidInput(
                "finish_session requires a terminal state".to_owned(),
            ));
        }
        let changed = self
            .connection
            .execute(
                "UPDATE sessions SET\n                    state = ?1, ended_at_unix_ns = ?2,\n                    etw_events_lost = ?3, etw_log_buffers_lost = ?4,\n                    etw_realtime_buffers_lost = ?5, collector_queue_drops = ?6,\n                    storage_queue_drops = ?7, decode_errors = ?8, callback_panics = ?9,\n                    last_error = ?10\n                 WHERE session_id = ?11 AND state = 'recording'",
                params![
                    state.as_str(),
                    system_time_to_unix_ns(ended_at)?,
                    u64_to_sql(statistics.etw_events_lost)?,
                    u64_to_sql(statistics.etw_log_buffers_lost)?,
                    u64_to_sql(statistics.etw_realtime_buffers_lost)?,
                    u64_to_sql(statistics.collector_queue_drops)?,
                    u64_to_sql(statistics.storage_queue_drops)?,
                    u64_to_sql(statistics.decode_errors)?,
                    u64_to_sql(statistics.callback_panics)?,
                    statistics.last_error,
                    session_id,
                ],
            )
            .map_err(|error| StorageError::sqlite("finish trace session", error))?;
        if changed == 0 {
            return Err(self.session_not_recording_or_missing(session_id)?);
        }
        Ok(())
    }

    /// Load metadata for one session.
    pub fn get_session(&self, session_id: i64) -> Result<StoredSession, StorageError> {
        self.connection
            .query_row(
                "SELECT session_id, name, state, started_at_unix_ns, ended_at_unix_ns, etl_path,\n                    event_count, etw_events_lost, etw_log_buffers_lost,\n                    etw_realtime_buffers_lost, collector_queue_drops, storage_queue_drops,\n                    decode_errors, callback_panics, last_error\n                 FROM sessions WHERE session_id = ?1",
                [session_id],
                session_from_row,
            )
            .optional()
            .map_err(|error| StorageError::sqlite("query trace session", error))?
            .ok_or(StorageError::SessionNotFound(session_id))
    }

    /// List sessions in reverse start order.
    pub fn list_sessions(&self, limit: usize) -> Result<Vec<StoredSession>, StorageError> {
        self.list_sessions_page(None, limit)
    }

    /// Query one bounded reverse-chronological session page.
    pub fn list_sessions_page(
        &self,
        before: Option<SessionCursor>,
        limit: usize,
    ) -> Result<Vec<StoredSession>, StorageError> {
        let limit = checked_limit(limit)?;
        let mut sql = String::from(
            "SELECT session_id, name, state, started_at_unix_ns, ended_at_unix_ns, etl_path,\n\
                event_count, etw_events_lost, etw_log_buffers_lost,\n\
                etw_realtime_buffers_lost, collector_queue_drops, storage_queue_drops,\n\
                decode_errors, callback_panics, last_error\n\
             FROM sessions",
        );
        let mut values = Vec::with_capacity(4);
        if let Some(cursor) = before {
            let timestamp = system_time_to_unix_ns(cursor.started_at)?;
            sql.push_str(
                " WHERE started_at_unix_ns < ? OR\n\
                        (started_at_unix_ns = ? AND session_id < ?)",
            );
            values.extend([
                Value::Integer(timestamp),
                Value::Integer(timestamp),
                Value::Integer(cursor.session_id),
            ]);
        }
        sql.push_str(" ORDER BY started_at_unix_ns DESC, session_id DESC LIMIT ?");
        values.push(Value::Integer(limit));
        let mut statement = self
            .connection
            .prepare(&sql)
            .map_err(|error| StorageError::sqlite("prepare session listing", error))?;
        let rows = statement
            .query_map(params_from_iter(values.iter()), session_from_row)
            .map_err(|error| StorageError::sqlite("query session listing", error))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|error| StorageError::sqlite("decode session listing", error))
    }

    /// Query one bounded page of process events with optional time and PID filters.
    pub fn query_events(&self, query: &EventQuery) -> Result<Vec<StoredEvent>, StorageError> {
        let limit = checked_limit(query.limit)?;
        let mut sql = String::from(
            "SELECT event_id, session_id, timestamp_unix_ns, process_action, process_id,\n                parent_process_id, image_name, command_line\n             FROM events WHERE session_id = ?",
        );
        let mut values = vec![Value::Integer(query.session_id)];
        if let Some(cursor) = query.after {
            let timestamp = system_time_to_unix_ns(cursor.timestamp)?;
            let comparator = match query.order {
                EventOrder::OldestFirst => ">",
                EventOrder::NewestFirst => "<",
            };
            sql.push_str(&format!(
                " AND (timestamp_unix_ns {comparator} ? OR\n                      (timestamp_unix_ns = ? AND event_id {comparator} ?))"
            ));
            values.extend([
                Value::Integer(timestamp),
                Value::Integer(timestamp),
                Value::Integer(cursor.event_id),
            ]);
        }
        if let Some(from) = query.from {
            sql.push_str(" AND timestamp_unix_ns >= ?");
            values.push(Value::Integer(system_time_to_unix_ns(from)?));
        }
        if let Some(through) = query.through {
            sql.push_str(" AND timestamp_unix_ns <= ?");
            values.push(Value::Integer(system_time_to_unix_ns(through)?));
        }
        if let Some(process_id) = query.process_id {
            sql.push_str(" AND process_id = ?");
            values.push(Value::Integer(i64::from(process_id)));
        }
        match query.order {
            EventOrder::OldestFirst => {
                sql.push_str(" ORDER BY timestamp_unix_ns ASC, event_id ASC LIMIT ?");
            }
            EventOrder::NewestFirst => {
                sql.push_str(" ORDER BY timestamp_unix_ns DESC, event_id DESC LIMIT ?");
            }
        }
        values.push(Value::Integer(limit));

        let mut statement = self
            .connection
            .prepare(&sql)
            .map_err(|error| StorageError::sqlite("prepare historical event query", error))?;
        let rows = statement
            .query_map(params_from_iter(values.iter()), stored_event_from_row)
            .map_err(|error| StorageError::sqlite("query historical events", error))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|error| StorageError::sqlite("decode historical events", error))
    }

    /// Look up one immutable raw event by the composite session and event identity.
    pub fn query_event_by_id(
        &self,
        session_id: i64,
        event_id: i64,
    ) -> Result<Option<StoredEvent>, StorageError> {
        let event = self
            .connection
            .query_row(
                "SELECT event_id, session_id, timestamp_unix_ns, process_action, process_id,
                        parent_process_id, image_name, command_line
                 FROM events WHERE session_id = ?1 AND event_id = ?2",
                params![session_id, event_id],
                stored_event_from_row,
            )
            .optional()
            .map_err(|error| StorageError::sqlite("query raw event by ID", error))?;
        if event.is_none() {
            self.ensure_session_exists(session_id)?;
        }
        Ok(event)
    }

    /// Query persisted process relations in a bounded time window.
    pub fn query_relations(&self, query: &RelationQuery) -> Result<Vec<Relation>, StorageError> {
        let limit = checked_limit(query.limit)?;
        self.ensure_session_exists(query.session_id)?;
        let mut sql = String::from(
            "SELECT relation_id, relation_type_json, confidence_level_json,
                    source_event_ids_json, source_entity_ids_json, evidence_description,
                    start_timestamp_unix_ns, end_timestamp_unix_ns, algorithm_version, session_id
             FROM analysis_relations WHERE session_id = ?",
        );
        let mut values = vec![Value::Integer(query.session_id)];
        sql.push_str(" AND algorithm_version = ?");
        values.push(Value::Text(
            query
                .algorithm_version
                .as_deref()
                .unwrap_or(tracelens_correlation::ALGORITHM_VERSION)
                .to_owned(),
        ));
        if let Some(cursor) = &query.after {
            let timestamp = system_time_to_unix_ns(cursor.timestamp)?;
            sql.push_str(
                " AND (start_timestamp_unix_ns > ? OR
                      (start_timestamp_unix_ns = ? AND relation_id > ?))",
            );
            values.extend([
                Value::Integer(timestamp),
                Value::Integer(timestamp),
                Value::Text(cursor.relation_id.clone()),
            ]);
        }
        if let Some(from) = query.from {
            sql.push_str(" AND end_timestamp_unix_ns >= ?");
            values.push(Value::Integer(system_time_to_unix_ns(from)?));
        }
        if let Some(through) = query.through {
            sql.push_str(" AND start_timestamp_unix_ns <= ?");
            values.push(Value::Integer(system_time_to_unix_ns(through)?));
        }
        sql.push_str(" ORDER BY start_timestamp_unix_ns ASC, relation_id ASC LIMIT ?");
        values.push(Value::Integer(limit));
        let mut statement = self
            .connection
            .prepare(&sql)
            .map_err(|error| StorageError::sqlite("prepare relation query", error))?;
        let rows = statement
            .query_map(params_from_iter(values.iter()), relation_from_row)
            .map_err(|error| StorageError::sqlite("query analysis relations", error))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|error| StorageError::sqlite("decode analysis relations", error))
    }

    /// Query one bounded page of process instances, including lifecycle evidence.
    pub fn query_process_instances(
        &self,
        query: &ProcessInstanceQuery,
    ) -> Result<Vec<ProcessInstance>, StorageError> {
        let limit = checked_limit(query.limit)?;
        self.ensure_session_exists(query.session_id)?;
        let mut sql = String::from(
            "SELECT process_instance_id, session_id, algorithm_version, process_id,
                    parent_process_id, start_event_id, end_event_id,
                    start_timestamp_unix_ns, end_timestamp_unix_ns, image_name, command_line,
                    parent_instance_id, parent_resolution_json, child_instance_ids_json,
                    source_event_ids_json, abnormal_exit, superseded_without_observed_exit
             FROM analysis_process_instances WHERE session_id = ?",
        );
        let mut values = vec![Value::Integer(query.session_id)];
        sql.push_str(" AND algorithm_version = ?");
        values.push(Value::Text(
            query
                .algorithm_version
                .as_deref()
                .unwrap_or(tracelens_correlation::ALGORITHM_VERSION)
                .to_owned(),
        ));
        if let Some(cursor) = &query.after {
            let timestamp = system_time_to_unix_ns(cursor.start_timestamp)?;
            sql.push_str(
                " AND (start_timestamp_unix_ns > ? OR
                      (start_timestamp_unix_ns = ? AND process_instance_id > ?))",
            );
            values.extend([
                Value::Integer(timestamp),
                Value::Integer(timestamp),
                Value::Text(cursor.process_instance_id.clone()),
            ]);
        }
        if let Some(from) = query.from {
            sql.push_str(" AND (end_timestamp_unix_ns IS NULL OR end_timestamp_unix_ns >= ?)");
            values.push(Value::Integer(system_time_to_unix_ns(from)?));
        }
        if let Some(through) = query.through {
            sql.push_str(" AND start_timestamp_unix_ns <= ?");
            values.push(Value::Integer(system_time_to_unix_ns(through)?));
        }
        if let Some(process_id) = query.process_id {
            sql.push_str(" AND process_id = ?");
            values.push(Value::Integer(i64::from(process_id)));
        }
        sql.push_str(" ORDER BY start_timestamp_unix_ns ASC, process_instance_id ASC LIMIT ?");
        values.push(Value::Integer(limit));
        let mut statement = self
            .connection
            .prepare(&sql)
            .map_err(|error| StorageError::sqlite("prepare process instance query", error))?;
        let rows = statement
            .query_map(params_from_iter(values.iter()), process_instance_from_row)
            .map_err(|error| StorageError::sqlite("query process instances", error))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|error| StorageError::sqlite("decode process instances", error))
    }

    /// Return unmatched process-exit evidence for a session and algorithm version.
    pub fn query_unmatched_exit_event_ids(
        &self,
        query: &UnmatchedExitQuery,
    ) -> Result<Vec<i64>, StorageError> {
        let limit = checked_limit(query.limit)?;
        self.ensure_session_exists(query.session_id)?;
        let mut sql = String::from(
            "SELECT event_id FROM analysis_unmatched_events
             WHERE session_id = ? AND algorithm_version = ?",
        );
        let mut values = vec![
            Value::Integer(query.session_id),
            Value::Text(query.algorithm_version.clone()),
        ];
        if let Some(event_id) = query.after_event_id {
            sql.push_str(" AND event_id > ?");
            values.push(Value::Integer(event_id));
        }
        sql.push_str(" ORDER BY event_id ASC LIMIT ?");
        values.push(Value::Integer(limit));
        let mut statement = self
            .connection
            .prepare(&sql)
            .map_err(|error| StorageError::sqlite("prepare unmatched exit query", error))?;
        let rows = statement
            .query_map(params_from_iter(values.iter()), |row| row.get(0))
            .map_err(|error| StorageError::sqlite("query unmatched process exits", error))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|error| StorageError::sqlite("decode unmatched process exits", error))
    }

    /// Return bounded unresolved process-exit evidence without choosing a
    /// process instance when PID ownership is missing or ambiguous.
    pub fn query_unmatched_exits(
        &self,
        query: &UnmatchedExitQuery,
    ) -> Result<Vec<UnmatchedProcessExit>, StorageError> {
        let limit = checked_limit(query.limit)?;
        self.ensure_session_exists(query.session_id)?;
        let mut sql = String::from(
            "SELECT event_id, session_id, process_id, reason,
                    candidate_process_instance_ids_json
             FROM analysis_unmatched_events
             WHERE session_id = ? AND algorithm_version = ?",
        );
        let mut values = vec![
            Value::Integer(query.session_id),
            Value::Text(query.algorithm_version.clone()),
        ];
        if let Some(event_id) = query.after_event_id {
            sql.push_str(" AND event_id > ?");
            values.push(Value::Integer(event_id));
        }
        sql.push_str(" ORDER BY event_id ASC LIMIT ?");
        values.push(Value::Integer(limit));
        let mut statement = self.connection.prepare(&sql).map_err(|error| {
            StorageError::sqlite("prepare detailed unmatched exit query", error)
        })?;
        let rows = statement
            .query_map(params_from_iter(values.iter()), |row| {
                let process_id: i64 = row.get(2)?;
                let process_id = u32::try_from(process_id).map_err(|error| {
                    rusqlite::Error::FromSqlConversionFailure(
                        2,
                        rusqlite::types::Type::Integer,
                        Box::new(error),
                    )
                })?;
                let reason: String = row.get(3)?;
                if reason != "no_unique_active_instance" {
                    return Err(rusqlite::Error::FromSqlConversionFailure(
                        3,
                        rusqlite::types::Type::Text,
                        format!("unknown unmatched exit reason {reason:?}").into(),
                    ));
                }
                Ok(UnmatchedProcessExit {
                    event_id: row.get(0)?,
                    session_id: row.get(1)?,
                    process_id,
                    reason: UnmatchedExitReason::NoUniqueActiveInstance {
                        candidate_process_instance_ids: decode_json(
                            row,
                            4,
                            "unmatched exit candidate process IDs",
                        )?,
                    },
                })
            })
            .map_err(|error| {
                StorageError::sqlite("query detailed unmatched process exits", error)
            })?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|error| StorageError::sqlite("decode detailed unmatched process exits", error))
    }

    /// Query one bounded page of explainable process-start burst clusters.
    pub fn query_process_start_bursts(
        &self,
        query: &BurstQuery,
    ) -> Result<Vec<ProcessStartBurst>, StorageError> {
        let limit = checked_limit(query.limit)?;
        self.ensure_session_exists(query.session_id)?;
        let mut sql = String::from(
            "SELECT session_id, algorithm_version, cluster_id, rule_id, rule_version,
                    start_timestamp_unix_ns, end_timestamp_unix_ns, window_millis,
                    threshold, observed_count, peak_window_count, qualifying_window_count,
                    process_instance_ids_json, process_ids_json, source_event_ids_json,
                    confidence_level_json, completeness_json, evidence_description
             FROM analysis_process_start_bursts WHERE session_id = ?",
        );
        let mut values = vec![Value::Integer(query.session_id)];
        sql.push_str(" AND algorithm_version = ?");
        values.push(Value::Text(
            query
                .algorithm_version
                .as_deref()
                .unwrap_or(tracelens_correlation::PROCESS_START_BURST_ALGORITHM_VERSION)
                .to_owned(),
        ));
        if let Some(cursor) = &query.after {
            let timestamp = system_time_to_unix_ns(cursor.start_timestamp)?;
            sql.push_str(
                " AND (start_timestamp_unix_ns > ? OR
                      (start_timestamp_unix_ns = ? AND cluster_id > ?))",
            );
            values.extend([
                Value::Integer(timestamp),
                Value::Integer(timestamp),
                Value::Text(cursor.cluster_id.clone()),
            ]);
        }
        if let Some(from) = query.from {
            sql.push_str(" AND end_timestamp_unix_ns >= ?");
            values.push(Value::Integer(system_time_to_unix_ns(from)?));
        }
        if let Some(through) = query.through {
            sql.push_str(" AND start_timestamp_unix_ns <= ?");
            values.push(Value::Integer(system_time_to_unix_ns(through)?));
        }
        sql.push_str(" ORDER BY start_timestamp_unix_ns ASC, cluster_id ASC LIMIT ?");
        values.push(Value::Integer(limit));
        let mut statement = self
            .connection
            .prepare(&sql)
            .map_err(|error| StorageError::sqlite("prepare process-start burst query", error))?;
        let rows = statement
            .query_map(
                params_from_iter(values.iter()),
                process_start_burst_from_row,
            )
            .map_err(|error| StorageError::sqlite("query process-start bursts", error))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|error| StorageError::sqlite("decode process-start bursts", error))
    }

    /// Insert a rule version or change its enabled state. Definition changes
    /// require a new version. Enabling a version atomically disables all other
    /// enabled versions with the same rule ID.
    pub fn upsert_rule_definition(
        &mut self,
        rule: &RuleDefinition,
    ) -> Result<RuleDefinition, StorageError> {
        validate_rule(rule).map_err(rule_validation_error)?;
        if rule.rule_id.len() > 256 {
            return Err(StorageError::InvalidInput(
                "rule ID exceeds 256 bytes".to_owned(),
            ));
        }
        let rule_json = serde_json::to_string(rule).map_err(|error| {
            StorageError::InvalidInput(format!("serialize rule definition: {error}"))
        })?;
        if rule_json.len() > MAX_RULE_JSON_BYTES {
            return Err(StorageError::InvalidInput(format!(
                "rule definition JSON exceeds {MAX_RULE_JSON_BYTES} bytes"
            )));
        }
        let _: RuleDefinition = serde_json::from_str(&rule_json).map_err(|error| {
            StorageError::InvalidInput(format!("validate serialized rule definition: {error}"))
        })?;

        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| StorageError::sqlite("begin rule-definition update", error))?;
        let existing = transaction
            .query_row(
                "SELECT rule_id, rule_version, schema_version, enabled, rule_json
                 FROM diagnostic_rules WHERE rule_id = ?1 AND rule_version = ?2",
                params![rule.rule_id, i64::from(rule.version)],
                rule_definition_from_row,
            )
            .optional()
            .map_err(|error| StorageError::sqlite("check immutable rule version", error))?;
        if let Some(mut existing) = existing {
            existing.enabled = rule.enabled;
            if existing != *rule {
                return Err(StorageError::InvalidInput(format!(
                    "rule {} version {} is immutable except for its enabled state; save definition changes as a new version",
                    rule.rule_id, rule.version
                )));
            }
        }
        if rule.enabled {
            transaction
                .execute(
                    "UPDATE diagnostic_rules SET enabled = 0 WHERE rule_id = ?1 AND rule_version <> ?2",
                    params![rule.rule_id, rule.version],
                )
                .map_err(|error| StorageError::sqlite("disable previous rule versions", error))?;
        }
        transaction
            .execute(
                "INSERT INTO diagnostic_rules(
                    rule_id, rule_version, schema_version, enabled, rule_json, updated_at_unix_ns
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(rule_id, rule_version) DO UPDATE SET
                    enabled = excluded.enabled,
                    updated_at_unix_ns = excluded.updated_at_unix_ns",
                params![
                    rule.rule_id,
                    i64::from(rule.version),
                    i64::from(rule.schema_version),
                    if rule.enabled { 1_i64 } else { 0_i64 },
                    rule_json,
                    system_time_to_unix_ns(SystemTime::now())?,
                ],
            )
            .map_err(|error| StorageError::sqlite("upsert rule definition", error))?;
        transaction
            .commit()
            .map_err(|error| StorageError::sqlite("commit rule-definition update", error))?;
        Ok(rule.clone())
    }

    /// Return a bounded rule-definition page ordered by ID and descending version.
    pub fn list_rule_definitions(
        &self,
        enabled_only: bool,
        limit: usize,
    ) -> Result<Vec<RuleDefinition>, StorageError> {
        let limit = checked_limit(limit)?;
        let mut statement = self
            .connection
            .prepare(
                "SELECT rule_id, rule_version, schema_version, enabled, rule_json
                 FROM diagnostic_rules WHERE (?1 = 0 OR enabled = 1)
                 ORDER BY rule_id ASC, rule_version DESC LIMIT ?2",
            )
            .map_err(|error| StorageError::sqlite("prepare rule-definition query", error))?;
        let rows = statement
            .query_map(
                params![if enabled_only { 1_i64 } else { 0_i64 }, limit],
                rule_definition_from_row,
            )
            .map_err(|error| StorageError::sqlite("query rule definitions", error))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|error| StorageError::sqlite("decode rule definitions", error))
    }

    /// Create a durable diagnostic task with a finite timeout deadline.
    pub fn create_diagnostic_task(
        &mut self,
        scenario_id: &str,
        timeout: Duration,
    ) -> Result<StoredDiagnosticTask, StorageError> {
        if scenario_id.trim().is_empty() || scenario_id.len() > 128 {
            return Err(StorageError::InvalidInput(
                "scenario ID must contain 1 to 128 bytes".to_owned(),
            ));
        }
        if timeout.is_zero() || timeout > MAX_DIAGNOSTIC_TASK_TIMEOUT {
            return Err(StorageError::InvalidInput(format!(
                "diagnostic task timeout must be positive and at most {} seconds",
                MAX_DIAGNOSTIC_TASK_TIMEOUT.as_secs()
            )));
        }
        let created_at = SystemTime::now();
        let timeout_at = created_at.checked_add(timeout).ok_or_else(|| {
            StorageError::InvalidInput("diagnostic task timeout is out of range".to_owned())
        })?;
        self.connection
            .execute(
                "INSERT INTO diagnostic_tasks(
                    scenario_id, state, created_at_unix_ns, updated_at_unix_ns, timeout_at_unix_ns
                 ) VALUES (?1, 'pending', ?2, ?2, ?3)",
                params![
                    scenario_id.trim(),
                    system_time_to_unix_ns(created_at)?,
                    system_time_to_unix_ns(timeout_at)?,
                ],
            )
            .map_err(|error| StorageError::sqlite("create diagnostic task", error))?;
        self.get_diagnostic_task(self.connection.last_insert_rowid())
    }

    /// Apply one validated task transition and optionally attach collection
    /// resources, a report, or an error message.
    pub fn update_diagnostic_task(
        &mut self,
        update: &DiagnosticTaskUpdate,
    ) -> Result<StoredDiagnosticTask, StorageError> {
        if update.task_id <= 0
            || update.session_id.is_some_and(|id| id <= 0)
            || update.monitor_run_id.is_some_and(|id| id <= 0)
        {
            return Err(StorageError::InvalidInput(
                "diagnostic task and linked resource IDs must be positive".to_owned(),
            ));
        }
        if update
            .error_message
            .as_ref()
            .is_some_and(|message| message.len() > 16 * 1024)
        {
            return Err(StorageError::InvalidInput(
                "diagnostic task error exceeds 16384 bytes".to_owned(),
            ));
        }
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| StorageError::sqlite("begin diagnostic task update", error))?;
        let existing = transaction
            .query_row(
                "SELECT task_id, scenario_id, state, created_at_unix_ns, updated_at_unix_ns,
                        timeout_at_unix_ns, session_id, monitor_run_id, error_message, report_json
                 FROM diagnostic_tasks WHERE task_id = ?1",
                [update.task_id],
                diagnostic_task_from_row,
            )
            .optional()
            .map_err(|error| StorageError::sqlite("read diagnostic task before update", error))?
            .ok_or_else(|| {
                StorageError::InvalidInput(format!(
                    "diagnostic task {} does not exist",
                    update.task_id
                ))
            })?;
        if !existing.state.can_transition_to(update.state) {
            return Err(StorageError::InvalidInput(format!(
                "invalid diagnostic task transition {:?} -> {:?}",
                existing.state, update.state
            )));
        }
        if update
            .session_id
            .zip(existing.session_id)
            .is_some_and(|(next, current)| next != current)
            || update
                .monitor_run_id
                .zip(existing.monitor_run_id)
                .is_some_and(|(next, current)| next != current)
        {
            return Err(StorageError::InvalidInput(
                "diagnostic task resource links cannot be replaced".to_owned(),
            ));
        }
        let report_json = update
            .report
            .as_ref()
            .map(|report| {
                serialize_diagnostic_run_report(report, update.task_id, &existing.scenario_id)
            })
            .transpose()?;
        let updated_at = SystemTime::now().max(existing.created_at);
        transaction
            .execute(
                "UPDATE diagnostic_tasks SET state = ?1, updated_at_unix_ns = ?2,
                    session_id = COALESCE(session_id, ?3), monitor_run_id = COALESCE(monitor_run_id, ?4),
                    error_message = COALESCE(?5, error_message), report_json = COALESCE(?6, report_json)
                 WHERE task_id = ?7",
                params![
                    update.state.as_str(), system_time_to_unix_ns(updated_at)?,
                    update.session_id, update.monitor_run_id, update.error_message,
                    report_json, update.task_id,
                ],
            )
            .map_err(|error| StorageError::sqlite("update diagnostic task", error))?;
        transaction
            .commit()
            .map_err(|error| StorageError::sqlite("commit diagnostic task update", error))?;
        self.get_diagnostic_task(update.task_id)
    }

    /// Fetch one diagnostic task.
    pub fn get_diagnostic_task(&self, task_id: i64) -> Result<StoredDiagnosticTask, StorageError> {
        self.connection
            .query_row(
                "SELECT task_id, scenario_id, state, created_at_unix_ns, updated_at_unix_ns,
                        timeout_at_unix_ns, session_id, monitor_run_id, error_message, report_json
                 FROM diagnostic_tasks WHERE task_id = ?1",
                [task_id],
                diagnostic_task_from_row,
            )
            .optional()
            .map_err(|error| StorageError::sqlite("query diagnostic task", error))?
            .ok_or_else(|| {
                StorageError::InvalidInput(format!("diagnostic task {task_id} does not exist"))
            })
    }

    /// Query stable, bounded task history in reverse creation order.
    pub fn list_diagnostic_tasks(
        &self,
        before: Option<DiagnosticTaskCursor>,
        limit: usize,
    ) -> Result<Vec<StoredDiagnosticTask>, StorageError> {
        let limit = checked_limit(limit)?;
        let before_time = before
            .map(|cursor| system_time_to_unix_ns(cursor.created_at))
            .transpose()?;
        let before_id = before.map(|cursor| cursor.task_id);
        let mut statement = self
            .connection
            .prepare(
                "SELECT task_id, scenario_id, state, created_at_unix_ns, updated_at_unix_ns,
                        timeout_at_unix_ns, session_id, monitor_run_id, error_message, report_json
                 FROM diagnostic_tasks
                 WHERE (?1 IS NULL OR created_at_unix_ns < ?1
                    OR (created_at_unix_ns = ?1 AND task_id < ?2))
                 ORDER BY created_at_unix_ns DESC, task_id DESC LIMIT ?3",
            )
            .map_err(|error| {
                StorageError::sqlite("prepare diagnostic task history query", error)
            })?;
        let rows = statement
            .query_map(
                params![before_time, before_id, limit],
                diagnostic_task_from_row,
            )
            .map_err(|error| StorageError::sqlite("query diagnostic task history", error))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|error| StorageError::sqlite("decode diagnostic task history", error))
    }

    /// Persist or replace one execution while its task is in the analysis phase.
    pub fn save_rule_execution(
        &mut self,
        task_id: i64,
        execution: &RuleExecution,
    ) -> Result<(), StorageError> {
        if execution.rule_id.trim().is_empty() || execution.rule_version == 0 {
            return Err(StorageError::InvalidInput(
                "rule execution requires a non-empty rule ID and positive version".to_owned(),
            ));
        }
        if self.get_diagnostic_task(task_id)?.state != DiagnosticTaskState::Analyzing {
            return Err(StorageError::InvalidInput(
                "rule executions can only be saved while a diagnostic task is analyzing".to_owned(),
            ));
        }
        let execution_json = serde_json::to_string(execution).map_err(|error| {
            StorageError::InvalidInput(format!("serialize rule execution: {error}"))
        })?;
        if execution_json.len() > MAX_EXECUTION_JSON_BYTES {
            return Err(StorageError::InvalidInput(format!(
                "rule execution JSON exceeds {MAX_EXECUTION_JSON_BYTES} bytes"
            )));
        }
        let _: RuleExecution = serde_json::from_str(&execution_json).map_err(|error| {
            StorageError::InvalidInput(format!("validate serialized rule execution: {error}"))
        })?;
        self.connection
            .execute(
                "INSERT INTO diagnostic_rule_executions(
                    task_id, rule_id, rule_version, priority, execution_json
                 ) VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(task_id, rule_id, rule_version) DO UPDATE SET
                    priority = excluded.priority, execution_json = excluded.execution_json",
                params![
                    task_id,
                    execution.rule_id,
                    i64::from(execution.rule_version),
                    execution.priority,
                    execution_json,
                ],
            )
            .map_err(|error| StorageError::sqlite("persist diagnostic rule execution", error))?;
        Ok(())
    }

    /// Query one bounded page of rule executions ordered by priority.
    pub fn list_rule_executions(
        &self,
        task_id: i64,
        limit: usize,
    ) -> Result<Vec<RuleExecution>, StorageError> {
        let limit = checked_limit(limit)?;
        self.get_diagnostic_task(task_id)?;
        let mut statement = self
            .connection
            .prepare(
                "SELECT rule_id, rule_version, execution_json
                 FROM diagnostic_rule_executions WHERE task_id = ?1
                 ORDER BY priority DESC, rule_id ASC, rule_version DESC LIMIT ?2",
            )
            .map_err(|error| StorageError::sqlite("prepare rule execution query", error))?;
        let rows = statement
            .query_map(params![task_id, limit], |row| {
                let rule_id: String = row.get(0)?;
                let raw_version: i64 = row.get(1)?;
                let json: String = row.get(2)?;
                if json.len() > MAX_EXECUTION_JSON_BYTES {
                    return Err(rusqlite::Error::FromSqlConversionFailure(
                        2,
                        rusqlite::types::Type::Text,
                        format!("rule execution exceeds {MAX_EXECUTION_JSON_BYTES} bytes").into(),
                    ));
                }
                let execution: RuleExecution = serde_json::from_str(&json).map_err(|error| {
                    rusqlite::Error::FromSqlConversionFailure(
                        2,
                        rusqlite::types::Type::Text,
                        Box::new(error),
                    )
                })?;
                let rule_version = u32::try_from(raw_version).map_err(|error| {
                    rusqlite::Error::FromSqlConversionFailure(
                        1,
                        rusqlite::types::Type::Integer,
                        Box::new(error),
                    )
                })?;
                if execution.rule_id != rule_id || execution.rule_version != rule_version {
                    return Err(rusqlite::Error::FromSqlConversionFailure(
                        2,
                        rusqlite::types::Type::Text,
                        "rule execution identity does not match its indexed columns".into(),
                    ));
                }
                Ok(execution)
            })
            .map_err(|error| StorageError::sqlite("query rule executions", error))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|error| StorageError::sqlite("decode rule executions", error))
    }

    /// Number of schema migrations applied to this database format.
    pub fn schema_version(&self) -> Result<i64, StorageError> {
        self.connection
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .map_err(|error| StorageError::sqlite("query SQLite schema version", error))
    }

    fn ensure_session_exists(&self, session_id: i64) -> Result<(), StorageError> {
        let exists = self
            .connection
            .query_row(
                "SELECT 1 FROM sessions WHERE session_id = ?1",
                [session_id],
                |_| Ok(()),
            )
            .optional()
            .map_err(|error| StorageError::sqlite("check trace session", error))?;
        if exists.is_some() {
            Ok(())
        } else {
            Err(StorageError::SessionNotFound(session_id))
        }
    }

    /// Checkpoint the WAL. Normal session writes rely on SQLite's auto-checkpoint.
    pub fn checkpoint(&self) -> Result<(), StorageError> {
        let (busy, _log_frames, _checkpointed_frames): (i64, i64, i64) = self
            .connection
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })
            .map_err(|error| StorageError::sqlite("checkpoint SQLite WAL", error))?;
        if busy != 0 {
            return Err(StorageError::Configuration(
                "SQLite WAL checkpoint remained busy because another connection is reading or writing the database".to_owned(),
            ));
        }
        Ok(())
    }

    fn session_not_recording_or_missing(
        &self,
        session_id: i64,
    ) -> Result<StorageError, StorageError> {
        let state = self
            .connection
            .query_row(
                "SELECT state FROM sessions WHERE session_id = ?1",
                [session_id],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map_err(|error| StorageError::sqlite("inspect trace session state", error))?;
        Ok(match state {
            Some(state) => StorageError::SessionNotRecording { session_id, state },
            None => StorageError::SessionNotFound(session_id),
        })
    }
}

fn ensure_recording_session(connection: &Connection, session_id: i64) -> Result<(), StorageError> {
    let state = connection
        .query_row(
            "SELECT state FROM sessions WHERE session_id = ?1",
            [session_id],
            |row| row.get::<_, String>(0),
        )
        .optional()
        .map_err(|error| StorageError::sqlite("check file activity session state", error))?;
    match state {
        None => Err(StorageError::SessionNotFound(session_id)),
        Some(state) if state != "recording" => {
            Err(StorageError::SessionNotRecording { session_id, state })
        }
        Some(_) => Ok(()),
    }
}

fn insert_file_activity_rows(
    transaction: &rusqlite::Transaction<'_>,
    session_id: Option<i64>,
    events: &[FileActivityEvent],
) -> Result<u64, StorageError> {
    let mut inserted = 0_u64;
    let mut statement = transaction
        .prepare_cached(
            "INSERT INTO file_activity(
                session_id, source, timestamp_unix_ns, operation,
                process_id, thread_id, volume_id, identity_scope,
                file_identity_kind, file_identity, parent_file_identity,
                path, file_name, size_bytes, journal_id, usn, reason_bits,
                usn_timestamp_filetime, usn_name_utf16, evidence
            ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10,
                ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20
            ) ON CONFLICT DO NOTHING",
        )
        .map_err(|error| StorageError::sqlite("prepare file activity insert", error))?;
    for event in events {
        validate_file_activity(event)?;
        let timestamp_ns = event.timestamp.map(system_time_to_unix_ns).transpose()?;
        let source = encode_file_source(event.source);
        let (volume_id, identity_scope, identity_kind, file_identity) =
            encode_file_identity(event.file_identity.as_ref());
        let (parent_identity, file_name, journal_id, usn, reason_bits, usn_timestamp, usn_name) =
            match event.usn_change.as_ref() {
                Some(change) => (
                    Some(file_id_bytes(&change.parent_file_id)),
                    Some(change.name_lossy()),
                    Some(change.journal_id.to_string()),
                    Some(change.usn),
                    Some(i64::from(change.reason_bits)),
                    Some(change.timestamp_filetime_100ns),
                    Some(utf16_as_le_bytes(&change.name_utf16)),
                ),
                None => (None, None, None, None, None, None, None),
            };
        let size = event.size_bytes.map(u64_to_sql).transpose()?;
        let path_file_name = event
            .path
            .as_deref()
            .and_then(|path| {
                path.rsplit(['\\', '/'])
                    .find(|component| !component.is_empty())
            })
            .map(str::to_owned);
        let file_name = file_name.or(path_file_name);
        let evidence = match event.usn_change.as_ref() {
            Some(change) => format!(
                "source=UsnJournal; semantic={:?}; outcome={:?}; journal_id={}; usn={}; reason_bits=0x{:08x}",
                event.semantic, event.outcome, change.journal_id, change.usn, change.reason_bits
            ),
            None => format!(
                "source=RealtimeEtw; semantic={:?}; outcome={:?}",
                event.semantic, event.outcome
            ),
        };
        let changed = statement
            .execute(params![
                session_id,
                source,
                timestamp_ns,
                encode_file_operation(event.operation),
                event.process_id.map(i64::from),
                event.thread_id.map(i64::from),
                volume_id,
                identity_scope,
                identity_kind,
                file_identity,
                parent_identity,
                event.path,
                file_name,
                size,
                journal_id,
                usn,
                reason_bits,
                usn_timestamp,
                usn_name,
                evidence,
            ])
            .map_err(|error| StorageError::sqlite("insert file activity evidence", error))?;
        inserted = inserted.saturating_add(changed as u64);
    }
    Ok(inserted)
}

fn validate_file_activity(event: &FileActivityEvent) -> Result<(), StorageError> {
    match (event.source, event.usn_change.as_ref()) {
        (FileActivitySource::RealtimeEtw, None) | (FileActivitySource::UsnJournal, Some(_)) => {}
        (FileActivitySource::RealtimeEtw, Some(_)) => {
            return Err(StorageError::InvalidInput(
                "real-time ETW file activity cannot contain USN journal evidence".to_owned(),
            ));
        }
        (FileActivitySource::UsnJournal, None) => {
            return Err(StorageError::InvalidInput(
                "USN source rows must contain journal evidence".to_owned(),
            ));
        }
    }
    if let Some(change) = &event.usn_change {
        let Some(FileIdentity::VolumeFileId(identity)) = event.file_identity.as_ref() else {
            return Err(StorageError::InvalidInput(
                "USN activity requires a volume-scoped file ID".to_owned(),
            ));
        };
        if identity != &change.file_id {
            return Err(StorageError::InvalidInput(
                "USN activity file identity does not match its journal record".to_owned(),
            ));
        }
        if event.process_id.is_some() || event.thread_id.is_some() {
            return Err(StorageError::InvalidInput(
                "USN journal evidence cannot claim a process or thread actor".to_owned(),
            ));
        }
    }
    Ok(())
}

fn validate_usn_state(state: &StoredUsnJournalState) -> Result<(), StorageError> {
    if state.volume_id.trim().is_empty() || state.volume_root.trim().is_empty() {
        return Err(StorageError::InvalidInput(
            "USN journal state needs a volume identity and root".to_owned(),
        ));
    }
    if state.first_usn > state.next_usn || state.last_read_usn > state.next_usn {
        return Err(StorageError::InvalidInput(
            "USN journal cursors must not be after NextUsn".to_owned(),
        ));
    }
    system_time_to_unix_ns(state.updated_at)?;
    Ok(())
}

fn validate_usn_batch_state(
    state: &StoredUsnJournalState,
    events: &[FileActivityEvent],
) -> Result<(), StorageError> {
    validate_usn_state(state)?;
    for event in events {
        validate_file_activity(event)?;
        let change = event.usn_change.as_ref().expect("validated USN source");
        if change.journal_id != state.journal_id
            || change.file_id.volume.as_str() != state.volume_id
            || change.parent_file_id.volume.as_str() != state.volume_id
            || change.usn > state.last_read_usn
        {
            return Err(StorageError::InvalidInput(
                "USN batch rows must match the checkpoint volume, journal, and read position"
                    .to_owned(),
            ));
        }
    }
    Ok(())
}

fn upsert_usn_journal_state_tx(
    transaction: &rusqlite::Transaction<'_>,
    state: &StoredUsnJournalState,
) -> Result<(), StorageError> {
    transaction
        .execute(
            "INSERT INTO usn_journal_state(
                volume_id, volume_root, journal_id, last_read_usn,
                first_usn, next_usn, continuity_status, gap_message, updated_at_unix_ns
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(volume_id) DO UPDATE SET
                volume_root = excluded.volume_root,
                journal_id = excluded.journal_id,
                last_read_usn = excluded.last_read_usn,
                first_usn = excluded.first_usn,
                next_usn = excluded.next_usn,
                continuity_status = excluded.continuity_status,
                gap_message = excluded.gap_message,
                updated_at_unix_ns = excluded.updated_at_unix_ns",
            params![
                state.volume_id,
                state.volume_root,
                state.journal_id.to_string(),
                state.last_read_usn,
                state.first_usn,
                state.next_usn,
                encode_usn_status(state.continuity_status),
                state.gap_message,
                system_time_to_unix_ns(state.updated_at)?,
            ],
        )
        .map_err(|error| StorageError::sqlite("persist USN journal cursor", error))?;
    Ok(())
}

fn stored_file_activity_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredFileActivity> {
    let source_value: i64 = row.get(2)?;
    let source = decode_file_source(source_value).map_err(|message| {
        rusqlite::Error::FromSqlConversionFailure(2, rusqlite::types::Type::Integer, message.into())
    })?;
    let timestamp = row
        .get::<_, Option<i64>>(3)?
        .map(unix_ns_to_system_time)
        .transpose()
        .map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(
                3,
                rusqlite::types::Type::Integer,
                Box::new(error),
            )
        })?;
    let operation_value: i64 = row.get(4)?;
    let operation = decode_file_operation(operation_value).map_err(|message| {
        rusqlite::Error::FromSqlConversionFailure(4, rusqlite::types::Type::Integer, message.into())
    })?;
    let process_id = decode_optional_u32(row, 5)?;
    let thread_id = decode_optional_u32(row, 6)?;
    let volume_id: Option<String> = row.get(7)?;
    let identity_scope: Option<String> = row.get(8)?;
    let identity_kind: Option<i64> = row.get(9)?;
    let identity_bytes: Option<Vec<u8>> = row.get(10)?;
    let file_identity = decode_file_identity(
        volume_id.clone(),
        identity_scope,
        identity_kind,
        identity_bytes.clone(),
    )?;
    let parent_identity: Option<Vec<u8>> = row.get(11)?;
    let path: Option<String> = row.get(12)?;
    let file_name: Option<String> = row.get(13)?;
    let size_bytes = row
        .get::<_, Option<i64>>(14)?
        .map(|value| {
            u64::try_from(value).map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(
                    14,
                    rusqlite::types::Type::Integer,
                    Box::new(error),
                )
            })
        })
        .transpose()?;
    let journal_id_text: Option<String> = row.get(15)?;
    let journal_id = journal_id_text
        .as_deref()
        .map(str::parse::<u64>)
        .transpose()
        .map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(
                15,
                rusqlite::types::Type::Text,
                Box::new(error),
            )
        })?;
    let usn: Option<i64> = row.get(16)?;
    let reason_bits = row
        .get::<_, Option<i64>>(17)?
        .map(|value| {
            u32::try_from(value).map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(
                    17,
                    rusqlite::types::Type::Integer,
                    Box::new(error),
                )
            })
        })
        .transpose()?;
    let usn_timestamp_filetime: Option<i64> = row.get(18)?;
    let usn_name_bytes: Option<Vec<u8>> = row.get(19)?;
    let raw_evidence: String = row.get(20)?;
    let usn_change = match source {
        FileActivitySource::RealtimeEtw => {
            if journal_id.is_some()
                || usn.is_some()
                || reason_bits.is_some()
                || usn_timestamp_filetime.is_some()
                || usn_name_bytes.is_some()
                || parent_identity.is_some()
            {
                return Err(rusqlite::Error::FromSqlConversionFailure(
                    15,
                    rusqlite::types::Type::Text,
                    "real-time ETW row contains USN-only fields".into(),
                ));
            }
            None
        }
        FileActivitySource::UsnJournal => {
            let Some(FileIdentity::VolumeFileId(file_id)) = file_identity.clone() else {
                return Err(rusqlite::Error::FromSqlConversionFailure(
                    10,
                    rusqlite::types::Type::Blob,
                    "USN row does not contain a volume file ID".into(),
                ));
            };
            let parent_bytes = parent_identity.ok_or_else(|| {
                rusqlite::Error::FromSqlConversionFailure(
                    11,
                    rusqlite::types::Type::Blob,
                    "USN row is missing its parent file ID".into(),
                )
            })?;
            let parent_file_id = decode_volume_file_id(
                file_id.volume.clone(),
                identity_kind.ok_or_else(|| {
                    rusqlite::Error::FromSqlConversionFailure(
                        9,
                        rusqlite::types::Type::Integer,
                        "USN row is missing its file ID format".into(),
                    )
                })?,
                Some(parent_bytes),
                11,
            )?;
            let required = |index: usize, value: Option<i64>, label: &'static str| {
                value.ok_or_else(|| {
                    rusqlite::Error::FromSqlConversionFailure(
                        index,
                        rusqlite::types::Type::Integer,
                        format!("USN row is missing {label}").into(),
                    )
                })
            };
            let name_utf16_bytes = usn_name_bytes.ok_or_else(|| {
                rusqlite::Error::FromSqlConversionFailure(
                    19,
                    rusqlite::types::Type::Blob,
                    "USN row is missing raw UTF-16 filename data".into(),
                )
            })?;
            let name_utf16 = utf16_from_le_bytes(&name_utf16_bytes).map_err(|message| {
                rusqlite::Error::FromSqlConversionFailure(
                    19,
                    rusqlite::types::Type::Blob,
                    message.into(),
                )
            })?;
            Some(UsnChange {
                journal_id: journal_id.ok_or_else(|| {
                    rusqlite::Error::FromSqlConversionFailure(
                        15,
                        rusqlite::types::Type::Text,
                        "USN row is missing its journal ID".into(),
                    )
                })?,
                usn: required(16, usn, "USN value")?,
                timestamp_filetime_100ns: required(18, usn_timestamp_filetime, "USN timestamp")?,
                reason_bits: reason_bits.ok_or_else(|| {
                    rusqlite::Error::FromSqlConversionFailure(
                        17,
                        rusqlite::types::Type::Integer,
                        "USN row is missing reason bits".into(),
                    )
                })?,
                file_id,
                parent_file_id,
                name_utf16,
            })
        }
    };
    let (semantic, outcome) = decode_file_semantics(source, &raw_evidence).map_err(|message| {
        rusqlite::Error::FromSqlConversionFailure(20, rusqlite::types::Type::Text, message.into())
    })?;
    let process_association = match (
        process_id,
        row.get::<_, i64>(21)?,
        row.get::<_, Option<i64>>(22)?,
    ) {
        (None, _, _) => FileProcessAssociation::Unknown {
            reason: "source_does_not_identify_a_process".to_owned(),
        },
        (Some(_), 0, _) => FileProcessAssociation::Unknown {
            reason: "no_process_instance_matched_pid_and_event_time".to_owned(),
        },
        (Some(_), 1, Some(start_event_id)) => {
            FileProcessAssociation::Resolved(CorrelatedProcessInstanceId {
                session_id: row.get::<_, Option<i64>>(1)?.ok_or_else(|| {
                    rusqlite::Error::FromSqlConversionFailure(
                        1,
                        rusqlite::types::Type::Integer,
                        "resolved process row is missing a session ID".into(),
                    )
                })?,
                start_event_id,
            })
        }
        (Some(_), count, _) if count > 1 => FileProcessAssociation::Ambiguous {
            candidate_count: u64::try_from(count).map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(
                    21,
                    rusqlite::types::Type::Integer,
                    Box::new(error),
                )
            })?,
        },
        _ => {
            return Err(rusqlite::Error::FromSqlConversionFailure(
                21,
                rusqlite::types::Type::Integer,
                "process association count and identity do not agree".into(),
            ));
        }
    };
    Ok(StoredFileActivity {
        activity_id: row.get(0)?,
        session_id: row.get(1)?,
        event: FileActivityEvent {
            timestamp,
            operation,
            semantic,
            outcome,
            process_id,
            thread_id,
            file_identity,
            path,
            size_bytes,
            source,
            usn_change,
        },
        file_name,
        raw_evidence,
        process_association,
        rename_pair: None,
    })
}

fn attach_usn_rename_pairs(
    connection: &Connection,
    activities: &mut [StoredFileActivity],
) -> Result<(), StorageError> {
    for activity in activities {
        let Some(change) = activity.event.usn_change.as_ref() else {
            continue;
        };
        let is_old_name = change.reason_bits & USN_REASON_RENAME_OLD_NAME != 0;
        let is_new_name = change.reason_bits & USN_REASON_RENAME_NEW_NAME != 0;
        if is_old_name == is_new_name {
            continue;
        }
        let (peer_reason, direction, order) = if is_old_name {
            (USN_REASON_RENAME_NEW_NAME, "peer.usn > ?4", "peer.usn ASC")
        } else {
            (USN_REASON_RENAME_OLD_NAME, "peer.usn < ?4", "peer.usn DESC")
        };
        let kind = match &change.file_id.value {
            VolumeFileIdValue::V2(_) => 2_i64,
            VolumeFileIdValue::V3(_) => 3_i64,
        };
        let sql = format!(
            "SELECT peer.usn, peer.file_name, peer.parent_file_identity
             FROM file_activity peer
             WHERE peer.source = 2
               AND peer.volume_id = ?1
               AND peer.journal_id = ?2
               AND peer.file_identity_kind = ?3
               AND peer.file_identity = ?5
               AND {direction}
               AND (peer.reason_bits & ?6) != 0
               AND NOT EXISTS (
                   SELECT 1 FROM file_activity middle
                   WHERE middle.source = 2
                     AND middle.volume_id = peer.volume_id
                     AND middle.journal_id = peer.journal_id
                     AND middle.file_identity_kind = peer.file_identity_kind
                     AND middle.file_identity = peer.file_identity
                     AND middle.usn > MIN(?4, peer.usn)
                     AND middle.usn < MAX(?4, peer.usn)
                     AND (middle.reason_bits & ?7) != 0
               )
             ORDER BY {order}
             LIMIT 1"
        );
        let peer = connection
            .query_row(
                &sql,
                params![
                    change.file_id.volume.as_str(),
                    change.journal_id.to_string(),
                    kind,
                    change.usn,
                    file_id_bytes(&change.file_id),
                    i64::from(peer_reason),
                    i64::from(USN_REASON_RENAME_OLD_NAME | USN_REASON_RENAME_NEW_NAME),
                ],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, Option<String>>(1)?,
                        row.get::<_, Option<Vec<u8>>>(2)?,
                    ))
                },
            )
            .optional()
            .map_err(|error| StorageError::sqlite("resolve USN rename peer", error))?;
        let Some((peer_usn, peer_name, peer_parent_bytes)) = peer else {
            continue;
        };
        let peer_parent =
            decode_volume_file_id(change.file_id.volume.clone(), kind, peer_parent_bytes, 2)
                .map_err(|error| StorageError::sqlite("decode USN rename peer parent ID", error))?;
        let (old_name, new_name, old_parent_file_id, new_parent_file_id, old_usn, new_usn) =
            if is_old_name {
                (
                    activity.file_name.clone(),
                    peer_name,
                    change.parent_file_id.clone(),
                    peer_parent,
                    change.usn,
                    peer_usn,
                )
            } else {
                (
                    peer_name,
                    activity.file_name.clone(),
                    peer_parent,
                    change.parent_file_id.clone(),
                    peer_usn,
                    change.usn,
                )
            };
        let moved_between_directories = old_parent_file_id != new_parent_file_id;
        activity.rename_pair = Some(StoredFileRenamePair {
            old_usn,
            new_usn,
            old_name,
            new_name,
            old_parent_file_id,
            new_parent_file_id,
            moved_between_directories,
        });
    }
    Ok(())
}

fn decode_optional_u32(row: &rusqlite::Row<'_>, index: usize) -> rusqlite::Result<Option<u32>> {
    row.get::<_, Option<i64>>(index)?
        .map(|value| {
            u32::try_from(value).map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(
                    index,
                    rusqlite::types::Type::Integer,
                    Box::new(error),
                )
            })
        })
        .transpose()
}

fn encode_file_source(source: FileActivitySource) -> i64 {
    match source {
        FileActivitySource::RealtimeEtw => 1,
        FileActivitySource::UsnJournal => 2,
    }
}

fn decode_file_source(value: i64) -> Result<FileActivitySource, String> {
    match value {
        1 => Ok(FileActivitySource::RealtimeEtw),
        2 => Ok(FileActivitySource::UsnJournal),
        value => Err(format!("unsupported file activity source {value}")),
    }
}

fn encode_file_operation(operation: FileOperation) -> i64 {
    match operation {
        FileOperation::Created => 1,
        FileOperation::Deleted => 2,
        FileOperation::Read => 3,
        FileOperation::Written => 4,
        FileOperation::Renamed => 5,
        FileOperation::Moved => 6,
        FileOperation::AttributesChanged => 7,
        FileOperation::ContentDataChanged => 8,
        FileOperation::NamedStreamDataChanged => 9,
        FileOperation::HardLinkChanged => 10,
        FileOperation::SecurityChanged => 11,
        FileOperation::ReparsePointChanged => 12,
        FileOperation::StreamChanged => 13,
        FileOperation::OtherMetadataChanged => 14,
        FileOperation::Unknown => 15,
        FileOperation::MultipleChangeReasons => 16,
    }
}

fn decode_file_operation(value: i64) -> Result<FileOperation, String> {
    match value {
        1 => Ok(FileOperation::Created),
        2 => Ok(FileOperation::Deleted),
        3 => Ok(FileOperation::Read),
        4 => Ok(FileOperation::Written),
        5 => Ok(FileOperation::Renamed),
        6 => Ok(FileOperation::Moved),
        7 => Ok(FileOperation::AttributesChanged),
        8 => Ok(FileOperation::ContentDataChanged),
        9 => Ok(FileOperation::NamedStreamDataChanged),
        10 => Ok(FileOperation::HardLinkChanged),
        11 => Ok(FileOperation::SecurityChanged),
        12 => Ok(FileOperation::ReparsePointChanged),
        13 => Ok(FileOperation::StreamChanged),
        14 => Ok(FileOperation::OtherMetadataChanged),
        15 => Ok(FileOperation::Unknown),
        16 => Ok(FileOperation::MultipleChangeReasons),
        value => Err(format!("unsupported file operation {value}")),
    }
}

fn encode_file_identity(
    identity: Option<&FileIdentity>,
) -> (Option<String>, Option<String>, Option<i64>, Option<Vec<u8>>) {
    match identity {
        Some(FileIdentity::VolumeFileId(identity)) => {
            let (kind, bytes) = match identity.value {
                VolumeFileIdValue::V2(bytes) => (2, bytes.to_vec()),
                VolumeFileIdValue::V3(bytes) => (3, bytes.to_vec()),
            };
            (
                Some(identity.volume.as_str().to_owned()),
                Some("volume-file-id".to_owned()),
                Some(kind),
                Some(bytes),
            )
        }
        Some(FileIdentity::KernelFileObject(identity)) => (
            None,
            Some(identity.session_id.clone()),
            Some(1),
            Some(identity.object_key.to_le_bytes().to_vec()),
        ),
        None => (None, None, None, None),
    }
}

fn decode_file_identity(
    volume: Option<String>,
    scope: Option<String>,
    kind: Option<i64>,
    bytes: Option<Vec<u8>>,
) -> rusqlite::Result<Option<FileIdentity>> {
    if volume.is_none() && scope.is_none() && kind.is_none() && bytes.is_none() {
        return Ok(None);
    }
    let kind = kind.ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            9,
            rusqlite::types::Type::Integer,
            "file identity is missing its kind".into(),
        )
    })?;
    let bytes = bytes.ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            10,
            rusqlite::types::Type::Blob,
            "file identity is missing its bytes".into(),
        )
    })?;
    match kind {
        1 if volume.is_none() => {
            let session_id = scope.ok_or_else(|| {
                rusqlite::Error::FromSqlConversionFailure(
                    8,
                    rusqlite::types::Type::Text,
                    "kernel file object is missing its ETW session scope".into(),
                )
            })?;
            let object_bytes: [u8; 8] = bytes.try_into().map_err(|bytes: Vec<u8>| {
                rusqlite::Error::FromSqlConversionFailure(
                    10,
                    rusqlite::types::Type::Blob,
                    format!(
                        "kernel file object key has {} bytes, expected 8",
                        bytes.len()
                    )
                    .into(),
                )
            })?;
            Ok(Some(FileIdentity::KernelFileObject(KernelFileObject {
                session_id,
                object_key: u64::from_le_bytes(object_bytes),
            })))
        }
        2 | 3 => {
            let volume = volume.ok_or_else(|| {
                rusqlite::Error::FromSqlConversionFailure(
                    7,
                    rusqlite::types::Type::Text,
                    "volume file ID is missing its volume identity".into(),
                )
            })?;
            if scope.as_deref() != Some("volume-file-id") {
                return Err(rusqlite::Error::FromSqlConversionFailure(
                    8,
                    rusqlite::types::Type::Text,
                    "volume file ID has an unsupported identity scope".into(),
                ));
            }
            let value = decode_volume_file_id(VolumeIdentity::new(volume), kind, Some(bytes), 10)?;
            Ok(Some(FileIdentity::VolumeFileId(value)))
        }
        value => Err(rusqlite::Error::FromSqlConversionFailure(
            9,
            rusqlite::types::Type::Integer,
            format!("unsupported file identity kind {value}").into(),
        )),
    }
}

fn decode_volume_file_id(
    volume: VolumeIdentity,
    kind: i64,
    bytes: Option<Vec<u8>>,
    column: usize,
) -> rusqlite::Result<VolumeFileId> {
    let bytes = bytes.ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            column,
            rusqlite::types::Type::Blob,
            "volume file ID bytes are missing".into(),
        )
    })?;
    let value = match kind {
        2 => VolumeFileIdValue::V2(bytes.try_into().map_err(|bytes: Vec<u8>| {
            rusqlite::Error::FromSqlConversionFailure(
                column,
                rusqlite::types::Type::Blob,
                format!("USN V2 file ID has {} bytes, expected 8", bytes.len()).into(),
            )
        })?),
        3 => VolumeFileIdValue::V3(bytes.try_into().map_err(|bytes: Vec<u8>| {
            rusqlite::Error::FromSqlConversionFailure(
                column,
                rusqlite::types::Type::Blob,
                format!("USN V3 file ID has {} bytes, expected 16", bytes.len()).into(),
            )
        })?),
        value => {
            return Err(rusqlite::Error::FromSqlConversionFailure(
                column,
                rusqlite::types::Type::Integer,
                format!("unsupported volume file ID kind {value}").into(),
            ));
        }
    };
    Ok(VolumeFileId { volume, value })
}

fn file_id_bytes(file_id: &VolumeFileId) -> Vec<u8> {
    match &file_id.value {
        VolumeFileIdValue::V2(bytes) => bytes.to_vec(),
        VolumeFileIdValue::V3(bytes) => bytes.to_vec(),
    }
}

fn utf16_as_le_bytes(value: &[u16]) -> Vec<u8> {
    value.iter().flat_map(|unit| unit.to_le_bytes()).collect()
}

fn utf16_from_le_bytes(bytes: &[u8]) -> Result<Vec<u16>, String> {
    if !bytes.len().is_multiple_of(2) {
        return Err("UTF-16 byte data has an odd length".to_owned());
    }
    Ok(bytes
        .chunks(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect())
}

fn decode_file_semantics(
    source: FileActivitySource,
    evidence: &str,
) -> Result<(ObservationSemantic, OperationOutcome), String> {
    if source == FileActivitySource::UsnJournal {
        return Ok((
            ObservationSemantic::JournalChangeObserved,
            OperationOutcome::Unknown,
        ));
    }
    let semantic = evidence
        .split("semantic=")
        .nth(1)
        .and_then(|value| value.split(';').next())
        .unwrap_or("Unknown");
    let outcome = evidence
        .split("outcome=")
        .nth(1)
        .and_then(|value| value.split(';').next())
        .unwrap_or("Unknown");
    let semantic = match semantic.trim() {
        "OperationObserved" => ObservationSemantic::OperationObserved,
        "JournalChangeObserved" => ObservationSemantic::JournalChangeObserved,
        "Unknown" => ObservationSemantic::Unknown,
        value => return Err(format!("unsupported file observation semantic {value:?}")),
    };
    let outcome = match outcome.trim() {
        "Completed" => OperationOutcome::Completed,
        "Failed" => OperationOutcome::Failed,
        "Unknown" => OperationOutcome::Unknown,
        value => return Err(format!("unsupported file operation outcome {value:?}")),
    };
    Ok((semantic, outcome))
}

fn encode_usn_status(status: UsnContinuityStatus) -> &'static str {
    match status {
        UsnContinuityStatus::Continuous => "continuous",
        UsnContinuityStatus::Gap => "gap",
        UsnContinuityStatus::Unsupported => "unsupported",
        UsnContinuityStatus::Unavailable => "unavailable",
    }
}

fn decode_usn_status(value: &str) -> Result<UsnContinuityStatus, String> {
    match value {
        "continuous" => Ok(UsnContinuityStatus::Continuous),
        "gap" => Ok(UsnContinuityStatus::Gap),
        "unsupported" => Ok(UsnContinuityStatus::Unsupported),
        "unavailable" => Ok(UsnContinuityStatus::Unavailable),
        value => Err(format!("unsupported USN continuity status {value:?}")),
    }
}

fn validate_time_range(
    from: Option<SystemTime>,
    through: Option<SystemTime>,
    label: &str,
) -> Result<(), StorageError> {
    if from
        .zip(through)
        .is_some_and(|(from, through)| from > through)
    {
        return Err(StorageError::InvalidInput(format!(
            "{label} query start is after its end"
        )));
    }
    Ok(())
}

fn format_provider_guid(guid: u128) -> String {
    format!("{guid:032x}")
}

fn encode_network_protocol(protocol: NetworkProtocol) -> i64 {
    match protocol {
        NetworkProtocol::Tcp => 6,
        NetworkProtocol::Udp => 17,
        NetworkProtocol::Other(value) => i64::from(value),
    }
}

fn decode_network_protocol(value: i64) -> Result<NetworkProtocol, String> {
    match value {
        6 => Ok(NetworkProtocol::Tcp),
        17 => Ok(NetworkProtocol::Udp),
        0..=255 => Ok(NetworkProtocol::Other(value as u8)),
        other => Err(format!("unsupported persisted network protocol {other}")),
    }
}

fn encode_network_direction(direction: NetworkDirection) -> &'static str {
    match direction {
        NetworkDirection::Transmit => "transmit",
        NetworkDirection::Receive => "receive",
        NetworkDirection::Unknown => "unknown",
    }
}

fn decode_network_direction(value: &str) -> Result<NetworkDirection, String> {
    match value {
        "transmit" => Ok(NetworkDirection::Transmit),
        "receive" => Ok(NetworkDirection::Receive),
        "unknown" => Ok(NetworkDirection::Unknown),
        other => Err(format!("unsupported persisted network direction {other:?}")),
    }
}

fn encode_network_event_kind(kind: NetworkEventKind) -> &'static str {
    match kind {
        NetworkEventKind::Attempt => "attempt",
        NetworkEventKind::Established => "established",
        NetworkEventKind::Closed => "closed",
        NetworkEventKind::Reconnect => "reconnect",
        NetworkEventKind::Transmit => "transmit",
        NetworkEventKind::Receive => "receive",
        NetworkEventKind::Retransmit => "retransmit",
        NetworkEventKind::ConnectFailed => "connect_failed",
        NetworkEventKind::Reset => "reset",
        NetworkEventKind::Timeout => "timeout",
        NetworkEventKind::Other => "other",
    }
}

fn decode_network_event_kind(value: &str) -> Result<NetworkEventKind, String> {
    match value {
        "attempt" => Ok(NetworkEventKind::Attempt),
        "established" => Ok(NetworkEventKind::Established),
        "closed" => Ok(NetworkEventKind::Closed),
        "reconnect" => Ok(NetworkEventKind::Reconnect),
        "transmit" => Ok(NetworkEventKind::Transmit),
        "receive" => Ok(NetworkEventKind::Receive),
        "retransmit" => Ok(NetworkEventKind::Retransmit),
        "connect_failed" => Ok(NetworkEventKind::ConnectFailed),
        "reset" => Ok(NetworkEventKind::Reset),
        "timeout" => Ok(NetworkEventKind::Timeout),
        "other" => Ok(NetworkEventKind::Other),
        other => Err(format!(
            "unsupported persisted network event kind {other:?}"
        )),
    }
}

fn encode_network_timeout_kind(kind: tracelens_network::TimeoutKind) -> &'static str {
    match kind {
        tracelens_network::TimeoutKind::ConnectRequest => "connect_request",
        tracelens_network::TimeoutKind::Retransmission => "retransmission",
        tracelens_network::TimeoutKind::KeepAlive => "keep_alive",
        tracelens_network::TimeoutKind::Disconnect => "disconnect",
    }
}

fn decode_network_timeout_kind(value: &str) -> Result<tracelens_network::TimeoutKind, String> {
    match value {
        "connect_request" => Ok(tracelens_network::TimeoutKind::ConnectRequest),
        "retransmission" => Ok(tracelens_network::TimeoutKind::Retransmission),
        "keep_alive" => Ok(tracelens_network::TimeoutKind::KeepAlive),
        "disconnect" => Ok(tracelens_network::TimeoutKind::Disconnect),
        other => Err(format!(
            "unsupported persisted network timeout kind {other:?}"
        )),
    }
}

fn encode_connection_lifecycle(lifecycle: ConnectionLifecycle) -> &'static str {
    match lifecycle {
        ConnectionLifecycle::Attempting => "attempting",
        ConnectionLifecycle::Established => "established",
        ConnectionLifecycle::Closed => "closed",
        ConnectionLifecycle::Failed => "failed",
        ConnectionLifecycle::Reset => "reset",
        ConnectionLifecycle::TimedOut => "timed_out",
        ConnectionLifecycle::IdentityReusedWithoutClose => "identity_reused_without_close",
        ConnectionLifecycle::Unknown => "unknown",
    }
}

fn decode_connection_lifecycle(value: &str) -> Result<ConnectionLifecycle, String> {
    match value {
        "attempting" => Ok(ConnectionLifecycle::Attempting),
        "established" => Ok(ConnectionLifecycle::Established),
        "closed" => Ok(ConnectionLifecycle::Closed),
        "failed" => Ok(ConnectionLifecycle::Failed),
        "reset" => Ok(ConnectionLifecycle::Reset),
        "timed_out" => Ok(ConnectionLifecycle::TimedOut),
        "identity_reused_without_close" => Ok(ConnectionLifecycle::IdentityReusedWithoutClose),
        "unknown" => Ok(ConnectionLifecycle::Unknown),
        other => Err(format!(
            "unsupported persisted connection lifecycle {other:?}"
        )),
    }
}

fn decode_process_attribution(
    candidate_count: i64,
    process_instance_id: Option<String>,
) -> ProcessAttribution {
    match (candidate_count, process_instance_id) {
        (1, Some(process_instance_id)) => ProcessAttribution::Resolved {
            process_instance_id,
            method: tracelens_network::AttributionMethod::ProcessIdAndLifetime,
        },
        (count, _) if count > 1 => ProcessAttribution::Ambiguous {
            candidate_process_instance_ids: Vec::new(),
            reason: format!("{count} analyzed process lifetimes match PID and event time"),
        },
        _ => ProcessAttribution::unknown(
            "no unique analyzed process lifetime matches PID and event time",
        ),
    }
}

fn append_network_filters(
    sql: &mut String,
    values: &mut Vec<Value>,
    query: &NetworkEventQuery,
) -> Result<(), StorageError> {
    if let Some(session_id) = query.session_id {
        sql.push_str(" AND n.session_id = ?");
        values.push(Value::Integer(session_id));
    }
    if let Some(from) = query.from {
        sql.push_str(" AND n.timestamp_unix_ns >= ?");
        values.push(Value::Integer(system_time_to_unix_ns(from)?));
    }
    if let Some(through) = query.through {
        sql.push_str(" AND n.timestamp_unix_ns <= ?");
        values.push(Value::Integer(system_time_to_unix_ns(through)?));
    }
    if let Some(process_id) = query.process_id {
        sql.push_str(" AND n.process_id = ?");
        values.push(Value::Integer(i64::from(process_id)));
    }
    if let Some(provider_guid) = query.provider_guid {
        sql.push_str(" AND n.provider_guid = ?");
        values.push(Value::Text(format_provider_guid(provider_guid)));
    }
    if let Some(event_kind) = query.event_kind {
        sql.push_str(" AND n.event_kind = ?");
        values.push(Value::Text(
            encode_network_event_kind(event_kind).to_owned(),
        ));
    }
    Ok(())
}

/// Rebuild a tracker whose event-to-connection mapping reproduces the
/// persisted connection generations for the selected events. Grouping by
/// persisted generation avoids renumbering a key from generation 1 when the
/// analysis window or process filter omits earlier generations.
fn network_connection_tracker_from_persisted(
    session_id: i64,
    events: &[StoredNetworkEvent],
) -> tracelens_network::ConnectionTracker {
    let mut tracker = tracelens_network::ConnectionTracker::new(session_id.to_string());
    let mut generations = std::collections::BTreeMap::<(u128, u64, u64), Vec<usize>>::new();
    for (index, stored) in events.iter().enumerate() {
        if let Some(id) = &stored.connection_id {
            generations
                .entry((id.provider_guid, id.source_key, id.generation))
                .or_default()
                .push(index);
        }
    }
    let mut next_generation = std::collections::BTreeMap::<(u128, u64), u64>::new();
    for ((provider_guid, source_key, generation), indices) in generations {
        let next = next_generation
            .entry((provider_guid, source_key))
            .or_insert(1);
        while *next < generation {
            let mut synthetic = NetworkEvent::new(
                tracelens_network::NetworkProvider {
                    guid: provider_guid,
                    name: "persisted generation boundary".to_owned(),
                },
                UNIX_EPOCH,
                NetworkEventKind::Attempt,
            );
            synthetic.connection_source_key = Some(source_key);
            tracker.observe(&synthetic);
            *next = next.saturating_add(1);
        }
        for (position, index) in indices.into_iter().enumerate() {
            let stored = &events[index];
            let persisted_id = stored
                .connection_id
                .as_ref()
                .expect("grouped events carry a persisted connection ID");
            let mut synthetic = NetworkEvent::new(
                tracelens_network::NetworkProvider {
                    guid: provider_guid,
                    name: stored.event.provider.name.clone(),
                },
                stored.event.timestamp,
                if position == 0 {
                    NetworkEventKind::Attempt
                } else {
                    NetworkEventKind::Transmit
                },
            );
            synthetic.connection_source_key = Some(source_key);
            synthetic.source_event_id = stored.event.source_event_id;
            tracker.observe(&synthetic);
            if let Some(source_event_id) = stored.event.source_event_id {
                debug_assert_eq!(
                    tracker.connection_id_for_event(source_event_id),
                    Some(persisted_id),
                    "tracker must reproduce the persisted connection generation"
                );
            }
        }
        *next = generation.saturating_add(1);
    }
    tracker
}

fn persist_network_connection(
    transaction: &rusqlite::Transaction<'_>,
    session_id: i64,
    event: &NetworkEvent,
) -> Result<Option<i64>, StorageError> {
    let Some(source_key) = event.connection_source_key else {
        return Ok(None);
    };
    let provider_guid = format_provider_guid(event.provider.guid);
    let latest: Option<(i64, i64, String)> = transaction
        .query_row(
            "SELECT network_connection_row_id, generation, lifecycle
             FROM network_connections
             WHERE session_id = ?1 AND provider_guid = ?2 AND connection_source_key = ?3
             ORDER BY generation DESC LIMIT 1",
            params![session_id, provider_guid, source_key.to_string()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()
        .map_err(|error| StorageError::sqlite("read provider connection generation", error))?;
    let latest_is_active = latest.as_ref().is_some_and(|(_, _, lifecycle)| {
        !matches!(
            lifecycle.as_str(),
            "closed" | "failed" | "reset" | "timed_out" | "identity_reused_without_close"
        )
    });
    let starts_lifetime = matches!(
        event.kind,
        NetworkEventKind::Attempt | NetworkEventKind::Reconnect
    ) || (event.kind == NetworkEventKind::Established && !latest_is_active);
    let timestamp = system_time_to_unix_ns(event.timestamp)?;
    let connection_row_id = if starts_lifetime || !latest_is_active {
        if starts_lifetime
            && latest_is_active
            && let Some((previous_id, _, _)) = latest.as_ref()
        {
            transaction
                .execute(
                    "UPDATE network_connections SET lifecycle = 'identity_reused_without_close',
                         ended_at_unix_ns = ?1, last_observed_at_unix_ns = MAX(last_observed_at_unix_ns, ?1)
                     WHERE network_connection_row_id = ?2",
                    params![timestamp, previous_id],
                )
                .map_err(|error| StorageError::sqlite("close reused connection identity", error))?;
        }
        let generation = latest.as_ref().map_or(Ok(1_i64), |(_, generation, _)| {
            generation.checked_add(1).ok_or_else(|| {
                StorageError::InvalidInput("network connection generation overflow".to_owned())
            })
        })?;
        let (protocol, local_address, local_port, remote_address, remote_port) = event
            .tuple
            .as_ref()
            .map_or((None, None, None, None, None), |tuple| {
                (
                    Some(encode_network_protocol(tuple.protocol)),
                    Some(tuple.local.address.to_string()),
                    Some(i64::from(tuple.local.port)),
                    Some(tuple.remote.address.to_string()),
                    Some(i64::from(tuple.remote.port)),
                )
            });
        transaction
            .execute(
                "INSERT INTO network_connections(
                    session_id, provider_guid, connection_source_key, generation,
                    first_observed_at_unix_ns, last_observed_at_unix_ns, lifecycle,
                    protocol, local_address, local_port, remote_address, remote_port,
                    process_id, process_start_key, process_attributed_at_unix_ns
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?5, 'unknown', ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                params![
                    session_id,
                    provider_guid,
                    source_key.to_string(),
                    generation,
                    timestamp,
                    protocol,
                    local_address,
                    local_port,
                    remote_address,
                    remote_port,
                    event.process_id.map(i64::from),
                    event.process_start_key.map(|value| value.to_string()),
                    event.process_id.map(|_| timestamp),
                ],
            )
            .map_err(|error| StorageError::sqlite("create network connection generation", error))?;
        transaction.last_insert_rowid()
    } else {
        latest
            .as_ref()
            .map(|(row_id, _, _)| *row_id)
            .ok_or_else(|| {
                StorageError::CorruptData("active connection row was not found".to_owned())
            })?
    };

    let current: (i64, i64, i64, i64, i64, Option<i64>) = transaction
        .query_row(
            "SELECT transmitted_bytes, received_bytes, retransmitted_bytes,
                    retransmission_count, observation_count, provider_reported_retransmission_count
             FROM network_connections WHERE network_connection_row_id = ?1",
            [connection_row_id],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                ))
            },
        )
        .map_err(|error| StorageError::sqlite("read network connection counters", error))?;
    let (
        mut transmitted,
        mut received,
        mut retransmitted,
        mut retransmit_count,
        observations,
        reported,
    ) = current;
    match event.kind {
        NetworkEventKind::Transmit => {
            transmitted = transmitted.saturating_add(u64_to_sql(event.bytes.unwrap_or_default())?)
        }
        NetworkEventKind::Receive => {
            received = received.saturating_add(u64_to_sql(event.bytes.unwrap_or_default())?)
        }
        NetworkEventKind::Retransmit => {
            retransmitted =
                retransmitted.saturating_add(u64_to_sql(event.bytes.unwrap_or_default())?);
            retransmit_count = retransmit_count.saturating_add(1);
        }
        _ => {}
    }
    let lifecycle = match event.kind {
        NetworkEventKind::Attempt => ConnectionLifecycle::Attempting,
        NetworkEventKind::Established
        | NetworkEventKind::Reconnect
        | NetworkEventKind::Transmit
        | NetworkEventKind::Receive
        | NetworkEventKind::Retransmit => ConnectionLifecycle::Established,
        NetworkEventKind::Closed => ConnectionLifecycle::Closed,
        NetworkEventKind::ConnectFailed => ConnectionLifecycle::Failed,
        NetworkEventKind::Reset => ConnectionLifecycle::Reset,
        NetworkEventKind::Timeout => ConnectionLifecycle::TimedOut,
        NetworkEventKind::Other => ConnectionLifecycle::Unknown,
    };
    let ended_at = matches!(
        event.kind,
        NetworkEventKind::Closed
            | NetworkEventKind::ConnectFailed
            | NetworkEventKind::Reset
            | NetworkEventKind::Timeout
    )
    .then_some(timestamp);
    let (protocol, local_address, local_port, remote_address, remote_port) = event
        .tuple
        .as_ref()
        .map_or((None, None, None, None, None), |tuple| {
            (
                Some(encode_network_protocol(tuple.protocol)),
                Some(tuple.local.address.to_string()),
                Some(i64::from(tuple.local.port)),
                Some(tuple.remote.address.to_string()),
                Some(i64::from(tuple.remote.port)),
            )
        });
    transaction
        .execute(
            "UPDATE network_connections SET
                last_observed_at_unix_ns = MAX(last_observed_at_unix_ns, ?1),
                ended_at_unix_ns = COALESCE(?2, ended_at_unix_ns), lifecycle = ?3,
                protocol = COALESCE(?4, protocol), local_address = COALESCE(?5, local_address),
                local_port = COALESCE(?6, local_port), remote_address = COALESCE(?7, remote_address),
                remote_port = COALESCE(?8, remote_port), process_id = COALESCE(process_id, ?9),
                process_start_key = COALESCE(process_start_key, ?10),
                process_attributed_at_unix_ns = COALESCE(process_attributed_at_unix_ns, CASE WHEN ?9 IS NOT NULL THEN ?1 END),
                transmitted_bytes = ?11, received_bytes = ?12, retransmitted_bytes = ?13,
                retransmission_count = ?14,
                provider_reported_retransmission_count = COALESCE(?15, provider_reported_retransmission_count),
                observation_count = ?16, timeout_kind = COALESCE(?17, timeout_kind)
             WHERE network_connection_row_id = ?18",
            params![
                timestamp,
                ended_at,
                encode_connection_lifecycle(lifecycle),
                protocol,
                local_address,
                local_port,
                remote_address,
                remote_port,
                event.process_id.map(i64::from),
                event.process_start_key.map(|value| value.to_string()),
                transmitted.saturating_add(0),
                received.saturating_add(0),
                retransmitted.saturating_add(0),
                retransmit_count.saturating_add(0),
                event.reported_retransmission_count.map(u64_to_sql).transpose()?.or(reported),
                observations.saturating_add(1),
                event.timeout_kind.map(encode_network_timeout_kind),
                connection_row_id,
            ],
        )
        .map_err(|error| StorageError::sqlite("update network connection lifecycle", error))?;
    Ok(Some(connection_row_id))
}

fn stored_network_event_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredNetworkEvent> {
    let network_event_id: i64 = row.get(0)?;
    let session_id: i64 = row.get(1)?;
    let timestamp: i64 = row.get(2)?;
    let provider_text: String = row.get(3)?;
    let provider_guid = u128::from_str_radix(&provider_text, 16).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(3, rusqlite::types::Type::Text, error.into())
    })?;
    let kind: String = row.get(7)?;
    let protocol: Option<i64> = row.get(8)?;
    let local_address: Option<String> = row.get(9)?;
    let local_port: Option<i64> = row.get(10)?;
    let remote_address: Option<String> = row.get(11)?;
    let remote_port: Option<i64> = row.get(12)?;
    let tuple = match (
        local_address,
        local_port,
        remote_address,
        remote_port,
        protocol,
    ) {
        (
            Some(local_address),
            Some(local_port),
            Some(remote_address),
            Some(remote_port),
            Some(protocol),
        ) => {
            let local_address = local_address.parse::<std::net::IpAddr>().map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(
                    9,
                    rusqlite::types::Type::Text,
                    error.into(),
                )
            })?;
            let remote_address = remote_address
                .parse::<std::net::IpAddr>()
                .map_err(|error| {
                    rusqlite::Error::FromSqlConversionFailure(
                        11,
                        rusqlite::types::Type::Text,
                        error.into(),
                    )
                })?;
            let local_port = u16::try_from(local_port).map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(
                    10,
                    rusqlite::types::Type::Integer,
                    Box::new(error),
                )
            })?;
            let remote_port = u16::try_from(remote_port).map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(
                    12,
                    rusqlite::types::Type::Integer,
                    Box::new(error),
                )
            })?;
            let protocol = decode_network_protocol(protocol).map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(
                    8,
                    rusqlite::types::Type::Integer,
                    error.into(),
                )
            })?;
            Some(NetworkTuple {
                local: NetworkEndpoint {
                    address: local_address,
                    port: local_port,
                },
                remote: NetworkEndpoint {
                    address: remote_address,
                    port: remote_port,
                },
                protocol,
            })
        }
        _ => None,
    };
    let event_kind = decode_network_event_kind(&kind).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(7, rusqlite::types::Type::Text, error.into())
    })?;
    let direction_text: String = row.get(19)?;
    let direction = decode_network_direction(&direction_text).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(19, rusqlite::types::Type::Text, error.into())
    })?;
    let process_id: Option<i64> = row.get(13)?;
    let process_start_key: Option<String> = row.get(14)?;
    let connection_source_key: Option<String> = row.get(15)?;
    let status: Option<i64> = row.get(16)?;
    let bytes: Option<i64> = row.get(17)?;
    let match_count: i64 = row.get(23)?;
    let instance_id: Option<String> = row.get(24)?;
    let mut event = NetworkEvent::new(
        tracelens_network::NetworkProvider {
            guid: provider_guid,
            name: row.get(4)?,
        },
        unix_ns_to_system_time(timestamp).map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(
                2,
                rusqlite::types::Type::Integer,
                Box::new(error),
            )
        })?,
        event_kind,
    );
    event.source_event_id = u64::try_from(network_event_id).ok();
    event.provider_event_id = u16::try_from(row.get::<_, i64>(5)?).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(
            5,
            rusqlite::types::Type::Integer,
            Box::new(error),
        )
    })?;
    event.provider_event_version = u8::try_from(row.get::<_, i64>(6)?).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(
            6,
            rusqlite::types::Type::Integer,
            Box::new(error),
        )
    })?;
    event.protocol = protocol
        .map(|value| {
            decode_network_protocol(value).map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(
                    8,
                    rusqlite::types::Type::Integer,
                    error.into(),
                )
            })
        })
        .transpose()?;
    event.tuple = tuple;
    event.process_id = process_id
        .map(|pid| {
            u32::try_from(pid).map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(
                    13,
                    rusqlite::types::Type::Integer,
                    Box::new(error),
                )
            })
        })
        .transpose()?;
    event.process_start_key = process_start_key
        .map(|value| {
            value.parse::<u64>().map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(
                    14,
                    rusqlite::types::Type::Text,
                    error.into(),
                )
            })
        })
        .transpose()?;
    event.connection_source_key = connection_source_key
        .map(|value| {
            value.parse::<u64>().map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(
                    15,
                    rusqlite::types::Type::Text,
                    error.into(),
                )
            })
        })
        .transpose()?;
    event.status = status
        .map(|value| {
            u32::try_from(value).map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(
                    16,
                    rusqlite::types::Type::Integer,
                    Box::new(error),
                )
            })
        })
        .transpose()?;
    event.connection_state = row
        .get::<_, Option<i64>>(26)?
        .map(|value| {
            u32::try_from(value).map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(
                    26,
                    rusqlite::types::Type::Integer,
                    Box::new(error),
                )
            })
        })
        .transpose()?;
    event.bytes = bytes
        .map(|value| {
            u64::try_from(value).map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(
                    17,
                    rusqlite::types::Type::Integer,
                    Box::new(error),
                )
            })
        })
        .transpose()?;
    event.reported_retransmission_count = row
        .get::<_, Option<i64>>(18)?
        .map(|value| {
            u64::try_from(value).map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(
                    18,
                    rusqlite::types::Type::Integer,
                    Box::new(error),
                )
            })
        })
        .transpose()?;
    event.timeout_kind = row
        .get::<_, Option<String>>(25)?
        .map(|value| {
            decode_network_timeout_kind(&value).map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(
                    25,
                    rusqlite::types::Type::Text,
                    error.into(),
                )
            })
        })
        .transpose()?;
    event.direction = direction;
    event.process_attribution = decode_process_attribution(match_count, instance_id.clone());
    let connection_id = match (
        row.get::<_, Option<String>>(20)?,
        row.get::<_, Option<String>>(21)?,
        row.get::<_, Option<i64>>(22)?,
    ) {
        (Some(guid), Some(source_key), Some(generation)) => Some(ConnectionInstanceId {
            trace_session_id: session_id.to_string(),
            provider_guid: u128::from_str_radix(&guid, 16).map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(
                    20,
                    rusqlite::types::Type::Text,
                    error.into(),
                )
            })?,
            source_key: source_key.parse::<u64>().map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(
                    21,
                    rusqlite::types::Type::Text,
                    error.into(),
                )
            })?,
            generation: u64::try_from(generation).map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(
                    22,
                    rusqlite::types::Type::Integer,
                    Box::new(error),
                )
            })?,
        }),
        _ => None,
    };
    Ok(StoredNetworkEvent {
        network_event_id,
        session_id,
        event,
        connection_id,
        process_attribution: decode_process_attribution(match_count, instance_id),
    })
}

fn stored_network_connection_from_row(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<StoredNetworkConnection> {
    let session_id: i64 = row.get(1)?;
    let provider_guid: String = row.get(2)?;
    let source_key: String = row.get(3)?;
    let generation: i64 = row.get(4)?;
    let first: i64 = row.get(5)?;
    let last: i64 = row.get(6)?;
    let ended: Option<i64> = row.get(7)?;
    let lifecycle: String = row.get(8)?;
    let protocol: Option<i64> = row.get(9)?;
    let local_address: Option<String> = row.get(10)?;
    let local_port: Option<i64> = row.get(11)?;
    let remote_address: Option<String> = row.get(12)?;
    let remote_port: Option<i64> = row.get(13)?;
    let process_id: Option<i64> = row.get(14)?;
    let process_start_key: Option<String> = row.get(15)?;
    let matching_count: i64 = row.get(22)?;
    let instance_id: Option<String> = row.get(23)?;
    let timeout_kind: Option<String> = row.get(24)?;
    let tuple = match (
        local_address,
        local_port,
        remote_address,
        remote_port,
        protocol,
    ) {
        (Some(local), Some(local_port), Some(remote), Some(remote_port), Some(protocol)) => {
            Some(NetworkTuple {
                local: NetworkEndpoint {
                    address: local.parse().map_err(|error: std::net::AddrParseError| {
                        rusqlite::Error::FromSqlConversionFailure(
                            10,
                            rusqlite::types::Type::Text,
                            error.into(),
                        )
                    })?,
                    port: u16::try_from(local_port).map_err(|error| {
                        rusqlite::Error::FromSqlConversionFailure(
                            11,
                            rusqlite::types::Type::Integer,
                            Box::new(error),
                        )
                    })?,
                },
                remote: NetworkEndpoint {
                    address: remote.parse().map_err(|error: std::net::AddrParseError| {
                        rusqlite::Error::FromSqlConversionFailure(
                            12,
                            rusqlite::types::Type::Text,
                            error.into(),
                        )
                    })?,
                    port: u16::try_from(remote_port).map_err(|error| {
                        rusqlite::Error::FromSqlConversionFailure(
                            13,
                            rusqlite::types::Type::Integer,
                            Box::new(error),
                        )
                    })?,
                },
                protocol: decode_network_protocol(protocol).map_err(|error| {
                    rusqlite::Error::FromSqlConversionFailure(
                        9,
                        rusqlite::types::Type::Integer,
                        error.into(),
                    )
                })?,
            })
        }
        _ => None,
    };
    Ok(StoredNetworkConnection {
        network_connection_row_id: row.get(0)?,
        session_id,
        id: ConnectionInstanceId {
            trace_session_id: session_id.to_string(),
            provider_guid: u128::from_str_radix(&provider_guid, 16).map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(
                    2,
                    rusqlite::types::Type::Text,
                    error.into(),
                )
            })?,
            source_key: source_key
                .parse()
                .map_err(|error: std::num::ParseIntError| {
                    rusqlite::Error::FromSqlConversionFailure(
                        3,
                        rusqlite::types::Type::Text,
                        error.into(),
                    )
                })?,
            generation: u64::try_from(generation).map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(
                    4,
                    rusqlite::types::Type::Integer,
                    Box::new(error),
                )
            })?,
        },
        first_observed_at: unix_ns_to_system_time(first).map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(
                5,
                rusqlite::types::Type::Integer,
                Box::new(error),
            )
        })?,
        last_observed_at: unix_ns_to_system_time(last).map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(
                6,
                rusqlite::types::Type::Integer,
                Box::new(error),
            )
        })?,
        ended_at: ended
            .map(unix_ns_to_system_time)
            .transpose()
            .map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(
                    7,
                    rusqlite::types::Type::Integer,
                    Box::new(error),
                )
            })?,
        lifecycle: decode_connection_lifecycle(&lifecycle).map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(8, rusqlite::types::Type::Text, error.into())
        })?,
        timeout_kind: timeout_kind
            .map(|value| {
                decode_network_timeout_kind(&value).map_err(|error| {
                    rusqlite::Error::FromSqlConversionFailure(
                        24,
                        rusqlite::types::Type::Text,
                        error.into(),
                    )
                })
            })
            .transpose()?,
        tuple,
        process_id: process_id
            .map(|value| {
                u32::try_from(value).map_err(|error| {
                    rusqlite::Error::FromSqlConversionFailure(
                        14,
                        rusqlite::types::Type::Integer,
                        Box::new(error),
                    )
                })
            })
            .transpose()?,
        process_start_key: process_start_key
            .map(|value| {
                value.parse::<u64>().map_err(|error| {
                    rusqlite::Error::FromSqlConversionFailure(
                        15,
                        rusqlite::types::Type::Text,
                        error.into(),
                    )
                })
            })
            .transpose()?,
        process_attribution: decode_process_attribution(matching_count, instance_id),
        transmitted_bytes: to_u64(16, row.get(16)?)?,
        received_bytes: to_u64(17, row.get(17)?)?,
        retransmitted_bytes: to_u64(18, row.get(18)?)?,
        retransmission_count: to_u64(19, row.get(19)?)?,
        provider_reported_retransmission_count: row
            .get::<_, Option<i64>>(20)?
            .map(|value| {
                u64::try_from(value).map_err(|error| {
                    rusqlite::Error::FromSqlConversionFailure(
                        20,
                        rusqlite::types::Type::Integer,
                        Box::new(error),
                    )
                })
            })
            .transpose()?,
        observation_count: to_u64(21, row.get(21)?)?,
    })
}

fn to_u64(index: usize, value: i64) -> rusqlite::Result<u64> {
    u64::try_from(value).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(
            index,
            rusqlite::types::Type::Integer,
            Box::new(error),
        )
    })
}

fn rule_validation_error(error: RuleError) -> StorageError {
    StorageError::InvalidInput(error.to_string())
}

fn rule_definition_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RuleDefinition> {
    let stored_id: String = row.get(0)?;
    let stored_version: i64 = row.get(1)?;
    let stored_schema_version: i64 = row.get(2)?;
    let enabled: i64 = row.get(3)?;
    let json: String = row.get(4)?;
    if json.len() > MAX_RULE_JSON_BYTES {
        return Err(rusqlite::Error::FromSqlConversionFailure(
            4,
            rusqlite::types::Type::Text,
            format!("rule JSON exceeds {MAX_RULE_JSON_BYTES} bytes").into(),
        ));
    }
    let mut rule: RuleDefinition = serde_json::from_str(&json).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(4, rusqlite::types::Type::Text, Box::new(error))
    })?;
    let version = u32::try_from(stored_version).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(
            1,
            rusqlite::types::Type::Integer,
            Box::new(error),
        )
    })?;
    let schema_version = u32::try_from(stored_schema_version).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(
            2,
            rusqlite::types::Type::Integer,
            Box::new(error),
        )
    })?;
    if rule.rule_id != stored_id
        || rule.version != version
        || rule.schema_version != schema_version
        || !matches!(enabled, 0 | 1)
    {
        return Err(rusqlite::Error::FromSqlConversionFailure(
            4,
            rusqlite::types::Type::Text,
            "rule JSON identity or metadata does not match indexed columns".into(),
        ));
    }
    rule.enabled = enabled == 1;
    validate_rule(&rule).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(4, rusqlite::types::Type::Text, Box::new(error))
    })?;
    Ok(rule)
}

fn serialize_diagnostic_run_report(
    report: &DiagnosticRunReport,
    task_id: i64,
    scenario_id: &str,
) -> Result<String, StorageError> {
    if report.schema_version != DIAGNOSTIC_RUN_REPORT_SCHEMA_VERSION
        || report.task_id != task_id
        || report.scenario_id != scenario_id
        || report.interval.end < report.interval.start
        || report
            .executions
            .iter()
            .any(|execution| execution.rule_id.trim().is_empty() || execution.rule_version == 0)
    {
        return Err(StorageError::InvalidInput(
            "diagnostic run report schema, task identity, scenario identity, or interval is invalid"
                .to_owned(),
        ));
    }
    let json = serde_json::to_string(report).map_err(|error| {
        StorageError::InvalidInput(format!("serialize diagnostic run report: {error}"))
    })?;
    if json.len() > MAX_REPORT_JSON_BYTES {
        return Err(StorageError::InvalidInput(format!(
            "diagnostic report JSON exceeds {MAX_REPORT_JSON_BYTES} bytes"
        )));
    }
    let _: DiagnosticRunReport = serde_json::from_str(&json).map_err(|error| {
        StorageError::InvalidInput(format!(
            "validate serialized diagnostic run report: {error}"
        ))
    })?;
    Ok(json)
}

fn diagnostic_task_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredDiagnosticTask> {
    let task_id: i64 = row.get(0)?;
    let scenario_id: String = row.get(1)?;
    let state: String = row.get(2)?;
    let created_at: i64 = row.get(3)?;
    let updated_at: i64 = row.get(4)?;
    let timeout_at: i64 = row.get(5)?;
    let report_json: Option<String> = row.get(9)?;
    let report = report_json
        .map(|json| {
            if json.len() > MAX_REPORT_JSON_BYTES {
                return Err(rusqlite::Error::FromSqlConversionFailure(
                    9,
                    rusqlite::types::Type::Text,
                    format!("diagnostic report exceeds {MAX_REPORT_JSON_BYTES} bytes").into(),
                ));
            }
            let report: DiagnosticRunReport = serde_json::from_str(&json).map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(
                    9,
                    rusqlite::types::Type::Text,
                    Box::new(error),
                )
            })?;
            if report.schema_version != DIAGNOSTIC_RUN_REPORT_SCHEMA_VERSION
                || report.task_id != task_id
                || report.scenario_id != scenario_id
                || report.interval.end < report.interval.start
                || report.executions.len() > MAX_RULES_PER_RUN
                || report.executions.iter().any(|execution| {
                    execution.rule_id.trim().is_empty() || execution.rule_version == 0
                })
            {
                return Err(rusqlite::Error::FromSqlConversionFailure(
                    9,
                    rusqlite::types::Type::Text,
                    "diagnostic run report schema, identity, or interval is invalid".into(),
                ));
            }
            Ok(report)
        })
        .transpose()?;
    let convert_time = |index, timestamp| {
        unix_ns_to_system_time(timestamp).map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(
                index,
                rusqlite::types::Type::Integer,
                Box::new(error),
            )
        })
    };
    Ok(StoredDiagnosticTask {
        task_id,
        scenario_id,
        state: DiagnosticTaskState::parse(&state).map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(
                2,
                rusqlite::types::Type::Text,
                Box::new(error),
            )
        })?,
        created_at: convert_time(3, created_at)?,
        updated_at: convert_time(4, updated_at)?,
        timeout_at: convert_time(5, timeout_at)?,
        session_id: row.get(6)?,
        monitor_run_id: row.get(7)?,
        error_message: row.get(8)?,
        report,
    })
}

fn migrate(connection: &Connection) -> Result<(), StorageError> {
    let mut version: i64 = connection
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .map_err(|error| StorageError::sqlite("read SQLite schema version", error))?;
    if version > SCHEMA_VERSION {
        return Err(StorageError::Configuration(format!(
            "database schema version {version} is newer than this application supports ({SCHEMA_VERSION})"
        )));
    }
    if version < 1 {
        let migration =
            format!("BEGIN IMMEDIATE;\n{MIGRATION_0001}\nPRAGMA user_version = 1;\nCOMMIT;");
        if let Err(error) = connection.execute_batch(&migration) {
            let _ = connection.execute_batch("ROLLBACK;");
            return Err(StorageError::sqlite(
                "apply initial schema migration",
                error,
            ));
        }
        version = 1;
    }
    if version < 2 {
        let migration =
            format!("BEGIN IMMEDIATE;\n{MIGRATION_0002}\nPRAGMA user_version = 2;\nCOMMIT;");
        if let Err(error) = connection.execute_batch(&migration) {
            let _ = connection.execute_batch("ROLLBACK;");
            return Err(StorageError::sqlite(
                "apply metrics schema migration",
                error,
            ));
        }
        version = 2;
    }
    if version < 3 {
        let migration =
            format!("BEGIN IMMEDIATE;\n{MIGRATION_0003}\nPRAGMA user_version = 3;\nCOMMIT;");
        if let Err(error) = connection.execute_batch(&migration) {
            let _ = connection.execute_batch("ROLLBACK;");
            return Err(StorageError::sqlite(
                "apply analysis schema migration",
                error,
            ));
        }
        version = 3;
    }
    if version < 4 {
        let migration =
            format!("BEGIN IMMEDIATE;\n{MIGRATION_0004}\nPRAGMA user_version = 4;\nCOMMIT;");
        if let Err(error) = connection.execute_batch(&migration) {
            let _ = connection.execute_batch("ROLLBACK;");
            return Err(StorageError::sqlite(
                "apply file activity schema migration",
                error,
            ));
        }
        version = 4;
    }
    if version < 5 {
        let migration =
            format!("BEGIN IMMEDIATE;\n{MIGRATION_0005}\nPRAGMA user_version = 5;\nCOMMIT;");
        if let Err(error) = connection.execute_batch(&migration) {
            let _ = connection.execute_batch("ROLLBACK;");
            return Err(StorageError::sqlite(
                "apply network analysis schema migration",
                error,
            ));
        }
        version = 5;
    }
    if version < 6 {
        let migration =
            format!("BEGIN IMMEDIATE;\n{MIGRATION_0006}\nPRAGMA user_version = 6;\nCOMMIT;");
        if let Err(error) = connection.execute_batch(&migration) {
            let _ = connection.execute_batch("ROLLBACK;");
            return Err(StorageError::sqlite(
                "apply diagnostics schema migration",
                error,
            ));
        }
        version = 6;
    }
    if version < 7 {
        let migration =
            format!("BEGIN IMMEDIATE;\n{MIGRATION_0007}\nPRAGMA user_version = 7;\nCOMMIT;");
        if let Err(error) = connection.execute_batch(&migration) {
            let _ = connection.execute_batch("ROLLBACK;");
            return Err(StorageError::sqlite(
                "apply CPU profiler schema migration",
                error,
            ));
        }
        version = 7;
    }
    if version < 8 {
        let migration =
            format!("BEGIN IMMEDIATE;\n{MIGRATION_0008}\nPRAGMA user_version = 8;\nCOMMIT;");
        if let Err(error) = connection.execute_batch(&migration) {
            let _ = connection.execute_batch("ROLLBACK;");
            return Err(StorageError::sqlite(
                "apply diagnostic knowledge base schema migration",
                error,
            ));
        }
    }
    Ok(())
}

fn recover_interrupted_sessions(connection: &Connection) -> Result<(), StorageError> {
    connection
        .execute(
            "UPDATE sessions SET state = 'interrupted',\n                ended_at_unix_ns = COALESCE(ended_at_unix_ns, ?1),\n                last_error = COALESCE(last_error, 'application stopped before session completion')\n             WHERE state = 'recording'",
            [system_time_to_unix_ns(SystemTime::now())?],
        )
        .map_err(|error| StorageError::sqlite("recover interrupted sessions", error))?;
    connection
        .execute(
            "UPDATE monitor_runs SET state = 'interrupted',
                ended_at_unix_ns = COALESCE(ended_at_unix_ns, ?1),
                last_error = COALESCE(last_error, 'application stopped before monitor completion')
             WHERE state = 'recording'",
            [system_time_to_unix_ns(SystemTime::now())?],
        )
        .map_err(|error| StorageError::sqlite("recover interrupted metric runs", error))?;
    connection
        .execute(
            "UPDATE profiler_runs SET state = 'interrupted',
                ended_at_unix_ns = COALESCE(ended_at_unix_ns, ?1),
                last_error = COALESCE(last_error, 'application stopped before profiler completion')
             WHERE state = 'recording'",
            [system_time_to_unix_ns(SystemTime::now())?],
        )
        .map_err(|error| StorageError::sqlite("recover interrupted profiler runs", error))?;
    connection
        .execute(
            "UPDATE diagnostic_tasks SET state = 'interrupted',
                updated_at_unix_ns = MAX(created_at_unix_ns, ?1),
                error_message = COALESCE(error_message, 'application stopped before diagnostic task completion')
             WHERE state IN ('pending', 'checking_sources', 'awaiting_consent', 'collecting', 'analyzing')",
            [system_time_to_unix_ns(SystemTime::now())?],
        )
        .map_err(|error| StorageError::sqlite("recover interrupted diagnostic tasks", error))?;
    Ok(())
}

fn monitor_run_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredMonitorRun> {
    let state: String = row.get(2)?;
    let started_at: i64 = row.get(3)?;
    let ended_at: Option<i64> = row.get(4)?;
    Ok(StoredMonitorRun {
        run_id: row.get(0)?,
        name: row.get(1)?,
        state: MonitorRunState::parse(&state).map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(
                2,
                rusqlite::types::Type::Text,
                Box::new(error),
            )
        })?,
        started_at: unix_ns_to_system_time(started_at).map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(
                3,
                rusqlite::types::Type::Integer,
                Box::new(error),
            )
        })?,
        ended_at: ended_at
            .map(unix_ns_to_system_time)
            .transpose()
            .map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(
                    4,
                    rusqlite::types::Type::Integer,
                    Box::new(error),
                )
            })?,
        sample_count: sql_to_u64(row, 5)?,
        dropped_samples: sql_to_u64(row, 6)?,
        last_error: row.get(7)?,
    })
}

fn profiler_run_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredProfilerRun> {
    let state_text: String = row.get(2)?;
    let state = ProfilerRunState::parse(&state_text).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(2, rusqlite::types::Type::Text, Box::new(error))
    })?;
    let started_at_ns: i64 = row.get(4)?;
    let ended_at_ns: Option<i64> = row.get(5)?;
    let started_at = unix_ns_to_system_time(started_at_ns).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(
            4,
            rusqlite::types::Type::Integer,
            Box::new(error),
        )
    })?;
    let ended_at = ended_at_ns
        .map(unix_ns_to_system_time)
        .transpose()
        .map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(
                5,
                rusqlite::types::Type::Integer,
                Box::new(error),
            )
        })?;
    Ok(StoredProfilerRun {
        run_id: row.get(0)?,
        name: row.get(1)?,
        state,
        depth: row.get(3)?,
        started_at,
        ended_at,
        config_json: row.get(6)?,
        stats_json: row.get(7)?,
        sample_count: sql_to_u64(row, 8)?,
        dropped_samples: sql_to_u64(row, 9)?,
        last_error: row.get(10)?,
    })
}

fn stored_metric_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredMetricSample> {
    let timestamp: i64 = row.get(2)?;
    let metric_name: String = row.get(3)?;
    let metric_type = MetricType::parse(&metric_name).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            3,
            rusqlite::types::Type::Text,
            format!("unsupported persisted metric type {metric_name:?}").into(),
        )
    })?;
    let process_id: Option<u32> = row.get(8)?;
    let process_creation_time_100ns: Option<u64> = row
        .get::<_, Option<i64>>(9)?
        .map(u64::try_from)
        .transpose()
        .map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(
                9,
                rusqlite::types::Type::Integer,
                Box::new(error),
            )
        })?;
    let process_instance_id = match (process_id, process_creation_time_100ns) {
        (Some(process_id), Some(creation_time_100ns)) => Some(ProcessInstanceId {
            process_id,
            creation_time_100ns,
        }),
        (None, None) => None,
        _ => {
            return Err(rusqlite::Error::FromSqlConversionFailure(
                8,
                rusqlite::types::Type::Integer,
                "process identity columns are incomplete".into(),
            ));
        }
    };
    let status_name: String = row.get(10)?;
    let status = CollectionStatus::parse(&status_name).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            10,
            rusqlite::types::Type::Text,
            format!("unsupported metric collection status {status_name:?}").into(),
        )
    })?;
    let sample = MetricSample {
        timestamp: unix_ns_to_system_time(timestamp).map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(
                2,
                rusqlite::types::Type::Integer,
                Box::new(error),
            )
        })?,
        metric_type,
        metric_value: row.get(4)?,
        unit: row.get(5)?,
        source: row.get(6)?,
        scope: row.get(7)?,
        process_instance_id,
        collection_status: status,
        error_message: row.get(11)?,
    };
    sample.validate().map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(4, rusqlite::types::Type::Real, Box::new(error))
    })?;
    Ok(StoredMetricSample {
        metric_id: row.get(0)?,
        run_id: row.get(1)?,
        sample,
    })
}

fn session_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredSession> {
    let state: String = row.get(2)?;
    let started_at: i64 = row.get(3)?;
    let ended_at: Option<i64> = row.get(4)?;
    let etl_path: Option<String> = row.get(5)?;
    Ok(StoredSession {
        session_id: row.get(0)?,
        name: row.get(1)?,
        state: SessionState::parse(&state).map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(
                2,
                rusqlite::types::Type::Text,
                Box::new(error),
            )
        })?,
        started_at: unix_ns_to_system_time(started_at).map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(
                3,
                rusqlite::types::Type::Integer,
                Box::new(error),
            )
        })?,
        ended_at: ended_at
            .map(unix_ns_to_system_time)
            .transpose()
            .map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(
                    4,
                    rusqlite::types::Type::Integer,
                    Box::new(error),
                )
            })?,
        etl_path: etl_path.map(PathBuf::from),
        event_count: sql_to_u64(row, 6)?,
        etw_events_lost: sql_to_u64(row, 7)?,
        etw_log_buffers_lost: sql_to_u64(row, 8)?,
        etw_realtime_buffers_lost: sql_to_u64(row, 9)?,
        collector_queue_drops: sql_to_u64(row, 10)?,
        storage_queue_drops: sql_to_u64(row, 11)?,
        decode_errors: sql_to_u64(row, 12)?,
        callback_panics: sql_to_u64(row, 13)?,
        last_error: row.get(14)?,
    })
}

fn stored_event_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredEvent> {
    let action: i64 = row.get(3)?;
    let action = match action {
        1 => ProcessAction::Started,
        2 => ProcessAction::Exited,
        other => {
            return Err(rusqlite::Error::FromSqlConversionFailure(
                3,
                rusqlite::types::Type::Integer,
                format!("unsupported persisted process action {other}").into(),
            ));
        }
    };
    let timestamp: i64 = row.get(2)?;
    Ok(StoredEvent {
        event_id: row.get(0)?,
        session_id: row.get(1)?,
        event: TraceEvent {
            timestamp: unix_ns_to_system_time(timestamp).map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(
                    2,
                    rusqlite::types::Type::Integer,
                    Box::new(error),
                )
            })?,
            kind: TraceEventKind::Process(ProcessEvent {
                action,
                process_id: row.get(4)?,
                parent_process_id: row.get(5)?,
                image_name: row.get(6)?,
                command_line: row.get(7)?,
            }),
        },
    })
}

fn insert_process_instance(
    transaction: &rusqlite::Transaction<'_>,
    session_id: i64,
    algorithm_version: &str,
    instance: &ProcessInstance,
) -> Result<(), StorageError> {
    let instance_id = instance.id.to_string();
    let parent_instance_id =
        serde_json::to_string(&instance.parent_instance_id).map_err(|error| {
            StorageError::CorruptData(format!("encode parent process identity: {error}"))
        })?;
    let parent_resolution =
        serde_json::to_string(&instance.parent_resolution).map_err(|error| {
            StorageError::CorruptData(format!("encode process parent resolution: {error}"))
        })?;
    let child_instance_ids = serde_json::to_string(&instance.child_instance_ids)
        .map_err(|error| StorageError::CorruptData(format!("encode process children: {error}")))?;
    let source_event_ids = serde_json::to_string(&instance.source_event_ids)
        .map_err(|error| StorageError::CorruptData(format!("encode process evidence: {error}")))?;
    transaction
        .execute(
            "INSERT INTO analysis_process_instances (
                session_id, algorithm_version, process_instance_id, process_id,
                parent_process_id, start_event_id, end_event_id,
                start_timestamp_unix_ns, end_timestamp_unix_ns, image_name, command_line,
                parent_instance_id, parent_resolution_json, child_instance_ids_json,
                source_event_ids_json, abnormal_exit, superseded_without_observed_exit
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
            params![
                session_id,
                algorithm_version,
                instance_id,
                i64::from(instance.process_id),
                instance.parent_process_id.map(i64::from),
                instance.start_event_id,
                instance.end_event_id,
                system_time_to_unix_ns(instance.start_timestamp)?,
                instance
                    .end_timestamp
                    .map(system_time_to_unix_ns)
                    .transpose()?,
                instance.image_name,
                instance.command_line,
                parent_instance_id,
                parent_resolution,
                child_instance_ids,
                source_event_ids,
                instance.abnormal_exit.map(i64::from),
                i64::from(instance.superseded_without_observed_exit),
            ],
        )
        .map_err(|error| StorageError::sqlite("persist process instance analysis", error))?;
    Ok(())
}

fn insert_relation(
    transaction: &rusqlite::Transaction<'_>,
    relation: &Relation,
) -> Result<(), StorageError> {
    let relation_type = serde_json::to_string(&relation.relation_type)
        .map_err(|error| StorageError::CorruptData(format!("encode relation type: {error}")))?;
    let confidence = serde_json::to_string(&relation.confidence_level).map_err(|error| {
        StorageError::CorruptData(format!("encode relation confidence: {error}"))
    })?;
    let source_event_ids = serde_json::to_string(&relation.source_event_ids).map_err(|error| {
        StorageError::CorruptData(format!("encode relation event IDs: {error}"))
    })?;
    let source_entity_ids =
        serde_json::to_string(&relation.source_entity_ids).map_err(|error| {
            StorageError::CorruptData(format!("encode relation entity IDs: {error}"))
        })?;
    transaction
        .execute(
            "INSERT INTO analysis_relations (
                session_id, algorithm_version, relation_id, relation_type_json,
                confidence_level_json, source_event_ids_json, source_entity_ids_json,
                evidence_description, start_timestamp_unix_ns, end_timestamp_unix_ns
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                relation.session_id,
                relation.algorithm_version,
                relation.relation_id,
                relation_type,
                confidence,
                source_event_ids,
                source_entity_ids,
                relation.evidence_description,
                system_time_to_unix_ns(relation.start_timestamp)?,
                system_time_to_unix_ns(relation.end_timestamp)?,
            ],
        )
        .map_err(|error| StorageError::sqlite("persist analysis relation", error))?;
    Ok(())
}

fn insert_process_start_burst(
    transaction: &rusqlite::Transaction<'_>,
    burst: &ProcessStartBurst,
) -> Result<(), StorageError> {
    let process_instance_ids = serde_json::to_string(&burst.process_instance_ids)
        .map_err(|error| StorageError::CorruptData(format!("encode burst process IDs: {error}")))?;
    let process_ids = serde_json::to_string(&burst.process_ids)
        .map_err(|error| StorageError::CorruptData(format!("encode burst PIDs: {error}")))?;
    let source_event_ids = serde_json::to_string(&burst.source_event_ids).map_err(|error| {
        StorageError::CorruptData(format!("encode burst source events: {error}"))
    })?;
    let confidence = serde_json::to_string(&burst.confidence_level)
        .map_err(|error| StorageError::CorruptData(format!("encode burst confidence: {error}")))?;
    let completeness = serde_json::to_string(&burst.completeness).map_err(|error| {
        StorageError::CorruptData(format!("encode burst completeness: {error}"))
    })?;
    transaction
        .execute(
            "INSERT INTO analysis_process_start_bursts (
                session_id, algorithm_version, cluster_id, rule_id, rule_version,
                start_timestamp_unix_ns, end_timestamp_unix_ns, window_millis,
                threshold, observed_count, peak_window_count, qualifying_window_count,
                process_instance_ids_json, process_ids_json, source_event_ids_json,
                confidence_level_json, completeness_json, evidence_description
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)",
            params![
                burst.session_id,
                burst.algorithm_version,
                burst.cluster_id,
                burst.rule_id,
                burst.rule_version,
                system_time_to_unix_ns(burst.start_timestamp)?,
                system_time_to_unix_ns(burst.end_timestamp)?,
                u64_to_sql(burst.window_millis)?,
                usize_to_sql(burst.threshold)?,
                usize_to_sql(burst.observed_count)?,
                usize_to_sql(burst.peak_window_count)?,
                usize_to_sql(burst.qualifying_window_count)?,
                process_instance_ids,
                process_ids,
                source_event_ids,
                confidence,
                completeness,
                burst.evidence_description,
            ],
        )
        .map_err(|error| StorageError::sqlite("persist process-start burst", error))?;
    Ok(())
}

fn relation_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Relation> {
    let start: i64 = row.get(6)?;
    let end: i64 = row.get(7)?;
    Ok(Relation {
        relation_id: row.get(0)?,
        relation_type: decode_json(row, 1, "relation type")?,
        confidence_level: decode_json(row, 2, "relation confidence")?,
        source_event_ids: decode_json(row, 3, "relation event IDs")?,
        source_entity_ids: decode_json(row, 4, "relation entity IDs")?,
        evidence_description: row.get(5)?,
        start_timestamp: unix_ns_to_system_time(start).map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(
                6,
                rusqlite::types::Type::Integer,
                Box::new(error),
            )
        })?,
        end_timestamp: unix_ns_to_system_time(end).map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(
                7,
                rusqlite::types::Type::Integer,
                Box::new(error),
            )
        })?,
        algorithm_version: row.get(8)?,
        session_id: row.get(9)?,
    })
}

fn process_instance_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<ProcessInstance> {
    let session_id: i64 = row.get(1)?;
    let process_id: i64 = row.get(3)?;
    let parent_process_id: Option<i64> = row.get(4)?;
    let start_event_id: i64 = row.get(5)?;
    let start_timestamp: i64 = row.get(7)?;
    let end_timestamp: Option<i64> = row.get(8)?;
    let abnormal_exit: Option<i64> = row.get(15)?;
    let superseded_without_observed_exit: i64 = row.get(16)?;
    let as_u32 = |index: usize, value: i64| {
        u32::try_from(value).map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(
                index,
                rusqlite::types::Type::Integer,
                Box::new(error),
            )
        })
    };
    let process_id = as_u32(3, process_id)?;
    let parent_process_id = parent_process_id
        .map(|value| as_u32(4, value))
        .transpose()?;
    let start_timestamp = unix_ns_to_system_time(start_timestamp).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(
            7,
            rusqlite::types::Type::Integer,
            Box::new(error),
        )
    })?;
    let end_timestamp = end_timestamp
        .map(unix_ns_to_system_time)
        .transpose()
        .map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(
                8,
                rusqlite::types::Type::Integer,
                Box::new(error),
            )
        })?;
    Ok(ProcessInstance {
        id: tracelens_correlation::ProcessInstanceId {
            session_id,
            start_event_id,
        },
        process_id,
        parent_process_id,
        start_event_id,
        start_timestamp,
        end_event_id: row.get(6)?,
        end_timestamp,
        image_name: row.get(9)?,
        command_line: row.get(10)?,
        parent_instance_id: decode_json(row, 11, "parent process instance ID")?,
        parent_resolution: decode_json(row, 12, "parent resolution")?,
        child_instance_ids: decode_json(row, 13, "child process instance IDs")?,
        source_event_ids: decode_json(row, 14, "process source event IDs")?,
        abnormal_exit: abnormal_exit.map(|value| value != 0),
        superseded_without_observed_exit: match superseded_without_observed_exit {
            0 => false,
            1 => true,
            value => {
                return Err(rusqlite::Error::FromSqlConversionFailure(
                    16,
                    rusqlite::types::Type::Integer,
                    format!("invalid superseded-without-exit state {value}").into(),
                ));
            }
        },
    })
}

fn process_start_burst_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<ProcessStartBurst> {
    let start: i64 = row.get(5)?;
    let end: i64 = row.get(6)?;
    let window_millis: i64 = row.get(7)?;
    let threshold: i64 = row.get(8)?;
    let observed_count: i64 = row.get(9)?;
    let peak_window_count: i64 = row.get(10)?;
    let qualifying_window_count: i64 = row.get(11)?;
    let to_u64 = |index: usize, value: i64| {
        u64::try_from(value).map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(
                index,
                rusqlite::types::Type::Integer,
                Box::new(error),
            )
        })
    };
    let to_usize = |index: usize, value: i64| {
        usize::try_from(value).map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(
                index,
                rusqlite::types::Type::Integer,
                Box::new(error),
            )
        })
    };
    Ok(ProcessStartBurst {
        session_id: row.get(0)?,
        algorithm_version: row.get(1)?,
        cluster_id: row.get(2)?,
        rule_id: row.get(3)?,
        rule_version: row.get(4)?,
        start_timestamp: unix_ns_to_system_time(start).map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(
                5,
                rusqlite::types::Type::Integer,
                Box::new(error),
            )
        })?,
        end_timestamp: unix_ns_to_system_time(end).map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(
                6,
                rusqlite::types::Type::Integer,
                Box::new(error),
            )
        })?,
        window_millis: to_u64(7, window_millis)?,
        threshold: to_usize(8, threshold)?,
        observed_count: to_usize(9, observed_count)?,
        peak_window_count: to_usize(10, peak_window_count)?,
        qualifying_window_count: to_usize(11, qualifying_window_count)?,
        process_instance_ids: decode_json(row, 12, "burst process instance IDs")?,
        process_ids: decode_json(row, 13, "burst process IDs")?,
        source_event_ids: decode_json(row, 14, "burst source event IDs")?,
        confidence_level: decode_json(row, 15, "burst confidence")?,
        completeness: decode_json(row, 16, "burst completeness")?,
        evidence_description: row.get(17)?,
    })
}

fn decode_json<T: serde::de::DeserializeOwned>(
    row: &rusqlite::Row<'_>,
    index: usize,
    label: &'static str,
) -> rusqlite::Result<T> {
    let serialized: String = row.get(index)?;
    serde_json::from_str(&serialized).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(
            index,
            rusqlite::types::Type::Text,
            format!("decode {label}: {error}").into(),
        )
    })
}

fn checked_limit(limit: usize) -> Result<i64, StorageError> {
    if !(1..=MAX_QUERY_PAGE_SIZE).contains(&limit) {
        return Err(StorageError::InvalidInput(format!(
            "query page size must be in 1..={MAX_QUERY_PAGE_SIZE}"
        )));
    }
    i64::try_from(limit)
        .map_err(|_| StorageError::InvalidInput("query page size does not fit i64".to_owned()))
}

fn u64_to_sql(value: u64) -> Result<i64, StorageError> {
    i64::try_from(value).map_err(|_| {
        StorageError::InvalidInput("statistics counter exceeds SQLite integer range".to_owned())
    })
}

fn usize_to_sql(value: usize) -> Result<i64, StorageError> {
    i64::try_from(value)
        .map_err(|_| StorageError::InvalidInput("count exceeds SQLite integer range".to_owned()))
}

fn sql_to_u64(row: &rusqlite::Row<'_>, index: usize) -> rusqlite::Result<u64> {
    let value: i64 = row.get(index)?;
    u64::try_from(value).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(
            index,
            rusqlite::types::Type::Integer,
            Box::new(error),
        )
    })
}

pub(crate) fn system_time_to_unix_ns(time: SystemTime) -> Result<i64, StorageError> {
    let nanos = match time.duration_since(UNIX_EPOCH) {
        Ok(duration) => i128::try_from(duration.as_nanos()).map_err(|_| {
            StorageError::InvalidInput("timestamp is outside SQLite range".to_owned())
        })?,
        Err(error) => -i128::try_from(error.duration().as_nanos()).map_err(|_| {
            StorageError::InvalidInput("timestamp is outside SQLite range".to_owned())
        })?,
    };
    i64::try_from(nanos)
        .map_err(|_| StorageError::InvalidInput("timestamp is outside SQLite range".to_owned()))
}

fn unix_ns_to_system_time(timestamp: i64) -> Result<SystemTime, StorageError> {
    let absolute = timestamp.unsigned_abs();
    let duration = Duration::new(absolute / 1_000_000_000, (absolute % 1_000_000_000) as u32);
    if timestamp >= 0 {
        UNIX_EPOCH.checked_add(duration).ok_or_else(|| {
            StorageError::CorruptData("timestamp is outside SystemTime range".to_owned())
        })
    } else {
        UNIX_EPOCH.checked_sub(duration).ok_or_else(|| {
            StorageError::CorruptData("timestamp is outside SystemTime range".to_owned())
        })
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, UNIX_EPOCH};

    use rusqlite::Connection;
    use tracelens_analysis::{
        EvidenceReference, Severity, TimeRange,
        profiler::{CpuProfileSample, StackFrame, StackStatus, SymbolStatus},
        rules::{
            DiagnosticRunReport, RULE_DEFINITION_SCHEMA_VERSION, RuleCondition, RuleDataSource,
            RuleDefinition, RuleExecution, RuleExecutionState, RuleMatch,
        },
    };

    use super::{
        DiagnosticTaskState, DiagnosticTaskUpdate, EventCursor, EventOrder, EventQuery, EventStore,
        FileActivityCursor, FileActivityQuery, MAX_NETWORK_ANOMALY_SCAN_EVENTS, MIGRATION_0001,
        MIGRATION_0002, MIGRATION_0003, MIGRATION_0004, MIGRATION_0005, NetworkAnomalyQuery,
        NetworkConnectionQuery, NetworkEventQuery, NetworkProcessRankingQuery, ProfileSampleCursor,
        ProfileSampleQuery, ProfilerRunState, SessionCursor, SessionState, SessionStatistics,
        StoredUsnJournalState, UsnContinuityStatus,
    };
    use crate::StorageError;
    use tracelens_filesystem::{
        FileActivityEvent, FileActivitySource, FileIdentity, FileOperation, ObservationSemantic,
        OperationOutcome, UsnChange, VolumeFileId, VolumeFileIdValue, VolumeIdentity,
    };
    use tracelens_model::{ProcessAction, ProcessEvent, TraceEvent, TraceEventKind};
    use tracelens_network::{
        ConnectionLifecycle, NetworkDirection, NetworkEndpoint, NetworkEvent, NetworkEventKind,
        NetworkProtocol, NetworkTuple, ProcessAttribution, TimeoutKind,
    };

    static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

    struct TempDirectory(PathBuf);

    impl TempDirectory {
        fn new() -> Self {
            let sequence = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "tracelens-storage-test-{}-{sequence}",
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

    fn event(at: u64, process_id: u32) -> TraceEvent {
        TraceEvent {
            timestamp: UNIX_EPOCH + Duration::from_nanos(at),
            kind: TraceEventKind::Process(ProcessEvent {
                action: ProcessAction::Started,
                process_id,
                parent_process_id: Some(4),
                image_name: Some("test.exe".to_owned()),
                command_line: Some("test.exe --fixture".to_owned()),
            }),
        }
    }

    fn profile_sample(id: &str, timestamp: i64, pid: Option<u32>, tid: u32) -> CpuProfileSample {
        CpuProfileSample {
            sample_id: id.to_owned(),
            qpc_timestamp: timestamp,
            pid,
            tid,
            process_instance_id: None,
            instruction_pointer: 0x1000 + timestamp.max(0) as u64,
            stack_id: Some(format!("stack-{id}")),
            stack_status: StackStatus::Complete,
            frames: vec![StackFrame {
                address: 0x1000 + timestamp.max(0) as u64,
                module: Some("sample.exe".to_owned()),
                symbol: None,
            }],
            symbol_status: SymbolStatus::Unavailable,
            source: "real ETW sample fixture".to_owned(),
        }
    }

    fn network_event(at_seconds: u64, kind: NetworkEventKind, source_key: u64) -> NetworkEvent {
        NetworkEvent {
            source_event_id: None,
            timestamp: UNIX_EPOCH + Duration::from_secs(at_seconds),
            provider: tracelens_network::NetworkProvider::tcpip(),
            provider_event_id: 1013,
            provider_event_version: 0,
            kind,
            protocol: Some(NetworkProtocol::Tcp),
            tuple: Some(NetworkTuple {
                local: NetworkEndpoint {
                    address: "192.0.2.10".parse().unwrap(),
                    port: 50_001,
                },
                remote: NetworkEndpoint {
                    address: "198.51.100.9".parse().unwrap(),
                    port: 443,
                },
                protocol: NetworkProtocol::Tcp,
            }),
            process_id: Some(42),
            process_start_key: Some(u64::MAX),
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

    fn volume_file_id(value: u64) -> VolumeFileId {
        VolumeFileId {
            volume: VolumeIdentity::new("\\\\?\\Volume{storage-test}\\"),
            value: VolumeFileIdValue::V2(value.to_le_bytes()),
        }
    }

    fn usn_event(usn: i64, reason_bits: u32) -> FileActivityEvent {
        let file_id = volume_file_id(100);
        let parent_file_id = volume_file_id(1);
        FileActivityEvent {
            timestamp: Some(UNIX_EPOCH + Duration::from_secs(10)),
            operation: if reason_bits & 0x100 != 0 {
                FileOperation::Created
            } else if reason_bits & 0x200 != 0 {
                FileOperation::Deleted
            } else {
                FileOperation::ContentDataChanged
            },
            semantic: ObservationSemantic::JournalChangeObserved,
            outcome: OperationOutcome::Unknown,
            process_id: None,
            thread_id: None,
            file_identity: Some(FileIdentity::VolumeFileId(file_id.clone())),
            path: None,
            size_bytes: None,
            source: FileActivitySource::UsnJournal,
            usn_change: Some(UsnChange {
                journal_id: 44,
                usn,
                timestamp_filetime_100ns: 132_537_600_100_000_000,
                reason_bits,
                file_id,
                parent_file_id,
                name_utf16: "observed.bin".encode_utf16().collect(),
            }),
        }
    }

    fn usn_state(last_read_usn: i64) -> StoredUsnJournalState {
        StoredUsnJournalState {
            volume_id: "\\\\?\\Volume{storage-test}\\".to_owned(),
            volume_root: "C:\\".to_owned(),
            journal_id: 44,
            last_read_usn,
            first_usn: 1,
            next_usn: 100,
            continuity_status: UsnContinuityStatus::Continuous,
            gap_message: None,
            updated_at: UNIX_EPOCH + Duration::from_secs(20),
        }
    }

    fn rule_definition(rule_id: &str, version: u32, enabled: bool) -> RuleDefinition {
        RuleDefinition {
            schema_version: RULE_DEFINITION_SCHEMA_VERSION,
            rule_id: rule_id.to_owned(),
            name: format!("Rule {rule_id}"),
            description: "Persisted storage test rule".to_owned(),
            version,
            priority: i32::try_from(version).unwrap_or(i32::MAX),
            enabled,
            conditions: RuleCondition::EventMatches {
                event_type: Some("process_start".to_owned()),
                provider: None,
                process_id: None,
            },
            data_sources: vec![RuleDataSource::ProcessEvents],
            severity: Severity::Warning,
            result_description: "A process start was observed".to_owned(),
            evidence_references: Vec::new(),
        }
    }

    fn rule_execution(
        rule_id: &str,
        version: u32,
        session_id: i64,
        event_id: i64,
    ) -> RuleExecution {
        RuleExecution {
            rule_id: rule_id.to_owned(),
            rule_version: version,
            priority: 7,
            severity: Severity::Warning,
            state: RuleExecutionState::Matched,
            matches: vec![RuleMatch {
                time_range: TimeRange {
                    start: UNIX_EPOCH + Duration::from_secs(2),
                    end: UNIX_EPOCH + Duration::from_secs(3),
                },
                evidence_references: vec![EvidenceReference::StoredEvent {
                    session_id,
                    event_id,
                }],
                evidence_count: 1,
                explanation: "test event matched".to_owned(),
            }],
            explanation: "test rule matched".to_owned(),
        }
    }

    #[test]
    fn migrates_existing_v5_database_to_profiler_schema() {
        let directory = TempDirectory::new();
        let database_path = directory.0.join("v5.sqlite3");
        {
            let connection = Connection::open(&database_path).unwrap();
            for (version, migration) in [
                (1, MIGRATION_0001),
                (2, MIGRATION_0002),
                (3, MIGRATION_0003),
                (4, MIGRATION_0004),
                (5, MIGRATION_0005),
            ] {
                connection.execute_batch(migration).unwrap();
                connection
                    .pragma_update(None, "user_version", version)
                    .unwrap();
            }
        }

        let store = EventStore::open(&database_path).unwrap();
        assert_eq!(store.schema_version().unwrap(), 8);
        let diagnostic_tables: i64 = store
            .connection
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table'
                 AND name IN ('diagnostic_rules', 'diagnostic_tasks', 'diagnostic_rule_executions')",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(diagnostic_tables, 3);
        let profiler_tables: i64 = store
            .connection
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table'
                 AND name IN ('profiler_runs', 'profiler_samples')",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(profiler_tables, 2);
    }

    #[test]
    fn profiler_runs_batch_samples_deduplicate_and_query_with_filters() {
        let directory = TempDirectory::new();
        let mut store = EventStore::open(directory.0.join("profiler.sqlite3")).unwrap();
        let started = UNIX_EPOCH + Duration::from_secs(50);
        let run_id = store
            .create_profiler_run("CPU profile", "deep", r#"{"queue_capacity":128}"#, started)
            .unwrap();
        let samples = vec![
            profile_sample("a", 100, Some(10), 1001),
            profile_sample("b", 200, Some(10), 1002),
            profile_sample("c", 300, Some(20), 2001),
        ];
        assert_eq!(store.insert_profiler_samples(run_id, &samples).unwrap(), 3);
        assert_eq!(
            store
                .insert_profiler_samples(run_id, &[samples[1].clone()])
                .unwrap(),
            0,
            "retries must not duplicate a run-scoped sample ID"
        );
        assert_eq!(store.get_profiler_run(run_id).unwrap().sample_count, 3);

        let filtered = store
            .query_profiler_samples(&ProfileSampleQuery {
                run_id,
                after: None,
                process_id: Some(10),
                thread_id: Some(1002),
                from_qpc_ticks: Some(150),
                through_qpc_ticks: Some(250),
                limit: 10,
            })
            .unwrap();
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].sample.sample_id, "b");
        assert_eq!(filtered[0].sample.stack_status, StackStatus::Complete);
        assert_eq!(filtered[0].sample.symbol_status, SymbolStatus::Unavailable);

        let first_page = store
            .query_profiler_samples(&ProfileSampleQuery {
                run_id,
                after: None,
                process_id: None,
                thread_id: None,
                from_qpc_ticks: None,
                through_qpc_ticks: None,
                limit: 2,
            })
            .unwrap();
        let next_page = store
            .query_profiler_samples(&ProfileSampleQuery {
                run_id,
                after: Some(ProfileSampleCursor {
                    sample_row_id: first_page[1].sample_row_id,
                }),
                process_id: None,
                thread_id: None,
                from_qpc_ticks: None,
                through_qpc_ticks: None,
                limit: 2,
            })
            .unwrap();
        assert_eq!(
            first_page
                .iter()
                .map(|sample| sample.sample.sample_id.as_str())
                .collect::<Vec<_>>(),
            ["a", "b"]
        );
        assert_eq!(
            next_page
                .iter()
                .map(|sample| sample.sample.sample_id.as_str())
                .collect::<Vec<_>>(),
            ["c"]
        );

        store
            .finish_profiler_run(
                run_id,
                ProfilerRunState::Completed,
                started + Duration::from_secs(5),
                2,
                r#"{"queue_drops":2}"#,
                None,
            )
            .unwrap();
        let run = store.get_profiler_run(run_id).unwrap();
        assert_eq!(run.state, ProfilerRunState::Completed);
        assert_eq!(run.dropped_samples, 2);
        assert_eq!(run.stats_json, r#"{"queue_drops":2}"#);
        assert!(
            store
                .insert_profiler_samples(run_id, &[profile_sample("d", 400, Some(10), 1001)])
                .is_err()
        );
    }

    #[test]
    fn profiler_rejects_invalid_bounds_limits_and_malformed_configuration() {
        let directory = TempDirectory::new();
        let mut store = EventStore::open(directory.0.join("profiler-validation.sqlite3")).unwrap();
        assert!(
            store
                .create_profiler_run("profile", "unknown", "{}", UNIX_EPOCH)
                .is_err()
        );
        assert!(
            store
                .create_profiler_run("profile", "light", "not json", UNIX_EPOCH)
                .is_err()
        );
        let run_id = store
            .create_profiler_run("profile", "light", "{}", UNIX_EPOCH)
            .unwrap();
        assert!(
            store
                .query_profiler_samples(&ProfileSampleQuery {
                    run_id,
                    after: None,
                    process_id: None,
                    thread_id: None,
                    from_qpc_ticks: Some(3),
                    through_qpc_ticks: Some(2),
                    limit: 1,
                })
                .is_err()
        );
        assert!(
            store
                .query_profiler_samples(&ProfileSampleQuery {
                    run_id,
                    after: None,
                    process_id: None,
                    thread_id: None,
                    from_qpc_ticks: None,
                    through_qpc_ticks: None,
                    limit: 0,
                })
                .is_err()
        );
    }

    #[test]
    fn recording_profiler_run_is_marked_interrupted_on_database_reopen() {
        let directory = TempDirectory::new();
        let database_path = directory.0.join("profiler-recovery.sqlite3");
        let run_id = {
            let mut store = EventStore::open(&database_path).unwrap();
            store
                .create_profiler_run("interrupted profile", "deep", "{}", UNIX_EPOCH)
                .unwrap()
        };
        let recovered = EventStore::open(&database_path).unwrap();
        let run = recovered.get_profiler_run(run_id).unwrap();
        assert_eq!(run.state, ProfilerRunState::Interrupted);
        assert!(run.ended_at.is_some());
        assert!(
            run.last_error
                .as_deref()
                .is_some_and(|message| message.contains("application stopped"))
        );
    }

    #[test]
    fn rule_versions_are_validated_and_only_one_version_can_be_enabled() {
        let directory = TempDirectory::new();
        let mut store = EventStore::open(directory.0.join("rules.sqlite3")).unwrap();
        store
            .upsert_rule_definition(&rule_definition("process.start", 1, true))
            .unwrap();
        store
            .upsert_rule_definition(&rule_definition("process.start", 2, true))
            .unwrap();
        store
            .upsert_rule_definition(&rule_definition("process.start", 3, false))
            .unwrap();

        let all = store.list_rule_definitions(false, 10).unwrap();
        assert_eq!(all.len(), 3);
        assert_eq!(all.iter().filter(|rule| rule.enabled).count(), 1);
        assert!(all.iter().any(|rule| rule.version == 2 && rule.enabled));
        assert!(all.iter().any(|rule| rule.version == 1 && !rule.enabled));
        assert_eq!(store.list_rule_definitions(true, 10).unwrap().len(), 1);

        let invalid = rule_definition("bad", 0, true);
        assert!(store.upsert_rule_definition(&invalid).is_err());
        let mut unsupported_schema = rule_definition("bad.schema", 1, true);
        unsupported_schema.schema_version = RULE_DEFINITION_SCHEMA_VERSION + 1;
        assert!(store.upsert_rule_definition(&unsupported_schema).is_err());
    }

    #[test]
    fn existing_rule_versions_allow_only_enabled_state_changes() {
        let directory = TempDirectory::new();
        let mut store = EventStore::open(directory.0.join("immutable-rule.sqlite3")).unwrap();
        let original = rule_definition("process.start", 1, true);
        store.upsert_rule_definition(&original).unwrap();
        let mut disabled = original.clone();
        disabled.enabled = false;
        assert_eq!(store.upsert_rule_definition(&disabled).unwrap(), disabled);
        assert_eq!(
            store.list_rule_definitions(false, 10).unwrap(),
            vec![disabled]
        );

        assert_eq!(store.upsert_rule_definition(&original).unwrap(), original);
        let mut renamed = original.clone();
        renamed.name = "Changed without a new version".to_owned();
        let error = store.upsert_rule_definition(&renamed).unwrap_err();
        assert!(matches!(error, StorageError::InvalidInput(_)));
        assert!(error.to_string().contains("immutable"));

        let mut altered_condition = original.clone();
        altered_condition.conditions = RuleCondition::EventMatches {
            event_type: Some("process_exit".to_owned()),
            provider: None,
            process_id: None,
        };
        assert!(store.upsert_rule_definition(&altered_condition).is_err());
        assert_eq!(
            store.list_rule_definitions(false, 10).unwrap(),
            vec![original]
        );
    }

    #[test]
    fn rejected_rule_rewrite_does_not_disable_another_enabled_version() {
        let directory = TempDirectory::new();
        let mut store = EventStore::open(directory.0.join("rule-rollback.sqlite3")).unwrap();
        let first = rule_definition("process.start", 1, false);
        let second = rule_definition("process.start", 2, true);
        store.upsert_rule_definition(&first).unwrap();
        store.upsert_rule_definition(&second).unwrap();
        let mut invalid_rewrite = first.clone();
        invalid_rewrite.enabled = true;
        invalid_rewrite.result_description = "Rewritten historical definition".to_owned();

        assert!(store.upsert_rule_definition(&invalid_rewrite).is_err());
        assert_eq!(
            store.list_rule_definitions(false, 10).unwrap(),
            vec![second.clone(), first.clone()]
        );
        assert_eq!(store.list_rule_definitions(true, 10).unwrap(), vec![second]);

        let mut reenabled_first = first;
        reenabled_first.enabled = true;
        store.upsert_rule_definition(&reenabled_first).unwrap();
        assert_eq!(
            store.list_rule_definitions(true, 10).unwrap(),
            vec![reenabled_first]
        );
    }

    #[test]
    fn inserting_an_older_rule_version_preserves_the_newer_definition() {
        let directory = TempDirectory::new();
        let mut store = EventStore::open(directory.0.join("older-rule.sqlite3")).unwrap();
        let mut latest = rule_definition("process.start", 5, true);
        latest.name = "Current definition".to_owned();
        let mut historical = rule_definition("process.start", 2, false);
        historical.name = "Imported historical definition".to_owned();
        store.upsert_rule_definition(&latest).unwrap();
        store.upsert_rule_definition(&historical).unwrap();

        assert_eq!(
            store.list_rule_definitions(false, 10).unwrap(),
            vec![latest.clone(), historical]
        );
        assert_eq!(store.list_rule_definitions(true, 10).unwrap(), vec![latest]);
    }

    #[test]
    fn diagnostic_task_transitions_and_rule_evidence_round_trip() {
        let directory = TempDirectory::new();
        let mut store = EventStore::open(directory.0.join("diagnostics.sqlite3")).unwrap();
        let session_id = store
            .create_session("diagnostic evidence", UNIX_EPOCH, None)
            .unwrap();
        let task = store
            .create_diagnostic_task("cpu_spike", Duration::from_secs(300))
            .unwrap();
        let mut state = task.state;
        for next in [
            DiagnosticTaskState::CheckingSources,
            DiagnosticTaskState::Collecting,
            DiagnosticTaskState::Analyzing,
        ] {
            let updated = store
                .update_diagnostic_task(&DiagnosticTaskUpdate {
                    task_id: task.task_id,
                    state: next,
                    session_id: (next == DiagnosticTaskState::CheckingSources)
                        .then_some(session_id),
                    monitor_run_id: None,
                    error_message: None,
                    report: None,
                })
                .unwrap();
            state = updated.state;
        }
        assert_eq!(state, DiagnosticTaskState::Analyzing);

        let execution = rule_execution("cpu.high", 4, session_id, 91);
        store.save_rule_execution(task.task_id, &execution).unwrap();
        let persisted = store.list_rule_executions(task.task_id, 10).unwrap();
        assert_eq!(persisted, vec![execution]);
        assert_eq!(
            persisted[0].matches[0].evidence_references,
            vec![EvidenceReference::StoredEvent {
                session_id,
                event_id: 91,
            }]
        );

        let report = DiagnosticRunReport {
            schema_version: super::DIAGNOSTIC_RUN_REPORT_SCHEMA_VERSION,
            task_id: task.task_id,
            scenario_id: task.scenario_id.clone(),
            interval: TimeRange {
                start: UNIX_EPOCH + Duration::from_secs(1),
                end: UNIX_EPOCH + Duration::from_secs(4),
            },
            source_coverage: Vec::new(),
            executions: persisted.clone(),
            notes: Vec::new(),
        };
        let mut mismatched_report = report.clone();
        mismatched_report.task_id += 1;
        assert!(
            store
                .update_diagnostic_task(&DiagnosticTaskUpdate {
                    task_id: task.task_id,
                    state: DiagnosticTaskState::Completed,
                    session_id: None,
                    monitor_run_id: None,
                    error_message: None,
                    report: Some(mismatched_report),
                })
                .is_err()
        );
        let mut unsupported_report = report.clone();
        unsupported_report.schema_version += 1;
        assert!(
            store
                .update_diagnostic_task(&DiagnosticTaskUpdate {
                    task_id: task.task_id,
                    state: DiagnosticTaskState::Completed,
                    session_id: None,
                    monitor_run_id: None,
                    error_message: None,
                    report: Some(unsupported_report),
                })
                .is_err()
        );
        let completed = store
            .update_diagnostic_task(&DiagnosticTaskUpdate {
                task_id: task.task_id,
                state: DiagnosticTaskState::Completed,
                session_id: None,
                monitor_run_id: None,
                error_message: None,
                report: Some(report.clone()),
            })
            .unwrap();
        assert_eq!(completed.report, Some(report));
        assert!(
            store
                .update_diagnostic_task(&DiagnosticTaskUpdate {
                    task_id: task.task_id,
                    state: DiagnosticTaskState::Cancelled,
                    session_id: None,
                    monitor_run_id: None,
                    error_message: None,
                    report: None,
                })
                .is_err()
        );
    }

    #[test]
    fn running_diagnostic_tasks_recover_as_interrupted() {
        let directory = TempDirectory::new();
        let database_path = directory.0.join("recovery.sqlite3");
        let task_id;
        {
            let mut store = EventStore::open(&database_path).unwrap();
            let task = store
                .create_diagnostic_task("system_hang", Duration::from_secs(600))
                .unwrap();
            task_id = task.task_id;
            store
                .update_diagnostic_task(&DiagnosticTaskUpdate {
                    task_id,
                    state: DiagnosticTaskState::CheckingSources,
                    session_id: None,
                    monitor_run_id: None,
                    error_message: None,
                    report: None,
                })
                .unwrap();
            store
                .update_diagnostic_task(&DiagnosticTaskUpdate {
                    task_id,
                    state: DiagnosticTaskState::Collecting,
                    session_id: None,
                    monitor_run_id: None,
                    error_message: None,
                    report: None,
                })
                .unwrap();
        }
        let recovered = EventStore::open(&database_path).unwrap();
        let task = recovered.get_diagnostic_task(task_id).unwrap();
        assert_eq!(task.state, DiagnosticTaskState::Interrupted);
        assert!(task.error_message.unwrap().contains("application stopped"));
    }

    #[test]
    fn diagnostic_task_history_is_bounded_and_cursor_stable() {
        let directory = TempDirectory::new();
        let mut store = EventStore::open(directory.0.join("history.sqlite3")).unwrap();
        for index in 0..5 {
            store
                .create_diagnostic_task(&format!("scenario-{index}"), Duration::from_secs(60))
                .unwrap();
        }
        let first = store.list_diagnostic_tasks(None, 2).unwrap();
        assert_eq!(first.len(), 2);
        let cursor = super::DiagnosticTaskCursor {
            created_at: first[1].created_at,
            task_id: first[1].task_id,
        };
        let second = store.list_diagnostic_tasks(Some(cursor), 2).unwrap();
        assert_eq!(second.len(), 2);
        assert!(
            first
                .iter()
                .all(|item| second.iter().all(|older| item.task_id != older.task_id))
        );
        assert!(store.list_diagnostic_tasks(None, 0).is_err());
    }

    #[test]
    fn migrates_to_wal_and_round_trips_keyset_queries() {
        let directory = TempDirectory::new();
        let database_path = directory.0.join("traces.sqlite3");
        let mut store = EventStore::open(&database_path).unwrap();
        assert_eq!(store.schema_version().unwrap(), 8);
        assert_eq!(
            store
                .connection
                .query_row("PRAGMA journal_mode", [], |row| row.get::<_, String>(0))
                .unwrap(),
            "wal"
        );

        let session_id = store
            .create_session("round trip", UNIX_EPOCH, None)
            .unwrap();
        store
            .insert_events(session_id, &[event(1, 42), event(2, 42), event(3, 7)])
            .unwrap();

        let first = store
            .query_events(&EventQuery {
                session_id,
                after: None,
                from: None,
                through: None,
                process_id: Some(42),
                order: EventOrder::OldestFirst,
                limit: 1,
            })
            .unwrap();
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].event.kind, event(1, 42).kind);

        let second = store
            .query_events(&EventQuery {
                session_id,
                after: Some(EventCursor {
                    timestamp: first[0].event.timestamp,
                    event_id: first[0].event_id,
                }),
                from: None,
                through: None,
                process_id: Some(42),
                order: EventOrder::OldestFirst,
                limit: 10,
            })
            .unwrap();
        assert_eq!(second.len(), 1);
        assert_eq!(second[0].event.kind, event(2, 42).kind);

        store
            .finish_session(
                session_id,
                SessionState::Completed,
                UNIX_EPOCH + Duration::from_secs(1),
                &SessionStatistics::default(),
            )
            .unwrap();
        assert_eq!(store.get_session(session_id).unwrap().event_count, 3);
    }

    #[test]
    fn migrates_existing_v2_database_to_analysis_schema() {
        let directory = TempDirectory::new();
        let database_path = directory.0.join("v2.sqlite3");
        {
            let connection = Connection::open(&database_path).unwrap();
            connection.execute_batch(MIGRATION_0001).unwrap();
            connection.execute_batch(MIGRATION_0002).unwrap();
            connection.pragma_update(None, "user_version", 2).unwrap();
        }

        let store = EventStore::open(&database_path).unwrap();
        assert_eq!(store.schema_version().unwrap(), 8);
        let table_count: i64 = store
            .connection
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master
                 WHERE type = 'table' AND name IN (
                    'analysis_relations', 'analysis_process_instances',
                    'analysis_unmatched_events', 'analysis_process_start_bursts',
                    'file_activity', 'usn_journal_state'
                 )",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(table_count, 6);
    }

    #[test]
    fn network_batches_keep_provider_key_generations_and_raw_evidence() {
        let directory = TempDirectory::new();
        let mut store = EventStore::open(directory.0.join("network.sqlite3")).unwrap();
        let session_id = store
            .create_session("network evidence", UNIX_EPOCH, None)
            .unwrap();
        let mut attempt = network_event(10, NetworkEventKind::Attempt, u64::MAX);
        attempt.provider_event_id = 1013;
        attempt.provider_event_version = 2;
        attempt.connection_state = Some(0x0102_0304);
        let mut transmit = network_event(11, NetworkEventKind::Transmit, u64::MAX);
        transmit.bytes = Some(4096);
        transmit.direction = NetworkDirection::Transmit;
        transmit.reported_retransmission_count = Some(7);
        let mut timeout = network_event(14, NetworkEventKind::Timeout, 777);
        timeout.timeout_kind = Some(TimeoutKind::KeepAlive);
        let close = network_event(12, NetworkEventKind::Closed, u64::MAX);
        let reused = network_event(13, NetworkEventKind::Attempt, u64::MAX);
        assert_eq!(
            store
                .insert_network_events(session_id, &[attempt, transmit, close, reused, timeout])
                .unwrap(),
            5
        );

        let events = store
            .query_network_events(&NetworkEventQuery {
                session_id: Some(session_id),
                after: None,
                from: None,
                through: None,
                process_id: Some(42),
                provider_guid: None,
                event_kind: None,
                order: EventOrder::OldestFirst,
                limit: 10,
            })
            .unwrap();
        assert_eq!(events.len(), 5);
        assert_eq!(
            events[0].event.source_event_id,
            Some(events[0].network_event_id as u64)
        );
        assert_eq!(events[0].event.provider_event_version, 2);
        assert_eq!(events[0].event.connection_source_key, Some(u64::MAX));
        assert_eq!(events[0].event.process_start_key, Some(u64::MAX));
        assert_eq!(events[0].event.connection_state, Some(0x0102_0304));
        assert_eq!(events[1].event.bytes, Some(4096));
        assert_eq!(events[1].event.reported_retransmission_count, Some(7));
        assert_eq!(events[4].event.timeout_kind, Some(TimeoutKind::KeepAlive));
        assert_eq!(events[0].connection_id, events[1].connection_id);
        assert_eq!(events[2].connection_id, events[0].connection_id);
        assert_eq!(events[3].connection_id.as_ref().unwrap().generation, 2);
        assert!(matches!(
            events[0].process_attribution,
            ProcessAttribution::Unknown { .. }
        ));

        let connections = store
            .query_network_connections(&NetworkConnectionQuery {
                session_id: Some(session_id),
                after: None,
                from: None,
                through: None,
                process_id: Some(42),
                lifecycle: None,
                order: EventOrder::OldestFirst,
                limit: 10,
            })
            .unwrap();
        assert_eq!(connections.len(), 3);
        assert_eq!(connections[0].lifecycle, ConnectionLifecycle::Closed);
        assert_eq!(connections[0].transmitted_bytes, 4096);
        assert_eq!(
            connections[0].provider_reported_retransmission_count,
            Some(7)
        );
        assert_eq!(connections[0].observation_count, 3);
        assert_eq!(connections[1].id.generation, 2);
        assert_eq!(connections[2].lifecycle, ConnectionLifecycle::TimedOut);
        assert_eq!(connections[2].timeout_kind, Some(TimeoutKind::KeepAlive));
    }

    #[test]
    fn connection_identity_separates_providers_and_tuple_reuse() {
        let directory = TempDirectory::new();
        let mut store = EventStore::open(directory.0.join("provider-identity.sqlite3")).unwrap();
        let session_id = store
            .create_session("network providers", UNIX_EPOCH, None)
            .unwrap();
        let first = network_event(1, NetworkEventKind::Attempt, 99);
        let mut second = network_event(2, NetworkEventKind::Attempt, 99);
        second.provider = tracelens_network::NetworkProvider::kernel_network();
        assert_eq!(
            store
                .insert_network_events(session_id, &[first, second])
                .unwrap(),
            2
        );
        let rows = store
            .query_network_connections(&NetworkConnectionQuery {
                session_id: Some(session_id),
                after: None,
                from: None,
                through: None,
                process_id: None,
                lifecycle: None,
                order: EventOrder::OldestFirst,
                limit: 10,
            })
            .unwrap();
        assert_eq!(rows.len(), 2);
        assert_ne!(rows[0].id.provider_guid, rows[1].id.provider_guid);
        assert_eq!(rows[0].tuple, rows[1].tuple);
    }

    #[test]
    fn network_time_windows_select_lifetimes_overlapping_the_requested_interval() {
        let directory = TempDirectory::new();
        let mut store = EventStore::open(directory.0.join("network-window.sqlite3")).unwrap();
        let session_id = store
            .create_session("network window overlap", UNIX_EPOCH, None)
            .unwrap();
        let event = |at_seconds: u64,
                     kind: NetworkEventKind,
                     source_key: u64,
                     process_id: u32,
                     bytes: Option<u64>| {
            let mut event = network_event(at_seconds, kind, source_key);
            event.process_id = Some(process_id);
            event.bytes = bytes;
            event
        };
        let events = vec![
            // Closed before the 200s..220s window.
            event(90, NetworkEventKind::Attempt, 500, 46, None),
            event(95, NetworkEventKind::Closed, 500, 46, None),
            // Opened at 100s and still active throughout the 200s..220s window.
            event(100, NetworkEventKind::Attempt, 100, 42, None),
            event(105, NetworkEventKind::Transmit, 100, 42, Some(1_000)),
            // Closed before the window.
            event(150, NetworkEventKind::Attempt, 200, 43, None),
            event(160, NetworkEventKind::Closed, 200, 43, None),
            // Opens and closes inside the window.
            event(205, NetworkEventKind::Attempt, 400, 45, None),
            event(210, NetworkEventKind::Transmit, 100, 42, Some(2_000)),
            event(215, NetworkEventKind::Closed, 400, 45, None),
            // Starts after the window.
            event(230, NetworkEventKind::Attempt, 300, 44, None),
        ];
        assert_eq!(
            store.insert_network_events(session_id, &events).unwrap(),
            events.len() as u64
        );

        let from_time = UNIX_EPOCH + Duration::from_secs(200);
        let through_time = UNIX_EPOCH + Duration::from_secs(220);
        let connections = store
            .query_network_connections(&NetworkConnectionQuery {
                session_id: Some(session_id),
                after: None,
                from: Some(from_time),
                through: Some(through_time),
                process_id: None,
                lifecycle: None,
                order: EventOrder::OldestFirst,
                limit: 10,
            })
            .unwrap();
        assert_eq!(
            connections
                .iter()
                .map(|connection| (connection.id.source_key, connection.first_observed_at))
                .collect::<Vec<_>>(),
            vec![
                (100, UNIX_EPOCH + Duration::from_secs(100)),
                (400, UNIX_EPOCH + Duration::from_secs(205)),
            ]
        );
        assert!(connections[0].ended_at.is_none());
        assert_eq!(connections[0].transmitted_bytes, 3_000);

        let filtered = store
            .query_network_connections(&NetworkConnectionQuery {
                session_id: Some(session_id),
                after: None,
                from: Some(from_time),
                through: Some(through_time),
                process_id: Some(42),
                lifecycle: None,
                order: EventOrder::OldestFirst,
                limit: 10,
            })
            .unwrap();
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].id.source_key, 100);

        let early_through = store
            .query_network_connections(&NetworkConnectionQuery {
                session_id: Some(session_id),
                after: None,
                from: Some(from_time),
                through: Some(UNIX_EPOCH + Duration::from_secs(202)),
                process_id: None,
                lifecycle: None,
                order: EventOrder::OldestFirst,
                limit: 10,
            })
            .unwrap();
        assert_eq!(
            early_through
                .iter()
                .map(|connection| connection.id.source_key)
                .collect::<Vec<_>>(),
            vec![100]
        );

        let late = store
            .query_network_connections(&NetworkConnectionQuery {
                session_id: Some(session_id),
                after: None,
                from: Some(UNIX_EPOCH + Duration::from_secs(220)),
                through: Some(UNIX_EPOCH + Duration::from_secs(250)),
                process_id: None,
                lifecycle: None,
                order: EventOrder::OldestFirst,
                limit: 10,
            })
            .unwrap();
        assert_eq!(
            late.iter()
                .map(|connection| connection.id.source_key)
                .collect::<Vec<_>>(),
            vec![300]
        );

        let ranking = store
            .query_network_process_ranking(&NetworkProcessRankingQuery {
                session_id: Some(session_id),
                from: Some(from_time),
                through: Some(through_time),
                limit: 10,
            })
            .unwrap();
        assert_eq!(
            ranking
                .iter()
                .map(|rank| rank.process_id)
                .collect::<Vec<_>>(),
            vec![Some(42), Some(45)]
        );
        assert_eq!(ranking[0].connection_count, 1);
        assert_eq!(ranking[0].transmitted_bytes, 3_000);
    }

    #[test]
    fn network_anomalies_use_persisted_connection_generations() {
        let directory = TempDirectory::new();
        let mut store = EventStore::open(directory.0.join("network-generation.sqlite3")).unwrap();
        let session_id = store
            .create_session("network generation identity", UNIX_EPOCH, None)
            .unwrap();
        let events = vec![
            network_event(10, NetworkEventKind::Attempt, 7),
            network_event(11, NetworkEventKind::Closed, 7),
            network_event(20, NetworkEventKind::Attempt, 7),
            network_event(21, NetworkEventKind::Reset, 7),
            network_event(22, NetworkEventKind::Reset, 7),
        ];
        store.insert_network_events(session_id, &events).unwrap();
        let connections = store
            .query_network_connections(&NetworkConnectionQuery {
                session_id: Some(session_id),
                after: None,
                from: None,
                through: None,
                process_id: None,
                lifecycle: None,
                order: EventOrder::OldestFirst,
                limit: 10,
            })
            .unwrap();
        // Persistence opens a new generation whenever the latest row is no
        // longer active, so the second Reset starts generation 3.
        assert_eq!(connections.len(), 3);
        assert_eq!(
            connections
                .iter()
                .map(|connection| connection.id.generation)
                .collect::<Vec<_>>(),
            vec![1, 2, 3]
        );
        let expected_ids = vec![connections[1].id.clone(), connections[2].id.clone()];

        let config = tracelens_network::NetworkAnalysisConfig {
            window: Duration::from_secs(10),
            connection_burst_threshold: 100,
            process_connection_burst_threshold: 100,
            failure_burst_threshold: 100,
            timeout_burst_threshold: 100,
            reset_burst_threshold: 2,
            throughput_bytes_per_second_threshold: u64::MAX,
        };
        let page = store
            .query_network_anomalies(&NetworkAnomalyQuery {
                session_id,
                from: UNIX_EPOCH + Duration::from_secs(20),
                through: UNIX_EPOCH + Duration::from_secs(30),
                process_id: Some(42),
                config,
                limit: 10,
            })
            .unwrap();
        assert!(!page.truncated);
        assert!(!page.event_scan_truncated);
        assert_eq!(page.scan_limit, MAX_NETWORK_ANOMALY_SCAN_EVENTS);
        let finding = page
            .anomalies
            .iter()
            .find(|anomaly| anomaly.kind == tracelens_network::NetworkAnomalyKind::ResetBurst)
            .expect("reset burst anomaly is reported");
        assert_eq!(finding.connection_ids, expected_ids);
        assert_eq!(
            finding
                .connection_ids
                .iter()
                .map(|id| id.generation)
                .collect::<Vec<_>>(),
            vec![2, 3]
        );
        assert_eq!(page.analyzed_event_count, 3);
    }

    #[test]
    fn network_anomaly_scan_is_bounded_and_reports_coverage_flags() {
        let directory = TempDirectory::new();
        let mut store = EventStore::open(directory.0.join("network-anomaly-scan.sqlite3")).unwrap();
        let session_id = store
            .create_session("network anomaly scan bounds", UNIX_EPOCH, None)
            .unwrap();
        let events = vec![
            network_event(1, NetworkEventKind::Attempt, 10),
            network_event(2, NetworkEventKind::Closed, 10),
            network_event(20, NetworkEventKind::Attempt, 10),
            network_event(21, NetworkEventKind::Reset, 10),
            network_event(22, NetworkEventKind::Reset, 10),
            network_event(50, NetworkEventKind::Attempt, 10),
            network_event(51, NetworkEventKind::Reset, 10),
            network_event(52, NetworkEventKind::Reset, 10),
        ];
        store.insert_network_events(session_id, &events).unwrap();
        let query = |limit: usize| NetworkAnomalyQuery {
            session_id,
            from: UNIX_EPOCH + Duration::from_secs(1),
            through: UNIX_EPOCH + Duration::from_secs(60),
            process_id: None,
            config: tracelens_network::NetworkAnalysisConfig {
                window: Duration::from_secs(5),
                connection_burst_threshold: 100,
                process_connection_burst_threshold: 100,
                failure_burst_threshold: 100,
                timeout_burst_threshold: 100,
                reset_burst_threshold: 2,
                throughput_bytes_per_second_threshold: u64::MAX,
            },
            limit,
        };

        let partial = store
            .query_network_anomalies_bounded(&query(10), 3)
            .unwrap();
        assert_eq!(partial.analyzed_event_count, 3);
        assert_eq!(partial.scan_limit, 3);
        assert!(partial.event_scan_truncated);
        assert!(!partial.anomalies_truncated);
        assert!(partial.truncated);
        assert!(partial.anomalies.is_empty());

        let complete = store
            .query_network_anomalies_bounded(&query(10), 8)
            .unwrap();
        assert_eq!(complete.analyzed_event_count, 8);
        assert!(!complete.event_scan_truncated);
        assert!(!complete.anomalies_truncated);
        assert!(!complete.truncated);
        assert_eq!(complete.anomalies.len(), 2);
        assert_eq!(
            complete
                .anomalies
                .iter()
                .map(|anomaly| anomaly
                    .connection_ids
                    .iter()
                    .map(|id| id.generation)
                    .collect::<Vec<_>>())
                .collect::<Vec<_>>(),
            vec![vec![2, 3], vec![4, 5]]
        );

        let limited = store.query_network_anomalies_bounded(&query(1), 8).unwrap();
        assert_eq!(limited.anomalies.len(), 1);
        assert!(limited.anomalies_truncated);
        assert!(!limited.event_scan_truncated);
        assert!(limited.truncated);

        assert!(
            store
                .query_network_anomalies_bounded(&query(10), 0)
                .is_err()
        );
    }

    #[test]
    fn file_activity_pages_preserve_missing_timestamps_and_unknown_processes() {
        let directory = TempDirectory::new();
        let mut store = EventStore::open(directory.0.join("file-pages.sqlite3")).unwrap();
        let session_id = store
            .create_session("file observations", UNIX_EPOCH, None)
            .unwrap();
        let mut first = usn_event(10, 0x100);
        first.timestamp = None;
        let second = usn_event(11, 0x200);
        assert_eq!(
            store
                .insert_file_activity(Some(session_id), &[first, second])
                .unwrap(),
            2
        );

        let page_one = store
            .query_file_activity(&FileActivityQuery {
                session_id: Some(session_id),
                after: None,
                from: None,
                through: None,
                process_id: None,
                operation: None,
                path_contains: None,
                file_identity: None,
                source: Some(FileActivitySource::UsnJournal),
                order: EventOrder::OldestFirst,
                limit: 1,
            })
            .unwrap();
        assert_eq!(page_one.len(), 1);
        assert_eq!(page_one[0].event.timestamp, None);
        assert_eq!(
            page_one[0].process_association,
            super::FileProcessAssociation::Unknown {
                reason: "source_does_not_identify_a_process".to_owned(),
            }
        );
        assert_eq!(page_one[0].event.operation, FileOperation::Created);

        let page_two = store
            .query_file_activity(&FileActivityQuery {
                session_id: Some(session_id),
                after: Some(FileActivityCursor {
                    timestamp: None,
                    activity_id: page_one[0].activity_id,
                }),
                from: None,
                through: None,
                process_id: None,
                operation: None,
                path_contains: None,
                file_identity: None,
                source: Some(FileActivitySource::UsnJournal),
                order: EventOrder::OldestFirst,
                limit: 1,
            })
            .unwrap();
        assert_eq!(page_two.len(), 1);
        assert_eq!(page_two[0].event.usn_change.as_ref().unwrap().usn, 11);
        assert_eq!(page_two[0].event.operation, FileOperation::Deleted);
        assert_eq!(
            page_two[0].event.semantic,
            ObservationSemantic::JournalChangeObserved
        );

        let rankings = store
            .query_file_activity_rankings(&FileActivityQuery {
                session_id: Some(session_id),
                after: None,
                from: None,
                through: None,
                process_id: None,
                operation: Some(FileOperation::Deleted),
                path_contains: None,
                file_identity: None,
                source: Some(FileActivitySource::UsnJournal),
                order: EventOrder::OldestFirst,
                limit: 10,
            })
            .unwrap();
        assert_eq!(rankings.len(), 1);
        assert_eq!(rankings[0].total_observations, 1);
        assert_eq!(rankings[0].write_observations, 0);
    }

    #[test]
    fn pairs_adjacent_usn_rename_names_across_query_pages() {
        let directory = TempDirectory::new();
        let mut store = EventStore::open(directory.0.join("usn-rename.sqlite3")).unwrap();
        let mut old_name = usn_event(20, 0x0000_1000);
        old_name.operation = FileOperation::Renamed;
        old_name.usn_change.as_mut().unwrap().name_utf16 = "before.txt".encode_utf16().collect();

        let mut new_name = usn_event(22, 0x0000_2000);
        new_name.operation = FileOperation::Renamed;
        let change = new_name.usn_change.as_mut().unwrap();
        change.name_utf16 = "after.txt".encode_utf16().collect();
        change.parent_file_id = volume_file_id(9);
        store
            .insert_file_activity(None, &[old_name, new_name])
            .unwrap();

        let first_page = store
            .query_file_activity(&FileActivityQuery {
                session_id: None,
                after: None,
                from: None,
                through: None,
                process_id: None,
                operation: None,
                path_contains: None,
                file_identity: None,
                source: Some(FileActivitySource::UsnJournal),
                order: EventOrder::OldestFirst,
                limit: 1,
            })
            .unwrap();
        let rename = first_page[0].rename_pair.as_ref().unwrap();
        assert_eq!(rename.old_usn, 20);
        assert_eq!(rename.new_usn, 22);
        assert_eq!(rename.old_name.as_deref(), Some("before.txt"));
        assert_eq!(rename.new_name.as_deref(), Some("after.txt"));
        assert!(rename.moved_between_directories);
    }

    #[test]
    fn does_not_pair_usn_rename_names_across_an_intervening_rename_record() {
        let directory = TempDirectory::new();
        let mut store = EventStore::open(directory.0.join("usn-rename-ambiguous.sqlite3")).unwrap();
        let mut old_one = usn_event(30, 0x0000_1000);
        old_one.operation = FileOperation::Renamed;
        let mut old_two = usn_event(31, 0x0000_1000);
        old_two.operation = FileOperation::Renamed;
        let mut new_name = usn_event(32, 0x0000_2000);
        new_name.operation = FileOperation::Renamed;
        store
            .insert_file_activity(None, &[old_one, old_two, new_name])
            .unwrap();

        let activities = store
            .query_file_activity(&FileActivityQuery {
                session_id: None,
                after: None,
                from: None,
                through: None,
                process_id: None,
                operation: None,
                path_contains: None,
                file_identity: None,
                source: Some(FileActivitySource::UsnJournal),
                order: EventOrder::OldestFirst,
                limit: 10,
            })
            .unwrap();
        assert!(activities[0].rename_pair.is_none());
        assert!(activities[1].rename_pair.is_some());
        assert!(activities[2].rename_pair.is_some());
    }

    #[test]
    fn persists_multiple_usn_reason_summary_without_losing_raw_mask() {
        let directory = TempDirectory::new();
        let mut store = EventStore::open(directory.0.join("usn-multiple-reasons.sqlite3")).unwrap();
        let reason_bits = 0x0000_0100 | 0x0000_0002 | 0x0000_8000;
        let mut event = usn_event(40, reason_bits);
        event.operation = FileOperation::MultipleChangeReasons;
        store.insert_file_activity(None, &[event]).unwrap();
        let rows = store
            .query_file_activity(&FileActivityQuery {
                session_id: None,
                after: None,
                from: None,
                through: None,
                process_id: None,
                operation: None,
                path_contains: None,
                file_identity: None,
                source: Some(FileActivitySource::UsnJournal),
                order: EventOrder::OldestFirst,
                limit: 10,
            })
            .unwrap();
        assert_eq!(
            rows[0].event.operation,
            FileOperation::MultipleChangeReasons
        );
        assert_eq!(
            rows[0].event.usn_change.as_ref().unwrap().reason_bits,
            reason_bits
        );
    }

    #[test]
    fn usn_batch_deduplicates_replay_and_advances_cursor_with_rows() {
        let directory = TempDirectory::new();
        let mut store = EventStore::open(directory.0.join("usn-replay.sqlite3")).unwrap();
        let session_id = store
            .create_session("journal replay", UNIX_EPOCH, None)
            .unwrap();
        let state = usn_state(12);
        let batch = [usn_event(12, 0x0000_0001)];
        assert_eq!(
            store
                .insert_usn_batch_and_advance(Some(session_id), &state, &batch)
                .unwrap(),
            1
        );
        assert_eq!(
            store.get_usn_journal_state(&state.volume_id).unwrap(),
            Some(state.clone())
        );
        assert_eq!(
            store
                .insert_usn_batch_and_advance(Some(session_id), &state, &batch)
                .unwrap(),
            0
        );
        let count: i64 = store
            .connection
            .query_row(
                "SELECT COUNT(*) FROM file_activity WHERE source = 2",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(count, 1);
    }

    #[test]
    fn failed_usn_cursor_write_rolls_back_its_file_records() {
        let directory = TempDirectory::new();
        let mut store = EventStore::open(directory.0.join("usn-atomic.sqlite3")).unwrap();
        let session_id = store
            .create_session("atomic journal batch", UNIX_EPOCH, None)
            .unwrap();
        store
            .connection
            .execute_batch(
                "CREATE TRIGGER fail_usn_state BEFORE INSERT ON usn_journal_state
                 BEGIN SELECT RAISE(ABORT, 'forced checkpoint failure'); END;",
            )
            .unwrap();
        let state = usn_state(12);
        assert!(
            store
                .insert_usn_batch_and_advance(Some(session_id), &state, &[usn_event(12, 0x100)])
                .is_err()
        );
        let count: i64 = store
            .connection
            .query_row("SELECT COUNT(*) FROM file_activity", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 0);
        assert_eq!(store.get_usn_journal_state(&state.volume_id).unwrap(), None);
    }

    #[test]
    fn reopening_marks_unfinished_sessions_interrupted_and_keeps_committed_rows() {
        let directory = TempDirectory::new();
        let database_path = directory.0.join("recovery.sqlite3");
        if let Some(path) = std::env::var_os("TRACELENS_STORAGE_CRASH_HELPER") {
            let database_path = PathBuf::from(path);
            let mut store = EventStore::open(&database_path).unwrap();
            let session_id = store
                .create_session("abrupt process exit", UNIX_EPOCH, None)
                .unwrap();
            store.insert_events(session_id, &[event(1, 9)]).unwrap();
            store
                .insert_usn_batch_and_advance(
                    Some(session_id),
                    &usn_state(12),
                    &[usn_event(12, 0x100)],
                )
                .unwrap();
            std::process::exit(0);
        }
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("--exact")
            .arg("store::tests::reopening_marks_unfinished_sessions_interrupted_and_keeps_committed_rows")
            .arg("--nocapture")
            .env("TRACELENS_STORAGE_CRASH_HELPER", &database_path)
            .status()
            .unwrap();
        assert!(child.success(), "crash helper process failed with {child}");

        let store = EventStore::open(&database_path).unwrap();
        let session = store.get_session(1).unwrap();
        assert_eq!(session.state, SessionState::Interrupted);
        assert_eq!(session.event_count, 1);
        assert!(session.last_error.is_some());
        let file_count: i64 = store
            .connection
            .query_row("SELECT COUNT(*) FROM file_activity", [], |row| row.get(0))
            .unwrap();
        assert_eq!(file_count, 1);
        assert_eq!(
            store
                .get_usn_journal_state("\\\\?\\Volume{storage-test}\\")
                .unwrap()
                .unwrap()
                .last_read_usn,
            12
        );
    }

    #[test]
    fn query_limit_is_bounded_and_missing_sessions_are_reported() {
        let directory = TempDirectory::new();
        let store = EventStore::open(directory.0.join("limits.sqlite3")).unwrap();
        let error = store
            .query_events(&EventQuery {
                session_id: 77,
                after: None,
                from: None,
                through: None,
                process_id: None,
                order: EventOrder::OldestFirst,
                limit: 0,
            })
            .unwrap_err();
        assert!(matches!(error, StorageError::InvalidInput(_)));
        assert!(matches!(
            store.get_session(77),
            Err(StorageError::SessionNotFound(77))
        ));
    }

    #[test]
    fn session_keyset_pages_keep_stable_order_for_matching_start_times() {
        let directory = TempDirectory::new();
        let mut store = EventStore::open(directory.0.join("session-pages.sqlite3")).unwrap();
        let started_at = UNIX_EPOCH + Duration::from_secs(500);
        let first = store.create_session("first", started_at, None).unwrap();
        let second = store.create_session("second", started_at, None).unwrap();
        let third = store.create_session("third", started_at, None).unwrap();

        let page_one = store.list_sessions_page(None, 2).unwrap();
        assert_eq!(
            page_one
                .iter()
                .map(|session| session.session_id)
                .collect::<Vec<_>>(),
            [third, second]
        );
        let cursor = SessionCursor {
            started_at: page_one[1].started_at,
            session_id: page_one[1].session_id,
        };
        let page_two = store.list_sessions_page(Some(cursor), 2).unwrap();
        assert_eq!(page_two.len(), 1);
        assert_eq!(page_two[0].session_id, first);
    }

    #[test]
    fn terminal_sessions_reject_late_events_and_duplicate_finish() {
        let directory = TempDirectory::new();
        let mut store = EventStore::open(directory.0.join("terminal.sqlite3")).unwrap();
        let session_id = store
            .create_session("terminal state", UNIX_EPOCH, None)
            .unwrap();
        store
            .finish_session(
                session_id,
                SessionState::Completed,
                UNIX_EPOCH + Duration::from_secs(1),
                &SessionStatistics::default(),
            )
            .unwrap();

        assert!(matches!(
            store.insert_events(session_id, &[event(2, 9)]),
            Err(StorageError::SessionNotRecording {
                session_id: id,
                state
            }) if id == session_id && state == "completed"
        ));
        assert!(matches!(
            store.finish_session(
                session_id,
                SessionState::Failed,
                UNIX_EPOCH + Duration::from_secs(2),
                &SessionStatistics::default(),
            ),
            Err(StorageError::SessionNotRecording {
                session_id: id,
                state
            }) if id == session_id && state == "completed"
        ));
        assert_eq!(store.get_session(session_id).unwrap().event_count, 0);
    }

    #[test]
    fn database_open_is_exclusive_and_lock_releases_on_drop() {
        let directory = TempDirectory::new();
        let database_path = directory.0.join("exclusive.sqlite3");
        let store = EventStore::open(&database_path).unwrap();
        assert!(matches!(
            EventStore::open(&database_path),
            Err(StorageError::DatabaseInUse(path)) if path == database_path
        ));
        drop(store);
        EventStore::open(&database_path).unwrap();
    }
}
