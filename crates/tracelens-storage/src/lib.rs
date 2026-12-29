//! Persistent trace sessions and bounded SQLite event ingestion.
//!
//! Synchronous database methods are intended for storage worker threads. Desktop
//! code should submit work to a background [`StorageService`] and poll its replies.

mod etl;
mod service;
mod store;

pub use store::knowledge::{
    DiagnosticHistoryQuery, KnowledgeCandidate, KnowledgeCandidateOrigin, KnowledgeCaseQuery,
    KnowledgeCursor, MAX_KNOWLEDGE_PAGE_SIZE, NewDiagnosticHistory, NewKnowledgeCase,
    NewKnowledgeExport, StoredDiagnosticHistory, StoredKnowledgeCase, StoredKnowledgeExport,
    UpdateDiagnosticHistory, UserConfirmedCause,
};

pub use etl::{EtlReplayStats, import_etl_file};
pub use service::{
    IngestError, MetricIngestError, MetricSourceFactory, MetricStorageStats,
    NetworkCollectorLiveStatus, NetworkIngestError, NetworkStorageStats, StorageService,
    StorageServiceOptions, StorageStats, StorageWorkerError, UsnJournalSyncResult,
};
pub use store::{
    AnalysisSummary, BurstCursor, BurstQuery, DiagnosticTaskCursor, DiagnosticTaskState,
    DiagnosticTaskUpdate, EventCursor, EventOrder, EventQuery, EventStore, FileActivityCursor,
    FileActivityQuery, FileActivityRank, FileProcessAssociation, MAX_QUERY_PAGE_SIZE, MetricCursor,
    MetricOrder, MetricQuery, MonitorRunState, NetworkAnomalyPage, NetworkAnomalyQuery,
    NetworkCollectionStatistics, NetworkConnectionCursor, NetworkConnectionQuery,
    NetworkEventCursor, NetworkEventQuery, NetworkProcessRank, NetworkProcessRankingQuery,
    ProcessInstanceCursor, ProcessInstanceQuery, ProfileSampleCursor, ProfileSampleQuery,
    ProfilerRunState, RelationCursor, RelationQuery, SessionCursor, SessionState,
    SessionStatistics, StoredDiagnosticTask, StoredEvent, StoredFileActivity, StoredFileRenamePair,
    StoredMetricSample, StoredMonitorRun, StoredNetworkConnection, StoredNetworkEvent,
    StoredProfileSample, StoredProfilerRun, StoredSession, StoredUsnJournalState,
    UnmatchedExitQuery, UsnContinuityStatus,
};
pub use tracelens_correlation::{
    ALGORITHM_VERSION as PROCESS_ANALYSIS_ALGORITHM_VERSION, ConfidenceLevel,
    PROCESS_START_BURST_ALGORITHM_VERSION, ParentResolution, ProcessAnalysis, ProcessEventRecord,
    ProcessInstance, ProcessInstanceId, ProcessStartBurst, Relation, RelationType,
    UnmatchedExitReason, UnmatchedProcessExit,
};

/// Errors reported by SQLite storage, queueing, ETL replay, or session management.
#[derive(Debug)]
pub enum StorageError {
    Sqlite {
        context: &'static str,
        source: rusqlite::Error,
    },
    Io(String),
    InvalidInput(String),
    Configuration(String),
    DatabaseInUse(std::path::PathBuf),
    CorruptData(String),
    SessionNotFound(i64),
    SessionNotRecording {
        session_id: i64,
        state: String,
    },
    WorkerStopped,
    Etw(String),
    Etl(String),
    AnalysisCancelled,
    AnalysisAlreadyRunning,
    Analysis(String),
}

impl StorageError {
    fn sqlite(context: &'static str, source: rusqlite::Error) -> Self {
        Self::Sqlite { context, source }
    }
}

impl std::fmt::Display for StorageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Sqlite { context, source } => write!(f, "{context}: {source}"),
            Self::Io(message) => write!(f, "storage I/O error: {message}"),
            Self::InvalidInput(message) => write!(f, "invalid storage input: {message}"),
            Self::Configuration(message) => write!(f, "storage configuration error: {message}"),
            Self::DatabaseInUse(path) => write!(
                f,
                "trace database is already open by another TraceLens process: {}",
                path.display()
            ),
            Self::CorruptData(message) => write!(f, "corrupt persisted data: {message}"),
            Self::SessionNotFound(session_id) => {
                write!(f, "trace session {session_id} does not exist")
            }
            Self::SessionNotRecording { session_id, state } => write!(
                f,
                "trace session {session_id} is {state} and does not accept events"
            ),
            Self::WorkerStopped => f.write_str("storage worker has stopped"),
            Self::Etw(message) => write!(f, "ETW collection error: {message}"),
            Self::Etl(message) => write!(f, "ETL replay error: {message}"),
            Self::AnalysisCancelled => f.write_str("historical process analysis was cancelled"),
            Self::AnalysisAlreadyRunning => {
                f.write_str("a historical analysis task is already running")
            }
            Self::Analysis(message) => write!(f, "process analysis error: {message}"),
        }
    }
}

impl std::error::Error for StorageError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Sqlite { source, .. } => Some(source),
            _ => None,
        }
    }
}
