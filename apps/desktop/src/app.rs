use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime};

use eframe::egui;
use serde::{Deserialize, Serialize};
use tracelens_analysis::performance::{
    self as performance, ComparisonIssue, CpuScope, CpuScopeSummary, CpuUsageSample,
    DiskObservedRateSample, DiskObservedRateSummary, DistributionSummary, MemoryKind, MemorySample,
    MemoryTrend, PerformanceError, ProcessCpuTimeSample, ProcessCpuTimeSummary, RecordingIntegrity,
    RecordingMetadata, TimeInterval,
};
use tracelens_collector::CollectorId;
use tracelens_correlation::{
    ProcessInstance, ProcessStartBurst, Relation, RelationType, UnmatchedExitReason,
    UnmatchedProcessExit,
};
use tracelens_filesystem::FileOperation;
use tracelens_metrics::{CollectionStatus, MetricSource, MetricType};
#[cfg(not(windows))]
use tracelens_metrics::{MetricGroup, MetricSample};
use tracelens_model::{ProcessAction, ProcessEvent, TraceEventKind};
use tracelens_network::{
    ConfidenceLevel as NetworkConfidence, NetworkAnalysisConfig, NetworkAnomalyKind,
    NetworkEventKind, ProcessAttribution as NetworkProcessAttribution, TemporalEvidence,
    attach_temporal_evidence,
};
#[cfg(windows)]
use tracelens_platform_windows::WindowsMetricSource;
use tracelens_storage::{
    AnalysisSummary, BurstCursor, BurstQuery, EventCursor, EventOrder, EventQuery,
    FileActivityCursor, FileActivityQuery, FileActivityRank, MetricOrder, MetricQuery,
    MonitorRunState, NetworkAnomalyPage, NetworkAnomalyQuery, NetworkCollectorLiveStatus,
    NetworkConnectionCursor, NetworkConnectionQuery, NetworkEventCursor, NetworkEventQuery,
    NetworkProcessRank, NetworkProcessRankingQuery, ProcessInstanceCursor, ProcessInstanceQuery,
    RelationCursor, RelationQuery, SessionCursor, SessionState, StorageService,
    StorageServiceOptions, StorageStats, StoredEvent, StoredFileActivity, StoredMetricSample,
    StoredMonitorRun, StoredNetworkConnection, StoredNetworkEvent, StoredSession,
    StoredUsnJournalState, UnmatchedExitQuery, UsnJournalSyncResult,
};

use crate::data_sources::{DataSourcesAction, DataSourcesCenter};
use crate::theme::{ThemeMode, ThemeSettings};

const EVENT_PAGE_SIZE: usize = 200;
const MAX_RETAINED_EVENTS: usize = 600;
const SESSION_PAGE_SIZE: usize = 100;
const MAX_RETAINED_SESSIONS: usize = 600;
const METRIC_QUERY_LIMIT: usize = 4_000;
const ANALYSIS_PAGE_SIZE: usize = 100;
const MAX_ANALYSIS_ROWS: usize = 600;
const FILE_ACTIVITY_PAGE_SIZE: usize = 100;
const MAX_RETAINED_FILE_ACTIVITY: usize = 600;
const FILE_RANKING_LIMIT: usize = 50;
const NETWORK_PAGE_SIZE: usize = 200;
const NETWORK_RANKING_LIMIT: usize = 50;
const NETWORK_ANOMALY_LIMIT: usize = 100;
const REFRESH_INTERVAL: Duration = Duration::from_secs(2);
const METRIC_REFRESH_INTERVAL: Duration = Duration::from_secs(2);

pub(crate) type SharedStorage = Arc<Mutex<Option<StorageService>>>;
pub(crate) type StartupWorker = Arc<Mutex<Option<JoinHandle<()>>>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
enum Page {
    #[default]
    Dashboard,
    ProcessExplorer,
    EventExplorer,
    Timeline,
    Sessions,
    SystemMonitor,
    NetworkLab,
    PerformanceLab,
    AdvancedProfiler,
    AdvancedAnalysis,
    FileSystem,
    DataSources,
    Diagnostics,
    KnowledgeBase,
    AiAssistant,
    PluginManager,
    Settings,
}

type PageNavEntry = (Page, &'static str, &'static str);
type PageNavGroup = (&'static str, &'static [PageNavEntry]);

impl Page {
    const GROUPS: [PageNavGroup; 6] = [
        (
            "Overview",
            &[
                (Self::Dashboard, "Dashboard", "⌂"),
                (Self::SystemMonitor, "System Monitor", "◉"),
            ],
        ),
        (
            "Explore",
            &[
                (Self::Timeline, "Timeline", "◷"),
                (Self::EventExplorer, "Event Explorer", "≡"),
                (Self::ProcessExplorer, "Process Explorer", "▣"),
                (Self::FileSystem, "File System", "▧"),
                (Self::NetworkLab, "Network Lab", "⌁"),
                (Self::Sessions, "Sessions", "▤"),
            ],
        ),
        (
            "Diagnostics",
            &[
                (Self::Diagnostics, "Diagnostics", "⚕"),
                (Self::PerformanceLab, "Performance Lab", "▥"),
                (Self::AdvancedProfiler, "Advanced Profiler", "⌁"),
                (Self::AdvancedAnalysis, "Advanced Analysis", "⌘"),
            ],
        ),
        (
            "Automation",
            &[(Self::PluginManager, "Plugin Manager", "⬢")],
        ),
        (
            "Intelligence",
            &[
                (Self::AiAssistant, "AI Assistant", "✦"),
                (Self::KnowledgeBase, "Knowledge Base", "▤"),
            ],
        ),
        (
            "System",
            &[
                (Self::DataSources, "Data Sources", "◌"),
                (Self::Settings, "Settings", "⚙"),
            ],
        ),
    ];

    const ALL: [(Self, &'static str, &'static str); 17] = [
        (Self::Dashboard, "Dashboard", "⌂"),
        (Self::ProcessExplorer, "Process Explorer", "▣"),
        (Self::EventExplorer, "Event Explorer", "≡"),
        (Self::Timeline, "Timeline", "◷"),
        (Self::Sessions, "Sessions", "▤"),
        (Self::SystemMonitor, "System Monitor", "◉"),
        (Self::NetworkLab, "Network Lab", "⌁"),
        (Self::PerformanceLab, "Performance Lab", "▥"),
        (Self::AdvancedProfiler, "Advanced Profiler", "⌁"),
        (Self::AdvancedAnalysis, "Advanced Analysis", "⌘"),
        (Self::FileSystem, "File System", "▧"),
        (Self::DataSources, "Data Sources", "◌"),
        (Self::Diagnostics, "Diagnostics", "⚕"),
        (Self::KnowledgeBase, "Knowledge Base", "▤"),
        (Self::AiAssistant, "AI Assistant", "✦"),
        (Self::PluginManager, "Plugin Manager", "⬢"),
        (Self::Settings, "Settings", "⚙"),
    ];

    fn label(self) -> &'static str {
        Self::ALL
            .iter()
            .find_map(|(page, label, _)| (*page == self).then_some(*label))
            .unwrap_or("Dashboard")
    }

    fn search(query: &str) -> Vec<PageNavEntry> {
        let query = query.trim().to_lowercase();
        Self::ALL
            .into_iter()
            .filter(|(page, label, _)| {
                query.is_empty()
                    || label.to_lowercase().contains(&query)
                    || format!("{page:?}").to_lowercase().contains(&query)
            })
            .collect()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct UiPreferences {
    theme: ThemeSettings,
    page: Page,
    recent_pages: Vec<Page>,
}

impl UiPreferences {
    fn normalized(mut self) -> Self {
        let mut recent_pages = vec![self.page];
        for page in self.recent_pages {
            if !recent_pages.contains(&page) {
                recent_pages.push(page);
            }
            if recent_pages.len() == 5 {
                break;
            }
        }
        self.recent_pages = recent_pages;
        self
    }
}

impl Default for UiPreferences {
    fn default() -> Self {
        Self {
            theme: ThemeSettings::default(),
            page: Page::Dashboard,
            recent_pages: vec![Page::Dashboard],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum TimeWindow {
    FifteenMinutes,
    OneHour,
    #[default]
    TwentyFourHours,
    SevenDays,
    All,
}

impl TimeWindow {
    const ALL: [(Self, &'static str); 5] = [
        (Self::FifteenMinutes, "Last 15 minutes"),
        (Self::OneHour, "Last hour"),
        (Self::TwentyFourHours, "Last 24 hours"),
        (Self::SevenDays, "Last 7 days"),
        (Self::All, "All time"),
    ];

    fn from(self) -> Option<SystemTime> {
        let duration = match self {
            Self::FifteenMinutes => Duration::from_secs(15 * 60),
            Self::OneHour => Duration::from_secs(60 * 60),
            Self::TwentyFourHours => Duration::from_secs(24 * 60 * 60),
            Self::SevenDays => Duration::from_secs(7 * 24 * 60 * 60),
            Self::All => return None,
        };
        SystemTime::now().checked_sub(duration)
    }
}

type SessionListReply = Receiver<Result<Vec<StoredSession>, tracelens_storage::StorageError>>;
type EventPageReply = Receiver<Result<Vec<StoredEvent>, tracelens_storage::StorageError>>;
type SessionReply = Receiver<Result<StoredSession, tracelens_storage::StorageError>>;

enum SessionAction {
    Start,
    Stop(i64),
}

#[derive(Debug, Clone, Copy)]
enum MetricRunAction {
    Start,
    Stop(i64),
}

type MonitorRunsReply = Receiver<Result<Vec<StoredMonitorRun>, tracelens_storage::StorageError>>;
type MetricSamplesReply =
    Receiver<Result<Vec<StoredMetricSample>, tracelens_storage::StorageError>>;
type MonitorRunReply = Receiver<Result<StoredMonitorRun, tracelens_storage::StorageError>>;
type ProcessAnalysisReply = Receiver<Result<AnalysisSummary, tracelens_storage::StorageError>>;
type ProcessInstancePageReply =
    Receiver<Result<Vec<ProcessInstance>, tracelens_storage::StorageError>>;
type RelationPageReply = Receiver<Result<Vec<Relation>, tracelens_storage::StorageError>>;
type BurstPageReply = Receiver<Result<Vec<ProcessStartBurst>, tracelens_storage::StorageError>>;
type UnmatchedExitPageReply =
    Receiver<Result<Vec<UnmatchedProcessExit>, tracelens_storage::StorageError>>;
type FileActivityPageReply =
    Receiver<Result<Vec<StoredFileActivity>, tracelens_storage::StorageError>>;
type FileActivityRankReply =
    Receiver<Result<Vec<FileActivityRank>, tracelens_storage::StorageError>>;
type UsnJournalStatesReply =
    Receiver<Result<Vec<StoredUsnJournalState>, tracelens_storage::StorageError>>;
type UsnJournalSyncReply = Receiver<Result<UsnJournalSyncResult, tracelens_storage::StorageError>>;
type EventLookupReply = Receiver<Result<Option<StoredEvent>, tracelens_storage::StorageError>>;
type PerformanceAnalysisReply = Receiver<Result<PerformanceLabResult, String>>;
type PerformanceExportReply = Receiver<Result<PathBuf, String>>;
type NetworkEventsReply =
    Receiver<Result<Vec<StoredNetworkEvent>, tracelens_storage::StorageError>>;
type NetworkConnectionsReply =
    Receiver<Result<Vec<StoredNetworkConnection>, tracelens_storage::StorageError>>;
type NetworkRankingReply =
    Receiver<Result<Vec<NetworkProcessRank>, tracelens_storage::StorageError>>;
type NetworkAnomaliesReply = Receiver<Result<NetworkAnomalyPage, tracelens_storage::StorageError>>;
type NetworkCollectionStatsReply = Receiver<
    Result<Option<tracelens_storage::NetworkCollectionStatistics>, tracelens_storage::StorageError>,
>;

#[derive(Default)]
struct NetworkLabState {
    session_id: Option<i64>,
    event_reply: Option<(bool, NetworkEventsReply)>,
    events: Vec<StoredNetworkEvent>,
    event_cursor: Option<NetworkEventCursor>,
    events_has_more: bool,
    connection_reply: Option<(bool, NetworkConnectionsReply)>,
    connections: Vec<StoredNetworkConnection>,
    connection_cursor: Option<NetworkConnectionCursor>,
    connections_has_more: bool,
    ranking_reply: Option<NetworkRankingReply>,
    ranking: Vec<NetworkProcessRank>,
    anomaly_reply: Option<NetworkAnomaliesReply>,
    anomalies: Option<NetworkAnomalyPage>,
    collection_stats_reply: Option<NetworkCollectionStatsReply>,
    collection_stats: Option<tracelens_storage::NetworkCollectionStatistics>,
    live_status: Option<NetworkCollectorLiveStatus>,
    query_loaded: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PerformanceRequestKey {
    run_id: i64,
    time_window: TimeWindow,
    process_id: Option<u32>,
    sample_generation: u64,
}

struct PerformanceAnalysisTask {
    key: PerformanceRequestKey,
    cancellation: performance::CancellationToken,
    reply: PerformanceAnalysisReply,
}

#[derive(Debug, Clone, Serialize)]
struct ProcessIoSummary {
    process_id: u32,
    process_creation_time_100ns: u64,
    interval: TimeInterval,
    read_bytes_per_second: Option<DistributionSummary>,
    write_bytes_per_second: Option<DistributionSummary>,
    source_ids: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
struct PerformanceLabResult {
    input_sample_count: usize,
    available_sample_count: usize,
    unavailable_sample_count: usize,
    cpu_summaries: Vec<CpuScopeSummary>,
    process_cpu_time_summaries: Vec<ProcessCpuTimeSummary>,
    memory_trends: Vec<MemoryTrend>,
    disk_observed_rates: Vec<DiskObservedRateSummary>,
    process_io_summaries: Vec<ProcessIoSummary>,
}

pub struct TraceLensApp {
    page: Page,
    theme: ThemeMode,
    accent_rgb: [u8; 3],
    command_open: bool,
    command_query: String,
    command_focus_requested: bool,
    recent_pages: Vec<Page>,
    service: SharedStorage,
    startup: Option<Receiver<Result<(), String>>>,
    startup_error: Option<String>,
    database_path: PathBuf,
    etl_directory: PathBuf,
    sessions: Vec<StoredSession>,
    sessions_reply: Option<(bool, SessionListReply)>,
    sessions_refresh_requested: bool,
    session_cursor: Option<SessionCursor>,
    sessions_page_count: usize,
    has_more_sessions: bool,
    events_reply: Option<EventPageReply>,
    session_action_reply: Option<(SessionAction, SessionReply)>,
    selected_session_id: Option<i64>,
    events: Vec<StoredEvent>,
    event_cursor: Option<EventCursor>,
    event_page_count: usize,
    event_query_loaded: bool,
    has_more_events: bool,
    selected_event_id: Option<i64>,
    time_window: TimeWindow,
    process_filter: String,
    stats: StorageStats,
    last_refresh: Instant,
    last_status_text: String,
    error_message: Option<String>,
    info_message: Option<String>,
    monitor_runs: Vec<StoredMonitorRun>,
    monitor_runs_reply: Option<MonitorRunsReply>,
    monitor_action_reply: Option<(MetricRunAction, MonitorRunReply)>,
    metric_samples_reply: Option<MetricSamplesReply>,
    process_metric_samples_reply: Option<MetricSamplesReply>,
    selected_monitor_run_id: Option<i64>,
    metric_samples: Vec<StoredMetricSample>,
    process_metric_samples: Vec<StoredMetricSample>,
    process_metric_query_loaded: bool,
    metric_time_window: TimeWindow,
    comparison_baseline_run_id: Option<i64>,
    last_metric_refresh: Instant,
    metric_query_loaded: bool,
    metric_process_filter: String,
    performance_analysis_task: Option<PerformanceAnalysisTask>,
    performance_analysis: Option<(PerformanceRequestKey, PerformanceLabResult)>,
    performance_analysis_cancelled: Option<PerformanceRequestKey>,
    performance_sample_generation: u64,
    performance_export_reply: Option<PerformanceExportReply>,
    network_lab: NetworkLabState,
    process_analysis_reply: Option<(i64, ProcessAnalysisReply)>,
    process_analysis_cancel: Option<Arc<AtomicBool>>,
    analysis_summary: Option<AnalysisSummary>,
    process_instances_reply: Option<(bool, ProcessInstancePageReply)>,
    process_instances: Vec<ProcessInstance>,
    process_instance_cursor: Option<ProcessInstanceCursor>,
    process_instances_has_more: bool,
    relations_reply: Option<(bool, RelationPageReply)>,
    relations: Vec<Relation>,
    relation_cursor: Option<RelationCursor>,
    relations_has_more: bool,
    bursts_reply: Option<(bool, BurstPageReply)>,
    bursts: Vec<ProcessStartBurst>,
    burst_cursor: Option<BurstCursor>,
    bursts_has_more: bool,
    unmatched_exits_reply: Option<(bool, UnmatchedExitPageReply)>,
    unmatched_exits: Vec<UnmatchedProcessExit>,
    unmatched_exit_cursor: Option<i64>,
    unmatched_exits_has_more: bool,
    file_activity_reply: Option<(u64, bool, FileActivityPageReply)>,
    file_activity: Vec<StoredFileActivity>,
    file_activity_cursor: Option<FileActivityCursor>,
    file_activity_has_more: bool,
    file_activity_generation: u64,
    file_activity_debounce_until: Option<Instant>,
    file_activity_session_id: Option<i64>,
    file_activity_time_window: TimeWindow,
    file_activity_process_filter: String,
    file_activity_search: String,
    file_activity_type_filter: String,
    selected_file_activity_id: Option<i64>,
    file_activity_rank_reply: Option<(u64, FileActivityRankReply)>,
    file_activity_rankings: Vec<FileActivityRank>,
    usn_journal_states_reply: Option<UsnJournalStatesReply>,
    usn_journal_states: Vec<StoredUsnJournalState>,
    usn_journal_sync_reply: Option<UsnJournalSyncReply>,
    usn_volume_root: String,
    selected_source_event_id: Option<i64>,
    event_lookup_reply: Option<(i64, i64, EventLookupReply)>,
    source_event_detail: Option<(i64, StoredEvent)>,
    analysis_time_window: TimeWindow,
    analysis_process_filter: String,
    show_process_lifecycle_relations: bool,
    show_parent_child_relations: bool,
    expanded_process_instance_ids: Vec<String>,
    diagnostics: crate::diagnostics::DiagnosticsCenter,
    knowledge: crate::knowledge::KnowledgeCenter,
    assistant: crate::assistant::AssistantCenter,
    plugins: crate::diagnostic_plugins::PluginManagerCenter,
    assistant_evidence_focus: Option<tracelens_assistant::EvidenceRecord>,
    data_sources: DataSourcesCenter,
    profiler: crate::profiler::ProfilerCenter,
    retention_reply: Option<Receiver<Result<(), tracelens_storage::StorageError>>>,
}

impl TraceLensApp {
    pub fn new(
        _creation_context: &eframe::CreationContext<'_>,
        service: SharedStorage,
        startup_worker: StartupWorker,
    ) -> Self {
        let preferences = _creation_context
            .storage
            .and_then(|storage| eframe::get_value::<UiPreferences>(storage, "tracelens.ui"))
            .map(UiPreferences::normalized)
            .unwrap_or_default();
        let (database_path, etl_directory) = storage_paths();
        let (sender, receiver) = mpsc::sync_channel(1);
        let worker_sender = sender.clone();
        let startup_database = database_path.clone();
        let startup_etl = etl_directory.clone();
        let startup_service = Arc::clone(&service);
        let worker = thread::Builder::new()
            .name("tracelens-storage-startup".to_owned())
            .spawn(move || {
                match StorageService::start(StorageServiceOptions::new(
                    startup_database,
                    startup_etl,
                )) {
                    Ok(storage) => {
                        let mut service = startup_service
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        *service = Some(storage);
                        let _ = worker_sender.send(Ok(()));
                    }
                    Err(error) => {
                        let _ = worker_sender.send(Err(error.to_string()));
                    }
                }
            });
        match worker {
            Ok(worker) => {
                let mut startup_worker = startup_worker
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                *startup_worker = Some(worker);
            }
            Err(error) => {
                let _ = sender.send(Err(format!("spawn storage startup worker: {error}")));
            }
        }

        let diagnostics = crate::diagnostics::DiagnosticsCenter::new(Arc::clone(&service));
        let knowledge = crate::knowledge::KnowledgeCenter::new(Arc::clone(&service));
        let assistant = crate::assistant::AssistantCenter::new(Arc::clone(&service));
        Self {
            page: preferences.page,
            theme: preferences.theme.mode,
            accent_rgb: preferences.theme.accent_rgb,
            command_open: false,
            command_query: String::new(),
            command_focus_requested: false,
            recent_pages: preferences.recent_pages,
            service,
            startup: Some(receiver),
            startup_error: None,
            database_path,
            etl_directory,
            sessions: Vec::new(),
            sessions_reply: None,
            sessions_refresh_requested: false,
            session_cursor: None,
            sessions_page_count: 0,
            has_more_sessions: false,
            events_reply: None,
            session_action_reply: None,
            selected_session_id: None,
            events: Vec::new(),
            event_cursor: None,
            event_page_count: 0,
            event_query_loaded: false,
            has_more_events: false,
            selected_event_id: None,
            time_window: TimeWindow::default(),
            process_filter: String::new(),
            stats: StorageStats::default(),
            last_refresh: Instant::now(),
            last_status_text: "Opening trace history…".to_owned(),
            error_message: None,
            info_message: None,
            monitor_runs: Vec::new(),
            monitor_runs_reply: None,
            monitor_action_reply: None,
            metric_samples_reply: None,
            process_metric_samples_reply: None,
            selected_monitor_run_id: None,
            metric_samples: Vec::new(),
            process_metric_samples: Vec::new(),
            process_metric_query_loaded: true,
            metric_time_window: TimeWindow::FifteenMinutes,
            comparison_baseline_run_id: None,
            last_metric_refresh: Instant::now(),
            metric_query_loaded: false,
            metric_process_filter: String::new(),
            performance_analysis_task: None,
            performance_analysis: None,
            performance_analysis_cancelled: None,
            performance_sample_generation: 0,
            performance_export_reply: None,
            network_lab: NetworkLabState::default(),
            process_analysis_reply: None,
            process_analysis_cancel: None,
            analysis_summary: None,
            process_instances_reply: None,
            process_instances: Vec::new(),
            process_instance_cursor: None,
            process_instances_has_more: false,
            relations_reply: None,
            relations: Vec::new(),
            relation_cursor: None,
            relations_has_more: false,
            bursts_reply: None,
            bursts: Vec::new(),
            burst_cursor: None,
            bursts_has_more: false,
            unmatched_exits_reply: None,
            unmatched_exits: Vec::new(),
            unmatched_exit_cursor: None,
            unmatched_exits_has_more: false,
            file_activity_reply: None,
            file_activity: Vec::new(),
            file_activity_cursor: None,
            file_activity_has_more: false,
            file_activity_generation: 0,
            file_activity_debounce_until: None,
            file_activity_session_id: None,
            file_activity_time_window: TimeWindow::TwentyFourHours,
            file_activity_process_filter: String::new(),
            file_activity_search: String::new(),
            file_activity_type_filter: String::new(),
            selected_file_activity_id: None,
            file_activity_rank_reply: None,
            file_activity_rankings: Vec::new(),
            usn_journal_states_reply: None,
            usn_journal_states: Vec::new(),
            usn_journal_sync_reply: None,
            usn_volume_root: String::new(),
            selected_source_event_id: None,
            event_lookup_reply: None,
            source_event_detail: None,
            analysis_time_window: TimeWindow::TwentyFourHours,
            analysis_process_filter: String::new(),
            show_process_lifecycle_relations: true,
            show_parent_child_relations: true,
            expanded_process_instance_ids: Vec::new(),
            diagnostics,
            knowledge,
            assistant,
            plugins: crate::diagnostic_plugins::PluginManagerCenter::default(),
            assistant_evidence_focus: None,
            data_sources: DataSourcesCenter::new(),
            profiler: crate::profiler::ProfilerCenter::default(),
            retention_reply: None,
        }
    }

    fn with_service<R>(&self, action: impl FnOnce(&StorageService) -> R) -> Option<R> {
        self.service
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map(action)
    }

    fn has_service(&self) -> bool {
        self.with_service(|_| ()).is_some()
    }

    fn poll_async(&mut self, context: &egui::Context) {
        self.diagnostics.poll();
        self.data_sources.poll();
        self.profiler.poll(&self.service);
        self.plugins.poll();
        if let Some((stop_etw, stop_metrics)) = self.data_sources.take_duration_expired() {
            if stop_etw
                && let Some(session_id) = self.live_session().map(|session| session.session_id)
            {
                self.stop_live(session_id);
            }
            if stop_metrics
                && let Some(run_id) = self
                    .monitor_runs
                    .iter()
                    .find(|run| run.state == MonitorRunState::Recording)
                    .map(|run| run.run_id)
            {
                self.stop_monitoring(run_id);
            }
            self.data_sources.set_action_message(match (stop_etw, stop_metrics) {
                (true, true) => {
                    "Preset duration elapsed. Stop requests were sent to its active ETW and metric collectors."
                }
                (true, false) => {
                    "Preset duration elapsed. A stop request was sent to its active ETW collector."
                }
                (false, true) => {
                    "Preset duration elapsed. A stop request was sent to its active metric collector."
                }
                (false, false) => "Preset duration elapsed. No collector started by this preset remained active.",
            });
        }
        if let Some(startup) = self.startup.take() {
            match startup.try_recv() {
                Ok(Ok(())) => {
                    self.last_status_text = "Storage ready · waiting for trace sessions".to_owned();
                    self.request_sessions();
                    self.request_monitor_runs();
                }
                Ok(Err(error)) => {
                    self.startup_error = Some(error);
                    self.last_status_text = "Storage unavailable".to_owned();
                }
                Err(mpsc::TryRecvError::Empty) => self.startup = Some(startup),
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.startup_error = Some("storage startup worker stopped".to_owned());
                    self.last_status_text = "Storage unavailable".to_owned();
                }
            }
        }

        if let Some((older, reply)) = self.sessions_reply.take() {
            match reply.try_recv() {
                Ok(Ok(sessions)) => {
                    let received = sessions.len();
                    let next_cursor = sessions.last().map(|session| SessionCursor {
                        started_at: session.started_at,
                        session_id: session.session_id,
                    });
                    if older {
                        self.sessions.extend(sessions);
                        if self.sessions.len() > MAX_RETAINED_SESSIONS {
                            let excess = self.sessions.len() - MAX_RETAINED_SESSIONS;
                            self.sessions.drain(..excess);
                        }
                        self.sessions_page_count += 1;
                        self.session_cursor = next_cursor;
                        self.has_more_sessions = received == SESSION_PAGE_SIZE;
                    } else if self.sessions_page_count == 0 {
                        self.sessions = sessions;
                        self.sessions_page_count = 1;
                        self.session_cursor = next_cursor;
                        self.has_more_sessions = received == SESSION_PAGE_SIZE;
                    } else {
                        for refreshed in sessions {
                            if let Some(existing) = self
                                .sessions
                                .iter_mut()
                                .find(|session| session.session_id == refreshed.session_id)
                            {
                                *existing = refreshed;
                            } else {
                                self.sessions.push(refreshed);
                            }
                        }
                        self.sessions.sort_by(|left, right| {
                            right
                                .started_at
                                .cmp(&left.started_at)
                                .then_with(|| right.session_id.cmp(&left.session_id))
                        });
                        if self.sessions.len() > MAX_RETAINED_SESSIONS {
                            self.sessions.truncate(MAX_RETAINED_SESSIONS);
                        }
                        if self.sessions_page_count == 1 {
                            self.session_cursor = next_cursor;
                            self.has_more_sessions = received == SESSION_PAGE_SIZE;
                        } else {
                            self.has_more_sessions |= received == SESSION_PAGE_SIZE;
                        }
                    }
                    if self.selected_session_id.is_none() {
                        self.selected_session_id = self
                            .sessions
                            .iter()
                            .find(|session| session.state == SessionState::Recording)
                            .or(self.sessions.first())
                            .map(|session| session.session_id);
                        self.reset_event_page();
                    }
                    self.update_status_text();
                    if self.sessions_refresh_requested {
                        self.sessions_refresh_requested = false;
                        self.request_sessions();
                    }
                }
                Ok(Err(error)) => {
                    self.error_message = Some(error.to_string());
                    if self.sessions_refresh_requested {
                        self.sessions_refresh_requested = false;
                        self.request_sessions();
                    }
                }
                Err(mpsc::TryRecvError::Empty) => self.sessions_reply = Some((older, reply)),
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.error_message = Some("session listing worker stopped".to_owned());
                    if self.sessions_refresh_requested {
                        self.sessions_refresh_requested = false;
                        self.request_sessions();
                    }
                }
            }
        }

        if let Some(reply) = self.events_reply.take() {
            match reply.try_recv() {
                Ok(Ok(events)) => {
                    let received = events.len();
                    let next_cursor = events.last().map(|event| EventCursor {
                        timestamp: event.event.timestamp,
                        event_id: event.event_id,
                    });
                    if self.event_page_count == 0 {
                        self.events = events;
                    } else {
                        self.events.extend(events);
                        if self.events.len() > MAX_RETAINED_EVENTS {
                            let excess = self.events.len() - MAX_RETAINED_EVENTS;
                            self.events.drain(..excess);
                        }
                    }
                    self.event_page_count += 1;
                    self.event_query_loaded = true;
                    self.has_more_events = received == EVENT_PAGE_SIZE;
                    self.event_cursor = next_cursor;
                    if self.selected_event_id.is_some_and(|selected_id| {
                        !self
                            .events
                            .iter()
                            .any(|event| event.event_id == selected_id)
                    }) {
                        self.selected_event_id = self.events.first().map(|event| event.event_id);
                    }
                    if self.selected_event_id.is_none() {
                        self.selected_event_id = self.events.first().map(|event| event.event_id);
                    }
                }
                Ok(Err(error)) => {
                    self.event_query_loaded = true;
                    self.error_message = Some(error.to_string());
                }
                Err(mpsc::TryRecvError::Empty) => self.events_reply = Some(reply),
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.event_query_loaded = true;
                    self.error_message = Some("event query worker stopped".to_owned());
                }
            }
        }

        if let Some((session_id, reply)) = self.process_analysis_reply.take() {
            match reply.try_recv() {
                Ok(Ok(analysis)) => {
                    if self.selected_session_id == Some(session_id) {
                        self.analysis_summary = Some(analysis);
                        self.reset_analysis_pages();
                        self.request_analysis_pages();
                        self.info_message = Some(format!(
                            "Process analysis completed for session {session_id}"
                        ));
                    }
                    self.process_analysis_cancel = None;
                }
                Ok(Err(error)) => {
                    if self.selected_session_id == Some(session_id) {
                        self.error_message = Some(format!(
                            "Process analysis for session {session_id} failed: {error}"
                        ));
                    }
                    self.process_analysis_cancel = None;
                }
                Err(mpsc::TryRecvError::Empty) => {
                    self.process_analysis_reply = Some((session_id, reply));
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    if self.selected_session_id == Some(session_id) {
                        self.error_message = Some("process analysis worker stopped".to_owned());
                    }
                    self.process_analysis_cancel = None;
                }
            }
        }

        if let Some((append, reply)) = self.process_instances_reply.take() {
            match reply.try_recv() {
                Ok(Ok(instances)) => {
                    let received = instances.len();
                    self.process_instance_cursor =
                        instances.last().map(|instance| ProcessInstanceCursor {
                            start_timestamp: instance.start_timestamp,
                            process_instance_id: instance.id.to_string(),
                        });
                    if append {
                        self.process_instances.extend(instances);
                    } else {
                        self.process_instances = instances;
                    }
                    if self.process_instances.len() > MAX_ANALYSIS_ROWS {
                        let excess = self.process_instances.len() - MAX_ANALYSIS_ROWS;
                        self.process_instances.drain(..excess);
                    }
                    self.process_instances_has_more = received == ANALYSIS_PAGE_SIZE;
                }
                Ok(Err(error)) => {
                    self.error_message = Some(error.to_string());
                }
                Err(mpsc::TryRecvError::Empty) => {
                    self.process_instances_reply = Some((append, reply));
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.error_message = Some("process instance query worker stopped".to_owned());
                }
            }
        }

        if let Some((append, reply)) = self.relations_reply.take() {
            match reply.try_recv() {
                Ok(Ok(relations)) => {
                    let received = relations.len();
                    self.relation_cursor = relations.last().map(|relation| RelationCursor {
                        timestamp: relation.start_timestamp,
                        relation_id: relation.relation_id.clone(),
                    });
                    if append {
                        self.relations.extend(relations);
                    } else {
                        self.relations = relations;
                    }
                    if self.relations.len() > MAX_ANALYSIS_ROWS {
                        let excess = self.relations.len() - MAX_ANALYSIS_ROWS;
                        self.relations.drain(..excess);
                    }
                    self.relations_has_more = received == ANALYSIS_PAGE_SIZE;
                }
                Ok(Err(error)) => self.error_message = Some(error.to_string()),
                Err(mpsc::TryRecvError::Empty) => self.relations_reply = Some((append, reply)),
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.error_message = Some("relation query worker stopped".to_owned());
                }
            }
        }

        if let Some((append, reply)) = self.bursts_reply.take() {
            match reply.try_recv() {
                Ok(Ok(bursts)) => {
                    let received = bursts.len();
                    self.burst_cursor = bursts.last().map(|burst| BurstCursor {
                        start_timestamp: burst.start_timestamp,
                        cluster_id: burst.cluster_id.clone(),
                    });
                    if append {
                        self.bursts.extend(bursts);
                    } else {
                        self.bursts = bursts;
                    }
                    if self.bursts.len() > MAX_ANALYSIS_ROWS {
                        let excess = self.bursts.len() - MAX_ANALYSIS_ROWS;
                        self.bursts.drain(..excess);
                    }
                    self.bursts_has_more = received == ANALYSIS_PAGE_SIZE;
                }
                Ok(Err(error)) => self.error_message = Some(error.to_string()),
                Err(mpsc::TryRecvError::Empty) => self.bursts_reply = Some((append, reply)),
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.error_message =
                        Some("process-start burst query worker stopped".to_owned());
                }
            }
        }

        if let Some((append, reply)) = self.unmatched_exits_reply.take() {
            match reply.try_recv() {
                Ok(Ok(event_ids)) => {
                    let received = event_ids.len();
                    self.unmatched_exit_cursor = event_ids.last().map(|event| event.event_id);
                    if append {
                        self.unmatched_exits.extend(event_ids);
                    } else {
                        self.unmatched_exits = event_ids;
                    }
                    if self.unmatched_exits.len() > MAX_ANALYSIS_ROWS {
                        let excess = self.unmatched_exits.len() - MAX_ANALYSIS_ROWS;
                        self.unmatched_exits.drain(..excess);
                    }
                    self.unmatched_exits_has_more = received == ANALYSIS_PAGE_SIZE;
                }
                Ok(Err(error)) => self.error_message = Some(error.to_string()),
                Err(mpsc::TryRecvError::Empty) => {
                    self.unmatched_exits_reply = Some((append, reply));
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.error_message = Some("unmatched-exit query worker stopped".to_owned());
                }
            }
        }

        if let Some((generation, append, reply)) = self.file_activity_reply.take() {
            match reply.try_recv() {
                Ok(Ok(activities)) if generation == self.file_activity_generation => {
                    let received = activities.len();
                    self.file_activity_cursor =
                        activities.last().map(|activity| FileActivityCursor {
                            timestamp: activity.event.timestamp,
                            activity_id: activity.activity_id,
                        });
                    if append {
                        self.file_activity.extend(activities);
                    } else {
                        self.file_activity = activities;
                    }
                    if self.file_activity.len() > MAX_RETAINED_FILE_ACTIVITY {
                        let excess = self.file_activity.len() - MAX_RETAINED_FILE_ACTIVITY;
                        self.file_activity.drain(..excess);
                    }
                    self.file_activity_has_more = received == FILE_ACTIVITY_PAGE_SIZE;
                    if self.selected_file_activity_id.is_none() {
                        self.selected_file_activity_id = self
                            .file_activity
                            .first()
                            .map(|activity| activity.activity_id);
                    }
                }
                Ok(Ok(_)) => {}
                Ok(Err(error)) => self.error_message = Some(error.to_string()),
                Err(mpsc::TryRecvError::Empty) => {
                    self.file_activity_reply = Some((generation, append, reply));
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.error_message = Some("file activity query worker stopped".to_owned());
                }
            }
        }

        if let Some((generation, reply)) = self.file_activity_rank_reply.take() {
            match reply.try_recv() {
                Ok(Ok(rankings)) if generation == self.file_activity_generation => {
                    self.file_activity_rankings = rankings;
                }
                Ok(Ok(_)) => {}
                Ok(Err(error)) => self.error_message = Some(error.to_string()),
                Err(mpsc::TryRecvError::Empty) => {
                    self.file_activity_rank_reply = Some((generation, reply));
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.error_message = Some("file ranking query worker stopped".to_owned());
                }
            }
        }

        if let Some(reply) = self.usn_journal_states_reply.take() {
            match reply.try_recv() {
                Ok(Ok(states)) => self.usn_journal_states = states,
                Ok(Err(error)) => self.error_message = Some(error.to_string()),
                Err(mpsc::TryRecvError::Empty) => self.usn_journal_states_reply = Some(reply),
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.error_message = Some("USN Journal status query worker stopped".to_owned());
                }
            }
        }

        if let Some(reply) = self.usn_journal_sync_reply.take() {
            match reply.try_recv() {
                Ok(Ok(result)) => {
                    self.info_message = Some(format!(
                        "Journal batch read · {} records parsed · {} observations inserted{}",
                        result.parsed_records,
                        result.inserted_events,
                        if result.gap_detected {
                            " · continuity gap detected"
                        } else {
                            ""
                        }
                    ));
                    self.request_usn_journal_states();
                    self.reset_file_activity_page();
                }
                Ok(Err(error)) => self.error_message = Some(error.to_string()),
                Err(mpsc::TryRecvError::Empty) => self.usn_journal_sync_reply = Some(reply),
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.error_message = Some("USN Journal sync worker stopped".to_owned());
                }
            }
        }

        if let Some((session_id, event_id, reply)) = self.event_lookup_reply.take() {
            match reply.try_recv() {
                Ok(Ok(event)) => {
                    if self.selected_session_id == Some(session_id)
                        && self.selected_source_event_id == Some(event_id)
                    {
                        self.source_event_detail = event.map(|event| (session_id, event));
                        if self.source_event_detail.is_none() {
                            self.error_message = Some(format!(
                                "Source event {event_id} is no longer available in session {session_id}"
                            ));
                        }
                    }
                }
                Ok(Err(error)) => {
                    self.error_message = Some(format!("Load source event {event_id}: {error}"));
                }
                Err(mpsc::TryRecvError::Empty) => {
                    self.event_lookup_reply = Some((session_id, event_id, reply));
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.error_message = Some("source event lookup worker stopped".to_owned());
                }
            }
        }

        if let Some((action, reply)) = self.session_action_reply.take() {
            match reply.try_recv() {
                Ok(Ok(session)) => {
                    match &action {
                        SessionAction::Start => {
                            for id in [
                                CollectorId::ProcessEtw,
                                CollectorId::FileIoEtw,
                                CollectorId::NetworkEtw,
                            ] {
                                self.data_sources.mark_running(id);
                            }
                        }
                        SessionAction::Stop(_) => {
                            for id in [
                                CollectorId::ProcessEtw,
                                CollectorId::FileIoEtw,
                                CollectorId::NetworkEtw,
                            ] {
                                self.data_sources.mark_stopped(id);
                            }
                        }
                    }
                    self.info_message = Some(match action {
                        SessionAction::Start => format!(
                            "Live ETW capture started for session {}",
                            session.session_id
                        ),
                        SessionAction::Stop(session_id) => {
                            format!("Live ETW capture session {session_id} stopped and flushed")
                        }
                    });
                    self.selected_session_id = Some(session.session_id);
                    self.reset_event_page();
                    if self.page == Page::NetworkLab {
                        self.network_lab.session_id = Some(session.session_id);
                        self.reset_network_lab_queries();
                    }
                    self.request_sessions();
                }
                Ok(Err(error)) => {
                    if matches!(action, SessionAction::Start) {
                        for id in [
                            CollectorId::ProcessEtw,
                            CollectorId::FileIoEtw,
                            CollectorId::NetworkEtw,
                        ] {
                            self.data_sources.mark_start_error(id, &error.to_string());
                        }
                    }
                    self.error_message = Some(error.to_string());
                    self.request_sessions();
                }
                Err(mpsc::TryRecvError::Empty) => {
                    self.session_action_reply = Some((action, reply));
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.error_message = Some("session operation worker stopped".to_owned());
                    self.request_sessions();
                }
            }
        }

        if let Some(reply) = self.monitor_runs_reply.take() {
            match reply.try_recv() {
                Ok(Ok(runs)) => {
                    self.monitor_runs = runs;
                    if self.selected_monitor_run_id.is_none_or(|selected| {
                        !self.monitor_runs.iter().any(|run| run.run_id == selected)
                    }) {
                        self.selected_monitor_run_id = self
                            .monitor_runs
                            .iter()
                            .find(|run| run.state == MonitorRunState::Recording)
                            .or(self.monitor_runs.first())
                            .map(|run| run.run_id);
                        self.metric_samples.clear();
                        self.process_metric_samples.clear();
                        self.process_metric_query_loaded = false;
                        self.metric_query_loaded = false;
                        self.invalidate_performance_analysis();
                    }
                    if self.metric_samples.is_empty() && self.selected_monitor_run_id.is_some() {
                        self.request_metric_samples();
                    }
                }
                Ok(Err(error)) => self.error_message = Some(error.to_string()),
                Err(mpsc::TryRecvError::Empty) => self.monitor_runs_reply = Some(reply),
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.error_message = Some("monitor history worker stopped".to_owned());
                }
            }
        }

        if let Some((action, reply)) = self.monitor_action_reply.take() {
            match reply.try_recv() {
                Ok(Ok(run)) => {
                    let status_ids = [
                        CollectorId::CpuMetrics,
                        CollectorId::MemoryMetrics,
                        CollectorId::DiskMetrics,
                        CollectorId::NetworkInterfaceMetrics,
                        CollectorId::GpuMetrics,
                    ];
                    match action {
                        MetricRunAction::Start => {
                            for id in status_ids {
                                self.data_sources.mark_running(id);
                            }
                        }
                        MetricRunAction::Stop(_) => {
                            for id in status_ids {
                                self.data_sources.mark_stopped(id);
                            }
                        }
                    }
                    self.info_message = Some(match action {
                        MetricRunAction::Start => {
                            format!("System monitoring started · run {}", run.run_id)
                        }
                        MetricRunAction::Stop(run_id) => {
                            format!("System monitoring stopped · run {run_id}")
                        }
                    });
                    self.selected_monitor_run_id = Some(run.run_id);
                    self.metric_samples_reply = None;
                    self.process_metric_samples_reply = None;
                    self.metric_samples.clear();
                    self.process_metric_samples.clear();
                    self.process_metric_query_loaded = false;
                    self.metric_query_loaded = false;
                    self.invalidate_performance_analysis();
                    self.request_monitor_runs();
                    self.request_metric_samples();
                }
                Ok(Err(error)) => {
                    if matches!(action, MetricRunAction::Start) {
                        for id in [
                            CollectorId::CpuMetrics,
                            CollectorId::MemoryMetrics,
                            CollectorId::DiskMetrics,
                            CollectorId::NetworkInterfaceMetrics,
                            CollectorId::GpuMetrics,
                        ] {
                            self.data_sources.mark_start_error(id, &error.to_string());
                        }
                    }
                    self.error_message = Some(error.to_string());
                }
                Err(mpsc::TryRecvError::Empty) => {
                    self.monitor_action_reply = Some((action, reply));
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.error_message = Some("monitor operation worker stopped".to_owned());
                }
            }
        }

        if let Some(reply) = self.metric_samples_reply.take() {
            match reply.try_recv() {
                Ok(Ok(mut samples)) => {
                    samples.reverse();
                    self.metric_samples = samples;
                    self.metric_query_loaded = true;
                    self.performance_sample_generation =
                        self.performance_sample_generation.wrapping_add(1);
                    self.invalidate_performance_analysis();
                }
                Ok(Err(error)) => {
                    self.metric_query_loaded = true;
                    self.invalidate_performance_analysis();
                    self.error_message = Some(error.to_string());
                }
                Err(mpsc::TryRecvError::Empty) => self.metric_samples_reply = Some(reply),
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.metric_query_loaded = true;
                    self.error_message = Some("metric history worker stopped".to_owned());
                }
            }
        }

        if let Some(reply) = self.process_metric_samples_reply.take() {
            match reply.try_recv() {
                Ok(Ok(mut samples)) => {
                    samples.reverse();
                    self.process_metric_samples = samples;
                    self.process_metric_query_loaded = true;
                    self.performance_sample_generation =
                        self.performance_sample_generation.wrapping_add(1);
                    self.invalidate_performance_analysis();
                }
                Ok(Err(error)) => {
                    self.process_metric_query_loaded = true;
                    self.invalidate_performance_analysis();
                    self.error_message = Some(error.to_string());
                }
                Err(mpsc::TryRecvError::Empty) => {
                    self.process_metric_samples_reply = Some(reply);
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.process_metric_query_loaded = true;
                    self.error_message = Some("filtered process metric query stopped".to_owned());
                }
            }
        }

        self.poll_performance_analysis();
        self.poll_network_lab();
        if self.page == Page::NetworkLab {
            self.network_lab.live_status = self.with_service(StorageService::network_live_status);
        }
        if let Some(reply) = self.performance_export_reply.take() {
            match reply.try_recv() {
                Ok(Ok(path)) => {
                    self.info_message = Some(format!(
                        "Performance analysis exported locally to {}",
                        path.display()
                    ))
                }
                Ok(Err(error)) => self.error_message = Some(error),
                Err(mpsc::TryRecvError::Empty) => self.performance_export_reply = Some(reply),
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.error_message = Some("performance export worker stopped".to_owned());
                }
            }
        }
        self.start_performance_analysis_if_ready();

        if self.page == Page::FileSystem
            && self
                .file_activity_debounce_until
                .is_some_and(|deadline| Instant::now() >= deadline)
        {
            self.file_activity_debounce_until = None;
            self.reset_file_activity_page();
        }

        if let Some(stats) = self.with_service(StorageService::stats) {
            self.stats = stats;
        }
        if let Some(reply) = self.retention_reply.take() {
            match reply.try_recv() {
                Ok(Ok(())) => self
                    .data_sources
                    .set_action_message("Metric history retention policy updated."),
                Ok(Err(error)) => self
                    .data_sources
                    .set_action_message(format!("Could not update metric retention: {error}")),
                Err(mpsc::TryRecvError::Empty) => self.retention_reply = Some(reply),
                Err(mpsc::TryRecvError::Disconnected) => self
                    .data_sources
                    .set_action_message("Metric retention worker stopped without a result."),
            }
        }
        if self.last_refresh.elapsed() >= REFRESH_INTERVAL {
            self.request_sessions();
            if self.monitor_runs_reply.is_none() {
                self.request_monitor_runs();
            }
            if self.page == Page::FileSystem {
                self.request_file_activity_page(false);
                self.request_file_activity_rankings();
            }
            self.last_refresh = Instant::now();
        }
        if matches!(
            self.page,
            Page::SystemMonitor | Page::NetworkLab | Page::PerformanceLab
        ) && self.last_metric_refresh.elapsed() >= METRIC_REFRESH_INTERVAL
        {
            self.request_metric_samples();
            if self.page == Page::NetworkLab {
                self.request_network_lab_data(false);
            }
            self.last_metric_refresh = Instant::now();
        }
        if self.events.is_empty()
            && !self.event_query_loaded
            && self.events_reply.is_none()
            && self.selected_session_id.is_some()
            && matches!(
                self.page,
                Page::EventExplorer | Page::Timeline | Page::ProcessExplorer
            )
        {
            self.request_events(false);
        }
        context.request_repaint_after(Duration::from_millis(100));
    }

    fn request_sessions(&mut self) {
        if self.sessions_reply.is_some() {
            self.sessions_refresh_requested = true;
            return;
        }
        let Some(reply) =
            self.with_service(|service| service.list_sessions_page(None, SESSION_PAGE_SIZE))
        else {
            return;
        };
        match reply {
            Ok(reply) => self.sessions_reply = Some((false, reply)),
            Err(error) => self.error_message = Some(error.to_string()),
        }
    }

    fn request_older_sessions(&mut self) {
        if self.sessions_reply.is_some() {
            return;
        }
        let Some(cursor) = self.session_cursor else {
            return;
        };
        let Some(reply) = self
            .with_service(|service| service.list_sessions_page(Some(cursor), SESSION_PAGE_SIZE))
        else {
            return;
        };
        match reply {
            Ok(reply) => self.sessions_reply = Some((true, reply)),
            Err(error) => self.error_message = Some(error.to_string()),
        }
    }

    fn request_events(&mut self, older: bool) {
        if self.events_reply.is_some() {
            return;
        }
        let Some(session_id) = self.selected_session_id else {
            return;
        };
        let process_id = if self.process_filter.trim().is_empty() {
            None
        } else {
            match self.process_filter.trim().parse::<u32>() {
                Ok(process_id) => Some(process_id),
                Err(error) => {
                    self.event_query_loaded = true;
                    self.error_message = Some(format!(
                        "PID filter must be an unsigned 32-bit integer: {error}"
                    ));
                    return;
                }
            }
        };
        let query = EventQuery {
            session_id,
            after: if older { self.event_cursor } else { None },
            from: self.time_window.from(),
            through: Some(SystemTime::now()),
            process_id,
            order: EventOrder::NewestFirst,
            limit: EVENT_PAGE_SIZE,
        };
        let Some(reply) = self.with_service(|service| service.query_events(query)) else {
            return;
        };
        match reply {
            Ok(reply) => self.events_reply = Some(reply),
            Err(error) => self.error_message = Some(error.to_string()),
        }
    }

    fn start_process_analysis(&mut self) {
        if self.process_analysis_reply.is_some() {
            return;
        }
        let Some(session_id) = self.selected_session_id else {
            self.error_message = Some("Select a trace session before analysis".to_owned());
            return;
        };
        let cancellation = Arc::new(AtomicBool::new(false));
        let worker_cancellation = Arc::clone(&cancellation);
        let Some(result) = self.with_service(|service| {
            service.analyze_process_session(session_id, worker_cancellation)
        }) else {
            self.error_message = Some("Storage is not ready for process analysis".to_owned());
            return;
        };
        match result {
            Ok(reply) => {
                self.process_analysis_reply = Some((session_id, reply));
                self.process_analysis_cancel = Some(cancellation);
                self.analysis_summary = None;
                self.reset_analysis_pages();
                self.source_event_detail = None;
                self.selected_source_event_id = None;
            }
            Err(error) => self.error_message = Some(error.to_string()),
        }
    }

    fn cancel_process_analysis(&mut self) {
        if let Some(cancellation) = &self.process_analysis_cancel {
            cancellation.store(true, Ordering::Relaxed);
            self.info_message = Some("Process analysis cancellation requested".to_owned());
        }
    }

    fn analysis_process_id_filter(&self) -> Result<Option<u32>, String> {
        if self.analysis_process_filter.trim().is_empty() {
            Ok(None)
        } else {
            self.analysis_process_filter
                .trim()
                .parse::<u32>()
                .map(Some)
                .map_err(|error| format!("PID filter must be an unsigned 32-bit integer: {error}"))
        }
    }

    fn reset_analysis_pages(&mut self) {
        self.process_instances_reply = None;
        self.process_instances.clear();
        self.process_instance_cursor = None;
        self.process_instances_has_more = false;
        self.relations_reply = None;
        self.relations.clear();
        self.relation_cursor = None;
        self.relations_has_more = false;
        self.bursts_reply = None;
        self.bursts.clear();
        self.burst_cursor = None;
        self.bursts_has_more = false;
        self.unmatched_exits_reply = None;
        self.unmatched_exits.clear();
        self.unmatched_exit_cursor = None;
        self.unmatched_exits_has_more = false;
    }

    fn request_analysis_pages(&mut self) {
        self.request_process_instance_page(false);
        self.request_relation_page(false);
        self.request_burst_page(false);
        self.request_unmatched_exit_page(false);
    }

    fn request_process_instance_page(&mut self, append: bool) {
        if self.process_instances_reply.is_some() {
            return;
        }
        let Some(session_id) = self.selected_session_id else {
            return;
        };
        let Some(summary) = self
            .analysis_summary
            .clone()
            .filter(|summary| summary.session_id == session_id)
        else {
            return;
        };
        let process_id = match self.analysis_process_id_filter() {
            Ok(process_id) => process_id,
            Err(error) => {
                self.error_message = Some(error);
                return;
            }
        };
        let query = ProcessInstanceQuery {
            session_id,
            after: if append {
                self.process_instance_cursor.clone()
            } else {
                None
            },
            from: self.analysis_time_window.from(),
            through: Some(SystemTime::now()),
            process_id,
            algorithm_version: Some(summary.algorithm_version.clone()),
            limit: ANALYSIS_PAGE_SIZE,
        };
        let Some(result) = self.with_service(|service| service.query_process_instances(query))
        else {
            return;
        };
        match result {
            Ok(reply) => self.process_instances_reply = Some((append, reply)),
            Err(error) => self.error_message = Some(error.to_string()),
        }
    }

    fn request_relation_page(&mut self, append: bool) {
        if self.relations_reply.is_some() {
            return;
        }
        let Some(session_id) = self.selected_session_id else {
            return;
        };
        let Some(summary) = self
            .analysis_summary
            .clone()
            .filter(|summary| summary.session_id == session_id)
        else {
            return;
        };
        let query = RelationQuery {
            session_id,
            after: if append {
                self.relation_cursor.clone()
            } else {
                None
            },
            from: self.analysis_time_window.from(),
            through: Some(SystemTime::now()),
            algorithm_version: Some(summary.algorithm_version.clone()),
            limit: ANALYSIS_PAGE_SIZE,
        };
        let Some(result) = self.with_service(|service| service.query_relations(query)) else {
            return;
        };
        match result {
            Ok(reply) => self.relations_reply = Some((append, reply)),
            Err(error) => self.error_message = Some(error.to_string()),
        }
    }

    fn request_burst_page(&mut self, append: bool) {
        if self.bursts_reply.is_some() {
            return;
        }
        let Some(session_id) = self.selected_session_id else {
            return;
        };
        let Some(summary) = self
            .analysis_summary
            .as_ref()
            .filter(|summary| summary.session_id == session_id)
        else {
            return;
        };
        let query = BurstQuery {
            session_id,
            after: if append {
                self.burst_cursor.clone()
            } else {
                None
            },
            from: self.analysis_time_window.from(),
            through: Some(SystemTime::now()),
            algorithm_version: Some(summary.burst_algorithm_version.clone()),
            limit: ANALYSIS_PAGE_SIZE,
        };
        let Some(result) = self.with_service(|service| service.query_process_start_bursts(query))
        else {
            return;
        };
        match result {
            Ok(reply) => self.bursts_reply = Some((append, reply)),
            Err(error) => self.error_message = Some(error.to_string()),
        }
    }

    fn request_unmatched_exit_page(&mut self, append: bool) {
        if self.unmatched_exits_reply.is_some() {
            return;
        }
        let Some(session_id) = self.selected_session_id else {
            return;
        };
        let Some(summary) = self
            .analysis_summary
            .as_ref()
            .filter(|summary| summary.session_id == session_id)
        else {
            return;
        };
        let query = UnmatchedExitQuery {
            session_id,
            algorithm_version: summary.algorithm_version.clone(),
            after_event_id: if append {
                self.unmatched_exit_cursor
            } else {
                None
            },
            limit: ANALYSIS_PAGE_SIZE,
        };
        let Some(result) = self.with_service(|service| service.query_unmatched_exits(query)) else {
            return;
        };
        match result {
            Ok(reply) => self.unmatched_exits_reply = Some((append, reply)),
            Err(error) => self.error_message = Some(error.to_string()),
        }
    }

    fn request_source_event(&mut self, event_id: i64) {
        let Some(session_id) = self.selected_session_id else {
            return;
        };
        if self.selected_source_event_id == Some(event_id)
            && (self
                .source_event_detail
                .as_ref()
                .is_some_and(|(stored_session_id, _)| *stored_session_id == session_id)
                || self.event_lookup_reply.as_ref().is_some_and(
                    |(queued_session_id, queued_event_id, _)| {
                        *queued_session_id == session_id && *queued_event_id == event_id
                    },
                ))
        {
            return;
        }
        let Some(result) =
            self.with_service(|service| service.query_event_by_id(session_id, event_id))
        else {
            self.error_message = Some("Storage is not ready for source event lookup".to_owned());
            return;
        };
        match result {
            Ok(reply) => {
                self.selected_source_event_id = Some(event_id);
                self.source_event_detail = None;
                self.event_lookup_reply = Some((session_id, event_id, reply));
            }
            Err(error) => self.error_message = Some(error.to_string()),
        }
    }

    fn request_monitor_runs(&mut self) {
        if self.monitor_runs_reply.is_some() {
            return;
        }
        let Some(result) = self.with_service(|service| service.list_monitor_runs(200)) else {
            return;
        };
        match result {
            Ok(reply) => self.monitor_runs_reply = Some(reply),
            Err(error) => self.error_message = Some(error.to_string()),
        }
    }

    fn request_metric_samples(&mut self) {
        let Some(run_id) = self.selected_monitor_run_id else {
            return;
        };
        if self.metric_samples_reply.is_none() {
            self.invalidate_performance_analysis();
            let query = MetricQuery {
                run_id,
                after: None,
                from: self.metric_time_window.from(),
                through: Some(SystemTime::now()),
                metric_type: None,
                process_id: None,
                process_creation_time_100ns: None,
                order: MetricOrder::NewestFirst,
                limit: METRIC_QUERY_LIMIT,
            };
            let Some(result) = self.with_service(|service| service.query_metrics(query)) else {
                return;
            };
            match result {
                Ok(reply) => {
                    self.metric_samples_reply = Some(reply);
                    self.metric_query_loaded = false;
                }
                Err(error) => self.error_message = Some(error.to_string()),
            }
        }
        self.request_process_metric_samples(run_id);
    }

    fn reset_network_lab_queries(&mut self) {
        let state = &mut self.network_lab;
        state.event_reply = None;
        state.events.clear();
        state.event_cursor = None;
        state.events_has_more = false;
        state.connection_reply = None;
        state.connections.clear();
        state.connection_cursor = None;
        state.connections_has_more = false;
        state.ranking_reply = None;
        state.ranking.clear();
        state.anomaly_reply = None;
        state.anomalies = None;
        state.collection_stats_reply = None;
        state.collection_stats = None;
        state.query_loaded = false;
        self.request_network_lab_data(false);
    }

    fn request_network_lab_data(&mut self, append: bool) {
        if !append
            && (self.network_lab.event_reply.is_some()
                || self.network_lab.connection_reply.is_some()
                || self.network_lab.ranking_reply.is_some()
                || self.network_lab.anomaly_reply.is_some()
                || self.network_lab.collection_stats_reply.is_some())
        {
            return;
        }
        let process_id = match self.metric_process_filter.trim() {
            "" => None,
            text => match text.parse::<u32>() {
                Ok(process_id) => Some(process_id),
                Err(_) => {
                    self.error_message =
                        Some("Network process filter must be a numeric PID".to_owned());
                    return;
                }
            },
        };
        let from = self.metric_time_window.from();
        let through = SystemTime::now();
        let session_id = self.network_lab.session_id;
        let event_query = NetworkEventQuery {
            session_id,
            after: if append {
                self.network_lab.event_cursor
            } else {
                None
            },
            from,
            through: Some(through),
            process_id,
            provider_guid: None,
            event_kind: None,
            order: EventOrder::NewestFirst,
            limit: NETWORK_PAGE_SIZE,
        };
        if self.network_lab.event_reply.is_none() {
            if let Some(Ok(reply)) =
                self.with_service(|service| service.query_network_events(event_query))
            {
                self.network_lab.event_reply = Some((append, reply));
            } else {
                self.error_message = Some("Could not queue network event history query".to_owned());
            }
        }

        let connection_query = NetworkConnectionQuery {
            session_id,
            after: if append {
                self.network_lab.connection_cursor
            } else {
                None
            },
            from,
            through: Some(through),
            process_id,
            lifecycle: None,
            order: EventOrder::NewestFirst,
            limit: NETWORK_PAGE_SIZE,
        };
        if self.network_lab.connection_reply.is_none() {
            if let Some(Ok(reply)) =
                self.with_service(|service| service.query_network_connections(connection_query))
            {
                self.network_lab.connection_reply = Some((append, reply));
            } else {
                self.error_message =
                    Some("Could not queue TCP connection history query".to_owned());
            }
        }

        if !append {
            let ranking_query = NetworkProcessRankingQuery {
                session_id,
                from,
                through: Some(through),
                limit: NETWORK_RANKING_LIMIT,
            };
            if let Some(Ok(reply)) =
                self.with_service(|service| service.query_network_process_ranking(ranking_query))
            {
                self.network_lab.ranking_reply = Some(reply);
            } else {
                self.error_message =
                    Some("Could not queue network process ranking query".to_owned());
            }
            self.network_lab.anomalies = None;
            self.network_lab.anomaly_reply = None;
            if let Some(session_id) = session_id {
                if self.network_lab.collection_stats_reply.is_none() {
                    if let Some(Ok(reply)) = self
                        .with_service(|service| service.network_collection_statistics(session_id))
                    {
                        self.network_lab.collection_stats_reply = Some(reply);
                    } else {
                        self.error_message =
                            Some("Could not query network collection statistics".to_owned());
                    }
                }
                let anomaly_query = NetworkAnomalyQuery {
                    session_id,
                    from: from.unwrap_or(SystemTime::UNIX_EPOCH),
                    through,
                    process_id,
                    config: NetworkAnalysisConfig::default(),
                    limit: NETWORK_ANOMALY_LIMIT,
                };
                if let Some(Ok(reply)) =
                    self.with_service(|service| service.query_network_anomalies(anomaly_query))
                {
                    self.network_lab.anomaly_reply = Some(reply);
                } else {
                    self.error_message =
                        Some("Could not queue network anomaly analysis".to_owned());
                }
            }
        }
    }

    fn poll_network_lab(&mut self) {
        if let Some((append, reply)) = self.network_lab.event_reply.take() {
            match reply.try_recv() {
                Ok(Ok(events)) => {
                    let count = events.len();
                    if append {
                        self.network_lab.events.extend(events);
                    } else {
                        self.network_lab.events = events;
                    }
                    if self.network_lab.events.len() > MAX_ANALYSIS_ROWS {
                        self.network_lab.events.truncate(MAX_ANALYSIS_ROWS);
                    }
                    self.network_lab.event_cursor =
                        self.network_lab
                            .events
                            .last()
                            .map(|event| NetworkEventCursor {
                                timestamp: event.event.timestamp,
                                network_event_id: event.network_event_id,
                            });
                    self.network_lab.events_has_more = count == NETWORK_PAGE_SIZE;
                }
                Ok(Err(error)) => self.error_message = Some(error.to_string()),
                Err(mpsc::TryRecvError::Empty) => {
                    self.network_lab.event_reply = Some((append, reply))
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.error_message = Some("network event query worker stopped".to_owned())
                }
            }
        }
        if let Some((append, reply)) = self.network_lab.connection_reply.take() {
            match reply.try_recv() {
                Ok(Ok(connections)) => {
                    let count = connections.len();
                    if append {
                        self.network_lab.connections.extend(connections);
                    } else {
                        self.network_lab.connections = connections;
                    }
                    if self.network_lab.connections.len() > MAX_ANALYSIS_ROWS {
                        self.network_lab.connections.truncate(MAX_ANALYSIS_ROWS);
                    }
                    self.network_lab.connection_cursor =
                        self.network_lab.connections.last().map(|connection| {
                            NetworkConnectionCursor {
                                first_observed_at: connection.first_observed_at,
                                network_connection_row_id: connection.network_connection_row_id,
                            }
                        });
                    self.network_lab.connections_has_more = count == NETWORK_PAGE_SIZE;
                }
                Ok(Err(error)) => self.error_message = Some(error.to_string()),
                Err(mpsc::TryRecvError::Empty) => {
                    self.network_lab.connection_reply = Some((append, reply))
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.error_message = Some("network connection query worker stopped".to_owned())
                }
            }
        }
        if let Some(reply) = self.network_lab.ranking_reply.take() {
            match reply.try_recv() {
                Ok(Ok(ranking)) => self.network_lab.ranking = ranking,
                Ok(Err(error)) => self.error_message = Some(error.to_string()),
                Err(mpsc::TryRecvError::Empty) => self.network_lab.ranking_reply = Some(reply),
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.error_message =
                        Some("network process ranking query worker stopped".to_owned())
                }
            }
        }
        if let Some(reply) = self.network_lab.anomaly_reply.take() {
            match reply.try_recv() {
                Ok(Ok(anomalies)) => self.network_lab.anomalies = Some(anomalies),
                Ok(Err(error)) => self.error_message = Some(error.to_string()),
                Err(mpsc::TryRecvError::Empty) => self.network_lab.anomaly_reply = Some(reply),
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.error_message = Some("network anomaly query worker stopped".to_owned())
                }
            }
        }
        if let Some(reply) = self.network_lab.collection_stats_reply.take() {
            match reply.try_recv() {
                Ok(Ok(statistics)) => self.network_lab.collection_stats = statistics,
                Ok(Err(error)) => self.error_message = Some(error.to_string()),
                Err(mpsc::TryRecvError::Empty) => {
                    self.network_lab.collection_stats_reply = Some(reply)
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.error_message =
                        Some("network collection statistics query worker stopped".to_owned())
                }
            }
        }
        self.network_lab.query_loaded = self.network_lab.event_reply.is_none()
            && self.network_lab.connection_reply.is_none()
            && self.network_lab.ranking_reply.is_none()
            && self.network_lab.anomaly_reply.is_none()
            && self.network_lab.collection_stats_reply.is_none();
    }

    fn request_process_metric_samples(&mut self, run_id: i64) {
        let process_id = match self.metric_process_filter.trim() {
            "" => {
                self.process_metric_samples.clear();
                self.process_metric_query_loaded = true;
                return;
            }
            text => match text.parse::<u32>() {
                Ok(process_id) => process_id,
                Err(error) => {
                    self.error_message = Some(format!("Process PID filter is invalid: {error}"));
                    return;
                }
            },
        };
        if self.process_metric_samples_reply.is_some() {
            return;
        }
        let query = MetricQuery {
            run_id,
            after: None,
            from: self.metric_time_window.from(),
            through: Some(SystemTime::now()),
            metric_type: None,
            process_id: Some(process_id),
            process_creation_time_100ns: None,
            order: MetricOrder::NewestFirst,
            limit: METRIC_QUERY_LIMIT,
        };
        let Some(result) = self.with_service(|service| service.query_metrics(query)) else {
            return;
        };
        match result {
            Ok(reply) => {
                self.process_metric_query_loaded = false;
                self.process_metric_samples_reply = Some(reply);
            }
            Err(error) => {
                self.process_metric_query_loaded = true;
                self.error_message = Some(error.to_string());
            }
        }
    }

    fn invalidate_performance_analysis(&mut self) {
        if let Some(task) = self.performance_analysis_task.take() {
            task.cancellation.cancel();
        }
        self.performance_analysis = None;
        self.performance_analysis_cancelled = None;
    }

    fn performance_request_key(&self) -> Option<PerformanceRequestKey> {
        let process_id = match self.metric_process_filter.trim() {
            "" => None,
            value => Some(value.parse::<u32>().ok()?),
        };
        Some(PerformanceRequestKey {
            run_id: self.selected_monitor_run_id?,
            time_window: self.metric_time_window,
            process_id,
            sample_generation: self.performance_sample_generation,
        })
    }

    fn start_performance_analysis_if_ready(&mut self) {
        if self.page != Page::PerformanceLab || !self.metric_query_loaded {
            return;
        }
        let Some(key) = self.performance_request_key() else {
            return;
        };
        if key.process_id.is_some() && !self.process_metric_query_loaded {
            return;
        }
        if self
            .performance_analysis
            .as_ref()
            .is_some_and(|(loaded_key, _)| *loaded_key == key)
            || self.performance_analysis_cancelled == Some(key)
            || self
                .performance_analysis_task
                .as_ref()
                .is_some_and(|task| task.key == key)
        {
            return;
        }
        self.invalidate_performance_analysis();

        let samples = if key.process_id.is_some() {
            self.process_metric_samples.clone()
        } else {
            self.metric_samples.clone()
        };
        let cancellation = performance::CancellationToken::new();
        let worker_cancellation = cancellation.clone();
        let (sender, reply) = mpsc::sync_channel(1);
        let worker = thread::Builder::new()
            .name(format!("tracelens-performance-analysis-{}", key.run_id))
            .spawn(move || {
                let result = analyze_performance_samples(&samples, &worker_cancellation)
                    .map_err(|error| error.to_string());
                let _ = sender.send(result);
            });
        match worker {
            Ok(_) => {
                self.performance_analysis_task = Some(PerformanceAnalysisTask {
                    key,
                    cancellation,
                    reply,
                });
            }
            Err(error) => {
                self.error_message = Some(format!("start background performance analysis: {error}"))
            }
        }
    }

    fn poll_performance_analysis(&mut self) {
        let Some(task) = self.performance_analysis_task.take() else {
            return;
        };
        if task.cancellation.is_cancelled() {
            return;
        }
        match task.reply.try_recv() {
            Ok(Ok(result)) => {
                if self.performance_request_key() == Some(task.key) {
                    self.performance_analysis = Some((task.key, result));
                }
            }
            Ok(Err(error)) => {
                if error != PerformanceError::Cancelled.to_string()
                    && self.performance_request_key() == Some(task.key)
                {
                    self.error_message = Some(format!("Performance analysis failed: {error}"));
                }
            }
            Err(mpsc::TryRecvError::Empty) => {
                self.performance_analysis_task = Some(task);
            }
            Err(mpsc::TryRecvError::Disconnected) => {
                if self.performance_request_key() == Some(task.key) {
                    self.error_message = Some("performance analysis worker stopped".to_owned());
                }
            }
        }
    }

    fn cancel_performance_analysis(&mut self) {
        if let Some(task) = self.performance_analysis_task.take() {
            self.performance_analysis_cancelled = Some(task.key);
            task.cancellation.cancel();
            self.performance_analysis = None;
            self.info_message = Some("Performance analysis cancellation requested".to_owned());
        }
    }

    fn start_performance_export(&mut self, run_id: i64, result: PerformanceLabResult) {
        if self.performance_export_reply.is_some() {
            return;
        }
        let Some(root) = storage_paths().0.parent().map(PathBuf::from) else {
            self.error_message =
                Some("cannot determine the local TraceLens data directory".to_owned());
            return;
        };
        let export_path = root.join("exports").join(format!(
            "performance-run-{run_id}-{}.json",
            chrono_like_timestamp(SystemTime::now())
        ));
        let (sender, reply) = mpsc::sync_channel(1);
        let worker_path = export_path.clone();
        let worker = thread::Builder::new()
            .name(format!("tracelens-performance-export-{run_id}"))
            .spawn(move || {
                let result = write_performance_export(&worker_path, run_id, &result)
                    .map(|()| worker_path.clone())
                    .map_err(|error| error.to_string());
                let _ = sender.send(result);
            });
        match worker {
            Ok(_) => self.performance_export_reply = Some(reply),
            Err(error) => {
                self.error_message = Some(format!("start performance export worker: {error}"));
            }
        }
    }

    fn start_monitoring(&mut self) {
        if self.monitor_action_reply.is_some() {
            return;
        }
        if self
            .monitor_runs
            .iter()
            .any(|run| run.state == MonitorRunState::Recording)
        {
            self.data_sources
                .set_action_message("A metric collection task is already active.");
            return;
        }
        let config = self.data_sources.selected_config();
        let metric_ids = [
            CollectorId::CpuMetrics,
            CollectorId::MemoryMetrics,
            CollectorId::DiskMetrics,
            CollectorId::NetworkInterfaceMetrics,
            CollectorId::GpuMetrics,
        ];
        if let Err(error) = self.data_sources.begin_sources_start(&metric_ids) {
            self.data_sources
                .set_action_message(format!("Cannot start metric sources: {error}"));
            return;
        }
        let Some(result) = self.with_service(|service| {
            service.start_metric_run(
                format!(
                    "System monitor {}",
                    chrono_like_timestamp(SystemTime::now())
                ),
                create_metric_source,
                config.sampling,
            )
        }) else {
            for id in metric_ids {
                self.data_sources
                    .mark_start_error(id, "storage service is unavailable");
            }
            return;
        };
        match result {
            Ok(reply) => self.monitor_action_reply = Some((MetricRunAction::Start, reply)),
            Err(error) => {
                for id in metric_ids {
                    self.data_sources.mark_start_error(id, &error.to_string());
                }
                self.error_message = Some(error.to_string());
            }
        }
    }

    fn stop_monitoring(&mut self, run_id: i64) {
        if self.monitor_action_reply.is_some() {
            return;
        }
        for id in [
            CollectorId::CpuMetrics,
            CollectorId::MemoryMetrics,
            CollectorId::DiskMetrics,
            CollectorId::NetworkInterfaceMetrics,
            CollectorId::GpuMetrics,
        ] {
            self.data_sources.begin_source_stop(id);
        }
        let Some(result) = self.with_service(|service| service.stop_metric_run(run_id)) else {
            return;
        };
        match result {
            Ok(reply) => self.monitor_action_reply = Some((MetricRunAction::Stop(run_id), reply)),
            Err(error) => self.error_message = Some(error.to_string()),
        }
    }

    fn reset_event_page(&mut self) {
        // Dropping the reply receiver prevents a previous filter/session query
        // from being applied after the user has changed the current view.
        self.events_reply = None;
        self.events.clear();
        self.event_cursor = None;
        self.event_page_count = 0;
        self.event_query_loaded = false;
        self.has_more_events = false;
        self.selected_event_id = None;
        if self.events_reply.is_none() {
            self.request_events(false);
        }
    }

    fn reset_file_activity_page(&mut self) {
        self.file_activity_debounce_until = None;
        self.file_activity_generation = self.file_activity_generation.wrapping_add(1);
        self.file_activity_reply = None;
        self.file_activity_rank_reply = None;
        self.file_activity.clear();
        self.file_activity_rankings.clear();
        self.file_activity_cursor = None;
        self.file_activity_has_more = false;
        self.selected_file_activity_id = None;
        self.file_activity_session_id = self.selected_session_id;
        self.request_file_activity_page(false);
        self.request_file_activity_rankings();
    }

    fn schedule_file_activity_filter_refresh(&mut self) {
        self.file_activity_generation = self.file_activity_generation.wrapping_add(1);
        self.file_activity_reply = None;
        self.file_activity_rank_reply = None;
        self.file_activity.clear();
        self.file_activity_rankings.clear();
        self.file_activity_cursor = None;
        self.file_activity_has_more = false;
        self.selected_file_activity_id = None;
        self.file_activity_debounce_until = Some(Instant::now() + Duration::from_millis(300));
    }

    fn file_activity_process_id_filter(&self) -> Result<Option<u32>, String> {
        if self.file_activity_process_filter.trim().is_empty() {
            Ok(None)
        } else {
            self.file_activity_process_filter
                .trim()
                .parse::<u32>()
                .map(Some)
                .map_err(|error| {
                    format!("File activity PID filter must be an unsigned 32-bit integer: {error}")
                })
        }
    }

    fn file_activity_query(
        &self,
        after: Option<FileActivityCursor>,
    ) -> Result<FileActivityQuery, String> {
        Ok(FileActivityQuery {
            session_id: self.file_activity_session_id,
            after,
            from: self.file_activity_time_window.from(),
            through: Some(SystemTime::now()),
            process_id: self.file_activity_process_id_filter()?,
            operation: match self.file_activity_type_filter.as_str() {
                "Created" => Some(FileOperation::Created),
                "Deleted" => Some(FileOperation::Deleted),
                "Read" => Some(FileOperation::Read),
                "Written" => Some(FileOperation::Written),
                "Renamed" => Some(FileOperation::Renamed),
                "Moved" => Some(FileOperation::Renamed),
                "AttributesChanged" => Some(FileOperation::AttributesChanged),
                _ => None,
            },
            path_contains: (!self.file_activity_search.trim().is_empty())
                .then(|| self.file_activity_search.trim().to_owned()),
            file_identity: None,
            source: None,
            order: EventOrder::NewestFirst,
            limit: FILE_ACTIVITY_PAGE_SIZE,
        })
    }

    fn request_file_activity_page(&mut self, append: bool) {
        if self.file_activity_reply.is_some() {
            return;
        }
        let query = match self.file_activity_query(if append {
            self.file_activity_cursor
        } else {
            None
        }) {
            Ok(query) => query,
            Err(error) => {
                self.error_message = Some(error);
                return;
            }
        };
        let Some(result) = self.with_service(|service| service.query_file_activity(query)) else {
            return;
        };
        match result {
            Ok(reply) => {
                self.file_activity_reply = Some((self.file_activity_generation, append, reply));
            }
            Err(error) => self.error_message = Some(error.to_string()),
        }
    }

    fn request_file_activity_rankings(&mut self) {
        if self.file_activity_rank_reply.is_some() {
            return;
        }
        let mut query = match self.file_activity_query(None) {
            Ok(query) => query,
            Err(error) => {
                self.error_message = Some(error);
                return;
            }
        };
        query.limit = FILE_RANKING_LIMIT;
        let Some(result) = self.with_service(|service| service.query_file_activity_rankings(query))
        else {
            return;
        };
        match result {
            Ok(reply) => {
                self.file_activity_rank_reply = Some((self.file_activity_generation, reply));
            }
            Err(error) => self.error_message = Some(error.to_string()),
        }
    }

    fn request_usn_journal_states(&mut self) {
        if self.usn_journal_states_reply.is_some() {
            return;
        }
        let Some(result) = self.with_service(|service| service.list_usn_journal_states(128)) else {
            return;
        };
        match result {
            Ok(reply) => self.usn_journal_states_reply = Some(reply),
            Err(error) => self.error_message = Some(error.to_string()),
        }
    }

    fn sync_usn_journal(&mut self) {
        if self.usn_journal_sync_reply.is_some() {
            return;
        }
        let volume_root = self.usn_volume_root.trim();
        if volume_root.is_empty() {
            self.error_message = Some(
                "Enter an NTFS volume root such as C:\\ before syncing its existing Journal."
                    .to_owned(),
            );
            return;
        }
        let Some(result) =
            self.with_service(|service| service.sync_usn_journal(volume_root.to_owned()))
        else {
            self.error_message = Some("Storage is not ready for USN Journal sync".to_owned());
            return;
        };
        match result {
            Ok(reply) => self.usn_journal_sync_reply = Some(reply),
            Err(error) => self.error_message = Some(error.to_string()),
        }
    }

    fn update_status_text(&mut self) {
        if let Some(session) = self
            .sessions
            .iter()
            .find(|session| session.state == SessionState::Recording)
        {
            self.last_status_text = format!("Recording · session {}", session.session_id);
        } else {
            self.last_status_text = "Idle · no live capture".to_owned();
        }
    }

    fn live_session(&self) -> Option<&StoredSession> {
        self.sessions
            .iter()
            .find(|session| session.state == SessionState::Recording)
    }

    fn start_live(&mut self) {
        if self.session_action_reply.is_some() {
            return;
        }
        if self.live_session().is_some() {
            self.data_sources
                .set_action_message("A live ETW capture is already active.");
            return;
        }
        let config = self.data_sources.selected_config();
        let etw_ids = [
            CollectorId::ProcessEtw,
            CollectorId::FileIoEtw,
            CollectorId::NetworkEtw,
        ];
        if !etw_ids.iter().all(|id| config.enabled_sources.contains(id)) {
            self.data_sources.set_action_message(
                "The selected preset does not include the existing combined Process/FileIo/Network ETW session.",
            );
            return;
        }
        if let Err(error) = self.data_sources.begin_sources_start(&etw_ids) {
            self.data_sources
                .set_action_message(format!("Cannot start ETW sources: {error}"));
            return;
        }
        let Some(result) = self.with_service(|service| {
            service.start_live_session_with_queue_capacity(
                format!("Live capture {}", chrono_like_timestamp(SystemTime::now())),
                config.queue_capacity,
            )
        }) else {
            for id in etw_ids {
                self.data_sources
                    .mark_start_error(id, "storage service is unavailable");
            }
            return;
        };
        match result {
            Ok(reply) => self.session_action_reply = Some((SessionAction::Start, reply)),
            Err(error) => {
                for id in etw_ids {
                    self.data_sources.mark_start_error(id, &error.to_string());
                }
                self.error_message = Some(error.to_string());
            }
        }
    }

    fn stop_live(&mut self, session_id: i64) {
        if self.session_action_reply.is_some() {
            return;
        }
        for id in [
            CollectorId::ProcessEtw,
            CollectorId::FileIoEtw,
            CollectorId::NetworkEtw,
        ] {
            self.data_sources.begin_source_stop(id);
        }
        let Some(result) = self.with_service(|service| service.stop_live_session(session_id))
        else {
            return;
        };
        match result {
            Ok(reply) => self.session_action_reply = Some((SessionAction::Stop(session_id), reply)),
            Err(error) => self.error_message = Some(error.to_string()),
        }
    }

    fn start_selected_preset(&mut self) {
        let config = self.data_sources.selected_config();
        if let Err(error) = config.validate() {
            self.data_sources
                .set_action_message(format!("Invalid preset configuration: {error}"));
            return;
        }
        let needs_etw = config.enabled_sources.iter().any(|id| {
            matches!(
                id,
                CollectorId::ProcessEtw | CollectorId::FileIoEtw | CollectorId::NetworkEtw
            )
        });
        let needs_metrics = config.enabled_sources.iter().any(|id| {
            matches!(
                id,
                CollectorId::CpuMetrics
                    | CollectorId::MemoryMetrics
                    | CollectorId::DiskMetrics
                    | CollectorId::NetworkInterfaceMetrics
                    | CollectorId::GpuMetrics
            )
        });
        let etw_already_active =
            self.live_session().is_some() || self.session_action_reply.is_some();
        let metrics_already_active = self
            .monitor_runs
            .iter()
            .any(|run| run.state == MonitorRunState::Recording)
            || self.monitor_action_reply.is_some();
        if needs_etw {
            self.start_live();
        }
        if needs_metrics {
            self.start_monitoring();
        }
        if let Some(retention) = config.history_retention
            && self.retention_reply.is_none()
            && let Some(result) =
                self.with_service(|service| service.set_metric_retention(Some(retention)))
        {
            match result {
                Ok(reply) => self.retention_reply = Some(reply),
                Err(error) => self
                    .data_sources
                    .set_action_message(format!("Could not configure metric retention: {error}")),
            }
        }
        self.data_sources.arm_duration(
            config.duration,
            needs_etw && !etw_already_active,
            needs_metrics && !metrics_already_active,
        );
        self.data_sources.set_action_message(format!(
            "Requested preset {}. ETW and metric workers remain independently managed. USN is on-demand.",
            config.preset.label()
        ));
    }

    fn stop_selected_preset(&mut self) {
        if let Some(session_id) = self.live_session().map(|session| session.session_id) {
            self.stop_live(session_id);
        }
        if let Some(run_id) = self
            .monitor_runs
            .iter()
            .find(|run| run.state == MonitorRunState::Recording)
            .map(|run| run.run_id)
        {
            self.stop_monitoring(run_id);
        }
        self.data_sources.arm_duration(None, false, false);
        self.data_sources
            .set_action_message("Stop requests sent to active ETW and metric collectors.");
    }

    fn render_header(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.heading("TraceLens");
            ui.add_space(12.0);
            let active = self.live_session().is_some();
            let color = if active {
                egui::Color32::from_rgb(84, 204, 137)
            } else {
                ui.visuals().weak_text_color()
            };
            ui.colored_label(color, format!("● {}", self.last_status_text));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if active {
                    let session_id = self.live_session().map(|session| session.session_id);
                    if ui
                        .add_enabled(
                            self.session_action_reply.is_none(),
                            egui::Button::new("Stop capture"),
                        )
                        .clicked()
                        && let Some(session_id) = session_id
                    {
                        self.stop_live(session_id);
                    }
                } else if ui
                    .add_enabled(
                        self.has_service() && self.session_action_reply.is_none(),
                        egui::Button::new("Start live capture"),
                    )
                    .clicked()
                {
                    self.start_live();
                }
            });
        });
    }

    fn set_page(&mut self, page: Page) {
        if self.page == page {
            return;
        }
        if self.page == Page::PerformanceLab {
            self.invalidate_performance_analysis();
        }
        self.page = page;
        self.recent_pages.retain(|recent| *recent != page);
        self.recent_pages.insert(0, page);
        self.recent_pages.truncate(5);
    }

    fn navigate_to(&mut self, page: Page) {
        let previous = self.page;
        self.set_page(page);
        if previous == page {
            return;
        }
        if matches!(
            page,
            Page::ProcessExplorer | Page::EventExplorer | Page::Timeline
        ) {
            self.reset_event_page();
        } else if page == Page::FileSystem {
            self.reset_file_activity_page();
            self.request_file_activity_rankings();
            self.request_usn_journal_states();
        } else if page == Page::NetworkLab {
            self.network_lab.session_id = self.selected_session_id;
            self.reset_network_lab_queries();
            self.request_monitor_runs();
            self.request_metric_samples();
        } else if page == Page::PerformanceLab {
            self.request_monitor_runs();
            self.request_metric_samples();
        } else if page == Page::AdvancedProfiler {
            self.profiler.request_runs(&self.service);
        } else if page == Page::DataSources {
            self.request_sessions();
            self.request_monitor_runs();
        }
    }

    fn render_sidebar(&mut self, ui: &mut egui::Ui) {
        ui.add_space(6.0);
        for (group, pages) in Page::GROUPS {
            ui.add_space(5.0);
            ui.label(egui::RichText::new(group.to_uppercase()).small().strong());
            for &(page, label, icon) in pages {
                if ui
                    .selectable_label(self.page == page, format!("{icon}   {label}"))
                    .clicked()
                {
                    self.navigate_to(page);
                }
            }
        }
        ui.add_space(18.0);
        ui.separator();
        ui.add_space(8.0);
        ui.label(egui::RichText::new("TRACE SOURCE").small().strong());
        ui.label(if self.live_session().is_some() {
            "Live Windows ETW"
        } else if self.sessions.is_empty() {
            "No trace sessions"
        } else {
            "SQLite trace history"
        });
        ui.add_space(8.0);
        if self.sessions.is_empty() && self.has_service() {
            ui.label(egui::RichText::new("No test data is loaded.").small());
        }
    }

    fn render_command_palette(&mut self, context: &egui::Context) {
        if context.input(|input| input.modifiers.command && input.key_pressed(egui::Key::K)) {
            self.open_command_palette();
        }
        if !self.command_open {
            return;
        }

        if context.input(|input| input.key_pressed(egui::Key::Escape)) {
            self.command_open = false;
            return;
        }
        let matches = Page::search(&self.command_query);
        let mut selected = None;
        egui::Window::new("Quick navigation")
            .id(egui::Id::unique("command_palette"))
            .collapsible(false)
            .resizable(false)
            .default_width(420.0)
            .anchor(egui::Align2::CENTER_TOP, egui::vec2(0.0, 90.0))
            .show(context, |ui| {
                ui.label("Search pages · Ctrl+K to open");
                let search = ui.add(
                    egui::TextEdit::singleline(&mut self.command_query)
                        .hint_text("Type a page name…")
                        .desired_width(f32::INFINITY),
                );
                if self.command_focus_requested {
                    search.request_focus();
                    self.command_focus_requested = false;
                }
                let enter = ui.input(|input| input.key_pressed(egui::Key::Enter));
                egui::ScrollArea::vertical()
                    .max_height(320.0)
                    .show(ui, |ui| {
                        for (index, (page, label, icon)) in matches.iter().enumerate() {
                            let result = ui.selectable_label(
                                false,
                                format!("{icon}   {label}{}", if index == 0 { "   ↵" } else { "" }),
                            );
                            if result.clicked() || (enter && index == 0) {
                                selected = Some(*page);
                            }
                        }
                    });
                if matches.is_empty() {
                    ui.weak("No matching page");
                }
            });
        if let Some(page) = selected {
            self.command_open = false;
            self.navigate_to(page);
        }
    }

    fn render_recent_pages(&mut self, ui: &mut egui::Ui) {
        let pages = self.recent_pages.clone();
        ui.horizontal_wrapped(|ui| {
            ui.weak("Recent");
            for page in pages {
                let label = page.label();
                if ui.small_button(label).clicked() {
                    self.navigate_to(page);
                }
            }
            if ui.small_button("⌕  Search pages  Ctrl+K").clicked() {
                self.open_command_palette();
            }
        });
        ui.separator();
    }

    fn open_command_palette(&mut self) {
        self.command_open = true;
        self.command_query.clear();
        self.command_focus_requested = true;
    }

    fn render_page(&mut self, ui: &mut egui::Ui) -> Option<crate::assistant::AssistantNavigation> {
        self.render_assistant_evidence_focus(ui);
        match self.page {
            Page::AiAssistant => self.assistant.render(ui),
            page => {
                let mut diagnostic_navigation = None;
                match page {
                    Page::Dashboard => self.render_dashboard(ui),
                    Page::ProcessExplorer => self.render_process_explorer(ui),
                    Page::EventExplorer => self.render_event_explorer(ui),
                    Page::Timeline => self.render_timeline(ui),
                    Page::Sessions => self.render_sessions(ui),
                    Page::SystemMonitor => self.render_system_monitor(ui),
                    Page::NetworkLab => self.render_network_lab(ui),
                    Page::PerformanceLab => self.render_performance_lab(ui),
                    Page::AdvancedProfiler => self.profiler.render(ui, &self.service),
                    Page::AdvancedAnalysis => self.render_advanced_analysis(ui),
                    Page::FileSystem => self.render_file_system(ui),
                    Page::DataSources => {
                        let network = self.with_service(StorageService::network_live_status);
                        let metric_storage = self.with_service(StorageService::metric_stats);
                        let active_session = self
                            .sessions
                            .iter()
                            .find(|session| session.state == SessionState::Recording);
                        let metrics_active = self
                            .monitor_runs
                            .iter()
                            .any(|run| run.state == MonitorRunState::Recording);
                        let action = self.data_sources.render(
                            ui,
                            Some(&self.stats),
                            metric_storage.as_ref(),
                            network.as_ref(),
                            active_session,
                            metrics_active,
                        );
                        match action {
                            Some(DataSourcesAction::StartPreset) => self.start_selected_preset(),
                            Some(DataSourcesAction::StopPreset) => self.stop_selected_preset(),
                            Some(DataSourcesAction::OpenSystemMonitor) => {
                                self.set_page(Page::SystemMonitor);
                                self.request_monitor_runs();
                                self.request_metric_samples();
                            }
                            Some(DataSourcesAction::OpenFileSystem) => {
                                self.set_page(Page::FileSystem);
                                self.reset_file_activity_page();
                                self.request_file_activity_rankings();
                                self.request_usn_journal_states();
                            }
                            None => {}
                        }
                    }
                    Page::Diagnostics => {
                        diagnostic_navigation = self.diagnostics.render(ui);
                    }
                    Page::KnowledgeBase => self.knowledge.render(ui),
                    Page::PluginManager => self.plugins.render(ui),
                    Page::Settings => self.render_settings(ui),
                    Page::AiAssistant => unreachable!("handled above"),
                }
                diagnostic_navigation
            }
        }
    }

    fn navigate_assistant_evidence(&mut self, navigation: crate::assistant::AssistantNavigation) {
        use tracelens_assistant::EvidenceReference;

        match navigation {
            crate::assistant::AssistantNavigation::Evidence { reference, record } => {
                self.assistant_evidence_focus = record.map(|record| *record);
                match reference {
                    EvidenceReference::ProcessEvent {
                        session_id,
                        event_id,
                    } => {
                        self.selected_session_id = Some(session_id);
                        self.set_page(Page::AdvancedAnalysis);
                        self.request_source_event(event_id);
                    }
                    EvidenceReference::MetricSample { monitor_run_id, .. } => {
                        self.selected_monitor_run_id = Some(monitor_run_id);
                        self.metric_time_window = TimeWindow::SevenDays;
                        self.metric_samples_reply = None;
                        self.metric_query_loaded = false;
                        self.set_page(Page::SystemMonitor);
                        self.request_monitor_runs();
                        self.request_metric_samples();
                    }
                    EvidenceReference::FileActivity {
                        session_id,
                        activity_id,
                    } => {
                        self.selected_session_id = session_id;
                        self.file_activity_session_id = session_id;
                        self.file_activity_time_window = TimeWindow::SevenDays;
                        self.file_activity_search.clear();
                        self.file_activity_process_filter.clear();
                        self.file_activity_type_filter.clear();
                        self.set_page(Page::FileSystem);
                        self.reset_file_activity_page();
                        self.selected_file_activity_id = Some(activity_id);
                        self.info_message = Some(format!(
                            "Opened File System evidence reference {activity_id}. The selected observation is highlighted when it is present in the bounded page."
                        ));
                    }
                    EvidenceReference::NetworkEvent {
                        session_id,
                        network_event_id,
                    } => {
                        self.network_lab.session_id = Some(session_id);
                        self.metric_time_window = TimeWindow::SevenDays;
                        self.set_page(Page::NetworkLab);
                        self.reset_network_lab_queries();
                        self.info_message = Some(format!(
                            "Opened Network Lab evidence reference {network_event_id}. The event list is bounded to the newest page."
                        ));
                    }
                    EvidenceReference::Relation {
                        session_id,
                        relation_id,
                    } => {
                        self.selected_session_id = Some(session_id);
                        self.set_page(Page::AdvancedAnalysis);
                        self.info_message = Some(format!(
                            "Opened the process topology for relation {relation_id}."
                        ));
                    }
                    EvidenceReference::Rule {
                        task_id,
                        rule_id,
                        version,
                    } => {
                        self.set_page(Page::Diagnostics);
                        self.info_message = Some(format!(
                            "Rule evidence task {task_id} · {rule_id} v{version}."
                        ));
                    }
                    EvidenceReference::DiagnosticHistory { history_id } => {
                        self.set_page(Page::KnowledgeBase);
                        self.knowledge.open_record(
                            history_id,
                            tracelens_assistant::KnowledgeRecordKind::History,
                        );
                    }
                    EvidenceReference::KnowledgeCase { case_id } => {
                        self.set_page(Page::KnowledgeBase);
                        self.knowledge
                            .open_record(case_id, tracelens_assistant::KnowledgeRecordKind::Case);
                    }
                }
            }
            crate::assistant::AssistantNavigation::KnowledgeRecord { id, kind } => {
                self.set_page(Page::KnowledgeBase);
                self.knowledge.open_record(id, kind);
            }
            crate::assistant::AssistantNavigation::SaveDiagnostic { task_id, report } => {
                self.set_page(Page::KnowledgeBase);
                self.knowledge.save_diagnostic(task_id, *report);
            }
        }
    }

    fn render_assistant_evidence_focus(&mut self, ui: &mut egui::Ui) {
        let Some(record) = self.assistant_evidence_focus.as_ref() else {
            return;
        };
        let mut close = false;
        ui.group(|ui| {
            ui.horizontal(|ui| {
                ui.strong("AI evidence focus");
                if ui.small_button("Clear focus").clicked() {
                    close = true;
                }
            });
            ui.label(format!(
                "{} · {} · {:?}",
                record.timestamp_unix_ms.map_or_else(
                    || "time unavailable".to_owned(),
                    |value| format!("{value} ms UTC")
                ),
                record.summary,
                record.reference,
            ));
            if let Some(metric) = &record.metric {
                ui.small(format!(
                    "Metric detail · {} · {} {} · {} · source {}",
                    metric.metric_type,
                    metric
                        .value
                        .map_or_else(|| "unavailable".to_owned(), |value| format!("{value:.2}")),
                    metric.unit,
                    metric.collection_status,
                    metric.source,
                ));
            }
            if let Some(process) = &record.process_instance_id {
                ui.small(format!(
                    "Process instance · session {} · start event {}",
                    process.session_id, process.start_event_id
                ));
            }
            if let Some(image) = &record.sensitive.process_image {
                ui.small(format!("Process image · {image}"));
            }
            if let Some(command_line) = &record.sensitive.command_line {
                ui.small(format!("Command line · {command_line}"));
            }
            if let Some(path) = &record.sensitive.file_path {
                ui.small(format!("Observed path · {path}"));
            }
            if let Some(address) = &record.sensitive.local_address {
                ui.small(format!("Local endpoint · {address}"));
            }
            if let Some(address) = &record.sensitive.remote_address {
                ui.small(format!("Remote endpoint · {address}"));
            }
        });
        if close {
            self.assistant_evidence_focus = None;
        }
    }

    fn render_dashboard(&mut self, ui: &mut egui::Ui) {
        ui.heading("Dashboard");
        ui.label("A live overview of process tracing and stored sessions.");
        ui.add_space(12.0);
        let active = self.live_session();
        ui.horizontal_wrapped(|ui| {
            metric_card(
                ui,
                "COLLECTION",
                if active.is_some() {
                    "Recording"
                } else {
                    "Idle"
                },
            );
            metric_card(ui, "SESSIONS LOADED", &self.sessions.len().to_string());
            metric_card(
                ui,
                "PERSISTED THIS RUN",
                &self.stats.persisted_events.to_string(),
            );
            metric_card(
                ui,
                "DROPPED THIS RUN",
                &self.stats.dropped_events.to_string(),
            );
        });
        ui.add_space(18.0);
        ui.group(|ui| {
            ui.set_min_width(ui.available_width());
            ui.label(egui::RichText::new("LIVE CAPTURE HEALTH").strong());
            if let Some(session) = active {
                ui.label(format!("Session {} · {}", session.session_id, session.name));
                ui.horizontal_wrapped(|ui| {
                    small_stat(ui, "ETW events lost", session.etw_events_lost);
                    small_stat(ui, "Collector queue drops", session.collector_queue_drops);
                    small_stat(ui, "Storage queue drops", session.storage_queue_drops);
                    small_stat(ui, "Decode errors", session.decode_errors);
                });
                if let Some(error) = &session.last_error {
                    ui.colored_label(egui::Color32::LIGHT_RED, error);
                }
            } else {
                ui.label("No live ETW session is active.");
                ui.label("Start capture to observe real Windows process start and exit events.");
            }
            ui.label(format!(
                "Storage worker · {} submitted · {} persisted · {} write failures",
                self.stats.submitted_events, self.stats.persisted_events, self.stats.write_errors
            ));
        });
        ui.add_space(16.0);
        ui.horizontal(|ui| {
            ui.heading("Recent sessions");
            if ui.button("Refresh").clicked() {
                self.request_sessions();
            }
            if ui.button("Browse events →").clicked() {
                self.set_page(Page::EventExplorer);
                self.reset_event_page();
            }
        });
        if self.sessions.is_empty() {
            ui.add_space(8.0);
            ui.label("No sessions yet. Start a live capture to create a real ETW trace.");
        } else {
            let mut open_session = None;
            egui::ScrollArea::vertical()
                .id_salt("dashboard_sessions")
                .max_height(260.0)
                .show_rows(ui, 34.0, self.sessions.len().min(8), |ui, rows| {
                    for index in rows {
                        let session = &self.sessions[index];
                        ui.horizontal(|ui| {
                            state_pill(ui, session.state);
                            ui.label(format!(
                                "{}  ·  {} events",
                                session.name, session.event_count
                            ));
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if ui.small_button("Open").clicked() {
                                        open_session = Some(session.session_id);
                                    }
                                },
                            );
                        });
                    }
                });
            if let Some(session_id) = open_session {
                self.selected_session_id = Some(session_id);
                self.set_page(Page::EventExplorer);
                self.reset_event_page();
            }
        }
    }

    fn render_filters(&mut self, ui: &mut egui::Ui) {
        let mut changed = false;
        ui.horizontal_wrapped(|ui| {
            ui.label("Session");
            let selected_name = self
                .selected_session_id
                .and_then(|id| {
                    self.sessions
                        .iter()
                        .find(|session| session.session_id == id)
                })
                .map(|session| session.name.clone())
                .unwrap_or_else(|| "Select session".to_owned());
            egui::ComboBox::from_id_salt("selected_session")
                .selected_text(selected_name)
                .show_ui(ui, |ui| {
                    for session in &self.sessions {
                        let response = ui.selectable_value(
                            &mut self.selected_session_id,
                            Some(session.session_id),
                            format!("{} · {}", session.name, state_text(session.state)),
                        );
                        changed |= response.changed();
                    }
                });
            ui.label("Window");
            egui::ComboBox::from_id_salt("time_window")
                .selected_text(
                    TimeWindow::ALL
                        .iter()
                        .find(|(window, _)| *window == self.time_window)
                        .map_or("Last 24 hours", |(_, label)| *label),
                )
                .show_ui(ui, |ui| {
                    for (window, label) in TimeWindow::ALL {
                        changed |= ui
                            .selectable_value(&mut self.time_window, window, label)
                            .changed();
                    }
                });
            ui.label("PID");
            let pid = ui.add(
                egui::TextEdit::singleline(&mut self.process_filter)
                    .hint_text("Any process")
                    .desired_width(110.0),
            );
            changed |= pid.changed();
            if ui.button("Apply").clicked() {
                changed = true;
            }
            if ui.button("Clear PID").clicked() && !self.process_filter.is_empty() {
                self.process_filter.clear();
                changed = true;
            }
        });
        if changed {
            self.reset_event_page();
        }
    }

    fn render_event_explorer(&mut self, ui: &mut egui::Ui) {
        ui.heading("Event Explorer");
        ui.label("Query stored process lifecycle events by session, time window, and PID.");
        self.render_filters(ui);
        ui.add_space(8.0);
        if self.selected_session_id.is_none() {
            ui.label("Select or create a session to browse events.");
            return;
        }
        if self.events.is_empty() && self.events_reply.is_some() {
            ui.spinner();
            ui.label("Querying a bounded event page…");
            return;
        }
        ui.horizontal(|ui| {
            ui.label(format!(
                "{} events loaded · page size {} · newest first",
                self.events.len(),
                EVENT_PAGE_SIZE
            ));
            if ui.button("Refresh latest").clicked() {
                self.reset_event_page();
            }
            if ui
                .add_enabled(
                    self.has_more_events && self.events_reply.is_none(),
                    egui::Button::new("Load older events"),
                )
                .clicked()
            {
                self.request_events(true);
            }
        });
        ui.add_space(8.0);
        ui.columns(2, |columns| {
            self.render_event_list(&mut columns[0], "event_explorer_rows");
            self.render_event_detail(&mut columns[1]);
        });
    }

    fn render_event_list(&mut self, ui: &mut egui::Ui, id: &'static str) {
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            if self.events.is_empty() {
                ui.label("No events match this query.");
                return;
            }
            egui::ScrollArea::vertical()
                .id_salt(id)
                .auto_shrink([false, false])
                .show_rows(ui, 38.0, self.events.len(), |ui, rows| {
                    for index in rows {
                        let event = &self.events[index];
                        let summary = event_summary(event);
                        let selected = self.selected_event_id == Some(event.event_id);
                        if ui.selectable_label(selected, summary).clicked() {
                            self.selected_event_id = Some(event.event_id);
                        }
                    }
                });
        });
    }

    fn render_event_detail(&self, ui: &mut egui::Ui) {
        ui.group(|ui| {
            ui.set_min_width(ui.available_width());
            ui.label(egui::RichText::new("EVENT DETAILS").strong());
            let Some(event) = self
                .selected_event_id
                .and_then(|id| self.events.iter().find(|event| event.event_id == id))
            else {
                ui.label("Choose an event to inspect its normalized fields.");
                return;
            };
            ui.separator();
            ui.label(format!("Event row · {}", event.event_id));
            ui.label(format!("Session · {}", event.session_id));
            ui.label(format!(
                "Timestamp · {}",
                format_time(event.event.timestamp)
            ));
            match &event.event.kind {
                TraceEventKind::Process(process) => {
                    ui.label(format!("Action · {}", action_text(process.action)));
                    ui.label(format!("Process ID · {}", process.process_id));
                    ui.label(format!(
                        "Parent process ID · {}",
                        process
                            .parent_process_id
                            .map_or_else(|| "—".to_owned(), |pid| pid.to_string())
                    ));
                    ui.label(format!(
                        "Image · {}",
                        process.image_name.as_deref().unwrap_or("unknown")
                    ));
                    ui.label(format!(
                        "Command line · {}",
                        process
                            .command_line
                            .as_deref()
                            .unwrap_or("not provided by provider")
                    ));
                }
            }
        });
    }

    fn render_process_explorer(&mut self, ui: &mut egui::Ui) {
        ui.heading("Process Explorer");
        ui.label(
            "Most recent lifecycle record per PID in the current bounded event window. Loading older pages moves this window toward older history, so these rows do not represent guaranteed current system state.",
        );
        self.render_filters(ui);
        ui.add_space(8.0);
        let latest = latest_process_events(&self.events);
        let mut process_ids = latest.keys().copied().collect::<Vec<_>>();
        process_ids.sort_unstable();
        ui.label(format!(
            "{} process IDs represented in {} loaded events. Load older pages for additional history.",
            process_ids.len(),
            self.events.len()
        ));
        let mut selected_process = None;
        egui::ScrollArea::vertical()
            .id_salt("process_explorer_rows")
            .auto_shrink([false, false])
            .show_rows(ui, 42.0, process_ids.len(), |ui, rows| {
                for index in rows {
                    let process_id = process_ids[index];
                    let Some((process, timestamp)) = latest.get(&process_id) else {
                        continue;
                    };
                    ui.horizontal(|ui| {
                        ui.monospace(format!("PID {:>7}", process.process_id));
                        state_action_pill(ui, process.action);
                        ui.label(process.image_name.as_deref().unwrap_or("Unknown image"));
                        ui.label(format!(
                            "Parent {}",
                            process
                                .parent_process_id
                                .map_or_else(|| "—".to_owned(), |pid| pid.to_string())
                        ));
                        ui.label(format_time(*timestamp));
                        if ui.small_button("Events").clicked() {
                            selected_process = Some(process_id);
                        }
                    });
                }
            });
        if let Some(process_id) = selected_process {
            self.process_filter = process_id.to_string();
            self.set_page(Page::EventExplorer);
            self.reset_event_page();
        }
        if self.has_more_events && ui.button("Load older process activity").clicked() {
            self.request_events(true);
        }
    }

    fn render_advanced_analysis(&mut self, ui: &mut egui::Ui) {
        ui.heading("Advanced Analysis");
        ui.label("Event-backed process lifecycle and parent-child relationships for one persisted session.");

        let previous_session = self.selected_session_id;
        let previous_window = self.analysis_time_window;
        let previous_pid_filter = self.analysis_process_filter.clone();
        ui.horizontal_wrapped(|ui| {
            ui.label("Session");
            let selected_name = self
                .selected_session_id
                .and_then(|id| {
                    self.sessions
                        .iter()
                        .find(|session| session.session_id == id)
                })
                .map(|session| session.name.clone())
                .unwrap_or_else(|| "Select session".to_owned());
            egui::ComboBox::from_id_salt("analysis_session")
                .selected_text(selected_name)
                .show_ui(ui, |ui| {
                    for session in &self.sessions {
                        ui.selectable_value(
                            &mut self.selected_session_id,
                            Some(session.session_id),
                            format!("{} · {}", session.name, state_text(session.state)),
                        );
                    }
                });
            ui.label("Time window");
            egui::ComboBox::from_id_salt("analysis_time_window")
                .selected_text(
                    TimeWindow::ALL
                        .iter()
                        .find(|(window, _)| *window == self.analysis_time_window)
                        .map_or("Last 24 hours", |(_, label)| *label),
                )
                .show_ui(ui, |ui| {
                    for (window, label) in TimeWindow::ALL {
                        ui.selectable_value(&mut self.analysis_time_window, window, label);
                    }
                });
            ui.label("PID");
            ui.add(
                egui::TextEdit::singleline(&mut self.analysis_process_filter)
                    .desired_width(90.0)
                    .hint_text("all"),
            );
        });

        if previous_session != self.selected_session_id {
            self.cancel_process_analysis();
            self.analysis_summary = None;
            self.reset_analysis_pages();
            self.selected_source_event_id = None;
            self.source_event_detail = None;
            self.event_lookup_reply = None;
        } else if previous_window != self.analysis_time_window
            || previous_pid_filter != self.analysis_process_filter
        {
            self.reset_analysis_pages();
            self.request_analysis_pages();
        }

        ui.horizontal(|ui| {
            let running = self.process_analysis_reply.is_some();
            if ui
                .add_enabled(
                    self.selected_session_id.is_some() && !running,
                    egui::Button::new("Analyze selected session"),
                )
                .clicked()
            {
                self.start_process_analysis();
            }
            let cancelling = self
                .process_analysis_cancel
                .as_ref()
                .is_some_and(|flag| flag.load(Ordering::Relaxed));
            if ui
                .add_enabled(running && !cancelling, egui::Button::new("Cancel"))
                .clicked()
            {
                self.cancel_process_analysis();
            }
            if running {
                ui.label(if cancelling {
                    "Cancellation requested…"
                } else {
                    "Analyzing persisted events in the background…"
                });
            }
        });

        ui.group(|ui| {
            ui.set_min_width(ui.available_width());
            ui.label(egui::RichText::new("SOURCE CAPABILITIES").strong());
            ui.label("Process events come from the selected SQLite trace. Each observed start is anchored to its source event, so repeated starts keep distinct instance IDs even when actual PID reuse cannot be confirmed.");
            ui.colored_label(egui::Color32::from_rgb(216, 174, 83),
                "File activity and individual TCP connection events are unavailable in the normalized event store. No process-file or process-connection edges are generated.");
            ui.label("Relations preserve source event IDs. Temporal proximity alone is not reported as causation.");
        });
        ui.group(|ui| {
            ui.label(egui::RichText::new("METRIC ANOMALY COVERAGE").strong());
            ui.label("CPU, disk, network, and GPU anomaly clustering is unavailable here because the current metric runs are stored separately from ETW sessions and have no event-level join evidence.");
            ui.label("Implemented detection · process-start bursts. Unavailable detection · high-frequency file activity, disk I/O bursts, network-connection surges, system-resource anomalies, and general per-process abnormal-activity clusters.");
            ui.horizontal_wrapped(|ui| {
                ui.label("System Monitor can display its real sampled metrics and collection status.");
                if ui.button("Open System Monitor").clicked() {
                    self.set_page(Page::SystemMonitor);
                }
            });
        });

        let Some(session_id) = self.selected_session_id else {
            ui.label("Select a session to inspect event-backed process relations.");
            return;
        };
        let Some(summary) = self
            .analysis_summary
            .clone()
            .filter(|summary| summary.session_id == session_id)
        else {
            if self.process_analysis_reply.is_none() {
                ui.label("No analysis is loaded for this session. Run analysis to build a process relationship view from persisted events.");
            }
            return;
        };
        let total_instances = summary.process_instance_count;
        let total_relations = summary.relation_count;
        let unmatched_exits = summary.unmatched_exit_count;
        let algorithm_version = summary.algorithm_version.clone();

        if let Some(session) = self
            .sessions
            .iter()
            .find(|session| session.session_id == session_id)
        {
            ui.group(|ui| {
                ui.label(egui::RichText::new("SESSION COMPLETENESS AND LOSS").strong());
                ui.label(format!("{} persisted events · {} · algorithm {}", session.event_count,
                    state_text(session.state), algorithm_version));
                ui.horizontal_wrapped(|ui| {
                    small_stat(ui, "ETW events lost", session.etw_events_lost);
                    small_stat(ui, "Collector queue drops", session.collector_queue_drops);
                    small_stat(ui, "Storage queue drops", session.storage_queue_drops);
                    small_stat(ui, "Decode errors", session.decode_errors);
                });
                ui.small("These counters describe known loss. Zero counters do not prove complete provider coverage.");
            });
        }
        ui.horizontal_wrapped(|ui| {
            ui.label("Summary counts are session-wide. The selected time window filters the paged detail records below.");
        });
        ui.horizontal_wrapped(|ui| {
            metric_card(ui, "PROCESS INSTANCES", &total_instances.to_string());
            metric_card(ui, "EVENT-BACKED RELATIONS", &total_relations.to_string());
            metric_card(ui, "UNMATCHED EXITS", &unmatched_exits.to_string());
            metric_card(ui, "SESSION", &session_id.to_string());
        });

        ui.heading("Process relationship topology");
        ui.label("The drawing uses a bounded set of loaded nodes and only persisted parent-child relation records.");
        if let Some(instance_id) =
            render_process_topology(ui, &self.process_instances, &self.relations)
        {
            if self.expanded_process_instance_ids.first() == Some(&instance_id) {
                self.expanded_process_instance_ids.clear();
            } else {
                self.expanded_process_instance_ids.clear();
                self.expanded_process_instance_ids.push(instance_id);
            }
        }

        ui.heading("Process instances");
        ui.label(format!(
            "{} instances cached · {} total · at most {} rows retained.",
            self.process_instances.len(),
            total_instances,
            MAX_ANALYSIS_ROWS
        ));
        let mut toggle_instance = None;
        egui::ScrollArea::vertical()
            .id_salt("analysis_process_instances")
            .max_height(300.0)
            .show_rows(ui, 36.0, self.process_instances.len(), |ui, rows| {
                for instance in &self.process_instances[rows] {
                    let id = instance.id.to_string();
                    let expanded = self.expanded_process_instance_ids.first() == Some(&id);
                    if ui
                        .selectable_label(
                            expanded,
                            format!(
                                "{}  PID {}  {}{}",
                                if expanded { "▾" } else { "▸" },
                                instance.process_id,
                                instance.image_name.as_deref().unwrap_or("Unknown image"),
                                if instance.superseded_without_observed_exit {
                                    " · later same-PID start, no observed exit"
                                } else {
                                    ""
                                }
                            ),
                        )
                        .clicked()
                    {
                        toggle_instance = Some(id);
                    }
                }
            });
        if let Some(instance_id) = toggle_instance {
            if self.expanded_process_instance_ids.first() == Some(&instance_id) {
                self.expanded_process_instance_ids.clear();
            } else {
                self.expanded_process_instance_ids.clear();
                self.expanded_process_instance_ids.push(instance_id);
            }
        }
        if let Some(instance) = self.process_instances.iter().find(|instance| {
            self.expanded_process_instance_ids
                .first()
                .is_some_and(|id| id == &instance.id.to_string())
        }) {
            let mut open_event = None;
            ui.group(|ui| {
                ui.label(egui::RichText::new(format!("Process instance {}", instance.id)).strong());
                ui.label(format!(
                    "Started · {}",
                    format_time(instance.start_timestamp)
                ));
                if let Some(end) = instance.end_timestamp {
                    ui.label(format!("Exited · {}", format_time(end)));
                    let runtime = end
                        .duration_since(instance.start_timestamp)
                        .unwrap_or_default();
                    ui.label(format!(
                        "Observed runtime · {}s",
                        runtime.as_secs_f64()
                    ));
                } else if instance.superseded_without_observed_exit {
                    ui.label("A later start with this PID was observed, but no exit event was observed. PID reuse is not confirmed.");
                    ui.label("Observed runtime · unknown");
                } else {
                    ui.label("Exit · not observed in the analyzed session.");
                    ui.label("Observed runtime · unknown");
                }
                ui.label(format!(
                    "Parent PID · {}",
                    instance
                        .parent_process_id
                        .map_or_else(|| "unknown".to_owned(), |pid| pid.to_string())
                ));
                ui.label(format!(
                    "Parent resolution · {:?}",
                    instance.parent_resolution
                ));
                ui.label(format!("Children · {}", instance.child_instance_ids.len()));
                ui.label(format!(
                    "Abnormal exit · {}",
                    instance
                        .abnormal_exit
                        .map_or("unknown".to_owned(), |value| value.to_string())
                ));
                if let Some(command_line) = &instance.command_line {
                    ui.label(format!("Command line · {command_line}"));
                }
                ui.horizontal(|ui| {
                    if ui
                        .small_button(format!("Start event · {}", instance.start_event_id))
                        .clicked()
                    {
                        open_event = Some(instance.start_event_id);
                    }
                    if let Some(event_id) = instance.end_event_id
                        && ui
                            .small_button(format!("Exit event · {event_id}"))
                            .clicked()
                    {
                        open_event = Some(event_id);
                    }
                });
                for child in instance.child_instance_ids.iter().take(16) {
                    ui.small(format!("Child instance · {child}"));
                }
                if instance.child_instance_ids.len() > 16 {
                    ui.small(format!(
                        "{} more child instances",
                        instance.child_instance_ids.len() - 16
                    ));
                }
            });
            if let Some(event_id) = open_event {
                self.request_source_event(event_id);
            }
        }
        if self.process_instances_has_more {
            ui.horizontal(|ui| {
                ui.label("More process instances are available in storage.");
                if ui
                    .add_enabled(
                        self.process_instances_reply.is_none(),
                        egui::Button::new("Load next instance page"),
                    )
                    .clicked()
                {
                    self.request_process_instance_page(true);
                }
            });
        }

        ui.add_space(8.0);
        ui.heading("Process activity timeline");
        ui.label("This bounded view plots observed process start and exit times from the loaded instance page. It does not represent file, network, or metric events. Missing exit times remain unknown.");
        if let Some(instance_id) = render_process_activity_timeline(ui, &self.process_instances) {
            if self.expanded_process_instance_ids.first() == Some(&instance_id) {
                self.expanded_process_instance_ids.clear();
            } else {
                self.expanded_process_instance_ids.clear();
                self.expanded_process_instance_ids.push(instance_id);
            }
        }

        ui.heading("Relationship evidence");
        ui.horizontal(|ui| {
            ui.checkbox(
                &mut self.show_process_lifecycle_relations,
                "Process lifecycle",
            );
            ui.checkbox(&mut self.show_parent_child_relations, "Parent-child");
            ui.add_enabled(false, egui::Button::new("Process-file · unavailable"));
            ui.add_enabled(false, egui::Button::new("Process-network · unavailable"));
        });
        let relation_visible = |relation: &Relation| match relation.relation_type {
            RelationType::ProcessLifecycle => self.show_process_lifecycle_relations,
            RelationType::ParentChild => self.show_parent_child_relations,
        };
        let relation_count = self
            .relations
            .iter()
            .filter(|relation| relation_visible(relation))
            .count();
        let mut open_event = None;
        egui::ScrollArea::vertical()
            .id_salt("analysis_relations")
            .max_height(300.0)
            .show_rows(ui, 68.0, relation_count, |ui, rows| {
                for relation in self
                    .relations
                    .iter()
                    .filter(|relation| relation_visible(relation))
                    .skip(rows.start)
                    .take(rows.end - rows.start)
                {
                    ui.group(|ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.strong(relation.relation_type.to_string());
                            ui.label(format!("{} confidence", relation.confidence_level));
                            ui.label(format!(
                                "{} → {}",
                                format_time(relation.start_timestamp),
                                format_time(relation.end_timestamp)
                            ));
                            ui.small(format!(
                                "{} · {}",
                                relation.algorithm_version, relation.relation_id
                            ));
                        });
                        ui.label(&relation.evidence_description);
                        ui.label(format!(
                            "Entities · {}",
                            relation.source_entity_ids.join(", ")
                        ));
                        ui.horizontal_wrapped(|ui| {
                            ui.label("Source events");
                            for event_id in &relation.source_event_ids {
                                if ui.small_button(event_id.to_string()).clicked() {
                                    open_event = Some(*event_id);
                                }
                            }
                        });
                    });
                }
            });
        if relation_count == 0 {
            ui.label("No relations match these type filters. Source coverage may be incomplete.");
        }
        if self.relations_has_more {
            ui.horizontal(|ui| {
                ui.label("More relation records are available in storage.");
                if ui
                    .add_enabled(
                        self.relations_reply.is_none(),
                        egui::Button::new("Load next relation page"),
                    )
                    .clicked()
                {
                    self.request_relation_page(true);
                }
            });
        }
        ui.heading("Process-start burst detections");
        ui.label(format!(
            "{} persisted burst records · algorithm {} · evidence remains linked to the original start events.",
            summary.process_start_burst_count, summary.burst_algorithm_version
        ));
        if self.bursts.is_empty() {
            ui.label("No process-start burst detections are loaded for this time window. A zero count means this rule did not emit a cluster from the stored session evidence.");
        } else {
            egui::ScrollArea::vertical()
                .id_salt("analysis_start_bursts")
                .max_height(260.0)
                .show_rows(ui, 92.0, self.bursts.len(), |ui, rows| {
                    for burst in &self.bursts[rows] {
                        ui.group(|ui| {
                            ui.horizontal_wrapped(|ui| {
                                ui.strong(&burst.rule_id);
                                ui.small(format!("rule v{}", burst.rule_version));
                                ui.label(format!("{} confidence", burst.confidence_level));
                                ui.label(format!(
                                    "{} starts · peak window {} · {} qualifying windows · threshold {}",
                                    burst.observed_count,
                                    burst.peak_window_count,
                                    burst.qualifying_window_count,
                                    burst.threshold
                                ));
                            });
                            ui.label(format!(
                                "{} → {} · {} ms window · {}",
                                format_time(burst.start_timestamp),
                                format_time(burst.end_timestamp),
                                burst.window_millis,
                                burst.completeness
                            ));
                            ui.label(&burst.evidence_description);
                            ui.horizontal_wrapped(|ui| {
                                ui.label("Evidence events");
                                for event_id in burst.source_event_ids.iter().take(8) {
                                    if ui.small_button(event_id.to_string()).clicked() {
                                        open_event = Some(*event_id);
                                    }
                                }
                                if burst.source_event_ids.len() > 8 {
                                    ui.small(format!("+{} more", burst.source_event_ids.len() - 8));
                                }
                            });
                        });
                    }
                });
        }
        if self.bursts_has_more {
            ui.horizontal(|ui| {
                ui.label("More process-start burst records are available.");
                if ui
                    .add_enabled(
                        self.bursts_reply.is_none(),
                        egui::Button::new("Load next burst page"),
                    )
                    .clicked()
                {
                    self.request_burst_page(true);
                }
            });
        }
        ui.heading("Unmatched process exits");
        ui.label("Session-wide exit records with no unique active process instance remain unassigned. PID alone is not used to guess ownership.");
        if self.unmatched_exits.is_empty() {
            if unmatched_exits == 0 {
                ui.label("No unmatched exit event IDs were recorded for this analysis pass.");
            } else {
                ui.label(format!(
                    "{} unmatched exit IDs are being loaded…",
                    unmatched_exits
                ));
            }
        } else {
            let mut open_unmatched_event = None;
            egui::ScrollArea::vertical()
                .id_salt("analysis_unmatched_exits")
                .max_height(160.0)
                .show_rows(ui, 46.0, self.unmatched_exits.len(), |ui, rows| {
                    for unmatched in &self.unmatched_exits[rows] {
                        ui.horizontal_wrapped(|ui| {
                            if ui
                                .small_button(format!(
                                    "Open PID {} exit event {}",
                                    unmatched.process_id, unmatched.event_id
                                ))
                                .clicked()
                            {
                                open_unmatched_event = Some(unmatched.event_id);
                            }
                            match &unmatched.reason {
                                UnmatchedExitReason::NoUniqueActiveInstance {
                                    candidate_process_instance_ids,
                                } if candidate_process_instance_ids.is_empty() => {
                                    ui.small("No candidate process instance was observed.");
                                }
                                UnmatchedExitReason::NoUniqueActiveInstance {
                                    candidate_process_instance_ids,
                                } => {
                                    let candidates = candidate_process_instance_ids
                                        .iter()
                                        .take(4)
                                        .map(ToString::to_string)
                                        .collect::<Vec<_>>()
                                        .join(", ");
                                    ui.small(format!("Candidate instances · {candidates}"));
                                    if candidate_process_instance_ids.len() > 4 {
                                        ui.small(format!(
                                            "+{} more candidates",
                                            candidate_process_instance_ids.len() - 4
                                        ));
                                    }
                                }
                            }
                        });
                    }
                });
            if self.unmatched_exits_has_more {
                ui.horizontal(|ui| {
                    ui.label(format!(
                        "Showing {} of {} unmatched exits.",
                        self.unmatched_exits.len(),
                        unmatched_exits
                    ));
                    if ui
                        .add_enabled(
                            self.unmatched_exits_reply.is_none(),
                            egui::Button::new("Load next unmatched-exit page"),
                        )
                        .clicked()
                    {
                        self.request_unmatched_exit_page(true);
                    }
                });
            }
            if let Some(event_id) = open_unmatched_event {
                self.request_source_event(event_id);
            }
        }
        if unmatched_exits > 0 {
            ui.colored_label(
                egui::Color32::from_rgb(216, 174, 83),
                format!("{unmatched_exits} exit events have no unique active process instance in this session."),
            );
        }
        if let Some(event_id) = open_event {
            self.request_source_event(event_id);
        }
        self.render_source_event_detail(ui);
    }
    fn render_source_event_detail(&mut self, ui: &mut egui::Ui) {
        if let Some(event_id) = self.selected_source_event_id
            && self.event_lookup_reply.is_some()
            && self.source_event_detail.is_none()
        {
            ui.label(format!("Loading original event {event_id} from SQLite…"));
        }
        let Some((session_id, event)) = self.source_event_detail.as_ref() else {
            return;
        };
        ui.add_space(8.0);
        let mut close_details = false;
        ui.group(|ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.strong(format!("Original event {}", event.event_id));
                if ui.small_button("Close details").clicked() {
                    close_details = true;
                }
            });
            ui.label(format!("Session · {session_id}"));
            ui.label(format!(
                "Timestamp · {}",
                format_time(event.event.timestamp)
            ));
            let TraceEventKind::Process(process) = &event.event.kind;
            ui.label(format!("Action · {}", action_text(process.action)));
            ui.label(format!("PID · {}", process.process_id));
            ui.label(format!(
                "Parent PID · {}",
                process
                    .parent_process_id
                    .map_or_else(|| "unknown".to_owned(), |pid| pid.to_string())
            ));
            ui.label(format!(
                "Image · {}",
                process.image_name.as_deref().unwrap_or("unknown")
            ));
            ui.label(format!(
                "Command line · {}",
                process
                    .command_line
                    .as_deref()
                    .unwrap_or("not provided by provider")
            ));
        });
        if close_details {
            self.selected_source_event_id = None;
            self.source_event_detail = None;
        }
    }

    fn render_timeline(&mut self, ui: &mut egui::Ui) {
        ui.heading("Timeline");
        ui.label("Process lifecycle events on a shared time axis. Each page is bounded and cursor-paginated.");
        self.render_filters(ui);
        ui.horizontal(|ui| {
            ui.label(format!("{} visible timeline records", self.events.len()));
            if ui.button("Refresh latest").clicked() {
                self.reset_event_page();
            }
            if ui
                .add_enabled(
                    self.has_more_events && self.events_reply.is_none(),
                    egui::Button::new("Load older"),
                )
                .clicked()
            {
                self.request_events(true);
            }
        });
        if self.events.is_empty() {
            ui.label("No events in this time window.");
            return;
        }
        let times = self.events.iter().map(|event| event.event.timestamp);
        let earliest = times.clone().min().unwrap_or(SystemTime::now());
        let latest = times.max().unwrap_or(earliest);
        let span = latest
            .duration_since(earliest)
            .unwrap_or_default()
            .as_secs_f64()
            .max(1.0);
        let width = ui.available_width().max(1.0);
        let (rect, _) = ui.allocate_exact_size(egui::vec2(width, 86.0), egui::Sense::hover());
        let painter = ui.painter_at(rect);
        let y = rect.center().y;
        painter.line_segment(
            [egui::pos2(rect.left(), y), egui::pos2(rect.right(), y)],
            egui::Stroke::new(2.0, ui.visuals().widgets.noninteractive.bg_stroke.color),
        );
        for event in &self.events {
            let offset = event
                .event
                .timestamp
                .duration_since(earliest)
                .unwrap_or_default()
                .as_secs_f64();
            let x = rect.left() + (offset / span) as f32 * rect.width();
            let color = match event.event.kind {
                TraceEventKind::Process(ProcessEvent {
                    action: ProcessAction::Started,
                    ..
                }) => egui::Color32::from_rgb(66, 198, 128),
                TraceEventKind::Process(ProcessEvent {
                    action: ProcessAction::Exited,
                    ..
                }) => egui::Color32::from_rgb(244, 120, 109),
            };
            painter.circle_filled(egui::pos2(x, y), 4.0, color);
        }
        ui.horizontal(|ui| {
            ui.label(format_time(earliest));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(format_time(latest));
            });
        });
        self.render_event_list(ui, "timeline_event_rows");
    }

    fn render_sessions(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.heading("Sessions");
            if ui.button("Refresh sessions").clicked() {
                self.request_sessions();
            }
            if let Some(session) = self.live_session() {
                let id = session.session_id;
                if ui
                    .add_enabled(
                        self.session_action_reply.is_none(),
                        egui::Button::new("Stop live session"),
                    )
                    .clicked()
                {
                    self.stop_live(id);
                }
            } else if ui
                .add_enabled(self.has_service(), egui::Button::new("Start live session"))
                .clicked()
            {
                self.start_live();
            }
        });
        ui.label("Recorded ETW and ETL sessions. Session rows come from SQLite history.");
        ui.label(format!(
            "{} sessions loaded · pages are fetched from SQLite with a stable start-time cursor.",
            self.sessions.len()
        ));
        ui.add_space(10.0);
        if self.sessions.is_empty() {
            ui.label("No stored sessions.");
            return;
        }
        let mut open_session = None;
        egui::ScrollArea::vertical()
            .id_salt("session_rows")
            .auto_shrink([false, false])
            .show_rows(ui, 78.0, self.sessions.len(), |ui, rows| {
                for index in rows {
                    let session = &self.sessions[index];
                    ui.group(|ui| {
                        ui.horizontal(|ui| {
                            state_pill(ui, session.state);
                            ui.strong(&session.name);
                            ui.label(format!("#{}", session.session_id));
                            if ui.button("Open events").clicked() {
                                open_session = Some(session.session_id);
                            }
                        });
                        ui.horizontal_wrapped(|ui| {
                            ui.label(format!("Started {}", format_time(session.started_at)));
                            ui.label(format!("{} events", session.event_count));
                            small_stat(ui, "ETW lost", session.etw_events_lost);
                            small_stat(ui, "Collector drops", session.collector_queue_drops);
                            small_stat(ui, "Storage drops", session.storage_queue_drops);
                        });
                        if let Some(path) = &session.etl_path {
                            ui.small(format!("ETL · {}", path.display()));
                        }
                        if let Some(error) = &session.last_error {
                            ui.colored_label(egui::Color32::LIGHT_RED, error);
                        }
                    });
                }
            });
        if let Some(session_id) = open_session {
            self.selected_session_id = Some(session_id);
            self.set_page(Page::EventExplorer);
            self.reset_event_page();
        }
        if self.has_more_sessions
            && ui
                .add_enabled(
                    self.sessions_reply.is_none(),
                    egui::Button::new("Load older sessions"),
                )
                .clicked()
        {
            self.request_older_sessions();
        }
    }

    fn render_system_monitor(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.heading("System Monitor");
            if let Some(run) = self.selected_monitor_run() {
                let active = run.state == MonitorRunState::Recording;
                let label = if active {
                    format!("● Recording · run {}", run.run_id)
                } else {
                    format!("● {} · run {}", monitor_state_text(run.state), run.run_id)
                };
                let color = if active {
                    egui::Color32::from_rgb(84, 204, 137)
                } else {
                    ui.visuals().weak_text_color()
                };
                ui.colored_label(color, label);
            } else {
                ui.label("● No monitor run selected");
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let active_run_id = self
                    .selected_monitor_run()
                    .filter(|run| run.state == MonitorRunState::Recording)
                    .map(|run| run.run_id);
                if let Some(run_id) = active_run_id {
                    if ui
                        .add_enabled(
                            self.monitor_action_reply.is_none(),
                            egui::Button::new("Stop monitoring"),
                        )
                        .clicked()
                    {
                        self.stop_monitoring(run_id);
                    }
                } else if ui
                    .add_enabled(
                        self.has_service() && self.monitor_action_reply.is_none(),
                        egui::Button::new("Start monitoring"),
                    )
                    .clicked()
                {
                    self.start_monitoring();
                }
            });
        });
        ui.label("Live Windows system metrics and bounded historical queries. Sampling continues while you browse other pages.");
        ui.add_space(8.0);

        let mut selected_run_changed = false;
        ui.horizontal(|ui| {
            ui.label("Monitor run");
            let selected_text = self.selected_monitor_run().map_or_else(
                || "No recorded monitor run".to_owned(),
                |run| format!("{} · {}", run.name, monitor_state_text(run.state)),
            );
            egui::ComboBox::from_id_salt("monitor_run_selector")
                .selected_text(selected_text)
                .show_ui(ui, |ui| {
                    for run in &self.monitor_runs {
                        selected_run_changed |= ui
                            .selectable_value(
                                &mut self.selected_monitor_run_id,
                                Some(run.run_id),
                                format!("{} · {}", run.name, monitor_state_text(run.state)),
                            )
                            .changed();
                    }
                });
            ui.label("Time range");
            egui::ComboBox::from_id_salt("monitor_time_window")
                .selected_text(
                    TimeWindow::ALL
                        .iter()
                        .find(|(window, _)| *window == self.metric_time_window)
                        .map_or("Last 15 minutes", |(_, label)| *label),
                )
                .show_ui(ui, |ui| {
                    for (window, label) in TimeWindow::ALL {
                        selected_run_changed |= ui
                            .selectable_value(&mut self.metric_time_window, window, label)
                            .changed();
                    }
                });
            ui.label("PID");
            selected_run_changed |= ui
                .add(
                    egui::TextEdit::singleline(&mut self.metric_process_filter)
                        .hint_text("All processes")
                        .desired_width(105.0),
                )
                .changed();
            if ui.button("Refresh").clicked() {
                self.request_monitor_runs();
                self.request_metric_samples();
            }
            if self.metric_samples_reply.is_some() {
                ui.spinner();
            }
        });
        if selected_run_changed {
            self.metric_samples_reply = None;
            self.process_metric_samples_reply = None;
            self.metric_samples.clear();
            self.process_metric_samples.clear();
            self.process_metric_query_loaded = false;
            self.metric_query_loaded = false;
            self.invalidate_performance_analysis();
            self.request_metric_samples();
        }

        if let Some(run) = self.selected_monitor_run() {
            ui.horizontal_wrapped(|ui| {
                ui.small(format!("Started {}", format_time(run.started_at)));
                ui.small(format!("{} persisted samples", run.sample_count));
                ui.small(format!("{} dropped samples", run.dropped_samples));
                ui.small(format!(
                    "{} samples in this window",
                    self.metric_samples.len()
                ));
            });
            ui.small(format!(
                "Raw samples · 2 s UI refresh · newest {METRIC_QUERY_LIMIT} rows maximum per query"
            ));
            if self.metric_samples.len() == METRIC_QUERY_LIMIT {
                ui.colored_label(
                    egui::Color32::from_rgb(235, 166, 73),
                    "The sample limit was reached. Narrow the time range for a more complete view.",
                );
            }
            if let Some(error) = &run.last_error {
                ui.colored_label(
                    egui::Color32::LIGHT_RED,
                    format!("Collector error · {error}"),
                );
            }
        } else if self.monitor_runs_reply.is_some() {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label("Loading persisted monitor runs…");
            });
        } else {
            ui.label("No monitor history is available yet. Start monitoring to collect real system measurements.");
        }

        ui.add_space(8.0);
        let cpu = self.metric_card_value(MetricType::SystemCpuUtilizationPercent);
        let memory = self.metric_card_value(MetricType::PhysicalMemoryUsedBytes);
        let disk_read = self.metric_card_value(MetricType::DiskReadBytesPerSecond);
        let network_down = self.metric_card_value(MetricType::NetworkTotalDownloadBytesPerSecond);
        let gpu_engines = latest_scoped_values(
            &self.metric_samples,
            MetricType::GpuEngineUtilizationPercent,
        )
        .iter()
        .filter(|(_, value, _)| value.is_some())
        .count();
        ui.horizontal_wrapped(|ui| {
            metric_card(ui, "CPU UTILIZATION", &cpu);
            metric_card(ui, "PHYSICAL MEMORY USED", &memory);
            metric_card(ui, "DISK READ", &disk_read);
            metric_card(ui, "NETWORK DOWNLOAD", &network_down);
            metric_card(
                ui,
                "GPU ENGINES",
                &if gpu_engines == 0 {
                    self.metric_card_value(MetricType::GpuEngineUtilizationPercent)
                } else {
                    format!("{gpu_engines} engine scopes")
                },
            );
        });
        ui.add_space(12.0);

        ui.columns(2, |columns| {
            render_metric_chart(
                &mut columns[0],
                "CPU utilization",
                &self.metric_samples,
                &[MetricType::SystemCpuUtilizationPercent],
                "%",
            );
            render_metric_chart(
                &mut columns[1],
                "Physical memory",
                &self.metric_samples,
                &[MetricType::PhysicalMemoryUsedBytes],
                "bytes",
            );
            render_metric_chart(
                &mut columns[0],
                "Disk throughput",
                &self.metric_samples,
                &[
                    MetricType::DiskReadBytesPerSecond,
                    MetricType::DiskWriteBytesPerSecond,
                ],
                "bytes/s",
            );
            render_metric_chart(
                &mut columns[1],
                "Network throughput",
                &self.metric_samples,
                &[
                    MetricType::NetworkTotalDownloadBytesPerSecond,
                    MetricType::NetworkTotalUploadBytesPerSecond,
                ],
                "bytes/s",
            );
        });

        ui.add_space(8.0);
        render_disk_activity(ui, &self.metric_samples);

        ui.add_space(10.0);
        ui.group(|ui| {
            ui.label(egui::RichText::new("CPU CORES").strong());
            let cores = self
                .metric_samples
                .iter()
                .filter(|item| item.sample.metric_type == MetricType::CpuCoreUtilizationPercent)
                .collect::<Vec<_>>();
            if cores.is_empty() {
                ui.label(self.metric_status_message(MetricType::CpuCoreUtilizationPercent));
            } else {
                let latest_time = cores.iter().map(|item| item.sample.timestamp).max();
                let latest_cores = latest_time.map_or_else(Vec::new, |latest| {
                    cores
                        .into_iter()
                        .filter(|item| item.sample.timestamp == latest)
                        .collect::<Vec<_>>()
                });
                egui::ScrollArea::vertical()
                    .id_salt("metric_cpu_cores")
                    .max_height(190.0)
                    .show_rows(ui, 27.0, latest_cores.len(), |ui, rows| {
                        for index in rows {
                            let sample = &latest_cores[index].sample;
                            ui.horizontal(|ui| {
                                ui.monospace(sample.scope.as_deref().unwrap_or("CPU core"));
                                ui.add(
                                    egui::ProgressBar::new(
                                        sample.metric_value.unwrap_or_default().clamp(0.0, 100.0)
                                            as f32
                                            / 100.0,
                                    )
                                    .desired_width(170.0),
                                );
                                ui.label(format_metric_value(sample.metric_value, &sample.unit));
                                ui.small(status_text(sample.collection_status));
                            });
                        }
                    });
            }
        });

        ui.add_space(10.0);
        ui.group(|ui| {
            ui.label(egui::RichText::new("PROCESS MEMORY RANKING").strong());
            ui.label(if self.metric_process_filter.trim().is_empty() {
                "Latest observed working set and private memory per process instance."
            } else {
                "Filtered process memory samples queried by PID. PID creation identity is retained to distinguish reuse."
            });
            let samples = if self.metric_process_filter.trim().is_empty() {
                &self.metric_samples
            } else {
                &self.process_metric_samples
            };
            let ranking = process_memory_ranking(samples);
            if ranking.is_empty() {
                ui.label(if self.metric_query_loaded {
                    "No process memory samples in this time window."
                } else {
                    "Waiting for process memory samples…"
                });
            } else {
                egui::ScrollArea::vertical()
                    .id_salt("metric_process_memory_rows")
                    .max_height(220.0)
                    .show_rows(ui, 29.0, ranking.len(), |ui, rows| {
                        for index in rows {
                            let row = &ranking[index];
                            ui.horizontal(|ui| {
                                ui.monospace(format!("PID {}", row.process.process_id));
                                ui.small(format!("instance {}", row.process.creation_time_100ns));
                                ui.label(format!(
                                    "Working set · {}",
                                    format_metric_value(row.working_set_bytes, "bytes")
                                ));
                                ui.label(format!(
                                    "Private · {}",
                                    format_metric_value(row.private_bytes, "bytes")
                                ));
                                ui.small(format_time(row.timestamp));
                            });
                        }
                    });
            }
        });

        ui.add_space(10.0);
        ui.group(|ui| {
            ui.label(egui::RichText::new("GPU ENGINE ACTIVITY").strong());
            let gpu = latest_scoped_values(
                &self.metric_samples,
                MetricType::GpuEngineUtilizationPercent,
            );
            if gpu.is_empty() {
                ui.label(self.metric_status_message(MetricType::GpuEngineUtilizationPercent));
            } else {
                egui::ScrollArea::vertical()
                    .id_salt("metric_gpu_engines")
                    .max_height(150.0)
                    .show_rows(ui, 28.0, gpu.len(), |ui, rows| {
                        for index in rows {
                            let (scope, value, status) = &gpu[index];
                            ui.horizontal(|ui| {
                                ui.label(scope);
                                if let Some(value) = value {
                                    ui.add(
                                        egui::ProgressBar::new(
                                            value.clamp(0.0, 100.0) as f32 / 100.0,
                                        )
                                        .desired_width(190.0),
                                    );
                                    ui.label(format!("{value:.1}%"));
                                } else {
                                    ui.label("—");
                                }
                                ui.small(*status);
                            });
                        }
                    });
            }
            ui.horizontal_wrapped(|ui| {
                ui.label(format!(
                    "Dedicated memory · {}",
                    self.metric_card_scoped_value(MetricType::GpuDedicatedMemoryBytes, "adapter")
                ));
                ui.label(format!(
                    "Shared memory · {}",
                    self.metric_card_scoped_value(MetricType::GpuSharedMemoryBytes, "adapter")
                ));
                ui.label(format!(
                    "Temperature · {}",
                    self.metric_card_value(MetricType::TemperatureCelsius)
                ));
                ui.label(format!(
                    "Power · {}",
                    self.metric_card_value(MetricType::PowerWatts)
                ));
            });
        });

        ui.add_space(10.0);
        ui.group(|ui| {
            ui.label(egui::RichText::new("METRIC DETAILS").strong());
            ui.label("Raw samples preserve source, scope, status, unit, and process identity where available.");
            if self.metric_samples.is_empty() {
                ui.label(if self.metric_query_loaded {
                    "No metric samples in this time window."
                } else {
                    "Waiting for metric history…"
                });
                return;
            }
            ui.horizontal(|ui| {
                ui.strong("Time");
                ui.add_space(58.0);
                ui.strong("Metric");
                ui.add_space(120.0);
                ui.strong("Value");
                ui.add_space(50.0);
                ui.strong("Scope / source / status");
            });
            egui::ScrollArea::vertical()
                .id_salt("metric_details_rows")
                .max_height(300.0)
                .auto_shrink([false, false])
                .show_rows(ui, 29.0, self.metric_samples.len(), |ui, rows| {
                    for index in rows {
                        let stored = &self.metric_samples[index];
                        let sample = &stored.sample;
                        ui.horizontal(|ui| {
                            ui.monospace(format_time(sample.timestamp));
                            ui.add_space(8.0);
                            ui.label(metric_type_label(sample.metric_type));
                            ui.add_space(8.0);
                            ui.monospace(format_metric_value(sample.metric_value, &sample.unit));
                            let scope = sample.scope.as_deref().unwrap_or("system");
                            let process = sample.process_instance_id.map_or_else(
                                String::new,
                                |identity| format!(" · PID {}", identity.process_id),
                            );
                            ui.small(format!(
                                "{scope}{process} · {} · {}",
                                sample.source,
                                status_text(sample.collection_status)
                            ));
                        });
                        if let Some(error) = &sample.error_message {
                            ui.colored_label(egui::Color32::LIGHT_RED, error);
                        }
                    }
                });
        });
    }

    fn render_network_lab(&mut self, ui: &mut egui::Ui) {
        ui.heading("Network Lab");
        ui.label("Network interface measurements and stored TCP connection evidence.");
        ui.small(
            "No packet payloads are collected. Interface traffic is never assigned to a process.",
        );

        let mut selection_changed = false;
        ui.horizontal_wrapped(|ui| {
            ui.label("Trace session");
            let session_text = self
                .network_lab
                .session_id
                .and_then(|id| {
                    self.sessions
                        .iter()
                        .find(|session| session.session_id == id)
                })
                .map_or_else(
                    || "All trace sessions".to_owned(),
                    |session| format!("{} · {}", session.name, session.session_id),
                );
            egui::ComboBox::from_id_salt("network_lab_trace_session")
                .selected_text(session_text)
                .show_ui(ui, |ui| {
                    selection_changed |= ui
                        .selectable_value(
                            &mut self.network_lab.session_id,
                            None,
                            "All trace sessions",
                        )
                        .changed();
                    for session in &self.sessions {
                        selection_changed |= ui
                            .selectable_value(
                                &mut self.network_lab.session_id,
                                Some(session.session_id),
                                format!("{} · {}", session.name, session.session_id),
                            )
                            .changed();
                    }
                });

            ui.label("Monitor run");
            let selected_text = self.selected_monitor_run().map_or_else(
                || "No recorded monitor run".to_owned(),
                |run| format!("{} · {}", run.name, monitor_state_text(run.state)),
            );
            egui::ComboBox::from_id_salt("network_lab_monitor_run")
                .selected_text(selected_text)
                .show_ui(ui, |ui| {
                    for run in &self.monitor_runs {
                        selection_changed |= ui
                            .selectable_value(
                                &mut self.selected_monitor_run_id,
                                Some(run.run_id),
                                format!("{} · {}", run.name, monitor_state_text(run.state)),
                            )
                            .changed();
                    }
                });

            ui.label("Time range");
            egui::ComboBox::from_id_salt("network_lab_time_window")
                .selected_text(
                    TimeWindow::ALL
                        .iter()
                        .find(|(window, _)| *window == self.metric_time_window)
                        .map_or("Last 15 minutes", |(_, label)| *label),
                )
                .show_ui(ui, |ui| {
                    for (window, label) in TimeWindow::ALL {
                        selection_changed |= ui
                            .selectable_value(&mut self.metric_time_window, window, label)
                            .changed();
                    }
                });

            ui.label("Process ID");
            selection_changed |= ui
                .add(
                    egui::TextEdit::singleline(&mut self.metric_process_filter)
                        .hint_text("All processes")
                        .desired_width(115.0),
                )
                .changed();
            if ui.button("Refresh network data").clicked() {
                self.request_monitor_runs();
                selection_changed = true;
            }
        });

        if selection_changed {
            // The existing metric receivers are storage-worker queries. Dropping
            // them prevents an old run or filter reply from replacing this view.
            self.metric_samples_reply = None;
            self.process_metric_samples_reply = None;
            self.metric_samples.clear();
            self.process_metric_samples.clear();
            self.metric_query_loaded = false;
            self.process_metric_query_loaded = false;
            self.request_metric_samples();
            self.reset_network_lab_queries();
        }

        if let Some(run) = self.selected_monitor_run().cloned() {
            let active_run_id = (run.state == MonitorRunState::Recording).then_some(run.run_id);
            ui.horizontal_wrapped(|ui| {
                let color = if active_run_id.is_some() {
                    egui::Color32::from_rgb(84, 204, 137)
                } else {
                    ui.visuals().weak_text_color()
                };
                ui.colored_label(
                    color,
                    format!("{} · run {}", monitor_state_text(run.state), run.run_id),
                );
                ui.small(format!(
                    "{} persisted samples · {} dropped",
                    run.sample_count, run.dropped_samples
                ));
                if let Some(run_id) = active_run_id {
                    if ui
                        .add_enabled(
                            self.monitor_action_reply.is_none(),
                            egui::Button::new("Stop monitoring"),
                        )
                        .clicked()
                    {
                        self.stop_monitoring(run_id);
                    }
                } else if ui
                    .add_enabled(
                        self.has_service() && self.monitor_action_reply.is_none(),
                        egui::Button::new("Start monitoring"),
                    )
                    .clicked()
                {
                    self.start_monitoring();
                }
            });
            if let Some(error) = &run.last_error {
                ui.colored_label(
                    egui::Color32::LIGHT_RED,
                    format!("Collector error · {error}"),
                );
            }
        } else {
            ui.horizontal(|ui| {
                ui.label("No persisted monitor run is selected.");
                if ui
                    .add_enabled(
                        self.has_service() && self.monitor_action_reply.is_none(),
                        egui::Button::new("Start monitoring"),
                    )
                    .clicked()
                {
                    self.start_monitoring();
                }
            });
        }

        ui.horizontal_wrapped(|ui| {
            if let Some(session) = self.live_session() {
                ui.colored_label(
                    egui::Color32::from_rgb(84, 204, 137),
                    format!("Live network ETW capture · session {}", session.session_id),
                );
                if ui
                    .add_enabled(
                        self.session_action_reply.is_none(),
                        egui::Button::new("Stop network ETW capture"),
                    )
                    .clicked()
                {
                    self.stop_live(session.session_id);
                }
            } else {
                ui.colored_label(
                    ui.visuals().weak_text_color(),
                    "Network ETW capture is stopped",
                );
                if ui
                    .add_enabled(
                        self.has_service() && self.session_action_reply.is_none(),
                        egui::Button::new("Start network ETW capture"),
                    )
                    .clicked()
                {
                    self.start_live();
                }
            }
        });
        if let Some(status) = self
            .network_lab
            .live_status
            .as_ref()
            .filter(|status| status.session_id.is_some())
        {
            let collector_state = if !status.available {
                "Provider unavailable"
            } else if status.running {
                "Provider running"
            } else {
                "Provider stopped"
            };
            ui.small(format!("{} · session {:?} · Kernel-Network callbacks {} · TCPIP callbacks {} · ETW lost events {} · queue dropped {} · decode errors {}",
                collector_state, status.session_id,
                status.collector.kernel_network_callbacks_seen,
                status.collector.tcpip_callbacks_seen, status.collector.etw_events_lost,
                status.collector.queue_dropped_events, status.collector.decode_errors));
            ui.small(format!("Storage accepted {} · persisted {} · queue drops {} · failed writes {} · write errors {}",
                status.storage.submitted_events, status.storage.persisted_events,
                status.storage.dropped_events, status.storage.write_failed_events,
                status.storage.write_errors));
            if let Some(error) = &status.last_error {
                ui.colored_label(
                    egui::Color32::LIGHT_RED,
                    format!("Network provider status · {error}"),
                );
            }
            if let Some(error) = &status.collector.last_decode_error {
                ui.colored_label(
                    egui::Color32::LIGHT_RED,
                    format!("Last network decode error · {error}"),
                );
            }
            if let Some(error) = &status.storage.last_error {
                ui.colored_label(
                    egui::Color32::LIGHT_RED,
                    format!("Last network storage error · {error}"),
                );
            }
            if let Some(updated_at) = status.updated_at {
                ui.small(format!(
                    "Live network counters updated {}",
                    format_time(updated_at)
                ));
            }
        }
        if let Some(statistics) = &self.network_lab.collection_stats {
            ui.small(format!("Network collector · callbacks {} · ETW lost events {} · log buffers lost {} · real-time buffers lost {} · queue drops {} · decode errors {} · storage write failures {}",
                statistics.callbacks_seen, statistics.etw_events_lost,
                statistics.etw_log_buffers_lost, statistics.etw_realtime_buffers_lost,
                statistics.queue_dropped_events, statistics.decode_errors,
                statistics.storage_write_failed_events));
            ui.small(format!("Queue saturation {} · consumer disconnect drops {} · storage queue drops {} · failed writes {} · callback panics {}",
                statistics.queue_saturated_events, statistics.consumer_disconnected_drops,
                statistics.storage_queue_drops, statistics.storage_write_failed_events,
                statistics.callback_panics));
            if let Some(error) = &statistics.last_decode_error {
                ui.colored_label(
                    egui::Color32::LIGHT_RED,
                    format!("Last decode error · {error}"),
                );
            }
            if let Some(error) = &statistics.last_storage_error {
                ui.colored_label(
                    egui::Color32::LIGHT_RED,
                    format!("Last storage error · {error}"),
                );
            }
        } else if self.network_lab.session_id.is_some()
            && self.network_lab.collection_stats_reply.is_none()
            && self.network_lab.query_loaded
        {
            ui.small("No persisted network collector statistics exist for the selected session. Provider availability and event coverage cannot be inferred from an empty event list.");
        }

        if self.metric_samples_reply.is_some() {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label("Loading bounded network metric history from SQLite…");
            });
        }
        if let Some(run) = self.selected_monitor_run() {
            ui.small(format!(
                "Window contains {} of at most {} newest queried metric samples · run {} · query timestamps are filtered in SQLite",
                self.metric_samples.len(), METRIC_QUERY_LIMIT, run.run_id
            ));
            if self.metric_samples.len() == METRIC_QUERY_LIMIT {
                ui.colored_label(
                    egui::Color32::from_rgb(235, 166, 73),
                    "The sample cap was reached. Narrow the time range for a more complete view.",
                );
            }
        }

        ui.add_space(8.0);
        let download = self.metric_card_value(MetricType::NetworkTotalDownloadBytesPerSecond);
        let upload = self.metric_card_value(MetricType::NetworkTotalUploadBytesPerSecond);
        let connections = self.metric_card_value(MetricType::TcpConnectionCount);
        ui.horizontal_wrapped(|ui| {
            metric_card(ui, "INTERFACE DOWNLOAD", &download);
            metric_card(ui, "INTERFACE UPLOAD", &upload);
            metric_card(ui, "TCP CONNECTION COUNT", &connections);
        });
        ui.small("Source · GetIfTable2 cumulative interface octets and GetExtendedTcpTable owner-PID snapshots. These are Windows interface and TCP-table measurements, not application-level telemetry.");

        ui.columns(2, |columns| {
            render_metric_chart(
                &mut columns[0],
                "Interface download throughput",
                &self.metric_samples,
                &[
                    MetricType::NetworkDownloadBytesPerSecond,
                    MetricType::NetworkTotalDownloadBytesPerSecond,
                ],
                "bytes/s",
            );
            render_metric_chart(
                &mut columns[1],
                "Interface upload throughput",
                &self.metric_samples,
                &[
                    MetricType::NetworkUploadBytesPerSecond,
                    MetricType::NetworkTotalUploadBytesPerSecond,
                ],
                "bytes/s",
            );
        });

        ui.collapsing("Per-interface traffic", |ui| {
            let mut interfaces = BTreeMap::<
                String,
                (Option<&StoredMetricSample>, Option<&StoredMetricSample>),
            >::new();
            for stored in &self.metric_samples {
                let Some(scope) = stored.sample.scope.clone() else {
                    continue;
                };
                let pair = interfaces.entry(scope).or_default();
                let target = match stored.sample.metric_type {
                    MetricType::NetworkDownloadBytesPerSecond => &mut pair.0,
                    MetricType::NetworkUploadBytesPerSecond => &mut pair.1,
                    _ => continue,
                };
                if target.is_none_or(|current| {
                    stored.sample.timestamp >= current.sample.timestamp
                }) {
                    *target = Some(stored);
                }
            }
            if interfaces.is_empty() {
                ui.label(if self.metric_query_loaded {
                    "No per-interface network measurements are available in this run and time window."
                } else {
                    "Waiting for persisted interface measurements…"
                });
            } else {
                egui::ScrollArea::vertical()
                    .id_salt("network_interface_rows")
                    .max_height(220.0)
                    .show_rows(ui, 56.0, interfaces.len(), |ui, rows| {
                        for (index, (scope, (download, upload))) in
                            interfaces.iter().enumerate()
                        {
                            if !rows.contains(&index) {
                                continue;
                            }
                            ui.group(|ui| {
                                ui.strong(scope);
                                ui.horizontal_wrapped(|ui| {
                                    render_network_metric_observation(
                                        ui,
                                        "Download",
                                        *download,
                                    );
                                    render_network_metric_observation(ui, "Upload", *upload);
                                });
                            });
                        }
                    });
            }
        });

        ui.collapsing("Process TCP connection-count ranking", |ui| {
            ui.small("GetExtendedTcpTable owner-PID rows are a sampled connection-count view. No process byte throughput is inferred from interface counters.");
            let process_samples = if self.metric_process_filter.trim().is_empty() {
                &self.metric_samples
            } else {
                &self.process_metric_samples
            };
            let rows = latest_process_tcp_connection_counts(process_samples);
            if rows.is_empty() {
                ui.label(if !self.metric_process_filter.trim().is_empty()
                    && !self.process_metric_query_loaded
                {
                    "Waiting for the filtered process snapshot query…"
                } else {
                    "No process-scoped TCP connection-count samples are available in this window. Unknown ownership remains unassigned."
                });
            } else {
                egui::ScrollArea::vertical()
                    .id_salt("network_process_rankings")
                    .max_height(240.0)
                    .show_rows(ui, 34.0, rows.len(), |ui, visible_rows| {
                        for index in visible_rows {
                            let row = &rows[index];
                            ui.horizontal_wrapped(|ui| {
                                ui.label(format!("PID {}", row.process_id));
                                ui.label(format!("Instance created {}", row.creation_time_100ns));
                                let sample = &row.sample.sample;
                                ui.strong(sample.metric_value.map_or_else(
                                    || status_text(sample.collection_status).to_owned(),
                                    |value| format!("{value:.0} TCP connections"),
                                ));
                                ui.small(format!(
                                    "{} · {}",
                                    format_time(sample.timestamp),
                                    sample.source
                                ));
                            });
                            if let Some(error) = &row.sample.sample.error_message {
                                ui.small(error);
                            }
                        }
                    });
            }
        });

        ui.collapsing("Stored ETW process network activity", |ui| {
            ui.small("This ranking summarizes only bytes and connection events explicitly observed in TCP/IP ETW. Connection count means provider-key connection generations. Identical four-tuples from different providers are not merged. Interface counters and sampled TCP table rows are excluded. A generation is not guaranteed to equal one unique application-level connection.");
            if self.network_lab.ranking_reply.is_some() {
                ui.horizontal(|ui| { ui.spinner(); ui.label("Loading process-attributed network evidence…"); });
            }
            if self.network_lab.ranking.is_empty() {
                ui.label(if self.network_lab.query_loaded { "No process-attributed TCP/IP ETW activity is available in this window." } else { "Waiting for process activity ranking…" });
            } else {
                let process_filter = self.metric_process_filter.trim().parse::<u32>().ok();
                let ranking = self
                    .network_lab
                    .ranking
                    .iter()
                    .filter(|row| process_filter.is_none_or(|pid| row.process_id == Some(pid)))
                    .collect::<Vec<_>>();
                egui::ScrollArea::vertical().id_salt("network_etw_process_rankings").max_height(240.0)
                    .show_rows(ui, 48.0, ranking.len(), |ui, rows| {
                        for index in rows {
                            let row = ranking[index];
                            ui.group(|ui| {
                                ui.horizontal_wrapped(|ui| {
                                    ui.strong(row.process_id.map_or_else(|| "Unknown process".to_owned(), |pid| format!("PID {pid}")));
                                    ui.label(format!("{} provider-key connection generations · {} network events", row.connection_count, row.event_count));
                                    ui.label(format!("failed {} · reset {}", row.failed_connections, row.reset_connections));
                                });
                                ui.small(format!("tx {} B · rx {} B · retransmitted {} B · {}", row.transmitted_bytes, row.received_bytes, row.retransmitted_bytes, format_network_process_attribution(&row.process_attribution)));
                            });
                        }
                    });
            }
        });

        ui.collapsing("TCP connection history and lifecycle", |ui| {
            if self.network_lab.connection_reply.is_some() {
                ui.horizontal(|ui| { ui.spinner(); ui.label("Loading ETW-backed TCP lifecycle records from SQLite…"); });
            }
            if self.network_lab.connections.is_empty() {
                ui.label(if self.network_lab.query_loaded {
                    "No TCP lifecycle records exist for this trace session and time window. Provider availability and event coverage are recorded with the capture."
                } else { "Waiting for persisted TCP lifecycle records…" });
            } else {
                ui.small(format!("{} connection lifetimes loaded · four-tuples are not used as identity · each record is a provider-key generation", self.network_lab.connections.len()));
                let abnormal = self.network_lab.connections.iter().filter(|connection| matches!(
                    connection.lifecycle,
                    tracelens_network::ConnectionLifecycle::Failed
                        | tracelens_network::ConnectionLifecycle::TimedOut
                        | tracelens_network::ConnectionLifecycle::Reset
                        | tracelens_network::ConnectionLifecycle::IdentityReusedWithoutClose
                        | tracelens_network::ConnectionLifecycle::Unknown
                )).collect::<Vec<_>>();
                ui.collapsing(format!("Abnormal or incomplete outcomes · {}", abnormal.len()), |ui| {
                    if abnormal.is_empty() {
                        ui.label("No failed, timed-out, reset, or key-reuse-without-close lifetimes in the loaded page.");
                    } else {
                        egui::ScrollArea::vertical().id_salt("network_abnormal_connections").max_height(180.0)
                            .show_rows(ui, 58.0, abnormal.len(), |ui, rows| {
                                for index in rows {
                                    let connection = abnormal[index];
                                    ui.horizontal_wrapped(|ui| {
                                        ui.strong(format!("{:?}", connection.lifecycle));
                                        ui.label(connection.tuple.as_ref().map_or_else(|| "unknown four-tuple".to_owned(), format_network_tuple));
                                        ui.label(format!("PID {}", connection.process_id.map_or_else(|| "unknown".to_owned(), |pid| pid.to_string())));
                                    });
                                    ui.small(format!("Provider {:032x} · key {} · generation {} · {} · {} observations",
                                        connection.id.provider_guid, connection.id.source_key,
                                        connection.id.generation, format_network_process_attribution(&connection.process_attribution),
                                        connection.observation_count));
                                }
                            });
                    }
                });
                egui::ScrollArea::vertical().id_salt("network_connection_rows").max_height(360.0)
                    .show_rows(ui, 88.0, self.network_lab.connections.len(), |ui, rows| {
                        for index in rows {
                            let connection = &self.network_lab.connections[index];
                            ui.group(|ui| {
                                ui.horizontal_wrapped(|ui| {
                                    ui.strong(format!("{:?}", connection.lifecycle));
                                    ui.label(connection.tuple.as_ref().map_or_else(|| "unknown four-tuple".to_owned(), format_network_tuple));
                                    ui.label(format!("PID {}", connection.process_id.map_or_else(|| "unknown".to_owned(), |pid| pid.to_string())));
                                });
                                ui.small(format!("{} · {}{} · {} observations · tx {} B / rx {} B · observed retransmits {} · provider reported {:?}",
                                    format_time(connection.first_observed_at),
                                    connection.ended_at.map_or_else(|| "still active at last observation".to_owned(), |ended| format!("ended {}", format_time(ended))),
                                    format_network_process_attribution(&connection.process_attribution),
                                    connection.observation_count, connection.transmitted_bytes,
                                    connection.received_bytes, connection.retransmission_count,
                                    connection.provider_reported_retransmission_count));
                                ui.small(format!("Connection identity · session {} · provider {:032x} · source key {} · generation {}",
                                    connection.id.trace_session_id, connection.id.provider_guid,
                                    connection.id.source_key, connection.id.generation));
                                let loaded_evidence_ids = self.network_lab.events.iter()
                                    .filter(|event| event.connection_id.as_ref() == Some(&connection.id))
                                    .map(|event| event.network_event_id)
                                    .collect::<Vec<_>>();
                                ui.small(if loaded_evidence_ids.is_empty() {
                                    "No source event rows for this connection are in the currently loaded event page.".to_owned()
                                } else {
                                    format!("Loaded raw network event IDs {loaded_evidence_ids:?}")
                                });
                            });
                        }
                    });
                if self.network_lab.connections_has_more && ui.button("Load older connection lifetimes").clicked() {
                    self.request_network_lab_data(true);
                }
            }
        });
        ui.collapsing("Network event timeline and anomalies", |ui| {
            ui.strong("Rule findings");
            if self.network_lab.session_id.is_none() {
                ui.label("Select one trace session to run rule analysis. Cross-session connection and event history remains available above.");
            } else if self.network_lab.anomaly_reply.is_some() {
                ui.horizontal(|ui| { ui.spinner(); ui.label("Analyzing bounded stored network event evidence…"); });
            } else if let Some(page) = &self.network_lab.anomalies {
                ui.small(format!("Analyzed {} stored network events{}", page.analyzed_event_count, if page.truncated { " · event input was truncated by the bounded analyzer" } else { "" }));
                if page.anomalies.is_empty() {
                    ui.label("No configured network rule crossed its threshold in this window. This is not a claim that the network was error-free.");
                }
                let mut findings = page.anomalies.clone();
                let temporal_evidence = self.metric_samples.iter().filter_map(|stored| {
                    let sample = &stored.sample;
                    let relevant = matches!(sample.metric_type,
                        MetricType::SystemCpuUtilizationPercent
                        | MetricType::PhysicalMemoryUsedBytes
                        | MetricType::DiskReadBytesPerSecond
                        | MetricType::DiskWriteBytesPerSecond);
                    (relevant && sample.metric_value.is_some() && sample.collection_status == CollectionStatus::Available)
                        .then(|| TemporalEvidence {
                            label: format!("{} · {}", metric_type_label(sample.metric_type), sample.source),
                            start: sample.timestamp,
                            end: sample.timestamp,
                            source_evidence_ids: vec![stored.metric_id.max(0) as u64],
                        })
                }).collect::<Vec<_>>();
                attach_temporal_evidence(&mut findings, &temporal_evidence);
                egui::ScrollArea::vertical().id_salt("network_anomaly_rows").max_height(330.0)
                    .show_rows(ui, 100.0, findings.len(), |ui, rows| {
                        for index in rows {
                            let finding = &findings[index];
                            ui.group(|ui| {
                                ui.horizontal_wrapped(|ui| {
                                    ui.strong(network_anomaly_label(finding.kind));
                                    ui.label(format!("{} – {}", format_time(finding.start), format_time(finding.end)));
                                    ui.label(format!("{} confidence", network_confidence_text(finding.confidence)));
                                });
                                ui.label(format!(
                                    "Rule {} · observed {} / threshold {}",
                                    finding.rule_id,
                                    format_network_anomaly_value(
                                        finding.kind,
                                        finding.observed_value,
                                    ),
                                    format_network_anomaly_value(finding.kind, finding.threshold),
                                ));
                                ui.small(&finding.evidence_description);
                                ui.small(format!("Event evidence IDs {:?}", finding.evidence_event_ids));
                                ui.small(format!("Connection IDs {:?}", finding.connection_ids));
                                ui.small(format!("Involved process attribution {:?}", finding.process_attributions.iter().map(format_network_process_attribution).collect::<Vec<_>>()));
                                ui.small(&finding.interpretation_limit);
                                for association in &finding.temporal_associations {
                                    ui.label(format!("Temporal overlap · {} · metric IDs {:?}. {}", association.label, association.source_evidence_ids, association.explanation));
                                }
                            });
                        }
                    });
            } else {
                ui.label("Rule analysis is not available until stored TCP/IP ETW events exist for the selected trace session.");
            }

            ui.add_space(8.0);
            ui.strong("Stored network event timeline");
            if self.network_lab.event_reply.is_some() {
                ui.horizontal(|ui| { ui.spinner(); ui.label("Loading event window…"); });
            }
            if self.network_lab.events.is_empty() {
                ui.label(if self.network_lab.query_loaded { "No normalized network ETW events were recorded in this time window." } else { "Waiting for normalized network events…" });
            } else {
                egui::ScrollArea::vertical().id_salt("network_event_timeline").max_height(380.0)
                    .show_rows(ui, 62.0, self.network_lab.events.len(), |ui, rows| {
                        for index in rows {
                            let stored = &self.network_lab.events[index];
                            ui.horizontal_wrapped(|ui| {
                                ui.label(format_time(stored.event.timestamp));
                                ui.strong(network_event_kind_label(stored.event.kind));
                                ui.label(format!("event:{} · {} · provider event {} v{}", stored.network_event_id, stored.event.provider.name, stored.event.provider_event_id, stored.event.provider_event_version));
                                ui.label(format!("PID {}", stored.event.process_id.map_or_else(|| "unknown".to_owned(), |pid| pid.to_string())));
                            });
                            ui.small(format!("{} · {} · {} · connection source key {:?} · state {:?} · timeout {:?} · status {:?} · bytes {:?} · reported retransmission count {:?}",
                                stored.event.protocol.map_or_else(|| "protocol unknown".to_owned(), |protocol| format!("{protocol:?}")),
                                format_network_process_attribution(&stored.process_attribution),
                                stored.event.tuple.as_ref().map_or_else(|| "tuple unavailable".to_owned(), format_network_tuple),
                                stored.event.connection_source_key, stored.event.connection_state,
                                stored.event.timeout_kind,
                                stored.event.status, stored.event.bytes, stored.event.reported_retransmission_count));
                        }
                    });
                if self.network_lab.events_has_more && ui.button("Load older network events").clicked() {
                    self.request_network_lab_data(true);
                }
            }
        });

        ui.collapsing("Metric evidence and collection status", |ui| {
            ui.label("Metric samples and TCP/IP ETW records are queried and displayed as separate data sources. Interface counters are never assigned to a process. No packet payloads are collected.");
            let network_samples = self
                .metric_samples
                .iter()
                .filter(|stored| is_network_metric(stored.sample.metric_type))
                .collect::<Vec<_>>();
            if network_samples.is_empty() {
                ui.label(if self.metric_query_loaded {
                    "No network metric samples are present in the selected run and time window."
                } else {
                    "No loaded network metric samples yet."
                });
            } else {
                egui::ScrollArea::vertical()
                    .id_salt("network_metric_evidence_rows")
                    .max_height(240.0)
                    .show_rows(ui, 44.0, network_samples.len(), |ui, rows| {
                        for index in rows {
                            let stored = network_samples[index];
                            let sample = &stored.sample;
                            ui.group(|ui| {
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(format!("metric:{}", stored.metric_id));
                                    ui.label(format_time(sample.timestamp));
                                    ui.strong(metric_type_label(sample.metric_type));
                                    ui.label(format_metric_value(sample.metric_value, &sample.unit));
                                    ui.label(status_text(sample.collection_status));
                                });
                                ui.small(format!(
                                    "{} · {} · scope {} · process {}",
                                    sample.source,
                                    sample.unit,
                                    sample.scope.as_deref().unwrap_or("system/interface aggregate"),
                                    sample.process_instance_id.map_or_else(
                                        || "unknown/not applicable".to_owned(),
                                        |identity| format!("PID {} @ {}", identity.process_id, identity.creation_time_100ns),
                                    )
                                ));
                                if let Some(error) = &sample.error_message {
                                    ui.small(error);
                                }
                            });
                        }
                    });
            }
        });
    }

    fn selected_monitor_run(&self) -> Option<&StoredMonitorRun> {
        self.selected_monitor_run_id
            .and_then(|run_id| self.monitor_runs.iter().find(|run| run.run_id == run_id))
    }

    fn render_performance_lab(&mut self, ui: &mut egui::Ui) {
        ui.heading("Performance Lab");
        ui.label("Analyze real, sampled Windows metrics from a selected monitor recording.");
        ui.small("This page only summarizes the bounded sample window currently loaded from SQLite. It does not represent a complete high-resolution trace.");

        let mut selection_changed = false;
        ui.horizontal_wrapped(|ui| {
            ui.label("Recording");
            let selected_text = self.selected_monitor_run().map_or_else(
                || "No monitor recording".to_owned(),
                |run| format!("{} · {}", run.name, monitor_state_text(run.state)),
            );
            egui::ComboBox::from_id_salt("performance_run_selector")
                .selected_text(selected_text)
                .show_ui(ui, |ui| {
                    for run in &self.monitor_runs {
                        selection_changed |= ui
                            .selectable_value(
                                &mut self.selected_monitor_run_id,
                                Some(run.run_id),
                                format!("{} · {}", run.name, monitor_state_text(run.state)),
                            )
                            .changed();
                    }
                });
            ui.label("Window");
            egui::ComboBox::from_id_salt("performance_time_window")
                .selected_text(
                    TimeWindow::ALL
                        .iter()
                        .find(|(window, _)| *window == self.metric_time_window)
                        .map_or("Last 15 minutes", |(_, label)| *label),
                )
                .show_ui(ui, |ui| {
                    for (window, label) in TimeWindow::ALL {
                        selection_changed |= ui
                            .selectable_value(&mut self.metric_time_window, window, label)
                            .changed();
                    }
                });
            ui.label("Process PID");
            selection_changed |= ui
                .add(
                    egui::TextEdit::singleline(&mut self.metric_process_filter)
                        .hint_text("All processes")
                        .desired_width(110.0),
                )
                .changed();
            if ui.button("Refresh").clicked() {
                self.metric_samples_reply = None;
                self.process_metric_samples_reply = None;
                self.request_monitor_runs();
                self.request_metric_samples();
                self.last_metric_refresh = Instant::now();
            }
            if self.metric_samples_reply.is_some() || self.process_metric_samples_reply.is_some() {
                ui.spinner();
            }
        });

        if selection_changed {
            self.metric_samples_reply = None;
            self.process_metric_samples_reply = None;
            self.metric_samples.clear();
            self.process_metric_samples.clear();
            self.metric_query_loaded = false;
            self.request_metric_samples();
        }

        let Some(run) = self.selected_monitor_run().cloned() else {
            if self.monitor_runs_reply.is_some() {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label("Loading monitor recordings…");
                });
            } else {
                ui.label("No monitor recording is available. Start a real System Monitor run to collect performance samples.");
            }
            return;
        };

        ui.horizontal_wrapped(|ui| {
            ui.small(format!(
                "Run {} · {}",
                run.run_id,
                monitor_state_text(run.state)
            ));
            ui.small(format!("Started {}", format_time(run.started_at)));
            ui.small(format!(
                "{} stored samples · {} dropped",
                run.sample_count, run.dropped_samples
            ));
            ui.small(format!("{} in selected window", self.metric_samples.len()));
        });
        if self.metric_samples.len() == METRIC_QUERY_LIMIT {
            ui.colored_label(
                egui::Color32::from_rgb(235, 166, 73),
                format!("The query reached its {METRIC_QUERY_LIMIT}-sample cap. Narrow the time window before interpreting distributions or trends."),
            );
        }
        if run.dropped_samples > 0 {
            ui.colored_label(
                egui::Color32::from_rgb(235, 166, 73),
                "This recording reports dropped samples. Results may omit intervals and are marked incomplete.",
            );
        }
        if let Some(error) = &run.last_error {
            ui.colored_label(
                egui::Color32::LIGHT_RED,
                format!("Collection error · {error}"),
            );
        }

        ui.horizontal(|ui| {
            if self.performance_analysis_task.is_some() {
                ui.spinner();
                ui.label(format!(
                    "Analyzing up to {} stored samples in the background…",
                    METRIC_QUERY_LIMIT
                ));
                if ui.button("Cancel analysis").clicked() {
                    self.cancel_performance_analysis();
                }
            } else if self.performance_analysis_cancelled.is_some() {
                ui.label("Analysis cancelled. Refresh or change the input window to restart.");
            } else if self.metric_query_loaded {
                ui.label("Background analysis is idle.");
            }
            if self.performance_export_reply.is_some() {
                ui.spinner();
                ui.label("Writing local JSON export…");
            }
        });

        ui.add_space(8.0);
        ui.horizontal_wrapped(|ui| {
            metric_card(
                ui,
                "SYSTEM CPU",
                &self.metric_card_value(MetricType::SystemCpuUtilizationPercent),
            );
            metric_card(
                ui,
                "PROCESS CPU",
                &self.metric_card_value(MetricType::ProcessCpuUtilizationPercent),
            );
            metric_card(
                ui,
                "PHYSICAL MEMORY",
                &self.metric_card_value(MetricType::PhysicalMemoryUsedBytes),
            );
            metric_card(
                ui,
                "DISK READ",
                &self.metric_card_value(MetricType::DiskReadBytesPerSecond),
            );
            metric_card(
                ui,
                "DISK WRITE",
                &self.metric_card_value(MetricType::DiskWriteBytesPerSecond),
            );
        });

        let performance_result_is_current = self
            .performance_analysis
            .as_ref()
            .is_some_and(|(analysis_key, _)| self.performance_request_key() == Some(*analysis_key));
        if performance_result_is_current {
            if let Some((_, result)) = &self.performance_analysis {
                render_performance_summaries(ui, result);
            }
            let export_enabled = self.performance_export_reply.is_none();
            if ui
                .add_enabled(export_enabled, egui::Button::new("Export analysis JSON"))
                .clicked()
            {
                let result_for_export = self
                    .performance_analysis
                    .as_ref()
                    .map(|(_, result)| result.clone());
                if let Some(result) = result_for_export {
                    self.start_performance_export(run.run_id, result);
                }
            }
        }

        let process_samples = if self.metric_process_filter.trim().is_empty() {
            &self.metric_samples
        } else {
            &self.process_metric_samples
        };
        ui.add_space(10.0);
        ui.collapsing("CPU analysis", |ui| {
            ui.label("System and process CPU values are sampled counters. Process identity includes its creation time when the Windows source exposes it.");
            ui.columns(2, |columns| {
                render_metric_chart(
                    &mut columns[0],
                    "System CPU utilization",
                    &self.metric_samples,
                    &[MetricType::SystemCpuUtilizationPercent],
                    "%",
                );
                render_metric_chart(
                    &mut columns[1],
                    "Per-core utilization",
                    &self.metric_samples,
                    &[MetricType::CpuCoreUtilizationPercent],
                    "%",
                );
                render_metric_chart(
                    &mut columns[0],
                    "Process CPU utilization",
                    process_samples,
                    &[MetricType::ProcessCpuUtilizationPercent],
                    "% of logical-machine capacity",
                );
                render_metric_chart(
                    &mut columns[1],
                    "Process CPU time",
                    process_samples,
                    &[MetricType::ProcessCpuTimeNanoseconds],
                    "ns cumulative",
                );
                render_metric_chart(
                    &mut columns[0],
                    "System context switches",
                    &self.metric_samples,
                    &[MetricType::ContextSwitchesPerSecond],
                    "switches/s · system scope",
                );
                render_metric_chart(
                    &mut columns[1],
                    "CPU frequency",
                    &self.metric_samples,
                    &[MetricType::CpuFrequencyMegahertz],
                    "MHz · source-reported scope",
                );
            });
            ui.label("Thread CPU and scheduler wait-time analysis are unavailable because the persisted metric schema has no thread identity or per-thread scheduling records.");
            ui.label("Function hotspots, call paths, and Flame Graph are unavailable. No stack samples or PDB symbol-resolution results are collected.");
        });

        ui.collapsing("Disk performance", |ui| {
            ui.label("Throughput and operation-rate samples retain the PDH physical-disk or logical-volume scope reported by Windows.");
            ui.columns(2, |columns| {
                render_metric_chart(
                    &mut columns[0],
                    "Read and write throughput",
                    &self.metric_samples,
                    &[MetricType::DiskReadBytesPerSecond, MetricType::DiskWriteBytesPerSecond],
                    "bytes/s",
                );
                render_metric_chart(
                    &mut columns[1],
                    "Read and write operations",
                    &self.metric_samples,
                    &[MetricType::DiskReadOperationsPerSecond, MetricType::DiskWriteOperationsPerSecond],
                    "operations/s",
                );
            });
            ui.horizontal_wrapped(|ui| {
                metric_card(ui, "READ RESPONSE SAMPLE", &self.metric_card_value(MetricType::DiskAverageReadResponseMilliseconds));
                metric_card(ui, "WRITE RESPONSE SAMPLE", &self.metric_card_value(MetricType::DiskAverageWriteResponseMilliseconds));
                metric_card(ui, "QUEUE SAMPLE", &self.metric_card_value(MetricType::DiskQueueLength));
            });
            ui.small("The source exposes sampled average-response counters. P50/P95/P99 of individual disk requests cannot be calculated from these averages. Any percentile across sampled averages would describe sampling windows, not request latency.");
            render_metric_chart(
                ui,
                "Process I/O throughput",
                process_samples,
                &[MetricType::ProcessIoReadBytesPerSecond, MetricType::ProcessIoWriteBytesPerSecond],
                "bytes/s · process I/O, not physical-disk attribution",
            );
        });

        ui.collapsing("Application startup analysis", |ui| {
            ui.label("The monitor run is separate from ETW trace sessions. It does not contain a reliable join to process-create events, so startup duration and launch-to-first-activity cannot be measured here.");
            ui.label("The current process ETW schema has no first-activity milestone or application-internal phase markers. Startup sub-phases and repeated-launch comparisons are unavailable.");
        });

        ui.collapsing("GPU performance", |ui| {
            let engine_values = latest_scoped_values(
                &self.metric_samples,
                MetricType::GpuEngineUtilizationPercent,
            );
            if engine_values.is_empty() {
                ui.label(format!(
                    "GPU engine usage · {}",
                    self.metric_status_message(MetricType::GpuEngineUtilizationPercent)
                ));
            } else {
                egui::ScrollArea::vertical()
                    .id_salt("performance_gpu_engine_rows")
                    .max_height(145.0)
                    .show_rows(ui, 25.0, engine_values.len(), |ui, rows| {
                        for index in rows {
                            let (scope, value, status) = &engine_values[index];
                            ui.horizontal(|ui| {
                                ui.label(scope);
                                ui.label(value.map_or_else(
                                    || "—".to_owned(),
                                    |value| format!("{value:.1}%"),
                                ));
                                ui.small(*status);
                            });
                        }
                    });
            }
            ui.horizontal_wrapped(|ui| {
                metric_card(
                    ui,
                    "DEDICATED GPU MEMORY",
                    &self.metric_card_scoped_value(MetricType::GpuDedicatedMemoryBytes, "adapter"),
                );
                metric_card(
                    ui,
                    "SHARED GPU MEMORY",
                    &self.metric_card_scoped_value(MetricType::GpuSharedMemoryBytes, "adapter"),
                );
            });
            ui.small("GPU engine and adapter-memory values are shown only when the Windows PDH/driver source exposes them. No device-wide utilization is inferred by summing engine counters.");
        });

        ui.collapsing("Memory analysis", |ui| {
            ui.label("Working set is resident physical memory. Private bytes represent process-private committed memory. Neither is interchangeable with system commit size.");
            ui.columns(2, |columns| {
                render_metric_chart(
                    &mut columns[0],
                    "System physical memory used",
                    &self.metric_samples,
                    &[MetricType::PhysicalMemoryUsedBytes],
                    "bytes",
                );
                render_metric_chart(
                    &mut columns[1],
                    "System commit used",
                    &self.metric_samples,
                    &[MetricType::CommitMemoryUsedBytes],
                    "bytes",
                );
                render_metric_chart(
                    &mut columns[0],
                    "Process working set",
                    process_samples,
                    &[MetricType::ProcessWorkingSetBytes],
                    "bytes · resident set",
                );
                render_metric_chart(
                    &mut columns[1],
                    "Process private bytes",
                    process_samples,
                    &[MetricType::ProcessPrivateBytes],
                    "bytes · private committed memory",
                );
            });
            ui.label("Process memory charts use the selected PID filter when set. Without a PID filter, the view is bounded to the loaded query window and may contain several process instances.");
        });

        ui.collapsing("Recording comparison", |ui| {
            let comparison_runs = self
                .monitor_runs
                .iter()
                .filter(|candidate| candidate.run_id != run.run_id)
                .cloned()
                .collect::<Vec<_>>();
            if comparison_runs.is_empty() {
                self.comparison_baseline_run_id = None;
                ui.label("A second real monitor recording is required for a comparison.");
                return;
            }
            if !self.comparison_baseline_run_id.is_some_and(|run_id| {
                comparison_runs.iter().any(|candidate| candidate.run_id == run_id)
            }) {
                self.comparison_baseline_run_id = comparison_runs.first().map(|candidate| candidate.run_id);
            }
            let selected_baseline = self.comparison_baseline_run_id;
            egui::ComboBox::from_id_salt("performance_comparison_baseline")
                .selected_text(
                    comparison_runs
                        .iter()
                        .find(|candidate| Some(candidate.run_id) == selected_baseline)
                        .map_or("Choose baseline recording", |candidate| candidate.name.as_str()),
                )
                .show_ui(ui, |ui| {
                    for candidate in &comparison_runs {
                        ui.selectable_value(
                            &mut self.comparison_baseline_run_id,
                            Some(candidate.run_id),
                            format!("{} · {}", candidate.name, monitor_state_text(candidate.state)),
                        );
                    }
                });
            let Some(baseline) = comparison_runs
                .iter()
                .find(|candidate| Some(candidate.run_id) == self.comparison_baseline_run_id)
            else {
                ui.label("Choose a baseline recording to inspect its comparability.");
                return;
            };
            ui.small(format!(
                "Baseline run {} · {} samples · {} dropped. Current run {} · {} samples · {} dropped.",
                baseline.run_id,
                baseline.sample_count,
                baseline.dropped_samples,
                run.run_id,
                run.sample_count,
                run.dropped_samples,
            ));
            let assessment = performance::assess_recording_comparability(
                &recording_metadata(baseline),
                &recording_metadata(&run),
            );
            if assessment.comparable {
                ui.colored_label(
                    egui::Color32::LIGHT_GREEN,
                    "These recordings meet the available comparability checks.",
                );
                ui.label("Aligned metric deltas are still withheld because persisted metric samples do not record a stable alignment origin or per-metric cadence.");
            } else {
                ui.colored_label(
                    egui::Color32::from_rgb(235, 166, 73),
                    "Not comparable · numeric deltas and regression scores are withheld.",
                );
                for issue in &assessment.issues {
                    ui.small(comparison_issue_text(issue));
                }
            }
            ui.label("Known from SQLite · recording IDs, start/end state, sample count, and dropped metric-sample count. Unknown · host identity/model, Windows build, processor count, sampling cadence, aligned window, process executable version, ETW event loss, and missing sample-interval count.");
            ui.small("No comparison is inferred from timestamps alone. Runs are compared only after all required environment, cadence, alignment, process-version, and integrity metadata are available.");
        });

        ui.collapsing("Evidence and data source", |ui| {
            ui.label("Every visible point comes from a persisted metric sample with a SQLite metric ID. Sample details remain available in System Monitor.");
            if self.metric_samples.is_empty() {
                ui.label(if self.metric_query_loaded {
                    "No metric observations exist in this recording window."
                } else {
                    "Waiting for the storage worker to load the selected time window…"
                });
            } else {
                ui.small(format!("Loaded {} bounded rows from run {} · newest-first query reversed for chronological display · window {:?}", self.metric_samples.len(), run.run_id, self.metric_time_window));
            }
            if ui.button("Open sample details in System Monitor").clicked() {
                self.set_page(Page::SystemMonitor);
            }
        });
    }

    fn metric_card_value(&self, metric_type: MetricType) -> String {
        self.metric_samples
            .iter()
            .rev()
            .find(|item| item.sample.metric_type == metric_type && item.sample.scope.is_none())
            .or_else(|| {
                self.metric_samples
                    .iter()
                    .rev()
                    .find(|item| item.sample.metric_type == metric_type)
            })
            .map_or_else(
                || self.metric_status_message(metric_type),
                |item| {
                    let value = format_metric_value(item.sample.metric_value, &item.sample.unit);
                    if matches!(
                        metric_type,
                        MetricType::DiskReadBytesPerSecond | MetricType::DiskWriteBytesPerSecond
                    ) {
                        format!(
                            "{} · {value}",
                            item.sample
                                .scope
                                .as_deref()
                                .unwrap_or("disk scope unavailable")
                        )
                    } else {
                        value
                    }
                },
            )
    }

    fn metric_card_scoped_value(&self, metric_type: MetricType, prefix: &str) -> String {
        self.metric_samples
            .iter()
            .rev()
            .find(|item| {
                item.sample.metric_type == metric_type
                    && item.sample.scope.as_deref().is_some_and(|scope| {
                        scope == prefix || scope.starts_with(&format!("{prefix}:"))
                    })
            })
            .map_or_else(
                || format!("No {prefix} sample"),
                |item| {
                    format!(
                        "{} · {}",
                        item.sample.scope.as_deref().unwrap_or(prefix),
                        format_metric_value(item.sample.metric_value, &item.sample.unit)
                    )
                },
            )
    }

    fn metric_status_message(&self, metric_type: MetricType) -> String {
        self.metric_samples
            .iter()
            .rev()
            .find(|item| item.sample.metric_type == metric_type)
            .map_or_else(
                || "No sample".to_owned(),
                |item| status_text(item.sample.collection_status).to_owned(),
            )
    }

    fn render_file_system(&mut self, ui: &mut egui::Ui) {
        ui.heading("File System");
        ui.label("Persisted real-time ETW file-object observations and historical NTFS USN change records.");
        ui.colored_label(
            egui::Color32::from_rgb(216, 174, 83),
            "USN Journal records are change history, not a complete file-operation audit. They do not guarantee every read or write, and they do not identify the responsible process.",
        );

        let previous_session = self.file_activity_session_id;
        let previous_window = self.file_activity_time_window;
        let previous_pid = self.file_activity_process_filter.clone();
        let previous_search = self.file_activity_search.clone();
        let previous_kind = self.file_activity_type_filter.clone();
        let mut refresh = false;
        ui.horizontal_wrapped(|ui| {
            ui.label("Session");
            let selected_name = self
                .file_activity_session_id
                .and_then(|id| {
                    self.sessions
                        .iter()
                        .find(|session| session.session_id == id)
                })
                .map(|session| session.name.clone())
                .unwrap_or_else(|| "All sessions".to_owned());
            egui::ComboBox::from_id_salt("file_activity_session")
                .selected_text(selected_name)
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut self.file_activity_session_id, None, "All sessions");
                    for session in &self.sessions {
                        ui.selectable_value(
                            &mut self.file_activity_session_id,
                            Some(session.session_id),
                            format!("{} · {}", session.name, state_text(session.state)),
                        );
                    }
                });
            ui.label("Time range");
            egui::ComboBox::from_id_salt("file_activity_time_window")
                .selected_text(
                    TimeWindow::ALL
                        .iter()
                        .find(|(window, _)| *window == self.file_activity_time_window)
                        .map_or("Last 24 hours", |(_, label)| *label),
                )
                .show_ui(ui, |ui| {
                    for (window, label) in TimeWindow::ALL {
                        ui.selectable_value(&mut self.file_activity_time_window, window, label);
                    }
                });
            ui.label("PID");
            ui.add(
                egui::TextEdit::singleline(&mut self.file_activity_process_filter)
                    .desired_width(75.0)
                    .hint_text("All"),
            );
            ui.label("Path, name, or file type");
            ui.add(
                egui::TextEdit::singleline(&mut self.file_activity_search)
                    .desired_width(165.0)
                    .hint_text("text or .ext"),
            );
            ui.label("Operation");
            egui::ComboBox::from_id_salt("file_activity_operation")
                .selected_text(if self.file_activity_type_filter.is_empty() {
                    "All"
                } else {
                    &self.file_activity_type_filter
                })
                .show_ui(ui, |ui| {
                    for kind in [
                        "All",
                        "Created",
                        "Deleted",
                        "Read",
                        "Written",
                        "Renamed",
                        "Moved",
                        "AttributesChanged",
                        "MultipleChangeReasons",
                    ] {
                        ui.selectable_value(
                            &mut self.file_activity_type_filter,
                            if kind == "All" {
                                String::new()
                            } else {
                                kind.to_owned()
                            },
                            kind,
                        );
                    }
                });
            refresh = ui.button("Refresh").clicked();
            if self.file_activity_reply.is_some() {
                ui.spinner();
            }
        });
        if previous_session != self.file_activity_session_id
            || previous_window != self.file_activity_time_window
            || previous_kind != self.file_activity_type_filter
            || refresh
        {
            self.reset_file_activity_page();
        } else if previous_pid != self.file_activity_process_filter
            || previous_search != self.file_activity_search
        {
            self.schedule_file_activity_filter_refresh();
        }
        if self.file_activity_session_id.is_none() && self.sessions.is_empty() {
            ui.label("No persisted sessions are available. File activity is not synthesized for this page.");
        }

        ui.add_space(8.0);
        ui.group(|ui| {
            ui.label(egui::RichText::new("NTFS USN JOURNAL").strong());
            ui.label("Each click reads one bounded batch from the existing journal and persists its resume cursor. TraceLens does not create, delete, reset, or rebuild the system Journal.");
            ui.horizontal(|ui| {
                ui.label("Volume root");
                ui.add(
                    egui::TextEdit::singleline(&mut self.usn_volume_root)
                        .desired_width(120.0)
                        .hint_text("C:\\"),
                );
                let syncing = self.usn_journal_sync_reply.is_some();
                if ui
                    .add_enabled(!syncing && self.has_service(), egui::Button::new("Read next Journal batch"))
                    .clicked()
                {
                    self.sync_usn_journal();
                }
                if syncing {
                    ui.spinner();
                    ui.label("Reading journal in the storage worker…");
                }
                if ui.button("Refresh status").clicked() {
                    self.usn_journal_states_reply = None;
                    self.request_usn_journal_states();
                }
            });
            if self.usn_journal_states.is_empty() {
                ui.small("No persisted Journal cursor is available yet. Unsupported volumes and access errors are reported by the sync operation.");
            } else {
                egui::ScrollArea::vertical()
                    .id_salt("usn_journal_states")
                    .max_height(150.0)
                    .show_rows(ui, 44.0, self.usn_journal_states.len(), |ui, rows| {
                        for state in &self.usn_journal_states[rows] {
                            ui.horizontal_wrapped(|ui| {
                                ui.strong(format!("{} · {:?}", state.volume_root, state.continuity_status));
                                ui.label(format!("Journal {} · USN {} / {}", state.journal_id, state.last_read_usn, state.next_usn));
                                if let Some(message) = &state.gap_message {
                                    ui.colored_label(egui::Color32::LIGHT_RED, message);
                                }
                            });
                        }
                    });
            }
        });

        ui.add_space(8.0);
        ui.columns(2, |columns| {
            columns[0].group(|ui| {
                ui.label(egui::RichText::new("MOST OBSERVED FILES").strong());
                if self.file_activity_rank_reply.is_some() && self.file_activity_rankings.is_empty() {
                    ui.spinner();
                    ui.label("Loading bounded rankings…");
                } else if self.file_activity_rankings.is_empty() {
                    ui.label("No file observations match this window.");
                } else {
                    egui::ScrollArea::vertical()
                        .id_salt("file_activity_rankings")
                        .max_height(250.0)
                        .show_rows(ui, 42.0, self.file_activity_rankings.len(), |ui, rows| {
                            for rank in &self.file_activity_rankings[rows] {
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(rank.path.as_deref().or(rank.file_name.as_deref()).unwrap_or("Unknown path"));
                                    ui.small(format!("{} observations · {} reads · {} writes · {} PIDs", rank.total_observations, rank.read_observations, rank.write_observations, rank.process_count));
                                });
                            }
                        });
                }
                ui.small("Rankings count recorded observations, not confirmed successful I/O or content bytes.");
            });
            columns[1].group(|ui| {
                ui.label(egui::RichText::new("SELECTED OBSERVATION").strong());
                if let Some(activity) = self.file_activity.iter().find(|activity| {
                    Some(activity.activity_id) == self.selected_file_activity_id
                }) {
                    ui.label(format!("Observation {} · {:?}", activity.activity_id, activity.event.source));
                    ui.label(format!("Operation · {:?} · {:?} · outcome {:?}", activity.event.operation, activity.event.semantic, activity.event.outcome));
                    if let Some(timestamp) = activity.event.timestamp {
                        ui.label(format!("Timestamp · {}", format_time(timestamp)));
                    }
                    ui.label(format!("Path/name · {}", activity.event.path.as_deref().or(activity.file_name.as_deref()).unwrap_or("Unavailable")));
                    ui.label(format!("Stable identity · {}", activity.event.file_identity.as_ref().map_or_else(|| "unavailable".to_owned(), |identity| format!("{identity:?}"))));
                    ui.label(format!("Process · PID {} · {:?}", activity.event.process_id.map_or_else(|| "unknown".to_owned(), |pid| pid.to_string()), activity.process_association));
                    ui.label(format!("Session · {} · size field {}", activity.session_id.map_or_else(|| "none".to_owned(), |id| id.to_string()), activity.event.size_bytes.map_or_else(|| "unavailable".to_owned(), |size| format!("{size} bytes"))));
                    if let Some(change) = &activity.event.usn_change {
                        ui.label(format!("USN · {} · journal {} · reasons 0x{:08x} · parent file ID {:?}", change.usn, change.journal_id, change.reason_bits, change.parent_file_id.value));
                        ui.label(format!("Journal filename · {}", change.name_lossy()));
                    }
                    if let Some(rename) = &activity.rename_pair {
                        let relationship = if rename.moved_between_directories {
                            "Moved between directory IDs"
                        } else {
                            "Renamed within the same directory ID"
                        };
                        ui.label(format!(
                            "Journal rename pair · {} → {} · USN {} → {} · {}",
                            rename.old_name.as_deref().unwrap_or("unknown name"),
                            rename.new_name.as_deref().unwrap_or("unknown name"),
                            rename.old_usn,
                            rename.new_usn,
                            relationship,
                        ));
                        ui.small("This pairs adjacent recorded rename reasons for the same volume file ID. Names are directory entries, not resolved absolute paths.");
                    }
                    ui.label("Evidence is the persisted normalized observation and source metadata. The original ETW binary payload is not retained.");
                    egui::CollapsingHeader::new("Stored evidence")
                        .id_salt(("file_activity_evidence", activity.activity_id))
                        .show(ui, |ui| {
                            ui.add(egui::Label::new(&activity.raw_evidence).selectable(true));
                        });
                } else {
                    ui.label("Select a file observation to inspect its path, identity, source, evidence, and process association.");
                }
            });
        });

        ui.add_space(8.0);
        ui.heading("File activity timeline");
        ui.label(format!(
            "{} observations retained locally · page size {} · display cache capped at {} rows.",
            self.file_activity.len(),
            FILE_ACTIVITY_PAGE_SIZE,
            MAX_RETAINED_FILE_ACTIVITY
        ));
        let visible = self
            .file_activity
            .iter()
            .filter(|activity| match self.file_activity_type_filter.as_str() {
                "Moved" => activity
                    .rename_pair
                    .as_ref()
                    .is_some_and(|rename| rename.moved_between_directories),
                "Renamed" => {
                    activity.event.operation == FileOperation::Renamed
                        && activity
                            .rename_pair
                            .as_ref()
                            .is_none_or(|rename| !rename.moved_between_directories)
                }
                "" => true,
                kind => format!("{:?}", activity.event.operation) == kind,
            })
            .collect::<Vec<_>>();
        if visible.is_empty() {
            ui.label(if self.file_activity_debounce_until.is_some() {
                "Waiting for filters to settle…"
            } else if self.file_activity_reply.is_some() {
                "Loading file activity…"
            } else {
                "No file activity observations match the current filters."
            });
        } else {
            egui::ScrollArea::vertical()
                .id_salt("file_activity_timeline")
                .max_height(390.0)
                .show_rows(ui, 42.0, visible.len(), |ui, rows| {
                    for activity in &visible[rows] {
                        let time = activity
                            .event
                            .timestamp
                            .map(format_time)
                            .unwrap_or_else(|| "time unavailable".to_owned());
                        let path = activity
                            .event
                            .path
                            .as_deref()
                            .or(activity.file_name.as_deref())
                            .unwrap_or("Unknown path");
                        let pid = activity
                            .event
                            .process_id
                            .map_or_else(|| "PID unknown".to_owned(), |pid| format!("PID {pid}"));
                        let label = format!(
                            "{time} · {:?} · {pid} · {path} · {:?}",
                            activity.event.operation, activity.event.source
                        );
                        if ui
                            .selectable_label(
                                self.selected_file_activity_id == Some(activity.activity_id),
                                label,
                            )
                            .clicked()
                        {
                            self.selected_file_activity_id = Some(activity.activity_id);
                        }
                    }
                });
        }
        ui.horizontal(|ui| {
            if ui
                .add_enabled(
                    self.file_activity_has_more && self.file_activity_reply.is_none(),
                    egui::Button::new("Load older observations"),
                )
                .clicked()
            {
                self.request_file_activity_page(true);
            }
            if self.file_activity_has_more {
                ui.small("More rows are available in SQLite.");
            }
        });
    }

    fn render_settings(&mut self, ui: &mut egui::Ui) {
        ui.heading("Settings");
        ui.label("Local collection and presentation settings.");
        ui.add_space(12.0);
        ui.group(|ui| {
            ui.label(egui::RichText::new("APPEARANCE").strong());
            ui.horizontal(|ui| {
                ui.selectable_value(&mut self.theme, ThemeMode::Dark, "Dark");
                ui.selectable_value(&mut self.theme, ThemeMode::Light, "Light");
            });
            ui.label("Accent color");
            ui.horizontal_wrapped(|ui| {
                for (name, color) in [
                    ("Blue", [82, 164, 255]),
                    ("Teal", [48, 190, 174]),
                    ("Amber", [232, 164, 66]),
                    ("Violet", [164, 126, 240]),
                ] {
                    let selected = self.accent_rgb == color;
                    let button = egui::Button::new(name)
                        .fill(egui::Color32::from_rgb(color[0], color[1], color[2]))
                        .stroke(if selected {
                            egui::Stroke::new(2.0, ui.visuals().strong_text_color())
                        } else {
                            egui::Stroke::NONE
                        });
                    if ui.add(button).clicked() {
                        self.accent_rgb = color;
                    }
                }
            });
            ui.label("Theme applies consistently to navigation, tables, details, and timeline.");
        });
        ui.add_space(10.0);
        ui.group(|ui| {
            ui.label(egui::RichText::new("LOCAL TRACE STORAGE").strong());
            ui.label(format!("SQLite · {}", self.database_path.display()));
            ui.label(format!(
                "Native ETL archive · {}",
                self.etl_directory.display()
            ));
            ui.label("Trace files stay local. TraceLens does not upload collection data.");
        });
        ui.add_space(10.0);
        ui.group(|ui| {
            ui.label(egui::RichText::new("INGESTION HEALTH").strong());
            ui.horizontal_wrapped(|ui| {
                small_stat(ui, "Submitted", self.stats.submitted_events);
                small_stat(ui, "Persisted", self.stats.persisted_events);
                small_stat(ui, "Queue full", self.stats.queue_saturated_events);
                small_stat(ui, "Dropped", self.stats.dropped_events);
                small_stat(ui, "Backpressure waits", self.stats.backpressure_waits);
                small_stat(ui, "Write failures", self.stats.write_failed_events);
            });
            if let Some(error) = &self.stats.last_error {
                ui.colored_label(egui::Color32::LIGHT_RED, error);
            }
        });
        ui.add_space(10.0);
        ui.group(|ui| {
            ui.label(egui::RichText::new("QUERY LIMITS").strong());
            ui.label(format!("Event page size · {EVENT_PAGE_SIZE}"));
            ui.label(format!(
                "Maximum rows retained in this view · {MAX_RETAINED_EVENTS}"
            ));
            ui.label("Historical event pages use a timestamp and event ID keyset cursor.");
        });
    }

    fn render_messages(&mut self, ui: &mut egui::Ui) {
        if let Some(error) = self.error_message.take() {
            ui.colored_label(egui::Color32::LIGHT_RED, format!("Error · {error}"));
        }
        if let Some(error) = &self.startup_error {
            ui.colored_label(
                egui::Color32::LIGHT_RED,
                format!("Storage unavailable · {error}"),
            );
        }
        if let Some(info) = self.info_message.take() {
            ui.colored_label(egui::Color32::from_rgb(94, 201, 139), info);
        }
    }
}

impl eframe::App for TraceLensApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.theme.apply(ui.ctx(), self.accent_rgb);
        self.poll_async(ui.ctx());

        egui::Panel::top("app_header")
            .exact_size(58.0)
            .show(ui, |ui| {
                ui.add_space(6.0);
                self.render_header(ui);
            });
        egui::Panel::left("navigation")
            .resizable(true)
            .default_size(210.0)
            .size_range(170.0..=280.0)
            .show(ui, |ui| self.render_sidebar(ui));
        let mut assistant_navigation = None;
        egui::CentralPanel::default().show(ui, |ui| {
            ui.add_space(8.0);
            self.render_messages(ui);
            self.render_recent_pages(ui);
            egui::ScrollArea::vertical()
                .id_salt("main_page_scroll")
                .auto_shrink([false, false])
                .show(ui, |ui| assistant_navigation = self.render_page(ui));
        });
        if let Some(navigation) = assistant_navigation {
            self.navigate_assistant_evidence(navigation);
        }
        self.render_command_palette(ui.ctx());
    }

    fn save(&mut self, storage: &mut dyn eframe::Storage) {
        eframe::set_value(
            storage,
            "tracelens.ui",
            &UiPreferences {
                theme: ThemeSettings {
                    mode: self.theme,
                    accent_rgb: self.accent_rgb,
                },
                page: self.page,
                recent_pages: self.recent_pages.clone(),
            },
        );
    }
}

fn render_process_topology(
    ui: &mut egui::Ui,
    process_instances: &[ProcessInstance],
    relations: &[Relation],
) -> Option<String> {
    const MAX_GRAPH_NODES: usize = 24;
    const NODE_HEIGHT: f32 = 44.0;
    const HORIZONTAL_GAP: f32 = 18.0;
    const VERTICAL_GAP: f32 = 18.0;

    let nodes = process_instances
        .iter()
        .take(MAX_GRAPH_NODES)
        .collect::<Vec<_>>();
    if nodes.is_empty() {
        ui.label("No process instances are loaded for this time range yet.");
        return None;
    }
    let available_width = ui.available_width().max(220.0);
    let columns = (((available_width + HORIZONTAL_GAP) / (180.0 + HORIZONTAL_GAP)).floor()
        as usize)
        .clamp(1, 3);
    let node_width = ((available_width - HORIZONTAL_GAP * (columns.saturating_sub(1) as f32))
        / columns as f32)
        .clamp(150.0, 230.0);
    let row_count = nodes.len().div_ceil(columns);
    let graph_height = row_count as f32 * (NODE_HEIGHT + VERTICAL_GAP);
    let (bounds, _) = ui.allocate_exact_size(
        egui::vec2(available_width, graph_height),
        egui::Sense::hover(),
    );
    let painter = ui.painter_at(bounds);
    let mut positions = HashMap::with_capacity(nodes.len());
    for (index, instance) in nodes.iter().enumerate() {
        let row = index / columns;
        let column = index % columns;
        let left = bounds.left() + column as f32 * (node_width + HORIZONTAL_GAP);
        let top = bounds.top() + row as f32 * (NODE_HEIGHT + VERTICAL_GAP);
        positions.insert(
            instance.id.to_string(),
            egui::Rect::from_min_size(egui::pos2(left, top), egui::vec2(node_width, NODE_HEIGHT)),
        );
    }

    for relation in relations
        .iter()
        .filter(|relation| relation.relation_type == RelationType::ParentChild)
    {
        if relation.source_entity_ids.len() < 2 {
            continue;
        }
        let (Some(parent), Some(child)) = (
            positions.get(&relation.source_entity_ids[0]),
            positions.get(&relation.source_entity_ids[1]),
        ) else {
            continue;
        };
        painter.line_segment(
            [parent.center(), child.center()],
            egui::Stroke::new(1.4, egui::Color32::from_rgb(87, 154, 181)),
        );
    }

    let mut clicked_instance = None;
    for (index, instance) in nodes.iter().enumerate() {
        let id = instance.id.to_string();
        let Some(rect) = positions.get(&id).copied() else {
            continue;
        };
        painter.rect_filled(rect, 5.0, egui::Color32::from_rgb(38, 58, 72));
        painter.text(
            rect.center(),
            egui::Align2::CENTER_CENTER,
            format!(
                "PID {} · {}",
                instance.process_id,
                instance.image_name.as_deref().unwrap_or("unknown image")
            ),
            egui::FontId::proportional(12.0),
            egui::Color32::WHITE,
        );
        let response = ui.interact(
            rect,
            ui.scope_id().with(("topology_node", index)),
            egui::Sense::click(),
        );
        if response.clicked() {
            clicked_instance = Some(id);
        }
    }
    if process_instances.len() > MAX_GRAPH_NODES {
        ui.small(format!(
            "Graph limited to {MAX_GRAPH_NODES} loaded nodes. Relation edges are shown only when both endpoints are in that set."
        ));
    }
    clicked_instance
}

fn render_process_activity_timeline(
    ui: &mut egui::Ui,
    process_instances: &[ProcessInstance],
) -> Option<String> {
    const MAX_TIMELINE_PROCESSES: usize = 24;
    const LABEL_WIDTH: f32 = 86.0;
    const ROW_HEIGHT: f32 = 24.0;

    let instances = process_instances
        .iter()
        .take(MAX_TIMELINE_PROCESSES)
        .collect::<Vec<_>>();
    if instances.is_empty() {
        ui.label("No process events are loaded for the selected time window.");
        return None;
    }
    let earliest = instances
        .iter()
        .map(|instance| instance.start_timestamp)
        .min()
        .unwrap_or(SystemTime::now());
    let latest = instances
        .iter()
        .flat_map(|instance| [Some(instance.start_timestamp), instance.end_timestamp])
        .flatten()
        .max()
        .unwrap_or(earliest);
    let earliest = process_instances
        .iter()
        .map(|instance| instance.start_timestamp)
        .min()
        .unwrap_or(earliest);
    let latest = process_instances
        .iter()
        .flat_map(|instance| [Some(instance.start_timestamp), instance.end_timestamp])
        .flatten()
        .max()
        .unwrap_or(latest);
    let span = latest
        .duration_since(earliest)
        .unwrap_or_default()
        .as_secs_f64()
        .max(1.0);
    let width = ui.available_width().max(220.0);
    const DENSITY_BIN_COUNT: usize = 24;
    const HEADER_HEIGHT: f32 = 44.0;
    let height = instances.len() as f32 * ROW_HEIGHT + HEADER_HEIGHT;
    let (bounds, _) = ui.allocate_exact_size(egui::vec2(width, height), egui::Sense::hover());
    let painter = ui.painter_at(bounds);
    let plot_left = bounds.left() + LABEL_WIDTH;
    let plot_width = (bounds.width() - LABEL_WIDTH - 12.0).max(1.0);
    let x_for = |timestamp: SystemTime| {
        let offset = timestamp
            .duration_since(earliest)
            .unwrap_or_default()
            .as_secs_f64();
        plot_left + (offset / span).clamp(0.0, 1.0) as f32 * plot_width
    };
    painter.line_segment(
        [
            egui::pos2(plot_left, bounds.top() + 20.0),
            egui::pos2(plot_left + plot_width, bounds.top() + 20.0),
        ],
        egui::Stroke::new(1.0, egui::Color32::from_gray(105)),
    );
    painter.text(
        egui::pos2(plot_left, bounds.top() + 8.0),
        egui::Align2::LEFT_CENTER,
        format_time(earliest),
        egui::FontId::proportional(10.0),
        egui::Color32::GRAY,
    );
    painter.text(
        egui::pos2(plot_left + plot_width, bounds.top() + 8.0),
        egui::Align2::RIGHT_CENTER,
        format_time(latest),
        egui::FontId::proportional(10.0),
        egui::Color32::GRAY,
    );

    let starts = process_instances
        .iter()
        .map(|instance| instance.start_timestamp)
        .collect::<Vec<_>>();
    let exits = process_instances
        .iter()
        .filter_map(|instance| instance.end_timestamp)
        .collect::<Vec<_>>();
    let density = event_density_counts(&starts, &exits, earliest, latest, DENSITY_BIN_COUNT);
    let max_density = density
        .iter()
        .map(|(starts, exits)| starts + exits)
        .max()
        .unwrap_or(0)
        .max(1) as f32;
    let density_top = bounds.top() + 25.0;
    let density_height = 12.0;
    let bin_width = plot_width / DENSITY_BIN_COUNT as f32;
    for (index, (start_count, exit_count)) in density.iter().enumerate() {
        let x = plot_left + index as f32 * bin_width;
        let start_height = (*start_count as f32 / max_density) * density_height;
        let exit_height = (*exit_count as f32 / max_density) * density_height;
        if *start_count > 0 {
            painter.rect_filled(
                egui::Rect::from_min_size(
                    egui::pos2(x, density_top + density_height - start_height),
                    egui::vec2((bin_width - 1.0).max(1.0), start_height.max(1.0)),
                ),
                1.0,
                egui::Color32::from_rgb(95, 194, 140),
            );
        }
        if *exit_count > 0 {
            painter.rect_filled(
                egui::Rect::from_min_size(
                    egui::pos2(x, density_top + density_height - start_height - exit_height),
                    egui::vec2((bin_width - 1.0).max(1.0), exit_height.max(1.0)),
                ),
                1.0,
                egui::Color32::from_rgb(226, 164, 92),
            );
        }
    }
    painter.text(
        egui::pos2(bounds.left() + 2.0, density_top + density_height / 2.0),
        egui::Align2::LEFT_CENTER,
        "START / EXIT DENSITY",
        egui::FontId::proportional(8.5),
        egui::Color32::GRAY,
    );

    let mut selected_instance = None;
    for (index, instance) in instances.iter().enumerate() {
        let row_top = bounds.top() + HEADER_HEIGHT + index as f32 * ROW_HEIGHT;
        let row_rect = egui::Rect::from_min_size(
            egui::pos2(bounds.left(), row_top),
            egui::vec2(width, ROW_HEIGHT),
        );
        painter.text(
            egui::pos2(bounds.left() + 2.0, row_rect.center().y),
            egui::Align2::LEFT_CENTER,
            format!("PID {}", instance.process_id),
            egui::FontId::monospace(11.0),
            egui::Color32::from_gray(190),
        );
        let start_x = x_for(instance.start_timestamp);
        let start_point = egui::pos2(start_x, row_rect.center().y);
        if let Some(end_timestamp) = instance.end_timestamp {
            let end_x = x_for(end_timestamp);
            painter.line_segment(
                [start_point, egui::pos2(end_x, row_rect.center().y)],
                egui::Stroke::new(2.0, egui::Color32::from_rgb(74, 174, 195)),
            );
            painter.circle_filled(
                egui::pos2(end_x, row_rect.center().y),
                3.5,
                egui::Color32::from_rgb(226, 164, 92),
            );
        }
        painter.circle_filled(start_point, 4.0, egui::Color32::from_rgb(95, 194, 140));
        let response = ui.interact(
            row_rect,
            ui.scope_id()
                .with(("process_timeline", instance.id.to_string())),
            egui::Sense::click(),
        );
        if response.clicked() {
            selected_instance = Some(instance.id.to_string());
        }
    }
    if process_instances.len() > MAX_TIMELINE_PROCESSES {
        ui.small(format!(
            "Density includes {} loaded instances. Rows are limited to {MAX_TIMELINE_PROCESSES} processes from the current page.",
            process_instances.len()
        ));
    }
    selected_instance
}

fn event_density_counts(
    starts: &[SystemTime],
    exits: &[SystemTime],
    earliest: SystemTime,
    latest: SystemTime,
    bin_count: usize,
) -> Vec<(usize, usize)> {
    if bin_count == 0 {
        return Vec::new();
    }
    let span = latest
        .duration_since(earliest)
        .unwrap_or_default()
        .as_secs_f64()
        .max(1.0);
    let bin_for = |timestamp: SystemTime| {
        let offset = timestamp
            .duration_since(earliest)
            .unwrap_or_default()
            .as_secs_f64();
        (((offset / span).clamp(0.0, 1.0) * bin_count as f64) as usize)
            .min(bin_count.saturating_sub(1))
    };
    let mut bins = vec![(0, 0); bin_count];
    for timestamp in starts {
        bins[bin_for(*timestamp)].0 += 1;
    }
    for timestamp in exits {
        bins[bin_for(*timestamp)].1 += 1;
    }
    bins
}

fn storage_paths() -> (PathBuf, PathBuf) {
    let root = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")))
        .join("TraceLens");
    (root.join("trace-history.sqlite3"), root.join("etl"))
}

#[cfg(windows)]
fn create_metric_source() -> Result<Box<dyn MetricSource>, String> {
    Ok(Box::new(WindowsMetricSource::new()))
}

/// Non-Windows desktop builds retain an explicit capability view without
/// manufacturing numeric hardware values or substituting zeros.
#[cfg(not(windows))]
fn create_metric_source() -> Result<Box<dyn MetricSource>, String> {
    Ok(Box::new(UnsupportedMetricSource))
}

#[cfg(not(windows))]
struct UnsupportedMetricSource;

#[cfg(not(windows))]
impl MetricSource for UnsupportedMetricSource {
    fn sample(&mut self, group: MetricGroup, timestamp: SystemTime) -> Vec<MetricSample> {
        MetricType::ALL
            .into_iter()
            .filter(|metric_type| match group {
                MetricGroup::Cpu => matches!(
                    metric_type,
                    MetricType::SystemCpuUtilizationPercent
                        | MetricType::CpuCoreUtilizationPercent
                        | MetricType::ProcessCpuUtilizationPercent
                        | MetricType::ProcessCpuTimeNanoseconds
                        | MetricType::CpuFrequencyMegahertz
                        | MetricType::ContextSwitchesPerSecond
                ),
                MetricGroup::Memory => matches!(
                    metric_type,
                    MetricType::PhysicalMemoryTotalBytes
                        | MetricType::PhysicalMemoryUsedBytes
                        | MetricType::PhysicalMemoryAvailableBytes
                        | MetricType::CommitMemoryUsedBytes
                        | MetricType::CommitMemoryLimitBytes
                        | MetricType::ProcessWorkingSetBytes
                        | MetricType::ProcessPrivateBytes
                        | MetricType::ProcessMemoryDeltaBytes
                ),
                MetricGroup::Disk => matches!(
                    metric_type,
                    MetricType::DiskReadBytesPerSecond
                        | MetricType::DiskWriteBytesPerSecond
                        | MetricType::DiskReadOperationsPerSecond
                        | MetricType::DiskWriteOperationsPerSecond
                        | MetricType::DiskAverageReadResponseMilliseconds
                        | MetricType::DiskAverageWriteResponseMilliseconds
                        | MetricType::DiskQueueLength
                        | MetricType::DiskActivePercent
                        | MetricType::ProcessIoReadBytesPerSecond
                        | MetricType::ProcessIoWriteBytesPerSecond
                ),
                MetricGroup::Network => matches!(
                    metric_type,
                    MetricType::NetworkDownloadBytesPerSecond
                        | MetricType::NetworkUploadBytesPerSecond
                        | MetricType::NetworkTotalDownloadBytesPerSecond
                        | MetricType::NetworkTotalUploadBytesPerSecond
                        | MetricType::TcpConnectionCount
                        | MetricType::ProcessTcpConnectionCount
                ),
                MetricGroup::Gpu => matches!(
                    metric_type,
                    MetricType::GpuEngineUtilizationPercent
                        | MetricType::GpuDedicatedMemoryBytes
                        | MetricType::GpuSharedMemoryBytes
                        | MetricType::TemperatureCelsius
                        | MetricType::PowerWatts
                ),
            })
            .map(|metric_type| {
                MetricSample::unavailable(
                    timestamp,
                    metric_type,
                    CollectionStatus::Unsupported,
                    "Windows-only system metric APIs",
                    None,
                    None,
                    Some("real system metric sampling is only available on Windows".to_owned()),
                )
            })
            .collect()
    }
}

struct ProcessTcpConnectionCountRow<'a> {
    process_id: u32,
    creation_time_100ns: u64,
    sample: &'a StoredMetricSample,
}

fn latest_process_tcp_connection_counts(
    samples: &[StoredMetricSample],
) -> Vec<ProcessTcpConnectionCountRow<'_>> {
    let mut latest = BTreeMap::new();
    for stored in samples
        .iter()
        .filter(|stored| stored.sample.metric_type == MetricType::ProcessTcpConnectionCount)
    {
        let Some(identity) = stored.sample.process_instance_id else {
            continue;
        };
        let key = (identity.process_id, identity.creation_time_100ns);
        if latest
            .get(&key)
            .is_none_or(|current: &&StoredMetricSample| {
                stored.sample.timestamp >= current.sample.timestamp
            })
        {
            latest.insert(key, stored);
        }
    }
    let mut rows = latest
        .into_iter()
        .map(
            |((process_id, creation_time_100ns), sample)| ProcessTcpConnectionCountRow {
                process_id,
                creation_time_100ns,
                sample,
            },
        )
        .collect::<Vec<_>>();
    rows.sort_by(|left, right| {
        let left_value = left.sample.sample.metric_value.unwrap_or(f64::NEG_INFINITY);
        let right_value = right
            .sample
            .sample
            .metric_value
            .unwrap_or(f64::NEG_INFINITY);
        right_value
            .total_cmp(&left_value)
            .then_with(|| left.process_id.cmp(&right.process_id))
            .then_with(|| left.creation_time_100ns.cmp(&right.creation_time_100ns))
    });
    rows
}

fn is_network_metric(metric_type: MetricType) -> bool {
    matches!(
        metric_type,
        MetricType::NetworkDownloadBytesPerSecond
            | MetricType::NetworkUploadBytesPerSecond
            | MetricType::NetworkTotalDownloadBytesPerSecond
            | MetricType::NetworkTotalUploadBytesPerSecond
            | MetricType::TcpConnectionCount
            | MetricType::ProcessTcpConnectionCount
    )
}

fn render_network_metric_observation(
    ui: &mut egui::Ui,
    label: &str,
    sample: Option<&StoredMetricSample>,
) {
    if let Some(stored) = sample {
        let sample = &stored.sample;
        ui.label(format!(
            "{label} · {} · {} · {}",
            format_metric_value(sample.metric_value, &sample.unit),
            status_text(sample.collection_status),
            sample.source
        ));
        if let Some(error) = &sample.error_message {
            ui.small(error);
        }
    } else {
        ui.label(format!("{label} · no sample"));
    }
}

fn metric_card(ui: &mut egui::Ui, label: &str, value: &str) {
    egui::Frame::group(ui.style())
        .inner_margin(egui::Margin::same(12))
        .show(ui, |ui| {
            ui.set_min_width(145.0);
            ui.label(egui::RichText::new(label).small().strong());
            ui.label(egui::RichText::new(value).size(22.0).strong());
        });
}

fn render_metric_chart(
    ui: &mut egui::Ui,
    title: &str,
    samples: &[StoredMetricSample],
    metric_types: &[MetricType],
    unit: &str,
) {
    ui.group(|ui| {
        ui.label(egui::RichText::new(title).strong());
        let mut series_map = std::collections::BTreeMap::<
            (MetricType, Option<String>),
            Vec<(SystemTime, f64)>,
        >::new();
        for stored in samples {
            if metric_types.contains(&stored.sample.metric_type)
                && let Some(value) = stored.sample.metric_value
            {
                series_map
                    .entry((stored.sample.metric_type, stored.sample.scope.clone()))
                    .or_default()
                    .push((stored.sample.timestamp, value));
            }
        }
        let series = series_map.into_iter().collect::<Vec<_>>();
        let point_count = series.iter().map(|(_, points)| points.len()).sum::<usize>();
        if point_count == 0 {
            ui.label("No available samples in this time window.");
            ui.allocate_space(egui::vec2(ui.available_width(), 94.0));
            return;
        }
        let earliest = series
            .iter()
            .flat_map(|(_, points)| points.iter().map(|(timestamp, _)| *timestamp))
            .min()
            .unwrap_or(SystemTime::now());
        let latest = series
            .iter()
            .flat_map(|(_, points)| points.iter().map(|(timestamp, _)| *timestamp))
            .max()
            .unwrap_or(earliest);
        let span = latest
            .duration_since(earliest)
            .unwrap_or_default()
            .as_secs_f64()
            .max(1.0);
        let max_value = series
            .iter()
            .flat_map(|(_, points)| points.iter().map(|(_, value)| *value))
            .fold(0.0_f64, f64::max)
            .max(1.0);
        let width = ui.available_width().max(100.0);
        let (rect, _) = ui.allocate_exact_size(egui::vec2(width, 94.0), egui::Sense::hover());
        let painter = ui.painter_at(rect);
        let baseline = rect.bottom() - 14.0;
        painter.line_segment(
            [
                egui::pos2(rect.left(), baseline),
                egui::pos2(rect.right(), baseline),
            ],
            egui::Stroke::new(1.0, ui.visuals().widgets.noninteractive.bg_stroke.color),
        );
        for (series_index, ((metric_type, scope), points)) in series.iter().enumerate() {
            let color = match series_index {
                0 => egui::Color32::from_rgb(73, 163, 235),
                1 => egui::Color32::from_rgb(240, 166, 75),
                _ => egui::Color32::from_rgb(108, 202, 151),
            };
            let mapped = points
                .iter()
                .map(|(timestamp, value)| {
                    let x = rect.left()
                        + (timestamp
                            .duration_since(earliest)
                            .unwrap_or_default()
                            .as_secs_f64()
                            / span) as f32
                            * rect.width();
                    let y = baseline - (*value / max_value) as f32 * (rect.height() - 30.0);
                    egui::pos2(x, y)
                })
                .collect::<Vec<_>>();
            if mapped.len() == 1 {
                painter.circle_filled(mapped[0], 2.4, color);
            } else {
                painter.add(egui::Shape::line(mapped, egui::Stroke::new(1.8, color)));
            }
            ui.horizontal(|ui| {
                ui.colored_label(color, "●");
                let scope_text = scope
                    .as_deref()
                    .map_or_else(String::new, |scope| format!(" · {scope}"));
                ui.small(format!("{}{scope_text}", metric_type_label(*metric_type)));
            });
        }
        ui.horizontal(|ui| {
            ui.small(format_time(earliest));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.small(format_time(latest));
            });
        });
        ui.small(format!("Unit · {unit}"));
    });
}

#[derive(Debug)]
struct ProcessMemoryRow {
    process: tracelens_metrics::ProcessInstanceId,
    timestamp: SystemTime,
    working_set_bytes: Option<f64>,
    private_bytes: Option<f64>,
}

fn process_memory_ranking(samples: &[StoredMetricSample]) -> Vec<ProcessMemoryRow> {
    let mut by_process =
        std::collections::BTreeMap::<tracelens_metrics::ProcessInstanceId, ProcessMemoryRow>::new();
    for stored in samples {
        let sample = &stored.sample;
        let Some(process) = sample.process_instance_id else {
            continue;
        };
        if !matches!(
            sample.metric_type,
            MetricType::ProcessWorkingSetBytes | MetricType::ProcessPrivateBytes
        ) {
            continue;
        }
        let row = by_process.entry(process).or_insert(ProcessMemoryRow {
            process,
            timestamp: sample.timestamp,
            working_set_bytes: None,
            private_bytes: None,
        });
        if sample.timestamp >= row.timestamp {
            row.timestamp = sample.timestamp;
            match sample.metric_type {
                MetricType::ProcessWorkingSetBytes => row.working_set_bytes = sample.metric_value,
                MetricType::ProcessPrivateBytes => row.private_bytes = sample.metric_value,
                _ => {}
            }
        }
    }
    let mut rows = by_process.into_values().collect::<Vec<_>>();
    rows.sort_by(|left, right| {
        right
            .working_set_bytes
            .unwrap_or(-1.0)
            .total_cmp(&left.working_set_bytes.unwrap_or(-1.0))
            .then_with(|| left.process.process_id.cmp(&right.process.process_id))
    });
    rows
}

fn render_performance_summaries(ui: &mut egui::Ui, result: &PerformanceLabResult) {
    ui.group(|ui| {
        ui.label(egui::RichText::new("BACKGROUND ANALYSIS SUMMARY").strong());
        ui.label(format!(
            "{} loaded samples · {} with numeric values · {} unavailable/first/reset/failed samples",
            result.input_sample_count,
            result.available_sample_count,
            result.unavailable_sample_count
        ));

        ui.collapsing("CPU distributions and process hotspots", |ui| {
            if result.cpu_summaries.is_empty() {
                ui.label("No valid CPU samples were available in this bounded input window.");
                return;
            }
            let mut process_hotspots = result
                .cpu_summaries
                .iter()
                .filter(|summary| matches!(summary.scope, CpuScope::Process { .. }))
                .collect::<Vec<_>>();
            process_hotspots.sort_by(|left, right| {
                right
                    .distribution
                    .mean
                    .total_cmp(&left.distribution.mean)
            });
            if !process_hotspots.is_empty() {
                ui.label("Highest mean sampled process CPU values");
                egui::ScrollArea::vertical()
                    .id_salt("performance_cpu_hotspot_rows")
                    .max_height(170.0)
                    .show_rows(ui, 26.0, process_hotspots.len(), |ui, rows| {
                        for index in rows {
                            let summary = process_hotspots[index];
                            ui.horizontal(|ui| {
                                ui.monospace(format!("{:?}", summary.scope));
                                ui.label(format!(
                                    "mean {:.1}% · p50 {:.1}% · p95 {:.1}% · p99 {:.1}% · n {}",
                                    summary.distribution.mean,
                                    summary.distribution.p50,
                                    summary.distribution.p95,
                                    summary.distribution.p99,
                                    summary.distribution.sample_count
                                ));
                            });
                            ui.small(format!(
                                "{} · {} source metric IDs · {}..{}",
                                summary.sources.join(", "),
                                summary.source_ids.len(),
                                format_time(summary.interval.start),
                                format_time(summary.interval.end)
                            ));
                        }
                    });
            }
            ui.small(format!(
                "{} system/core/process CPU scopes summarized. Percentiles describe sampled utilization observations, not scheduled CPU time or thread wait time.",
                result.cpu_summaries.len()
            ));
        });

        ui.collapsing("Process CPU time consumed", |ui| {
            if result.process_cpu_time_summaries.is_empty() {
                ui.label("At least two valid cumulative samples for one process instance are required to calculate consumed CPU time.");
                return;
            }
            egui::ScrollArea::vertical()
                .id_salt("performance_process_cpu_time_rows")
                .max_height(175.0)
                .show_rows(
                    ui,
                    27.0,
                    result.process_cpu_time_summaries.len(),
                    |ui, rows| {
                        for index in rows {
                            let summary = &result.process_cpu_time_summaries[index];
                            ui.horizontal_wrapped(|ui| {
                                ui.monospace(&summary.process_instance_id);
                                ui.label(format!(
                                    "consumed {} · n {} · {}..{}",
                                    format_metric_value(
                                        Some(
                                            summary.cpu_time_delta_nanoseconds as f64
                                                / 1_000_000_000.0,
                                        ),
                                        "s",
                                    ),
                                    summary.sample_count,
                                    format_time(summary.interval.start),
                                    format_time(summary.interval.end),
                                ));
                            });
                            ui.small(format!(
                                "{} · {} metric IDs · {} unavailable observations",
                                summary.sources.join(", "),
                                summary.source_ids.len(),
                                summary.unavailable_sample_count,
                            ));
                        }
                    },
                );
            ui.small("Consumed CPU time is the first-to-last delta of the cumulative GetProcessTimes user-plus-kernel counter for each process instance.");
        });

        ui.collapsing("Process I/O ranking", |ui| {
            if result.process_io_summaries.is_empty() {
                ui.label("No process-attributed I/O rate samples were available in this query window.");
            } else {
                egui::ScrollArea::vertical()
                    .id_salt("performance_process_io_rows")
                    .max_height(175.0)
                    .show_rows(ui, 27.0, result.process_io_summaries.len(), |ui, rows| {
                        for index in rows {
                            let row = &result.process_io_summaries[index];
                            let read_mean = row
                                .read_bytes_per_second
                                .as_ref()
                                .map(|summary| summary.mean);
                            let write_mean = row
                                .write_bytes_per_second
                                .as_ref()
                                .map(|summary| summary.mean);
                            ui.horizontal(|ui| {
                                ui.monospace(format!("PID {}", row.process_id));
                                ui.small(format!(
                                    "instance {}",
                                    row.process_creation_time_100ns
                                ));
                                ui.label(format!(
                                    "Read mean {} · write mean {} · {} source IDs",
                                    format_metric_value(read_mean, "bytes/s"),
                                    format_metric_value(write_mean, "bytes/s"),
                                    row.source_ids.len()
                                ));
                            });
                            ui.small(format!(
                                "{}..{}",
                                format_time(row.interval.start),
                                format_time(row.interval.end)
                            ));
                        }
                    });
                ui.small("Process I/O counters are process-level I/O accounting. They do not prove which physical disk handled each operation.");
            }
        });

        ui.collapsing("Process memory trend and peak", |ui| {
            ui.small("Growth rate is a measured trend. No configurable threshold or validated baseline is available to classify an abnormal growth incident.");
            if result.memory_trends.is_empty() {
                ui.label("No process instance has at least one valid working-set or private-memory sample in this window.");
            } else {
                egui::ScrollArea::vertical()
                    .id_salt("performance_memory_trend_rows")
                    .max_height(190.0)
                    .show_rows(ui, 30.0, result.memory_trends.len(), |ui, rows| {
                        for index in rows {
                            let trend = &result.memory_trends[index];
                            let kind = match trend.kind {
                                MemoryKind::WorkingSet => "working set",
                                MemoryKind::PrivateBytes => "private bytes",
                                MemoryKind::CommitBytes => "commit bytes",
                            };
                            let growth = trend.growth_bytes_per_second.map_or_else(
                                || "— (needs two time-separated valid samples)".to_owned(),
                                |value| format!("{value:+.1} bytes/s"),
                            );
                            ui.horizontal_wrapped(|ui| {
                                ui.monospace(&trend.process_instance_id);
                                ui.label(format!(
                                    "{kind} · start {} · end {} · peak {} · growth {growth} · n {}",
                                    format_metric_value(Some(trend.initial_bytes as f64), "bytes"),
                                    format_metric_value(Some(trend.final_bytes as f64), "bytes"),
                                    format_metric_value(Some(trend.peak_bytes as f64), "bytes"),
                                    trend.sample_count
                                ));
                            });
                            if trend.unavailable_sample_count > 0 {
                                ui.small(format!(
                                    "{} unavailable observations · metric IDs {}",
                                    trend.unavailable_sample_count,
                                    trend.source_ids.len()
                                ));
                            }
                        }
                    });
            }
        });

        ui.collapsing("Disk observed-rate distributions", |ui| {
            if result.disk_observed_rates.is_empty() {
                ui.label("No supported disk rate observations were available.");
                return;
            }
            for summary in &result.disk_observed_rates {
                ui.label(format!(
                    "{} · {} · {} observations · {} unavailable",
                    summary.source,
                    summary.device_id,
                    summary.observation_count,
                    summary.unavailable_observation_count
                ));
                ui.horizontal_wrapped(|ui| {
                    if let Some(distribution) = &summary.read_bytes_per_second {
                        ui.label(format!(
                            "Read mean {} · p95 {}",
                            format_metric_value(Some(distribution.mean), "bytes/s"),
                            format_metric_value(Some(distribution.p95), "bytes/s")
                        ));
                    }
                    if let Some(distribution) = &summary.write_bytes_per_second {
                        ui.label(format!(
                            "Write mean {} · p95 {}",
                            format_metric_value(Some(distribution.mean), "bytes/s"),
                            format_metric_value(Some(distribution.p95), "bytes/s")
                        ));
                    }
                    if let Some(distribution) = &summary.read_iops {
                        ui.label(format!("Read IOPS mean {:.2}", distribution.mean));
                    }
                    if let Some(distribution) = &summary.write_iops {
                        ui.label(format!("Write IOPS mean {:.2}", distribution.mean));
                    }
                });
                if let Some(response) = &summary.average_read_response {
                    ui.small(format!(
                        "Read interval-average response · n {} · min {:.3} ms · mean {:.3} ms · max {:.3} ms",
                        response.observation_count,
                        response.minimum_interval_average_milliseconds,
                        response.mean_interval_average_milliseconds,
                        response.maximum_interval_average_milliseconds
                    ));
                }
                if let Some(response) = &summary.average_write_response {
                    ui.small(format!(
                        "Write interval-average response · n {} · min {:.3} ms · mean {:.3} ms · max {:.3} ms",
                        response.observation_count,
                        response.minimum_interval_average_milliseconds,
                        response.mean_interval_average_milliseconds,
                        response.maximum_interval_average_milliseconds
                    ));
                }
                ui.small(format!(
                    "{}..{} · {} raw metric IDs. {}",
                    format_time(summary.interval.start),
                    format_time(summary.interval.end),
                    summary.source_sample_ids.len(),
                    summary.latency_percentile_note
                ));
            }
        });
    });
}

fn analyze_performance_samples(
    samples: &[StoredMetricSample],
    cancellation: &performance::CancellationToken,
) -> Result<PerformanceLabResult, PerformanceError> {
    let mut result = PerformanceLabResult {
        input_sample_count: samples.len(),
        ..PerformanceLabResult::default()
    };
    let mut cpu_samples = Vec::new();
    let mut process_cpu_time_samples =
        BTreeMap::<tracelens_metrics::ProcessInstanceId, Vec<ProcessCpuTimeSample>>::new();
    let mut memory_samples =
        BTreeMap::<(tracelens_metrics::ProcessInstanceId, MemoryKind), Vec<MemorySample>>::new();
    let mut disk_values = BTreeMap::<(String, Option<String>), Vec<DiskObservedRateSample>>::new();
    let mut process_io = BTreeMap::<
        tracelens_metrics::ProcessInstanceId,
        Vec<(MetricType, SystemTime, f64, String)>,
    >::new();

    for (index, stored) in samples.iter().enumerate() {
        if index.is_multiple_of(32) && cancellation.is_cancelled() {
            return Err(PerformanceError::Cancelled);
        }
        let sample = &stored.sample;
        let value = sample.metric_value.filter(|value| value.is_finite());
        if value.is_some()
            && matches!(
                sample.collection_status,
                CollectionStatus::Available | CollectionStatus::Partial
            )
        {
            result.available_sample_count += 1;
        } else {
            result.unavailable_sample_count += 1;
        }

        let cpu_scope = match sample.metric_type {
            MetricType::SystemCpuUtilizationPercent => Some(CpuScope::System),
            MetricType::CpuCoreUtilizationPercent => sample
                .scope
                .as_deref()
                .and_then(|scope| scope.rsplit(':').next())
                .and_then(|instance| {
                    instance
                        .split(|character: char| !character.is_ascii_digit())
                        .find(|part| !part.is_empty())
                        .and_then(|part| part.parse::<u32>().ok())
                })
                .map(|core_id| CpuScope::Core { core_id }),
            MetricType::ProcessCpuUtilizationPercent => {
                sample
                    .process_instance_id
                    .map(|identity| CpuScope::Process {
                        process_instance_id: process_instance_label(identity),
                    })
            }
            _ => None,
        };
        if let (Some(scope), Some(utilization_percent)) = (cpu_scope, value)
            && (0.0..=100.0).contains(&utilization_percent)
        {
            cpu_samples.push(CpuUsageSample {
                sample_id: stored.metric_id.to_string(),
                timestamp: sample.timestamp,
                scope,
                utilization_percent,
                source: sample.source.clone(),
                source_ids: vec![format!("metric:{}", stored.metric_id)],
            });
        }

        if let Some(process_instance_id) = sample.process_instance_id {
            if sample.metric_type == MetricType::ProcessCpuTimeNanoseconds {
                let cumulative_nanoseconds = value
                    .filter(|nanoseconds| *nanoseconds >= 0.0 && *nanoseconds <= u64::MAX as f64)
                    .map(|nanoseconds| nanoseconds.round() as u64);
                process_cpu_time_samples
                    .entry(process_instance_id)
                    .or_default()
                    .push(ProcessCpuTimeSample {
                        sample_id: format!("metric:{}", stored.metric_id),
                        timestamp: sample.timestamp,
                        process_instance_id: process_instance_label(process_instance_id),
                        cumulative_nanoseconds,
                        source: sample.source.clone(),
                    });
            }
            let memory_kind = match sample.metric_type {
                MetricType::ProcessWorkingSetBytes => Some(MemoryKind::WorkingSet),
                MetricType::ProcessPrivateBytes => Some(MemoryKind::PrivateBytes),
                _ => None,
            };
            if let Some(kind) = memory_kind {
                let value_bytes = value
                    .filter(|bytes| *bytes >= 0.0 && *bytes <= u64::MAX as f64)
                    .map(|bytes| bytes.round() as u64);
                memory_samples
                    .entry((process_instance_id, kind))
                    .or_default()
                    .push(MemorySample {
                        sample_id: stored.metric_id.to_string(),
                        timestamp: sample.timestamp,
                        process_instance_id: process_instance_label(process_instance_id),
                        kind,
                        value_bytes,
                        source: sample.source.clone(),
                    });
            }
        }

        if matches!(
            sample.metric_type,
            MetricType::DiskReadBytesPerSecond
                | MetricType::DiskWriteBytesPerSecond
                | MetricType::DiskReadOperationsPerSecond
                | MetricType::DiskWriteOperationsPerSecond
                | MetricType::DiskAverageReadResponseMilliseconds
                | MetricType::DiskAverageWriteResponseMilliseconds
        ) {
            let value = value.filter(|value| *value >= 0.0);
            let mut observed = DiskObservedRateSample {
                sample_id: stored.metric_id.to_string(),
                timestamp: sample.timestamp,
                source: sample.source.clone(),
                device_id: sample
                    .scope
                    .clone()
                    .unwrap_or_else(|| "device scope unavailable".to_owned()),
                read_bytes_per_second: None,
                write_bytes_per_second: None,
                read_iops: None,
                write_iops: None,
                average_read_response_milliseconds: None,
                average_write_response_milliseconds: None,
            };
            match sample.metric_type {
                MetricType::DiskReadBytesPerSecond => observed.read_bytes_per_second = value,
                MetricType::DiskWriteBytesPerSecond => observed.write_bytes_per_second = value,
                MetricType::DiskReadOperationsPerSecond => observed.read_iops = value,
                MetricType::DiskWriteOperationsPerSecond => observed.write_iops = value,
                MetricType::DiskAverageReadResponseMilliseconds => {
                    observed.average_read_response_milliseconds = value;
                }
                MetricType::DiskAverageWriteResponseMilliseconds => {
                    observed.average_write_response_milliseconds = value;
                }
                _ => unreachable!("disk metric type was filtered above"),
            }
            disk_values
                .entry((observed.source.clone(), sample.scope.clone()))
                .or_default()
                .push(observed);
        }

        if let Some(process) = sample.process_instance_id
            && let Some(value) = value
            && matches!(
                sample.metric_type,
                MetricType::ProcessIoReadBytesPerSecond | MetricType::ProcessIoWriteBytesPerSecond
            )
        {
            process_io.entry(process).or_default().push((
                sample.metric_type,
                sample.timestamp,
                value,
                format!("metric:{}", stored.metric_id),
            ));
        }
    }

    if cancellation.is_cancelled() {
        return Err(PerformanceError::Cancelled);
    }
    result.cpu_summaries = performance::summarize_cpu_with_cancel(&cpu_samples, cancellation)?;
    for (_, samples) in process_cpu_time_samples {
        if cancellation.is_cancelled() {
            return Err(PerformanceError::Cancelled);
        }
        if let Some(summary) =
            performance::summarize_process_cpu_time_with_cancel(&samples, cancellation)?
        {
            result.process_cpu_time_summaries.push(summary);
        }
    }
    result
        .process_cpu_time_summaries
        .sort_by_key(|summary| std::cmp::Reverse(summary.cpu_time_delta_nanoseconds));
    for (_, samples) in memory_samples {
        if cancellation.is_cancelled() {
            return Err(PerformanceError::Cancelled);
        }
        if let Some(trend) = performance::analyze_memory_trend_with_cancel(&samples, cancellation)?
        {
            result.memory_trends.push(trend);
        }
    }
    for (_, samples) in disk_values {
        if cancellation.is_cancelled() {
            return Err(PerformanceError::Cancelled);
        }
        if let Some(summary) =
            performance::summarize_disk_observed_rates_with_cancel(&samples, cancellation)?
        {
            result.disk_observed_rates.push(summary);
        }
    }
    for (process, samples) in process_io {
        if cancellation.is_cancelled() {
            return Err(PerformanceError::Cancelled);
        }
        let read_values = samples
            .iter()
            .filter(|(metric, _, _, _)| *metric == MetricType::ProcessIoReadBytesPerSecond)
            .map(|(_, _, value, _)| *value)
            .collect::<Vec<_>>();
        let write_values = samples
            .iter()
            .filter(|(metric, _, _, _)| *metric == MetricType::ProcessIoWriteBytesPerSecond)
            .map(|(_, _, value, _)| *value)
            .collect::<Vec<_>>();
        let read_bytes_per_second =
            performance::summarize_values_with_cancel(&read_values, cancellation)?;
        let write_bytes_per_second =
            performance::summarize_values_with_cancel(&write_values, cancellation)?;
        let start = samples
            .iter()
            .map(|(_, timestamp, _, _)| *timestamp)
            .min()
            .unwrap_or(SystemTime::now());
        let end = samples
            .iter()
            .map(|(_, timestamp, _, _)| *timestamp)
            .max()
            .unwrap_or(start);
        result.process_io_summaries.push(ProcessIoSummary {
            process_id: process.process_id,
            process_creation_time_100ns: process.creation_time_100ns,
            interval: TimeInterval { start, end },
            read_bytes_per_second,
            write_bytes_per_second,
            source_ids: samples
                .into_iter()
                .map(|(_, _, _, source_id)| source_id)
                .collect(),
        });
    }
    result.process_io_summaries.sort_by(|left, right| {
        let total = |row: &ProcessIoSummary| {
            row.read_bytes_per_second
                .as_ref()
                .map_or(0.0, |summary| summary.mean)
                + row
                    .write_bytes_per_second
                    .as_ref()
                    .map_or(0.0, |summary| summary.mean)
        };
        total(right).total_cmp(&total(left))
    });
    Ok(result)
}

fn process_instance_label(identity: tracelens_metrics::ProcessInstanceId) -> String {
    format!(
        "pid:{}@creation:{}",
        identity.process_id, identity.creation_time_100ns
    )
}

fn latest_scoped_values(
    samples: &[StoredMetricSample],
    metric_type: MetricType,
) -> Vec<(String, Option<f64>, &'static str)> {
    let mut latest =
        std::collections::BTreeMap::<String, (SystemTime, Option<f64>, &'static str)>::new();
    for stored in samples
        .iter()
        .filter(|stored| stored.sample.metric_type == metric_type)
    {
        let scope = stored
            .sample
            .scope
            .clone()
            .unwrap_or_else(|| "System total".to_owned());
        let value = (
            stored.sample.timestamp,
            stored.sample.metric_value,
            status_text(stored.sample.collection_status),
        );
        if latest
            .get(&scope)
            .is_none_or(|(timestamp, _, _)| value.0 >= *timestamp)
        {
            latest.insert(scope, value);
        }
    }
    latest
        .into_iter()
        .map(|(scope, (_, value, status))| (scope, value, status))
        .collect()
}

fn render_disk_activity(ui: &mut egui::Ui, samples: &[StoredMetricSample]) {
    ui.group(|ui| {
        ui.label(egui::RichText::new("DISK ACTIVITY TIMELINE").strong());
        ui.small("Per-device PDH active-time samples. Physical and logical counter scopes remain separate.");
        let mut scopes = std::collections::BTreeMap::<String, Vec<(SystemTime, f64)>>::new();
        for stored in samples.iter().filter(|stored| {
            stored.sample.metric_type == MetricType::DiskActivePercent
        }) {
            if let Some(value) = stored.sample.metric_value {
                let scope = stored
                    .sample
                    .scope
                    .clone()
                    .unwrap_or_else(|| "System disk aggregate".to_owned());
                scopes
                    .entry(scope)
                    .or_default()
                    .push((stored.sample.timestamp, value));
            }
        }
        if scopes.is_empty() {
            ui.label("No available disk activity samples.");
            return;
        }
        egui::ScrollArea::vertical()
            .id_salt("disk_activity_timeline")
            .max_height(200.0)
            .show_rows(ui, 32.0, scopes.len(), |ui, rows| {
                for (index, (scope, points)) in scopes.iter().enumerate() {
                    if !rows.contains(&index) {
                        continue;
                    }
                    let latest = points.last().map(|(_, value)| *value);
                    ui.horizontal(|ui| {
                        ui.label(scope);
                        ui.add(
                            egui::ProgressBar::new(
                                latest.unwrap_or_default().clamp(0.0, 100.0) as f32 / 100.0,
                            )
                            .desired_width(150.0),
                        );
                        ui.label(latest.map_or_else(|| "—".to_owned(), |value| format!("{value:.1}%")));
                        let width = 140.0;
                        let (rect, _) = ui.allocate_exact_size(
                            egui::vec2(width, 20.0),
                            egui::Sense::hover(),
                        );
                        let earliest = points.first().map_or(SystemTime::now(), |(time, _)| *time);
                        let newest = points.last().map_or(earliest, |(time, _)| *time);
                        let span = newest
                            .duration_since(earliest)
                            .unwrap_or_default()
                            .as_secs_f64()
                            .max(1.0);
                        let line = points
                            .iter()
                            .map(|(time, value)| {
                                let x = rect.left()
                                    + (time
                                        .duration_since(earliest)
                                        .unwrap_or_default()
                                        .as_secs_f64()
                                        / span) as f32
                                        * rect.width();
                                let y = rect.bottom() - value.clamp(0.0, 100.0) as f32 / 100.0 * rect.height();
                                egui::pos2(x, y)
                            })
                            .collect::<Vec<_>>();
                        if line.len() == 1 {
                            ui.painter().circle_filled(line[0], 2.0, egui::Color32::from_rgb(235, 158, 70));
                        } else if line.len() > 1 {
                            ui.painter().add(egui::Shape::line(
                                line,
                                egui::Stroke::new(1.5, egui::Color32::from_rgb(235, 158, 70)),
                            ));
                        }
                    });
                }
            });
    });
}

fn format_metric_value(value: Option<f64>, unit: &str) -> String {
    let Some(value) = value.filter(|value| value.is_finite()) else {
        return "—".to_owned();
    };
    if unit == "bytes" || unit == "bytes/s" {
        let suffix = if unit == "bytes/s" { "/s" } else { "" };
        let mut scaled = value;
        let mut scale = 0;
        let units = ["B", "KiB", "MiB", "GiB", "TiB"];
        while scaled >= 1024.0 && scale < units.len() - 1 {
            scaled /= 1024.0;
            scale += 1;
        }
        format!("{scaled:.1} {}{suffix}", units[scale])
    } else if unit == "%" {
        format!("{value:.1}%")
    } else if unit == "MHz" {
        format!("{value:.0} MHz")
    } else if unit == "ms" {
        format!("{value:.2} ms")
    } else {
        format!("{value:.1} {unit}")
    }
}

fn metric_type_label(metric_type: MetricType) -> &'static str {
    match metric_type {
        MetricType::SystemCpuUtilizationPercent => "System CPU utilization",
        MetricType::CpuCoreUtilizationPercent => "CPU core utilization",
        MetricType::ProcessCpuUtilizationPercent => "Process CPU utilization",
        MetricType::ProcessCpuTimeNanoseconds => "Process CPU time",
        MetricType::CpuFrequencyMegahertz => "CPU frequency",
        MetricType::ContextSwitchesPerSecond => "Context switches",
        MetricType::PhysicalMemoryTotalBytes => "Physical memory total",
        MetricType::PhysicalMemoryUsedBytes => "Physical memory used",
        MetricType::PhysicalMemoryAvailableBytes => "Physical memory available",
        MetricType::CommitMemoryUsedBytes => "Committed memory used",
        MetricType::CommitMemoryLimitBytes => "Commit limit",
        MetricType::ProcessWorkingSetBytes => "Process working set",
        MetricType::ProcessPrivateBytes => "Process private memory",
        MetricType::ProcessMemoryDeltaBytes => "Process memory change",
        MetricType::DiskReadBytesPerSecond => "Disk read throughput",
        MetricType::DiskWriteBytesPerSecond => "Disk write throughput",
        MetricType::DiskReadOperationsPerSecond => "Disk read IOPS",
        MetricType::DiskWriteOperationsPerSecond => "Disk write IOPS",
        MetricType::DiskAverageReadResponseMilliseconds => "Disk read response",
        MetricType::DiskAverageWriteResponseMilliseconds => "Disk write response",
        MetricType::DiskQueueLength => "Disk queue length",
        MetricType::DiskActivePercent => "Disk active time",
        MetricType::ProcessIoReadBytesPerSecond => "Process read throughput",
        MetricType::ProcessIoWriteBytesPerSecond => "Process write throughput",
        MetricType::NetworkDownloadBytesPerSecond => "Interface download throughput",
        MetricType::NetworkUploadBytesPerSecond => "Interface upload throughput",
        MetricType::NetworkTotalDownloadBytesPerSecond => "Total download throughput",
        MetricType::NetworkTotalUploadBytesPerSecond => "Total upload throughput",
        MetricType::TcpConnectionCount => "TCP connections",
        MetricType::ProcessTcpConnectionCount => "Process TCP connections",
        MetricType::GpuEngineUtilizationPercent => "GPU engine utilization",
        MetricType::GpuDedicatedMemoryBytes => "GPU dedicated memory",
        MetricType::GpuSharedMemoryBytes => "GPU shared memory",
        MetricType::TemperatureCelsius => "Temperature",
        MetricType::PowerWatts => "Power",
    }
}

fn network_anomaly_label(kind: NetworkAnomalyKind) -> &'static str {
    match kind {
        NetworkAnomalyKind::ConnectionBurst => "Connection creation burst",
        NetworkAnomalyKind::ProcessConnectionBurst => "Process connection burst",
        NetworkAnomalyKind::RepeatedConnectFailure => "Repeated connection failures",
        NetworkAnomalyKind::TimeoutBurst => "Connection timeout burst",
        NetworkAnomalyKind::ResetBurst => "TCP reset burst",
        NetworkAnomalyKind::HighThroughput => "Observed network throughput",
    }
}

fn format_network_anomaly_value(kind: NetworkAnomalyKind, value: u64) -> String {
    if kind == NetworkAnomalyKind::HighThroughput {
        format_metric_value(Some(value as f64), "bytes/s")
    } else {
        value.to_string()
    }
}

fn network_confidence_text(confidence: NetworkConfidence) -> &'static str {
    match confidence {
        NetworkConfidence::Direct => "Direct",
        NetworkConfidence::Strong => "Strong",
        NetworkConfidence::Temporal => "Temporal",
        NetworkConfidence::Inferred => "Inferred",
    }
}

fn format_network_tuple(tuple: &tracelens_network::NetworkTuple) -> String {
    format!(
        "{} → {} · {:?}",
        format_network_endpoint(&tuple.local),
        format_network_endpoint(&tuple.remote),
        tuple.protocol,
    )
}

fn format_network_endpoint(endpoint: &tracelens_network::NetworkEndpoint) -> String {
    match endpoint.address {
        std::net::IpAddr::V4(address) => format!("{address}:{}", endpoint.port),
        std::net::IpAddr::V6(address) => format!("[{address}]:{}", endpoint.port),
    }
}

fn format_network_process_attribution(attribution: &NetworkProcessAttribution) -> String {
    match attribution {
        NetworkProcessAttribution::Resolved {
            process_instance_id,
            method,
        } => format!("process instance {process_instance_id} · {method:?} attribution"),
        NetworkProcessAttribution::Unknown { reason } => format!("owner unknown · {reason}"),
        NetworkProcessAttribution::Ambiguous {
            candidate_process_instance_ids,
            reason,
        } => format!("owner ambiguous · candidates {candidate_process_instance_ids:?} · {reason}"),
    }
}

fn network_event_kind_label(kind: NetworkEventKind) -> &'static str {
    match kind {
        NetworkEventKind::Attempt => "Attempt",
        NetworkEventKind::Established => "Established",
        NetworkEventKind::Closed => "Closed",
        NetworkEventKind::Reconnect => "Reconnect",
        NetworkEventKind::Transmit => "Transmit",
        NetworkEventKind::Receive => "Receive",
        NetworkEventKind::Retransmit => "Retransmit observed",
        NetworkEventKind::ConnectFailed => "Connection failed",
        NetworkEventKind::Timeout => "Timeout",
        NetworkEventKind::Reset => "TCP reset",
        NetworkEventKind::Other => "Other provider event",
    }
}

fn status_text(status: tracelens_metrics::CollectionStatus) -> &'static str {
    match status {
        tracelens_metrics::CollectionStatus::Available => "Available",
        tracelens_metrics::CollectionStatus::Partial => "Partial",
        tracelens_metrics::CollectionStatus::FirstSample => "First sample",
        tracelens_metrics::CollectionStatus::CounterReset => "Counter reset",
        tracelens_metrics::CollectionStatus::NoData => "No data",
        tracelens_metrics::CollectionStatus::Unsupported => "Unsupported",
        tracelens_metrics::CollectionStatus::Failed => "Failed",
    }
}

fn monitor_state_text(state: MonitorRunState) -> &'static str {
    match state {
        MonitorRunState::Recording => "Recording",
        MonitorRunState::Completed => "Completed",
        MonitorRunState::Interrupted => "Interrupted",
        MonitorRunState::Failed => "Failed",
    }
}

fn small_stat(ui: &mut egui::Ui, label: &str, value: u64) {
    ui.label(format!("{label} · {value}"));
}

fn state_text(state: SessionState) -> &'static str {
    match state {
        SessionState::Recording => "Recording",
        SessionState::Completed => "Completed",
        SessionState::Interrupted => "Interrupted",
        SessionState::Failed => "Failed",
    }
}

fn state_pill(ui: &mut egui::Ui, state: SessionState) {
    let color = match state {
        SessionState::Recording => egui::Color32::from_rgb(49, 142, 98),
        SessionState::Completed => egui::Color32::from_rgb(65, 107, 158),
        SessionState::Interrupted => egui::Color32::from_rgb(159, 112, 42),
        SessionState::Failed => egui::Color32::from_rgb(157, 61, 61),
    };
    egui::Frame::new()
        .fill(color.gamma_multiply(0.8))
        .corner_radius(egui::CornerRadius::same(8))
        .inner_margin(egui::Margin::symmetric(8, 3))
        .show(ui, |ui| {
            ui.label(egui::RichText::new(state_text(state)).small().strong());
        });
}

fn state_action_pill(ui: &mut egui::Ui, action: ProcessAction) {
    let (text, color) = match action {
        ProcessAction::Started => ("Running", egui::Color32::from_rgb(49, 142, 98)),
        ProcessAction::Exited => ("Exited", egui::Color32::from_rgb(157, 61, 61)),
    };
    egui::Frame::new()
        .fill(color.gamma_multiply(0.8))
        .corner_radius(egui::CornerRadius::same(8))
        .inner_margin(egui::Margin::symmetric(8, 3))
        .show(ui, |ui| {
            ui.label(egui::RichText::new(text).small().strong());
        });
}

fn action_text(action: ProcessAction) -> &'static str {
    match action {
        ProcessAction::Started => "Process started",
        ProcessAction::Exited => "Process exited",
    }
}

fn event_summary(event: &StoredEvent) -> String {
    match &event.event.kind {
        TraceEventKind::Process(process) => format!(
            "{}   PID {:>7}   {}   {}",
            format_time(event.event.timestamp),
            process.process_id,
            action_text(process.action),
            process.image_name.as_deref().unwrap_or("Unknown image")
        ),
    }
}

fn latest_process_events(events: &[StoredEvent]) -> HashMap<u32, (&ProcessEvent, SystemTime)> {
    let mut latest = HashMap::new();
    for stored in events {
        let TraceEventKind::Process(process) = &stored.event.kind;
        latest
            .entry(process.process_id)
            .or_insert((process, stored.event.timestamp));
    }
    latest
}

fn format_time(time: SystemTime) -> String {
    match time.duration_since(SystemTime::UNIX_EPOCH) {
        Ok(duration) => {
            let seconds = duration.as_secs();
            format!("Unix {seconds}.{:03}", duration.subsec_millis())
        }
        Err(_) => "Timestamp unavailable".to_owned(),
    }
}

fn chrono_like_timestamp(time: SystemTime) -> String {
    match time.duration_since(SystemTime::UNIX_EPOCH) {
        Ok(duration) => duration.as_secs().to_string(),
        Err(_) => "unknown-time".to_owned(),
    }
}

fn recording_metadata(run: &StoredMonitorRun) -> RecordingMetadata {
    RecordingMetadata {
        recording_id: format!("monitor-run-{}", run.run_id),
        machine_identity: None,
        machine_model: None,
        sample_interval: None,
        aligned_window: None,
        windows_build: None,
        logical_processor_count: None,
        process_version: None,
        integrity: Some(RecordingIntegrity {
            complete: match run.state {
                MonitorRunState::Recording => None,
                MonitorRunState::Completed => Some(true),
                MonitorRunState::Interrupted | MonitorRunState::Failed => Some(false),
            },
            // Monitor runs track dropped metric samples, not ETW lost events.
            // Keep event loss unknown instead of conflating the counters.
            lost_events: None,
            // The current schema has no interval-gap report.
            missing_sample_intervals: None,
        }),
    }
}

fn comparison_issue_text(issue: &ComparisonIssue) -> &'static str {
    match issue {
        ComparisonIssue::MissingRecordingId => "Recording identity is missing.",
        ComparisonIssue::SameRecording => "Both selectors refer to the same recording.",
        ComparisonIssue::MissingMachineIdentity => "Host identity was not stored for both runs.",
        ComparisonIssue::MachineIdentityMismatch => "Host identity differs between runs.",
        ComparisonIssue::MissingMachineModel => "Machine model was not stored for both runs.",
        ComparisonIssue::MachineModelMismatch => "Machine model differs between runs.",
        ComparisonIssue::MissingSampleInterval => "Sampling cadence was not stored for both runs.",
        ComparisonIssue::SamplingFrequencyMismatch => "Sampling cadence differs between runs.",
        ComparisonIssue::MissingAlignedWindow => "Aligned analysis-window metadata is unavailable.",
        ComparisonIssue::TimeWindowMismatch => "The aligned analysis windows differ.",
        ComparisonIssue::MissingWindowsBuild => {
            "Windows build metadata was not stored for both runs."
        }
        ComparisonIssue::WindowsBuildMismatch => "Windows builds differ between runs.",
        ComparisonIssue::MissingLogicalProcessorCount => {
            "Logical processor count was not stored for both runs."
        }
        ComparisonIssue::LogicalProcessorCountMismatch => {
            "Logical processor counts differ between runs."
        }
        ComparisonIssue::MissingProcessVersion => {
            "Process executable version metadata is unavailable."
        }
        ComparisonIssue::ProcessVersionMismatch => {
            "Process executable versions differ between runs."
        }
        ComparisonIssue::MissingIntegrityReport => "A complete integrity report is unavailable.",
        ComparisonIssue::IncompleteRecording => {
            "At least one recording ended incomplete or with a failure."
        }
        ComparisonIssue::UnknownLostEventCount => {
            "ETW lost-event count is unknown for at least one run."
        }
        ComparisonIssue::LostEventsPresent => "At least one recording reports lost events.",
        ComparisonIssue::UnknownMissingIntervalCount => {
            "Missing metric-interval count is unknown for at least one run."
        }
        ComparisonIssue::MissingIntervalsPresent => {
            "At least one recording reports missing metric intervals."
        }
        ComparisonIssue::AlignedSampleCountMismatch => "Aligned sample counts differ.",
        ComparisonIssue::AlignedOffsetsMismatch => "Aligned sample offsets differ.",
    }
}

#[derive(Serialize)]
struct PerformanceExportDocument<'a> {
    schema_version: u32,
    run_id: i64,
    exported_at_unix_seconds: String,
    analysis: &'a PerformanceLabResult,
}

fn write_performance_export(
    path: &std::path::Path,
    run_id: i64,
    result: &PerformanceLabResult,
) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("export path has no parent directory: {}", path.display()))?;
    std::fs::create_dir_all(parent)
        .map_err(|error| format!("create export directory {}: {error}", parent.display()))?;
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|error| format!("create export file {}: {error}", path.display()))?;
    let document = PerformanceExportDocument {
        schema_version: 1,
        run_id,
        exported_at_unix_seconds: chrono_like_timestamp(SystemTime::now()),
        analysis: result,
    };
    let mut writer = std::io::BufWriter::new(file);
    serde_json::to_writer_pretty(&mut writer, &document)
        .map_err(|error| format!("serialize performance export: {error}"))?;
    use std::io::Write;
    writer
        .flush()
        .map_err(|error| format!("flush performance export {}: {error}", path.display()))?;
    writer
        .get_ref()
        .sync_all()
        .map_err(|error| format!("sync performance export {}: {error}", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::{Duration, SystemTime};

    #[test]
    fn network_anomaly_values_show_throughput_units_but_leave_counts_unitted() {
        use super::format_network_anomaly_value;
        use tracelens_network::NetworkAnomalyKind;

        assert_eq!(
            format_network_anomaly_value(NetworkAnomalyKind::HighThroughput, 2_048),
            "2.0 KiB/s"
        );
        assert_eq!(
            format_network_anomaly_value(NetworkAnomalyKind::ConnectionBurst, 12),
            "12"
        );
    }

    #[test]
    fn event_density_uses_real_start_and_exit_counts_in_bounded_bins() {
        let starts = [
            SystemTime::UNIX_EPOCH,
            SystemTime::UNIX_EPOCH + Duration::from_secs(4),
            SystemTime::UNIX_EPOCH + Duration::from_secs(9),
        ];
        let exits = [
            SystemTime::UNIX_EPOCH + Duration::from_secs(2),
            SystemTime::UNIX_EPOCH + Duration::from_secs(8),
        ];
        assert_eq!(
            super::event_density_counts(
                &starts,
                &exits,
                SystemTime::UNIX_EPOCH,
                SystemTime::UNIX_EPOCH + Duration::from_secs(9),
                3,
            ),
            vec![(1, 1), (1, 0), (1, 1)]
        );
        assert!(
            super::event_density_counts(
                &starts,
                &exits,
                SystemTime::UNIX_EPOCH,
                SystemTime::UNIX_EPOCH,
                0
            )
            .is_empty()
        );
    }

    use super::{DataSourcesCenter, Page, ThemeMode, TimeWindow, TraceLensApp};
    use eframe::egui;
    use tracelens_metrics::{MetricSample, MetricType, ProcessInstanceId};
    use tracelens_model::{ProcessAction, ProcessEvent, TraceEvent, TraceEventKind};
    use tracelens_storage::{
        SessionState, SessionStatistics, StorageService, StorageServiceOptions, StoredEvent,
        StoredMetricSample,
    };

    static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new() -> Self {
            let sequence = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "tracelens-p7-ui-test-{}-{sequence}",
                std::process::id()
            ));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn app_for_test() -> TraceLensApp {
        let service = Arc::new(Mutex::new(None));
        TraceLensApp {
            page: Page::Dashboard,
            theme: ThemeMode::Dark,
            accent_rgb: [82, 164, 255],
            command_open: false,
            command_query: String::new(),
            command_focus_requested: false,
            recent_pages: vec![Page::Dashboard],
            service: Arc::clone(&service),
            startup: None,
            startup_error: None,
            database_path: PathBuf::from("test-history.sqlite3"),
            etl_directory: PathBuf::from("test-etl"),
            sessions: Vec::new(),
            sessions_reply: None,
            sessions_refresh_requested: false,
            session_cursor: None,
            sessions_page_count: 0,
            has_more_sessions: false,
            events_reply: None,
            session_action_reply: None,
            selected_session_id: None,
            events: Vec::new(),
            event_cursor: None,
            event_page_count: 0,
            event_query_loaded: false,
            has_more_events: false,
            selected_event_id: None,
            time_window: super::TimeWindow::default(),
            process_filter: String::new(),
            stats: Default::default(),
            last_refresh: std::time::Instant::now(),
            last_status_text: "Idle · no live capture".to_owned(),
            error_message: None,
            info_message: None,
            monitor_runs: Vec::new(),
            monitor_runs_reply: None,
            monitor_action_reply: None,
            metric_samples_reply: None,
            process_metric_samples_reply: None,
            selected_monitor_run_id: None,
            metric_samples: Vec::new(),
            process_metric_samples: Vec::new(),
            process_metric_query_loaded: true,
            metric_time_window: TimeWindow::FifteenMinutes,
            comparison_baseline_run_id: None,
            last_metric_refresh: std::time::Instant::now(),
            metric_query_loaded: false,
            metric_process_filter: String::new(),
            performance_analysis_task: None,
            performance_analysis: None,
            performance_analysis_cancelled: None,
            performance_sample_generation: 0,
            performance_export_reply: None,
            network_lab: super::NetworkLabState::default(),
            process_analysis_reply: None,
            process_analysis_cancel: None,
            analysis_summary: None,
            process_instances_reply: None,
            process_instances: Vec::new(),
            process_instance_cursor: None,
            process_instances_has_more: false,
            relations_reply: None,
            relations: Vec::new(),
            relation_cursor: None,
            relations_has_more: false,
            bursts_reply: None,
            bursts: Vec::new(),
            burst_cursor: None,
            bursts_has_more: false,
            unmatched_exits_reply: None,
            unmatched_exits: Vec::new(),
            unmatched_exit_cursor: None,
            unmatched_exits_has_more: false,
            file_activity_reply: None,
            file_activity: Vec::new(),
            file_activity_cursor: None,
            file_activity_has_more: false,
            file_activity_generation: 0,
            file_activity_debounce_until: None,
            file_activity_session_id: None,
            file_activity_time_window: TimeWindow::TwentyFourHours,
            file_activity_process_filter: String::new(),
            file_activity_search: String::new(),
            file_activity_type_filter: String::new(),
            selected_file_activity_id: None,
            file_activity_rank_reply: None,
            file_activity_rankings: Vec::new(),
            usn_journal_states_reply: None,
            usn_journal_states: Vec::new(),
            usn_journal_sync_reply: None,
            usn_volume_root: String::new(),
            selected_source_event_id: None,
            event_lookup_reply: None,
            source_event_detail: None,
            analysis_time_window: TimeWindow::TwentyFourHours,
            analysis_process_filter: String::new(),
            show_process_lifecycle_relations: true,
            show_parent_child_relations: true,
            expanded_process_instance_ids: Vec::new(),
            data_sources: DataSourcesCenter::new_without_probe(),
            retention_reply: None,
            diagnostics: crate::diagnostics::DiagnosticsCenter::new(Arc::new(Mutex::new(None))),
            knowledge: crate::knowledge::KnowledgeCenter::new(Arc::new(Mutex::new(None))),
            assistant: crate::assistant::AssistantCenter::new(service),
            plugins: crate::diagnostic_plugins::PluginManagerCenter::default(),
            assistant_evidence_focus: None,
            profiler: crate::profiler::ProfilerCenter::default(),
        }
    }

    #[test]
    fn all_pages_render_in_dark_and_light_themes() {
        let context = egui::Context::default();
        let mut app = app_for_test();
        for theme_mode in [ThemeMode::Dark, ThemeMode::Light] {
            app.theme = theme_mode;
            theme_mode.apply(&context, app.accent_rgb);
            for (page, _, _) in Page::ALL {
                app.page = page;
                let mut output = context.run_ui(egui::RawInput::default(), |context| {
                    egui::CentralPanel::default().show(context, |ui| {
                        app.render_page(ui);
                    });
                });
                assert!(!output.shapes.is_empty(), "{page:?} should paint");
                output.textures_delta.clear();
            }
        }
    }

    #[test]
    fn navigation_groups_cover_each_page_once_and_search_uses_labels() {
        let grouped = Page::GROUPS
            .iter()
            .flat_map(|(_, pages)| pages.iter().map(|(page, _, _)| *page))
            .collect::<Vec<_>>();
        assert_eq!(grouped.len(), Page::ALL.len());
        for (page, _, _) in Page::ALL {
            assert_eq!(
                grouped
                    .iter()
                    .filter(|candidate| **candidate == page)
                    .count(),
                1
            );
        }
        assert!(
            Page::search("network")
                .iter()
                .any(|(page, _, _)| *page == Page::NetworkLab)
        );
        assert!(Page::search("nothing matches").is_empty());
    }

    #[test]
    fn recent_navigation_is_deduplicated_and_bounded() {
        let mut app = app_for_test();
        for (page, _, _) in Page::ALL.iter().copied().skip(1).take(8) {
            app.set_page(page);
        }
        app.set_page(Page::NetworkLab);
        assert_eq!(app.recent_pages.len(), 5);
        assert_eq!(app.recent_pages[0], Page::NetworkLab);
        assert_eq!(
            app.recent_pages
                .iter()
                .enumerate()
                .filter(|(index, page)| app.recent_pages[..*index].contains(page))
                .count(),
            0
        );
    }

    #[test]
    fn restored_preferences_are_deduplicated_and_limited_to_five_pages() {
        let preferences = super::UiPreferences {
            theme: super::ThemeSettings::default(),
            page: Page::NetworkLab,
            recent_pages: vec![
                Page::Dashboard,
                Page::Dashboard,
                Page::Settings,
                Page::Diagnostics,
                Page::Sessions,
                Page::FileSystem,
                Page::Timeline,
            ],
        }
        .normalized();
        assert_eq!(preferences.recent_pages.len(), 5);
        assert_eq!(preferences.recent_pages[0], Page::NetworkLab);
        assert_eq!(
            preferences
                .recent_pages
                .iter()
                .enumerate()
                .filter(|(index, page)| preferences.recent_pages[..*index].contains(page))
                .count(),
            0
        );
    }

    #[test]
    fn command_palette_open_requests_search_focus() {
        let mut app = app_for_test();
        app.command_query = "old search".to_owned();
        app.open_command_palette();
        assert!(app.command_open);
        assert!(app.command_query.is_empty());
        assert!(app.command_focus_requested);
    }

    #[test]
    fn ui_preferences_round_trip_theme_and_recent_pages() {
        let preferences = super::UiPreferences {
            theme: super::ThemeSettings {
                mode: ThemeMode::Light,
                accent_rgb: [48, 190, 174],
            },
            page: Page::NetworkLab,
            recent_pages: vec![Page::NetworkLab, Page::Dashboard],
        };
        let encoded = serde_json::to_string(&preferences).unwrap();
        let decoded: super::UiPreferences = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded.theme, preferences.theme);
        assert_eq!(decoded.page, preferences.page);
        assert_eq!(decoded.recent_pages, preferences.recent_pages);
    }

    #[test]
    fn advanced_analysis_uses_sqlite_relations_and_resolves_raw_event_ids() {
        let directory = TestDirectory::new();
        let service = StorageService::start(StorageServiceOptions::new(
            directory.0.join("p7-analysis.sqlite3"),
            directory.0.join("etl"),
        ))
        .unwrap();
        let session = service
            .create_session("P7 UI TEST FIXTURE · persisted process relations")
            .unwrap()
            .recv()
            .unwrap()
            .unwrap();
        let now = SystemTime::now();
        service
            .submit_blocking(
                session.session_id,
                fixture_process_event(now - Duration::from_secs(3), 4, ProcessAction::Started),
            )
            .unwrap();
        service
            .submit_blocking(
                session.session_id,
                fixture_process_event(now - Duration::from_secs(2), 42, ProcessAction::Started),
            )
            .unwrap();
        service
            .submit_blocking(
                session.session_id,
                fixture_process_event(now - Duration::from_secs(1), 42, ProcessAction::Exited),
            )
            .unwrap();
        for index in 0..20_u32 {
            service
                .submit_blocking(
                    session.session_id,
                    fixture_process_event(
                        now - Duration::from_millis(500) + Duration::from_millis(u64::from(index)),
                        1_000 + index,
                        ProcessAction::Started,
                    ),
                )
                .unwrap();
        }
        service
            .submit_blocking(
                session.session_id,
                fixture_process_event(now, 9_999, ProcessAction::Exited),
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

        let mut app = app_for_test();
        app.service = Arc::new(Mutex::new(Some(service)));
        app.selected_session_id = Some(session.session_id);
        app.start_process_analysis();
        wait_for_advanced_analysis(&mut app);

        let summary = app.analysis_summary.as_ref().unwrap();
        assert_eq!(summary.process_instance_count, 22);
        assert!(summary.relation_count >= 3);
        assert_eq!(summary.process_start_burst_count, 1);
        assert_eq!(summary.unmatched_exit_count, 1);
        assert!(app.process_instances.len() <= super::ANALYSIS_PAGE_SIZE);
        assert!(app.relations.len() <= super::ANALYSIS_PAGE_SIZE);
        assert_eq!(app.bursts.len(), 1);
        assert!(app.bursts[0].observed_count >= app.bursts[0].threshold);
        assert_eq!(app.unmatched_exits.len(), 1);
        assert!(app.relations.iter().any(|relation| {
            relation.relation_type == tracelens_correlation::RelationType::ParentChild
                && !relation.source_event_ids.is_empty()
        }));

        let child_start_event_id = app
            .process_instances
            .iter()
            .find(|instance| instance.process_id == 42)
            .unwrap()
            .start_event_id;
        app.request_source_event(child_start_event_id);
        wait_for_event_lookup(&mut app);
        let (detail_session, detail) = app.source_event_detail.as_ref().unwrap();
        assert_eq!(*detail_session, session.session_id);
        assert_eq!(detail.event_id, child_start_event_id);
        assert!(matches!(
            &detail.event.kind,
            TraceEventKind::Process(process) if process.process_id == 42
        ));

        let burst_event_id = app.bursts[0].source_event_ids[0];
        app.request_source_event(burst_event_id);
        wait_for_event_lookup(&mut app);
        assert_eq!(
            app.source_event_detail
                .as_ref()
                .map(|(_, event)| event.event_id),
            Some(burst_event_id)
        );
        let unmatched_exit_event_id = app.unmatched_exits[0].event_id;
        app.request_source_event(unmatched_exit_event_id);
        wait_for_event_lookup(&mut app);
        assert_eq!(
            app.source_event_detail
                .as_ref()
                .map(|(_, event)| event.event_id),
            Some(unmatched_exit_event_id)
        );

        app.page = Page::AdvancedAnalysis;
        let context = egui::Context::default();
        let mut output = context.run_ui(egui::RawInput::default(), |context| {
            egui::CentralPanel::default().show(context, |ui| app.render_page(ui));
        });
        assert!(!output.shapes.is_empty());
        output.textures_delta.clear();

        let service = app
            .service
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
            .unwrap();
        service.shutdown().unwrap();
    }

    #[test]
    fn page_size_and_retained_history_are_bounded() {
        assert_eq!(super::EVENT_PAGE_SIZE, 200);
        assert_eq!(super::MAX_RETAINED_EVENTS, 600);
        assert_eq!(super::METRIC_QUERY_LIMIT, 4_000);
        assert_eq!(super::ANALYSIS_PAGE_SIZE, 100);
        assert_eq!(super::MAX_ANALYSIS_ROWS, 600);
    }

    #[test]
    fn file_activity_filters_build_a_bounded_query_and_reject_invalid_pid() {
        let mut app = app_for_test();
        app.file_activity_search = ".log".to_owned();
        app.file_activity_type_filter = "Written".to_owned();
        app.file_activity_process_filter = "42".to_owned();
        let query = app.file_activity_query(None).unwrap();
        assert_eq!(query.path_contains.as_deref(), Some(".log"));
        assert_eq!(query.operation, Some(super::FileOperation::Written));
        assert_eq!(query.process_id, Some(42));
        assert_eq!(query.limit, super::FILE_ACTIVITY_PAGE_SIZE);

        app.file_activity_type_filter = "Moved".to_owned();
        assert_eq!(
            app.file_activity_query(None).unwrap().operation,
            Some(super::FileOperation::Renamed),
            "USN moves are derived from paired rename records after the storage query",
        );

        app.file_activity_process_filter = "not-a-pid".to_owned();
        assert!(app.file_activity_query(None).is_err());
    }

    #[test]
    fn unavailable_metric_values_are_rendered_without_zero_substitution() {
        assert_eq!(super::format_metric_value(None, "bytes"), "—");
        assert_eq!(
            super::format_metric_value(Some(1_048_576.0), "bytes"),
            "1.0 MiB"
        );
        assert_eq!(
            super::format_metric_value(Some(12_288.0), "bytes/s"),
            "12.0 KiB/s"
        );
    }

    #[test]
    fn process_memory_ranking_distinguishes_pid_reuse() {
        let timestamp = SystemTime::UNIX_EPOCH + Duration::from_secs(10);
        let old_instance = ProcessInstanceId {
            process_id: 77,
            creation_time_100ns: 100,
        };
        let new_instance = ProcessInstanceId {
            process_id: 77,
            creation_time_100ns: 200,
        };
        let samples = vec![
            metric_fixture(
                1,
                timestamp,
                MetricType::ProcessWorkingSetBytes,
                80.0,
                old_instance,
            ),
            metric_fixture(
                2,
                timestamp,
                MetricType::ProcessWorkingSetBytes,
                160.0,
                new_instance,
            ),
            metric_fixture(
                3,
                timestamp,
                MetricType::ProcessPrivateBytes,
                120.0,
                new_instance,
            ),
        ];

        let ranking = super::process_memory_ranking(&samples);
        assert_eq!(ranking.len(), 2);
        assert_eq!(ranking[0].process, new_instance);
        assert_eq!(ranking[0].working_set_bytes, Some(160.0));
        assert_eq!(ranking[0].private_bytes, Some(120.0));
        assert_eq!(ranking[1].process, old_instance);
    }

    #[test]
    fn monitor_summary_preserves_disk_and_gpu_adapter_scopes() {
        let timestamp = SystemTime::UNIX_EPOCH + Duration::from_secs(10);
        let process = ProcessInstanceId {
            process_id: 77,
            creation_time_100ns: 100,
        };
        let mut app = app_for_test();
        app.metric_samples = vec![
            StoredMetricSample {
                metric_id: 1,
                run_id: 1,
                sample: MetricSample::available(
                    timestamp,
                    MetricType::DiskReadBytesPerSecond,
                    10.0,
                    "PDH PhysicalDisk",
                    Some("physical:0 C:".to_owned()),
                    None,
                ),
            },
            StoredMetricSample {
                metric_id: 2,
                run_id: 1,
                sample: MetricSample::available(
                    timestamp,
                    MetricType::GpuDedicatedMemoryBytes,
                    50.0,
                    "PDH GPU Process Memory",
                    Some("process:pid_77_luid_0x1".to_owned()),
                    Some(process),
                ),
            },
            StoredMetricSample {
                metric_id: 3,
                run_id: 1,
                sample: MetricSample::available(
                    timestamp,
                    MetricType::GpuDedicatedMemoryBytes,
                    100.0,
                    "PDH GPU Adapter Memory",
                    Some("adapter:luid_0x1_phys_0".to_owned()),
                    None,
                ),
            },
        ];

        assert!(
            app.metric_card_value(MetricType::DiskReadBytesPerSecond)
                .contains("physical:0 C:")
        );
        let gpu = app.metric_card_scoped_value(MetricType::GpuDedicatedMemoryBytes, "adapter");
        assert!(gpu.contains("adapter:luid_0x1_phys_0"));
        assert!(!gpu.contains("process:pid_77"));
    }

    fn metric_fixture(
        metric_id: i64,
        timestamp: SystemTime,
        metric_type: MetricType,
        value: f64,
        process: ProcessInstanceId,
    ) -> StoredMetricSample {
        StoredMetricSample {
            metric_id,
            run_id: 1,
            sample: MetricSample::available(
                timestamp,
                metric_type,
                value,
                "synthetic UI test fixture",
                Some(format!("pid:{}", process.process_id)),
                Some(process),
            ),
        }
    }

    #[test]
    fn process_explorer_uses_newest_record_inside_the_current_event_window() {
        let newest_time = SystemTime::now();
        let events = vec![
            StoredEvent {
                event_id: 2,
                session_id: 1,
                event: fixture_process_event(newest_time, 42, ProcessAction::Started),
            },
            StoredEvent {
                event_id: 1,
                session_id: 1,
                event: fixture_process_event(
                    newest_time - Duration::from_secs(5),
                    42,
                    ProcessAction::Exited,
                ),
            },
        ];
        let latest = super::latest_process_events(&events);
        let (process, timestamp) = latest.get(&42).unwrap();
        assert_eq!(process.action, ProcessAction::Started);
        assert_eq!(*timestamp, newest_time);
    }

    #[test]
    fn sqlite_backed_event_pages_apply_pid_time_window_and_older_cursor() {
        let directory = TestDirectory::new();
        let service = StorageService::start(StorageServiceOptions::new(
            directory.0.join("test-fixture.sqlite3"),
            directory.0.join("etl"),
        ))
        .unwrap();
        let session = service
            .create_session("P3 TEST FIXTURE · SQLite event paging")
            .unwrap()
            .recv()
            .unwrap()
            .unwrap();
        let now = SystemTime::now();
        for seconds_ago in 0..205 {
            service
                .submit_blocking(
                    session.session_id,
                    fixture_process_event(
                        now - Duration::from_secs(seconds_ago),
                        42,
                        if seconds_ago % 2 == 0 {
                            ProcessAction::Started
                        } else {
                            ProcessAction::Exited
                        },
                    ),
                )
                .unwrap();
        }
        for seconds_ago in 0..10 {
            service
                .submit_blocking(
                    session.session_id,
                    fixture_process_event(
                        now - Duration::from_secs(seconds_ago),
                        7,
                        ProcessAction::Started,
                    ),
                )
                .unwrap();
        }
        service
            .submit_blocking(
                session.session_id,
                fixture_process_event(
                    now - Duration::from_secs(2 * 60 * 60),
                    42,
                    ProcessAction::Started,
                ),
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

        let mut app = app_for_test();
        app.service = Arc::new(Mutex::new(Some(service)));
        app.selected_session_id = Some(session.session_id);
        app.time_window = TimeWindow::OneHour;
        app.process_filter = "42".to_owned();
        app.request_events(false);
        wait_for_event_reply(&mut app);
        assert_eq!(app.events.len(), super::EVENT_PAGE_SIZE);
        assert!(app.events.iter().all(|event| match &event.event.kind {
            TraceEventKind::Process(process) => process.process_id == 42,
        }));
        assert!(
            app.events
                .iter()
                .all(|event| { event.event.timestamp >= now - Duration::from_secs(60 * 60) })
        );
        assert!(app.has_more_events);

        app.request_events(true);
        wait_for_event_reply(&mut app);
        assert_eq!(app.events.len(), 205);
        assert!(!app.has_more_events);
        assert!(
            app.events
                .windows(2)
                .all(|pair| { pair[0].event.timestamp >= pair[1].event.timestamp })
        );

        let service = app
            .service
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
            .unwrap();
        service.shutdown().unwrap();
    }

    #[test]
    fn sqlite_backed_session_view_loads_older_pages_without_duplicates() {
        let directory = TestDirectory::new();
        let service = StorageService::start(StorageServiceOptions::new(
            directory.0.join("test-fixture-sessions.sqlite3"),
            directory.0.join("etl"),
        ))
        .unwrap();
        for index in 0..105 {
            service
                .create_session(format!("P3 TEST FIXTURE · session {index}"))
                .unwrap()
                .recv()
                .unwrap()
                .unwrap();
        }

        let mut app = app_for_test();
        app.service = Arc::new(Mutex::new(Some(service)));
        app.selected_session_id = Some(1);
        app.request_sessions();
        wait_for_session_reply(&mut app);
        assert_eq!(app.sessions.len(), super::SESSION_PAGE_SIZE);
        assert!(app.has_more_sessions);

        app.request_older_sessions();
        wait_for_session_reply(&mut app);
        assert_eq!(app.sessions.len(), 105);
        assert!(!app.has_more_sessions);
        let mut ids = app
            .sessions
            .iter()
            .map(|session| session.session_id)
            .collect::<Vec<_>>();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), 105);

        let service = app
            .service
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
            .unwrap();
        service.shutdown().unwrap();
    }

    fn fixture_process_event(
        timestamp: SystemTime,
        process_id: u32,
        action: ProcessAction,
    ) -> TraceEvent {
        TraceEvent {
            timestamp,
            kind: TraceEventKind::Process(ProcessEvent {
                action,
                process_id,
                parent_process_id: Some(4),
                image_name: Some(format!("fixture-{process_id}.exe")),
                command_line: Some(format!("fixture-{process_id}.exe --test")),
            }),
        }
    }

    fn wait_for_event_reply(app: &mut TraceLensApp) {
        let context = egui::Context::default();
        for _ in 0..400 {
            app.poll_async(&context);
            if app.events_reply.is_none() && app.event_query_loaded {
                return;
            }
            thread::sleep(Duration::from_millis(5));
        }
        panic!("SQLite event query did not complete");
    }

    fn wait_for_advanced_analysis(app: &mut TraceLensApp) {
        let context = egui::Context::default();
        for _ in 0..600 {
            app.poll_async(&context);
            if app.process_analysis_reply.is_none()
                && app.analysis_summary.is_some()
                && app.process_instances_reply.is_none()
                && app.relations_reply.is_none()
                && app.bursts_reply.is_none()
                && app.unmatched_exits_reply.is_none()
            {
                return;
            }
            thread::sleep(Duration::from_millis(5));
        }
        panic!(
            "advanced analysis did not complete: {:?}",
            app.error_message
        );
    }

    fn wait_for_event_lookup(app: &mut TraceLensApp) {
        let context = egui::Context::default();
        for _ in 0..400 {
            app.poll_async(&context);
            if app.event_lookup_reply.is_none() && app.source_event_detail.is_some() {
                return;
            }
            thread::sleep(Duration::from_millis(5));
        }
        panic!(
            "source event lookup did not complete: {:?}",
            app.error_message
        );
    }

    fn wait_for_session_reply(app: &mut TraceLensApp) {
        let context = egui::Context::default();
        for _ in 0..400 {
            app.poll_async(&context);
            if app.sessions_reply.is_none() {
                return;
            }
            thread::sleep(Duration::from_millis(5));
        }
        panic!("SQLite session query did not complete");
    }

    #[test]
    fn recording_comparison_uses_known_fields_and_reports_unknowns() {
        use super::{comparison_issue_text, recording_metadata};
        use tracelens_analysis::performance::{ComparisonIssue, assess_recording_comparability};
        use tracelens_storage::{MonitorRunState, StoredMonitorRun};

        let baseline = StoredMonitorRun {
            run_id: 7,
            name: "baseline".to_owned(),
            state: MonitorRunState::Completed,
            started_at: SystemTime::UNIX_EPOCH,
            ended_at: Some(SystemTime::UNIX_EPOCH + Duration::from_secs(60)),
            sample_count: 120,
            dropped_samples: 0,
            last_error: None,
        };
        let current = StoredMonitorRun {
            run_id: 8,
            name: "current".to_owned(),
            sample_count: 130,
            dropped_samples: 3,
            ..baseline.clone()
        };

        let assessment = assess_recording_comparability(
            &recording_metadata(&baseline),
            &recording_metadata(&current),
        );

        assert!(!assessment.comparable);
        assert!(
            assessment
                .issues
                .contains(&ComparisonIssue::MissingMachineIdentity)
        );
        assert!(
            assessment
                .issues
                .contains(&ComparisonIssue::MissingSampleInterval)
        );
        assert!(
            assessment
                .issues
                .contains(&ComparisonIssue::MissingProcessVersion)
        );
        assert!(
            assessment
                .issues
                .contains(&ComparisonIssue::UnknownLostEventCount)
        );
        assert!(
            assessment
                .issues
                .contains(&ComparisonIssue::UnknownMissingIntervalCount)
        );
        assert!(
            assessment
                .issues
                .iter()
                .all(|issue| !comparison_issue_text(issue).is_empty())
        );
    }

    #[test]
    fn performance_export_writes_a_versioned_local_json_document() {
        use super::{PerformanceLabResult, write_performance_export};

        let directory = TestDirectory::new();
        let path = directory.0.join("exports").join("performance.json");
        write_performance_export(&path, 42, &PerformanceLabResult::default()).unwrap();

        let document: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(document["schema_version"], 1);
        assert_eq!(document["run_id"], 42);
        assert_eq!(document["analysis"]["input_sample_count"], 0);
        assert!(write_performance_export(&path, 42, &PerformanceLabResult::default()).is_err());
    }

    #[test]
    fn network_lab_uses_bounded_sqlite_etw_queries_and_renders_lifecycle_evidence() {
        use super::NetworkLabState;
        use tracelens_network::{
            NetworkEndpoint, NetworkEvent, NetworkEventKind, NetworkProtocol, NetworkProvider,
            NetworkTuple,
        };

        let directory = TestDirectory::new();
        let service = StorageService::start(StorageServiceOptions::new(
            directory.0.join("network-fixture.sqlite3"),
            directory.0.join("etl"),
        ))
        .unwrap();
        let session = service
            .create_session("P10 TEST FIXTURE · network lifecycle")
            .unwrap()
            .recv()
            .unwrap()
            .unwrap();

        let now = SystemTime::now();
        let tuple = NetworkTuple {
            local: NetworkEndpoint {
                address: "192.0.2.10".parse().unwrap(),
                port: 49_200,
            },
            remote: NetworkEndpoint {
                address: "198.51.100.20".parse().unwrap(),
                port: 443,
            },
            protocol: NetworkProtocol::Tcp,
        };
        for (offset, kind) in [
            NetworkEventKind::Attempt,
            NetworkEventKind::Established,
            NetworkEventKind::Closed,
        ]
        .into_iter()
        .enumerate()
        {
            let mut event = NetworkEvent::new(
                NetworkProvider::tcpip(),
                now - Duration::from_millis(3 - offset as u64),
                kind,
            );
            event.provider_event_id = 100 + offset as u16;
            event.protocol = Some(NetworkProtocol::Tcp);
            event.tuple = Some(tuple.clone());
            event.process_id = Some(4242);
            event.connection_source_key = Some(0xfeed);
            service
                .try_submit_network(session.session_id, event)
                .unwrap();
        }

        let mut app = app_for_test();
        app.service = Arc::new(Mutex::new(Some(service)));
        app.page = Page::NetworkLab;
        app.network_lab = NetworkLabState {
            session_id: Some(session.session_id),
            ..NetworkLabState::default()
        };
        app.request_network_lab_data(false);
        wait_for_network_lab(&mut app);

        assert_eq!(app.network_lab.events.len(), 3);
        assert_eq!(app.network_lab.connections.len(), 1);
        assert_eq!(
            app.network_lab.connections[0].lifecycle,
            tracelens_network::ConnectionLifecycle::Closed
        );
        assert_eq!(app.network_lab.connections[0].tuple, Some(tuple));
        assert_eq!(app.network_lab.connections[0].process_id, Some(4242));
        assert_eq!(app.network_lab.ranking.len(), 1);
        assert_eq!(app.network_lab.ranking[0].process_id, Some(4242));
        assert_eq!(app.network_lab.ranking[0].connection_count, 1);

        let context = egui::Context::default();
        let mut output = context.run_ui(egui::RawInput::default(), |context| {
            egui::CentralPanel::default().show(context, |ui| app.render_page(ui));
        });
        assert!(!output.shapes.is_empty());
        output.textures_delta.clear();

        let service = app
            .service
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
            .unwrap();
        service.shutdown().unwrap();
    }

    fn wait_for_network_lab(app: &mut TraceLensApp) {
        let context = egui::Context::default();
        for _ in 0..600 {
            app.poll_async(&context);
            if app.network_lab.query_loaded && !app.network_lab.connections.is_empty() {
                return;
            }
            thread::sleep(Duration::from_millis(5));
        }
        panic!(
            "Network Lab queries did not complete: {:?}",
            app.error_message
        );
    }
}
