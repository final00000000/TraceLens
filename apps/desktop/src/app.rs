use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime};

use eframe::egui;
use eframe::egui::Label;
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

use crate::data_sources::{DataSourcesAction, DataSourcesCenter, PresetTarget};
use crate::theme::{Palette, ThemeMode, ThemeSettings, Tone};
use crate::ui_icons::{IconKind, paint_icon, paint_icon_at};
use crate::ui_kit::{
    self, ACCENT_PRESETS, Card, Motion, PAGE_GUTTER, RADIUS_CARD, RADIUS_CHIP, RADIUS_CONTROL,
    badge, body, body_font, body_small, collapsible, display_text, divider, empty_state,
    empty_state_with_action, error_banner, ghost_button, ghost_button_icon, heading, icon_button,
    info_banner, keycap, live_dot, live_signal, loading_state, meter_tone, mix, mono, mono_font,
    muted, nav_item, page_enter, page_header, paint_backdrop, panel, pill_button,
    primary_button_icon, search_input, secondary_button, secondary_button_icon, section_label,
    stat_tile, success_banner, warning_banner, with_alpha,
};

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
const UI_PREFERENCES_SCHEMA_VERSION: u8 = 1;

pub(crate) type SharedStorage = Arc<Mutex<Option<StorageService>>>;
pub(crate) type StartupWorker = Arc<Mutex<Option<JoinHandle<()>>>>;

/// Ordering key shared by newest-first paged queries.
///
/// Storage sorts rows by timestamp descending (rows without timestamps last)
/// and then by row ID descending. Periodic refresh merges use the same order to
/// decide whether a freshly fetched newest page still reaches the retained
/// window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RefreshPageKey {
    timestamp: Option<SystemTime>,
    row_id: i64,
}

impl RefreshPageKey {
    fn file_activity(activity: &StoredFileActivity) -> Self {
        Self {
            timestamp: activity.event.timestamp,
            row_id: activity.activity_id,
        }
    }

    fn network_event(event: &StoredNetworkEvent) -> Self {
        Self {
            timestamp: Some(event.event.timestamp),
            row_id: event.network_event_id,
        }
    }

    fn network_connection(connection: &StoredNetworkConnection) -> Self {
        Self {
            timestamp: Some(connection.first_observed_at),
            row_id: connection.network_connection_row_id,
        }
    }
}

/// Compare two keys in the same newest-first order as the storage queries.
fn compare_newest_first(left: &RefreshPageKey, right: &RefreshPageKey) -> std::cmp::Ordering {
    match (left.timestamp, right.timestamp) {
        (Some(left_time), Some(right_time)) => right_time
            .cmp(&left_time)
            .then_with(|| right.row_id.cmp(&left.row_id)),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => right.row_id.cmp(&left.row_id),
    }
}

/// A periodic refresh only returns the newest page. When writes outpace the
/// page size between refresh ticks, that page ends before the retained
/// window's newest row and every row in between is absent from both. Detect
/// that gap so the caller can reset the retained window instead of silently
/// skipping rows.
fn refresh_page_has_gap<T>(
    retained: &[T],
    fetched: &[T],
    key: impl Fn(&T) -> RefreshPageKey,
) -> bool {
    let (Some(first_retained), Some(_)) = (retained.first(), fetched.first()) else {
        return false;
    };
    let retained_ids = retained
        .iter()
        .map(|item| key(item).row_id)
        .collect::<HashSet<_>>();
    if fetched
        .iter()
        .any(|item| retained_ids.contains(&key(item).row_id))
    {
        return false;
    }
    let fetched_oldest = key(fetched.last().expect("non-empty fetched page"));
    let retained_newest = key(first_retained);
    compare_newest_first(&fetched_oldest, &retained_newest) == std::cmp::Ordering::Less
}

/// Merge a periodic refresh page into a newest-first retained window and
/// return the updated `has_more` state.
///
/// When the fetched page cannot be shown to reach the retained head, stale
/// older rows are dropped and the caller rebuilds the cursor from the fetched
/// tail so "load older" backfills the gap. Truncating the retained cap also
/// marks `has_more` because the newest rows just pushed older rows out of the
/// display cache.
fn apply_newest_first_refresh<T>(
    retained: &mut Vec<T>,
    fetched: Vec<T>,
    max_retained: usize,
    fetched_page_full: bool,
    retained_has_more: bool,
    key: impl Fn(&T) -> RefreshPageKey,
) -> bool {
    if retained.is_empty() {
        *retained = fetched;
        return fetched_page_full;
    }
    if fetched.is_empty() {
        return retained_has_more;
    }
    if refresh_page_has_gap(retained, &fetched, &key) {
        *retained = fetched;
        return fetched_page_full;
    }
    let mut seen = fetched
        .iter()
        .map(|item| key(item).row_id)
        .collect::<HashSet<_>>();
    let mut merged = fetched;
    for item in std::mem::take(retained) {
        if seen.insert(key(&item).row_id) {
            merged.push(item);
        }
    }
    let dropped_at_cap = merged.len() > max_retained;
    if dropped_at_cap {
        merged.truncate(max_retained);
    }
    *retained = merged;
    retained_has_more || dropped_at_cap
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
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
            "概览",
            &[
                (Self::Dashboard, "仪表盘", "·"),
                (Self::SystemMonitor, "系统监控", "·"),
            ],
        ),
        (
            "探索",
            &[
                (Self::Timeline, "时间线", "·"),
                (Self::EventExplorer, "事件浏览器", "·"),
                (Self::ProcessExplorer, "进程浏览器", "·"),
                (Self::FileSystem, "文件系统", "·"),
                (Self::NetworkLab, "网络实验台", "·"),
                (Self::Sessions, "会话", "·"),
            ],
        ),
        (
            "诊断",
            &[
                (Self::Diagnostics, "诊断", "·"),
                (Self::PerformanceLab, "性能实验室", "·"),
                (Self::AdvancedProfiler, "高级剖析器", "·"),
                (Self::AdvancedAnalysis, "高级分析", "·"),
            ],
        ),
        ("自动化", &[(Self::PluginManager, "插件管理器", "·")]),
        (
            "智能",
            &[
                (Self::AiAssistant, "AI 助手", "·"),
                (Self::KnowledgeBase, "知识库", "·"),
            ],
        ),
        (
            "系统",
            &[
                (Self::DataSources, "数据源", "·"),
                (Self::Settings, "设置", "·"),
            ],
        ),
    ];

    const ALL: [(Self, &'static str, &'static str); 17] = [
        (Self::Dashboard, "仪表盘", "·"),
        (Self::ProcessExplorer, "进程浏览器", "·"),
        (Self::EventExplorer, "事件浏览器", "·"),
        (Self::Timeline, "时间线", "·"),
        (Self::Sessions, "会话", "·"),
        (Self::SystemMonitor, "系统监控", "·"),
        (Self::NetworkLab, "网络实验台", "·"),
        (Self::PerformanceLab, "性能实验室", "·"),
        (Self::AdvancedProfiler, "高级剖析器", "·"),
        (Self::AdvancedAnalysis, "高级分析", "·"),
        (Self::FileSystem, "文件系统", "·"),
        (Self::DataSources, "数据源", "·"),
        (Self::Diagnostics, "诊断", "·"),
        (Self::KnowledgeBase, "知识库", "·"),
        (Self::AiAssistant, "AI 助手", "·"),
        (Self::PluginManager, "插件管理器", "·"),
        (Self::Settings, "设置", "·"),
    ];

    fn label(self) -> &'static str {
        Self::ALL
            .iter()
            .find_map(|(page, label, _)| (*page == self).then_some(*label))
            .unwrap_or("仪表盘")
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

/// Vector icon for each page, shared by the sidebar, recent-pages row and
/// command palette.
fn page_icon(page: Page) -> IconKind {
    match page {
        Page::Dashboard => IconKind::Dashboard,
        Page::ProcessExplorer => IconKind::ProcessExplorer,
        Page::EventExplorer => IconKind::EventExplorer,
        Page::Timeline => IconKind::Timeline,
        Page::Sessions => IconKind::Sessions,
        Page::SystemMonitor => IconKind::SystemMonitor,
        Page::NetworkLab => IconKind::NetworkLab,
        Page::PerformanceLab => IconKind::PerformanceLab,
        Page::AdvancedProfiler => IconKind::AdvancedProfiler,
        Page::AdvancedAnalysis => IconKind::AdvancedAnalysis,
        Page::FileSystem => IconKind::FileSystem,
        Page::DataSources => IconKind::DataSources,
        Page::Diagnostics => IconKind::Diagnostics,
        Page::KnowledgeBase => IconKind::KnowledgeBase,
        Page::AiAssistant => IconKind::AiAssistant,
        Page::PluginManager => IconKind::PluginManager,
        Page::Settings => IconKind::Settings,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct UiPreferences {
    /// Preferences written before schema versioning are migrated to the
    /// product's light-theme default exactly once. Later explicit choices are
    /// preserved across launches.
    #[serde(default)]
    schema_version: u8,
    theme: ThemeSettings,
    page: Page,
    recent_pages: Vec<Page>,
    /// Older builds stored preferences without this field; default to full
    /// motion when restoring them.
    #[serde(default)]
    reduce_motion: bool,
}

impl UiPreferences {
    fn normalized(mut self) -> Self {
        if self.schema_version < UI_PREFERENCES_SCHEMA_VERSION {
            self.theme.mode = ThemeMode::Light;
        }
        self.schema_version = UI_PREFERENCES_SCHEMA_VERSION;
        if self.theme.accent_rgb == crate::theme::LEGACY_DEFAULT_ACCENT {
            self.theme.accent_rgb = crate::theme::ACCENT_ION;
        }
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
            schema_version: UI_PREFERENCES_SCHEMA_VERSION,
            theme: ThemeSettings::default(),
            page: Page::Dashboard,
            recent_pages: vec![Page::Dashboard],
            reduce_motion: false,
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
        (Self::FifteenMinutes, "最近 15 分钟"),
        (Self::OneHour, "最近 1 小时"),
        (Self::TwentyFourHours, "最近 24 小时"),
        (Self::SevenDays, "最近 7 天"),
        (Self::All, "全部时间"),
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PresetStartOutcome {
    Started,
    AlreadyActive,
    Failed,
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

impl PerformanceRequestKey {
    /// Logical analysis inputs. The sample generation changes on every metric
    /// refresh, so cancellation and stale-result checks compare these fields.
    fn same_inputs(&self, other: &Self) -> bool {
        self.run_id == other.run_id
            && self.time_window == other.time_window
            && self.process_id == other.process_id
    }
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
    reduce_motion: bool,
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
    pending_stop_after_etw_start: bool,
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
    pending_stop_after_metrics_start: bool,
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
        preferences.theme.mode.apply_with_options(
            &_creation_context.egui_ctx,
            preferences.theme.accent_rgb,
            preferences.reduce_motion,
        );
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
                let _ = sender.send(Err(format!("启动存储启动线程失败：{error}")));
            }
        }

        let diagnostics = crate::diagnostics::DiagnosticsCenter::new(Arc::clone(&service));
        let knowledge = crate::knowledge::KnowledgeCenter::new(Arc::clone(&service));
        let assistant = crate::assistant::AssistantCenter::new(Arc::clone(&service));
        Self {
            page: preferences.page,
            theme: preferences.theme.mode,
            accent_rgb: preferences.theme.accent_rgb,
            reduce_motion: preferences.reduce_motion,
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
            pending_stop_after_etw_start: false,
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
            last_status_text: "正在打开追踪历史…".to_owned(),
            error_message: None,
            info_message: None,
            monitor_runs: Vec::new(),
            monitor_runs_reply: None,
            monitor_action_reply: None,
            pending_stop_after_metrics_start: false,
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
        if let Some(expiry) = self.data_sources.take_expired_preset_sources() {
            let mut stopped_etw = false;
            let mut stopped_metrics = false;
            let mut queued_etw = false;
            let mut queued_metrics = false;
            match expiry.etw {
                Some(PresetTarget::Session(session_id)) => {
                    let owns_current = self
                        .live_session()
                        .is_none_or(|session| session.session_id == session_id);
                    if owns_current && self.session_action_reply.is_none() {
                        stopped_etw = self.stop_live(session_id);
                    } else if matches!(&self.session_action_reply, Some((SessionAction::Start, _)))
                    {
                        self.pending_stop_after_etw_start = true;
                        queued_etw = true;
                    }
                }
                Some(PresetTarget::PendingStart) => {
                    if matches!(&self.session_action_reply, Some((SessionAction::Start, _))) {
                        self.pending_stop_after_etw_start = true;
                        queued_etw = true;
                    }
                }
                Some(PresetTarget::MonitorRun(_)) | None => {}
            }
            match expiry.metrics {
                Some(PresetTarget::MonitorRun(run_id)) => {
                    let owns_current = self
                        .monitor_runs
                        .iter()
                        .find(|run| run.state == MonitorRunState::Recording)
                        .is_none_or(|run| run.run_id == run_id);
                    if owns_current && self.monitor_action_reply.is_none() {
                        stopped_metrics = self.stop_monitoring(run_id);
                    } else if matches!(
                        &self.monitor_action_reply,
                        Some((MetricRunAction::Start, _))
                    ) {
                        self.pending_stop_after_metrics_start = true;
                        queued_metrics = true;
                    }
                }
                Some(PresetTarget::PendingStart) => {
                    if matches!(
                        &self.monitor_action_reply,
                        Some((MetricRunAction::Start, _))
                    ) {
                        self.pending_stop_after_metrics_start = true;
                        queued_metrics = true;
                    }
                }
                Some(PresetTarget::Session(_)) | None => {}
            }
            let mut message = String::from("预设时长已到。");
            if stopped_etw {
                message.push_str(" 已向其自有的 ETW 采集器发送停止请求。");
            }
            if stopped_metrics {
                message.push_str(" 已向其自有的指标采集器发送停止请求。");
            }
            if queued_etw {
                message.push_str(" ETW 停止请求已排队，将在待处理的启动完成后执行。");
            }
            if queued_metrics {
                message.push_str(" 指标停止请求已排队，将在待处理的启动完成后执行。");
            }
            if !stopped_etw && !stopped_metrics && !queued_etw && !queued_metrics {
                message.push_str(" 此预设启动的采集器均未保持活动状态。");
            }
            self.data_sources.set_action_message(message);
        }
        if let Some(startup) = self.startup.take() {
            match startup.try_recv() {
                Ok(Ok(())) => {
                    self.last_status_text = "存储已就绪 · 正在等待追踪会话".to_owned();
                    self.request_sessions();
                    self.request_monitor_runs();
                    self.initialize_page_entry(self.page);
                }
                Ok(Err(error)) => {
                    self.startup_error = Some(error);
                    self.last_status_text = "存储不可用".to_owned();
                }
                Err(mpsc::TryRecvError::Empty) => self.startup = Some(startup),
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.startup_error = Some("存储启动线程已停止".to_owned());
                    self.last_status_text = "存储不可用".to_owned();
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
                        if let Some(selected_session_id) = self.selected_session_id {
                            if self.page == Page::NetworkLab
                                && self.network_lab.session_id.is_none()
                            {
                                self.network_lab.session_id = Some(selected_session_id);
                                self.reset_network_lab_queries();
                            } else if self.page == Page::FileSystem
                                && self.file_activity_session_id.is_none()
                            {
                                self.file_activity_session_id = Some(selected_session_id);
                                self.reset_file_activity_page();
                                self.request_usn_journal_states();
                            }
                        }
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
                    self.error_message = Some("会话列表线程已停止".to_owned());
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
                    self.error_message = Some("事件查询线程已停止".to_owned());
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
                        self.info_message = Some(format!("会话 {session_id} 的进程分析已完成"));
                    }
                    self.process_analysis_cancel = None;
                }
                Ok(Err(error)) => {
                    if self.selected_session_id == Some(session_id) {
                        self.error_message =
                            Some(format!("会话 {session_id} 的进程分析失败：{error}"));
                    }
                    self.process_analysis_cancel = None;
                }
                Err(mpsc::TryRecvError::Empty) => {
                    self.process_analysis_reply = Some((session_id, reply));
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    if self.selected_session_id == Some(session_id) {
                        self.error_message = Some("进程分析线程已停止".to_owned());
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
                    self.error_message = Some("进程实例查询线程已停止".to_owned());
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
                    self.error_message = Some("关系查询线程已停止".to_owned());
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
                    self.error_message = Some("进程启动突发查询线程已停止".to_owned());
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
                    self.error_message = Some("未匹配退出查询线程已停止".to_owned());
                }
            }
        }

        if let Some((generation, append, reply)) = self.file_activity_reply.take() {
            match reply.try_recv() {
                Ok(Ok(activities)) if generation == self.file_activity_generation => {
                    let received = activities.len();
                    let fetched_cursor = activities.last().map(|activity| FileActivityCursor {
                        timestamp: activity.event.timestamp,
                        activity_id: activity.activity_id,
                    });
                    if append {
                        self.file_activity.extend(activities);
                        // Newest-first retained window: keep the newest rows and
                        // advance the cursor from the fetched page so loading
                        // older pages cannot stall on the cache cap.
                        if self.file_activity.len() > MAX_RETAINED_FILE_ACTIVITY {
                            self.file_activity.truncate(MAX_RETAINED_FILE_ACTIVITY);
                        }
                        self.file_activity_cursor = fetched_cursor;
                        self.file_activity_has_more = received == FILE_ACTIVITY_PAGE_SIZE;
                    } else {
                        // Periodic refresh merges the newest page into the
                        // retained window. If the fetched page cannot reach the
                        // retained head, reset to the fetched window and leave
                        // has_more set so "load older" backfills the gap.
                        let existing_has_more = self.file_activity_has_more;
                        let has_more = apply_newest_first_refresh(
                            &mut self.file_activity,
                            activities,
                            MAX_RETAINED_FILE_ACTIVITY,
                            received == FILE_ACTIVITY_PAGE_SIZE,
                            existing_has_more,
                            RefreshPageKey::file_activity,
                        );
                        self.file_activity_has_more = has_more;
                        self.file_activity_cursor =
                            self.file_activity
                                .last()
                                .map(|activity| FileActivityCursor {
                                    timestamp: activity.event.timestamp,
                                    activity_id: activity.activity_id,
                                });
                    }
                    if self.selected_file_activity_id.is_none_or(|selected| {
                        !self
                            .file_activity
                            .iter()
                            .any(|activity| activity.activity_id == selected)
                    }) {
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
                    self.error_message = Some("文件活动查询线程已停止".to_owned());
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
                    self.error_message = Some("文件排行查询线程已停止".to_owned());
                }
            }
        }

        if let Some(reply) = self.usn_journal_states_reply.take() {
            match reply.try_recv() {
                Ok(Ok(states)) => self.usn_journal_states = states,
                Ok(Err(error)) => self.error_message = Some(error.to_string()),
                Err(mpsc::TryRecvError::Empty) => self.usn_journal_states_reply = Some(reply),
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.error_message = Some("USN 日志状态查询线程已停止".to_owned());
                }
            }
        }

        if let Some(reply) = self.usn_journal_sync_reply.take() {
            match reply.try_recv() {
                Ok(Ok(result)) => {
                    self.info_message = Some(format!(
                        "日志批次读取完成 · 已解析 {} 条记录 · 已插入 {} 条观测{}",
                        result.parsed_records,
                        result.inserted_events,
                        if result.gap_detected {
                            " · 检测到连续性缺口"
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
                    self.error_message = Some("USN 日志同步线程已停止".to_owned());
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
                            self.error_message =
                                Some(format!("源事件 {event_id} 在会话 {session_id} 中已不可用"));
                        }
                    }
                }
                Ok(Err(error)) => {
                    self.error_message = Some(format!("加载源事件 {event_id} 失败：{error}"));
                }
                Err(mpsc::TryRecvError::Empty) => {
                    self.event_lookup_reply = Some((session_id, event_id, reply));
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.error_message = Some("源事件查找线程已停止".to_owned());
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
                    if matches!(action, SessionAction::Start) {
                        let started_session_id = session.session_id;
                        if self.pending_stop_after_etw_start {
                            self.pending_stop_after_etw_start = false;
                            self.data_sources.cancel_pending_preset_etw();
                            let _ = self.stop_live(started_session_id);
                        } else {
                            let _ = self
                                .data_sources
                                .bind_preset_etw_session(started_session_id);
                        }
                    }
                    self.info_message = Some(match action {
                        SessionAction::Start => {
                            format!("已为会话 {} 启动实时 ETW 采集", session.session_id)
                        }
                        SessionAction::Stop(session_id) => {
                            format!("实时 ETW 采集会话 {session_id} 已停止并刷新")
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
                        self.pending_stop_after_etw_start = false;
                        self.data_sources.cancel_pending_preset_etw();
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
                    self.error_message = Some("会话操作线程已停止".to_owned());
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
                    self.error_message = Some("监控历史线程已停止".to_owned());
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
                            // `start_metric_run` confirms a worker exists, not
                            // that each Windows counter source returned data.
                            // Keep the groups Starting until persisted samples
                            // establish their individual health.
                        }
                        MetricRunAction::Stop(_) => {
                            for id in status_ids {
                                self.data_sources.mark_stopped(id);
                            }
                        }
                    }
                    if matches!(action, MetricRunAction::Start) {
                        let started_run_id = run.run_id;
                        if self.pending_stop_after_metrics_start {
                            self.pending_stop_after_metrics_start = false;
                            self.data_sources.cancel_pending_preset_metrics();
                            let _ = self.stop_monitoring(started_run_id);
                        } else {
                            let _ = self.data_sources.bind_preset_metrics_run(started_run_id);
                        }
                    }
                    // Apply the authoritative start/stop reply optimistically and
                    // discard any older list reply so a stale snapshot cannot hide
                    // the new run and re-enable a duplicate Start button.
                    if let Some(existing) = self
                        .monitor_runs
                        .iter_mut()
                        .find(|entry| entry.run_id == run.run_id)
                    {
                        *existing = run.clone();
                    } else {
                        self.monitor_runs.insert(0, run.clone());
                    }
                    self.monitor_runs_reply = None;
                    self.info_message = Some(match action {
                        MetricRunAction::Start => {
                            format!(
                                "系统监控任务已启动 · 运行 {} · 正在等待各数据源首轮实测",
                                run.run_id
                            )
                        }
                        MetricRunAction::Stop(run_id) => {
                            format!("系统监控已停止 · 运行 {run_id}")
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
                        self.pending_stop_after_metrics_start = false;
                        self.data_sources.cancel_pending_preset_metrics();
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
                    self.error_message = Some("监控操作线程已停止".to_owned());
                }
            }
        }

        if let Some(reply) = self.metric_samples_reply.take() {
            match reply.try_recv() {
                Ok(Ok(mut samples)) => {
                    samples.reverse();
                    let changed = samples != self.metric_samples;
                    if self.selected_monitor_run_id.is_some_and(|run_id| {
                        self.monitor_runs.iter().any(|run| {
                            run.run_id == run_id && run.state == MonitorRunState::Recording
                        })
                    }) {
                        self.data_sources.update_metric_sample_status(&samples);
                    }
                    self.metric_samples = samples;
                    self.metric_query_loaded = true;
                    if changed {
                        self.performance_sample_generation =
                            self.performance_sample_generation.wrapping_add(1);
                    }
                }
                Ok(Err(error)) => {
                    self.metric_query_loaded = true;
                    self.error_message = Some(error.to_string());
                }
                Err(mpsc::TryRecvError::Empty) => self.metric_samples_reply = Some(reply),
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.metric_query_loaded = true;
                    self.error_message = Some("指标历史线程已停止".to_owned());
                }
            }
        }

        if let Some(reply) = self.process_metric_samples_reply.take() {
            match reply.try_recv() {
                Ok(Ok(mut samples)) => {
                    samples.reverse();
                    let changed = samples != self.process_metric_samples;
                    self.process_metric_samples = samples;
                    self.process_metric_query_loaded = true;
                    if changed {
                        self.performance_sample_generation =
                            self.performance_sample_generation.wrapping_add(1);
                    }
                }
                Ok(Err(error)) => {
                    self.process_metric_query_loaded = true;
                    self.error_message = Some(error.to_string());
                }
                Err(mpsc::TryRecvError::Empty) => {
                    self.process_metric_samples_reply = Some(reply);
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.process_metric_query_loaded = true;
                    self.error_message = Some("筛选后的进程指标查询已停止".to_owned());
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
                    self.info_message = Some(format!("性能分析已导出到本地 {}", path.display()))
                }
                Ok(Err(error)) => self.error_message = Some(error),
                Err(mpsc::TryRecvError::Empty) => self.performance_export_reply = Some(reply),
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.error_message = Some("性能导出线程已停止".to_owned());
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
                    .set_action_message("指标历史保留策略已更新。"),
                Ok(Err(error)) => self
                    .data_sources
                    .set_action_message(format!("无法更新指标保留策略：{error}")),
                Err(mpsc::TryRecvError::Empty) => self.retention_reply = Some(reply),
                Err(mpsc::TryRecvError::Disconnected) => self
                    .data_sources
                    .set_action_message("指标保留线程已停止且未返回结果。"),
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
            Page::DataSources | Page::SystemMonitor | Page::NetworkLab | Page::PerformanceLab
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
        // Keep active collection and in-flight work responsive while avoiding
        // a permanent 10 FPS redraw loop when the desktop is idle. Periodic
        // refreshes still run from the elapsed-time checks above.
        let active_work = self.startup.is_some()
            || self.command_open
            || self.session_action_reply.is_some()
            || self.monitor_action_reply.is_some()
            || self.performance_analysis_task.is_some()
            || self.events_reply.is_some()
            || self.metric_samples_reply.is_some()
            || self.process_metric_samples_reply.is_some()
            || self.live_session().is_some()
            || self
                .monitor_runs
                .iter()
                .any(|run| run.state == MonitorRunState::Recording);
        context.request_repaint_after(if active_work {
            Duration::from_millis(100)
        } else {
            Duration::from_millis(500)
        });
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
                    self.error_message =
                        Some(format!("PID 筛选条件必须是无符号 32 位整数：{error}"));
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
            self.error_message = Some("请先选择追踪会话再进行诊断分析".to_owned());
            return;
        };
        let cancellation = Arc::new(AtomicBool::new(false));
        let worker_cancellation = Arc::clone(&cancellation);
        let Some(result) = self.with_service(|service| {
            service.analyze_process_session(session_id, worker_cancellation)
        }) else {
            self.error_message = Some("存储尚未就绪，无法执行进程分析".to_owned());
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
            self.info_message = Some("已请求取消进程分析".to_owned());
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
                .map_err(|error| format!("PID 筛选条件必须是无符号 32 位整数：{error}"))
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

    /// Cancel any in-flight analysis and discard session-scoped analysis state.
    fn clear_analysis_state(&mut self) {
        if let Some(cancellation) = self.process_analysis_cancel.take() {
            cancellation.store(true, Ordering::Relaxed);
        }
        self.process_analysis_reply = None;
        self.analysis_summary = None;
        self.reset_analysis_pages();
        self.selected_source_event_id = None;
        self.source_event_detail = None;
        self.event_lookup_reply = None;
    }

    /// Discard metric samples/replies before switching runs, windows, or evidence.
    fn reset_metric_view(&mut self) {
        self.metric_samples_reply = None;
        self.process_metric_samples_reply = None;
        self.metric_samples.clear();
        self.process_metric_samples.clear();
        self.metric_query_loaded = false;
        self.process_metric_query_loaded = false;
        self.invalidate_performance_analysis();
    }

    /// Switch the selected session while cleaning up stale analysis state.
    fn switch_analysis_session(&mut self, session_id: i64) {
        if self.selected_session_id != Some(session_id) {
            self.clear_analysis_state();
            self.selected_session_id = Some(session_id);
        }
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
            self.error_message = Some("存储尚未就绪，无法查找源事件".to_owned());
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
                    self.error_message = Some("网络进程筛选条件必须为数字 PID".to_owned());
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
                self.error_message = Some("无法排队网络事件历史查询".to_owned());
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
                self.error_message = Some("无法排队 TCP 连接历史查询".to_owned());
            }
        }

        if !append {
            // The storage ranking query has no PID predicate in this version;
            // request a wider set when filtering so the selected PID is not
            // hidden behind the default top-50 cap, then filter client-side.
            let ranking_limit = if process_id.is_some() {
                tracelens_storage::MAX_QUERY_PAGE_SIZE
            } else {
                NETWORK_RANKING_LIMIT
            };
            let ranking_query = NetworkProcessRankingQuery {
                session_id,
                from,
                through: Some(through),
                limit: ranking_limit,
            };
            if let Some(Ok(reply)) =
                self.with_service(|service| service.query_network_process_ranking(ranking_query))
            {
                self.network_lab.ranking_reply = Some(reply);
            } else {
                self.error_message = Some("无法排队网络进程排行查询".to_owned());
            }
            if let Some(session_id) = session_id {
                if self.network_lab.collection_stats_reply.is_none() {
                    if let Some(Ok(reply)) = self
                        .with_service(|service| service.network_collection_statistics(session_id))
                    {
                        self.network_lab.collection_stats_reply = Some(reply);
                    } else {
                        self.error_message = Some("无法查询网络采集统计".to_owned());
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
                    self.error_message = Some("无法排队网络异常分析".to_owned());
                }
            }
        }
    }

    fn poll_network_lab(&mut self) {
        if let Some((append, reply)) = self.network_lab.event_reply.take() {
            match reply.try_recv() {
                Ok(Ok(events)) => {
                    let count = events.len();
                    let fetched_cursor = events.last().map(|event| NetworkEventCursor {
                        timestamp: event.event.timestamp,
                        network_event_id: event.network_event_id,
                    });
                    if append {
                        self.network_lab.events.extend(events);
                        if self.network_lab.events.len() > MAX_ANALYSIS_ROWS {
                            // Newest-first list: drop newest retained rows so
                            // appended older pages stay visible and the cursor
                            // advances past the fetched page.
                            let excess = self.network_lab.events.len() - MAX_ANALYSIS_ROWS;
                            self.network_lab.events.drain(..excess);
                        }
                        self.network_lab.event_cursor = fetched_cursor;
                        self.network_lab.events_has_more = count == NETWORK_PAGE_SIZE;
                    } else {
                        let existing_has_more = self.network_lab.events_has_more;
                        let has_more = apply_newest_first_refresh(
                            &mut self.network_lab.events,
                            events,
                            MAX_ANALYSIS_ROWS,
                            count == NETWORK_PAGE_SIZE,
                            existing_has_more,
                            RefreshPageKey::network_event,
                        );
                        self.network_lab.events_has_more = has_more;
                        self.network_lab.event_cursor =
                            self.network_lab
                                .events
                                .last()
                                .map(|event| NetworkEventCursor {
                                    timestamp: event.event.timestamp,
                                    network_event_id: event.network_event_id,
                                });
                    }
                }
                Ok(Err(error)) => self.error_message = Some(error.to_string()),
                Err(mpsc::TryRecvError::Empty) => {
                    self.network_lab.event_reply = Some((append, reply))
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.error_message = Some("网络事件查询线程已停止".to_owned())
                }
            }
        }
        if let Some((append, reply)) = self.network_lab.connection_reply.take() {
            match reply.try_recv() {
                Ok(Ok(connections)) => {
                    let count = connections.len();
                    let fetched_cursor =
                        connections
                            .last()
                            .map(|connection| NetworkConnectionCursor {
                                first_observed_at: connection.first_observed_at,
                                network_connection_row_id: connection.network_connection_row_id,
                            });
                    if append {
                        self.network_lab.connections.extend(connections);
                        if self.network_lab.connections.len() > MAX_ANALYSIS_ROWS {
                            let excess = self.network_lab.connections.len() - MAX_ANALYSIS_ROWS;
                            self.network_lab.connections.drain(..excess);
                        }
                        self.network_lab.connection_cursor = fetched_cursor;
                        self.network_lab.connections_has_more = count == NETWORK_PAGE_SIZE;
                    } else {
                        let existing_has_more = self.network_lab.connections_has_more;
                        let has_more = apply_newest_first_refresh(
                            &mut self.network_lab.connections,
                            connections,
                            MAX_ANALYSIS_ROWS,
                            count == NETWORK_PAGE_SIZE,
                            existing_has_more,
                            RefreshPageKey::network_connection,
                        );
                        self.network_lab.connections_has_more = has_more;
                        self.network_lab.connection_cursor =
                            self.network_lab.connections.last().map(|connection| {
                                NetworkConnectionCursor {
                                    first_observed_at: connection.first_observed_at,
                                    network_connection_row_id: connection.network_connection_row_id,
                                }
                            });
                    }
                }
                Ok(Err(error)) => self.error_message = Some(error.to_string()),
                Err(mpsc::TryRecvError::Empty) => {
                    self.network_lab.connection_reply = Some((append, reply))
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.error_message = Some("网络连接查询线程已停止".to_owned())
                }
            }
        }
        if let Some(reply) = self.network_lab.ranking_reply.take() {
            match reply.try_recv() {
                Ok(Ok(ranking)) => self.network_lab.ranking = ranking,
                Ok(Err(error)) => self.error_message = Some(error.to_string()),
                Err(mpsc::TryRecvError::Empty) => self.network_lab.ranking_reply = Some(reply),
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.error_message = Some("网络进程排行查询线程已停止".to_owned())
                }
            }
        }
        if let Some(reply) = self.network_lab.anomaly_reply.take() {
            match reply.try_recv() {
                Ok(Ok(anomalies)) => self.network_lab.anomalies = Some(anomalies),
                Ok(Err(error)) => self.error_message = Some(error.to_string()),
                Err(mpsc::TryRecvError::Empty) => self.network_lab.anomaly_reply = Some(reply),
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.error_message = Some("网络异常查询线程已停止".to_owned())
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
                    self.error_message = Some("网络采集统计查询线程已停止".to_owned())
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
                    self.error_message = Some(format!("进程 PID 筛选条件无效：{error}"));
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
        // A running analysis for the same logical inputs finishes without being
        // cancelled by periodic sample refreshes. Cancellation is sticky until
        // an explicit user action changes the inputs or presses Refresh.
        if self
            .performance_analysis_task
            .as_ref()
            .is_some_and(|task| task.key.same_inputs(&key))
            || self
                .performance_analysis_cancelled
                .as_ref()
                .is_some_and(|cancelled| cancelled.same_inputs(&key))
            || self
                .performance_analysis
                .as_ref()
                .is_some_and(|(loaded_key, _)| *loaded_key == key)
        {
            return;
        }
        if let Some(task) = self.performance_analysis_task.take() {
            task.cancellation.cancel();
        }
        if self
            .performance_analysis
            .as_ref()
            .is_some_and(|(loaded_key, _)| !loaded_key.same_inputs(&key))
        {
            self.performance_analysis = None;
        }
        if self
            .performance_analysis_cancelled
            .as_ref()
            .is_some_and(|cancelled| !cancelled.same_inputs(&key))
        {
            self.performance_analysis_cancelled = None;
        }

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
            Err(error) => self.error_message = Some(format!("启动后台性能分析失败：{error}")),
        }
    }

    fn poll_performance_analysis(&mut self) {
        let Some(task) = self.performance_analysis_task.take() else {
            return;
        };
        if task.cancellation.is_cancelled() {
            return;
        }
        let current_matches_logical = self
            .performance_request_key()
            .is_some_and(|current| current.same_inputs(&task.key));
        match task.reply.try_recv() {
            Ok(Ok(result)) => {
                if current_matches_logical {
                    // Keep this result as the latest completed summary even if a
                    // newer sample generation arrived meanwhile; the next frame
                    // starts a non-cancelling replacement analysis.
                    self.performance_analysis = Some((task.key, result));
                }
            }
            Ok(Err(error)) => {
                if error != PerformanceError::Cancelled.to_string() && current_matches_logical {
                    self.error_message = Some(format!("性能分析失败：{error}"));
                }
            }
            Err(mpsc::TryRecvError::Empty) => {
                self.performance_analysis_task = Some(task);
            }
            Err(mpsc::TryRecvError::Disconnected) => {
                if current_matches_logical {
                    self.error_message = Some("性能分析线程已停止".to_owned());
                }
            }
        }
    }

    fn cancel_performance_analysis(&mut self) {
        if let Some(task) = self.performance_analysis_task.take() {
            self.performance_analysis_cancelled = Some(task.key);
            task.cancellation.cancel();
            self.performance_analysis = None;
            self.info_message = Some("已请求取消性能分析".to_owned());
        }
    }

    fn start_performance_export(&mut self, run_id: i64, result: PerformanceLabResult) {
        if self.performance_export_reply.is_some() {
            return;
        }
        let Some(root) = storage_paths().0.parent().map(PathBuf::from) else {
            self.error_message = Some("无法确定本地 TraceLens 数据目录".to_owned());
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
                self.error_message = Some(format!("启动性能导出线程失败：{error}"));
            }
        }
    }

    fn start_monitoring(&mut self) -> PresetStartOutcome {
        if self.monitor_action_reply.is_some() {
            self.data_sources
                .set_action_message("已有采集器启动或停止请求正在处理中。");
            return PresetStartOutcome::AlreadyActive;
        }
        if self
            .monitor_runs
            .iter()
            .any(|run| run.state == MonitorRunState::Recording)
        {
            self.data_sources
                .set_action_message("已有指标采集任务处于活动状态。");
            return PresetStartOutcome::AlreadyActive;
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
                .set_action_message(format!("无法启动指标源：{error}"));
            return PresetStartOutcome::Failed;
        }
        let Some(result) = self.with_service(|service| {
            service.start_metric_run(
                format!("系统监控 {}", format_time(SystemTime::now())),
                create_metric_source,
                config.sampling,
            )
        }) else {
            for id in metric_ids {
                self.data_sources.mark_start_error(id, "存储服务不可用");
            }
            self.data_sources
                .set_action_message("由于存储不可用，无法开始指标采集。");
            return PresetStartOutcome::Failed;
        };
        match result {
            Ok(reply) => {
                self.monitor_action_reply = Some((MetricRunAction::Start, reply));
                PresetStartOutcome::Started
            }
            Err(error) => {
                let message = error.to_string();
                for id in metric_ids {
                    self.data_sources.mark_start_error(id, &message);
                }
                self.data_sources
                    .set_action_message(format!("指标采集无法启动：{message}"));
                self.error_message = Some(message);
                PresetStartOutcome::Failed
            }
        }
    }

    fn stop_monitoring(&mut self, run_id: i64) -> bool {
        if self.monitor_action_reply.is_some() {
            return false;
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
            self.error_message = Some("存储尚未就绪，无法停止指标采集".to_owned());
            return false;
        };
        match result {
            Ok(reply) => {
                self.monitor_action_reply = Some((MetricRunAction::Stop(run_id), reply));
                self.data_sources.clear_preset_metrics_if_owned(run_id);
                true
            }
            Err(error) => {
                self.error_message = Some(error.to_string());
                false
            }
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
        self.request_file_activity_page(false);
        self.request_file_activity_rankings();
    }

    /// Enter the File System page with the session scope synchronized once from
    /// the global selection. Later user filter changes keep their own scope.
    fn enter_file_system_page(&mut self) {
        self.file_activity_session_id = self.selected_session_id;
        self.reset_file_activity_page();
        self.request_usn_journal_states();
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
                .map_err(|error| format!("文件活动 PID 筛选条件必须是无符号 32 位整数：{error}"))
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
            self.error_message =
                Some("请先输入 NTFS 卷根目录（例如 C:\\），再同步其现有日志。".to_owned());
            return;
        }
        let Some(result) =
            self.with_service(|service| service.sync_usn_journal(volume_root.to_owned()))
        else {
            self.error_message = Some("存储尚未就绪，无法同步 USN 日志".to_owned());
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
            self.last_status_text = format!("录制中 · 会话 {}", session.session_id);
        } else {
            self.last_status_text = "空闲 · 无实时采集".to_owned();
        }
    }

    fn live_session(&self) -> Option<&StoredSession> {
        self.sessions
            .iter()
            .find(|session| session.state == SessionState::Recording)
    }

    fn start_live(&mut self) -> PresetStartOutcome {
        if self.session_action_reply.is_some() {
            self.data_sources
                .set_action_message("已有采集器启动或停止请求正在处理中。");
            return PresetStartOutcome::AlreadyActive;
        }
        if self.live_session().is_some() {
            self.data_sources
                .set_action_message("已有实时 ETW 采集处于活动状态。");
            return PresetStartOutcome::AlreadyActive;
        }
        let config = self.data_sources.selected_config();
        let etw_ids = [
            CollectorId::ProcessEtw,
            CollectorId::FileIoEtw,
            CollectorId::NetworkEtw,
        ];
        if !etw_ids.iter().all(|id| config.enabled_sources.contains(id)) {
            self.data_sources
                .set_action_message("所选预设不包含现有的 Process/FileIo/Network 组合 ETW 会话。");
            return PresetStartOutcome::Failed;
        }
        if let Err(error) = self.data_sources.begin_sources_start(&etw_ids) {
            self.data_sources
                .set_action_message(format!("无法启动 ETW 源：{error}"));
            return PresetStartOutcome::Failed;
        }
        let Some(result) = self.with_service(|service| {
            service.start_live_session_with_queue_capacity(
                format!("实时采集 {}", format_time(SystemTime::now())),
                config.queue_capacity,
            )
        }) else {
            for id in etw_ids {
                self.data_sources.mark_start_error(id, "存储服务不可用");
            }
            self.data_sources
                .set_action_message("由于存储不可用，无法开始实时 ETW 采集。");
            return PresetStartOutcome::Failed;
        };
        match result {
            Ok(reply) => {
                self.session_action_reply = Some((SessionAction::Start, reply));
                PresetStartOutcome::Started
            }
            Err(error) => {
                let message = error.to_string();
                for id in etw_ids {
                    self.data_sources.mark_start_error(id, &message);
                }
                self.data_sources
                    .set_action_message(format!("实时 ETW 采集无法启动：{message}"));
                self.error_message = Some(message);
                PresetStartOutcome::Failed
            }
        }
    }

    fn stop_live(&mut self, session_id: i64) -> bool {
        if self.session_action_reply.is_some() {
            return false;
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
            self.error_message = Some("存储尚未就绪，无法停止实时采集".to_owned());
            return false;
        };
        match result {
            Ok(reply) => {
                self.session_action_reply = Some((SessionAction::Stop(session_id), reply));
                self.data_sources.clear_preset_etw_if_owned(session_id);
                true
            }
            Err(error) => {
                self.error_message = Some(error.to_string());
                false
            }
        }
    }

    fn start_selected_preset(&mut self) {
        let config = self.data_sources.selected_config();
        if let Err(error) = config.validate() {
            self.data_sources
                .set_action_message(format!("预设配置无效：{error}"));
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
        let mut started_groups = Vec::new();
        let mut notes = Vec::new();
        if needs_etw {
            match self.start_live() {
                PresetStartOutcome::Started => {
                    self.data_sources.arm_preset_etw(config.duration);
                    started_groups.push("ETW");
                }
                PresetStartOutcome::AlreadyActive | PresetStartOutcome::Failed => {
                    if let Some(message) = self.data_sources.action_message() {
                        notes.push(message.to_owned());
                    }
                }
            }
        }
        if needs_metrics {
            match self.start_monitoring() {
                PresetStartOutcome::Started => {
                    self.data_sources.arm_preset_metrics(config.duration);
                    started_groups.push("指标采集");
                }
                PresetStartOutcome::AlreadyActive | PresetStartOutcome::Failed => {
                    if let Some(message) = self.data_sources.action_message() {
                        notes.push(message.to_owned());
                    }
                }
            }
        }
        if let Some(retention) = config.history_retention
            && self.retention_reply.is_none()
            && let Some(result) =
                self.with_service(|service| service.set_metric_retention(Some(retention)))
        {
            match result {
                Ok(reply) => self.retention_reply = Some(reply),
                Err(error) => notes.push(format!("无法配置指标保留策略：{error}")),
            }
        }
        if started_groups.is_empty() {
            let mut message = format!(
                "预设 {} 未启动任何新的采集器。现有采集器及其时长计时器保持不变。",
                config.preset.label()
            );
            for note in notes {
                message.push(' ');
                message.push_str(&note);
            }
            self.data_sources.set_action_message(message);
        } else {
            let mut message = format!(
                "已请求预设 {}。已启动 {}。ETW 与指标采集线程仍独立管理。USN 按需运行。",
                config.preset.label(),
                started_groups.join(" 和 ")
            );
            for note in notes {
                message.push(' ');
                message.push_str(&note);
            }
            self.data_sources.set_action_message(message);
        }
    }

    fn stop_selected_preset(&mut self) {
        let mut stopped_any = false;
        let mut already_stopping = false;
        let mut queued_any = false;

        let etw_target = self
            .live_session()
            .map(|session| session.session_id)
            .or_else(|| self.data_sources.owned_preset_etw_session_id());
        let etw_pending_start =
            matches!(&self.session_action_reply, Some((SessionAction::Start, _)));
        let etw_pending_stop = matches!(
            &self.session_action_reply,
            Some((SessionAction::Stop(_), _))
        );
        if let Some(session_id) = etw_target {
            if self.stop_live(session_id) {
                stopped_any = true;
            } else if etw_pending_start {
                self.pending_stop_after_etw_start = true;
                queued_any = true;
            } else if etw_pending_stop {
                already_stopping = true;
            }
        } else if etw_pending_start {
            self.pending_stop_after_etw_start = true;
            queued_any = true;
        }

        let metrics_target = self
            .monitor_runs
            .iter()
            .find(|run| run.state == MonitorRunState::Recording)
            .map(|run| run.run_id)
            .or_else(|| self.data_sources.owned_preset_metrics_run_id());
        let metrics_pending_start = matches!(
            &self.monitor_action_reply,
            Some((MetricRunAction::Start, _))
        );
        let metrics_pending_stop = matches!(
            &self.monitor_action_reply,
            Some((MetricRunAction::Stop(_), _))
        );
        if let Some(run_id) = metrics_target {
            if self.stop_monitoring(run_id) {
                stopped_any = true;
            } else if metrics_pending_start {
                self.pending_stop_after_metrics_start = true;
                queued_any = true;
            } else if metrics_pending_stop {
                already_stopping = true;
            }
        } else if metrics_pending_start {
            self.pending_stop_after_metrics_start = true;
            queued_any = true;
        }

        if queued_any {
            self.data_sources
                .set_action_message("已请求停止；待处理的采集器启动完成后将立即停止。");
        } else if stopped_any {
            self.data_sources
                .set_action_message("已向活动的 ETW 与指标采集器发送停止请求。");
        } else if already_stopping {
            self.data_sources
                .set_action_message("采集器停止请求已在处理中。");
        } else {
            self.data_sources
                .set_action_message("没有需要发送停止请求的活动采集器。");
        }
    }

    fn render_header(&mut self, ui: &mut egui::Ui) {
        let palette = Palette::for_ui(ui);
        let reduce_motion = self.reduce_motion;
        let active = self.live_session().is_some();
        ui.horizontal(|ui| {
            let _ = paint_icon(ui, page_icon(self.page), 16.0, palette.accent);
            ui.add(Label::new(
                display_text(self.page.label(), 15.0).color(palette.text),
            ));
            ui.add_space(6.0);
            let _ = live_dot(ui, active, reduce_motion);
            let status_color = if active {
                palette.text
            } else {
                palette.text_secondary
            };
            ui.add(Label::new(body_small(&self.last_status_text).color(status_color)).truncate());
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if active {
                    let session_id = self.live_session().map(|session| session.session_id);
                    let can_stop = self.session_action_reply.is_none();
                    if ui
                        .add_enabled_ui(can_stop, |ui| {
                            secondary_button_icon(ui, IconKind::Stop, "停止采集")
                        })
                        .inner
                        .clicked()
                        && let Some(session_id) = session_id
                    {
                        self.stop_live(session_id);
                    }
                } else {
                    let can_start = self.has_service() && self.session_action_reply.is_none();
                    if ui
                        .add_enabled_ui(can_start, |ui| {
                            primary_button_icon(ui, IconKind::Play, "开始 ETW 深度追踪")
                        })
                        .inner
                        .clicked()
                    {
                        self.start_live();
                    }
                }
                ui.add_space(6.0);
                if ghost_button_icon(ui, IconKind::Search, "搜索页面").clicked() {
                    self.open_command_palette();
                }
                let _ = keycap(ui, "K");
                let _ = keycap(ui, "Ctrl");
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
        self.initialize_page_entry(page);
    }

    /// Destination-page initialization shared by interactive navigation and the
    /// restored page after storage becomes ready.
    fn initialize_page_entry(&mut self, page: Page) {
        if matches!(
            page,
            Page::ProcessExplorer | Page::EventExplorer | Page::Timeline
        ) {
            self.reset_event_page();
        } else if page == Page::FileSystem {
            self.enter_file_system_page();
        } else if page == Page::NetworkLab {
            self.network_lab.session_id = self.selected_session_id;
            self.reset_network_lab_queries();
            self.request_monitor_runs();
            self.request_metric_samples();
        } else if matches!(page, Page::SystemMonitor | Page::PerformanceLab) {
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
        let palette = Palette::for_ui(ui);
        let reduce_motion = self.reduce_motion;
        let active = self.live_session().is_some();
        let source_text = if active {
            "实时 Windows ETW"
        } else if self.sessions.is_empty() {
            "暂无追踪会话"
        } else {
            "SQLite 追踪历史"
        };
        ui.add_space(2.0);
        ui.horizontal(|ui| {
            let _ = paint_icon(ui, IconKind::Activity, 19.0, palette.accent);
            ui.add_space(1.0);
            ui.add(Label::new(
                display_text("TraceLens", 19.0).strong().color(palette.text),
            ));
        });
        ui.add(Label::new(
            section_label("系统可观测性与诊断").color(palette.text_muted),
        ));
        ui.add_space(6.0);
        let bottom_reserve = 82.0;
        let nav_height = (ui.available_height() - bottom_reserve).max(150.0);
        egui::ScrollArea::vertical()
            .id_salt("navigation_scroll")
            .max_height(nav_height)
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 1.0;
                for (group, pages) in Page::GROUPS {
                    ui.add_space(2.0);
                    ui.add(Label::new(section_label(group).color(palette.text_muted)));
                    ui.add_space(0.0);
                    for &(page, label, _) in pages {
                        if nav_item(ui, page_icon(page), label, self.page == page, reduce_motion)
                            .clicked()
                        {
                            self.navigate_to(page);
                        }
                    }
                    ui.add_space(0.0);
                }
            });
        ui.with_layout(egui::Layout::bottom_up(egui::Align::Min), |ui| {
            ui.add(Label::new(
                body_small(format!("追踪源 · {source_text}")).color(palette.text_muted),
            ));
            ui.add_space(1.0);
            ui.horizontal(|ui| {
                let _ = live_signal(ui, active, reduce_motion);
                ui.add(Label::new(
                    body_small(if active {
                        "实时信号 · 采集中"
                    } else {
                        "实时信号 · 空闲"
                    })
                    .color(if active {
                        palette.success
                    } else {
                        palette.text_secondary
                    }),
                ));
            });
            if self.sessions.is_empty() && self.has_service() {
                ui.add_space(1.0);
                ui.add(Label::new(
                    muted("尚未加载测试数据。").color(palette.text_muted),
                ));
            }
            ui.add_space(3.0);
            divider(ui);
        });
    }

    fn handle_global_shortcuts(&mut self, context: &egui::Context) {
        // Consume the shortcut before child widgets render. A focused TextEdit
        // otherwise also handles Ctrl+K as "delete to end of paragraph".
        if context.input_mut(|input| input.consume_key(egui::Modifiers::COMMAND, egui::Key::K)) {
            self.open_command_palette();
        }
    }

    fn close_command_palette(&mut self, context: &egui::Context) {
        self.command_open = false;
        self.command_focus_requested = false;
        context.memory_mut(|memory| {
            memory.surrender_focus(egui::Id::unique("command_palette_search"));
        });
    }

    fn render_command_palette(&mut self, context: &egui::Context) {
        if !self.command_open {
            return;
        }
        let palette = Palette::for_ctx(context);
        let style = context.global_style();
        let modal_frame = egui::Frame::popup(&style)
            .fill(palette.panel)
            .stroke(egui::Stroke::new(1.0, palette.border))
            .corner_radius(egui::CornerRadius::same(RADIUS_CARD))
            .inner_margin(egui::Margin::same(16))
            .shadow(egui::Shadow {
                offset: [0, 10],
                blur: 28,
                spread: 0,
                color: palette.shadow,
            });
        let search_id = egui::Id::unique("command_palette_search");
        let mut selected = None;
        let mut close_requested = false;
        let modal_response = egui::Modal::new(egui::Id::unique("command_palette"))
            .backdrop_color(palette.overlay)
            .frame(modal_frame)
            .show(context, |ui| {
                ui.set_min_width(440.0);
                ui.set_max_width(440.0);
                ui.horizontal(|ui| {
                    let _ = paint_icon(ui, IconKind::Search, 16.0, palette.text_secondary);
                    ui.add(Label::new(
                        display_text("搜索页面", 16.0).strong().color(palette.text),
                    ));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if icon_button(ui, IconKind::Close, "关闭").clicked() {
                            close_requested = true;
                        }
                        let _ = keycap(ui, "K");
                        let _ = keycap(ui, "Ctrl");
                    });
                });
                ui.add_space(8.0);
                let search_had_focus = ui.memory(|memory| memory.has_focus(search_id));
                let search =
                    palette_search_field(ui, search_id, &mut self.command_query, "输入页面名称…");
                if self.command_focus_requested {
                    search.request_focus();
                    self.command_focus_requested = false;
                }
                // Compute matches after the TextEdit so text typed and Enter
                // pressed in the same frame activate results for the new query.
                let matches = Page::search(&self.command_query);
                let enter = ui.input(|input| input.key_pressed(egui::Key::Enter));
                let activate_first =
                    search_had_focus && search.lost_focus() && enter && !matches.is_empty();
                ui.add_space(8.0);
                egui::ScrollArea::vertical()
                    .id_salt("command_palette_results")
                    .max_height(320.0)
                    .show(ui, |ui| {
                        if matches.is_empty() {
                            ui.add_space(4.0);
                            ui.add(Label::new(
                                body("没有匹配的页面").color(palette.text_secondary),
                            ));
                            return;
                        }
                        for (index, (page, label, _)) in matches.iter().enumerate() {
                            let result =
                                palette_result_row(ui, page_icon(*page), label, index == 0);
                            if result.clicked() || (activate_first && index == 0) {
                                selected = Some(*page);
                            }
                        }
                    });
            });
        if modal_response.should_close() {
            close_requested = true;
        }
        if let Some(page) = selected {
            self.close_command_palette(context);
            self.navigate_to(page);
        } else if close_requested {
            self.close_command_palette(context);
        }
    }

    fn render_recent_pages(&mut self, ui: &mut egui::Ui) {
        let palette = Palette::for_ui(ui);
        let pages = self.recent_pages.clone();
        ui.horizontal_wrapped(|ui| {
            ui.add(Label::new(
                section_label("最近访问").color(palette.text_muted),
            ));
            for page in pages {
                let label = page.label();
                if ghost_button_icon(ui, page_icon(page), label).clicked() {
                    self.navigate_to(page);
                }
            }
            if ghost_button_icon(ui, IconKind::Search, "搜索页面").clicked() {
                self.open_command_palette();
            }
            let _ = keycap(ui, "Ctrl");
            let _ = keycap(ui, "K");
        });
        ui.add_space(4.0);
        divider(ui);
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
                                self.navigate_to(Page::FileSystem);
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
                        self.switch_analysis_session(session_id);
                        self.set_page(Page::AdvancedAnalysis);
                        self.request_source_event(event_id);
                    }
                    EvidenceReference::MetricSample {
                        monitor_run_id,
                        metric_id,
                    } => {
                        self.selected_monitor_run_id = Some(monitor_run_id);
                        self.metric_time_window = TimeWindow::All;
                        self.reset_metric_view();
                        self.set_page(Page::SystemMonitor);
                        self.request_monitor_runs();
                        self.request_metric_samples();
                        self.last_metric_refresh = Instant::now();
                        self.info_message = Some(format!(
                            "已打开运行 {monitor_run_id} 的指标证据 {metric_id}。仅保留有界的最新样本页。"
                        ));
                    }
                    EvidenceReference::FileActivity {
                        session_id,
                        activity_id,
                    } => {
                        if self.selected_session_id != session_id {
                            self.clear_analysis_state();
                            self.selected_session_id = session_id;
                        }
                        self.file_activity_session_id = session_id;
                        self.file_activity_time_window = TimeWindow::SevenDays;
                        self.file_activity_search.clear();
                        self.file_activity_process_filter.clear();
                        self.file_activity_type_filter.clear();
                        self.set_page(Page::FileSystem);
                        self.reset_file_activity_page();
                        self.selected_file_activity_id = Some(activity_id);
                        self.info_message = Some(format!(
                            "已打开文件系统证据引用 {activity_id}。当选中的观测位于有界页面中时，会高亮显示。"
                        ));
                    }
                    EvidenceReference::NetworkEvent {
                        session_id,
                        network_event_id,
                    } => {
                        self.network_lab.session_id = Some(session_id);
                        self.metric_time_window = TimeWindow::SevenDays;
                        self.reset_metric_view();
                        self.set_page(Page::NetworkLab);
                        self.request_monitor_runs();
                        self.request_metric_samples();
                        self.last_metric_refresh = Instant::now();
                        self.reset_network_lab_queries();
                        self.info_message = Some(format!(
                            "已打开网络实验台证据引用 {network_event_id}。事件列表仅限最新一页。"
                        ));
                    }
                    EvidenceReference::Relation {
                        session_id,
                        relation_id,
                    } => {
                        self.switch_analysis_session(session_id);
                        self.set_page(Page::AdvancedAnalysis);
                        self.info_message = Some(format!("已打开关系 {relation_id} 的进程拓扑。"));
                    }
                    EvidenceReference::Rule {
                        task_id,
                        rule_id,
                        version,
                    } => {
                        self.set_page(Page::Diagnostics);
                        self.info_message =
                            Some(format!("规则证据任务 {task_id} · {rule_id} v{version}。"));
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
        let palette = Palette::for_ui(ui);
        let mut close = false;
        let _ = Card::new()
            .padding(egui::Margin::symmetric(16, 12))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    let _ = paint_icon(ui, IconKind::AiAssistant, 16.0, palette.accent);
                    ui.add(Label::new(heading("AI 证据聚焦").color(palette.text)));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ghost_button_icon(ui, IconKind::Close, "清除聚焦").clicked() {
                            close = true;
                        }
                    });
                });
                ui.add_space(6.0);
                kv_row(
                    ui,
                    "时间",
                    record.timestamp_unix_ms.map_or_else(
                        || "时间不可用".to_owned(),
                        |value| format!("{value} ms UTC"),
                    ),
                );
                kv_row(ui, "摘要", record.summary.clone());
                kv_row(ui, "引用", format!("{:?}", record.reference));
                if let Some(metric) = &record.metric {
                    kv_row(
                        ui,
                        "指标详情",
                        format!(
                            "{} · {} {} · {} · 来源 {}",
                            metric.metric_type,
                            metric
                                .value
                                .map_or_else(|| "不可用".to_owned(), |value| format!("{value:.2}")),
                            metric.unit,
                            metric.collection_status,
                            metric.source,
                        ),
                    );
                }
                if let Some(process) = &record.process_instance_id {
                    kv_row(
                        ui,
                        "进程实例",
                        format!(
                            "会话 {} · 启动事件 {}",
                            process.session_id, process.start_event_id
                        ),
                    );
                }
                if let Some(image) = &record.sensitive.process_image {
                    kv_row(ui, "进程映像", image.clone());
                }
                if let Some(command_line) = &record.sensitive.command_line {
                    kv_row(ui, "命令行", command_line.clone());
                }
                if let Some(path) = &record.sensitive.file_path {
                    kv_row(ui, "观测路径", path.clone());
                }
                if let Some(address) = &record.sensitive.local_address {
                    kv_row(ui, "本地端点", address.clone());
                }
                if let Some(address) = &record.sensitive.remote_address {
                    kv_row(ui, "远程端点", address.clone());
                }
            });
        ui.add_space(12.0);
        if close {
            self.assistant_evidence_focus = None;
        }
    }

    fn render_dashboard(&mut self, ui: &mut egui::Ui) {
        let palette = Palette::for_ui(ui);
        let reduce_motion = self.reduce_motion;
        let live = self.live_session().cloned();
        let active = live.is_some();
        let mut refresh_sessions = false;
        let mut browse_events = false;
        let mut quick_start_live = false;
        let mut open_system_monitor = false;
        let mut open_data_sources = false;
        let mut open_diagnostics = false;
        page_header(
            ui,
            "仪表盘",
            "进程追踪与已存储会话的实时概览。",
            |ui| {
                if secondary_button_icon(ui, IconKind::EventExplorer, "浏览事件").clicked() {
                    browse_events = true;
                }
                if secondary_button_icon(ui, IconKind::Refresh, "刷新").clicked() {
                    refresh_sessions = true;
                }
            },
        );
        if refresh_sessions {
            self.request_sessions();
        }

        // The one bold moment: an honest live/idle signal readout.
        let mut start_live_requested = false;
        let mut stop_live_requested: Option<i64> = None;
        let _ = Card::new()
            .padding(egui::Margin::symmetric(24, 20))
            .show(ui, |ui| {
                let palette = Palette::for_ui(ui);
                ui.horizontal(|ui| {
                    let _ = live_dot(ui, active, reduce_motion);
                    ui.add(Label::new(section_label("实时信号").color(if active {
                        palette.success
                    } else {
                        palette.text_muted
                    })));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if let Some(session) = &live {
                            let _ = badge(ui, "Windows ETW", Tone::Success);
                            ui.add(Label::new(
                                mono(format!("#{}", session.session_id))
                                    .color(palette.text_secondary),
                            ));
                        } else {
                            let _ = badge(ui, "无活动会话", Tone::Neutral);
                        }
                    });
                });
                ui.add_space(10.0);
                let total_width = ui.available_width().max(280.0);
                let rail_width = (total_width * 0.34).clamp(220.0, 360.0);
                let left_width = (total_width - rail_width - 24.0).max(220.0);
                ui.horizontal(|ui| {
                    ui.allocate_ui_with_layout(
                        egui::vec2(left_width, 0.0),
                        egui::Layout::top_down(egui::Align::Min),
                        |ui| {
                            ui.add(Label::new(
                                display_text(if active { "录制中" } else { "待机" }, 44.0)
                                    .strong()
                                    .color(if active {
                                        palette.success
                                    } else {
                                        palette.text
                                    }),
                            ));
                            ui.add_space(4.0);
                            if let Some(session) = &live {
                                ui.add(Label::new(
                                    body(format!(
                                        "会话 {} · {}",
                                        session.session_id,
                                        session_display_name(session)
                                    ))
                                    .color(palette.text_secondary),
                                ));
                                ui.add(Label::new(
                                    body_small(
                                        "正在把真实的 Windows 进程与网络事件写入本地 SQLite。",
                                    )
                                    .color(palette.text_muted),
                                ));
                            } else {
                                ui.add(Label::new(
                                    body("当前没有活动的实时 ETW 会话。")
                                        .color(palette.text_secondary),
                                ));
                                ui.add(Label::new(
                                    body_small(
                                        "开始 ETW 深度追踪以观测真实的 Windows 进程启动与退出事件。性能指标请到系统监控页面开始监控。",
                                    )
                                        .color(palette.text_muted),
                                ));
                            }
                            ui.add_space(16.0);
                            let submitted = ui_kit::animated_count(
                                ui,
                                ui.make_persistent_id("dashboard_submitted"),
                                self.stats.submitted_events,
                            );
                            let persisted = ui_kit::animated_count(
                                ui,
                                ui.make_persistent_id("dashboard_persisted"),
                                self.stats.persisted_events,
                            );
                            let dropped = ui_kit::animated_count(
                                ui,
                                ui.make_persistent_id("dashboard_dropped"),
                                self.stats.dropped_events,
                            );
                            ui.horizontal_wrapped(|ui| {
                                hero_metric(ui, "已提交", &submitted, palette.text);
                                hero_metric(ui, "已持久化", &persisted, palette.text);
                                hero_metric(
                                    ui,
                                    "已丢弃",
                                    &dropped,
                                    if self.stats.dropped_events > 0 {
                                        palette.warning
                                    } else {
                                        palette.text
                                    },
                                );
                            });
                            ui.add_space(12.0);
                            if active {
                                let can_stop = self.session_action_reply.is_none();
                                if ui
                                    .add_enabled_ui(can_stop, |ui| {
                                        secondary_button_icon(ui, IconKind::Stop, "停止采集")
                                    })
                                    .inner
                                    .clicked()
                                {
                                    stop_live_requested = live.as_ref().map(|s| s.session_id);
                                }
                            } else {
                                let can_start =
                                    self.has_service() && self.session_action_reply.is_none();
                                if ui
                                    .add_enabled_ui(can_start, |ui| {
                                        primary_button_icon(ui, IconKind::Play, "开始 ETW 深度追踪")
                                    })
                                    .inner
                                    .clicked()
                                {
                                    start_live_requested = true;
                                }
                            }
                        },
                    );
                    ui.add_space(24.0);
                    ui.allocate_ui_with_layout(
                        egui::vec2(rail_width, 0.0),
                        egui::Layout::top_down(egui::Align::Min),
                        |ui| {
                            render_dashboard_rail(ui, live.as_ref(), &self.stats, palette);
                        },
                    );
                });
            });
        if start_live_requested {
            self.start_live();
        }
        if let Some(session_id) = stop_live_requested {
            self.stop_live(session_id);
        }

        ui.add_space(14.0);
        let _ = Card::new()
            .padding(egui::Margin::symmetric(18, 14))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    let _ = paint_icon(ui, IconKind::Info, 16.0, palette.accent);
                    ui.add(Label::new(heading("第一次使用？从这里开始").color(palette.text)));
                });
                ui.add_space(4.0);
                ui.add(Label::new(
                    body_small("事件追踪和性能指标监控是两项独立任务。按下面的步骤采集、查看并检查数据源状态。")
                        .color(palette.text_secondary),
                ));
                ui.add_space(10.0);
                ui.columns(3, |columns| {
                    columns[0].add(Label::new(heading("1 · 采集事件").color(palette.text)));
                    columns[0].add(Label::new(
                        body_small("开始 ETW 深度追踪后，执行你想观察的操作。成功接收的事件会保存到本机会话。")
                            .color(palette.text_muted),
                    ));
                    columns[0].add_space(8.0);
                    if columns[0]
                        .add_enabled_ui(!active && self.has_service(), |ui| {
                            primary_button_icon(ui, IconKind::Play, "开始 ETW 追踪")
                        })
                        .inner
                        .clicked()
                    {
                        quick_start_live = true;
                    }

                    columns[1].add(Label::new(heading("2 · 查看记录").color(palette.text)));
                    columns[1].add(Label::new(
                        body_small("在事件浏览器或时间线选择会话，使用时间和进程筛选定位记录。")
                            .color(palette.text_muted),
                    ));
                    columns[1].add_space(8.0);
                    if secondary_button_icon(
                        &mut columns[1],
                        IconKind::EventExplorer,
                        "打开事件浏览器",
                    )
                    .clicked()
                    {
                        browse_events = true;
                    }

                    columns[2].add(Label::new(heading("3 · 看性能指标").color(palette.text)));
                    columns[2].add(Label::new(
                        body_small("CPU、内存、磁盘和网络指标在系统监控中单独启动并选择时间窗口。")
                            .color(palette.text_muted),
                    ));
                    columns[2].add_space(8.0);
                    if secondary_button_icon(
                        &mut columns[2],
                        IconKind::SystemMonitor,
                        "打开系统监控",
                    )
                    .clicked()
                    {
                        open_system_monitor = true;
                    }
                });
                ui.add_space(8.0);
                ui.horizontal_wrapped(|ui| {
                    if ghost_button_icon(ui, IconKind::DataSources, "检查数据源与权限").clicked() {
                        open_data_sources = true;
                    }
                    if ghost_button_icon(ui, IconKind::Diagnostics, "打开诊断").clicked() {
                        open_diagnostics = true;
                    }
                    ui.add(Label::new(
                        muted("采集按钮可用不代表每个 Provider 都已成功运行。请在数据源页查看逐项状态和错误。")
                            .color(palette.text_muted),
                    ));
                });
            });
        if quick_start_live {
            self.start_live();
        }
        if browse_events {
            if let Some(session) = live.as_ref() {
                self.selected_session_id = Some(session.session_id);
            }
            self.set_page(Page::EventExplorer);
            self.reset_event_page();
        }
        if open_system_monitor {
            self.set_page(Page::SystemMonitor);
        }
        if open_data_sources {
            self.set_page(Page::DataSources);
        }
        if open_diagnostics {
            self.set_page(Page::Diagnostics);
        }

        let _ = egui::CollapsingHeader::new("功能地图 · 这几个页面分别做什么？")
            .id_salt("dashboard_feature_map")
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.label("探索 · 时间线、事件浏览器、进程浏览器、文件系统、网络实验台和会话用于查看已采集的记录。先选择会话，再缩小时间范围或按进程筛选。\n诊断 · 诊断页包含场景、规则和任务历史；性能实验室分析已有指标，高级剖析器依赖真实采样数据。\n自动化与智能 · 插件管理器查看本地 WASM 扩展；AI 助手基于采集证据回答，知识库保存诊断历史和报告。外部 AI 请求会先显示数据预览并要求本次授权。\n系统 · 数据源查看能力和运行错误，设置调整主题、强调色和界面选项。");
            });

        ui.add_space(20.0);
        ui.horizontal(|ui| {
            ui.add(Label::new(heading("最近会话").color(palette.text)));
            ui.add(Label::new(
                muted(format!("已加载 {} 个会话", self.sessions.len())).color(palette.text_muted),
            ));
        });
        ui.add_space(8.0);
        if self.sessions.is_empty() {
            if self.sessions_reply.is_some() {
                loading_state(ui, "正在读取已存储会话…");
            } else {
                let can_start = self.has_service() && self.session_action_reply.is_none();
                let mut start = false;
                empty_state_with_action(
                    ui,
                    IconKind::Sessions,
                    "暂无会话",
                    "开始 ETW 深度追踪以创建真实的事件记录，或检查本地追踪存储。性能指标请到系统监控页面开始监控。",
                    |ui| {
                        if ui
                            .add_enabled_ui(can_start, |ui| {
                                primary_button_icon(ui, IconKind::Play, "开始 ETW 深度追踪")
                            })
                            .inner
                            .clicked()
                        {
                            start = true;
                        }
                    },
                );
                if start {
                    self.start_live();
                }
            }
        } else {
            let mut open_session = None;
            let _ = Card::new()
                .padding(egui::Margin::symmetric(10, 8))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    egui::ScrollArea::vertical()
                        .id_salt("dashboard_sessions")
                        .max_height(260.0)
                        .show_rows(ui, 42.0, self.sessions.len().min(8), |ui, rows| {
                            for index in rows {
                                let session = &self.sessions[index];
                                let (response, _) = row_surface(ui, false, 36.0, |ui| {
                                    let _ = state_badge(ui, session.state, reduce_motion);
                                    let name_width =
                                        (ui.available_width() - 420.0).clamp(96.0, 240.0);
                                    truncated_cell(
                                        ui,
                                        name_width,
                                        body_small(session_display_name(session))
                                            .color(palette.text),
                                    );
                                    ui.add(Label::new(
                                        mono(format!("#{}", session.session_id))
                                            .color(palette.text_muted),
                                    ));
                                    ui.add(Label::new(
                                        mono(format!("{} 个事件", session.event_count))
                                            .color(palette.text_secondary),
                                    ));
                                    ui.add(Label::new(
                                        muted(format_time(session.started_at))
                                            .color(palette.text_muted),
                                    ));
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            if ghost_button(ui, "打开").clicked() {
                                                open_session = Some(session.session_id);
                                            }
                                        },
                                    );
                                });
                                if response.clicked() {
                                    open_session = Some(session.session_id);
                                }
                            }
                        });
                });
            if let Some(session_id) = open_session {
                self.selected_session_id = Some(session_id);
                self.set_page(Page::EventExplorer);
                self.reset_event_page();
            }
        }
    }

    fn render_filters(&mut self, ui: &mut egui::Ui) {
        let palette = Palette::for_ui(ui);
        let mut changed = false;
        let _ = Card::new()
            .padding(egui::Margin::symmetric(14, 10))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    ui.add(Label::new(body_small("会话").color(palette.text_secondary)));
                    let selected_name = self
                        .selected_session_id
                        .and_then(|id| {
                            self.sessions
                                .iter()
                                .find(|session| session.session_id == id)
                        })
                        .map(session_display_name)
                        .unwrap_or_else(|| "选择会话".to_owned());
                    egui::ComboBox::from_id_salt("selected_session")
                        .selected_text(selected_name)
                        .show_ui(ui, |ui| {
                            for session in &self.sessions {
                                let response = ui.selectable_value(
                                    &mut self.selected_session_id,
                                    Some(session.session_id),
                                    format!(
                                        "{} · {}",
                                        session_display_name(session),
                                        state_text(session.state)
                                    ),
                                );
                                changed |= response.changed();
                            }
                        });
                    ui.add(Label::new(
                        body_small("时间窗口").color(palette.text_secondary),
                    ));
                    egui::ComboBox::from_id_salt("time_window")
                        .selected_text(
                            TimeWindow::ALL
                                .iter()
                                .find(|(window, _)| *window == self.time_window)
                                .map_or("最近 24 小时", |(_, label)| *label),
                        )
                        .show_ui(ui, |ui| {
                            for (window, label) in TimeWindow::ALL {
                                changed |= ui
                                    .selectable_value(&mut self.time_window, window, label)
                                    .changed();
                            }
                        });
                    ui.add(Label::new(body_small("PID").color(palette.text_secondary)));
                    let pid = ui.add(
                        egui::TextEdit::singleline(&mut self.process_filter)
                            .hint_text("任意进程")
                            .desired_width(110.0),
                    );
                    changed |= pid.changed();
                    if secondary_button(ui, "应用").clicked() {
                        changed = true;
                    }
                    if ghost_button(ui, "清除 PID").clicked() && !self.process_filter.is_empty() {
                        self.process_filter.clear();
                        changed = true;
                    }
                });
            });
        if changed {
            self.reset_event_page();
        }
    }

    fn render_event_explorer(&mut self, ui: &mut egui::Ui) {
        let palette = Palette::for_ui(ui);
        page_header(
            ui,
            "事件浏览器",
            "按会话、时间窗口和 PID 查询已存储的进程生命周期事件。",
            |_ui| {},
        );
        self.render_filters(ui);
        ui.add_space(12.0);
        if self.selected_session_id.is_none() {
            empty_state(
                ui,
                IconKind::Sessions,
                "尚未选择会话",
                "选择或创建会话以浏览事件。",
            );
            return;
        }
        if self.events.is_empty() && self.events_reply.is_some() {
            loading_state(ui, "正在查询有界事件页…");
            return;
        }
        ui.horizontal(|ui| {
            ui.add(Label::new(
                muted(format!(
                    "已加载 {} 个事件 · 每页 {} 条 · 最新优先",
                    self.events.len(),
                    EVENT_PAGE_SIZE
                ))
                .color(palette.text_secondary),
            ));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let can_load = self.has_more_events && self.events_reply.is_none();
                if ui
                    .add_enabled_ui(can_load, |ui| {
                        secondary_button_icon(ui, IconKind::Clock, "加载更早事件")
                    })
                    .inner
                    .clicked()
                {
                    self.request_events(true);
                }
                if secondary_button_icon(ui, IconKind::Refresh, "刷新最新").clicked() {
                    self.reset_event_page();
                }
            });
        });
        ui.add_space(10.0);
        if ui.available_width() < 860.0 {
            // Narrow windows: stack the list above the detail pane so event
            // rows keep their mono timestamp/PID/image fields readable.
            self.render_event_list(ui, "event_explorer_rows");
            ui.add_space(12.0);
            self.render_event_detail(ui);
        } else {
            ui.columns(2, |columns| {
                self.render_event_list(&mut columns[0], "event_explorer_rows");
                self.render_event_detail(&mut columns[1]);
            });
        }
    }

    fn render_event_list(&mut self, ui: &mut egui::Ui, id: &'static str) {
        if self.events.is_empty() {
            empty_state(
                ui,
                IconKind::EventExplorer,
                "没有符合此查询的事件",
                "调整会话、时间窗口或 PID 筛选后重试。",
            );
            return;
        }
        let _ = Card::new()
            .padding(egui::Margin::symmetric(6, 8))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                egui::ScrollArea::vertical()
                    .id_salt(id)
                    .auto_shrink([false, false])
                    .show_rows(ui, 40.0, self.events.len(), |ui, rows| {
                        for index in rows {
                            let event = &self.events[index];
                            let selected = self.selected_event_id == Some(event.event_id);
                            let (response, _) = row_surface(ui, selected, 34.0, |ui| {
                                event_row_contents(ui, event);
                            });
                            if response.clicked() {
                                self.selected_event_id = Some(event.event_id);
                            }
                        }
                    });
            });
    }

    fn render_event_detail(&self, ui: &mut egui::Ui) {
        let palette = Palette::for_ui(ui);
        let Some(event) = self
            .selected_event_id
            .and_then(|id| self.events.iter().find(|event| event.event_id == id))
        else {
            empty_state(
                ui,
                IconKind::EventExplorer,
                "未选择事件",
                "选择一个事件以查看其规范化字段。",
            );
            return;
        };
        let _ = Card::new().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.add(Label::new(heading("事件详情").color(palette.text)));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let TraceEventKind::Process(process) = &event.event.kind;
                    let _ = action_badge(ui, process.action);
                });
            });
            divider(ui);
            kv_row(ui, "事件行", event.event_id.to_string());
            kv_row(ui, "会话", event.session_id.to_string());
            kv_row(ui, "时间戳", format_time(event.event.timestamp));
            match &event.event.kind {
                TraceEventKind::Process(process) => {
                    kv_row(ui, "操作", action_text(process.action));
                    kv_row(ui, "进程 ID", process.process_id.to_string());
                    kv_row(
                        ui,
                        "父进程 ID",
                        process
                            .parent_process_id
                            .map_or_else(|| "—".to_owned(), |pid| pid.to_string()),
                    );
                    kv_row(
                        ui,
                        "映像",
                        process.image_name.as_deref().unwrap_or("未知").to_owned(),
                    );
                    kv_row(
                        ui,
                        "命令行",
                        process
                            .command_line
                            .as_deref()
                            .unwrap_or("提供程序未提供")
                            .to_owned(),
                    );
                }
            }
        });
    }

    fn render_process_explorer(&mut self, ui: &mut egui::Ui) {
        let palette = Palette::for_ui(ui);
        page_header(
            ui,
            "进程浏览器",
            "当前有界事件窗口中每个 PID 的最新生命周期记录。加载更早页面会将窗口移向更早历史，因此这些行不代表当前系统状态。",
            |_ui| {},
        );
        self.render_filters(ui);
        ui.add_space(12.0);
        if self.events.is_empty() && self.events_reply.is_some() {
            loading_state(ui, "正在查询有界事件页…");
            return;
        }
        let latest = latest_process_events(&self.events);
        let mut process_ids = latest.keys().copied().collect::<Vec<_>>();
        process_ids.sort_unstable();
        ui.add(Label::new(
            muted(format!(
                "已加载的 {} 个事件中包含 {} 个进程 ID。加载更早页面以获取更多历史。",
                process_ids.len(),
                self.events.len()
            ))
            .color(palette.text_secondary),
        ));
        ui.add_space(8.0);
        let mut selected_process = None;
        if process_ids.is_empty() {
            empty_state(
                ui,
                IconKind::ProcessExplorer,
                "此窗口没有进程事件",
                "调整会话、时间窗口或 PID 筛选，或加载更早页面。",
            );
        } else {
            let _ = Card::new()
                .padding(egui::Margin::symmetric(6, 8))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    egui::ScrollArea::vertical()
                        .id_salt("process_explorer_rows")
                        .auto_shrink([false, false])
                        .show_rows(ui, 42.0, process_ids.len(), |ui, rows| {
                            for index in rows {
                                let process_id = process_ids[index];
                                let Some((process, timestamp)) = latest.get(&process_id) else {
                                    continue;
                                };
                                let (response, _) = row_surface(ui, false, 36.0, |ui| {
                                    let _ = action_badge(ui, process.action);
                                    ui.add(Label::new(
                                        mono(format!("PID {:>7}", process.process_id))
                                            .color(palette.text),
                                    ));
                                    let image_width =
                                        (ui.available_width() - 330.0).clamp(60.0, 220.0);
                                    truncated_cell(
                                        ui,
                                        image_width,
                                        body_small(
                                            process.image_name.as_deref().unwrap_or("未知映像"),
                                        )
                                        .color(palette.text),
                                    );
                                    ui.add(Label::new(
                                        mono(format!(
                                            "父进程 {}",
                                            process.parent_process_id.map_or_else(
                                                || "—".to_owned(),
                                                |pid| pid.to_string()
                                            )
                                        ))
                                        .color(palette.text_muted),
                                    ));
                                    ui.add(Label::new(
                                        mono(format_time(*timestamp)).color(palette.text_muted),
                                    ));
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            if ghost_button_icon(
                                                ui,
                                                IconKind::EventExplorer,
                                                "事件",
                                            )
                                            .clicked()
                                            {
                                                selected_process = Some(process_id);
                                            }
                                        },
                                    );
                                });
                                if response.clicked() {
                                    selected_process = Some(process_id);
                                }
                            }
                        });
                });
        }
        if let Some(process_id) = selected_process {
            self.process_filter = process_id.to_string();
            self.set_page(Page::EventExplorer);
            self.reset_event_page();
        }
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            let can_load = self.has_more_events && self.events_reply.is_none();
            if ui
                .add_enabled_ui(can_load, |ui| {
                    secondary_button_icon(ui, IconKind::Clock, "加载更早的进程活动")
                })
                .inner
                .clicked()
            {
                self.request_events(true);
            }
        });
    }

    fn render_advanced_analysis(&mut self, ui: &mut egui::Ui) {
        let palette = Palette::for_ui(ui);
        let reduce_motion = self.reduce_motion;
        page_header(
            ui,
            "高级分析",
            "基于事件、针对单个已持久化会话的进程生命周期与父子关系。",
            |_ui| {},
        );

        let previous_session = self.selected_session_id;
        let previous_window = self.analysis_time_window;
        let previous_pid_filter = self.analysis_process_filter.clone();
        let _ = Card::new()
            .padding(egui::Margin::symmetric(14, 10))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    ui.add(Label::new(body_small("会话").color(palette.text_secondary)));
                    let selected_name = self
                        .selected_session_id
                        .and_then(|id| {
                            self.sessions
                                .iter()
                                .find(|session| session.session_id == id)
                        })
                        .map(session_display_name)
                        .unwrap_or_else(|| "选择会话".to_owned());
                    egui::ComboBox::from_id_salt("analysis_session")
                        .selected_text(selected_name)
                        .show_ui(ui, |ui| {
                            for session in &self.sessions {
                                ui.selectable_value(
                                    &mut self.selected_session_id,
                                    Some(session.session_id),
                                    format!(
                                        "{} · {}",
                                        session_display_name(session),
                                        state_text(session.state)
                                    ),
                                );
                            }
                        });
                    ui.add(Label::new(
                        body_small("时间窗口").color(palette.text_secondary),
                    ));
                    egui::ComboBox::from_id_salt("analysis_time_window")
                        .selected_text(
                            TimeWindow::ALL
                                .iter()
                                .find(|(window, _)| *window == self.analysis_time_window)
                                .map_or("最近 24 小时", |(_, label)| *label),
                        )
                        .show_ui(ui, |ui| {
                            for (window, label) in TimeWindow::ALL {
                                ui.selectable_value(&mut self.analysis_time_window, window, label);
                            }
                        });
                    ui.add(Label::new(body_small("PID").color(palette.text_secondary)));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.analysis_process_filter)
                            .desired_width(90.0)
                            .hint_text("全部"),
                    );
                });
            });

        if previous_session != self.selected_session_id {
            self.clear_analysis_state();
        } else if previous_window != self.analysis_time_window
            || previous_pid_filter != self.analysis_process_filter
        {
            self.reset_analysis_pages();
            self.request_analysis_pages();
        }

        ui.add_space(8.0);
        ui.horizontal_wrapped(|ui| {
            let running = self.process_analysis_reply.is_some();
            if ui
                .add_enabled_ui(self.selected_session_id.is_some() && !running, |ui| {
                    primary_button_icon(ui, IconKind::Play, "分析所选会话")
                })
                .inner
                .clicked()
            {
                self.start_process_analysis();
            }
            let cancelling = self
                .process_analysis_cancel
                .as_ref()
                .is_some_and(|flag| flag.load(Ordering::Relaxed));
            if ui
                .add_enabled_ui(running && !cancelling, |ui| {
                    secondary_button_icon(ui, IconKind::Stop, "取消")
                })
                .inner
                .clicked()
            {
                self.cancel_process_analysis();
            }
            if running {
                ui.add(Label::new(
                    body_small(if cancelling {
                        "已请求取消…"
                    } else {
                        "正在后台分析已持久化事件…"
                    })
                    .color(palette.text_secondary),
                ));
            }
        });

        ui.add_space(12.0);
        let _ = Card::new().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.add(Label::new(
                section_label("数据源能力").color(palette.text_muted),
            ));
            ui.add_space(4.0);
            ui.add(
                Label::new(
                    body_small("进程事件来自所选 SQLite 追踪。每个观测到的启动都锚定到其源事件，因此即使无法确认实际 PID 复用，重复启动也会保留不同的实例 ID。")
                        .color(palette.text_secondary),
                )
                .wrap(),
            );
            ui.add_space(6.0);
            warning_banner(
                ui,
                "规范化事件存储中不提供文件活动和单个 TCP 连接事件。因此不会生成进程-文件或进程-连接边。",
            );
            ui.add_space(6.0);
            ui.add(
                Label::new(
                    body_small("关系保留源事件 ID。仅凭时间接近不会报告为因果关系。")
                        .color(palette.text_secondary),
                )
                .wrap(),
            );
        });
        ui.add_space(12.0);
        let _ = Card::new().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.add(Label::new(heading("指标异常覆盖").color(palette.text)));
            ui.add_space(4.0);
            ui.add(
                Label::new(
                    body_small("此处不提供 CPU、磁盘、网络和 GPU 异常聚类，因为当前指标运行与 ETW 会话分开存储，且没有事件级关联证据。")
                        .color(palette.text_secondary),
                )
                .wrap(),
            );
            ui.add(
                Label::new(
                    body_small("已实现的检测：进程启动突发。未实现的检测：高频文件活动、磁盘 I/O 突发、网络连接激增、系统资源异常，以及通用逐进程异常活动聚类。")
                        .color(palette.text_secondary),
                )
                .wrap(),
            );
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                ui.add(Label::new(
                    body_small("系统监控可显示真实的采样指标与采集状态。")
                        .color(palette.text_secondary),
                ));
                if secondary_button_icon(ui, IconKind::SystemMonitor, "打开系统监控").clicked() {
                    self.set_page(Page::SystemMonitor);
                }
            });
        });

        let Some(session_id) = self.selected_session_id else {
            ui.add_space(12.0);
            empty_state(
                ui,
                IconKind::AdvancedAnalysis,
                "尚未选择会话",
                "选择会话以查看基于事件的进程关系。",
            );
            self.render_source_event_detail(ui);
            return;
        };
        let Some(summary) = self
            .analysis_summary
            .clone()
            .filter(|summary| summary.session_id == session_id)
        else {
            if self.process_analysis_reply.is_none() {
                ui.add_space(12.0);
                empty_state(
                    ui,
                    IconKind::AdvancedAnalysis,
                    "此会话尚未加载分析",
                    "运行分析以根据已持久化事件构建进程关系视图。",
                );
            }
            // Source-event focus only needs the session and event ID, so it
            // remains visible even when no analysis summary is loaded.
            self.render_source_event_detail(ui);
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
            ui.add_space(12.0);
            let _ = Card::new().show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.add(Label::new(
                    heading("会话完整性与丢失情况").color(palette.text),
                ));
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    let _ = state_badge(ui, session.state, reduce_motion);
                    ui.add(Label::new(
                        mono(format!(
                            "已持久化 {} 个事件 · 算法 {}",
                            session.event_count, algorithm_version
                        ))
                        .color(palette.text_secondary),
                    ));
                });
                ui.add_space(8.0);
                ui.horizontal_wrapped(|ui| {
                    small_stat(ui, "ETW 丢失事件", session.etw_events_lost);
                    small_stat(ui, "采集器队列丢弃", session.collector_queue_drops);
                    small_stat(ui, "存储队列丢弃", session.storage_queue_drops);
                    small_stat(ui, "解码错误", session.decode_errors);
                });
                ui.add_space(6.0);
                ui.add(Label::new(
                    muted("这些计数器描述已知丢失。计数为零并不证明提供程序覆盖完整。")
                        .color(palette.text_muted),
                ));
            });
        }
        ui.add_space(10.0);
        ui.add(Label::new(
            body_small("汇总计数覆盖整个会话。所选时间窗口仅筛选下方分页明细记录。")
                .color(palette.text_secondary),
        ));
        ui.add_space(6.0);
        ui.columns(4, |columns| {
            stat_tile(
                &mut columns[0],
                "进程实例",
                total_instances.to_string(),
                "整个会话的实例数",
                Tone::Neutral,
            );
            stat_tile(
                &mut columns[1],
                "基于事件的关系",
                total_relations.to_string(),
                "已持久化的父子关系记录",
                Tone::Neutral,
            );
            stat_tile(
                &mut columns[2],
                "未匹配退出",
                unmatched_exits.to_string(),
                "无法唯一归属的退出事件",
                if unmatched_exits > 0 {
                    Tone::Warning
                } else {
                    Tone::Neutral
                },
            );
            stat_tile(
                &mut columns[3],
                "会话",
                session_id.to_string(),
                "当前分析的追踪会话",
                Tone::Neutral,
            );
        });

        ui.add_space(16.0);
        ui.add(Label::new(heading("进程关系拓扑").color(palette.text)));
        ui.add(Label::new(
            body_small("该图使用有界的已加载节点集，且仅使用已持久化的父子关系记录。")
                .color(palette.text_secondary),
        ));
        ui.add_space(8.0);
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

        ui.add_space(16.0);
        ui.add(Label::new(heading("进程实例").color(palette.text)));
        ui.add(Label::new(
            muted(format!(
                "已缓存 {} 个实例 · 共 {} 个 · 最多保留 {} 行。",
                self.process_instances.len(),
                total_instances,
                MAX_ANALYSIS_ROWS
            ))
            .color(palette.text_secondary),
        ));
        ui.add_space(6.0);
        let mut toggle_instance = None;
        let _ = Card::new()
            .padding(egui::Margin::symmetric(6, 8))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                egui::ScrollArea::vertical()
                    .id_salt("analysis_process_instances")
                    .max_height(300.0)
                    .show_rows(ui, 40.0, self.process_instances.len(), |ui, rows| {
                        for instance in &self.process_instances[rows] {
                            let id = instance.id.to_string();
                            let expanded = self.expanded_process_instance_ids.first() == Some(&id);
                            let (response, _) = row_surface(ui, expanded, 34.0, |ui| {
                                ui.add(Label::new(
                                    mono(format!("PID {}", instance.process_id))
                                        .color(palette.text),
                                ));
                                ui.add(
                                    Label::new(
                                        body_small(
                                            instance.image_name.as_deref().unwrap_or("未知映像"),
                                        )
                                        .color(palette.text),
                                    )
                                    .truncate(),
                                );
                                if instance.superseded_without_observed_exit {
                                    let _ = badge(
                                        ui,
                                        "后续出现同 PID 启动，未观测到退出",
                                        Tone::Warning,
                                    );
                                }
                            });
                            if response.clicked() {
                                toggle_instance = Some(id);
                            }
                        }
                    });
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
            ui.add_space(8.0);
            let _ = Card::new().show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.add(Label::new(
                        heading(format!("进程实例 {}", instance.id)).color(palette.text),
                    ));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if let Some(end) = instance.end_timestamp {
                            let runtime = end
                                .duration_since(instance.start_timestamp)
                                .unwrap_or_default();
                            let _ = badge(
                                ui,
                                format!("观测运行时长 {}s", runtime.as_secs_f64()),
                                Tone::Neutral,
                            );
                        } else if instance.superseded_without_observed_exit {
                            let _ = badge(ui, "未观测到退出", Tone::Warning);
                        } else {
                            let _ = badge(ui, "退出未观测到", Tone::Neutral);
                        }
                    });
                });
                divider(ui);
                kv_row(ui, "已启动", format_time(instance.start_timestamp));
                if let Some(end) = instance.end_timestamp {
                    kv_row(ui, "已退出", format_time(end));
                    let runtime = end
                        .duration_since(instance.start_timestamp)
                        .unwrap_or_default();
                    kv_row(ui, "观测运行时长", format!("{}s", runtime.as_secs_f64()));
                } else if instance.superseded_without_observed_exit {
                    ui.add(
                        Label::new(
                            body_small(
                                "观测到此 PID 的后续启动，但未观测到退出事件。未确认 PID 复用。",
                            )
                            .color(palette.text_secondary),
                        )
                        .wrap(),
                    );
                    kv_row(ui, "观测运行时长", "未知");
                } else {
                    ui.add(Label::new(
                        body_small("退出 · 在所分析的会话中未观测到。")
                            .color(palette.text_secondary),
                    ));
                    kv_row(ui, "观测运行时长", "未知");
                }
                kv_row(
                    ui,
                    "父 PID",
                    instance
                        .parent_process_id
                        .map_or_else(|| "未知".to_owned(), |pid| pid.to_string()),
                );
                kv_row(
                    ui,
                    "父进程解析",
                    format!("{:?}", instance.parent_resolution),
                );
                kv_row(ui, "子进程", instance.child_instance_ids.len().to_string());
                kv_row(
                    ui,
                    "异常退出",
                    instance
                        .abnormal_exit
                        .map_or("未知".to_owned(), |value| value.to_string()),
                );
                if let Some(command_line) = &instance.command_line {
                    kv_row(ui, "命令行", command_line.clone());
                }
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    if secondary_button_icon(
                        ui,
                        IconKind::EventExplorer,
                        format!("启动事件 · {}", instance.start_event_id),
                    )
                    .clicked()
                    {
                        open_event = Some(instance.start_event_id);
                    }
                    if let Some(event_id) = instance.end_event_id
                        && secondary_button_icon(
                            ui,
                            IconKind::EventExplorer,
                            format!("退出事件 · {event_id}"),
                        )
                        .clicked()
                    {
                        open_event = Some(event_id);
                    }
                });
                for child in instance.child_instance_ids.iter().take(16) {
                    kv_row(ui, "子实例", child.to_string());
                }
                if instance.child_instance_ids.len() > 16 {
                    ui.add(Label::new(
                        muted(format!(
                            "另有 {} 个子实例",
                            instance.child_instance_ids.len() - 16
                        ))
                        .color(palette.text_muted),
                    ));
                }
            });
            if let Some(event_id) = open_event {
                self.request_source_event(event_id);
            }
        }
        if self.process_instances_has_more {
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                ui.add(Label::new(
                    body_small("存储中还有更多进程实例。").color(palette.text_secondary),
                ));
                if ui
                    .add_enabled_ui(self.process_instances_reply.is_none(), |ui| {
                        secondary_button_icon(ui, IconKind::Clock, "加载下一页实例")
                    })
                    .inner
                    .clicked()
                {
                    self.request_process_instance_page(true);
                }
            });
        }

        ui.add_space(16.0);
        ui.add(Label::new(heading("进程活动时间线").color(palette.text)));
        ui.add(
            Label::new(
                body_small("此有界视图绘制已加载实例页中观测到的进程启动与退出时间。它不表示文件、网络或指标事件。缺少退出时间时保持未知。")
                    .color(palette.text_secondary),
            )
            .wrap(),
        );
        ui.add_space(8.0);
        if let Some(instance_id) = render_process_activity_timeline(ui, &self.process_instances) {
            if self.expanded_process_instance_ids.first() == Some(&instance_id) {
                self.expanded_process_instance_ids.clear();
            } else {
                self.expanded_process_instance_ids.clear();
                self.expanded_process_instance_ids.push(instance_id);
            }
        }

        ui.add_space(16.0);
        ui.add(Label::new(heading("关系证据").color(palette.text)));
        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            ui.checkbox(&mut self.show_process_lifecycle_relations, "进程生命周期");
            ui.checkbox(&mut self.show_parent_child_relations, "父子关系");
            let _ = ui.add_enabled_ui(false, |ui| secondary_button(ui, "进程-文件 · 不可用"));
            let _ = ui.add_enabled_ui(false, |ui| secondary_button(ui, "进程-网络 · 不可用"));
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
        if relation_count == 0 {
            ui.add_space(8.0);
            empty_state(
                ui,
                IconKind::AdvancedAnalysis,
                "没有符合这些类型筛选的关系",
                "源覆盖可能不完整。",
            );
        } else {
            egui::ScrollArea::vertical()
                .id_salt("analysis_relations")
                .max_height(380.0)
                .show_rows(ui, 176.0, relation_count, |ui, rows| {
                    for relation in self
                        .relations
                        .iter()
                        .filter(|relation| relation_visible(relation))
                        .skip(rows.start)
                        .take(rows.end - rows.start)
                    {
                        let _ = panel(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            ui.horizontal_wrapped(|ui| {
                                ui.add(Label::new(
                                    display_text(relation.relation_type.to_string(), 14.0)
                                        .strong()
                                        .color(palette.text),
                                ));
                                let _ = badge(
                                    ui,
                                    format!("置信度 {}", relation.confidence_level),
                                    Tone::Accent,
                                );
                                ui.add(Label::new(
                                    mono(format!(
                                        "{} → {}",
                                        format_time(relation.start_timestamp),
                                        format_time(relation.end_timestamp)
                                    ))
                                    .color(palette.text_muted),
                                ));
                                ui.add(Label::new(
                                    mono(format!(
                                        "{} · {}",
                                        relation.algorithm_version, relation.relation_id
                                    ))
                                    .color(palette.text_muted),
                                ));
                            });
                            ui.add(
                                Label::new(
                                    body_small(&relation.evidence_description)
                                        .color(palette.text_secondary),
                                )
                                .wrap(),
                            );
                            kv_row(ui, "实体", relation.source_entity_ids.join(", "));
                            ui.horizontal_wrapped(|ui| {
                                ui.add(Label::new(body_small("源事件").color(palette.text_muted)));
                                for event_id in &relation.source_event_ids {
                                    if ghost_button(ui, event_id.to_string()).clicked() {
                                        open_event = Some(*event_id);
                                    }
                                }
                            });
                        });
                        ui.add_space(6.0);
                    }
                });
        }
        if self.relations_has_more {
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                ui.add(Label::new(
                    body_small("存储中还有更多关系记录。").color(palette.text_secondary),
                ));
                if ui
                    .add_enabled_ui(self.relations_reply.is_none(), |ui| {
                        secondary_button_icon(ui, IconKind::Clock, "加载下一页关系")
                    })
                    .inner
                    .clicked()
                {
                    self.request_relation_page(true);
                }
            });
        }

        ui.add_space(16.0);
        ui.add(Label::new(heading("进程启动突发检测").color(palette.text)));
        ui.add(
            Label::new(
                body_small(format!(
                    "已持久化 {} 条突发记录 · 算法 {} · 证据仍关联到原始启动事件。",
                    summary.process_start_burst_count, summary.burst_algorithm_version
                ))
                .color(palette.text_secondary),
            )
            .wrap(),
        );
        ui.add_space(6.0);
        if self.bursts.is_empty() {
            empty_state(
                ui,
                IconKind::AdvancedAnalysis,
                "此时间窗口尚未加载进程启动突发检测",
                "计数为零表示该规则未从已存储的会话证据中输出聚类。",
            );
        } else {
            egui::ScrollArea::vertical()
                .id_salt("analysis_start_bursts")
                .max_height(360.0)
                .show_rows(ui, 200.0, self.bursts.len(), |ui, rows| {
                    for burst in &self.bursts[rows] {
                        let _ = panel(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            ui.horizontal_wrapped(|ui| {
                                ui.add(Label::new(
                                    display_text(burst.rule_id.clone(), 14.0)
                                        .strong()
                                        .color(palette.text),
                                ));
                                let _ = badge(
                                    ui,
                                    format!("规则 v{}", burst.rule_version),
                                    Tone::Neutral,
                                );
                                let _ = badge(
                                    ui,
                                    format!("置信度 {}", burst.confidence_level),
                                    Tone::Signal,
                                );
                            });
                            ui.add(
                                Label::new(
                                    mono(format!(
                                        "{} 次启动 · 峰值窗口 {} · {} 个达标窗口 · 阈值 {}",
                                        burst.observed_count,
                                        burst.peak_window_count,
                                        burst.qualifying_window_count,
                                        burst.threshold
                                    ))
                                    .color(palette.text_secondary),
                                )
                                .wrap(),
                            );
                            ui.add(
                                Label::new(
                                    mono(format!(
                                        "{} → {} · {} ms 窗口 · {}",
                                        format_time(burst.start_timestamp),
                                        format_time(burst.end_timestamp),
                                        burst.window_millis,
                                        burst.completeness
                                    ))
                                    .color(palette.text_muted),
                                )
                                .wrap(),
                            );
                            ui.add(
                                Label::new(
                                    body_small(&burst.evidence_description)
                                        .color(palette.text_secondary),
                                )
                                .wrap(),
                            );
                            ui.horizontal_wrapped(|ui| {
                                ui.add(Label::new(
                                    body_small("证据事件").color(palette.text_muted),
                                ));
                                for event_id in burst.source_event_ids.iter().take(8) {
                                    if ghost_button(ui, event_id.to_string()).clicked() {
                                        open_event = Some(*event_id);
                                    }
                                }
                                if burst.source_event_ids.len() > 8 {
                                    ui.add(Label::new(
                                        muted(format!(
                                            "另有 {} 个",
                                            burst.source_event_ids.len() - 8
                                        ))
                                        .color(palette.text_muted),
                                    ));
                                }
                            });
                        });
                        ui.add_space(6.0);
                    }
                });
        }
        if self.bursts_has_more {
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                ui.add(Label::new(
                    body_small("还有更多进程启动突发记录。").color(palette.text_secondary),
                ));
                if ui
                    .add_enabled_ui(self.bursts_reply.is_none(), |ui| {
                        secondary_button_icon(ui, IconKind::Clock, "加载下一页突发记录")
                    })
                    .inner
                    .clicked()
                {
                    self.request_burst_page(true);
                }
            });
        }

        ui.add_space(16.0);
        ui.add(Label::new(heading("未匹配进程退出").color(palette.text)));
        ui.add(
            Label::new(
                body_small("整个会话中找不到唯一活动进程实例的退出记录将保持未分配。不会仅凭 PID 猜测归属。")
                    .color(palette.text_secondary),
            )
            .wrap(),
        );
        ui.add_space(6.0);
        if self.unmatched_exits.is_empty() {
            if unmatched_exits == 0 {
                ui.add(Label::new(
                    body_small("本次分析未记录到未匹配的退出事件 ID。")
                        .color(palette.text_secondary),
                ));
            } else {
                ui.add(Label::new(
                    body_small(format!("正在加载 {} 个未匹配退出 ID…", unmatched_exits))
                        .color(palette.text_secondary),
                ));
            }
        } else {
            let mut open_unmatched_event = None;
            let _ = Card::new()
                .padding(egui::Margin::symmetric(10, 8))
                .show(ui, |ui| {
                    egui::ScrollArea::vertical()
                        .id_salt("analysis_unmatched_exits")
                        .max_height(160.0)
                        .show_rows(ui, 50.0, self.unmatched_exits.len(), |ui, rows| {
                            for unmatched in &self.unmatched_exits[rows] {
                                ui.horizontal_wrapped(|ui| {
                                    if secondary_button_icon(
                                        ui,
                                        IconKind::EventExplorer,
                                        format!(
                                            "打开 PID {} 的退出事件 {}",
                                            unmatched.process_id, unmatched.event_id
                                        ),
                                    )
                                    .clicked()
                                    {
                                        open_unmatched_event = Some(unmatched.event_id);
                                    }
                                    match &unmatched.reason {
                                        UnmatchedExitReason::NoUniqueActiveInstance {
                                            candidate_process_instance_ids,
                                        } if candidate_process_instance_ids.is_empty() => {
                                            ui.add(Label::new(
                                                body_small("未观测到候选进程实例。")
                                                    .color(palette.text_muted),
                                            ));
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
                                            ui.add(Label::new(
                                                body_small(format!("候选实例 · {candidates}"))
                                                    .color(palette.text_secondary),
                                            ));
                                            if candidate_process_instance_ids.len() > 4 {
                                                ui.add(Label::new(
                                                    body_small(format!(
                                                        "另有 {} 个候选",
                                                        candidate_process_instance_ids.len() - 4
                                                    ))
                                                    .color(palette.text_muted),
                                                ));
                                            }
                                        }
                                    }
                                });
                            }
                        });
                });
            if self.unmatched_exits_has_more {
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    ui.add(Label::new(
                        body_small(format!(
                            "显示 {} / {} 个未匹配退出。",
                            self.unmatched_exits.len(),
                            unmatched_exits
                        ))
                        .color(palette.text_secondary),
                    ));
                    if ui
                        .add_enabled_ui(self.unmatched_exits_reply.is_none(), |ui| {
                            secondary_button_icon(ui, IconKind::Clock, "加载下一页未匹配退出")
                        })
                        .inner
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
            ui.add_space(8.0);
            warning_banner(
                ui,
                format!("此会话中有 {unmatched_exits} 个退出事件没有唯一的活动进程实例。"),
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
            ui.add_space(8.0);
            loading_state(ui, format!("正在从 SQLite 加载原始事件 {event_id}…"));
        }
        let Some((session_id, event)) = self.source_event_detail.clone() else {
            return;
        };
        let palette = Palette::for_ui(ui);
        ui.add_space(12.0);
        let mut close_details = false;
        let _ = Card::new().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.add(Label::new(
                    heading(format!("原始事件 {}", event.event_id)).color(palette.text),
                ));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ghost_button_icon(ui, IconKind::Close, "关闭详情").clicked() {
                        close_details = true;
                    }
                });
            });
            divider(ui);
            kv_row(ui, "会话", session_id.to_string());
            kv_row(ui, "时间戳", format_time(event.event.timestamp));
            let TraceEventKind::Process(process) = &event.event.kind;
            kv_row(ui, "操作", action_text(process.action));
            kv_row(ui, "PID", process.process_id.to_string());
            kv_row(
                ui,
                "父 PID",
                process
                    .parent_process_id
                    .map_or_else(|| "未知".to_owned(), |pid| pid.to_string()),
            );
            kv_row(
                ui,
                "映像",
                process.image_name.as_deref().unwrap_or("未知").to_owned(),
            );
            kv_row(
                ui,
                "命令行",
                process
                    .command_line
                    .as_deref()
                    .unwrap_or("提供程序未提供")
                    .to_owned(),
            );
        });
        if close_details {
            self.selected_source_event_id = None;
            self.source_event_detail = None;
        }
    }

    fn render_timeline(&mut self, ui: &mut egui::Ui) {
        let palette = Palette::for_ui(ui);
        page_header(
            ui,
            "时间线",
            "共享时间轴上的进程生命周期事件。每一页均有界并使用游标分页。",
            |_ui| {},
        );
        self.render_filters(ui);
        ui.add_space(10.0);
        ui.horizontal(|ui| {
            ui.add(Label::new(
                muted(format!("{} 条可见时间线记录", self.events.len()))
                    .color(palette.text_secondary),
            ));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let can_load = self.has_more_events && self.events_reply.is_none();
                if ui
                    .add_enabled_ui(can_load, |ui| {
                        secondary_button_icon(ui, IconKind::Clock, "加载更早")
                    })
                    .inner
                    .clicked()
                {
                    self.request_events(true);
                }
                if secondary_button_icon(ui, IconKind::Refresh, "刷新最新").clicked() {
                    self.reset_event_page();
                }
            });
        });
        ui.add_space(10.0);
        if self.events.is_empty() {
            if self.events_reply.is_some() {
                loading_state(ui, "正在查询有界事件页…");
            } else {
                empty_state(
                    ui,
                    IconKind::Timeline,
                    "此时间窗口内没有事件",
                    "调整会话、时间窗口或加载更早页面以查看历史事件。",
                );
            }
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
        let _ = Card::new()
            .padding(egui::Margin::symmetric(16, 12))
            .show(ui, |ui| {
                let palette = Palette::for_ui(ui);
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.add(Label::new(
                        section_label("进程生命周期时间轴").color(palette.text_muted),
                    ));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.horizontal(|ui| {
                            timeline_legend_item(ui, palette.success, "进程启动");
                            timeline_legend_item(ui, palette.signal, "进程退出");
                        });
                    });
                });
                ui.add_space(8.0);
                let width = ui.available_width().max(1.0);
                let (rect, _) =
                    ui.allocate_exact_size(egui::vec2(width, 82.0), egui::Sense::hover());
                let painter = ui.painter_at(rect);
                painter.rect_filled(
                    rect,
                    egui::CornerRadius::same(RADIUS_CONTROL),
                    palette.code_bg,
                );
                let y = rect.center().y;
                let left = rect.left() + 14.0;
                let right = rect.right() - 14.0;
                painter.line_segment(
                    [egui::pos2(left, y), egui::pos2(right, y)],
                    egui::Stroke::new(1.0, palette.border_strong),
                );
                for event in &self.events {
                    let offset = event
                        .event
                        .timestamp
                        .duration_since(earliest)
                        .unwrap_or_default()
                        .as_secs_f64();
                    let x = left + (offset / span) as f32 * (right - left);
                    let color = match event.event.kind {
                        TraceEventKind::Process(ProcessEvent {
                            action: ProcessAction::Started,
                            ..
                        }) => palette.success,
                        TraceEventKind::Process(ProcessEvent {
                            action: ProcessAction::Exited,
                            ..
                        }) => palette.signal,
                    };
                    painter.line_segment(
                        [egui::pos2(x, y - 10.0), egui::pos2(x, y + 10.0)],
                        egui::Stroke::new(1.0, with_alpha(color, 120)),
                    );
                    painter.circle_filled(egui::pos2(x, y), 4.0, color);
                    painter.circle_stroke(
                        egui::pos2(x, y),
                        4.0,
                        egui::Stroke::new(1.0, palette.code_bg),
                    );
                }
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.add(Label::new(
                        mono(format_time(earliest)).color(palette.text_muted),
                    ));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.add(Label::new(
                            mono(format_time(latest)).color(palette.text_muted),
                        ));
                    });
                });
            });
        ui.add_space(12.0);
        self.render_event_list(ui, "timeline_event_rows");
    }

    fn render_sessions(&mut self, ui: &mut egui::Ui) {
        let palette = Palette::for_ui(ui);
        let reduce_motion = self.reduce_motion;
        let live_id = self.live_session().map(|session| session.session_id);
        let can_stop = self.session_action_reply.is_none();
        let has_service = self.has_service();
        let mut refresh_sessions = false;
        let mut start_live = false;
        let mut stop_live = None;
        page_header(
            ui,
            "会话",
            "已录制的 ETW 与 ETL 会话。会话记录来自 SQLite 历史。",
            |ui| {
                if let Some(id) = live_id {
                    if ui
                        .add_enabled_ui(can_stop, |ui| {
                            secondary_button_icon(ui, IconKind::Stop, "停止实时会话")
                        })
                        .inner
                        .clicked()
                    {
                        stop_live = Some(id);
                    }
                } else if ui
                    .add_enabled_ui(has_service, |ui| {
                        primary_button_icon(ui, IconKind::Play, "开始实时会话")
                    })
                    .inner
                    .clicked()
                {
                    start_live = true;
                }
                if secondary_button_icon(ui, IconKind::Refresh, "刷新会话").clicked() {
                    refresh_sessions = true;
                }
            },
        );
        if refresh_sessions {
            self.request_sessions();
        }
        if let Some(id) = stop_live {
            self.stop_live(id);
        }
        if start_live {
            self.start_live();
        }
        ui.add(Label::new(
            muted(format!(
                "已加载 {} 个会话 · 页面使用稳定的开始时间游标从 SQLite 获取。",
                self.sessions.len()
            ))
            .color(palette.text_secondary),
        ));
        ui.add_space(10.0);
        if self.sessions.is_empty() {
            if self.sessions_reply.is_some() {
                loading_state(ui, "正在读取已存储会话…");
                return;
            }
            let mut start = false;
            empty_state_with_action(
                ui,
                IconKind::Sessions,
                "暂无已存储会话",
                "开始 ETW 深度追踪以创建真实的事件记录，或检查本地追踪存储。性能指标请到系统监控页面开始监控。",
                |ui| {
                    if ui
                        .add_enabled_ui(has_service, |ui| {
                            primary_button_icon(ui, IconKind::Play, "开始 ETW 深度追踪")
                        })
                        .inner
                        .clicked()
                    {
                        start = true;
                    }
                },
            );
            if start {
                self.start_live();
            }
            return;
        }
        let mut open_session = None;
        let _ = Card::new()
            .padding(egui::Margin::symmetric(14, 10))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                egui::ScrollArea::vertical()
                    .id_salt("session_rows")
                    .auto_shrink([false, false])
                    .show_rows(ui, 136.0, self.sessions.len(), |ui, rows| {
                        for index in rows {
                            let session = &self.sessions[index];
                            ui.add_space(4.0);
                            ui.horizontal(|ui| {
                                let _ = state_badge(ui, session.state, reduce_motion);
                                let name_width = (ui.available_width() - 230.0).clamp(120.0, 360.0);
                                truncated_cell(
                                    ui,
                                    name_width,
                                    display_text(session_display_name(session), 15.0)
                                        .strong()
                                        .color(palette.text),
                                );
                                ui.add(Label::new(
                                    mono(format!("#{}", session.session_id))
                                        .color(palette.text_muted),
                                ));
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ghost_button_icon(
                                            ui,
                                            IconKind::EventExplorer,
                                            "打开事件",
                                        )
                                        .clicked()
                                        {
                                            open_session = Some(session.session_id);
                                        }
                                    },
                                );
                            });
                            ui.add_space(2.0);
                            ui.horizontal_wrapped(|ui| {
                                ui.add(Label::new(
                                    mono(format!("开始于 {}", format_time(session.started_at)))
                                        .color(palette.text_secondary),
                                ));
                                ui.add(Label::new(
                                    mono(format!("{} 个事件", session.event_count))
                                        .color(palette.text_secondary),
                                ));
                                small_stat(ui, "ETW 丢失", session.etw_events_lost);
                                small_stat(ui, "采集器丢弃", session.collector_queue_drops);
                                small_stat(ui, "存储丢弃", session.storage_queue_drops);
                            });
                            if let Some(path) = &session.etl_path {
                                ui.add(
                                    Label::new(
                                        mono(format!("ETL · {}", path.display()))
                                            .color(palette.text_muted),
                                    )
                                    .truncate(),
                                );
                            }
                            if let Some(error) = &session.last_error {
                                error_line(ui, error);
                            }
                            divider(ui);
                        }
                    });
            });
        if let Some(session_id) = open_session {
            self.selected_session_id = Some(session_id);
            self.set_page(Page::EventExplorer);
            self.reset_event_page();
        }
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            let can_load = self.has_more_sessions && self.sessions_reply.is_none();
            if ui
                .add_enabled_ui(can_load, |ui| {
                    secondary_button_icon(ui, IconKind::Clock, "加载更早会话")
                })
                .inner
                .clicked()
            {
                self.request_older_sessions();
            }
        });
    }

    fn render_system_monitor(&mut self, ui: &mut egui::Ui) {
        let palette = Palette::for_ui(ui);
        let reduce_motion = self.reduce_motion;
        let selected_run = self
            .selected_monitor_run()
            .map(|run| (run.run_id, run.state));
        let active_run_id = selected_run
            .filter(|(_, state)| *state == MonitorRunState::Recording)
            .map(|(run_id, _)| run_id);
        let can_monitor_action = self.monitor_action_reply.is_none();
        let has_service = self.has_service();
        let mut start_monitoring = false;
        let mut stop_monitoring = None;
        page_header(
            ui,
            "系统监控",
            "实时 Windows 系统指标与有界历史查询。浏览其他页面时采样仍持续进行。",
            |ui| {
                if let Some(run_id) = active_run_id {
                    if ui
                        .add_enabled_ui(can_monitor_action, |ui| {
                            secondary_button_icon(ui, IconKind::Stop, "停止监控")
                        })
                        .inner
                        .clicked()
                    {
                        stop_monitoring = Some(run_id);
                    }
                } else if ui
                    .add_enabled_ui(has_service && can_monitor_action, |ui| {
                        primary_button_icon(ui, IconKind::Play, "开始监控")
                    })
                    .inner
                    .clicked()
                {
                    start_monitoring = true;
                }
            },
        );
        if let Some(run_id) = stop_monitoring {
            self.stop_monitoring(run_id);
        }
        if start_monitoring {
            self.start_monitoring();
        }

        ui.horizontal_wrapped(|ui| match self.selected_monitor_run() {
            Some(run) => {
                let recording = run.state == MonitorRunState::Recording;
                let _ = live_dot(ui, recording, reduce_motion);
                let _ = badge(
                    ui,
                    monitor_state_text(run.state),
                    monitor_state_tone(run.state),
                );
                ui.add(Label::new(
                    mono(format!("运行 {}", run.run_id)).color(palette.text_secondary),
                ));
            }
            None => {
                let _ = badge(ui, "未选择监控运行", Tone::Neutral);
            }
        });
        ui.add_space(8.0);

        let mut selected_run_changed = false;
        let _ = Card::new()
            .padding(egui::Margin::symmetric(14, 10))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    ui.add(Label::new(
                        body_small("监控运行").color(palette.text_secondary),
                    ));
                    let selected_text = self.selected_monitor_run().map_or_else(
                        || "暂无已录制监控运行".to_owned(),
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
                    ui.add(Label::new(
                        body_small("时间范围").color(palette.text_secondary),
                    ));
                    egui::ComboBox::from_id_salt("monitor_time_window")
                        .selected_text(
                            TimeWindow::ALL
                                .iter()
                                .find(|(window, _)| *window == self.metric_time_window)
                                .map_or("最近 15 分钟", |(_, label)| *label),
                        )
                        .show_ui(ui, |ui| {
                            for (window, label) in TimeWindow::ALL {
                                selected_run_changed |= ui
                                    .selectable_value(&mut self.metric_time_window, window, label)
                                    .changed();
                            }
                        });
                    ui.add(Label::new(body_small("PID").color(palette.text_secondary)));
                    selected_run_changed |= ui
                        .add(
                            egui::TextEdit::singleline(&mut self.metric_process_filter)
                                .hint_text("所有进程")
                                .desired_width(105.0),
                        )
                        .changed();
                    if secondary_button_icon(ui, IconKind::Refresh, "刷新").clicked() {
                        self.request_monitor_runs();
                        self.request_metric_samples();
                    }
                    if self.metric_samples_reply.is_some() {
                        ui.add(Label::new(
                            body_small("正在刷新…").color(palette.text_muted),
                        ));
                    }
                });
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

        let Some(run) = self.selected_monitor_run().cloned() else {
            if self.monitor_runs_reply.is_some() {
                loading_state(ui, "正在加载已持久化的监控运行…");
            } else {
                let mut start = false;
                empty_state_with_action(
                    ui,
                    IconKind::SystemMonitor,
                    "暂无监控历史",
                    "开始监控以采集真实的系统测量数据。",
                    |ui| {
                        if ui
                            .add_enabled_ui(has_service && can_monitor_action, |ui| {
                                primary_button_icon(ui, IconKind::Play, "开始监控")
                            })
                            .inner
                            .clicked()
                        {
                            start = true;
                        }
                    },
                );
                if start {
                    self.start_monitoring();
                }
            }
            return;
        };

        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            ui.add(Label::new(
                mono(format!("开始于 {}", format_time(run.started_at)))
                    .color(palette.text_secondary),
            ));
            ui.add(Label::new(
                mono(format!("{} 个已持久化样本", run.sample_count)).color(palette.text_secondary),
            ));
            ui.add(Label::new(
                mono(format!("{} 个丢弃样本", run.dropped_samples)).color(palette.text_secondary),
            ));
            ui.add(Label::new(
                mono(format!("此窗口内 {} 个样本", self.metric_samples.len())).color(palette.text),
            ));
        });
        ui.add(Label::new(
            muted(format!(
                "原始样本 · 2 s UI 刷新 · 每次查询最多返回最新 {METRIC_QUERY_LIMIT} 行"
            ))
            .color(palette.text_muted),
        ));
        if self.metric_samples.len() == METRIC_QUERY_LIMIT {
            ui.add_space(6.0);
            warning_banner(ui, "已达到样本上限。缩小时间范围以获得更完整的视图。");
        }
        if let Some(error) = &run.last_error {
            ui.add_space(6.0);
            render_monitor_run_notice(ui, &run, error);
        }

        ui.add_space(12.0);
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
        let gpu_value = if gpu_engines == 0 {
            self.metric_card_value(MetricType::GpuEngineUtilizationPercent)
        } else {
            format!("{gpu_engines} 个引擎作用域")
        };
        ui.columns(3, |columns| {
            stat_tile(
                &mut columns[0],
                "CPU 利用率",
                cpu,
                "系统作用域最新样本",
                Tone::Neutral,
            );
            stat_tile(
                &mut columns[1],
                "已用物理内存",
                memory,
                "最新物理内存样本",
                Tone::Neutral,
            );
            stat_tile(
                &mut columns[2],
                "网络下载",
                network_down,
                "最新网络下载吞吐量",
                Tone::Neutral,
            );
        });
        ui.add_space(12.0);
        ui.horizontal_wrapped(|ui| {
            metric_card(ui, "磁盘读取", &disk_read);
            metric_card(ui, "GPU 引擎", &gpu_value);
        });
        ui.add_space(12.0);

        ui.columns(2, |columns| {
            render_metric_chart(
                &mut columns[0],
                "CPU 利用率",
                &self.metric_samples,
                &[MetricType::SystemCpuUtilizationPercent],
                "%",
            );
            render_metric_chart(
                &mut columns[1],
                "物理内存",
                &self.metric_samples,
                &[MetricType::PhysicalMemoryUsedBytes],
                "bytes",
            );
            render_metric_chart(
                &mut columns[0],
                "磁盘吞吐量",
                &self.metric_samples,
                &[
                    MetricType::DiskReadBytesPerSecond,
                    MetricType::DiskWriteBytesPerSecond,
                ],
                "bytes/s",
            );
            render_metric_chart(
                &mut columns[1],
                "网络吞吐量",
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

        ui.add_space(12.0);
        let _ = Card::new().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.add(Label::new(heading("CPU 核心").color(palette.text)));
            ui.add_space(6.0);
            let cores = self
                .metric_samples
                .iter()
                .filter(|item| item.sample.metric_type == MetricType::CpuCoreUtilizationPercent)
                .collect::<Vec<_>>();
            if cores.is_empty() {
                ui.add(Label::new(
                    body_small(self.metric_status_message(MetricType::CpuCoreUtilizationPercent))
                        .color(palette.text_secondary),
                ));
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
                    .max_height(196.0)
                    .show_rows(ui, 30.0, latest_cores.len(), |ui, rows| {
                        for index in rows {
                            let sample = &latest_cores[index].sample;
                            let ratio = sample.metric_value.unwrap_or_default().clamp(0.0, 100.0)
                                as f32
                                / 100.0;
                            ui.horizontal(|ui| {
                                ui.add(
                                    Label::new(
                                        mono(sample.scope.as_deref().unwrap_or("CPU 核心"))
                                            .color(palette.text),
                                    )
                                    .truncate(),
                                );
                                inline_meter(
                                    ui,
                                    ratio,
                                    if ratio >= 0.9 {
                                        Tone::Danger
                                    } else if ratio >= 0.75 {
                                        Tone::Warning
                                    } else {
                                        Tone::Accent
                                    },
                                    170.0,
                                );
                                ui.add(Label::new(mono(format_metric_value(
                                    sample.metric_value,
                                    &sample.unit,
                                ))));
                                ui.add(Label::new(
                                    body_small(status_text(sample.collection_status))
                                        .color(palette.text_muted),
                                ));
                            });
                        }
                    });
            }
        });

        ui.add_space(12.0);
        let _ = Card::new().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.add(Label::new(heading("进程内存排行").color(palette.text)));
            ui.add_space(4.0);
            ui.add(Label::new(
                body_small(if self.metric_process_filter.trim().is_empty() {
                    "每个进程实例最新观测到的工作集与私有内存。"
                } else {
                    "按 PID 查询筛选后的进程内存样本。保留 PID 创建标识以区分复用。"
                })
                .color(palette.text_secondary),
            ));
            ui.add_space(6.0);
            let samples = if self.metric_process_filter.trim().is_empty() {
                &self.metric_samples
            } else {
                &self.process_metric_samples
            };
            let ranking = process_memory_ranking(samples);
            if ranking.is_empty() {
                ui.add(Label::new(
                    body_small(if self.metric_query_loaded {
                        "此时间窗口内没有进程内存样本。"
                    } else {
                        "正在等待进程内存样本…"
                    })
                    .color(palette.text_secondary),
                ));
            } else {
                egui::ScrollArea::vertical()
                    .id_salt("metric_process_memory_rows")
                    .max_height(220.0)
                    .show_rows(ui, 30.0, ranking.len(), |ui, rows| {
                        for index in rows {
                            let row = &ranking[index];
                            ui.horizontal(|ui| {
                                ui.add(Label::new(
                                    mono(format!("PID {}", row.process.process_id))
                                        .color(palette.text),
                                ));
                                ui.add(Label::new(
                                    mono(format!("实例 {}", row.process.creation_time_100ns))
                                        .color(palette.text_muted),
                                ));
                                ui.add(Label::new(mono(format!(
                                    "工作集 · {}",
                                    format_metric_value(row.working_set_bytes, "bytes")
                                ))));
                                ui.add(Label::new(mono(format!(
                                    "私有内存 · {}",
                                    format_metric_value(row.private_bytes, "bytes")
                                ))));
                                ui.add(Label::new(
                                    mono(format_time(row.timestamp)).color(palette.text_muted),
                                ));
                            });
                        }
                    });
            }
        });

        ui.add_space(12.0);
        let _ = Card::new().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.add(Label::new(heading("GPU 引擎活动").color(palette.text)));
            ui.add_space(6.0);
            let gpu = latest_scoped_values(
                &self.metric_samples,
                MetricType::GpuEngineUtilizationPercent,
            );
            if gpu.is_empty() {
                ui.add(Label::new(
                    body_small(self.metric_status_message(MetricType::GpuEngineUtilizationPercent))
                        .color(palette.text_secondary),
                ));
            } else {
                egui::ScrollArea::vertical()
                    .id_salt("metric_gpu_engines")
                    .max_height(150.0)
                    .show_rows(ui, 30.0, gpu.len(), |ui, rows| {
                        for index in rows {
                            let (scope, value, status) = &gpu[index];
                            ui.horizontal(|ui| {
                                ui.add(Label::new(mono(scope).color(palette.text)).truncate());
                                if let Some(value) = value {
                                    inline_meter(
                                        ui,
                                        value.clamp(0.0, 100.0) as f32 / 100.0,
                                        if *value >= 90.0 {
                                            Tone::Danger
                                        } else if *value >= 75.0 {
                                            Tone::Warning
                                        } else {
                                            Tone::Accent
                                        },
                                        180.0,
                                    );
                                    ui.add(Label::new(mono(format!("{value:.1}%"))));
                                } else {
                                    ui.add(Label::new(mono("—").color(palette.text_muted)));
                                }
                                ui.add(Label::new(body_small(*status).color(palette.text_muted)));
                            });
                        }
                    });
            }
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                ui.add(Label::new(mono(format!(
                    "专用内存 · {}",
                    self.metric_card_scoped_value(MetricType::GpuDedicatedMemoryBytes, "adapter")
                ))));
                ui.add(Label::new(mono(format!(
                    "共享内存 · {}",
                    self.metric_card_scoped_value(MetricType::GpuSharedMemoryBytes, "adapter")
                ))));
                ui.add(Label::new(mono(format!(
                    "温度 · {}",
                    self.metric_card_value(MetricType::TemperatureCelsius)
                ))));
                ui.add(Label::new(mono(format!(
                    "功耗 · {}",
                    self.metric_card_value(MetricType::PowerWatts)
                ))));
            });
        });

        ui.add_space(12.0);
        let _ = Card::new().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.add(Label::new(heading("指标详情").color(palette.text)));
            ui.add_space(4.0);
            ui.add(Label::new(
                body_small("原始样本保留来源、作用域、状态、单位以及可用时的进程标识。")
                    .color(palette.text_secondary),
            ));
            ui.add_space(8.0);
            if self.metric_samples.is_empty() {
                ui.add(Label::new(
                    body_small(if self.metric_query_loaded {
                        "此时间窗口内没有指标样本。"
                    } else {
                        "正在等待指标历史…"
                    })
                    .color(palette.text_secondary),
                ));
                return;
            }
            ui.horizontal(|ui| {
                ui.add(Label::new(section_label("时间").color(palette.text_muted)));
                ui.add_space(56.0);
                ui.add(Label::new(section_label("指标").color(palette.text_muted)));
                ui.add_space(112.0);
                ui.add(Label::new(section_label("数值").color(palette.text_muted)));
                ui.add_space(42.0);
                ui.add(Label::new(
                    section_label("作用域 / 来源 / 状态").color(palette.text_muted),
                ));
            });
            divider(ui);
            egui::ScrollArea::vertical()
                .id_salt("metric_details_rows")
                .max_height(300.0)
                .auto_shrink([false, false])
                .show_rows(ui, 48.0, self.metric_samples.len(), |ui, rows| {
                    for index in rows {
                        let stored = &self.metric_samples[index];
                        let sample = &stored.sample;
                        ui.horizontal(|ui| {
                            ui.add(Label::new(
                                mono(format_time(sample.timestamp)).color(palette.text_muted),
                            ));
                            ui.add_space(8.0);
                            ui.add(Label::new(
                                body_small(metric_type_label(sample.metric_type))
                                    .color(palette.text),
                            ));
                            ui.add_space(8.0);
                            ui.add(Label::new(mono(format_metric_value(
                                sample.metric_value,
                                &sample.unit,
                            ))));
                            let scope = sample.scope.as_deref().unwrap_or("系统");
                            let process = sample
                                .process_instance_id
                                .map_or_else(String::new, |identity| {
                                    format!(" · PID {}", identity.process_id)
                                });
                            ui.add(Label::new(
                                body_small(format!(
                                    "{scope}{process} · {} · {}",
                                    sample.source,
                                    status_text(sample.collection_status)
                                ))
                                .color(palette.text_secondary),
                            ));
                        });
                        if let Some(error) = &sample.error_message {
                            error_line(ui, error);
                        }
                    }
                });
        });
    }

    fn render_network_lab(&mut self, ui: &mut egui::Ui) {
        let palette = Palette::for_ui(ui);
        let reduce_motion = self.reduce_motion;
        page_header(
            ui,
            "网络实验台",
            "网络接口测量与已存储的 TCP 连接证据。",
            |_ui| {},
        );
        ui.add(Label::new(
            body_small("不会采集数据包载荷。接口流量始终不会归属到进程。")
                .color(palette.text_secondary),
        ));
        ui.add_space(10.0);

        let mut selection_changed = false;
        let _ = Card::new()
            .padding(egui::Margin::symmetric(14, 10))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    ui.add(Label::new(
                        body_small("追踪会话").color(palette.text_secondary),
                    ));
                    let session_text = self
                        .network_lab
                        .session_id
                        .and_then(|id| {
                            self.sessions
                                .iter()
                                .find(|session| session.session_id == id)
                        })
                        .map_or_else(
                            || "所有追踪会话".to_owned(),
                            |session| {
                                format!(
                                    "{} · {}",
                                    session_display_name(session),
                                    session.session_id
                                )
                            },
                        );
                    egui::ComboBox::from_id_salt("network_lab_trace_session")
                        .selected_text(session_text)
                        .show_ui(ui, |ui| {
                            selection_changed |= ui
                                .selectable_value(
                                    &mut self.network_lab.session_id,
                                    None,
                                    "所有追踪会话",
                                )
                                .changed();
                            for session in &self.sessions {
                                selection_changed |= ui
                                    .selectable_value(
                                        &mut self.network_lab.session_id,
                                        Some(session.session_id),
                                        format!(
                                            "{} · {}",
                                            session_display_name(session),
                                            session.session_id
                                        ),
                                    )
                                    .changed();
                            }
                        });

                    ui.add(Label::new(
                        body_small("监控运行").color(palette.text_secondary),
                    ));
                    let selected_text = self.selected_monitor_run().map_or_else(
                        || "暂无已录制监控运行".to_owned(),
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

                    ui.add(Label::new(
                        body_small("时间范围").color(palette.text_secondary),
                    ));
                    egui::ComboBox::from_id_salt("network_lab_time_window")
                        .selected_text(
                            TimeWindow::ALL
                                .iter()
                                .find(|(window, _)| *window == self.metric_time_window)
                                .map_or("最近 15 分钟", |(_, label)| *label),
                        )
                        .show_ui(ui, |ui| {
                            for (window, label) in TimeWindow::ALL {
                                selection_changed |= ui
                                    .selectable_value(&mut self.metric_time_window, window, label)
                                    .changed();
                            }
                        });

                    ui.add(Label::new(
                        body_small("进程 ID").color(palette.text_secondary),
                    ));
                    selection_changed |= ui
                        .add(
                            egui::TextEdit::singleline(&mut self.metric_process_filter)
                                .hint_text("所有进程")
                                .desired_width(115.0),
                        )
                        .changed();
                    if secondary_button_icon(ui, IconKind::Refresh, "刷新网络数据").clicked()
                    {
                        self.request_monitor_runs();
                        selection_changed = true;
                    }
                });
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
            self.performance_analysis_cancelled = None;
            self.request_metric_samples();
            self.reset_network_lab_queries();
        }

        ui.add_space(8.0);
        if let Some(run) = self.selected_monitor_run().cloned() {
            let active_run_id = (run.state == MonitorRunState::Recording).then_some(run.run_id);
            ui.horizontal_wrapped(|ui| {
                let _ = live_dot(ui, active_run_id.is_some(), reduce_motion);
                let _ = badge(
                    ui,
                    monitor_state_text(run.state),
                    monitor_state_tone(run.state),
                );
                ui.add(Label::new(
                    mono(format!("运行 {}", run.run_id)).color(palette.text_secondary),
                ));
                ui.add(Label::new(
                    mono(format!(
                        "{} 个已持久化样本 · {} 个丢弃",
                        run.sample_count, run.dropped_samples
                    ))
                    .color(palette.text_muted),
                ));
                if let Some(run_id) = active_run_id {
                    if ui
                        .add_enabled_ui(self.monitor_action_reply.is_none(), |ui| {
                            secondary_button_icon(ui, IconKind::Stop, "停止监控")
                        })
                        .inner
                        .clicked()
                    {
                        self.stop_monitoring(run_id);
                    }
                } else if ui
                    .add_enabled_ui(
                        self.has_service() && self.monitor_action_reply.is_none(),
                        |ui| primary_button_icon(ui, IconKind::Play, "开始监控"),
                    )
                    .inner
                    .clicked()
                {
                    self.start_monitoring();
                }
            });
            if let Some(error) = &run.last_error {
                ui.add_space(6.0);
                render_monitor_run_notice(ui, &run, error);
            }
        } else {
            ui.horizontal_wrapped(|ui| {
                ui.add(Label::new(
                    body_small("未选择已持久化的监控运行。").color(palette.text_secondary),
                ));
                if ui
                    .add_enabled_ui(
                        self.has_service() && self.monitor_action_reply.is_none(),
                        |ui| primary_button_icon(ui, IconKind::Play, "开始监控"),
                    )
                    .inner
                    .clicked()
                {
                    self.start_monitoring();
                }
            });
        }

        ui.add_space(8.0);
        let live_session_id = self.live_session().map(|session| session.session_id);
        ui.horizontal_wrapped(|ui| {
            if let Some(session_id) = live_session_id {
                let _ = live_dot(ui, true, reduce_motion);
                let _ = badge(ui, "实时网络 ETW 采集", Tone::Success);
                ui.add(Label::new(
                    mono(format!("会话 {}", session_id)).color(palette.text_secondary),
                ));
                if ui
                    .add_enabled_ui(self.session_action_reply.is_none(), |ui| {
                        secondary_button_icon(ui, IconKind::Stop, "停止网络 ETW 采集")
                    })
                    .inner
                    .clicked()
                {
                    self.stop_live(session_id);
                }
            } else {
                let _ = live_dot(ui, false, reduce_motion);
                let _ = badge(ui, "网络 ETW 采集已停止", Tone::Neutral);
                if ui
                    .add_enabled_ui(
                        self.has_service() && self.session_action_reply.is_none(),
                        |ui| secondary_button_icon(ui, IconKind::Play, "开始网络 ETW 采集"),
                    )
                    .inner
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
                "提供程序不可用"
            } else if status.running {
                "提供程序运行中"
            } else {
                "提供程序已停止"
            };
            let _ = Card::new()
                .padding(egui::Margin::symmetric(14, 10))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.add(Label::new(
                        section_label("实时网络采集状态").color(palette.text_muted),
                    ));
                    ui.add_space(4.0);
                    ui.add(
                        Label::new(
                            body_small(format!(
                                "{} · 会话 {:?} · Kernel-Network 回调 {} · TCPIP 回调 {} · ETW 丢失事件 {} · 队列丢弃 {} · 解码错误 {}",
                                collector_state,
                                status.session_id,
                                status.collector.kernel_network_callbacks_seen,
                                status.collector.tcpip_callbacks_seen,
                                status.collector.etw_events_lost,
                                status.collector.queue_dropped_events,
                                status.collector.decode_errors
                            ))
                            .color(palette.text_secondary),
                        )
                        .wrap(),
                    );
                    ui.add(
                        Label::new(
                            body_small(format!(
                                "存储已接受 {} · 已持久化 {} · 队列丢弃 {} · 写入失败 {} · 写错误 {}",
                                status.storage.submitted_events,
                                status.storage.persisted_events,
                                status.storage.dropped_events,
                                status.storage.write_failed_events,
                                status.storage.write_errors
                            ))
                            .color(palette.text_secondary),
                        )
                        .wrap(),
                    );
                    if let Some(error) = &status.last_error {
                        ui.add_space(6.0);
                        error_banner(ui, format!("网络提供程序状态 · {error}"));
                    }
                    if let Some(error) = &status.collector.last_decode_error {
                        ui.add_space(6.0);
                        error_banner(ui, format!("最近网络解码错误 · {error}"));
                    }
                    if let Some(error) = &status.storage.last_error {
                        ui.add_space(6.0);
                        error_banner(ui, format!("最近网络存储错误 · {error}"));
                    }
                    if let Some(updated_at) = status.updated_at {
                        ui.add(Label::new(
                            mono(format!("实时网络计数器更新于 {}", format_time(updated_at)))
                                .color(palette.text_muted),
                        ));
                    }
                });
        }
        if let Some(statistics) = &self.network_lab.collection_stats {
            let _ = Card::new()
                .padding(egui::Margin::symmetric(14, 10))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.add(Label::new(
                        section_label("网络采集器统计").color(palette.text_muted),
                    ));
                    ui.add_space(4.0);
                    ui.add(
                        Label::new(
                            body_small(format!(
                                "网络采集器 · 回调 {} · ETW 丢失事件 {} · 日志缓冲区丢失 {} · 实时缓冲区丢失 {} · 队列丢弃 {} · 解码错误 {} · 存储写入失败 {}",
                                statistics.callbacks_seen,
                                statistics.etw_events_lost,
                                statistics.etw_log_buffers_lost,
                                statistics.etw_realtime_buffers_lost,
                                statistics.queue_dropped_events,
                                statistics.decode_errors,
                                statistics.storage_write_failed_events
                            ))
                            .color(palette.text_secondary),
                        )
                        .wrap(),
                    );
                    ui.add(
                        Label::new(
                            body_small(format!(
                                "队列饱和 {} · 消费者断开丢弃 {} · 存储队列丢弃 {} · 写入失败 {} · 回调崩溃 {}",
                                statistics.queue_saturated_events,
                                statistics.consumer_disconnected_drops,
                                statistics.storage_queue_drops,
                                statistics.storage_write_failed_events,
                                statistics.callback_panics
                            ))
                            .color(palette.text_secondary),
                        )
                        .wrap(),
                    );
                    if let Some(error) = &statistics.last_decode_error {
                        ui.add_space(6.0);
                        error_banner(ui, format!("最近解码错误 · {error}"));
                    }
                    if let Some(error) = &statistics.last_storage_error {
                        ui.add_space(6.0);
                        error_banner(ui, format!("最近存储错误 · {error}"));
                    }
                });
        } else if self.network_lab.session_id.is_some()
            && self.network_lab.collection_stats_reply.is_none()
            && self.network_lab.query_loaded
        {
            ui.add(Label::new(
                body_small("所选会话没有已持久化的网络采集器统计。无法从空事件列表推断提供程序可用性或事件覆盖。")
                    .color(palette.text_secondary),
            ));
        }

        if self.metric_samples_reply.is_some() {
            loading_state(ui, "正在从 SQLite 加载有界网络指标历史…");
        }
        if let Some(run) = self.selected_monitor_run().cloned() {
            ui.add(Label::new(
                muted(format!(
                    "窗口包含 {} 个样本（每次查询最多 {} 个最新指标样本）· 运行 {} · 查询时间戳在 SQLite 中筛选",
                    self.metric_samples.len(),
                    METRIC_QUERY_LIMIT,
                    run.run_id
                ))
                .color(palette.text_secondary),
            ));
            if self.metric_samples.len() == METRIC_QUERY_LIMIT {
                ui.add_space(6.0);
                warning_banner(ui, "已达到样本上限。缩小时间范围以获得更完整的视图。");
            }
        }

        ui.add_space(10.0);
        let download = self.metric_card_value(MetricType::NetworkTotalDownloadBytesPerSecond);
        let upload = self.metric_card_value(MetricType::NetworkTotalUploadBytesPerSecond);
        let connections = self.metric_card_value(MetricType::TcpConnectionCount);
        ui.columns(3, |columns| {
            stat_tile(
                &mut columns[0],
                "接口下载",
                download,
                "最新接口总下载吞吐量",
                Tone::Neutral,
            );
            stat_tile(
                &mut columns[1],
                "接口上传",
                upload,
                "最新接口总上传吞吐量",
                Tone::Neutral,
            );
            stat_tile(
                &mut columns[2],
                "TCP 连接数",
                connections,
                "GetExtendedTcpTable 所有者 PID 快照",
                Tone::Neutral,
            );
        });
        ui.add_space(6.0);
        ui.add(
            Label::new(
                muted("来源：GetIfTable2 累计接口字节数与 GetExtendedTcpTable 所有者 PID 快照。这些是 Windows 接口与 TCP 表测量，而非应用层遥测。")
                    .color(palette.text_muted),
            )
            .wrap(),
        );
        ui.add_space(10.0);

        ui.columns(2, |columns| {
            render_metric_chart(
                &mut columns[0],
                "接口下载吞吐量",
                &self.metric_samples,
                &[
                    MetricType::NetworkDownloadBytesPerSecond,
                    MetricType::NetworkTotalDownloadBytesPerSecond,
                ],
                "bytes/s",
            );
            render_metric_chart(
                &mut columns[1],
                "接口上传吞吐量",
                &self.metric_samples,
                &[
                    MetricType::NetworkUploadBytesPerSecond,
                    MetricType::NetworkTotalUploadBytesPerSecond,
                ],
                "bytes/s",
            );
        });
        ui.add_space(8.0);

        collapsible(
            ui,
            "network_interface_traffic",
            "逐接口流量",
            false,
            |ui| {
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
                    if target
                        .is_none_or(|current| stored.sample.timestamp >= current.sample.timestamp)
                    {
                        *target = Some(stored);
                    }
                }
                if interfaces.is_empty() {
                    ui.add(Label::new(
                        body_small(if self.metric_query_loaded {
                            "此运行与时间窗口内没有逐接口网络测量。"
                        } else {
                            "正在等待已持久化的接口测量…"
                        })
                        .color(palette.text_secondary),
                    ));
                } else {
                    egui::ScrollArea::vertical()
                        .id_salt("network_interface_rows")
                        .max_height(220.0)
                        .show_rows(ui, 90.0, interfaces.len(), |ui, rows| {
                            for (index, (scope, (download, upload))) in
                                interfaces.iter().enumerate()
                            {
                                if !rows.contains(&index) {
                                    continue;
                                }
                                let _ = panel(ui, |ui| {
                                    ui.set_min_width(ui.available_width());
                                    ui.add(Label::new(mono(scope).color(palette.text)));
                                    ui.add_space(2.0);
                                    ui.horizontal_wrapped(|ui| {
                                        render_network_metric_observation(ui, "下载", *download);
                                        render_network_metric_observation(ui, "上传", *upload);
                                    });
                                });
                            }
                        });
                }
            },
        );

        collapsible(
            ui,
            "network_process_tcp_rankings",
            "进程 TCP 连接数排行",
            false,
            |ui| {
                ui.add(Label::new(
                    body_small("GetExtendedTcpTable 所有者 PID 行是采样的连接数视图。不会根据接口计数器推断进程字节吞吐量。")
                        .color(palette.text_secondary),
                ));
                let process_samples = if self.metric_process_filter.trim().is_empty() {
                    &self.metric_samples
                } else {
                    &self.process_metric_samples
                };
                let rows = latest_process_tcp_connection_counts(process_samples);
                if rows.is_empty() {
                    ui.add(Label::new(
                        body_small(
                            if !self.metric_process_filter.trim().is_empty()
                                && !self.process_metric_query_loaded
                            {
                                "正在等待筛选后的进程快照查询…"
                            } else {
                                "此窗口内没有进程范围的 TCP 连接数样本。未知归属保持未分配。"
                            },
                        )
                        .color(palette.text_secondary),
                    ));
                } else {
                    egui::ScrollArea::vertical()
                        .id_salt("network_process_rankings")
                        .max_height(240.0)
                        .show_rows(ui, 66.0, rows.len(), |ui, visible_rows| {
                            for index in visible_rows {
                                let row = &rows[index];
                                ui.horizontal_wrapped(|ui| {
                                    ui.add(Label::new(
                                        mono(format!("PID {}", row.process_id)).color(palette.text),
                                    ));
                                    ui.add(Label::new(
                                        mono(format!("实例创建于 {}", row.creation_time_100ns))
                                            .color(palette.text_muted),
                                    ));
                                    let sample = &row.sample.sample;
                                    let value_text = sample.metric_value.map_or_else(
                                        || status_text(sample.collection_status).to_owned(),
                                        |value| format!("{value:.0} 个 TCP 连接"),
                                    );
                                    let _ = badge(
                                        ui,
                                        value_text,
                                        collection_tone(sample.collection_status),
                                    );
                                    ui.add(Label::new(
                                        body_small(format!(
                                            "{} · {}",
                                            format_time(sample.timestamp),
                                            sample.source
                                        ))
                                        .color(palette.text_secondary),
                                    ));
                                });
                                if let Some(error) = &row.sample.sample.error_message {
                                    error_line(ui, error);
                                }
                            }
                        });
                }
            },
        );

        collapsible(
            ui,
            "network_etw_process_activity",
            "已存储的 ETW 进程网络活动",
            false,
            |ui| {
                ui.add(
                    Label::new(
                        body_small("此排行仅汇总 TCP/IP ETW 中明确观测到的字节与连接事件。连接数表示提供程序键连接代次。来自不同提供程序的相同四元组不会合并。接口计数器与采样的 TCP 表行不计入。一个代次不保证等于一个唯一应用层连接。")
                            .color(palette.text_secondary),
                    )
                    .wrap(),
                );
                if self.network_lab.ranking_reply.is_some() {
                    loading_state(ui, "正在加载归属到进程的网络证据…");
                }
                if self.network_lab.ranking.is_empty() {
                    ui.add(Label::new(
                        body_small(if self.network_lab.query_loaded {
                            "此窗口内没有归属到进程的 TCP/IP ETW 活动。"
                        } else {
                            "正在等待进程活动排行…"
                        })
                        .color(palette.text_secondary),
                    ));
                } else {
                    let process_filter = self.metric_process_filter.trim().parse::<u32>().ok();
                    let ranking = self
                        .network_lab
                        .ranking
                        .iter()
                        .filter(|row| process_filter.is_none_or(|pid| row.process_id == Some(pid)))
                        .collect::<Vec<_>>();
                    if ranking.is_empty() {
                        ui.add(Label::new(
                            body_small(if let Some(pid) = process_filter {
                                format!(
                                    "此窗口内未观测到 PID {pid} 的归属到进程的 TCP/IP ETW 活动。"
                                )
                            } else {
                                "没有符合当前进程筛选的归属到进程的 TCP/IP ETW 活动。".to_owned()
                            })
                            .color(palette.text_secondary),
                        ));
                    } else {
                        if process_filter.is_none() {
                            ui.add(Label::new(
                                muted(format!(
                                    "排行仅包含此窗口内前 {NETWORK_RANKING_LIMIT} 个进程。"
                                ))
                                .color(palette.text_muted),
                            ));
                        }
                        egui::ScrollArea::vertical()
                            .id_salt("network_etw_process_rankings")
                            .max_height(240.0)
                            .show_rows(ui, 104.0, ranking.len(), |ui, rows| {
                                for index in rows {
                                    let row = ranking[index];
                                    let _ = panel(ui, |ui| {
                                        ui.set_min_width(ui.available_width());
                                        ui.horizontal_wrapped(|ui| {
                                            ui.add(Label::new(
                                                display_text(
                                                    row.process_id.map_or_else(
                                                        || "未知进程".to_owned(),
                                                        |pid| format!("PID {pid}"),
                                                    ),
                                                    14.0,
                                                )
                                                .strong()
                                                .color(palette.text),
                                            ));
                                            let _ = badge(
                                                ui,
                                                format!("{} 个连接代次", row.connection_count),
                                                Tone::Neutral,
                                            );
                                            let _ = badge(
                                                ui,
                                                format!("{} 个网络事件", row.event_count),
                                                Tone::Accent,
                                            );
                                            if row.failed_connections > 0
                                                || row.reset_connections > 0
                                            {
                                                let _ = badge(
                                                    ui,
                                                    format!(
                                                        "失败 {} · 重置 {}",
                                                        row.failed_connections,
                                                        row.reset_connections
                                                    ),
                                                    Tone::Warning,
                                                );
                                            } else {
                                                ui.add(Label::new(
                                                    body_small(format!(
                                                        "失败 {} · 重置 {}",
                                                        row.failed_connections,
                                                        row.reset_connections
                                                    ))
                                                    .color(palette.text_secondary),
                                                ));
                                            }
                                        });
                                        ui.add(Label::new(
                                            mono(format!(
                                                "发送 {} B · 接收 {} B · 重传 {} B · {}",
                                                row.transmitted_bytes,
                                                row.received_bytes,
                                                row.retransmitted_bytes,
                                                format_network_process_attribution(
                                                    &row.process_attribution
                                                )
                                            ))
                                            .color(palette.text_secondary),
                                        ));
                                    });
                                }
                            });
                    }
                }
            },
        );

        collapsible(
            ui,
            "network_tcp_connection_history",
            "TCP 连接历史与生命周期",
            false,
            |ui| {
                if self.network_lab.connection_reply.is_some() {
                    loading_state(ui, "正在从 SQLite 加载 ETW 支撑的 TCP 生命周期记录…");
                }
                if self.network_lab.connections.is_empty() {
                    ui.add(Label::new(
                        body_small(if self.network_lab.query_loaded {
                            "此追踪会话与时间窗口不存在 TCP 生命周期记录。提供程序可用性与事件覆盖随采集一同记录。"
                        } else {
                            "正在等待已持久化的 TCP 生命周期记录…"
                        })
                        .color(palette.text_secondary),
                    ));
                } else {
                    ui.add(Label::new(
                        muted(format!(
                            "已加载 {} 个连接生命周期 · 四元组不作为标识 · 每条记录是一个提供程序键代次",
                            self.network_lab.connections.len()
                        ))
                        .color(palette.text_muted),
                    ));
                    let abnormal = self
                        .network_lab
                        .connections
                        .iter()
                        .filter(|connection| {
                            matches!(
                                connection.lifecycle,
                                tracelens_network::ConnectionLifecycle::Failed
                                    | tracelens_network::ConnectionLifecycle::TimedOut
                                    | tracelens_network::ConnectionLifecycle::Reset
                                    | tracelens_network::ConnectionLifecycle::IdentityReusedWithoutClose
                                    | tracelens_network::ConnectionLifecycle::Unknown
                            )
                        })
                        .collect::<Vec<_>>();
                    collapsible(
                        ui,
                        "network_abnormal_connections",
                        format!("异常或不完整结果 · {}", abnormal.len()),
                        false,
                        |ui| {
                            if abnormal.is_empty() {
                                ui.add(Label::new(
                                    body_small("已加载页面中没有失败、超时、重置或未关闭即键复用的生命周期。")
                                        .color(palette.text_secondary),
                                ));
                            } else {
                                egui::ScrollArea::vertical()
                                    .id_salt("network_abnormal_connections_rows")
                                    .max_height(180.0)
                                    .show_rows(ui, 58.0, abnormal.len(), |ui, rows| {
                                        for index in rows {
                                            let connection = abnormal[index];
                                            ui.horizontal_wrapped(|ui| {
                                                let _ = badge(
                                                    ui,
                                                    format!("{:?}", connection.lifecycle),
                                                    Tone::Warning,
                                                );
                                                ui.add(Label::new(
                                                    mono(connection.tuple.as_ref().map_or_else(
                                                        || "未知四元组".to_owned(),
                                                        format_network_tuple,
                                                    ))
                                                    .color(palette.text),
                                                ));
                                                ui.add(Label::new(
                                                    mono(format!(
                                                        "PID {}",
                                                        connection.process_id.map_or_else(
                                                            || "未知".to_owned(),
                                                            |pid| pid.to_string()
                                                        )
                                                    ))
                                                    .color(palette.text_secondary),
                                                ));
                                            });
                                            ui.add(Label::new(
                                                mono(format!(
                                                    "提供程序 {:032x} · 键 {} · 代次 {} · {} · {} 次观测",
                                                    connection.id.provider_guid,
                                                    connection.id.source_key,
                                                    connection.id.generation,
                                                    format_network_process_attribution(
                                                        &connection.process_attribution
                                                    ),
                                                    connection.observation_count
                                                ))
                                                .color(palette.text_muted),
                                            ));
                                        }
                                    });
                            }
                        },
                    );
                    egui::ScrollArea::vertical()
                        .id_salt("network_connection_rows")
                        .max_height(360.0)
                        .show_rows(ui, 150.0, self.network_lab.connections.len(), |ui, rows| {
                            for index in rows {
                                let connection = &self.network_lab.connections[index];
                                let _ = panel(ui, |ui| {
                                    ui.set_min_width(ui.available_width());
                                    ui.horizontal_wrapped(|ui| {
                                        let _ = badge(
                                            ui,
                                            format!("{:?}", connection.lifecycle),
                                            Tone::Neutral,
                                        );
                                        ui.add(Label::new(
                                            mono(connection.tuple.as_ref().map_or_else(
                                                || "未知四元组".to_owned(),
                                                format_network_tuple,
                                            ))
                                            .color(palette.text),
                                        ));
                                        ui.add(Label::new(
                                            mono(format!(
                                                "PID {}",
                                                connection.process_id.map_or_else(
                                                    || "未知".to_owned(),
                                                    |pid| pid.to_string()
                                                )
                                            ))
                                            .color(palette.text_secondary),
                                        ));
                                    });
                                    ui.add(
                                        Label::new(
                                            mono(format!(
                                                "{} · {}{} · {} 次观测 · 发送 {} B / 接收 {} B · 观测重传 {} · 提供程序报告 {:?}",
                                                format_time(connection.first_observed_at),
                                                connection.ended_at.map_or_else(
                                                    || "在最后一次观测时仍活动".to_owned(),
                                                    |ended| format!("结束于 {}", format_time(ended))
                                                ),
                                                format_network_process_attribution(
                                                    &connection.process_attribution
                                                ),
                                                connection.observation_count,
                                                connection.transmitted_bytes,
                                                connection.received_bytes,
                                                connection.retransmission_count,
                                                connection.provider_reported_retransmission_count
                                            ))
                                            .color(palette.text_secondary),
                                        )
                                        .truncate(),
                                    );
                                    ui.add(
                                        Label::new(
                                            mono(format!(
                                                "连接标识 · 会话 {} · 提供程序 {:032x} · 源键 {} · 代次 {}",
                                                connection.id.trace_session_id,
                                                connection.id.provider_guid,
                                                connection.id.source_key,
                                                connection.id.generation
                                            ))
                                            .color(palette.text_muted),
                                        )
                                        .truncate(),
                                    );
                                    let loaded_evidence_ids = self
                                        .network_lab
                                        .events
                                        .iter()
                                        .filter(|event| {
                                            event.connection_id.as_ref() == Some(&connection.id)
                                        })
                                        .map(|event| event.network_event_id)
                                        .collect::<Vec<_>>();
                                    ui.add(Label::new(
                                        body_small(if loaded_evidence_ids.is_empty() {
                                            "当前已加载事件页中没有此连接的源事件行。".to_owned()
                                        } else {
                                            format!(
                                                "已加载的原始网络事件 ID {loaded_evidence_ids:?}"
                                            )
                                        })
                                        .color(palette.text_muted),
                                    ));
                                });
                            }
                        });
                    if self.network_lab.connections_has_more {
                        ui.add_space(6.0);
                        if secondary_button_icon(ui, IconKind::Clock, "加载更早连接生命周期")
                            .clicked()
                        {
                            self.request_network_lab_data(true);
                        }
                    }
                }
            },
        );

        collapsible(
            ui,
            "network_timeline_and_anomalies",
            "网络事件时间线与异常",
            false,
            |ui| {
                ui.add(Label::new(heading("规则发现").color(palette.text)));
                ui.add_space(6.0);
                if self.network_lab.session_id.is_none() {
                    ui.add(Label::new(
                        body_small(
                            "选择一个追踪会话以运行规则分析。上方仍可查看跨会话的连接与事件历史。",
                        )
                        .color(palette.text_secondary),
                    ));
                } else if self.network_lab.anomaly_reply.is_some() {
                    loading_state(ui, "正在分析有界已存储网络事件证据…");
                } else if let Some(page) = &self.network_lab.anomalies {
                    ui.add(Label::new(
                        body_small(network_anomaly_coverage_summary(page))
                            .color(palette.text_secondary),
                    ));
                    if page.anomalies.is_empty() {
                        ui.add(Label::new(
                            body_small(
                                "此窗口内没有已配置的网络规则越过阈值。这并不表示网络完全无误。",
                            )
                            .color(palette.text_secondary),
                        ));
                    }
                    let mut findings = page.anomalies.clone();
                    let temporal_evidence = self
                        .metric_samples
                        .iter()
                        .filter_map(|stored| {
                            let sample = &stored.sample;
                            let relevant = matches!(
                                sample.metric_type,
                                MetricType::SystemCpuUtilizationPercent
                                    | MetricType::PhysicalMemoryUsedBytes
                                    | MetricType::DiskReadBytesPerSecond
                                    | MetricType::DiskWriteBytesPerSecond
                            );
                            (relevant
                                && sample.metric_value.is_some()
                                && sample.collection_status == CollectionStatus::Available)
                                .then(|| TemporalEvidence {
                                    label: format!(
                                        "{} · {}",
                                        metric_type_label(sample.metric_type),
                                        sample.source
                                    ),
                                    start: sample.timestamp,
                                    end: sample.timestamp,
                                    source_evidence_ids: vec![stored.metric_id.max(0) as u64],
                                })
                        })
                        .collect::<Vec<_>>();
                    attach_temporal_evidence(&mut findings, &temporal_evidence);
                    egui::ScrollArea::vertical()
                        .id_salt("network_anomaly_rows")
                        .max_height(420.0)
                        .show(ui, |ui| {
                            for finding in &findings {
                                let _ = panel(ui, |ui| {
                                    ui.set_min_width(ui.available_width());
                                    ui.horizontal_wrapped(|ui| {
                                        ui.add(Label::new(
                                            display_text(network_anomaly_label(finding.kind), 14.0)
                                                .strong()
                                                .color(palette.text),
                                        ));
                                        let tone = match finding.confidence {
                                            NetworkConfidence::Direct
                                            | NetworkConfidence::Strong => Tone::Signal,
                                            NetworkConfidence::Temporal
                                            | NetworkConfidence::Inferred => Tone::Warning,
                                        };
                                        let _ = badge(
                                            ui,
                                            format!(
                                                "置信度 {}",
                                                network_confidence_text(finding.confidence)
                                            ),
                                            tone,
                                        );
                                        ui.add(Label::new(
                                            mono(format!(
                                                "{} – {}",
                                                format_time(finding.start),
                                                format_time(finding.end)
                                            ))
                                            .color(palette.text_muted),
                                        ));
                                    });
                                    ui.add(Label::new(
                                        mono(format!(
                                            "规则 {} · 观测 {} / 阈值 {}",
                                            finding.rule_id,
                                            format_network_anomaly_value(
                                                finding.kind,
                                                finding.observed_value,
                                            ),
                                            format_network_anomaly_value(
                                                finding.kind,
                                                finding.threshold,
                                            ),
                                        ))
                                        .color(palette.text_secondary),
                                    ));
                                    ui.add(
                                        Label::new(
                                            body_small(&finding.evidence_description)
                                                .color(palette.text_secondary),
                                        )
                                        .wrap(),
                                    );
                                    ui.add(
                                        Label::new(
                                            mono(format!(
                                                "事件证据 ID {:?}",
                                                finding.evidence_event_ids
                                            ))
                                            .color(palette.text_muted),
                                        )
                                        .wrap(),
                                    );
                                    ui.add(
                                        Label::new(
                                            mono(format!("连接 ID {:?}", finding.connection_ids))
                                                .color(palette.text_muted),
                                        )
                                        .wrap(),
                                    );
                                    ui.add(
                                        Label::new(
                                            body_small(format!(
                                                "涉及进程归属 {:?}",
                                                finding
                                                    .process_attributions
                                                    .iter()
                                                    .map(format_network_process_attribution)
                                                    .collect::<Vec<_>>()
                                            ))
                                            .color(palette.text_secondary),
                                        )
                                        .wrap(),
                                    );
                                    ui.add(
                                        Label::new(
                                            body_small(&finding.interpretation_limit)
                                                .color(palette.text_muted),
                                        )
                                        .wrap(),
                                    );
                                    for association in &finding.temporal_associations {
                                        ui.add(
                                            Label::new(
                                                body_small(format!(
                                                    "时间重叠 · {} · 指标 ID {:?}。{}",
                                                    association.label,
                                                    association.source_evidence_ids,
                                                    association.explanation
                                                ))
                                                .color(palette.text_secondary),
                                            )
                                            .wrap(),
                                        );
                                    }
                                });
                                ui.add_space(6.0);
                            }
                        });
                } else {
                    ui.add(Label::new(
                        body_small(
                            "在所选追踪会话存在已存储的 TCP/IP ETW 事件之前，无法使用规则分析。",
                        )
                        .color(palette.text_secondary),
                    ));
                }

                ui.add_space(10.0);
                ui.add(Label::new(
                    heading("已存储网络事件时间线").color(palette.text),
                ));
                ui.add_space(6.0);
                if self.network_lab.event_reply.is_some() {
                    loading_state(ui, "正在加载事件窗口…");
                }
                if self.network_lab.events.is_empty() {
                    ui.add(Label::new(
                        body_small(if self.network_lab.query_loaded {
                            "此时间窗口未记录到规范化网络 ETW 事件。"
                        } else {
                            "正在等待规范化网络事件…"
                        })
                        .color(palette.text_secondary),
                    ));
                } else {
                    egui::ScrollArea::vertical()
                        .id_salt("network_event_timeline")
                        .max_height(380.0)
                        .show_rows(ui, 74.0, self.network_lab.events.len(), |ui, rows| {
                            for index in rows {
                                let stored = &self.network_lab.events[index];
                                ui.horizontal_wrapped(|ui| {
                                    ui.add(Label::new(
                                        mono(format_time(stored.event.timestamp))
                                            .color(palette.text_muted),
                                    ));
                                    let _ = badge(
                                        ui,
                                        network_event_kind_label(stored.event.kind),
                                        Tone::Neutral,
                                    );
                                    ui.add(Label::new(
                                        mono(format!(
                                            "event:{} · {} · 提供程序事件 {} v{}",
                                            stored.network_event_id,
                                            stored.event.provider.name,
                                            stored.event.provider_event_id,
                                            stored.event.provider_event_version
                                        ))
                                        .color(palette.text_secondary),
                                    ));
                                    ui.add(Label::new(
                                        mono(format!(
                                            "PID {}",
                                            stored.event.process_id.map_or_else(
                                                || "未知".to_owned(),
                                                |pid| pid.to_string()
                                            )
                                        ))
                                        .color(palette.text_secondary),
                                    ));
                                });
                                ui.add(
                                    Label::new(
                                        mono(format!(
                                            "{} · {} · {} · 连接源键 {:?} · 状态 {:?} · 超时 {:?} · 结果 {:?} · 字节 {:?} · 报告重传次数 {:?}",
                                            stored.event.protocol.map_or_else(
                                                || "协议未知".to_owned(),
                                                |protocol| format!("{protocol:?}")
                                            ),
                                            format_network_process_attribution(
                                                &stored.process_attribution
                                            ),
                                            stored.event.tuple.as_ref().map_or_else(
                                                || "元组不可用".to_owned(),
                                                format_network_tuple
                                            ),
                                            stored.event.connection_source_key,
                                            stored.event.connection_state,
                                            stored.event.timeout_kind,
                                            stored.event.status,
                                            stored.event.bytes,
                                            stored.event.reported_retransmission_count
                                        ))
                                        .color(palette.text_muted),
                                    )
                                    .wrap(),
                                );
                            }
                        });
                    if self.network_lab.events_has_more {
                        ui.add_space(6.0);
                        if secondary_button_icon(ui, IconKind::Clock, "加载更早网络事件").clicked()
                        {
                            self.request_network_lab_data(true);
                        }
                    }
                }
            },
        );

        collapsible(
            ui,
            "network_metric_evidence",
            "指标证据与采集状态",
            false,
            |ui| {
                ui.add(
                    Label::new(
                        body_small("指标样本与 TCP/IP ETW 记录作为独立数据源查询和显示。接口计数器从不归属到进程。不会采集数据包载荷。")
                            .color(palette.text_secondary),
                    )
                    .wrap(),
                );
                let network_samples = self
                    .metric_samples
                    .iter()
                    .filter(|stored| is_network_metric(stored.sample.metric_type))
                    .collect::<Vec<_>>();
                if network_samples.is_empty() {
                    ui.add(Label::new(
                        body_small(if self.metric_query_loaded {
                            "所选运行与时间窗口内没有网络指标样本。"
                        } else {
                            "尚未加载网络指标样本。"
                        })
                        .color(palette.text_secondary),
                    ));
                } else {
                    egui::ScrollArea::vertical()
                        .id_salt("network_metric_evidence_rows")
                        .max_height(240.0)
                        .show_rows(ui, 110.0, network_samples.len(), |ui, rows| {
                            for index in rows {
                                let stored = network_samples[index];
                                let sample = &stored.sample;
                                let _ = panel(ui, |ui| {
                                    ui.set_min_width(ui.available_width());
                                    ui.horizontal_wrapped(|ui| {
                                        ui.add(Label::new(
                                            mono(format!("metric:{}", stored.metric_id))
                                                .color(palette.text_muted),
                                        ));
                                        ui.add(Label::new(
                                            mono(format_time(sample.timestamp))
                                                .color(palette.text_muted),
                                        ));
                                        ui.add(Label::new(
                                            body_small(metric_type_label(sample.metric_type))
                                                .color(palette.text),
                                        ));
                                        ui.add(Label::new(mono(format_metric_value(
                                            sample.metric_value,
                                            &sample.unit,
                                        ))));
                                        let _ = badge(
                                            ui,
                                            status_text(sample.collection_status),
                                            collection_tone(sample.collection_status),
                                        );
                                    });
                                    ui.add(
                                        Label::new(
                                            mono(format!(
                                                "{} · {} · 作用域 {} · 进程 {}",
                                                sample.source,
                                                sample.unit,
                                                sample.scope.as_deref().unwrap_or("系统/接口聚合"),
                                                sample.process_instance_id.map_or_else(
                                                    || "未知/不适用".to_owned(),
                                                    |identity| format!(
                                                        "PID {} @ {}",
                                                        identity.process_id,
                                                        identity.creation_time_100ns
                                                    )
                                                )
                                            ))
                                            .color(palette.text_muted),
                                        )
                                        .wrap(),
                                    );
                                    if let Some(error) = &sample.error_message {
                                        error_line(ui, error);
                                    }
                                });
                            }
                        });
                }
            },
        );
    }

    fn selected_monitor_run(&self) -> Option<&StoredMonitorRun> {
        self.selected_monitor_run_id
            .and_then(|run_id| self.monitor_runs.iter().find(|run| run.run_id == run_id))
    }

    fn render_performance_lab(&mut self, ui: &mut egui::Ui) {
        let palette = Palette::for_ui(ui);
        page_header(
            ui,
            "性能实验室",
            "分析所选监控录制中真实的 Windows 采样指标。",
            |_ui| {},
        );
        ui.add(
            Label::new(
                body_small(
                    "此页面仅汇总当前从 SQLite 加载的有界样本窗口。它不代表完整的高分辨率追踪。",
                )
                .color(palette.text_secondary),
            )
            .wrap(),
        );
        ui.add_space(10.0);

        let mut selection_changed = false;
        let _ = Card::new()
            .padding(egui::Margin::symmetric(14, 10))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    ui.add(Label::new(
                        body_small("监控录制").color(palette.text_secondary),
                    ));
                    let selected_text = self.selected_monitor_run().map_or_else(
                        || "暂无监控录制".to_owned(),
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
                    ui.add(Label::new(
                        body_small("时间窗口").color(palette.text_secondary),
                    ));
                    egui::ComboBox::from_id_salt("performance_time_window")
                        .selected_text(
                            TimeWindow::ALL
                                .iter()
                                .find(|(window, _)| *window == self.metric_time_window)
                                .map_or("最近 15 分钟", |(_, label)| *label),
                        )
                        .show_ui(ui, |ui| {
                            for (window, label) in TimeWindow::ALL {
                                selection_changed |= ui
                                    .selectable_value(&mut self.metric_time_window, window, label)
                                    .changed();
                            }
                        });
                    ui.add(Label::new(
                        body_small("进程 PID").color(palette.text_secondary),
                    ));
                    selection_changed |= ui
                        .add(
                            egui::TextEdit::singleline(&mut self.metric_process_filter)
                                .hint_text("所有进程")
                                .desired_width(110.0),
                        )
                        .changed();
                    if secondary_button_icon(ui, IconKind::Refresh, "刷新").clicked() {
                        self.metric_samples_reply = None;
                        self.process_metric_samples_reply = None;
                        self.performance_analysis_cancelled = None;
                        self.request_monitor_runs();
                        self.request_metric_samples();
                        self.last_metric_refresh = Instant::now();
                    }
                    if self.metric_samples_reply.is_some()
                        || self.process_metric_samples_reply.is_some()
                    {
                        ui.add(Label::new(
                            body_small("正在刷新…").color(palette.text_muted),
                        ));
                    }
                });
            });

        if selection_changed {
            self.metric_samples_reply = None;
            self.process_metric_samples_reply = None;
            self.metric_samples.clear();
            self.process_metric_samples.clear();
            self.metric_query_loaded = false;
            self.process_metric_query_loaded = false;
            self.performance_analysis_cancelled = None;
            self.request_metric_samples();
        }

        let Some(run) = self.selected_monitor_run().cloned() else {
            if self.monitor_runs_reply.is_some() {
                loading_state(ui, "正在加载监控录制…");
            } else {
                empty_state(
                    ui,
                    IconKind::PerformanceLab,
                    "暂无监控录制",
                    "请开始一次真实的系统监控运行以采集性能样本。",
                );
            }
            return;
        };

        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            let _ = badge(
                ui,
                monitor_state_text(run.state),
                monitor_state_tone(run.state),
            );
            ui.add(Label::new(
                mono(format!("运行 {}", run.run_id)).color(palette.text_secondary),
            ));
            ui.add(Label::new(
                mono(format!("开始于 {}", format_time(run.started_at)))
                    .color(palette.text_secondary),
            ));
            ui.add(Label::new(
                mono(format!(
                    "{} 个已存储样本 · {} 个丢弃",
                    run.sample_count, run.dropped_samples
                ))
                .color(palette.text_secondary),
            ));
            ui.add(Label::new(
                mono(format!("所选窗口内 {} 个", self.metric_samples.len())).color(palette.text),
            ));
        });
        if self.metric_samples.len() == METRIC_QUERY_LIMIT {
            ui.add_space(6.0);
            warning_banner(
                ui,
                format!(
                    "查询已达到 {METRIC_QUERY_LIMIT} 个样本上限。在解读分布或趋势前请缩小时间窗口。"
                ),
            );
        }
        if run.dropped_samples > 0 {
            ui.add_space(6.0);
            warning_banner(
                ui,
                "此录制报告了丢弃样本。结果可能遗漏区间并被标记为不完整。",
            );
        }
        if let Some(error) = &run.last_error {
            ui.add_space(6.0);
            render_monitor_run_notice(ui, &run, error);
        }

        ui.add_space(8.0);
        ui.horizontal_wrapped(|ui| {
            if self.performance_analysis_task.is_some() {
                ui.add(Label::new(
                    body_small(format!(
                        "正在后台分析最多 {} 个已存储样本…",
                        METRIC_QUERY_LIMIT
                    ))
                    .color(palette.text_secondary),
                ));
                if secondary_button_icon(ui, IconKind::Close, "取消分析").clicked() {
                    self.cancel_performance_analysis();
                }
            } else if self
                .performance_analysis_cancelled
                .as_ref()
                .is_some_and(|cancelled| {
                    self.performance_request_key()
                        .is_some_and(|key| key.same_inputs(cancelled))
                })
            {
                ui.add(Label::new(
                    body_small("分析已取消。刷新或更改输入窗口以重新开始。")
                        .color(palette.text_muted),
                ));
            } else if self.metric_query_loaded {
                ui.add(Label::new(
                    body_small("后台分析空闲。").color(palette.text_muted),
                ));
            }
            if self.performance_export_reply.is_some() {
                ui.add(Label::new(
                    body_small("正在写入本地 JSON 导出…").color(palette.text_secondary),
                ));
            }
        });

        ui.add_space(12.0);
        let system_cpu = self.metric_card_value(MetricType::SystemCpuUtilizationPercent);
        let process_cpu = self.metric_card_value(MetricType::ProcessCpuUtilizationPercent);
        let physical_memory = self.metric_card_value(MetricType::PhysicalMemoryUsedBytes);
        let disk_read = self.metric_card_value(MetricType::DiskReadBytesPerSecond);
        let disk_write = self.metric_card_value(MetricType::DiskWriteBytesPerSecond);
        ui.columns(3, |columns| {
            stat_tile(
                &mut columns[0],
                "系统 CPU",
                system_cpu,
                "系统作用域最新样本",
                Tone::Neutral,
            );
            stat_tile(
                &mut columns[1],
                "进程 CPU",
                process_cpu,
                "进程作用域最新样本",
                Tone::Neutral,
            );
            stat_tile(
                &mut columns[2],
                "物理内存",
                physical_memory,
                "已用物理内存最新样本",
                Tone::Neutral,
            );
        });
        ui.add_space(12.0);
        ui.horizontal_wrapped(|ui| {
            metric_card(ui, "磁盘读取", &disk_read);
            metric_card(ui, "磁盘写入", &disk_write);
        });

        let performance_result_is_current =
            self.performance_analysis
                .as_ref()
                .is_some_and(|(analysis_key, _)| {
                    self.performance_request_key()
                        .is_some_and(|key| key.same_inputs(analysis_key))
                });
        if performance_result_is_current {
            ui.add_space(8.0);
            if let Some((_, result)) = &self.performance_analysis {
                render_performance_summaries(ui, result);
            }
            let export_enabled = self.performance_export_reply.is_none();
            if ui
                .add_enabled_ui(export_enabled, |ui| {
                    secondary_button_icon(ui, IconKind::Download, "导出分析 JSON")
                })
                .inner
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
        collapsible(ui, "performance_cpu_analysis", "CPU 分析", false, |ui| {
            ui.add(
                Label::new(
                    body_small("系统与进程 CPU 数值是采样计数器。当 Windows 源公开时，进程标识包含其创建时间。")
                        .color(palette.text_secondary),
                )
                .wrap(),
            );
            ui.add_space(6.0);
            ui.columns(2, |columns| {
                render_metric_chart(
                    &mut columns[0],
                    "系统 CPU 利用率",
                    &self.metric_samples,
                    &[MetricType::SystemCpuUtilizationPercent],
                    "%",
                );
                render_metric_chart(
                    &mut columns[1],
                    "各核心利用率",
                    &self.metric_samples,
                    &[MetricType::CpuCoreUtilizationPercent],
                    "%",
                );
                render_metric_chart(
                    &mut columns[0],
                    "进程 CPU 利用率",
                    process_samples,
                    &[MetricType::ProcessCpuUtilizationPercent],
                    "占逻辑机容量的 %",
                );
                render_metric_chart(
                    &mut columns[1],
                    "进程 CPU 时间",
                    process_samples,
                    &[MetricType::ProcessCpuTimeNanoseconds],
                    "ns 累计",
                );
                render_metric_chart(
                    &mut columns[0],
                    "系统上下文切换",
                    &self.metric_samples,
                    &[MetricType::ContextSwitchesPerSecond],
                    "次/秒 · 系统作用域",
                );
                render_metric_chart(
                    &mut columns[1],
                    "CPU 频率",
                    &self.metric_samples,
                    &[MetricType::CpuFrequencyMegahertz],
                    "MHz · 来源报告作用域",
                );
            });
            ui.add(Label::new(
                body_small("线程 CPU 与调度器等待时间分析不可用，因为持久化指标模式没有线程标识或逐线程调度记录。")
                    .color(palette.text_muted),
            ));
            ui.add(Label::new(
                body_small(
                    "函数热点、调用路径与火焰图不可用。不会采集堆栈样本或 PDB 符号解析结果。",
                )
                .color(palette.text_muted),
            ));
        });

        collapsible(ui, "performance_disk", "磁盘性能", false, |ui| {
            ui.add(Label::new(
                body_small("吞吐量与操作速率样本保留 Windows 报告的 PDH 物理磁盘或逻辑卷作用域。")
                    .color(palette.text_secondary),
            ));
            ui.add_space(6.0);
            ui.columns(2, |columns| {
                render_metric_chart(
                    &mut columns[0],
                    "读写吞吐量",
                    &self.metric_samples,
                    &[
                        MetricType::DiskReadBytesPerSecond,
                        MetricType::DiskWriteBytesPerSecond,
                    ],
                    "bytes/s",
                );
                render_metric_chart(
                    &mut columns[1],
                    "读写操作数",
                    &self.metric_samples,
                    &[
                        MetricType::DiskReadOperationsPerSecond,
                        MetricType::DiskWriteOperationsPerSecond,
                    ],
                    "操作/秒",
                );
            });
            ui.horizontal_wrapped(|ui| {
                metric_card(
                    ui,
                    "读取响应样本",
                    &self.metric_card_value(MetricType::DiskAverageReadResponseMilliseconds),
                );
                metric_card(
                    ui,
                    "写入响应样本",
                    &self.metric_card_value(MetricType::DiskAverageWriteResponseMilliseconds),
                );
                metric_card(
                    ui,
                    "队列样本",
                    &self.metric_card_value(MetricType::DiskQueueLength),
                );
            });
            ui.add(
                Label::new(
                    body_small("数据源提供采样的平均响应计数器。无法根据这些平均值计算单个磁盘请求的 P50/P95/P99。对采样平均值的任何百分位描述的是采样窗口，而非请求延迟。")
                        .color(palette.text_muted),
                )
                .wrap(),
            );
            render_metric_chart(
                ui,
                "进程 I/O 吞吐量",
                process_samples,
                &[
                    MetricType::ProcessIoReadBytesPerSecond,
                    MetricType::ProcessIoWriteBytesPerSecond,
                ],
                "字节/秒 · 进程 I/O，非物理磁盘归属",
            );
        });

        collapsible(
            ui,
            "performance_startup_analysis",
            "应用启动分析",
            false,
            |ui| {
                ui.add(
                    Label::new(
                        body_small("监控运行与 ETW 追踪会话相互独立。它不包含与进程创建事件的可靠关联，因此无法在此测量启动时长与启动到首次活动时间。")
                            .color(palette.text_muted),
                    )
                    .wrap(),
                );
                ui.add(
                    Label::new(
                        body_small("当前进程 ETW 模式没有首次活动里程碑或应用内部阶段标记。启动子阶段与重复启动对比不可用。")
                            .color(palette.text_muted),
                    )
                    .wrap(),
                );
            },
        );

        collapsible(ui, "performance_gpu", "GPU 性能", false, |ui| {
            let engine_values = latest_scoped_values(
                &self.metric_samples,
                MetricType::GpuEngineUtilizationPercent,
            );
            if engine_values.is_empty() {
                ui.add(Label::new(
                    body_small(format!(
                        "GPU 引擎使用率 · {}",
                        self.metric_status_message(MetricType::GpuEngineUtilizationPercent)
                    ))
                    .color(palette.text_secondary),
                ));
            } else {
                egui::ScrollArea::vertical()
                    .id_salt("performance_gpu_engine_rows")
                    .max_height(145.0)
                    .show_rows(ui, 28.0, engine_values.len(), |ui, rows| {
                        for index in rows {
                            let (scope, value, status) = &engine_values[index];
                            ui.horizontal(|ui| {
                                ui.add(Label::new(mono(scope).color(palette.text)).truncate());
                                ui.add(Label::new(mono(value.map_or_else(
                                    || "—".to_owned(),
                                    |value| format!("{value:.1}%"),
                                ))));
                                ui.add(Label::new(body_small(*status).color(palette.text_muted)));
                            });
                        }
                    });
            }
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                metric_card(
                    ui,
                    "专用 GPU 内存",
                    &self.metric_card_scoped_value(MetricType::GpuDedicatedMemoryBytes, "adapter"),
                );
                metric_card(
                    ui,
                    "共享 GPU 内存",
                    &self.metric_card_scoped_value(MetricType::GpuSharedMemoryBytes, "adapter"),
                );
            });
            ui.add(
                Label::new(
                    body_small("仅当 Windows PDH/驱动源公开时，才显示 GPU 引擎与适配器内存数值。不会通过累加引擎计数器推断设备整体利用率。")
                        .color(palette.text_muted),
                )
                .wrap(),
            );
        });

        collapsible(ui, "performance_memory", "内存分析", false, |ui| {
            ui.add(
                Label::new(
                    body_small("工作集是驻留物理内存。私有字节表示进程私有已提交内存。两者都不能与系统提交大小互换。")
                        .color(palette.text_secondary),
                )
                .wrap(),
            );
            ui.add_space(6.0);
            ui.columns(2, |columns| {
                render_metric_chart(
                    &mut columns[0],
                    "系统已用物理内存",
                    &self.metric_samples,
                    &[MetricType::PhysicalMemoryUsedBytes],
                    "bytes",
                );
                render_metric_chart(
                    &mut columns[1],
                    "系统已用提交",
                    &self.metric_samples,
                    &[MetricType::CommitMemoryUsedBytes],
                    "bytes",
                );
                render_metric_chart(
                    &mut columns[0],
                    "进程工作集",
                    process_samples,
                    &[MetricType::ProcessWorkingSetBytes],
                    "字节 · 驻留集",
                );
                render_metric_chart(
                    &mut columns[1],
                    "进程私有字节",
                    process_samples,
                    &[MetricType::ProcessPrivateBytes],
                    "字节 · 私有已提交内存",
                );
            });
            ui.add(
                Label::new(
                    body_small("设置 PID 筛选时，进程内存图表使用所选 PID 筛选。未设置 PID 筛选时，视图限于已加载的查询窗口，可能包含多个进程实例。")
                        .color(palette.text_muted),
                )
                .wrap(),
            );
        });

        collapsible(ui, "performance_comparison", "录制对比", false, |ui| {
            let comparison_runs = self
                .monitor_runs
                .iter()
                .filter(|candidate| candidate.run_id != run.run_id)
                .cloned()
                .collect::<Vec<_>>();
            if comparison_runs.is_empty() {
                self.comparison_baseline_run_id = None;
                ui.add(Label::new(
                    body_small("对比需要第二个真实的监控录制。").color(palette.text_secondary),
                ));
                return;
            }
            if !self.comparison_baseline_run_id.is_some_and(|run_id| {
                comparison_runs
                    .iter()
                    .any(|candidate| candidate.run_id == run_id)
            }) {
                self.comparison_baseline_run_id =
                    comparison_runs.first().map(|candidate| candidate.run_id);
            }
            let selected_baseline = self.comparison_baseline_run_id;
            egui::ComboBox::from_id_salt("performance_comparison_baseline")
                .selected_text(
                    comparison_runs
                        .iter()
                        .find(|candidate| Some(candidate.run_id) == selected_baseline)
                        .map_or("选择基线录制", |candidate| candidate.name.as_str()),
                )
                .show_ui(ui, |ui| {
                    for candidate in &comparison_runs {
                        ui.selectable_value(
                            &mut self.comparison_baseline_run_id,
                            Some(candidate.run_id),
                            format!(
                                "{} · {}",
                                candidate.name,
                                monitor_state_text(candidate.state)
                            ),
                        );
                    }
                });
            let Some(baseline) = comparison_runs
                .iter()
                .find(|candidate| Some(candidate.run_id) == self.comparison_baseline_run_id)
            else {
                ui.add(Label::new(
                    body_small("选择基线录制以检查其可比性。").color(palette.text_secondary),
                ));
                return;
            };
            ui.add(Label::new(
                mono(format!(
                    "基线运行 {} · {} 个样本 · {} 个丢弃。当前运行 {} · {} 个样本 · {} 个丢弃。",
                    baseline.run_id,
                    baseline.sample_count,
                    baseline.dropped_samples,
                    run.run_id,
                    run.sample_count,
                    run.dropped_samples,
                ))
                .color(palette.text_secondary),
            ));
            let assessment = performance::assess_recording_comparability(
                &recording_metadata(baseline),
                &recording_metadata(&run),
            );
            if assessment.comparable {
                success_banner(ui, "这些录制满足可用的可比性检查。");
                ui.add(Label::new(
                    body_small("对齐后的指标差值仍暂不提供，因为持久化指标样本未记录稳定的对齐原点或逐指标采样节奏。")
                        .color(palette.text_secondary),
                ));
            } else {
                warning_banner(ui, "不可比 · 数值差值与回归分数暂不提供。");
                for issue in &assessment.issues {
                    ui.add(Label::new(
                        body_small(comparison_issue_text(issue)).color(palette.text_secondary),
                    ));
                }
            }
            ui.add(
                Label::new(
                    body_small("SQLite 已知：录制 ID、开始/结束状态、样本数和丢弃的指标样本数。未知：主机标识/型号、Windows 内部版本、处理器数量、采样节奏、对齐窗口、进程可执行文件版本、ETW 事件丢失和缺失样本区间计数。")
                        .color(palette.text_secondary),
                )
                .wrap(),
            );
            ui.add(
                Label::new(
                    body_small("不会仅凭时间戳推断对比。仅当所有必需的环境、节奏、对齐、进程版本和完整性元数据均可用时，才会对比运行。")
                        .color(palette.text_muted),
                )
                .wrap(),
            );
        });

        collapsible(
            ui,
            "performance_evidence",
            "证据与数据源",
            false,
            |ui| {
                ui.add(
                Label::new(
                    body_small("每个可见点都来自带有 SQLite 指标 ID 的已持久化指标样本。样本详情仍可在系统监控中查看。")
                        .color(palette.text_secondary),
                )
                .wrap(),
            );
                if self.metric_samples.is_empty() {
                    ui.add(Label::new(
                        body_small(if self.metric_query_loaded {
                            "此录制窗口内没有指标观测。"
                        } else {
                            "正在等待存储线程加载所选时间窗口…"
                        })
                        .color(palette.text_secondary),
                    ));
                } else {
                    ui.add(
                    Label::new(
                        mono(format!(
                            "已从运行 {} 加载 {} 行有界数据 · 最新优先查询已反转为按时间顺序显示 · 窗口 {:?}",
                            run.run_id,
                            self.metric_samples.len(),
                            self.metric_time_window
                        ))
                        .color(palette.text_muted),
                    )
                    .wrap(),
                );
                }
                ui.add_space(6.0);
                if secondary_button_icon(ui, IconKind::SystemMonitor, "在系统监控中打开样本详情")
                    .clicked()
                {
                    self.set_page(Page::SystemMonitor);
                }
            },
        );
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
                            item.sample.scope.as_deref().unwrap_or("磁盘作用域不可用")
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
                || {
                    let prefix_label = match prefix {
                        "adapter" => "适配器",
                        other => other,
                    };
                    format!("暂无 {prefix_label} 样本")
                },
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
                || "暂无样本".to_owned(),
                |item| status_text(item.sample.collection_status).to_owned(),
            )
    }

    fn render_file_system(&mut self, ui: &mut egui::Ui) {
        let palette = Palette::for_ui(ui);
        page_header(
            ui,
            "文件系统",
            "已持久化的实时 ETW 文件对象观测与历史 NTFS USN 变更记录。",
            |_ui| {},
        );
        ui.add_space(4.0);
        warning_banner(
            ui,
            "USN 日志记录是变更历史，而非完整的文件操作审计。它们不保证覆盖每次读写，也不标识责任进程。",
        );
        ui.add_space(10.0);

        let previous_session = self.file_activity_session_id;
        let previous_window = self.file_activity_time_window;
        let previous_pid = self.file_activity_process_filter.clone();
        let previous_search = self.file_activity_search.clone();
        let previous_kind = self.file_activity_type_filter.clone();
        let mut refresh = false;
        let _ = Card::new()
            .padding(egui::Margin::symmetric(14, 10))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    ui.add(Label::new(body_small("会话").color(palette.text_secondary)));
                    let selected_name = self
                        .file_activity_session_id
                        .and_then(|id| {
                            self.sessions
                                .iter()
                                .find(|session| session.session_id == id)
                        })
                        .map(session_display_name)
                        .unwrap_or_else(|| "所有会话".to_owned());
                    egui::ComboBox::from_id_salt("file_activity_session")
                        .selected_text(selected_name)
                        .show_ui(ui, |ui| {
                            ui.selectable_value(
                                &mut self.file_activity_session_id,
                                None,
                                "所有会话",
                            );
                            for session in &self.sessions {
                                ui.selectable_value(
                                    &mut self.file_activity_session_id,
                                    Some(session.session_id),
                                    format!(
                                        "{} · {}",
                                        session_display_name(session),
                                        state_text(session.state)
                                    ),
                                );
                            }
                        });
                    ui.add(Label::new(
                        body_small("时间范围").color(palette.text_secondary),
                    ));
                    egui::ComboBox::from_id_salt("file_activity_time_window")
                        .selected_text(
                            TimeWindow::ALL
                                .iter()
                                .find(|(window, _)| *window == self.file_activity_time_window)
                                .map_or("最近 24 小时", |(_, label)| *label),
                        )
                        .show_ui(ui, |ui| {
                            for (window, label) in TimeWindow::ALL {
                                ui.selectable_value(
                                    &mut self.file_activity_time_window,
                                    window,
                                    label,
                                );
                            }
                        });
                    ui.add(Label::new(body_small("PID").color(palette.text_secondary)));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.file_activity_process_filter)
                            .desired_width(75.0)
                            .hint_text("全部"),
                    );
                    ui.add(Label::new(
                        body_small("路径、名称或文件类型").color(palette.text_secondary),
                    ));
                    ui.allocate_ui_with_layout(
                        egui::vec2(190.0, 34.0),
                        egui::Layout::left_to_right(egui::Align::Center),
                        |ui| {
                            let _ = search_input(
                                ui,
                                "file_activity_search",
                                &mut self.file_activity_search,
                                "文本或 .ext",
                            );
                        },
                    );
                    ui.add(Label::new(body_small("操作").color(palette.text_secondary)));
                    egui::ComboBox::from_id_salt("file_activity_operation")
                        .selected_text(file_activity_operation_label(
                            &self.file_activity_type_filter,
                        ))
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
                                    file_activity_operation_label(if kind == "All" {
                                        ""
                                    } else {
                                        kind
                                    }),
                                );
                            }
                        });
                    if secondary_button_icon(ui, IconKind::Refresh, "刷新").clicked() {
                        refresh = true;
                    }
                    if self.file_activity_reply.is_some() {
                        ui.add(Label::new(
                            body_small("正在加载…").color(palette.text_muted),
                        ));
                    }
                });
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
            ui.add_space(6.0);
            ui.add(Label::new(
                body_small("没有已持久化的会话。此页面不会合成文件活动。")
                    .color(palette.text_secondary),
            ));
        }

        ui.add_space(12.0);
        let _ = Card::new().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.add(Label::new(heading("NTFS USN 日志").color(palette.text)));
            ui.add_space(4.0);
            ui.add(
                Label::new(
                    body_small("每次点击从现有日志读取一个有界批次并持久化其恢复游标。TraceLens 不会创建、删除、重置或重建系统日志。")
                        .color(palette.text_secondary),
                )
                .wrap(),
            );
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                ui.add(Label::new(body_small("卷根目录").color(palette.text_secondary)));
                ui.add(
                    egui::TextEdit::singleline(&mut self.usn_volume_root)
                        .desired_width(120.0)
                        .hint_text("C:\\"),
                );
                let syncing = self.usn_journal_sync_reply.is_some();
                if ui
                    .add_enabled_ui(!syncing && self.has_service(), |ui| {
                        secondary_button_icon(ui, IconKind::Clock, "读取下一批日志")
                    })
                    .inner
                    .clicked()
                {
                    self.sync_usn_journal();
                }
                if syncing {
                    ui.add(Label::new(
                        body_small("正在存储线程中读取日志…").color(palette.text_muted),
                    ));
                }
                if secondary_button_icon(ui, IconKind::Refresh, "刷新状态").clicked() {
                    self.usn_journal_states_reply = None;
                    self.request_usn_journal_states();
                }
            });
            ui.add_space(6.0);
            if self.usn_journal_states.is_empty() {
                ui.add(Label::new(
                    body_small("尚无可用的已持久化日志游标。不支持的卷与访问错误会由同步操作报告。")
                        .color(palette.text_muted),
                ));
            } else {
                egui::ScrollArea::vertical()
                    .id_salt("usn_journal_states")
                    .max_height(150.0)
                    .show_rows(ui, 46.0, self.usn_journal_states.len(), |ui, rows| {
                        for state in &self.usn_journal_states[rows] {
                            ui.horizontal_wrapped(|ui| {
                                ui.add(Label::new(
                                    display_text(
                                        format!(
                                            "{} · {:?}",
                                            state.volume_root, state.continuity_status
                                        ),
                                        13.5,
                                    )
                                    .strong()
                                    .color(palette.text),
                                ));
                                ui.add(Label::new(
                                    mono(format!(
                                        "日志 {} · USN {} / {}",
                                        state.journal_id, state.last_read_usn, state.next_usn
                                    ))
                                    .color(palette.text_secondary),
                                ));
                            });
                            if let Some(message) = &state.gap_message {
                                error_line(ui, message);
                            }
                        }
                    });
            }
        });

        ui.add_space(12.0);
        ui.columns(2, |columns| {
            let _ = Card::new().show(&mut columns[0], |ui| {
                ui.set_min_width(ui.available_width());
                ui.add(Label::new(heading("最常观测的文件").color(palette.text)));
                ui.add_space(6.0);
                if self.file_activity_rank_reply.is_some() && self.file_activity_rankings.is_empty()
                {
                    loading_state(ui, "正在加载有界排行…");
                } else if self.file_activity_rankings.is_empty() {
                    ui.add(Label::new(
                        body_small("此窗口内没有符合条件的文件观测。")
                            .color(palette.text_secondary),
                    ));
                } else {
                    egui::ScrollArea::vertical()
                        .id_salt("file_activity_rankings")
                        .max_height(250.0)
                        .show_rows(ui, 44.0, self.file_activity_rankings.len(), |ui, rows| {
                            for rank in &self.file_activity_rankings[rows] {
                                ui.horizontal_wrapped(|ui| {
                                    ui.add(
                                        Label::new(
                                            mono(rank
                                                .path
                                                .as_deref()
                                                .or(rank.file_name.as_deref())
                                                .unwrap_or("未知路径"))
                                            .color(palette.text),
                                        )
                                        .truncate(),
                                    );
                                    ui.add(Label::new(
                                        body_small(format!(
                                            "{} 次观测 · {} 次读取 · {} 次写入 · {} 个 PID",
                                            rank.total_observations,
                                            rank.read_observations,
                                            rank.write_observations,
                                            rank.process_count
                                        ))
                                        .color(palette.text_secondary),
                                    ));
                                });
                            }
                        });
                }
                ui.add_space(6.0);
                ui.add(Label::new(
                    muted("排行统计已记录的观测次数，而非确认成功的 I/O 或内容字节。")
                        .color(palette.text_muted),
                ));
            });
            let _ = Card::new().show(&mut columns[1], |ui| {
                ui.set_min_width(ui.available_width());
                ui.add(Label::new(heading("选中的观测").color(palette.text)));
                ui.add_space(6.0);
                if let Some(activity) = self.file_activity.iter().find(|activity| {
                    Some(activity.activity_id) == self.selected_file_activity_id
                }) {
                    ui.horizontal_wrapped(|ui| {
                        let _ = badge(
                            ui,
                            format!("{:?}", activity.event.operation),
                            Tone::Neutral,
                        );
                        ui.add(Label::new(
                            mono(format!(
                                "观测 {} · {:?}",
                                activity.activity_id, activity.event.source
                            ))
                            .color(palette.text_secondary),
                        ));
                    });
                    kv_row(
                        ui,
                        "操作",
                        format!(
                            "{:?} · {:?} · 结果 {:?}",
                            activity.event.operation,
                            activity.event.semantic,
                            activity.event.outcome
                        ),
                    );
                    if let Some(timestamp) = activity.event.timestamp {
                        kv_row(ui, "时间戳", format_time(timestamp));
                    }
                    kv_row(
                        ui,
                        "路径/名称",
                        activity
                            .event
                            .path
                            .as_deref()
                            .or(activity.file_name.as_deref())
                            .unwrap_or("不可用")
                            .to_owned(),
                    );
                    kv_row(
                        ui,
                        "稳定标识",
                        activity.event.file_identity.as_ref().map_or_else(
                            || "不可用".to_owned(),
                            |identity| format!("{identity:?}"),
                        ),
                    );
                    kv_row(
                        ui,
                        "进程",
                        format!(
                            "PID {} · {:?}",
                            activity.event.process_id.map_or_else(
                                || "未知".to_owned(),
                                |pid| pid.to_string()
                            ),
                            activity.process_association
                        ),
                    );
                    kv_row(
                        ui,
                        "会话",
                        format!(
                            "{} · 大小字段 {}",
                            activity
                                .session_id
                                .map_or_else(|| "无".to_owned(), |id| id.to_string()),
                            activity.event.size_bytes.map_or_else(
                                || "不可用".to_owned(),
                                |size| format!("{size} 字节")
                            )
                        ),
                    );
                    if let Some(change) = &activity.event.usn_change {
                        kv_row(
                            ui,
                            "USN",
                            format!(
                                "{} · 日志 {} · 原因 0x{:08x} · 父文件 ID {:?}",
                                change.usn,
                                change.journal_id,
                                change.reason_bits,
                                change.parent_file_id.value
                            ),
                        );
                        kv_row(ui, "日志文件名", change.name_lossy().to_owned());
                    }
                    if let Some(rename) = &activity.rename_pair {
                        let relationship = if rename.moved_between_directories {
                            "在目录 ID 之间移动"
                        } else {
                            "在同一目录 ID 内重命名"
                        };
                        kv_row(
                            ui,
                            "日志重命名对",
                            format!(
                                "{} → {} · USN {} → {} · {}",
                                rename.old_name.as_deref().unwrap_or("未知名称"),
                                rename.new_name.as_deref().unwrap_or("未知名称"),
                                rename.old_usn,
                                rename.new_usn,
                                relationship,
                            ),
                        );
                        ui.add(
                            Label::new(
                                muted("这将同一卷文件 ID 的相邻已记录重命名原因配对。名称是目录项，而非解析后的绝对路径。")
                                    .color(palette.text_muted),
                            )
                            .wrap(),
                        );
                    }
                    ui.add(Label::new(
                        body_small("证据是已持久化的规范化观测与源元数据。不保留原始 ETW 二进制载荷。")
                            .color(palette.text_secondary),
                    ));
                    ui.add_space(4.0);
                    collapsible(
                        ui,
                        ("file_activity_evidence", activity.activity_id),
                        "已存储证据",
                        false,
                        |ui| {
                            ui.add(
                                egui::Label::new(
                                    mono(activity.raw_evidence.clone()).color(palette.text),
                                )
                                .selectable(true)
                                .wrap(),
                            );
                        },
                    );
                } else {
                    ui.add(Label::new(
                        body_small("选择文件观测以查看其路径、标识、来源、证据与进程关联。")
                            .color(palette.text_secondary),
                    ));
                }
            });
        });

        ui.add_space(16.0);
        ui.horizontal(|ui| {
            ui.add(Label::new(heading("文件活动时间线").color(palette.text)));
            ui.add(Label::new(
                muted(format!(
                    "本地保留 {} 条观测 · 每页 {} 条 · 显示缓存上限 {} 行。",
                    self.file_activity.len(),
                    FILE_ACTIVITY_PAGE_SIZE,
                    MAX_RETAINED_FILE_ACTIVITY
                ))
                .color(palette.text_muted),
            ));
        });
        ui.add_space(8.0);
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
            if self.file_activity_debounce_until.is_some() {
                ui.add(Label::new(
                    body_small("正在等待筛选条件生效…").color(palette.text_secondary),
                ));
            } else if self.file_activity_reply.is_some() {
                loading_state(ui, "正在加载文件活动…");
            } else {
                empty_state(
                    ui,
                    IconKind::FileSystem,
                    "没有符合条件的文件活动观测",
                    "调整会话、时间窗口、PID、路径或操作筛选后重试。",
                );
            }
        } else {
            let _ = Card::new()
                .padding(egui::Margin::symmetric(6, 8))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    egui::ScrollArea::vertical()
                        .id_salt("file_activity_timeline")
                        .max_height(390.0)
                        .show_rows(ui, 40.0, visible.len(), |ui, rows| {
                            for activity in &visible[rows] {
                                let selected =
                                    self.selected_file_activity_id == Some(activity.activity_id);
                                let (response, _) = row_surface(ui, selected, 34.0, |ui| {
                                    let time = activity
                                        .event
                                        .timestamp
                                        .map(format_time)
                                        .unwrap_or_else(|| "时间不可用".to_owned());
                                    let path = activity
                                        .event
                                        .path
                                        .as_deref()
                                        .or(activity.file_name.as_deref())
                                        .unwrap_or("未知路径");
                                    let pid = activity.event.process_id.map_or_else(
                                        || "PID 未知".to_owned(),
                                        |pid| format!("PID {pid}"),
                                    );
                                    ui.add(Label::new(mono(time).color(palette.text_muted)));
                                    let _ = badge(
                                        ui,
                                        format!("{:?}", activity.event.operation),
                                        Tone::Neutral,
                                    );
                                    ui.add(Label::new(mono(pid).color(palette.text_secondary)));
                                    let path_width =
                                        (ui.available_width() - 100.0).clamp(100.0, 380.0);
                                    truncated_cell(ui, path_width, mono(path).color(palette.text));
                                    ui.add(Label::new(
                                        mono(format!("{:?}", activity.event.source))
                                            .color(palette.text_muted),
                                    ));
                                });
                                if response.clicked() {
                                    self.selected_file_activity_id = Some(activity.activity_id);
                                }
                            }
                        });
                });
        }
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            let at_capacity = self.file_activity.len() >= MAX_RETAINED_FILE_ACTIVITY;
            let can_load =
                self.file_activity_has_more && !at_capacity && self.file_activity_reply.is_none();
            if ui
                .add_enabled_ui(can_load, |ui| {
                    secondary_button_icon(ui, IconKind::Clock, "加载更早观测")
                })
                .inner
                .clicked()
            {
                self.request_file_activity_page(true);
            }
            if at_capacity && self.file_activity_has_more {
                ui.add(Label::new(
                    muted(format!(
                        "显示缓存已达 {MAX_RETAINED_FILE_ACTIVITY} 行上限；保留最新行与选中的观测。"
                    ))
                    .color(palette.text_muted),
                ));
            } else if self.file_activity_has_more {
                ui.add(Label::new(
                    muted("SQLite 中还有更多行。").color(palette.text_muted),
                ));
            }
        });
    }

    fn render_settings(&mut self, ui: &mut egui::Ui) {
        let palette = Palette::for_ui(ui);
        page_header(ui, "设置", "本地采集与显示设置。", |_ui| {});

        let _ = Card::new().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.add(Label::new(section_label("外观").color(palette.text_muted)));
            ui.add_space(8.0);
            ui.add(Label::new(body_small("主题").color(palette.text_secondary)));
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                if pill_button(ui, "深色", self.theme == ThemeMode::Dark).clicked() {
                    self.theme = ThemeMode::Dark;
                }
                if pill_button(ui, "浅色", self.theme == ThemeMode::Light).clicked() {
                    self.theme = ThemeMode::Light;
                }
            });
            ui.add_space(12.0);
            ui.add(Label::new(body_small("强调色").color(palette.text_secondary)));
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                for (name, color) in ACCENT_PRESETS {
                    if pill_button(ui, *name, self.accent_rgb == *color).clicked() {
                        self.accent_rgb = *color;
                    }
                }
            });
            ui.add_space(12.0);
            ui.add(Label::new(body_small("动效").color(palette.text_secondary)));
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                if pill_button(ui, "减少动态效果", self.reduce_motion).clicked() {
                    self.reduce_motion = !self.reduce_motion;
                }
                ui.add(Label::new(
                    body_small(if self.reduce_motion {
                        "已开启"
                    } else {
                        "已关闭"
                    })
                    .color(if self.reduce_motion {
                        palette.accent
                    } else {
                        palette.text_muted
                    }),
                ));
            });
            ui.add_space(6.0);
            ui.add(Label::new(
                muted("关闭页面过渡、脉冲、计数补间与仪表动画；不改变布局与信息。")
                    .color(palette.text_muted),
            ));
            ui.add_space(8.0);
            ui.add(Label::new(
                muted("主题一致应用于导航、表格、详情与时间线。环境变量 TRACELENS_REDUCE_MOTION 可强制开启减少动态效果。")
                    .color(palette.text_muted),
            ));
        });
        ui.add_space(12.0);

        let _ = Card::new().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.add(Label::new(
                section_label("本地追踪存储").color(palette.text_muted),
            ));
            ui.add_space(8.0);
            kv_row(ui, "SQLite", self.database_path.display().to_string());
            kv_row(
                ui,
                "原生 ETL 归档",
                self.etl_directory.display().to_string(),
            );
            ui.add_space(6.0);
            ui.add(Label::new(
                body_small("追踪文件保留在本地。TraceLens 不会上传采集数据。")
                    .color(palette.text_secondary),
            ));
        });
        ui.add_space(12.0);

        // Stat tiles are already panel surfaces, so the health block sits
        // directly on the canvas instead of nesting cards inside a card.
        ui.add(Label::new(heading("摄取健康状况").color(palette.text)));
        ui.add_space(8.0);
        let submitted = ui_kit::animated_count(
            ui,
            ui.make_persistent_id("settings_submitted"),
            self.stats.submitted_events,
        );
        let persisted = ui_kit::animated_count(
            ui,
            ui.make_persistent_id("settings_persisted"),
            self.stats.persisted_events,
        );
        let dropped = ui_kit::animated_count(
            ui,
            ui.make_persistent_id("settings_dropped"),
            self.stats.dropped_events,
        );
        ui.columns(3, |columns| {
            stat_tile(
                &mut columns[0],
                "已提交",
                submitted,
                "存储线程收到的原始事件",
                Tone::Neutral,
            );
            stat_tile(
                &mut columns[1],
                "已持久化",
                persisted,
                "成功写入 SQLite 的事件",
                Tone::Accent,
            );
            stat_tile(
                &mut columns[2],
                "已丢弃",
                dropped,
                "队列满或背压导致未持久化",
                if self.stats.dropped_events > 0 {
                    Tone::Danger
                } else {
                    Tone::Neutral
                },
            );
        });
        ui.add_space(12.0);
        let saturated = self.stats.queue_saturated_events;
        let backpressure = self.stats.backpressure_waits;
        let write_failed = self.stats.write_failed_events;
        let positive_tone = |value: u64| {
            if value > 0 {
                Tone::Warning
            } else {
                Tone::Neutral
            }
        };
        ui.columns(3, |columns| {
            stat_tile(
                &mut columns[0],
                "队列已满",
                saturated.to_string(),
                "队列饱和次数",
                positive_tone(saturated),
            );
            stat_tile(
                &mut columns[1],
                "背压等待",
                backpressure.to_string(),
                "等待存储队列释放",
                positive_tone(backpressure),
            );
            stat_tile(
                &mut columns[2],
                "写入失败",
                write_failed.to_string(),
                "SQLite 写入失败事件",
                positive_tone(write_failed),
            );
        });
        if let Some(error) = &self.stats.last_error {
            ui.add_space(10.0);
            error_banner(ui, error.clone());
        }
        ui.add_space(16.0);

        let _ = Card::new().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.add(Label::new(
                section_label("查询限制").color(palette.text_muted),
            ));
            ui.add_space(8.0);
            kv_row(ui, "事件页大小", EVENT_PAGE_SIZE.to_string());
            kv_row(ui, "此视图最多保留行数", MAX_RETAINED_EVENTS.to_string());
            ui.add_space(4.0);
            ui.add(Label::new(
                body_small("历史事件页使用时间戳与事件 ID 组合键游标。")
                    .color(palette.text_secondary),
            ));
        });
    }

    fn render_messages(&mut self, ui: &mut egui::Ui) {
        if let Some(error) = self.error_message.take() {
            error_banner(ui, error);
            ui.add_space(8.0);
        }
        if let Some(error) = &self.startup_error {
            error_banner(ui, format!("存储不可用 · {error}"));
            ui.add_space(8.0);
        }
        if let Some(info) = self.info_message.take() {
            info_banner(ui, info);
            ui.add_space(8.0);
        }
    }
}

impl eframe::App for TraceLensApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.handle_global_shortcuts(ui.ctx());
        self.theme
            .apply_with_options(ui.ctx(), self.accent_rgb, self.reduce_motion);
        self.poll_async(ui.ctx());
        let palette = Palette::for_ctx(ui.ctx());

        egui::Panel::top("app_header")
            .exact_size(60.0)
            .frame(
                egui::Frame::NONE
                    .fill(palette.header)
                    .inner_margin(egui::Margin::symmetric(18, 12)),
            )
            .show(ui, |ui| self.render_header(ui));
        egui::Panel::left("navigation")
            .resizable(true)
            .default_size(224.0)
            .size_range(190.0..=280.0)
            .frame(
                egui::Frame::NONE
                    .fill(palette.sidebar)
                    .inner_margin(egui::Margin::symmetric(12, 8)),
            )
            .show(ui, |ui| self.render_sidebar(ui));
        let mut assistant_navigation = None;
        egui::CentralPanel::default()
            .frame(egui::Frame::NONE.fill(palette.canvas))
            .show(ui, |ui| {
                let palette = Palette::for_ui(ui);
                paint_backdrop(ui, &palette);
                egui::Frame::NONE
                    .inner_margin(egui::Margin::symmetric(PAGE_GUTTER as i8, 14))
                    .show(ui, |ui| {
                        self.render_messages(ui);
                        self.render_recent_pages(ui);
                        let page = self.page;
                        let reduce_motion = self.reduce_motion;
                        egui::ScrollArea::vertical()
                            .id_salt(("main_page_scroll", page.label()))
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                                let out =
                                    page_enter(ui, page, reduce_motion, |ui| self.render_page(ui));
                                assistant_navigation = out.inner;
                            });
                    });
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
                schema_version: UI_PREFERENCES_SCHEMA_VERSION,
                theme: ThemeSettings {
                    mode: self.theme,
                    accent_rgb: self.accent_rgb,
                },
                page: self.page,
                recent_pages: self.recent_pages.clone(),
                reduce_motion: self.reduce_motion,
            },
        );
    }
}

/// Full-width hoverable/selectable row used by dense evidence lists.
/// Paints the hover/selected fill behind the row content and gives the row a
/// keyboard focus ring. Child buttons keep priority for clicks.
/// Fixed-width cell for a label that must truncate instead of pushing sibling
/// widgets off a horizontal row.
fn truncated_cell(ui: &mut egui::Ui, width: f32, text: egui::RichText) {
    ui.allocate_ui_with_layout(
        egui::vec2(width.max(24.0), 20.0),
        egui::Layout::left_to_right(egui::Align::Center),
        |ui| {
            let _ = ui.add(Label::new(text).truncate());
        },
    );
}

fn row_surface<R>(
    ui: &mut egui::Ui,
    selected: bool,
    height: f32,
    add_contents: impl FnOnce(&mut egui::Ui) -> R,
) -> (egui::Response, R) {
    let palette = Palette::for_ui(ui);
    let motion = Motion::for_ui(ui);
    let bg_idx = ui.painter().add(egui::Shape::Noop);
    let width = ui.available_width();
    let out = ui.scope_builder(egui::UiBuilder::new().sense(egui::Sense::click()), |ui| {
        ui.set_min_size(egui::vec2(width, height));
        ui.allocate_ui_with_layout(
            egui::vec2(width, height),
            egui::Layout::left_to_right(egui::Align::Center),
            |ui| {
                ui.add_space(8.0);
                add_contents(ui)
            },
        )
        .inner
    });
    let response = out.response;
    let rect = response.rect;
    let hovered = ui.is_enabled() && response.hovered();
    let hover_t = motion.hover(ui, response.id.with("row-hover"), hovered);
    let fill = if selected {
        palette.accent_soft_strong
    } else {
        with_alpha(
            palette.hover,
            (hover_t * 255.0).round().clamp(0.0, 255.0) as u8,
        )
    };
    if fill.to_srgba_unmultiplied()[3] > 0 {
        ui.painter().set(
            bg_idx,
            egui::Shape::Rect(egui::epaint::RectShape::new(
                rect,
                egui::CornerRadius::same(RADIUS_CHIP),
                fill,
                egui::Stroke::NONE,
                egui::StrokeKind::Inside,
            )),
        );
    }
    if selected {
        let rail = egui::Rect::from_min_size(
            egui::pos2(rect.left() + 2.0, rect.center().y - height * 0.3),
            egui::vec2(2.5, height * 0.6),
        );
        ui.painter()
            .rect_filled(rail, egui::CornerRadius::same(2), palette.accent);
    }
    if response.has_focus() {
        ui.painter().rect_stroke(
            rect.expand(1.0),
            egui::CornerRadius::same(RADIUS_CHIP + 1),
            egui::Stroke::new(1.5, palette.accent),
            egui::StrokeKind::Middle,
        );
    }
    (response, out.inner)
}

/// Compact key/value evidence row: quiet label + mono value.
fn kv_row(ui: &mut egui::Ui, label: &str, value: impl Into<String>) {
    let palette = Palette::for_ui(ui);
    let value = value.into();
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 8.0;
        ui.add(Label::new(body_small(label).color(palette.text_muted)));
        ui.add(Label::new(mono(value).color(palette.text)));
    });
}

/// Constrained inline meter for rows that already have text on both sides.
fn inline_meter(ui: &mut egui::Ui, value: f32, tone: Tone, width: f32) {
    ui.allocate_ui_with_layout(
        egui::vec2(width, 16.0),
        egui::Layout::left_to_right(egui::Align::Center),
        |ui| {
            let _ = meter_tone(ui, value, tone);
        },
    );
}

fn timeline_legend_item(ui: &mut egui::Ui, color: egui::Color32, label: &str) {
    let palette = Palette::for_ui(ui);
    let (rect, _) = ui.allocate_exact_size(egui::vec2(10.0, 10.0), egui::Sense::hover());
    ui.painter().circle_filled(rect.center(), 3.5, color);
    ui.add(Label::new(body_small(label).color(palette.text_secondary)));
}

/// Compact inline error line with a warning glyph (no banner nesting).
fn error_line(ui: &mut egui::Ui, message: &str) {
    let palette = Palette::for_ui(ui);
    ui.horizontal(|ui| {
        let _ = paint_icon(ui, IconKind::Warning, 14.0, palette.danger);
        ui.add(Label::new(body_small(message).color(palette.danger)).truncate());
    });
}

/// Dense event row content: action badge, mono timestamp/PID and image name.
fn event_row_contents(ui: &mut egui::Ui, event: &StoredEvent) {
    let palette = Palette::for_ui(ui);
    let TraceEventKind::Process(process) = &event.event.kind;
    let _ = action_badge(ui, process.action);
    ui.add(Label::new(
        mono(format_time(event.event.timestamp)).color(palette.text_muted),
    ));
    ui.add(Label::new(
        mono(format!("PID {:>7}", process.process_id)).color(palette.text_secondary),
    ));
    ui.add(
        Label::new(
            body_small(process.image_name.as_deref().unwrap_or("未知映像")).color(palette.text),
        )
        .truncate(),
    );
}

fn session_state_tone(state: SessionState) -> Tone {
    match state {
        SessionState::Recording => Tone::Success,
        SessionState::Completed => Tone::Accent,
        SessionState::Interrupted => Tone::Warning,
        SessionState::Failed => Tone::Danger,
    }
}

fn monitor_state_tone(state: MonitorRunState) -> Tone {
    match state {
        MonitorRunState::Recording => Tone::Success,
        MonitorRunState::Completed => Tone::Accent,
        MonitorRunState::Interrupted => Tone::Warning,
        MonitorRunState::Failed => Tone::Danger,
    }
}

fn collection_tone(status: CollectionStatus) -> Tone {
    match status {
        CollectionStatus::Available => Tone::Success,
        CollectionStatus::Partial | CollectionStatus::FirstSample => Tone::Warning,
        CollectionStatus::CounterReset | CollectionStatus::NoData => Tone::Neutral,
        CollectionStatus::Unsupported => Tone::Neutral,
        CollectionStatus::Failed => Tone::Danger,
    }
}

fn state_badge(ui: &mut egui::Ui, state: SessionState, reduce_motion: bool) -> egui::Response {
    if state == SessionState::Recording {
        let _ = live_dot(ui, true, reduce_motion);
    }
    badge(ui, state_text(state), session_state_tone(state))
}

fn action_badge(ui: &mut egui::Ui, action: ProcessAction) -> egui::Response {
    let (text, tone) = match action {
        ProcessAction::Started => ("运行中", Tone::Success),
        ProcessAction::Exited => ("已退出", Tone::Neutral),
    };
    badge(ui, text, tone)
}

/// Small inline counter block used by the dashboard signal hero.
fn hero_metric(ui: &mut egui::Ui, label: &str, value: &str, color: egui::Color32) {
    let palette = Palette::for_ui(ui);
    ui.vertical(|ui| {
        ui.set_min_width(96.0);
        ui.add(Label::new(body_small(label).color(palette.text_muted)));
        ui.add(Label::new(
            display_text(value.to_owned(), 22.0).strong().color(color),
        ));
    });
    ui.add_space(14.0);
}

/// Right-hand evidence rail of the dashboard signal hero. Only shows real
/// counters; when idle it draws an explicitly labelled standby baseline.
fn render_dashboard_rail(
    ui: &mut egui::Ui,
    live: Option<&StoredSession>,
    stats: &StorageStats,
    palette: Palette,
) {
    if let Some(session) = live {
        ui.add(Label::new(
            section_label("实时采集健康状况").color(palette.text_muted),
        ));
        ui.add_space(6.0);
        let row = |ui: &mut egui::Ui, label: &str, value: u64| {
            ui.horizontal(|ui| {
                ui.add(Label::new(body_small(label).color(palette.text_secondary)));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let color = if value > 0 {
                        palette.warning
                    } else {
                        palette.text
                    };
                    ui.add(Label::new(mono(value.to_string()).color(color)));
                });
            });
        };
        row(ui, "ETW 丢失事件", session.etw_events_lost);
        row(ui, "采集器队列丢弃", session.collector_queue_drops);
        row(ui, "存储队列丢弃", session.storage_queue_drops);
        row(ui, "解码错误", session.decode_errors);
        if let Some(error) = &session.last_error {
            ui.add_space(8.0);
            error_banner(ui, error.clone());
        }
        ui.add_space(10.0);
        if stats.submitted_events > 0 {
            let ratio =
                (stats.dropped_events as f32 / stats.submitted_events as f32).clamp(0.0, 1.0);
            ui.horizontal(|ui| {
                ui.add(Label::new(
                    section_label("本次运行事件丢弃比例").color(palette.text_muted),
                ));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.add(Label::new(mono(format!("{:.1}%", ratio * 100.0)).color(
                        if ratio > 0.0 {
                            palette.warning
                        } else {
                            palette.success
                        },
                    )));
                });
            });
            ui.add_space(4.0);
            let tone = if ratio > 0.05 {
                Tone::Danger
            } else if ratio > 0.0 {
                Tone::Warning
            } else {
                Tone::Success
            };
            let _ = meter_tone(ui, ratio, tone);
            ui.add_space(6.0);
            ui.add(Label::new(
                muted(format!(
                    "已提交 {} · 已持久化 {} · 写入失败 {}",
                    stats.submitted_events, stats.persisted_events, stats.write_errors
                ))
                .color(palette.text_muted),
            ));
        } else {
            ui.add(Label::new(
                muted("尚无事件提交，暂不计算丢弃比例。").color(palette.text_muted),
            ));
        }
    } else {
        ui.add(Label::new(
            section_label("待机基线").color(palette.text_muted),
        ));
        ui.add_space(8.0);
        let (rect, _) = ui.allocate_exact_size(
            egui::vec2(ui.available_width().max(80.0), 58.0),
            egui::Sense::hover(),
        );
        let painter = ui.painter_at(rect);
        let y = rect.top() + 22.0;
        painter.line_segment(
            [egui::pos2(rect.left(), y), egui::pos2(rect.right(), y)],
            egui::Stroke::new(1.0, palette.border),
        );
        for step in 0..=6 {
            let x = rect.left() + step as f32 / 6.0 * rect.width();
            let tick = if step % 3 == 0 { 5.0 } else { 3.0 };
            painter.line_segment(
                [egui::pos2(x, y - tick), egui::pos2(x, y + tick)],
                egui::Stroke::new(1.0, palette.border_strong),
            );
        }
        painter.text(
            egui::pos2(rect.left(), rect.bottom() - 2.0),
            egui::Align2::LEFT_BOTTOM,
            "待机基线 · 尚无实时采集",
            body_font(11.5),
            palette.text_muted,
        );
        ui.add_space(6.0);
        ui.add(Label::new(
            body_small("开始采集后显示 ETW 丢失、队列丢弃与解码错误计数。")
                .color(palette.text_secondary),
        ));
        ui.add(Label::new(
            muted("未进行采集时不会显示实时波形或活动指示。").color(palette.text_muted),
        ));
    }
}

/// Command-palette search field with the kit's search styling, but bound to an
/// explicit `Id` so the palette's focus and Enter gating stay testable.
fn palette_search_field(
    ui: &mut egui::Ui,
    id: egui::Id,
    query: &mut String,
    hint: &str,
) -> egui::Response {
    let palette = Palette::for_ui(ui);
    let motion = Motion::for_ui(ui);
    let bg_idx = ui.painter().add(egui::Shape::Noop);
    let focus_idx = ui.painter().add(egui::Shape::Noop);
    let out = egui::Frame::new()
        .inner_margin(egui::Margin::symmetric(10, 5))
        .fill(egui::Color32::TRANSPARENT)
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                let _ = paint_icon(ui, IconKind::Search, 16.0, palette.text_muted);
                ui.add_space(4.0);
                ui.add(
                    egui::TextEdit::singleline(query)
                        .id(id)
                        .frame(egui::Frame::NONE)
                        .margin(egui::Margin::symmetric(0, 3))
                        .hint_text(hint)
                        .font(body_font(13.5))
                        .text_color(palette.text)
                        .desired_width(f32::INFINITY),
                )
            })
            .inner
        });
    let text_response = out.inner;
    let frame_response = out.response;
    let hover_t = motion.hover(
        ui,
        frame_response.id.with("search-hover"),
        frame_response.hovered(),
    );
    let focus_t = motion.hover(
        ui,
        frame_response.id.with("search-focus"),
        text_response.has_focus(),
    );
    let fill = mix(palette.code_bg, palette.raised, hover_t * 0.5);
    let base_border = mix(palette.border, palette.border_strong, hover_t);
    let stroke_color = mix(base_border, palette.accent, focus_t);
    let stroke = egui::Stroke::new(1.0 + 0.5 * focus_t, stroke_color);
    let rect = frame_response.rect;
    ui.painter().set(
        bg_idx,
        egui::Shape::Rect(egui::epaint::RectShape::new(
            rect,
            egui::CornerRadius::same(RADIUS_CONTROL),
            fill,
            stroke,
            egui::StrokeKind::Inside,
        )),
    );
    if focus_t > 0.01 {
        ui.painter().set(
            focus_idx,
            egui::Shape::Rect(egui::epaint::RectShape::new(
                rect.expand(2.0),
                egui::CornerRadius::same(RADIUS_CONTROL + 2),
                egui::Color32::TRANSPARENT,
                egui::Stroke::new(1.5, with_alpha(palette.accent, (focus_t * 155.0) as u8)),
                egui::StrokeKind::Middle,
            )),
        );
    } else {
        ui.painter().set(focus_idx, egui::Shape::Noop);
    }
    text_response
}

/// One command-palette result row: page icon, label and an `Enter` hint on the
/// first match. Keyboard focus is drawn with the accent ring.
fn palette_result_row(
    ui: &mut egui::Ui,
    icon: IconKind,
    label: &str,
    first: bool,
) -> egui::Response {
    let palette = Palette::for_ui(ui);
    let motion = Motion::for_ui(ui);
    let enabled = ui.is_enabled();
    let width = ui.available_width().max(180.0);
    let (rect, response) = ui.allocate_exact_size(egui::vec2(width, 38.0), egui::Sense::click());
    let hovered = enabled && response.hovered();
    let hover_t = motion.hover(ui, response.id.with("palette-row-hover"), hovered);
    if hover_t > 0.01 {
        ui.painter().rect_filled(
            rect,
            egui::CornerRadius::same(RADIUS_CONTROL),
            with_alpha(
                palette.hover,
                (hover_t * 255.0).round().clamp(0.0, 255.0) as u8,
            ),
        );
    }
    let icon_rect = egui::Rect::from_center_size(
        egui::pos2(rect.left() + 18.0, rect.center().y),
        egui::vec2(17.0, 17.0),
    );
    paint_icon_at(
        ui.painter(),
        icon_rect,
        icon,
        if hovered {
            palette.accent
        } else {
            palette.text_secondary
        },
    );
    ui.painter().text(
        egui::pos2(rect.left() + 38.0, rect.center().y),
        egui::Align2::LEFT_CENTER,
        label,
        body_font(13.5),
        palette.text,
    );
    if first {
        let galley = ui.painter().layout_no_wrap(
            "Enter".to_owned(),
            mono_font(11.5),
            palette.text_secondary,
        );
        let hint_width = galley.size().x + 14.0;
        let hint_rect = egui::Rect::from_min_size(
            egui::pos2(rect.right() - 10.0 - hint_width, rect.center().y - 10.0),
            egui::vec2(hint_width, 20.0),
        );
        let painter = ui.painter();
        painter.rect_filled(
            hint_rect,
            egui::CornerRadius::same(RADIUS_CHIP),
            palette.code_bg,
        );
        painter.rect_stroke(
            hint_rect,
            egui::CornerRadius::same(RADIUS_CHIP),
            egui::Stroke::new(1.0, palette.border),
            egui::StrokeKind::Inside,
        );
        painter.galley(
            egui::pos2(
                hint_rect.center().x - galley.size().x * 0.5,
                hint_rect.center().y - galley.size().y * 0.5 - 0.5,
            ),
            galley,
            palette.text_secondary,
        );
    }
    if enabled && response.has_focus() {
        ui.painter().rect_stroke(
            rect.expand(1.0),
            egui::CornerRadius::same(RADIUS_CONTROL + 1),
            egui::Stroke::new(1.5, palette.accent),
            egui::StrokeKind::Middle,
        );
    }
    let info_label = label.to_owned();
    response.widget_info(move || egui::WidgetInfo::labeled(egui::Role::Button, true, &info_label));
    response.on_hover_cursor(egui::CursorIcon::PointingHand)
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

    let palette = Palette::for_ui(ui);
    let nodes = process_instances
        .iter()
        .take(MAX_GRAPH_NODES)
        .collect::<Vec<_>>();
    if nodes.is_empty() {
        empty_state(
            ui,
            IconKind::ProcessExplorer,
            "尚未加载进程实例",
            "此时间范围尚未加载进程实例。",
        );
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
            egui::Stroke::new(1.4, with_alpha(palette.accent, 150)),
        );
    }

    let mut clicked_instance = None;
    for (index, instance) in nodes.iter().enumerate() {
        let id = instance.id.to_string();
        let Some(rect) = positions.get(&id).copied() else {
            continue;
        };
        let hovered = ui.rect_contains_pointer(rect);
        let fill = if hovered {
            palette.hover
        } else {
            palette.raised
        };
        let stroke = if hovered {
            palette.accent_border
        } else {
            palette.border
        };
        painter.rect_filled(rect, egui::CornerRadius::same(RADIUS_CONTROL), fill);
        painter.rect_stroke(
            rect,
            egui::CornerRadius::same(RADIUS_CONTROL),
            egui::Stroke::new(1.0, stroke),
            egui::StrokeKind::Inside,
        );
        let label = format!(
            "PID {} · {}",
            instance.process_id,
            instance.image_name.as_deref().unwrap_or("未知映像")
        );
        painter.with_clip_rect(rect.shrink(6.0)).text(
            rect.center(),
            egui::Align2::CENTER_CENTER,
            label,
            mono_font(11.5),
            palette.text,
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
        ui.add_space(4.0);
        ui.add(
            Label::new(
                muted(format!(
                    "图限制为 {MAX_GRAPH_NODES} 个已加载节点。仅当两个端点均在该集合中时才显示关系边。"
                ))
                .color(palette.text_muted),
            )
            .wrap(),
        );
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

    let palette = Palette::for_ui(ui);
    let instances = process_instances
        .iter()
        .take(MAX_TIMELINE_PROCESSES)
        .collect::<Vec<_>>();
    if instances.is_empty() {
        empty_state(
            ui,
            IconKind::Timeline,
            "尚未加载进程事件",
            "所选时间窗口尚未加载进程事件。",
        );
        return None;
    }
    let start_color = palette.success;
    let exit_color = palette.signal;
    let span_color = palette.accent;
    let text_color = palette.text;
    let weak_text_color = palette.text_secondary;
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
    painter.rect_filled(
        bounds,
        egui::CornerRadius::same(RADIUS_CONTROL),
        palette.code_bg,
    );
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
        egui::Stroke::new(1.0, palette.border_strong),
    );
    painter.text(
        egui::pos2(plot_left, bounds.top() + 8.0),
        egui::Align2::LEFT_CENTER,
        format_time(earliest),
        mono_font(10.0),
        weak_text_color,
    );
    painter.text(
        egui::pos2(plot_left + plot_width, bounds.top() + 8.0),
        egui::Align2::RIGHT_CENTER,
        format_time(latest),
        mono_font(10.0),
        weak_text_color,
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
                start_color,
            );
        }
        if *exit_count > 0 {
            painter.rect_filled(
                egui::Rect::from_min_size(
                    egui::pos2(x, density_top + density_height - start_height - exit_height),
                    egui::vec2((bin_width - 1.0).max(1.0), exit_height.max(1.0)),
                ),
                1.0,
                exit_color,
            );
        }
    }
    painter.text(
        egui::pos2(bounds.left() + 4.0, density_top + density_height / 2.0),
        egui::Align2::LEFT_CENTER,
        "启动 / 退出密度",
        body_font(9.5),
        weak_text_color,
    );

    let mut selected_instance = None;
    for (index, instance) in instances.iter().enumerate() {
        let row_top = bounds.top() + HEADER_HEIGHT + index as f32 * ROW_HEIGHT;
        let row_rect = egui::Rect::from_min_size(
            egui::pos2(bounds.left(), row_top),
            egui::vec2(width, ROW_HEIGHT),
        );
        let hovered = ui.rect_contains_pointer(row_rect);
        if hovered {
            painter.rect_filled(
                row_rect.shrink2(egui::vec2(2.0, 1.0)),
                egui::CornerRadius::same(4),
                palette.hover,
            );
        }
        painter.text(
            egui::pos2(bounds.left() + 8.0, row_rect.center().y),
            egui::Align2::LEFT_CENTER,
            format!("PID {}", instance.process_id),
            mono_font(11.0),
            text_color,
        );
        let start_x = x_for(instance.start_timestamp);
        let start_point = egui::pos2(start_x, row_rect.center().y);
        if let Some(end_timestamp) = instance.end_timestamp {
            let end_x = x_for(end_timestamp);
            painter.line_segment(
                [start_point, egui::pos2(end_x, row_rect.center().y)],
                egui::Stroke::new(2.0, span_color),
            );
            painter.circle_filled(egui::pos2(end_x, row_rect.center().y), 3.5, exit_color);
        }
        painter.circle_filled(start_point, 4.0, start_color);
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
        ui.add_space(4.0);
        ui.add(
            Label::new(
                muted(format!(
                    "密度包含 {} 个已加载实例。行数限于当前页中的 {MAX_TIMELINE_PROCESSES} 个进程。",
                    process_instances.len()
                ))
                .color(palette.text_muted),
            )
            .wrap(),
        );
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
                    "仅 Windows 可用的系统指标 API",
                    None,
                    None,
                    Some("真实系统指标采样仅在 Windows 上可用".to_owned()),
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
    let palette = Palette::for_ui(ui);
    if let Some(stored) = sample {
        let sample = &stored.sample;
        ui.add(Label::new(
            body_small(format!(
                "{label} · {} · {} · {}",
                format_metric_value(sample.metric_value, &sample.unit),
                status_text(sample.collection_status),
                sample.source
            ))
            .color(palette.text_secondary),
        ));
        if let Some(error) = &sample.error_message {
            error_line(ui, error);
        }
    } else {
        ui.add(Label::new(
            body_small(format!("{label} · 无样本")).color(palette.text_muted),
        ));
    }
}

/// Compact telemetry card. Uses the kit's stat tile for short values and an
/// adaptive display value for long scoped values (for example disk scope +
/// throughput) so they never overflow a horizontal row.
fn metric_card(ui: &mut egui::Ui, label: &str, value: &str) {
    if value.chars().count() <= 12 {
        let _ = stat_tile(ui, label, value, "", Tone::Neutral);
        return;
    }
    let palette = Palette::for_ui(ui);
    let _ = Card::new()
        .padding(egui::Margin::symmetric(16, 14))
        .show(ui, |ui| {
            ui.set_min_width(156.0);
            ui.set_max_width(280.0);
            ui.set_min_height(58.0);
            ui.horizontal(|ui| {
                let (dot_rect, _) =
                    ui.allocate_exact_size(egui::vec2(8.0, 8.0), egui::Sense::hover());
                ui.painter()
                    .circle_filled(dot_rect.center(), 3.0, palette.text_secondary);
                ui.add(Label::new(
                    body(label).size(12.5).color(palette.text_secondary),
                ));
            });
            ui.add_space(8.0);
            ui.add(Label::new(display_text(value, 18.0).strong().color(palette.text)).wrap());
        });
}

fn render_metric_chart(
    ui: &mut egui::Ui,
    title: &str,
    samples: &[StoredMetricSample],
    metric_types: &[MetricType],
    unit: &str,
) {
    let palette = Palette::for_ui(ui);
    let _ = Card::new().show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.add(Label::new(heading(title).color(palette.text)));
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
            ui.add_space(4.0);
            ui.add(Label::new(
                body_small("此时间窗口内没有可用样本。").color(palette.text_secondary),
            ));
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
        ui.add_space(6.0);
        let width = ui.available_width().max(100.0);
        let (rect, _) = ui.allocate_exact_size(egui::vec2(width, 94.0), egui::Sense::hover());
        let painter = ui.painter_at(rect);
        painter.rect_filled(
            rect,
            egui::CornerRadius::same(RADIUS_CONTROL),
            palette.code_bg,
        );
        let baseline = rect.bottom() - 14.0;
        for step in 1..=3 {
            let y = baseline - step as f32 / 3.0 * (rect.height() - 30.0);
            painter.line_segment(
                [
                    egui::pos2(rect.left() + 6.0, y),
                    egui::pos2(rect.right() - 6.0, y),
                ],
                egui::Stroke::new(1.0, palette.grid_line),
            );
        }
        painter.line_segment(
            [
                egui::pos2(rect.left() + 6.0, baseline),
                egui::pos2(rect.right() - 6.0, baseline),
            ],
            egui::Stroke::new(1.0, palette.border_strong),
        );
        let series_palette = [
            palette.accent,
            palette.signal,
            palette.success,
            palette.warning,
            palette.danger,
        ];
        for (series_index, ((metric_type, scope), points)) in series.iter().enumerate() {
            let color = series_palette[series_index % series_palette.len()];
            let mapped = points
                .iter()
                .map(|(timestamp, value)| {
                    let x = rect.left()
                        + 6.0
                        + (timestamp
                            .duration_since(earliest)
                            .unwrap_or_default()
                            .as_secs_f64()
                            / span) as f32
                            * (rect.width() - 12.0);
                    let y = baseline - (*value / max_value) as f32 * (rect.height() - 30.0);
                    egui::pos2(x, y)
                })
                .collect::<Vec<_>>();
            if mapped.len() == 1 {
                painter.circle_filled(mapped[0], 2.6, color);
            } else {
                painter.add(egui::Shape::line(mapped, egui::Stroke::new(1.8, color)));
            }
            ui.horizontal_wrapped(|ui| {
                let (dot_rect, _) =
                    ui.allocate_exact_size(egui::vec2(10.0, 10.0), egui::Sense::hover());
                ui.painter().circle_filled(dot_rect.center(), 3.5, color);
                let scope_text = scope
                    .as_deref()
                    .map_or_else(String::new, |scope| format!(" · {scope}"));
                ui.add(Label::new(
                    body_small(format!("{}{scope_text}", metric_type_label(*metric_type)))
                        .color(palette.text_secondary),
                ));
            });
        }
        ui.add_space(2.0);
        ui.horizontal(|ui| {
            ui.add(Label::new(
                mono(format_time(earliest)).color(palette.text_muted),
            ));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.add(Label::new(
                    mono(format_time(latest)).color(palette.text_muted),
                ));
            });
        });
        ui.add(Label::new(
            muted(format!("单位 · {}", metric_chart_unit_label(unit))).color(palette.text_muted),
        ));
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
    let palette = Palette::for_ui(ui);
    let _ = Card::new().show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.add(Label::new(heading("后台分析摘要").color(palette.text)));
        ui.add_space(2.0);
        ui.add(Label::new(
            mono(format!(
                "已加载 {} 个样本 · {} 个含数值 · {} 个不可用/首个/重置/失败样本",
                result.input_sample_count,
                result.available_sample_count,
                result.unavailable_sample_count
            ))
            .color(palette.text_secondary),
        ));

        collapsible(
            ui,
            "perf_summary_cpu_distribution",
            "CPU 分布与进程热点",
            false,
            |ui| {
                if result.cpu_summaries.is_empty() {
                    ui.add(Label::new(
                        body_small("此有界输入窗口内没有有效的 CPU 样本。")
                            .color(palette.text_secondary),
                    ));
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
                    ui.add(Label::new(
                        section_label("采样进程 CPU 均值最高项").color(palette.text_muted),
                    ));
                    ui.add_space(4.0);
                    egui::ScrollArea::vertical()
                        .id_salt("performance_cpu_hotspot_rows")
                        .max_height(170.0)
                        .show_rows(ui, 64.0, process_hotspots.len(), |ui, rows| {
                            for index in rows {
                                let summary = process_hotspots[index];
                                ui.add(
                                    Label::new(
                                        mono(format!("{:?}", summary.scope))
                                            .color(palette.text),
                                    )
                                    .truncate(),
                                );
                                ui.add(
                                    Label::new(
                                        mono(format!(
                                            "均值 {:.1}% · p50 {:.1}% · p95 {:.1}% · p99 {:.1}% · 样本数 {}",
                                            summary.distribution.mean,
                                            summary.distribution.p50,
                                            summary.distribution.p95,
                                            summary.distribution.p99,
                                            summary.distribution.sample_count
                                        ))
                                        .color(palette.text_secondary),
                                    )
                                    .wrap(),
                                );
                                ui.add(
                                    Label::new(
                                        mono(format!(
                                            "{} · {} 个源指标 ID · {}..{}",
                                            summary.sources.join(", "),
                                            summary.source_ids.len(),
                                            format_time(summary.interval.start),
                                            format_time(summary.interval.end)
                                        ))
                                        .color(palette.text_muted),
                                    )
                                    .wrap(),
                                );
                            }
                        });
                }
                ui.add_space(6.0);
                ui.add(
                    Label::new(
                        muted(format!(
                            "已汇总 {} 个系统/核心/进程 CPU 作用域。百分位描述采样利用率观测，而非已调度 CPU 时间或线程等待时间。",
                            result.cpu_summaries.len()
                        ))
                        .color(palette.text_muted),
                    )
                    .wrap(),
                );
            },
        );

        collapsible(
            ui,
            "perf_summary_process_cpu_time",
            "已消耗进程 CPU 时间",
            false,
            |ui| {
                if result.process_cpu_time_summaries.is_empty() {
                    ui.add(Label::new(
                        body_small("计算已消耗 CPU 时间需要同一进程实例至少两个有效的累计样本。")
                            .color(palette.text_secondary),
                    ));
                    return;
                }
                egui::ScrollArea::vertical()
                    .id_salt("performance_process_cpu_time_rows")
                    .max_height(175.0)
                    .show_rows(
                        ui,
                        72.0,
                        result.process_cpu_time_summaries.len(),
                        |ui, rows| {
                            for index in rows {
                                let summary = &result.process_cpu_time_summaries[index];
                                ui.add(
                                    Label::new(
                                        mono(&summary.process_instance_id).color(palette.text),
                                    )
                                    .truncate(),
                                );
                                ui.add(
                                    Label::new(
                                        mono(format!(
                                            "已消耗 {} · 样本数 {} · {}..{}",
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
                                        ))
                                        .color(palette.text_secondary),
                                    )
                                    .wrap(),
                                );
                                ui.add(
                                    Label::new(
                                        mono(format!(
                                            "{} · {} 个指标 ID · {} 个不可用观测",
                                            summary.sources.join(", "),
                                            summary.source_ids.len(),
                                            summary.unavailable_sample_count,
                                        ))
                                        .color(palette.text_muted),
                                    )
                                    .wrap(),
                                );
                            }
                        },
                    );
                ui.add_space(6.0);
                ui.add(
                    Label::new(
                        muted("已消耗 CPU 时间是每个进程实例的累计 GetProcessTimes 用户态加内核态计数器首尾差值。")
                            .color(palette.text_muted),
                    )
                    .wrap(),
                );
            },
        );

        collapsible(
            ui,
            "perf_summary_process_io",
            "进程 I/O 排行",
            false,
            |ui| {
                if result.process_io_summaries.is_empty() {
                    ui.add(Label::new(
                        body_small("此查询窗口内没有归属到进程的 I/O 速率样本。")
                            .color(palette.text_secondary),
                    ));
                } else {
                    egui::ScrollArea::vertical()
                        .id_salt("performance_process_io_rows")
                        .max_height(175.0)
                        .show_rows(ui, 62.0, result.process_io_summaries.len(), |ui, rows| {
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
                                ui.horizontal_wrapped(|ui| {
                                    ui.add(
                                        Label::new(
                                            mono(format!("PID {}", row.process_id))
                                                .color(palette.text),
                                        ),
                                    );
                                    ui.add(
                                        Label::new(
                                            mono(format!(
                                                "实例 {}",
                                                row.process_creation_time_100ns
                                            ))
                                            .color(palette.text_muted),
                                        ),
                                    );
                                    ui.add(
                                        Label::new(
                                            mono(format!(
                                                "读均值 {} · 写均值 {} · {} 个源 ID",
                                                format_metric_value(read_mean, "bytes/s"),
                                                format_metric_value(write_mean, "bytes/s"),
                                                row.source_ids.len()
                                            ))
                                            .color(palette.text_secondary),
                                        ),
                                    );
                                });
                                ui.add(Label::new(
                                    mono(format!(
                                        "{}..{}",
                                        format_time(row.interval.start),
                                        format_time(row.interval.end)
                                    ))
                                    .color(palette.text_muted),
                                ));
                            }
                        });
                    ui.add_space(6.0);
                    ui.add(
                        Label::new(
                            muted("进程 I/O 计数器是进程级 I/O 记账。它们不能证明每次操作由哪块物理磁盘处理。")
                                .color(palette.text_muted),
                        )
                        .wrap(),
                    );
                }
            },
        );

        collapsible(
            ui,
            "perf_summary_memory_trends",
            "进程内存趋势与峰值",
            false,
            |ui| {
                ui.add(
                    Label::new(
                        muted("增长速率是实测趋势。没有可配置阈值或经验证的基线可用于判定异常增长事件。")
                            .color(palette.text_muted),
                    )
                    .wrap(),
                );
                if result.memory_trends.is_empty() {
                    ui.add(Label::new(
                        body_small("此窗口内没有进程实例拥有至少一个有效的工作集或私有内存样本。")
                            .color(palette.text_secondary),
                    ));
                } else {
                    egui::ScrollArea::vertical()
                        .id_salt("performance_memory_trend_rows")
                        .max_height(190.0)
                        .show_rows(ui, 72.0, result.memory_trends.len(), |ui, rows| {
                            for index in rows {
                                let trend = &result.memory_trends[index];
                                let kind = match trend.kind {
                                    MemoryKind::WorkingSet => "工作集",
                                    MemoryKind::PrivateBytes => "私有字节",
                                    MemoryKind::CommitBytes => "提交字节",
                                };
                                let growth = trend.growth_bytes_per_second.map_or_else(
                                    || "—（需要两个时间上分离的有效样本）".to_owned(),
                                    |value| format!("{value:+.1} bytes/s"),
                                );
                                ui.add(
                                    Label::new(
                                        mono(&trend.process_instance_id).color(palette.text),
                                    )
                                    .truncate(),
                                );
                                ui.add(
                                    Label::new(
                                        mono(format!(
                                            "{kind} · 开始 {} · 结束 {} · 峰值 {} · 增长 {growth} · 样本数 {}",
                                            format_metric_value(
                                                Some(trend.initial_bytes as f64),
                                                "bytes"
                                            ),
                                            format_metric_value(
                                                Some(trend.final_bytes as f64),
                                                "bytes"
                                            ),
                                            format_metric_value(
                                                Some(trend.peak_bytes as f64),
                                                "bytes"
                                            ),
                                            trend.sample_count
                                        ))
                                        .color(palette.text_secondary),
                                    )
                                    .wrap(),
                                );
                                if trend.unavailable_sample_count > 0 {
                                    ui.add(Label::new(
                                        mono(format!(
                                            "{} 个不可用观测 · 指标 ID {}",
                                            trend.unavailable_sample_count,
                                            trend.source_ids.len()
                                        ))
                                        .color(palette.text_muted),
                                    ));
                                }
                            }
                        });
                }
            },
        );

        collapsible(
            ui,
            "perf_summary_disk_rates",
            "磁盘观测速率分布",
            false,
            |ui| {
                if result.disk_observed_rates.is_empty() {
                    ui.add(Label::new(
                        body_small("没有受支持的磁盘速率观测。")
                            .color(palette.text_secondary),
                    ));
                    return;
                }
                for summary in &result.disk_observed_rates {
                    ui.add(Label::new(
                        body_small(format!(
                            "{} · {} · {} 次观测 · {} 个不可用",
                            summary.source,
                            summary.device_id,
                            summary.observation_count,
                            summary.unavailable_observation_count
                        ))
                        .color(palette.text),
                    ));
                    ui.horizontal_wrapped(|ui| {
                        if let Some(distribution) = &summary.read_bytes_per_second {
                            ui.add(Label::new(
                                mono(format!(
                                    "读均值 {} · p95 {}",
                                    format_metric_value(Some(distribution.mean), "bytes/s"),
                                    format_metric_value(Some(distribution.p95), "bytes/s")
                                ))
                                .color(palette.text_secondary),
                            ));
                        }
                        if let Some(distribution) = &summary.write_bytes_per_second {
                            ui.add(Label::new(
                                mono(format!(
                                    "写均值 {} · p95 {}",
                                    format_metric_value(Some(distribution.mean), "bytes/s"),
                                    format_metric_value(Some(distribution.p95), "bytes/s")
                                ))
                                .color(palette.text_secondary),
                            ));
                        }
                        if let Some(distribution) = &summary.read_iops {
                            ui.add(Label::new(
                                mono(format!("读 IOPS 均值 {:.2}", distribution.mean))
                                    .color(palette.text_secondary),
                            ));
                        }
                        if let Some(distribution) = &summary.write_iops {
                            ui.add(Label::new(
                                mono(format!("写 IOPS 均值 {:.2}", distribution.mean))
                                    .color(palette.text_secondary),
                            ));
                        }
                    });
                    if let Some(response) = &summary.average_read_response {
                        ui.add(
                            Label::new(
                                mono(format!(
                                    "读区间平均响应 · 样本数 {} · 最小 {:.3} ms · 均值 {:.3} ms · 最大 {:.3} ms",
                                    response.observation_count,
                                    response.minimum_interval_average_milliseconds,
                                    response.mean_interval_average_milliseconds,
                                    response.maximum_interval_average_milliseconds
                                ))
                                .color(palette.text_muted),
                            )
                            .wrap(),
                        );
                    }
                    if let Some(response) = &summary.average_write_response {
                        ui.add(
                            Label::new(
                                mono(format!(
                                    "写区间平均响应 · 样本数 {} · 最小 {:.3} ms · 均值 {:.3} ms · 最大 {:.3} ms",
                                    response.observation_count,
                                    response.minimum_interval_average_milliseconds,
                                    response.mean_interval_average_milliseconds,
                                    response.maximum_interval_average_milliseconds
                                ))
                                .color(palette.text_muted),
                            )
                            .wrap(),
                        );
                    }
                    ui.add(
                        Label::new(
                            muted(format!(
                                "{}..{} · {} 个原始指标 ID。{}",
                                format_time(summary.interval.start),
                                format_time(summary.interval.end),
                                summary.source_sample_ids.len(),
                                summary.latency_percentile_note
                            ))
                            .color(palette.text_muted),
                        )
                        .wrap(),
                    );
                    ui.add_space(8.0);
                }
            },
        );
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
                .and_then(parse_processor_core_scope)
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
                    .unwrap_or_else(|| "设备作用域不可用".to_owned()),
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

/// Parse a Windows PDH `\Processor Information(*)\% Processor Utility` scope.
///
/// Windows 11 and later report instances as `group,index` (for example `0,0`
/// through `0,7`). The old parser took the first digit run, which mapped every
/// `0,N` instance to core 0 and also accepted the `0,_Total` group total.
fn parse_processor_core_scope(scope: &str) -> Option<u32> {
    const CORES_PER_PROCESSOR_GROUP: u32 = 64;
    let instance = scope.rsplit(':').next()?.trim();
    if instance.is_empty() || instance.eq_ignore_ascii_case("_total") {
        return None;
    }
    let mut parts = instance.split(',');
    let first = parts.next()?.trim();
    let second = parts.next().map(str::trim);
    if parts.next().is_some() {
        return None;
    }
    let (group, index) = match second {
        Some(second) => {
            if first.eq_ignore_ascii_case("_total") || second.eq_ignore_ascii_case("_total") {
                return None;
            }
            (first.parse::<u32>().ok()?, second.parse::<u32>().ok()?)
        }
        None => {
            if first.eq_ignore_ascii_case("_total") {
                return None;
            }
            let index = first.parse::<u32>().ok().or_else(|| {
                first
                    .split(|character: char| !character.is_ascii_digit())
                    .find(|part| !part.is_empty())
                    .and_then(|part| part.parse::<u32>().ok())
            })?;
            (0, index)
        }
    };
    if index >= CORES_PER_PROCESSOR_GROUP {
        return None;
    }
    group
        .checked_mul(CORES_PER_PROCESSOR_GROUP)?
        .checked_add(index)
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
            .unwrap_or_else(|| "系统总计".to_owned());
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
    let palette = Palette::for_ui(ui);
    let _ = Card::new().show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.add(Label::new(heading("磁盘活动时间线").color(palette.text)));
        ui.add_space(2.0);
        ui.add(Label::new(
            body_small("逐设备 PDH 活动时间样本。物理与逻辑计数器作用域保持分离。")
                .color(palette.text_secondary),
        ));
        ui.add_space(6.0);
        let mut scopes = std::collections::BTreeMap::<String, Vec<(SystemTime, f64)>>::new();
        for stored in samples
            .iter()
            .filter(|stored| stored.sample.metric_type == MetricType::DiskActivePercent)
        {
            if let Some(value) = stored.sample.metric_value {
                let scope = stored
                    .sample
                    .scope
                    .clone()
                    .unwrap_or_else(|| "系统磁盘聚合".to_owned());
                scopes
                    .entry(scope)
                    .or_default()
                    .push((stored.sample.timestamp, value));
            }
        }
        if scopes.is_empty() {
            ui.add(Label::new(
                body_small("没有可用的磁盘活动样本。").color(palette.text_secondary),
            ));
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
                    let ratio = latest.unwrap_or_default().clamp(0.0, 100.0) as f32 / 100.0;
                    ui.horizontal(|ui| {
                        ui.add(Label::new(mono(scope).color(palette.text)).truncate());
                        inline_meter(
                            ui,
                            ratio,
                            if ratio >= 0.9 {
                                Tone::Danger
                            } else if ratio >= 0.75 {
                                Tone::Warning
                            } else {
                                Tone::Accent
                            },
                            150.0,
                        );
                        ui.add(Label::new(
                            mono(
                                latest
                                    .map_or_else(|| "—".to_owned(), |value| format!("{value:.1}%")),
                            )
                            .color(palette.text_secondary),
                        ));
                        let width = 140.0;
                        let (rect, _) =
                            ui.allocate_exact_size(egui::vec2(width, 20.0), egui::Sense::hover());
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
                                let y = rect.bottom()
                                    - value.clamp(0.0, 100.0) as f32 / 100.0 * rect.height();
                                egui::pos2(x, y)
                            })
                            .collect::<Vec<_>>();
                        if line.len() == 1 {
                            ui.painter().circle_filled(line[0], 2.2, palette.signal);
                        } else if line.len() > 1 {
                            ui.painter().add(egui::Shape::line(
                                line,
                                egui::Stroke::new(1.5, palette.signal),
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

fn file_activity_operation_label(filter: &str) -> &'static str {
    match filter {
        "Created" => "已创建",
        "Deleted" => "已删除",
        "Read" => "已读取",
        "Written" => "已写入",
        "Renamed" => "已重命名",
        "Moved" => "已移动",
        "AttributesChanged" => "属性已变更",
        "MultipleChangeReasons" => "多种变更原因",
        _ => "全部",
    }
}

fn metric_chart_unit_label(unit: &str) -> &str {
    match unit {
        "bytes" => "字节",
        "bytes/s" => "字节/秒",
        _ => unit,
    }
}

fn metric_type_label(metric_type: MetricType) -> &'static str {
    match metric_type {
        MetricType::SystemCpuUtilizationPercent => "系统 CPU 利用率",
        MetricType::CpuCoreUtilizationPercent => "CPU 核心利用率",
        MetricType::ProcessCpuUtilizationPercent => "进程 CPU 利用率",
        MetricType::ProcessCpuTimeNanoseconds => "进程 CPU 时间",
        MetricType::CpuFrequencyMegahertz => "CPU 频率",
        MetricType::ContextSwitchesPerSecond => "上下文切换",
        MetricType::PhysicalMemoryTotalBytes => "物理内存总量",
        MetricType::PhysicalMemoryUsedBytes => "已用物理内存",
        MetricType::PhysicalMemoryAvailableBytes => "可用物理内存",
        MetricType::CommitMemoryUsedBytes => "已用提交内存",
        MetricType::CommitMemoryLimitBytes => "提交上限",
        MetricType::ProcessWorkingSetBytes => "进程工作集",
        MetricType::ProcessPrivateBytes => "进程私有内存",
        MetricType::ProcessMemoryDeltaBytes => "进程内存变化",
        MetricType::DiskReadBytesPerSecond => "磁盘读吞吐量",
        MetricType::DiskWriteBytesPerSecond => "磁盘写吞吐量",
        MetricType::DiskReadOperationsPerSecond => "磁盘读 IOPS",
        MetricType::DiskWriteOperationsPerSecond => "磁盘写 IOPS",
        MetricType::DiskAverageReadResponseMilliseconds => "磁盘读响应",
        MetricType::DiskAverageWriteResponseMilliseconds => "磁盘写响应",
        MetricType::DiskQueueLength => "磁盘队列长度",
        MetricType::DiskActivePercent => "磁盘活动时间",
        MetricType::ProcessIoReadBytesPerSecond => "进程读吞吐量",
        MetricType::ProcessIoWriteBytesPerSecond => "进程写吞吐量",
        MetricType::NetworkDownloadBytesPerSecond => "接口下载吞吐量",
        MetricType::NetworkUploadBytesPerSecond => "接口上传吞吐量",
        MetricType::NetworkTotalDownloadBytesPerSecond => "总下载吞吐量",
        MetricType::NetworkTotalUploadBytesPerSecond => "总上传吞吐量",
        MetricType::TcpConnectionCount => "TCP 连接数",
        MetricType::ProcessTcpConnectionCount => "进程 TCP 连接数",
        MetricType::GpuEngineUtilizationPercent => "GPU 引擎利用率",
        MetricType::GpuDedicatedMemoryBytes => "GPU 专用内存",
        MetricType::GpuSharedMemoryBytes => "GPU 共享内存",
        MetricType::TemperatureCelsius => "温度",
        MetricType::PowerWatts => "功耗",
    }
}

fn network_anomaly_label(kind: NetworkAnomalyKind) -> &'static str {
    match kind {
        NetworkAnomalyKind::ConnectionBurst => "连接创建突发",
        NetworkAnomalyKind::ProcessConnectionBurst => "进程连接突发",
        NetworkAnomalyKind::RepeatedConnectFailure => "重复连接失败",
        NetworkAnomalyKind::TimeoutBurst => "连接超时突发",
        NetworkAnomalyKind::ResetBurst => "TCP 重置突发",
        NetworkAnomalyKind::HighThroughput => "观测到的网络吞吐量",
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
        NetworkConfidence::Direct => "直接",
        NetworkConfidence::Strong => "强",
        NetworkConfidence::Temporal => "时间相关",
        NetworkConfidence::Inferred => "推断",
    }
}

/// Describe both bounded-analysis outcomes separately so an anomaly-list limit
/// is never misreported as truncated event input, and each applied limit is
/// visible to the user.
fn network_anomaly_coverage_summary(page: &NetworkAnomalyPage) -> String {
    let mut summary = format!("已分析 {} 个已存储网络事件", page.analyzed_event_count);
    if page.event_scan_truncated {
        summary.push_str(&format!(
            " · 已达到扫描上限 {}；此窗口内前 {} 个之后的事件未分析，因此发现可能不完整",
            page.scan_limit, page.analyzed_event_count
        ));
    }
    if page.anomalies_truncated {
        summary.push_str(&format!(
            " · 异常列表限于前 {NETWORK_ANOMALY_LIMIT} 条结果；在已分析事件中检测到更多异常"
        ));
    }
    summary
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
        } => format!("进程实例 {process_instance_id} · {method:?} 归属"),
        NetworkProcessAttribution::Unknown { reason } => format!("所有者未知 · {reason}"),
        NetworkProcessAttribution::Ambiguous {
            candidate_process_instance_ids,
            reason,
        } => format!("所有者不明确 · 候选 {candidate_process_instance_ids:?} · {reason}"),
    }
}

fn network_event_kind_label(kind: NetworkEventKind) -> &'static str {
    match kind {
        NetworkEventKind::Attempt => "尝试",
        NetworkEventKind::Established => "已建立",
        NetworkEventKind::Closed => "已关闭",
        NetworkEventKind::Reconnect => "重连",
        NetworkEventKind::Transmit => "发送",
        NetworkEventKind::Receive => "接收",
        NetworkEventKind::Retransmit => "观测到重传",
        NetworkEventKind::ConnectFailed => "连接失败",
        NetworkEventKind::Timeout => "超时",
        NetworkEventKind::Reset => "TCP 重置",
        NetworkEventKind::Other => "其他提供程序事件",
    }
}

fn status_text(status: tracelens_metrics::CollectionStatus) -> &'static str {
    match status {
        tracelens_metrics::CollectionStatus::Available => "可用",
        tracelens_metrics::CollectionStatus::Partial => "部分可用",
        tracelens_metrics::CollectionStatus::FirstSample => "首个样本",
        tracelens_metrics::CollectionStatus::CounterReset => "计数器重置",
        tracelens_metrics::CollectionStatus::NoData => "暂无数据",
        tracelens_metrics::CollectionStatus::Unsupported => "不支持",
        tracelens_metrics::CollectionStatus::Failed => "失败",
    }
}

fn monitor_state_text(state: MonitorRunState) -> &'static str {
    match state {
        MonitorRunState::Recording => "录制中",
        MonitorRunState::Completed => "已完成",
        MonitorRunState::Interrupted => "已中断",
        MonitorRunState::Failed => "失败",
    }
}

fn render_monitor_run_notice(ui: &mut egui::Ui, run: &StoredMonitorRun, error: &str) {
    if error.contains("metric queue is full") {
        let activity = if run.state == MonitorRunState::Recording {
            "采集任务仍在运行"
        } else {
            "采集任务已结束"
        };
        warning_banner(
            ui,
            format!(
                "数据不完整 · SQLite 写入队列达到容量。{activity}，已保存 {} 条样本，丢弃 {} 条。降低采样频率或选择轻量监控可减少积压。",
                run.sample_count, run.dropped_samples
            ),
        );
    } else {
        error_banner(ui, format!("采集错误 · {error}"));
    }
}

fn small_stat(ui: &mut egui::Ui, label: &str, value: u64) {
    let palette = Palette::for_ui(ui);
    ui.add(Label::new(
        egui::RichText::new(format!("{label} {value}"))
            .font(mono_font(12.0))
            .color(palette.text_secondary),
    ));
}

fn state_text(state: SessionState) -> &'static str {
    match state {
        SessionState::Recording => "录制中",
        SessionState::Completed => "已完成",
        SessionState::Interrupted => "已中断",
        SessionState::Failed => "失败",
    }
}

fn action_text(action: ProcessAction) -> &'static str {
    match action {
        ProcessAction::Started => "进程已启动",
        ProcessAction::Exited => "进程已退出",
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
            let days = (seconds / 86_400) as i64;
            let day_seconds = seconds % 86_400;
            let z = days + 719_468;
            let era = z.div_euclid(146_097);
            let day_of_era = z - era * 146_097;
            let year_of_era = (day_of_era - day_of_era / 1_460 + day_of_era / 36_524
                - day_of_era / 146_096)
                / 365;
            let mut year = year_of_era + era * 400;
            let day_of_year =
                day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
            let month_part = (5 * day_of_year + 2) / 153;
            let day = day_of_year - (153 * month_part + 2) / 5 + 1;
            let month = month_part + if month_part < 10 { 3 } else { -9 };
            year += i64::from(month <= 2);
            let hour = day_seconds / 3_600;
            let minute = day_seconds % 3_600 / 60;
            let second = day_seconds % 60;
            format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02} UTC")
        }
        Err(_) => "时间戳不可用".to_owned(),
    }
}

/// Human-readable session title for both newly recorded sessions and legacy
/// rows whose stored names embed a raw Unix timestamp.
fn session_display_name(session: &StoredSession) -> String {
    let raw = session.name.trim();
    if let Some((prefix, token)) = raw.rsplit_once(' ')
        && token.len() >= 9
        && token.bytes().all(|byte| byte.is_ascii_digit())
    {
        return format!("{prefix} · {}", format_time(session.started_at));
    }
    if raw.is_empty() {
        format!("会话 #{}", session.session_id)
    } else {
        raw.to_owned()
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
        ComparisonIssue::MissingRecordingId => "缺少录制标识。",
        ComparisonIssue::SameRecording => "两个选择器指向同一录制。",
        ComparisonIssue::MissingMachineIdentity => "两个运行均未存储主机标识。",
        ComparisonIssue::MachineIdentityMismatch => "两次运行的主机标识不同。",
        ComparisonIssue::MissingMachineModel => "两个运行均未存储机器型号。",
        ComparisonIssue::MachineModelMismatch => "两次运行的机器型号不同。",
        ComparisonIssue::MissingSampleInterval => "两个运行均未存储采样节奏。",
        ComparisonIssue::SamplingFrequencyMismatch => "两次运行的采样节奏不同。",
        ComparisonIssue::MissingAlignedWindow => "对齐分析窗口元数据不可用。",
        ComparisonIssue::TimeWindowMismatch => "对齐分析窗口不同。",
        ComparisonIssue::MissingWindowsBuild => "两个运行均未存储 Windows 内部版本元数据。",
        ComparisonIssue::WindowsBuildMismatch => "两次运行的 Windows 内部版本不同。",
        ComparisonIssue::MissingLogicalProcessorCount => "两个运行均未存储逻辑处理器数量。",
        ComparisonIssue::LogicalProcessorCountMismatch => "两次运行的逻辑处理器数量不同。",
        ComparisonIssue::MissingProcessVersion => "进程可执行文件版本元数据不可用。",
        ComparisonIssue::ProcessVersionMismatch => "两次运行的进程可执行文件版本不同。",
        ComparisonIssue::MissingIntegrityReport => "完整完整性报告不可用。",
        ComparisonIssue::IncompleteRecording => "至少一个录制以不完整或失败结束。",
        ComparisonIssue::UnknownLostEventCount => "至少一个运行的 ETW 丢失事件计数未知。",
        ComparisonIssue::LostEventsPresent => "至少一个录制报告了丢失事件。",
        ComparisonIssue::UnknownMissingIntervalCount => "至少一个运行的缺失指标区间计数未知。",
        ComparisonIssue::MissingIntervalsPresent => "至少一个录制报告了缺失指标区间。",
        ComparisonIssue::AlignedSampleCountMismatch => "对齐样本数量不同。",
        ComparisonIssue::AlignedOffsetsMismatch => "对齐样本偏移不同。",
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
        .ok_or_else(|| format!("导出路径没有父目录：{}", path.display()))?;
    std::fs::create_dir_all(parent)
        .map_err(|error| format!("创建导出目录 {} 失败：{error}", parent.display()))?;
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|error| format!("创建导出文件 {} 失败：{error}", path.display()))?;
    let document = PerformanceExportDocument {
        schema_version: 1,
        run_id,
        exported_at_unix_seconds: chrono_like_timestamp(SystemTime::now()),
        analysis: result,
    };
    let mut writer = std::io::BufWriter::new(file);
    serde_json::to_writer_pretty(&mut writer, &document)
        .map_err(|error| format!("序列化性能导出失败：{error}"))?;
    use std::io::Write;
    writer
        .flush()
        .map_err(|error| format!("刷新性能导出 {} 失败：{error}", path.display()))?;
    writer
        .get_ref()
        .sync_all()
        .map_err(|error| format!("同步性能导出 {} 失败：{error}", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex, mpsc};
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
        MonitorRunState, SessionState, SessionStatistics, StorageService, StorageServiceOptions,
        StoredEvent, StoredMetricSample, StoredMonitorRun, StoredSession,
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
            accent_rgb: crate::theme::ACCENT_ION,
            reduce_motion: false,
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
            pending_stop_after_etw_start: false,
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
            last_status_text: "空闲 · 无实时采集".to_owned(),
            error_message: None,
            info_message: None,
            monitor_runs: Vec::new(),
            monitor_runs_reply: None,
            monitor_action_reply: None,
            pending_stop_after_metrics_start: false,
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
            Page::search("网络实验台")
                .iter()
                .any(|(page, _, _)| *page == Page::NetworkLab)
        );
        assert!(
            Page::search("网络")
                .iter()
                .any(|(page, _, _)| *page == Page::NetworkLab)
        );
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
            schema_version: super::UI_PREFERENCES_SCHEMA_VERSION,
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
            reduce_motion: false,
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
    fn legacy_default_accent_migrates_to_ion_cyan() {
        let preferences = super::UiPreferences {
            schema_version: super::UI_PREFERENCES_SCHEMA_VERSION,
            theme: super::ThemeSettings {
                mode: ThemeMode::Dark,
                accent_rgb: crate::theme::LEGACY_DEFAULT_ACCENT,
            },
            page: Page::Dashboard,
            recent_pages: vec![Page::Dashboard],
            reduce_motion: false,
        }
        .normalized();
        assert_eq!(preferences.theme.accent_rgb, crate::theme::ACCENT_ION);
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
            schema_version: super::UI_PREFERENCES_SCHEMA_VERSION,
            theme: super::ThemeSettings {
                mode: ThemeMode::Light,
                accent_rgb: [48, 190, 174],
            },
            page: Page::NetworkLab,
            recent_pages: vec![Page::NetworkLab, Page::Dashboard],
            reduce_motion: true,
        };
        let encoded = serde_json::to_string(&preferences).unwrap();
        let decoded: super::UiPreferences = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded.theme, preferences.theme);
        assert_eq!(decoded.page, preferences.page);
        assert_eq!(decoded.recent_pages, preferences.recent_pages);
        assert!(decoded.reduce_motion);
    }

    #[test]
    fn legacy_preferences_default_reduce_motion_to_false() {
        let legacy = r#"{
            "theme": {"mode": "Dark", "accent_rgb": [91, 200, 214]},
            "page": "Dashboard",
            "recent_pages": ["Dashboard"]
        }"#;
        let decoded: super::UiPreferences = serde_json::from_str(legacy).unwrap();
        assert!(
            !decoded.reduce_motion,
            "旧偏好没有减少动态效果字段时应默认关闭"
        );
        assert_eq!(decoded.page, Page::Dashboard);
        let migrated = decoded.normalized();
        assert_eq!(migrated.theme.mode, ThemeMode::Light);
        assert_eq!(
            migrated.schema_version,
            super::UI_PREFERENCES_SCHEMA_VERSION
        );

        let intentional_dark = super::UiPreferences {
            theme: super::ThemeSettings {
                mode: ThemeMode::Dark,
                ..super::ThemeSettings::default()
            },
            ..super::UiPreferences::default()
        }
        .normalized();
        assert_eq!(intentional_dark.theme.mode, ThemeMode::Dark);

        let enabled = super::UiPreferences {
            reduce_motion: true,
            ..super::UiPreferences::default()
        };
        let encoded = serde_json::to_string(&enabled).unwrap();
        let round_trip: super::UiPreferences = serde_json::from_str(&encoded).unwrap();
        assert!(round_trip.reduce_motion);
        assert_eq!(round_trip.recent_pages, vec![Page::Dashboard]);
    }

    #[test]
    fn every_page_has_a_distinct_vector_icon() {
        let mut icons = std::collections::HashSet::new();
        for (page, _, _) in Page::ALL {
            assert!(
                icons.insert(super::page_icon(page)),
                "{page:?} 应映射到唯一矢量图标"
            );
        }
        assert_eq!(icons.len(), Page::ALL.len());
    }

    #[test]
    fn accent_presets_exclude_the_old_purple_and_keep_ion_cyan() {
        assert!(
            crate::theme::ACCENT_PRESETS
                .iter()
                .any(|(_, rgb)| *rgb == crate::theme::ACCENT_ION),
            "离子青应保留在强调色预设中"
        );
        for (name, rgb) in crate::theme::ACCENT_PRESETS {
            assert_ne!(*rgb, [164, 126, 240], "{name} 不应使用旧版紫色预设");
        }
    }

    #[test]
    fn shell_renders_header_sidebar_recent_pages_and_messages() {
        let context = egui::Context::default();
        for mode in [ThemeMode::Dark, ThemeMode::Light] {
            for reduced in [false, true] {
                let mut app = app_for_test();
                app.theme = mode;
                app.reduce_motion = reduced;
                app.error_message = Some("会话列表查询失败".to_owned());
                app.info_message = Some("会话 1 的进程分析已完成".to_owned());
                app.recent_pages = vec![Page::NetworkLab, Page::Dashboard, Page::Settings];
                let output = context.run_ui(egui::RawInput::default(), |ui| {
                    egui::Panel::top("shell_header").show(ui, |ui| app.render_header(ui));
                    egui::Panel::left("shell_nav").show(ui, |ui| app.render_sidebar(ui));
                    egui::CentralPanel::default().show(ui, |ui| {
                        app.render_messages(ui);
                        app.render_recent_pages(ui);
                    });
                });
                assert!(
                    !output.shapes.is_empty(),
                    "{mode:?} reduced={reduced} 外壳应绘制内容"
                );
                // Messages are one-shot banners: consumed after the first frame.
                assert!(app.error_message.is_none());
                assert!(app.info_message.is_none());
                output.drop_without_applying_deltas();
            }
        }
    }

    #[test]
    fn every_page_renders_with_reduced_motion_enabled() {
        let context = egui::Context::default();
        let mut app = app_for_test();
        app.reduce_motion = true;
        ThemeMode::Dark.apply_with_options(&context, app.accent_rgb, true);
        for (page, _, _) in Page::ALL {
            app.page = page;
            let output = context.run_ui(egui::RawInput::default(), |ui| {
                egui::CentralPanel::default().show(ui, |ui| {
                    app.render_page(ui);
                });
            });
            assert!(
                !output.shapes.is_empty(),
                "{page:?} 应在减少动态效果时继续绘制"
            );
            output.drop_without_applying_deltas();
        }
        assert!(crate::theme::reduce_motion(&context));
    }

    #[test]
    fn dashboard_signal_hero_renders_real_live_counters_and_sessions() {
        let context = egui::Context::default();
        let mut app = app_for_test();
        app.page = Page::Dashboard;
        app.sessions = vec![
            test_session(1, SessionState::Recording),
            test_session(2, SessionState::Completed),
        ];
        app.stats = tracelens_storage::StorageStats {
            submitted_events: 120,
            persisted_events: 120,
            dropped_events: 0,
            ..Default::default()
        };
        app.last_status_text = "录制中 · 会话 1".to_owned();
        ThemeMode::Dark.apply_with_options(&context, app.accent_rgb, false);
        let output = context.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::pos2(0.0, 0.0),
                    egui::vec2(1000.0, 820.0),
                )),
                ..Default::default()
            },
            |ui| {
                egui::CentralPanel::default().show(ui, |ui| app.render_dashboard(ui));
            },
        );
        assert!(!output.shapes.is_empty());
        output.drop_without_applying_deltas();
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

    fn test_session(session_id: i64, state: SessionState) -> StoredSession {
        StoredSession {
            session_id,
            name: format!("Session {session_id}"),
            state,
            started_at: SystemTime::UNIX_EPOCH,
            ended_at: None,
            etl_path: None,
            event_count: 0,
            etw_events_lost: 0,
            etw_log_buffers_lost: 0,
            etw_realtime_buffers_lost: 0,
            collector_queue_drops: 0,
            storage_queue_drops: 0,
            decode_errors: 0,
            callback_panics: 0,
            last_error: None,
        }
    }

    fn test_monitor_run(run_id: i64, state: MonitorRunState) -> StoredMonitorRun {
        StoredMonitorRun {
            run_id,
            name: format!("Run {run_id}"),
            state,
            started_at: SystemTime::UNIX_EPOCH,
            ended_at: None,
            sample_count: 0,
            dropped_samples: 0,
            last_error: None,
        }
    }

    fn key_event(key: egui::Key, modifiers: egui::Modifiers) -> egui::Event {
        egui::Event::Key {
            key,
            physical_key: Some(key),
            pressed: true,
            repeat: false,
            modifiers,
        }
    }

    fn cpu_scope_sample(
        metric_id: i64,
        scope: &str,
        value: f64,
        timestamp: SystemTime,
    ) -> StoredMetricSample {
        StoredMetricSample {
            metric_id,
            run_id: 1,
            sample: MetricSample::available(
                timestamp,
                MetricType::CpuCoreUtilizationPercent,
                value,
                "synthetic CPU scope fixture",
                Some(scope.to_owned()),
                None,
            ),
        }
    }

    #[test]
    fn ctrl_k_is_consumed_before_a_focused_text_edit_can_delete_text() {
        let mut app = app_for_test();
        let context = egui::Context::default();
        let editor_id = egui::Id::unique("test_shortcut_editor");
        let mut text = "process explorer".to_owned();
        let mut first = context.run_ui(egui::RawInput::default(), |context| {
            egui::CentralPanel::default().show(context, |ui| {
                let response = ui.add(egui::TextEdit::singleline(&mut text).id(editor_id));
                response.request_focus();
            });
        });
        first.textures_delta.clear();
        assert!(context.memory(|memory| memory.has_focus(editor_id)));

        let mut input = egui::RawInput::default();
        input
            .events
            .push(key_event(egui::Key::K, egui::Modifiers::COMMAND));
        let mut second = context.run_ui(input, |context| {
            app.handle_global_shortcuts(context);
            egui::CentralPanel::default().show(context, |ui| {
                ui.add(egui::TextEdit::singleline(&mut text).id(editor_id));
            });
        });
        second.textures_delta.clear();
        assert!(app.command_open, "Ctrl+K should open Quick navigation");
        assert_eq!(
            text, "process explorer",
            "Ctrl+K must not reach the TextEdit kill-line handler"
        );
    }

    #[test]
    fn command_palette_matches_current_query_and_gates_enter_on_search_focus() {
        let mut app = app_for_test();
        app.page = Page::Dashboard;
        app.open_command_palette();
        let context = egui::Context::default();

        // Opening frame: Enter may be the event that activated "Search pages".
        // The palette just requested search focus and must not activate item 0.
        let mut opening = egui::RawInput::default();
        opening
            .events
            .push(key_event(egui::Key::Enter, egui::Modifiers::NONE));
        let mut output = context.run_ui(opening, |context| app.render_command_palette(context));
        output.textures_delta.clear();
        assert_eq!(app.page, Page::Dashboard);
        assert!(app.command_open);

        // Text and Enter in the same frame: matches must reflect the new text.
        let mut typing = egui::RawInput::default();
        typing.events.push(egui::Event::Text("network".to_owned()));
        typing
            .events
            .push(key_event(egui::Key::Enter, egui::Modifiers::NONE));
        let mut output = context.run_ui(typing, |context| app.render_command_palette(context));
        output.textures_delta.clear();
        assert_eq!(app.page, Page::NetworkLab);
        assert!(!app.command_open);

        // Enter must not activate a palette result when focus is elsewhere.
        reset_palette_for_test(&mut app, "network");
        let mut idle = context.run_ui(egui::RawInput::default(), |context| {
            app.render_command_palette(context)
        });
        idle.textures_delta.clear();
        let mut enter_only = egui::RawInput::default();
        enter_only
            .events
            .push(key_event(egui::Key::Enter, egui::Modifiers::NONE));
        let mut output = context.run_ui(enter_only, |context| app.render_command_palette(context));
        output.textures_delta.clear();
        assert_eq!(app.page, Page::NetworkLab);
        assert!(app.command_open);

        // Escape closes the modal.
        let mut escape = egui::RawInput::default();
        escape
            .events
            .push(key_event(egui::Key::Escape, egui::Modifiers::NONE));
        let mut output = context.run_ui(escape, |context| app.render_command_palette(context));
        output.textures_delta.clear();
        assert!(!app.command_open);
    }

    fn reset_palette_for_test(app: &mut TraceLensApp, query: &str) {
        app.command_open = true;
        app.command_query = query.to_owned();
        app.command_focus_requested = false;
        // Move focus away from the palette search box if a previous frame held it.
        // egui clears focus for widgets that stop being shown; request another id.
        // Here the context had no focused search widget because the palette was
        // closed on the previous frame.
    }

    #[test]
    fn processor_core_scopes_preserve_each_logical_core_and_skip_totals() {
        use tracelens_analysis::performance::{CancellationToken, CpuScope};

        let timestamp = SystemTime::UNIX_EPOCH + Duration::from_secs(30);
        let mut samples = Vec::new();
        for index in 0..8_u32 {
            samples.push(cpu_scope_sample(
                i64::from(index) + 1,
                &format!("core:0,{index}"),
                5.0 * f64::from(index + 1),
                timestamp,
            ));
        }
        // Group totals and the bare _Total instance must be ignored.
        samples.push(cpu_scope_sample(100, "core:0,_total", 99.0, timestamp));
        samples.push(cpu_scope_sample(101, "core:_Total", 99.0, timestamp));
        // A second processor group keeps a distinct core ID apart from group 0.
        samples.push(cpu_scope_sample(102, "core:1,0", 10.0, timestamp));

        let result = super::analyze_performance_samples(&samples, &CancellationToken::new())
            .expect("synthetic CPU samples should analyze");
        let mut core_counts = std::collections::BTreeMap::new();
        for summary in &result.cpu_summaries {
            if let CpuScope::Core { core_id } = summary.scope {
                core_counts.insert(core_id, summary.distribution.sample_count);
            }
        }
        assert_eq!(core_counts.len(), 9);
        for index in 0..8_u32 {
            assert_eq!(core_counts.get(&index), Some(&1), "core {index}");
        }
        assert_eq!(core_counts.get(&64), Some(&1), "group 1 index 0");
        assert!(!core_counts.contains_key(&99));
    }

    #[test]
    fn file_system_resets_preserve_the_user_selected_session_scope() {
        let mut app = app_for_test();
        app.selected_session_id = Some(1);
        app.file_activity_session_id = None;
        app.file_activity_type_filter = "Created".to_owned();
        app.reset_file_activity_page();
        assert_eq!(app.file_activity_session_id, None);
        assert_eq!(app.file_activity_query(None).unwrap().session_id, None);

        app.file_activity_time_window = TimeWindow::SevenDays;
        app.file_activity_type_filter = "Written".to_owned();
        app.reset_file_activity_page();
        assert_eq!(app.file_activity_session_id, None);

        app.file_activity_session_id = Some(2);
        app.reset_file_activity_page();
        assert_eq!(app.file_activity_session_id, Some(2));
        assert_eq!(app.file_activity_query(None).unwrap().session_id, Some(2));

        // Entering the page syncs once from the global selection.
        app.selected_session_id = Some(9);
        app.enter_file_system_page();
        assert_eq!(app.file_activity_session_id, Some(9));
    }

    #[test]
    fn restored_pages_initialize_when_storage_becomes_ready() {
        for page in [
            Page::FileSystem,
            Page::NetworkLab,
            Page::SystemMonitor,
            Page::PerformanceLab,
        ] {
            let directory = TestDirectory::new();
            let service = StorageService::start(StorageServiceOptions::new(
                directory.0.join("restored-page.sqlite3"),
                directory.0.join("etl"),
            ))
            .unwrap();
            let session = service
                .create_session("Restored page test fixture")
                .unwrap()
                .recv()
                .unwrap()
                .unwrap();
            let monitor_run = service
                .create_monitor_run("Restored page monitor fixture")
                .unwrap()
                .recv()
                .unwrap()
                .unwrap();
            service
                .finish_monitor_run(monitor_run.run_id, MonitorRunState::Completed, None)
                .unwrap()
                .recv()
                .unwrap()
                .unwrap();
            let mut app = app_for_test();
            app.service = Arc::new(Mutex::new(Some(service)));
            app.page = page;
            let (startup_sender, startup_receiver) = mpsc::sync_channel(1);
            startup_sender.send(Ok(())).unwrap();
            app.startup = Some(startup_receiver);

            let context = egui::Context::default();
            app.poll_async(&context);
            match page {
                Page::FileSystem => {
                    assert!(
                        app.file_activity_reply.is_some() || !app.file_activity.is_empty(),
                        "File System file activity was not requested"
                    );
                    assert!(
                        app.usn_journal_states_reply.is_some()
                            || !app.usn_journal_states.is_empty(),
                        "File System USN journal states were not requested"
                    );
                }
                Page::NetworkLab => {
                    assert!(
                        app.network_lab.event_reply.is_some() || !app.network_lab.events.is_empty(),
                        "Network Lab events were not requested"
                    );
                    assert!(
                        app.network_lab.connection_reply.is_some()
                            || !app.network_lab.connections.is_empty(),
                        "Network Lab connections were not requested"
                    );
                    assert!(
                        app.monitor_runs_reply.is_some() || !app.monitor_runs.is_empty(),
                        "Network Lab monitor runs were not requested"
                    );
                }
                Page::PerformanceLab => {
                    assert!(
                        app.monitor_runs_reply.is_some() || !app.monitor_runs.is_empty(),
                        "Performance Lab monitor runs were not requested"
                    );
                }
                Page::SystemMonitor => {
                    assert!(
                        app.monitor_runs_reply.is_some() || !app.monitor_runs.is_empty(),
                        "System Monitor monitor runs were not requested"
                    );
                }
                other => panic!("unexpected restored page {other:?}"),
            }

            wait_for_session_reply(&mut app);
            assert_eq!(app.selected_session_id, Some(session.session_id));
            match page {
                Page::FileSystem => {
                    assert_eq!(app.file_activity_session_id, Some(session.session_id));
                }
                Page::NetworkLab => {
                    assert_eq!(app.network_lab.session_id, Some(session.session_id));
                }
                _ => {}
            }

            let service = app
                .service
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take()
                .unwrap();
            service.shutdown().unwrap();
            drop(app);
        }
    }

    #[test]
    fn preset_noop_start_does_not_replace_existing_ownership_or_timers() {
        use tracelens_collector::CollectionPreset;

        let mut app = app_for_test();
        app.sessions = vec![test_session(11, SessionState::Recording)];
        app.monitor_runs = vec![test_monitor_run(22, MonitorRunState::Recording)];
        app.data_sources
            .set_selected_preset(CollectionPreset::CpuAnalysis);
        app.data_sources
            .arm_preset_etw(Some(Duration::from_secs(900)));
        assert!(app.data_sources.bind_preset_etw_session(11));
        app.data_sources
            .arm_preset_metrics(Some(Duration::from_secs(900)));
        assert!(app.data_sources.bind_preset_metrics_run(22));
        let etw_deadline = app.data_sources.preset_etw_deadline();
        let metrics_deadline = app.data_sources.preset_metrics_deadline();
        assert!(etw_deadline.is_some() && metrics_deadline.is_some());

        app.start_selected_preset();
        assert_eq!(app.data_sources.owned_preset_etw_session_id(), Some(11));
        assert_eq!(app.data_sources.owned_preset_metrics_run_id(), Some(22));
        assert_eq!(app.data_sources.preset_etw_deadline(), etw_deadline);
        assert_eq!(app.data_sources.preset_metrics_deadline(), metrics_deadline);
        let message = app.data_sources.action_message().unwrap_or_default();
        assert!(message.contains("未启动任何新的采集器"), "{message}");

        // Switching to a no-duration preset while active must not cancel the
        // earlier preset's timer either.
        app.data_sources
            .set_selected_preset(CollectionPreset::Standard);
        app.start_selected_preset();
        assert_eq!(app.data_sources.preset_etw_deadline(), etw_deadline);
        assert_eq!(app.data_sources.preset_metrics_deadline(), metrics_deadline);
        assert_eq!(app.data_sources.owned_preset_etw_session_id(), Some(11));
        assert_eq!(app.data_sources.owned_preset_metrics_run_id(), Some(22));
    }

    #[test]
    fn stop_during_pending_preset_start_is_queued_and_applied_after_start_reply() {
        use super::SessionAction;

        let directory = TestDirectory::new();
        let service = StorageService::start(StorageServiceOptions::new(
            directory.0.join("pending-start.sqlite3"),
            directory.0.join("etl"),
        ))
        .unwrap();
        let session = service
            .create_session("Pending start test fixture")
            .unwrap()
            .recv()
            .unwrap()
            .unwrap();
        let session_id = session.session_id;
        let mut app = app_for_test();
        app.service = Arc::new(Mutex::new(Some(service)));

        // Simulate an in-flight preset-issued ETW start with ownership armed.
        let (reply_sender, reply_receiver) = mpsc::sync_channel(1);
        app.session_action_reply = Some((SessionAction::Start, reply_receiver));
        app.data_sources
            .arm_preset_etw(Some(Duration::from_secs(900)));
        let deadline = app.data_sources.preset_etw_deadline();
        assert!(deadline.is_some());

        app.stop_selected_preset();
        assert!(app.pending_stop_after_etw_start);
        assert!(app.session_action_reply.is_some());
        assert_eq!(
            app.data_sources.preset_etw_deadline(),
            deadline,
            "stop must not clear the timer until a stop is actually issued"
        );
        let queued_message = app.data_sources.action_message().unwrap_or_default();
        assert!(queued_message.contains("已请求停止"), "{queued_message}");

        reply_sender.send(Ok(session)).unwrap();
        let context = egui::Context::default();
        app.poll_async(&context);
        assert!(!app.pending_stop_after_etw_start);
        assert_eq!(
            app.data_sources.preset_etw_deadline(),
            None,
            "pending ownership is consumed once the start completes"
        );
        assert!(
            matches!(
                app.session_action_reply,
                Some((SessionAction::Stop(id), _)) if id == session_id
            ),
            "the queued stop must be issued for the started session"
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
    fn performance_cancellation_survives_metric_refresh_and_unchanged_refresh_is_idle() {
        let mut app = app_for_test();
        app.page = Page::PerformanceLab;
        app.monitor_runs = vec![test_monitor_run(1, MonitorRunState::Completed)];
        app.selected_monitor_run_id = Some(1);
        app.metric_query_loaded = true;
        app.metric_time_window = TimeWindow::FifteenMinutes;
        let older = SystemTime::UNIX_EPOCH + Duration::from_secs(10);
        let newer = older + Duration::from_secs(2);
        let old_sample = StoredMetricSample {
            metric_id: 1,
            run_id: 1,
            sample: MetricSample::available(
                older,
                MetricType::SystemCpuUtilizationPercent,
                25.0,
                "test source",
                Some("system".to_owned()),
                None,
            ),
        };
        let new_sample = StoredMetricSample {
            metric_id: 2,
            run_id: 1,
            sample: MetricSample::available(
                newer,
                MetricType::SystemCpuUtilizationPercent,
                30.0,
                "test source",
                Some("system".to_owned()),
                None,
            ),
        };
        app.metric_samples = vec![old_sample.clone()];
        app.performance_sample_generation = 5;
        let key = app.performance_request_key().unwrap();
        app.performance_analysis_cancelled = Some(key);

        let context = egui::Context::default();
        // Let the 2-second refresh tick run after this reply is processed; the
        // request itself must not clear the sticky cancellation either.
        app.last_metric_refresh = std::time::Instant::now() - Duration::from_secs(3);
        // Simulate an automatic refresh returning the newest-first page with a
        // newly persisted sample.
        let (sender, receiver) = mpsc::sync_channel(1);
        sender
            .send(Ok(vec![new_sample.clone(), old_sample.clone()]))
            .unwrap();
        app.metric_samples_reply = Some(receiver);
        app.poll_async(&context);
        assert_eq!(app.performance_sample_generation, 6);
        assert!(app.performance_analysis_task.is_none());
        assert!(app.performance_analysis.is_none());
        let cancelled = app
            .performance_analysis_cancelled
            .as_ref()
            .expect("cancellation must remain sticky across refresh");
        assert!(cancelled.same_inputs(&app.performance_request_key().unwrap()));

        // The same sample page again must not advance the generation or start
        // another analysis worker.
        let (sender, receiver) = mpsc::sync_channel(1);
        sender.send(Ok(vec![new_sample, old_sample])).unwrap();
        app.metric_samples_reply = Some(receiver);
        app.poll_async(&context);
        assert_eq!(app.performance_sample_generation, 6);
        assert!(app.performance_analysis_task.is_none());
        assert!(app.performance_analysis.is_none());
    }

    fn stored_network_event(
        id: i64,
        timestamp: SystemTime,
    ) -> tracelens_storage::StoredNetworkEvent {
        use tracelens_network::{
            NetworkEvent, NetworkEventKind, NetworkProvider, ProcessAttribution,
        };

        tracelens_storage::StoredNetworkEvent {
            network_event_id: id,
            session_id: 1,
            event: NetworkEvent::new(
                NetworkProvider::tcpip(),
                timestamp,
                NetworkEventKind::Attempt,
            ),
            connection_id: None,
            process_attribution: ProcessAttribution::unknown("test fixture"),
        }
    }

    fn stored_file_activity(
        id: i64,
        timestamp: SystemTime,
    ) -> tracelens_storage::StoredFileActivity {
        use tracelens_filesystem::{
            FileActivityEvent, FileActivitySource, FileOperation, ObservationSemantic,
            OperationOutcome,
        };

        tracelens_storage::StoredFileActivity {
            activity_id: id,
            session_id: Some(1),
            event: FileActivityEvent {
                timestamp: Some(timestamp),
                operation: FileOperation::Read,
                semantic: ObservationSemantic::OperationObserved,
                outcome: OperationOutcome::Completed,
                process_id: Some(42),
                thread_id: None,
                file_identity: None,
                path: Some(format!("C:/fixture/file-{id}.log")),
                size_bytes: None,
                source: FileActivitySource::RealtimeEtw,
                usn_change: None,
            },
            file_name: Some(format!("file-{id}.log")),
            raw_evidence: format!("file activity fixture {id}"),
            process_association: tracelens_storage::FileProcessAssociation::Unknown {
                reason: "test fixture".to_owned(),
            },
            rename_pair: None,
        }
    }

    fn stored_network_connection(
        id: i64,
        timestamp: SystemTime,
    ) -> tracelens_storage::StoredNetworkConnection {
        use tracelens_network::{ConnectionInstanceId, ConnectionLifecycle, ProcessAttribution};

        tracelens_storage::StoredNetworkConnection {
            network_connection_row_id: id,
            session_id: 1,
            id: ConnectionInstanceId {
                trace_session_id: "test-session".to_owned(),
                provider_guid: 1,
                source_key: id as u64,
                generation: 1,
            },
            first_observed_at: timestamp,
            last_observed_at: timestamp,
            ended_at: None,
            lifecycle: ConnectionLifecycle::Closed,
            timeout_kind: None,
            tuple: None,
            process_id: Some(42),
            process_start_key: None,
            process_attribution: ProcessAttribution::unknown("test fixture"),
            transmitted_bytes: 0,
            received_bytes: 0,
            retransmitted_bytes: 0,
            retransmission_count: 0,
            provider_reported_retransmission_count: None,
            observation_count: 1,
        }
    }

    fn network_anomaly_page(
        analyzed_event_count: usize,
        event_scan_truncated: bool,
        anomalies_truncated: bool,
        scan_limit: usize,
    ) -> tracelens_storage::NetworkAnomalyPage {
        tracelens_storage::NetworkAnomalyPage {
            anomalies: Vec::new(),
            analyzed_event_count,
            truncated: event_scan_truncated || anomalies_truncated,
            event_scan_truncated,
            anomalies_truncated,
            scan_limit,
        }
    }

    #[test]
    fn network_pagination_advances_cursor_at_cache_cap_and_refresh_merges_newest_page() {
        let mut app = app_for_test();
        let base = SystemTime::UNIX_EPOCH;
        let event = stored_network_event;
        let feed = |app: &mut TraceLensApp, append: bool, events: Vec<_>| {
            let (sender, receiver) = mpsc::sync_channel(1);
            sender.send(Ok(events)).unwrap();
            app.network_lab.event_reply = Some((append, receiver));
            app.poll_network_lab();
        };

        let page = |high: i64, low: i64| {
            (low..=high)
                .rev()
                .map(|id| event(id, base + Duration::from_secs(id as u64)))
                .collect::<Vec<_>>()
        };

        feed(&mut app, false, page(1_000, 801));
        assert_eq!(app.network_lab.events.len(), 200);
        assert_eq!(
            app.network_lab
                .event_cursor
                .map(|cursor| cursor.network_event_id),
            Some(801)
        );
        assert!(app.network_lab.events_has_more);

        feed(&mut app, true, page(800, 601));
        feed(&mut app, true, page(600, 401));
        assert_eq!(app.network_lab.events.len(), 600);
        assert_eq!(
            app.network_lab
                .event_cursor
                .map(|cursor| cursor.network_event_id),
            Some(401)
        );

        // The fourth append exceeds the 600-row cache. Older fetched rows stay
        // visible (newest retained rows slide out) and the cursor advances.
        feed(&mut app, true, page(400, 201));
        assert_eq!(app.network_lab.events.len(), 600);
        assert_eq!(
            app.network_lab.events.first().unwrap().network_event_id,
            800
        );
        assert_eq!(app.network_lab.events.last().unwrap().network_event_id, 201);
        assert_eq!(
            app.network_lab
                .event_cursor
                .map(|cursor| cursor.network_event_id),
            Some(201)
        );
        assert!(app.network_lab.events_has_more);

        // More than one page of new events arrived between ticks: the fetched
        // page (1200..1001) ends before the retained head (800). Refreshing
        // must not concatenate across the skipped range 1000..801; it resets to
        // the fetched window and leaves has_more set so older loading backfills
        // the gap.
        feed(&mut app, false, page(1_200, 1_001));
        assert_eq!(app.network_lab.events.len(), 200);
        assert_eq!(
            app.network_lab.events.first().unwrap().network_event_id,
            1_200
        );
        assert_eq!(
            app.network_lab.events.last().unwrap().network_event_id,
            1_001
        );
        assert_eq!(
            app.network_lab
                .event_cursor
                .map(|cursor| cursor.network_event_id),
            Some(1_001)
        );
        assert!(app.network_lab.events_has_more);

        feed(&mut app, true, page(1_000, 801));
        assert_eq!(app.network_lab.events.len(), 400);
        assert_eq!(
            app.network_lab.events.first().unwrap().network_event_id,
            1_200
        );
        assert_eq!(app.network_lab.events.last().unwrap().network_event_id, 801);
        assert_eq!(
            app.network_lab
                .event_cursor
                .map(|cursor| cursor.network_event_id),
            Some(801)
        );
        assert!(app.network_lab.events_has_more);
    }

    #[test]
    fn periodic_refresh_merges_overlapping_pages_and_resets_gaps() {
        let mut app = app_for_test();
        let base = SystemTime::UNIX_EPOCH;
        let feed_events = |app: &mut TraceLensApp, append: bool, events: Vec<_>| {
            let (sender, receiver) = mpsc::sync_channel(1);
            sender.send(Ok(events)).unwrap();
            app.network_lab.event_reply = Some((append, receiver));
            app.poll_network_lab();
        };
        let event_page = |high: i64, low: i64| {
            (low..=high)
                .rev()
                .map(|id| stored_network_event(id, base + Duration::from_secs(id as u64)))
                .collect::<Vec<_>>()
        };

        feed_events(&mut app, false, event_page(1_000, 801));
        feed_events(&mut app, true, event_page(800, 601));
        assert_eq!(app.network_lab.events.len(), 400);
        // The fetched page overlaps the retained window, so older rows remain
        // and the shared rows are deduplicated.
        feed_events(&mut app, false, event_page(1_050, 951));
        assert_eq!(app.network_lab.events.len(), 450);
        assert_eq!(
            app.network_lab.events.first().unwrap().network_event_id,
            1_050
        );
        assert_eq!(app.network_lab.events.last().unwrap().network_event_id, 601);
        assert_eq!(
            app.network_lab
                .event_cursor
                .map(|cursor| cursor.network_event_id),
            Some(601)
        );
        assert!(app.network_lab.events_has_more);

        let feed_connections = |app: &mut TraceLensApp, append: bool, connections: Vec<_>| {
            let (sender, receiver) = mpsc::sync_channel(1);
            sender.send(Ok(connections)).unwrap();
            app.network_lab.connection_reply = Some((append, receiver));
            app.poll_network_lab();
        };
        let connection_page = |high: i64, low: i64| {
            (low..=high)
                .rev()
                .map(|id| stored_network_connection(id, base + Duration::from_secs(id as u64)))
                .collect::<Vec<_>>()
        };

        feed_connections(&mut app, false, connection_page(1_000, 801));
        feed_connections(&mut app, true, connection_page(800, 601));
        assert_eq!(app.network_lab.connections.len(), 400);
        feed_connections(&mut app, false, connection_page(1_050, 951));
        assert_eq!(app.network_lab.connections.len(), 450);
        assert_eq!(
            app.network_lab
                .connections
                .first()
                .unwrap()
                .network_connection_row_id,
            1_050
        );
        assert_eq!(
            app.network_lab
                .connections
                .last()
                .unwrap()
                .network_connection_row_id,
            601
        );
        assert_eq!(
            app.network_lab
                .connection_cursor
                .map(|cursor| cursor.network_connection_row_id),
            Some(601)
        );
        assert!(app.network_lab.connections_has_more);

        // More than one page of new connections arrived between ticks: reset
        // to the fetched page so older loading backfills 1200..1051.
        feed_connections(&mut app, false, connection_page(1_400, 1_201));
        assert_eq!(app.network_lab.connections.len(), 200);
        assert_eq!(
            app.network_lab
                .connections
                .first()
                .unwrap()
                .network_connection_row_id,
            1_400
        );
        assert_eq!(
            app.network_lab
                .connections
                .last()
                .unwrap()
                .network_connection_row_id,
            1_201
        );
        assert_eq!(
            app.network_lab
                .connection_cursor
                .map(|cursor| cursor.network_connection_row_id),
            Some(1_201)
        );
        assert!(app.network_lab.connections_has_more);

        feed_connections(&mut app, true, connection_page(1_200, 1_001));
        assert_eq!(app.network_lab.connections.len(), 400);
        assert_eq!(
            app.network_lab
                .connections
                .last()
                .unwrap()
                .network_connection_row_id,
            1_001
        );
        assert_eq!(
            app.network_lab
                .connection_cursor
                .map(|cursor| cursor.network_connection_row_id),
            Some(1_001)
        );
    }

    #[test]
    fn file_activity_periodic_refresh_detects_gap_and_backfills_without_skipping_rows() {
        let mut app = app_for_test();
        let base = SystemTime::UNIX_EPOCH;
        let context = egui::Context::default();
        let feed = |app: &mut TraceLensApp, append: bool, activities: Vec<_>| {
            let (sender, receiver) = mpsc::sync_channel(1);
            sender.send(Ok(activities)).unwrap();
            app.file_activity_reply = Some((app.file_activity_generation, append, receiver));
            app.poll_async(&context);
        };
        let page = |high: i64, low: i64| {
            (low..=high)
                .rev()
                .map(|id| stored_file_activity(id, base + Duration::from_secs(id as u64)))
                .collect::<Vec<_>>()
        };

        feed(&mut app, false, page(1_000, 901));
        feed(&mut app, true, page(900, 801));
        feed(&mut app, true, page(800, 701));
        assert_eq!(app.file_activity.len(), 300);
        assert_eq!(
            app.file_activity_cursor.map(|cursor| cursor.activity_id),
            Some(701)
        );
        assert!(app.file_activity_has_more);

        // Overlapping periodic page keeps the older retained rows.
        feed(&mut app, false, page(1_050, 951));
        assert_eq!(app.file_activity.len(), 350);
        assert_eq!(app.file_activity.first().unwrap().activity_id, 1_050);
        assert_eq!(app.file_activity.last().unwrap().activity_id, 701);
        assert_eq!(
            app.file_activity_cursor.map(|cursor| cursor.activity_id),
            Some(701)
        );
        assert!(app.file_activity_has_more);

        // More than one page arrives between ticks: the fetched page
        // (1400..1301) ends before the retained head (1050). The stale window
        // must be dropped and the cursor reset to the fetched tail so older
        // loading backfills 1300..1051 instead of silently skipping it.
        feed(&mut app, false, page(1_400, 1_301));
        assert_eq!(app.file_activity.len(), 100);
        assert_eq!(app.file_activity.first().unwrap().activity_id, 1_400);
        assert_eq!(app.file_activity.last().unwrap().activity_id, 1_301);
        assert_eq!(
            app.file_activity_cursor.map(|cursor| cursor.activity_id),
            Some(1_301)
        );
        assert!(app.file_activity_has_more);

        feed(&mut app, true, page(1_300, 1_201));
        assert_eq!(app.file_activity.len(), 200);
        assert_eq!(app.file_activity.first().unwrap().activity_id, 1_400);
        assert_eq!(app.file_activity.last().unwrap().activity_id, 1_201);
        assert_eq!(
            app.file_activity_cursor.map(|cursor| cursor.activity_id),
            Some(1_201)
        );
        assert!(app.file_activity_has_more);
    }

    #[test]
    fn periodic_refresh_cap_truncation_keeps_older_rows_reachable() {
        use super::{RefreshPageKey, apply_newest_first_refresh};

        let base = SystemTime::UNIX_EPOCH;
        let make = |id: i64| stored_file_activity(id, base + Duration::from_secs(id as u64));
        let mut retained = (651..=1_250).rev().map(make).collect::<Vec<_>>();
        assert_eq!(retained.len(), super::MAX_RETAINED_FILE_ACTIVITY);
        let fetched = (1_201..=1_300).rev().map(make).collect::<Vec<_>>();
        // The fetched page overlaps 1201..1250, so it is a normal merge, but
        // the 100 new rows push the oldest 50 retained rows out of the display
        // cache. Those rows still exist in SQLite and must remain reachable.
        let has_more = apply_newest_first_refresh(
            &mut retained,
            fetched,
            super::MAX_RETAINED_FILE_ACTIVITY,
            true,
            false,
            RefreshPageKey::file_activity,
        );
        assert_eq!(retained.len(), super::MAX_RETAINED_FILE_ACTIVITY);
        assert_eq!(retained.first().unwrap().activity_id, 1_300);
        assert_eq!(retained.last().unwrap().activity_id, 701);
        assert!(has_more);
    }

    #[test]
    fn network_anomaly_banner_separates_event_scan_and_anomaly_list_limits() {
        use super::{NETWORK_ANOMALY_LIMIT, network_anomaly_coverage_summary};

        let complete = network_anomaly_page(12, false, false, 100_000);
        let summary = network_anomaly_coverage_summary(&complete);
        assert_eq!(summary, "已分析 12 个已存储网络事件");

        let event_limited = network_anomaly_page(100_000, true, false, 100_000);
        let summary = network_anomaly_coverage_summary(&event_limited);
        assert!(summary.contains("已分析 100000 个已存储网络事件"));
        assert!(summary.contains("已达到扫描上限 100000"));
        assert!(summary.contains("未分析"));
        assert!(!summary.contains("异常列表"));
        assert!(!summary.contains("事件输入被截断"));

        let anomaly_limited = network_anomaly_page(42, false, true, 100_000);
        let summary = network_anomaly_coverage_summary(&anomaly_limited);
        assert!(summary.contains("已分析 42 个已存储网络事件"));
        assert!(summary.contains(&format!(
            "异常列表限于前 {NETWORK_ANOMALY_LIMIT} 条结果；在已分析事件中检测到更多异常"
        )));
        assert!(!summary.contains("扫描上限"));
        assert!(!summary.contains("未分析"));
        assert!(!summary.contains("事件输入被截断"));

        let both = network_anomaly_page(100_000, true, true, 100_000);
        let summary = network_anomaly_coverage_summary(&both);
        assert!(summary.contains("已达到扫描上限 100000"));
        assert!(summary.contains(&format!(
            "异常列表限于前 {NETWORK_ANOMALY_LIMIT} 条结果；在已分析事件中检测到更多异常"
        )));
    }

    #[test]
    fn evidence_navigation_clears_analysis_and_metric_state() {
        let mut app = app_for_test();
        app.selected_session_id = Some(1);
        app.selected_source_event_id = Some(7);
        app.source_event_detail = Some((
            1,
            StoredEvent {
                event_id: 7,
                session_id: 1,
                event: fixture_process_event(SystemTime::UNIX_EPOCH, 42, ProcessAction::Started),
            },
        ));
        app.switch_analysis_session(2);
        assert_eq!(app.selected_session_id, Some(2));
        assert_eq!(app.selected_source_event_id, None);
        assert!(app.source_event_detail.is_none());
        assert!(app.analysis_summary.is_none());

        app.page = Page::Dashboard;
        app.selected_monitor_run_id = Some(1);
        app.metric_query_loaded = true;
        app.metric_samples = vec![StoredMetricSample {
            metric_id: 1,
            run_id: 1,
            sample: MetricSample::available(
                SystemTime::UNIX_EPOCH,
                MetricType::SystemCpuUtilizationPercent,
                10.0,
                "test source",
                Some("system".to_owned()),
                None,
            ),
        }];
        app.performance_analysis_cancelled = app.performance_request_key();
        app.navigate_assistant_evidence(crate::assistant::AssistantNavigation::Evidence {
            reference: tracelens_assistant::EvidenceReference::MetricSample {
                monitor_run_id: 9,
                metric_id: 3,
            },
            record: None,
        });
        assert_eq!(app.page, Page::SystemMonitor);
        assert_eq!(app.selected_monitor_run_id, Some(9));
        assert_eq!(app.metric_time_window, TimeWindow::All);
        assert!(app.metric_samples.is_empty());
        assert!(!app.metric_query_loaded);
        assert!(app.metric_samples_reply.is_none());
        assert!(app.performance_analysis_cancelled.is_none());
    }
}
