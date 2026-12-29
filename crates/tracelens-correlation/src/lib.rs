//! Deterministic, event-backed process lifecycle correlation.
//!
//! This crate deliberately does not invent file or network relationships. The
//! current normalized event model contains process start and exit events only.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::SystemTime;

use serde::{Deserialize, Serialize};
use tracelens_model::{ProcessAction, TraceEvent, TraceEventKind};

/// Version of the deterministic process correlation algorithm.
pub const ALGORITHM_VERSION: &str = "process-lifecycle-v2";
/// Stable rule identifier for short-window process-start bursts.
pub const PROCESS_START_BURST_RULE_ID: &str = "process.start_burst";
/// Version of the short-window process-start burst rule.
pub const PROCESS_START_BURST_RULE_VERSION: &str = "2";
/// Version of the deterministic process-start burst algorithm.
pub const PROCESS_START_BURST_ALGORITHM_VERSION: &str = "process-start-burst-v2";

/// A process event with its durable SQLite identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessEventRecord {
    pub event_id: i64,
    pub session_id: i64,
    pub timestamp: SystemTime,
    pub action: ProcessAction,
    pub process_id: u32,
    pub parent_process_id: Option<u32>,
    pub image_name: Option<String>,
    pub command_line: Option<String>,
}

impl ProcessEventRecord {
    /// Converts a stored normalized event into the correlation input shape.
    pub fn from_trace_event(event_id: i64, session_id: i64, event: &TraceEvent) -> Option<Self> {
        let TraceEventKind::Process(process) = &event.kind;
        Some(Self {
            event_id,
            session_id,
            timestamp: event.timestamp,
            action: process.action,
            process_id: process.process_id,
            parent_process_id: process.parent_process_id,
            image_name: process.image_name.clone(),
            command_line: process.command_line.clone(),
        })
    }
}

/// Stable process identity anchored to a real start event.
///
/// The PID alone is not an identity because Windows may reuse it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProcessInstanceId {
    pub session_id: i64,
    pub start_event_id: i64,
}

impl std::fmt::Display for ProcessInstanceId {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "process:{}:{}",
            self.session_id, self.start_event_id
        )
    }
}

/// The result of attempting to associate the reported parent PID with an
/// observed process instance at child creation time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ParentResolution {
    NotReported,
    Resolved(ProcessInstanceId),
    ParentNotObserved {
        parent_process_id: u32,
    },
    Ambiguous {
        parent_process_id: u32,
        candidate_process_instance_ids: Vec<ProcessInstanceId>,
    },
    SelfReference {
        process_id: u32,
    },
}

/// Lifecycle for one observed process instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessInstance {
    pub id: ProcessInstanceId,
    pub process_id: u32,
    pub parent_process_id: Option<u32>,
    pub start_event_id: i64,
    pub start_timestamp: SystemTime,
    pub end_event_id: Option<i64>,
    pub end_timestamp: Option<SystemTime>,
    pub image_name: Option<String>,
    pub command_line: Option<String>,
    pub parent_instance_id: Option<ProcessInstanceId>,
    pub parent_resolution: ParentResolution,
    pub child_instance_ids: Vec<ProcessInstanceId>,
    pub source_event_ids: Vec<i64>,
    /// `None` means the event source did not provide enough information to
    /// classify the exit. The current normalized ETW model has no exit status.
    pub abnormal_exit: Option<bool>,
    /// True when a later start with the same PID arrived before an exit could
    /// be matched. This does not prove PID reuse because the trace may be
    /// incomplete or may contain duplicate start records.
    pub superseded_without_observed_exit: bool,
}

/// Confidence assigned to an event relation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfidenceLevel {
    /// The source event explicitly carries the identity used by the relation.
    Direct,
    /// Distinct, consistent event evidence supports the relation.
    Strong,
    /// Events are close in time, without explicit identity evidence.
    Temporal,
    /// Rule-based context suggests a relation that the source did not confirm.
    Inferred,
}

impl std::fmt::Display for ConfidenceLevel {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Direct => "direct",
            Self::Strong => "strong",
            Self::Temporal => "temporal",
            Self::Inferred => "inferred",
        })
    }
}

/// Supported process relation kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelationType {
    ProcessLifecycle,
    ParentChild,
}

impl std::fmt::Display for RelationType {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::ProcessLifecycle => "process_lifecycle",
            Self::ParentChild => "parent_child",
        })
    }
}

/// Event-backed relation. `source_event_ids` always reference existing raw
/// events and are never replaced by derived data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Relation {
    pub relation_id: String,
    pub session_id: i64,
    pub source_event_ids: Vec<i64>,
    pub source_entity_ids: Vec<String>,
    pub relation_type: RelationType,
    pub confidence_level: ConfidenceLevel,
    pub evidence_description: String,
    pub start_timestamp: SystemTime,
    pub end_timestamp: SystemTime,
    pub algorithm_version: String,
}

/// Process instances and event-backed relations derived from a bounded input
/// window.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ProcessAnalysis {
    pub process_instances: Vec<ProcessInstance>,
    pub relations: Vec<Relation>,
    /// Exit events that had no currently active instance with the same PID in
    /// the same session. Their raw records remain available by event ID.
    pub unmatched_exit_event_ids: Vec<i64>,
    /// Detailed unresolved exit evidence. A PID match is not assigned when
    /// there is no unique active process instance.
    pub unmatched_exits: Vec<UnmatchedProcessExit>,
}

/// Why an exit event could not be assigned to one process instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum UnmatchedExitReason {
    NoUniqueActiveInstance {
        candidate_process_instance_ids: Vec<ProcessInstanceId>,
    },
}

/// Unresolved exit evidence retained without choosing a process instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnmatchedProcessExit {
    pub event_id: i64,
    pub session_id: i64,
    pub process_id: u32,
    pub reason: UnmatchedExitReason,
}

/// Shared cooperative cancellation flag for streaming or historical analysis.
#[derive(Debug, Clone, Default)]
pub struct CancellationToken(Arc<AtomicBool>);

impl CancellationToken {
    pub fn new() -> Self {
        Self::default()
    }

    /// Wraps a flag that may also be controlled by a storage or UI worker.
    pub fn from_shared(flag: Arc<AtomicBool>) -> Self {
        Self(flag)
    }

    pub fn cancel(&self) {
        self.0.store(true, Ordering::Release);
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

/// Failures that make a streamed analysis invalid or cancelled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CorrelationError {
    Cancelled,
    OutOfOrder {
        session_id: i64,
        previous_timestamp: SystemTime,
        previous_event_id: i64,
        timestamp: SystemTime,
        event_id: i64,
    },
}

impl std::fmt::Display for CorrelationError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Cancelled => formatter.write_str("process correlation was cancelled"),
            Self::OutOfOrder {
                session_id,
                previous_timestamp,
                previous_event_id,
                timestamp,
                event_id,
            } => write!(
                formatter,
                "session {session_id} event {event_id} at {timestamp:?} followed event {previous_event_id} at {previous_timestamp:?} out of order"
            ),
        }
    }
}

impl std::error::Error for CorrelationError {}

/// Completeness information supplied by the caller that owns collection
/// statistics. Process event rows alone do not prove that ETW lost no events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum EvidenceCompleteness {
    Complete,
    Incomplete { lost_event_count: Option<u64> },
    Unknown { reason: String },
}

impl Default for EvidenceCompleteness {
    fn default() -> Self {
        Self::Unknown {
            reason: "normalized process events do not carry collection-loss status".to_owned(),
        }
    }
}

impl std::fmt::Display for EvidenceCompleteness {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Complete => formatter.write_str("input marked complete by collection status"),
            Self::Incomplete {
                lost_event_count: Some(count),
            } => write!(
                formatter,
                "input marked incomplete with {count} lost events"
            ),
            Self::Incomplete {
                lost_event_count: None,
            } => formatter.write_str("input marked incomplete, loss count unavailable"),
            Self::Unknown { reason } => write!(formatter, "input completeness unknown: {reason}"),
        }
    }
}

/// Configuration for deterministic rolling process-start windows.
///
/// The default detects at least 20 observed starts in any rolling 5-second
/// window. Overlapping qualifying windows are merged into one episode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessStartBurstConfig {
    pub window: std::time::Duration,
    pub minimum_starts: usize,
    pub completeness: EvidenceCompleteness,
}

impl Default for ProcessStartBurstConfig {
    fn default() -> Self {
        Self {
            window: std::time::Duration::from_secs(5),
            minimum_starts: 20,
            completeness: EvidenceCompleteness::default(),
        }
    }
}

/// One explainable process-start burst detected by a configured rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessStartBurst {
    pub cluster_id: String,
    pub rule_id: String,
    pub rule_version: String,
    pub algorithm_version: String,
    pub session_id: i64,
    pub start_timestamp: SystemTime,
    pub end_timestamp: SystemTime,
    pub window_millis: u64,
    pub threshold: usize,
    /// Number of distinct start records in the merged episode.
    pub observed_count: usize,
    /// Largest number of starts in any single rolling window in the episode.
    pub peak_window_count: usize,
    /// Number of incoming starts that completed a qualifying rolling window.
    pub qualifying_window_count: usize,
    pub process_instance_ids: Vec<ProcessInstanceId>,
    pub process_ids: Vec<u32>,
    pub source_event_ids: Vec<i64>,
    pub confidence_level: ConfidenceLevel,
    pub completeness: EvidenceCompleteness,
    pub evidence_description: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct StartEvidence {
    event_id: i64,
    process_id: u32,
    timestamp: SystemTime,
    /// Monotonic per-session arrival order used to extend an episode without
    /// rescanning the entire rolling window.
    sequence: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingBurstEpisode {
    events: Vec<StartEvidence>,
    event_ids: HashSet<i64>,
    last_added_sequence: Option<u64>,
    /// End of the most recent qualifying rolling window in this episode.
    last_qualifying_end: SystemTime,
    peak_window_count: usize,
    qualifying_window_count: usize,
}

impl PendingBurstEpisode {
    fn new(window_end: SystemTime) -> Self {
        Self {
            events: Vec::new(),
            event_ids: HashSet::new(),
            last_added_sequence: None,
            last_qualifying_end: window_end,
            peak_window_count: 0,
            qualifying_window_count: 0,
        }
    }

    fn add_window(&mut self, events: &VecDeque<StartEvidence>, window_end: SystemTime) {
        self.peak_window_count = self.peak_window_count.max(events.len());
        self.qualifying_window_count += 1;
        self.last_qualifying_end = window_end;
        // The rolling window only moves forward, so starts that are new to
        // this episode form a suffix of `events`. Extending incrementally
        // keeps total work linear in the number of starts instead of
        // rescanning every qualifying window.
        let new_events = events
            .iter()
            .rev()
            .take_while(|event| {
                self.last_added_sequence
                    .is_none_or(|sequence| event.sequence > sequence)
            })
            .cloned()
            .collect::<Vec<_>>();
        for event in new_events.into_iter().rev() {
            if self.event_ids.insert(event.event_id) {
                self.events.push(event);
            }
        }
        if let Some(newest) = events.back() {
            self.last_added_sequence = Some(newest.sequence);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct BurstSessionState {
    recent_starts: VecDeque<StartEvidence>,
    active_episode: Option<PendingBurstEpisode>,
    next_sequence: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ActiveProcessState {
    Unique(usize),
    Ambiguous(Vec<usize>),
}

/// Invalid detector configuration or a cancelled/out-of-order input stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BurstDetectorError {
    ZeroWindow,
    ZeroThreshold,
    Correlation(CorrelationError),
}

impl std::fmt::Display for BurstDetectorError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ZeroWindow => formatter.write_str("process-start burst window must be nonzero"),
            Self::ZeroThreshold => {
                formatter.write_str("process-start burst threshold must be nonzero")
            }
            Self::Correlation(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for BurstDetectorError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Correlation(error) => Some(error),
            _ => None,
        }
    }
}

/// Incremental detector for real process-start records.
///
/// A rolling window is evaluated for every process start. Overlapping
/// qualifying windows are merged into one episode. The input must be ordered
/// by `(timestamp, event_id)` within each session. All emitted source IDs refer
/// to original persisted events.
#[derive(Debug)]
pub struct ProcessStartBurstDetector {
    config: ProcessStartBurstConfig,
    cancellation: CancellationToken,
    last_positions: HashMap<i64, EventPosition>,
    sessions: HashMap<i64, BurstSessionState>,
    bursts: Vec<ProcessStartBurst>,
}

impl ProcessStartBurstDetector {
    pub fn new(config: ProcessStartBurstConfig) -> Result<Self, BurstDetectorError> {
        Self::with_cancellation(config, CancellationToken::new())
    }

    pub fn with_cancellation(
        config: ProcessStartBurstConfig,
        cancellation: CancellationToken,
    ) -> Result<Self, BurstDetectorError> {
        if config.window.is_zero() {
            return Err(BurstDetectorError::ZeroWindow);
        }
        if config.minimum_starts == 0 {
            return Err(BurstDetectorError::ZeroThreshold);
        }
        Ok(Self {
            config,
            cancellation,
            last_positions: HashMap::new(),
            sessions: HashMap::new(),
            bursts: Vec::new(),
        })
    }

    /// Adds an event. A qualifying rolling window is evaluated at each process
    /// start. Records must be chronologically ordered per session.
    pub fn push(&mut self, record: ProcessEventRecord) -> Result<(), BurstDetectorError> {
        if self.cancellation.is_cancelled() {
            return Err(BurstDetectorError::Correlation(CorrelationError::Cancelled));
        }
        if let Some(previous) = self.last_positions.get(&record.session_id)
            && (record.timestamp, record.event_id) < (previous.timestamp, previous.event_id)
        {
            return Err(BurstDetectorError::Correlation(
                CorrelationError::OutOfOrder {
                    session_id: record.session_id,
                    previous_timestamp: previous.timestamp,
                    previous_event_id: previous.event_id,
                    timestamp: record.timestamp,
                    event_id: record.event_id,
                },
            ));
        }
        self.last_positions.insert(
            record.session_id,
            EventPosition {
                timestamp: record.timestamp,
                event_id: record.event_id,
            },
        );

        if record.action != ProcessAction::Started {
            return Ok(());
        }

        let completed_episode = {
            let state = self.sessions.entry(record.session_id).or_default();
            let sequence = state.next_sequence;
            state.next_sequence = state.next_sequence.wrapping_add(1);
            state.recent_starts.push_back(StartEvidence {
                event_id: record.event_id,
                process_id: record.process_id,
                timestamp: record.timestamp,
                sequence,
            });
            while state.recent_starts.front().is_some_and(|start| {
                record
                    .timestamp
                    .duration_since(start.timestamp)
                    .unwrap_or_default()
                    > self.config.window
            }) {
                state.recent_starts.pop_front();
            }

            let mut completed_episode = None;
            // A later qualifying window can only overlap the active episode
            // while it ends no more than one window after the episode's last
            // qualifying window. Defer finalization until that is impossible,
            // so overlapping/contiguous qualifying windows merge into one
            // episode and no start event is emitted in two episodes.
            if let Some(active) = state.active_episode.as_ref()
                && record
                    .timestamp
                    .duration_since(active.last_qualifying_end)
                    .unwrap_or_default()
                    > self.config.window
            {
                completed_episode = state.active_episode.take();
            }

            if state.recent_starts.len() >= self.config.minimum_starts {
                let BurstSessionState {
                    recent_starts,
                    active_episode,
                    ..
                } = state;
                let episode = active_episode
                    .get_or_insert_with(|| PendingBurstEpisode::new(record.timestamp));
                episode.add_window(recent_starts, record.timestamp);
            }
            completed_episode
        };
        if let Some(episode) = completed_episode {
            self.finish_episode(record.session_id, episode);
        }
        Ok(())
    }

    /// Finalizes active windows and returns bursts in deterministic order.
    pub fn finish(mut self) -> Result<Vec<ProcessStartBurst>, BurstDetectorError> {
        if self.cancellation.is_cancelled() {
            return Err(BurstDetectorError::Correlation(CorrelationError::Cancelled));
        }
        let mut active = self.sessions.drain().collect::<Vec<_>>();
        active.sort_by_key(|(session_id, state)| {
            (
                *session_id,
                state
                    .active_episode
                    .as_ref()
                    .and_then(|episode| episode.events.first())
                    .map(|event| event.timestamp),
            )
        });
        for (session_id, state) in active {
            if self.cancellation.is_cancelled() {
                return Err(BurstDetectorError::Correlation(CorrelationError::Cancelled));
            }
            if let Some(episode) = state.active_episode {
                self.finish_episode(session_id, episode);
            }
        }
        self.bursts.sort_by(|left, right| {
            (left.session_id, left.start_timestamp, &left.cluster_id).cmp(&(
                right.session_id,
                right.start_timestamp,
                &right.cluster_id,
            ))
        });
        Ok(self.bursts)
    }

    fn finish_episode(&mut self, session_id: i64, episode: PendingBurstEpisode) {
        let first = episode
            .events
            .first()
            .expect("qualifying episode is nonempty");
        let last = episode
            .events
            .last()
            .expect("qualifying episode is nonempty");
        let process_instance_ids = episode
            .events
            .iter()
            .map(|event| ProcessInstanceId {
                session_id,
                start_event_id: event.event_id,
            })
            .collect::<Vec<_>>();
        let mut process_ids = episode
            .events
            .iter()
            .map(|event| event.process_id)
            .collect::<Vec<_>>();
        process_ids.sort_unstable();
        process_ids.dedup();
        let source_event_ids = episode
            .events
            .iter()
            .map(|event| event.event_id)
            .collect::<Vec<_>>();
        let completeness = self.config.completeness.clone();
        let evidence_description = format!(
            "Observed {} distinct process-start events from {:?} through {:?} across {} qualifying rolling windows of {} ms merged into this episode. Every qualifying window met the threshold of {} starts, with a peak of {} starts in one window. The rule flags unusual activity and does not establish cause or intent. Collection evidence status: {}.",
            episode.events.len(),
            first.timestamp,
            last.timestamp,
            episode.qualifying_window_count,
            self.config.window.as_millis(),
            self.config.minimum_starts,
            episode.peak_window_count,
            completeness,
        );
        self.bursts.push(ProcessStartBurst {
            cluster_id: format!(
                "process-start-burst:{session_id}:{}:{}:{}:{}",
                u64::try_from(self.config.window.as_millis()).unwrap_or(u64::MAX),
                self.config.minimum_starts,
                first.event_id,
                last.event_id,
            ),
            rule_id: PROCESS_START_BURST_RULE_ID.to_owned(),
            rule_version: PROCESS_START_BURST_RULE_VERSION.to_owned(),
            algorithm_version: PROCESS_START_BURST_ALGORITHM_VERSION.to_owned(),
            session_id,
            start_timestamp: first.timestamp,
            end_timestamp: last.timestamp,
            window_millis: u64::try_from(self.config.window.as_millis()).unwrap_or(u64::MAX),
            threshold: self.config.minimum_starts,
            observed_count: episode.events.len(),
            peak_window_count: episode.peak_window_count,
            qualifying_window_count: episode.qualifying_window_count,
            process_instance_ids,
            process_ids,
            source_event_ids,
            confidence_level: ConfidenceLevel::Inferred,
            completeness,
            evidence_description,
        });
    }
}

/// Batch convenience wrapper around the streaming burst detector.
pub fn detect_process_start_bursts(
    events: &[ProcessEventRecord],
    config: ProcessStartBurstConfig,
) -> Result<Vec<ProcessStartBurst>, BurstDetectorError> {
    let mut ordered = events.to_vec();
    ordered.sort_by_key(|event| (event.session_id, event.timestamp, event.event_id));
    let mut detector = ProcessStartBurstDetector::new(config)?;
    for event in ordered {
        detector.push(event)?;
    }
    detector.finish()
}

#[derive(Debug, Clone, Copy)]
struct EventPosition {
    timestamp: SystemTime,
    event_id: i64,
}

/// Incremental process lifecycle analyzer for chronologically paged input.
///
/// Events must arrive in ascending `(timestamp, event_id)` order within each
/// session. Different sessions may be interleaved. Keeping only the process
/// instance graph and per-session ordering state allows storage to feed pages
/// without first loading every raw event into memory.
#[derive(Debug, Default)]
pub struct ProcessAnalyzer {
    cancellation: CancellationToken,
    last_positions: HashMap<i64, EventPosition>,
    active_by_pid: HashMap<(i64, u32), ActiveProcessState>,
    instances: Vec<ProcessInstance>,
    parent_edges: Vec<(ProcessInstanceId, ProcessInstanceId, i64, SystemTime)>,
    unmatched_exit_event_ids: Vec<i64>,
    unmatched_exits: Vec<UnmatchedProcessExit>,
}

impl ProcessAnalyzer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_cancellation(cancellation: CancellationToken) -> Self {
        Self {
            cancellation,
            ..Self::default()
        }
    }

    /// Adds one event from an oldest-first page.
    pub fn push(&mut self, record: ProcessEventRecord) -> Result<(), CorrelationError> {
        if self.cancellation.is_cancelled() {
            return Err(CorrelationError::Cancelled);
        }

        if let Some(previous) = self.last_positions.get(&record.session_id)
            && (record.timestamp, record.event_id) < (previous.timestamp, previous.event_id)
        {
            return Err(CorrelationError::OutOfOrder {
                session_id: record.session_id,
                previous_timestamp: previous.timestamp,
                previous_event_id: previous.event_id,
                timestamp: record.timestamp,
                event_id: record.event_id,
            });
        }
        self.last_positions.insert(
            record.session_id,
            EventPosition {
                timestamp: record.timestamp,
                event_id: record.event_id,
            },
        );

        match record.action {
            ProcessAction::Started => self.process_start(record),
            ProcessAction::Exited => self.process_exit(record),
        }
        Ok(())
    }

    /// Completes analysis and builds stable relation IDs from source events.
    pub fn finish(self) -> Result<ProcessAnalysis, CorrelationError> {
        if self.cancellation.is_cancelled() {
            return Err(CorrelationError::Cancelled);
        }

        let mut relations = Vec::with_capacity(self.instances.len() + self.parent_edges.len());
        for instance in &self.instances {
            if self.cancellation.is_cancelled() {
                return Err(CorrelationError::Cancelled);
            }
            let mut source_event_ids = instance.source_event_ids.clone();
            source_event_ids.sort_unstable();
            relations.push(Relation {
                relation_id: format!(
                    "process-lifecycle:{}:{}",
                    instance.id.session_id, instance.id.start_event_id
                ),
                session_id: instance.id.session_id,
                source_event_ids,
                source_entity_ids: vec![instance.id.to_string()],
                relation_type: RelationType::ProcessLifecycle,
                confidence_level: if instance.end_event_id.is_some() {
                    ConfidenceLevel::Strong
                } else {
                    ConfidenceLevel::Direct
                },
                evidence_description: if let Some(end_event_id) = instance.end_event_id {
                    format!(
                        "Start event {} established this process instance. Exit event {end_event_id} matched the sole active instance with PID {} in the same session.",
                        instance.start_event_id, instance.process_id
                    )
                } else if instance.superseded_without_observed_exit {
                    format!(
                        "Start event {} established this process instance. A later start event with PID {} arrived before a matching exit was observed. The trace does not establish whether this reflects PID reuse, a missing exit, or a duplicate start event.",
                        instance.start_event_id, instance.process_id
                    )
                } else {
                    format!(
                        "Start event {} directly established this process instance. No exit event was observed in the analyzed input.",
                        instance.start_event_id
                    )
                },
                start_timestamp: instance.start_timestamp,
                end_timestamp: instance.end_timestamp.unwrap_or(instance.start_timestamp),
                algorithm_version: ALGORITHM_VERSION.to_owned(),
            });
        }

        for (parent_id, child_id, child_event_id, timestamp) in self.parent_edges {
            if self.cancellation.is_cancelled() {
                return Err(CorrelationError::Cancelled);
            }
            relations.push(Relation {
                relation_id: format!(
                    "parent-child:{}:{}:{}",
                    child_id.session_id, parent_id.start_event_id, child_id.start_event_id
                ),
                session_id: child_id.session_id,
                source_event_ids: vec![parent_id.start_event_id, child_event_id],
                source_entity_ids: vec![parent_id.to_string(), child_id.to_string()],
                relation_type: RelationType::ParentChild,
                confidence_level: ConfidenceLevel::Strong,
                evidence_description: format!(
                    "Process start event {child_event_id} reported the parent PID, which resolved to the uniquely active parent instance anchored by event {} in the same session. This records an observed parent association, not causation.",
                    parent_id.start_event_id
                ),
                start_timestamp: timestamp,
                end_timestamp: timestamp,
                algorithm_version: ALGORITHM_VERSION.to_owned(),
            });
        }

        relations.sort_by(|left, right| left.relation_id.cmp(&right.relation_id));
        Ok(ProcessAnalysis {
            process_instances: self.instances,
            relations,
            unmatched_exit_event_ids: self.unmatched_exit_event_ids,
            unmatched_exits: self.unmatched_exits,
        })
    }

    fn process_start(&mut self, record: ProcessEventRecord) {
        let id = ProcessInstanceId {
            session_id: record.session_id,
            start_event_id: record.event_id,
        };

        let (parent_resolution, parent_instance_index) = match record.parent_process_id {
            None => (ParentResolution::NotReported, None),
            Some(parent_pid) if parent_pid == record.process_id => (
                ParentResolution::SelfReference {
                    process_id: record.process_id,
                },
                None,
            ),
            Some(parent_pid) => match self.active_by_pid.get(&(record.session_id, parent_pid)) {
                Some(ActiveProcessState::Unique(index)) => (
                    ParentResolution::Resolved(self.instances[*index].id),
                    Some(*index),
                ),
                Some(ActiveProcessState::Ambiguous(indices)) => (
                    ParentResolution::Ambiguous {
                        parent_process_id: parent_pid,
                        candidate_process_instance_ids: indices
                            .iter()
                            .map(|index| self.instances[*index].id)
                            .collect(),
                    },
                    None,
                ),
                None => (
                    ParentResolution::ParentNotObserved {
                        parent_process_id: parent_pid,
                    },
                    None,
                ),
            },
        };
        let parent_instance_id = match parent_resolution {
            ParentResolution::Resolved(parent_id) => Some(parent_id),
            _ => None,
        };

        let new_index = self.instances.len();
        let pid_key = (record.session_id, record.process_id);
        match self.active_by_pid.remove(&pid_key) {
            None => {
                self.active_by_pid
                    .insert(pid_key, ActiveProcessState::Unique(new_index));
            }
            Some(ActiveProcessState::Unique(previous_index)) => {
                self.instances[previous_index].superseded_without_observed_exit = true;
                self.active_by_pid.insert(
                    pid_key,
                    ActiveProcessState::Ambiguous(vec![previous_index, new_index]),
                );
            }
            Some(ActiveProcessState::Ambiguous(mut indices)) => {
                for previous_index in indices.iter().copied() {
                    self.instances[previous_index].superseded_without_observed_exit = true;
                }
                indices.push(new_index);
                self.active_by_pid
                    .insert(pid_key, ActiveProcessState::Ambiguous(indices));
            }
        }

        let instance = ProcessInstance {
            id,
            process_id: record.process_id,
            parent_process_id: record.parent_process_id,
            start_event_id: record.event_id,
            start_timestamp: record.timestamp,
            end_event_id: None,
            end_timestamp: None,
            image_name: record.image_name,
            command_line: record.command_line,
            parent_instance_id,
            parent_resolution,
            child_instance_ids: Vec::new(),
            source_event_ids: vec![record.event_id],
            abnormal_exit: None,
            superseded_without_observed_exit: false,
        };
        if let Some(parent_id) = parent_instance_id
            && let Some(parent_index) = parent_instance_index
        {
            self.instances[parent_index].child_instance_ids.push(id);
            self.parent_edges
                .push((parent_id, id, record.event_id, record.timestamp));
        }
        self.instances.push(instance);
    }

    fn process_exit(&mut self, record: ProcessEventRecord) {
        let pid_key = (record.session_id, record.process_id);
        let Some(active) = self.active_by_pid.get(&pid_key).cloned() else {
            self.record_unmatched_exit(record, Vec::new());
            return;
        };
        let index = match active {
            ActiveProcessState::Unique(index) => index,
            ActiveProcessState::Ambiguous(indices) => {
                let candidate_ids = indices
                    .iter()
                    .map(|candidate| self.instances[*candidate].id)
                    .collect();
                self.record_unmatched_exit(record, candidate_ids);
                return;
            }
        };
        self.active_by_pid.remove(&pid_key);
        let instance = &mut self.instances[index];
        instance.end_event_id = Some(record.event_id);
        instance.end_timestamp = Some(record.timestamp);
        instance.source_event_ids.push(record.event_id);
    }

    fn record_unmatched_exit(
        &mut self,
        record: ProcessEventRecord,
        candidate_process_instance_ids: Vec<ProcessInstanceId>,
    ) {
        self.unmatched_exit_event_ids.push(record.event_id);
        self.unmatched_exits.push(UnmatchedProcessExit {
            event_id: record.event_id,
            session_id: record.session_id,
            process_id: record.process_id,
            reason: UnmatchedExitReason::NoUniqueActiveInstance {
                candidate_process_instance_ids,
            },
        });
    }
}

/// Analyzes a finite set of process events in deterministic chronological order.
pub fn analyze_process_events(events: &[ProcessEventRecord]) -> ProcessAnalysis {
    let mut ordered = events.to_vec();
    ordered.sort_by_key(|event| (event.session_id, event.timestamp, event.event_id));
    analyze_ordered(ordered, CancellationToken::new())
        .expect("an uncancelled, sorted process analysis cannot fail")
}

/// Cancellable counterpart for historical reanalysis.
pub fn analyze_process_events_cancellable(
    events: &[ProcessEventRecord],
    cancellation: CancellationToken,
) -> Result<ProcessAnalysis, CorrelationError> {
    if cancellation.is_cancelled() {
        return Err(CorrelationError::Cancelled);
    }
    let mut ordered = events.to_vec();
    ordered.sort_by_key(|event| (event.session_id, event.timestamp, event.event_id));
    if cancellation.is_cancelled() {
        return Err(CorrelationError::Cancelled);
    }
    analyze_ordered(ordered, cancellation)
}

fn analyze_ordered(
    ordered: Vec<ProcessEventRecord>,
    cancellation: CancellationToken,
) -> Result<ProcessAnalysis, CorrelationError> {
    let mut analyzer = ProcessAnalyzer::with_cancellation(cancellation);
    for event in ordered {
        analyzer.push(event)?;
    }
    analyzer.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::UNIX_EPOCH;

    fn event(
        event_id: i64,
        seconds: u64,
        action: ProcessAction,
        process_id: u32,
        parent_process_id: Option<u32>,
    ) -> ProcessEventRecord {
        ProcessEventRecord {
            event_id,
            session_id: 7,
            timestamp: UNIX_EPOCH + std::time::Duration::from_secs(seconds),
            action,
            process_id,
            parent_process_id,
            image_name: Some(format!("process-{process_id}.exe")),
            command_line: None,
        }
    }

    fn event_millis(
        event_id: i64,
        millis: u64,
        action: ProcessAction,
        process_id: u32,
    ) -> ProcessEventRecord {
        let mut record = event(event_id, 0, action, process_id, None);
        record.timestamp = UNIX_EPOCH + std::time::Duration::from_millis(millis);
        record
    }

    #[test]
    fn repeated_pid_start_creates_distinct_instances_without_proving_pid_reuse() {
        let analysis = analyze_process_events(&[
            event(10, 1, ProcessAction::Started, 42, Some(1)),
            event(11, 5, ProcessAction::Started, 42, Some(1)),
        ]);

        assert_eq!(analysis.process_instances.len(), 2);
        let first = &analysis.process_instances[0];
        let second = &analysis.process_instances[1];
        assert_ne!(first.id, second.id);
        assert_eq!(first.end_timestamp, None);
        assert!(first.superseded_without_observed_exit);
        assert!(!second.superseded_without_observed_exit);
        assert_eq!(first.source_event_ids, vec![10]);
    }

    #[test]
    fn exit_is_bound_to_the_current_instance_for_that_pid() {
        let analysis = analyze_process_events(&[
            event(10, 1, ProcessAction::Started, 42, None),
            event(11, 3, ProcessAction::Exited, 42, None),
            event(12, 4, ProcessAction::Started, 42, None),
        ]);

        assert_eq!(analysis.process_instances[0].end_event_id, Some(11));
        assert_eq!(analysis.process_instances[0].source_event_ids, vec![10, 11]);
        assert_eq!(analysis.process_instances[1].end_event_id, None);
    }

    #[test]
    fn parent_child_relation_uses_unique_active_parent_instance() {
        let analysis = analyze_process_events(&[
            event(10, 1, ProcessAction::Started, 100, None),
            event(11, 2, ProcessAction::Started, 101, Some(100)),
        ]);

        let parent = &analysis.process_instances[0];
        let child = &analysis.process_instances[1];
        assert_eq!(child.parent_instance_id, Some(parent.id));
        assert_eq!(parent.child_instance_ids, vec![child.id]);
        let relation = analysis
            .relations
            .iter()
            .find(|relation| relation.relation_type == RelationType::ParentChild)
            .unwrap();
        assert_eq!(relation.source_event_ids, vec![10, 11]);
        assert_eq!(relation.confidence_level, ConfidenceLevel::Strong);
        assert!(relation.evidence_description.contains("not causation"));
    }

    #[test]
    fn parent_missing_from_trace_remains_unknown() {
        let analysis =
            analyze_process_events(&[event(11, 2, ProcessAction::Started, 101, Some(100))]);
        assert_eq!(
            analysis.process_instances[0].parent_resolution,
            ParentResolution::ParentNotObserved {
                parent_process_id: 100
            }
        );
        assert!(
            analysis
                .relations
                .iter()
                .all(|relation| relation.relation_type != RelationType::ParentChild)
        );
    }

    #[test]
    fn parent_resolution_is_session_scoped() {
        let mut other_session = event(10, 1, ProcessAction::Started, 100, None);
        other_session.session_id = 8;
        let analysis = analyze_process_events(&[
            other_session,
            event(11, 2, ProcessAction::Started, 101, Some(100)),
        ]);
        let child = analysis
            .process_instances
            .iter()
            .find(|instance| instance.process_id == 101)
            .unwrap();
        assert!(matches!(
            child.parent_resolution,
            ParentResolution::ParentNotObserved {
                parent_process_id: 100
            }
        ));
    }

    #[test]
    fn overlapping_starts_keep_later_exit_and_parent_association_ambiguous() {
        let analysis = analyze_process_events(&[
            event(10, 1, ProcessAction::Started, 42, None),
            event(11, 2, ProcessAction::Started, 42, None),
            event(12, 3, ProcessAction::Exited, 42, None),
            event(13, 4, ProcessAction::Started, 77, Some(42)),
        ]);

        assert_eq!(analysis.unmatched_exit_event_ids, vec![12]);
        assert_eq!(analysis.unmatched_exits.len(), 1);
        assert_eq!(
            analysis.unmatched_exits[0].reason,
            UnmatchedExitReason::NoUniqueActiveInstance {
                candidate_process_instance_ids: vec![
                    ProcessInstanceId {
                        session_id: 7,
                        start_event_id: 10
                    },
                    ProcessInstanceId {
                        session_id: 7,
                        start_event_id: 11
                    }
                ]
            }
        );
        assert_eq!(analysis.process_instances[0].end_event_id, None);
        assert_eq!(analysis.process_instances[1].end_event_id, None);
        assert!(matches!(
            &analysis.process_instances[2].parent_resolution,
            ParentResolution::Ambiguous {
                parent_process_id: 42,
                candidate_process_instance_ids
            } if candidate_process_instance_ids == &vec![
                ProcessInstanceId { session_id: 7, start_event_id: 10 },
                ProcessInstanceId { session_id: 7, start_event_id: 11 }
            ]
        ));
        assert_eq!(analysis.process_instances[2].parent_instance_id, None);
        assert!(
            analysis
                .relations
                .iter()
                .all(|relation| { relation.relation_type != RelationType::ParentChild })
        );
    }

    #[test]
    fn same_timestamp_events_use_event_id_as_a_stable_tiebreaker() {
        let analysis = analyze_process_events(&[
            event(20, 5, ProcessAction::Exited, 42, None),
            event(10, 5, ProcessAction::Started, 42, None),
        ]);
        assert_eq!(analysis.process_instances[0].end_event_id, Some(20));
        assert!(analysis.unmatched_exit_event_ids.is_empty());
    }

    #[test]
    fn exit_before_start_at_same_timestamp_remains_unmatched() {
        let analysis = analyze_process_events(&[
            event(10, 5, ProcessAction::Started, 42, None),
            event(9, 5, ProcessAction::Exited, 42, None),
        ]);
        assert_eq!(analysis.unmatched_exit_event_ids, vec![9]);
        assert_eq!(analysis.process_instances[0].end_event_id, None);
    }

    #[test]
    fn stream_checks_order_and_cancellation() {
        let mut analyzer = ProcessAnalyzer::new();
        analyzer
            .push(event(10, 2, ProcessAction::Started, 100, None))
            .unwrap();
        assert!(matches!(
            analyzer.push(event(11, 1, ProcessAction::Started, 101, None)),
            Err(CorrelationError::OutOfOrder { .. })
        ));

        let token = CancellationToken::new();
        token.cancel();
        let mut cancelled = ProcessAnalyzer::with_cancellation(token);
        assert_eq!(
            cancelled.push(event(10, 1, ProcessAction::Started, 100, None)),
            Err(CorrelationError::Cancelled)
        );

        let token = CancellationToken::new();
        let mut analyzer = ProcessAnalyzer::with_cancellation(token.clone());
        analyzer
            .push(event(11, 1, ProcessAction::Started, 101, None))
            .unwrap();
        token.cancel();
        assert_eq!(analyzer.finish(), Err(CorrelationError::Cancelled));
    }

    #[test]
    fn large_streamed_feed_does_not_require_a_raw_event_vector() {
        let mut analyzer = ProcessAnalyzer::new();
        for event_id in 1..=100_000 {
            analyzer
                .push(event(
                    event_id,
                    event_id as u64,
                    ProcessAction::Started,
                    event_id as u32,
                    None,
                ))
                .unwrap();
        }
        let analysis = analyzer.finish().unwrap();
        assert_eq!(analysis.process_instances.len(), 100_000);
        assert_eq!(analysis.relations.len(), 100_000);
        assert!(analysis.unmatched_exit_event_ids.is_empty());
    }

    #[test]
    fn long_parent_chain_uses_resolved_active_indices() {
        let mut analyzer = ProcessAnalyzer::new();
        for process_id in 1..=20_000 {
            analyzer
                .push(event(
                    process_id as i64,
                    process_id as u64,
                    ProcessAction::Started,
                    process_id,
                    (process_id > 1).then_some(process_id - 1),
                ))
                .unwrap();
        }
        let analysis = analyzer.finish().unwrap();
        let parent_child_count = analysis
            .relations
            .iter()
            .filter(|relation| relation.relation_type == RelationType::ParentChild)
            .count();
        assert_eq!(parent_child_count, 19_999);
        assert_eq!(
            analysis
                .process_instances
                .last()
                .unwrap()
                .parent_instance_id,
            Some(ProcessInstanceId {
                session_id: 7,
                start_event_id: 19_999
            })
        );
    }

    #[test]
    fn process_start_burst_obeys_threshold_edge_and_keeps_exact_evidence() {
        let config = ProcessStartBurstConfig {
            window: std::time::Duration::from_millis(1_000),
            minimum_starts: 3,
            completeness: EvidenceCompleteness::default(),
        };
        let below = vec![
            event_millis(1, 0, ProcessAction::Started, 10),
            event_millis(2, 100, ProcessAction::Started, 11),
        ];
        assert!(
            detect_process_start_bursts(&below, config.clone())
                .unwrap()
                .is_empty()
        );

        let at_threshold = vec![
            event_millis(1, 0, ProcessAction::Started, 10),
            event_millis(2, 100, ProcessAction::Started, 11),
            event_millis(3, 900, ProcessAction::Started, 12),
        ];
        let bursts = detect_process_start_bursts(&at_threshold, config).unwrap();
        assert_eq!(bursts.len(), 1);
        let burst = &bursts[0];
        assert_eq!(burst.threshold, 3);
        assert_eq!(burst.observed_count, 3);
        assert_eq!(burst.source_event_ids, vec![1, 2, 3]);
        assert_eq!(
            burst.process_instance_ids,
            vec![
                ProcessInstanceId {
                    session_id: 7,
                    start_event_id: 1
                },
                ProcessInstanceId {
                    session_id: 7,
                    start_event_id: 2
                },
                ProcessInstanceId {
                    session_id: 7,
                    start_event_id: 3
                }
            ]
        );
        assert_eq!(burst.process_ids, vec![10, 11, 12]);
        assert_eq!(burst.confidence_level, ConfidenceLevel::Inferred);
        assert_eq!(burst.rule_id, PROCESS_START_BURST_RULE_ID);
        assert_eq!(
            burst.completeness,
            EvidenceCompleteness::Unknown {
                reason: "normalized process events do not carry collection-loss status".to_owned()
            }
        );
        assert!(burst.evidence_description.contains("completeness unknown"));
        assert!(
            burst
                .evidence_description
                .contains("does not establish cause")
        );
    }

    #[test]
    fn burst_windows_slide_and_merge_overlapping_qualifying_windows() {
        let config = ProcessStartBurstConfig {
            window: std::time::Duration::from_millis(5_000),
            minimum_starts: 3,
            completeness: EvidenceCompleteness::Complete,
        };
        let records = vec![
            event_millis(1, 0, ProcessAction::Started, 10),
            event_millis(2, 4_900, ProcessAction::Started, 11),
            event_millis(3, 5_100, ProcessAction::Started, 12),
            event_millis(4, 5_200, ProcessAction::Started, 13),
        ];
        let bursts = detect_process_start_bursts(&records, config).unwrap();
        assert_eq!(bursts.len(), 1);
        assert_eq!(bursts[0].source_event_ids, vec![2, 3, 4]);
        assert_eq!(bursts[0].observed_count, 3);
        assert_eq!(bursts[0].peak_window_count, 3);
        assert_eq!(bursts[0].qualifying_window_count, 1);
        assert_eq!(bursts[0].completeness, EvidenceCompleteness::Complete);
    }

    #[test]
    fn overlapping_qualifying_windows_merge_into_one_episode() {
        let config = ProcessStartBurstConfig {
            window: std::time::Duration::from_secs(3),
            minimum_starts: 3,
            completeness: EvidenceCompleteness::Complete,
        };
        let bursts = detect_process_start_bursts(
            &[
                event_millis(1, 0, ProcessAction::Started, 10),
                event_millis(2, 1_000, ProcessAction::Started, 11),
                event_millis(3, 2_000, ProcessAction::Started, 12),
                event_millis(4, 4_000, ProcessAction::Started, 13),
                event_millis(5, 5_000, ProcessAction::Started, 14),
                event_millis(6, 6_000, ProcessAction::Started, 15),
            ],
            config,
        )
        .unwrap();
        assert_eq!(bursts.len(), 1);
        assert_eq!(bursts[0].source_event_ids, vec![1, 2, 3, 4, 5, 6]);
        assert_eq!(bursts[0].observed_count, 6);
        assert_eq!(bursts[0].peak_window_count, 3);
        assert_eq!(bursts[0].qualifying_window_count, 4);
        assert!(
            bursts[0]
                .evidence_description
                .contains("4 qualifying rolling windows")
        );
    }

    #[test]
    fn burst_evidence_reports_known_event_loss_without_claiming_completeness() {
        let config = ProcessStartBurstConfig {
            window: std::time::Duration::from_secs(1),
            minimum_starts: 2,
            completeness: EvidenceCompleteness::Incomplete {
                lost_event_count: Some(4),
            },
        };
        let bursts = detect_process_start_bursts(
            &[
                event_millis(1, 0, ProcessAction::Started, 10),
                event_millis(2, 1, ProcessAction::Started, 11),
            ],
            config,
        )
        .unwrap();
        assert_eq!(bursts[0].source_event_ids, vec![1, 2]);
        assert_eq!(
            bursts[0].completeness,
            EvidenceCompleteness::Incomplete {
                lost_event_count: Some(4)
            }
        );
        assert!(
            bursts[0]
                .evidence_description
                .contains("marked incomplete with 4 lost events")
        );
    }

    #[test]
    fn burst_detector_keeps_sessions_separate_and_honors_cancellation() {
        let config = ProcessStartBurstConfig {
            window: std::time::Duration::from_secs(1),
            minimum_starts: 2,
            completeness: EvidenceCompleteness::default(),
        };
        let mut first_session = event_millis(1, 0, ProcessAction::Started, 10);
        first_session.session_id = 1;
        let mut second_session = event_millis(2, 0, ProcessAction::Started, 11);
        second_session.session_id = 2;
        assert!(
            detect_process_start_bursts(&[first_session, second_session], config.clone())
                .unwrap()
                .is_empty()
        );

        let cancellation = CancellationToken::new();
        cancellation.cancel();
        let mut detector = ProcessStartBurstDetector::with_cancellation(config, cancellation)
            .expect("configuration is valid");
        assert_eq!(
            detector.push(event_millis(3, 1, ProcessAction::Started, 12)),
            Err(BurstDetectorError::Correlation(CorrelationError::Cancelled))
        );

        let cancellation = CancellationToken::new();
        let mut detector = ProcessStartBurstDetector::with_cancellation(
            ProcessStartBurstConfig {
                window: std::time::Duration::from_secs(1),
                minimum_starts: 1,
                completeness: EvidenceCompleteness::default(),
            },
            cancellation.clone(),
        )
        .expect("configuration is valid");
        detector
            .push(event_millis(4, 2, ProcessAction::Started, 13))
            .unwrap();
        cancellation.cancel();
        assert_eq!(
            detector.finish(),
            Err(BurstDetectorError::Correlation(CorrelationError::Cancelled))
        );
    }

    #[test]
    fn burst_episodes_merge_across_a_temporary_drop_and_never_duplicate_starts() {
        let config = ProcessStartBurstConfig {
            window: std::time::Duration::from_millis(5_000),
            minimum_starts: 3,
            completeness: EvidenceCompleteness::Complete,
        };
        let bursts = detect_process_start_bursts(
            &[
                event_millis(1, 0, ProcessAction::Started, 10),
                event_millis(2, 1_000, ProcessAction::Started, 11),
                event_millis(3, 2_000, ProcessAction::Started, 12),
                event_millis(4, 6_000, ProcessAction::Started, 13),
                event_millis(5, 7_500, ProcessAction::Started, 14),
                event_millis(6, 8_000, ProcessAction::Started, 15),
            ],
            config,
        )
        .unwrap();
        assert_eq!(bursts.len(), 1);
        let burst = &bursts[0];
        assert_eq!(burst.source_event_ids, vec![1, 2, 3, 4, 5, 6]);
        assert_eq!(burst.observed_count, 6);
        assert_eq!(burst.peak_window_count, 3);
        assert_eq!(burst.qualifying_window_count, 3);
        assert_eq!(
            burst.start_timestamp,
            UNIX_EPOCH + std::time::Duration::from_millis(0)
        );
        assert_eq!(
            burst.end_timestamp,
            UNIX_EPOCH + std::time::Duration::from_millis(8_000)
        );
        let mut unique = burst.source_event_ids.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(unique, burst.source_event_ids);
        assert_eq!(burst.process_instance_ids.len(), unique.len());
        assert_eq!(burst.process_ids, vec![10, 11, 12, 13, 14, 15]);
    }

    #[test]
    fn burst_episodes_separated_by_more_than_the_window_do_not_share_starts() {
        let config = ProcessStartBurstConfig {
            window: std::time::Duration::from_millis(5_000),
            minimum_starts: 3,
            completeness: EvidenceCompleteness::Complete,
        };
        let bursts = detect_process_start_bursts(
            &[
                event_millis(1, 0, ProcessAction::Started, 10),
                event_millis(2, 1_000, ProcessAction::Started, 11),
                event_millis(3, 2_000, ProcessAction::Started, 12),
                event_millis(4, 9_000, ProcessAction::Started, 13),
                event_millis(5, 10_000, ProcessAction::Started, 14),
                event_millis(6, 11_000, ProcessAction::Started, 15),
            ],
            config,
        )
        .unwrap();
        assert_eq!(bursts.len(), 2);
        assert_eq!(bursts[0].source_event_ids, vec![1, 2, 3]);
        assert_eq!(bursts[1].source_event_ids, vec![4, 5, 6]);
        assert_ne!(bursts[0].cluster_id, bursts[1].cluster_id);
        let mut all_events = bursts
            .iter()
            .flat_map(|burst| burst.source_event_ids.iter().copied())
            .collect::<Vec<_>>();
        all_events.sort_unstable();
        assert_eq!(all_events, vec![1, 2, 3, 4, 5, 6]);
    }

    #[test]
    fn minimum_threshold_one_keeps_disjoint_starts_in_separate_episodes() {
        let config = ProcessStartBurstConfig {
            window: std::time::Duration::from_millis(5_000),
            minimum_starts: 1,
            completeness: EvidenceCompleteness::Complete,
        };
        let bursts = detect_process_start_bursts(
            &[
                event_millis(1, 0, ProcessAction::Started, 10),
                event_millis(2, 10_000, ProcessAction::Started, 11),
            ],
            config,
        )
        .unwrap();
        assert_eq!(bursts.len(), 2);
        assert_eq!(bursts[0].source_event_ids, vec![1]);
        assert_eq!(bursts[1].source_event_ids, vec![2]);
    }

    #[test]
    fn dense_in_window_burst_retains_each_start_once() {
        let config = ProcessStartBurstConfig {
            window: std::time::Duration::from_millis(5_000),
            minimum_starts: 3,
            completeness: EvidenceCompleteness::Complete,
        };
        let records = (1..=1_000_i64)
            .map(|event_id| {
                event_millis(
                    event_id,
                    u64::try_from(event_id - 1).unwrap(),
                    ProcessAction::Started,
                    u32::try_from(event_id).unwrap(),
                )
            })
            .collect::<Vec<_>>();
        let bursts = detect_process_start_bursts(&records, config).unwrap();
        assert_eq!(bursts.len(), 1);
        let burst = &bursts[0];
        assert_eq!(burst.source_event_ids, (1..=1_000).collect::<Vec<_>>());
        assert_eq!(burst.observed_count, 1_000);
        assert_eq!(burst.peak_window_count, 1_000);
        assert_eq!(burst.qualifying_window_count, 998);
    }
}
