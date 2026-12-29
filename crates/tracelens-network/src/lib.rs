//! Provider-independent network observations, connection tracking, and rules.
//!
//! This crate does not collect network data and makes no assumptions about a
//! provider's event-ID mapping. Callers must preserve source fields and only
//! construct an event kind when the source payload supports that meaning.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

pub const TCPIP_PROVIDER_GUID: u128 = 0x2f07_e2ee_15db_40f1_90ef_9d7b_a282_188a;
pub const KERNEL_NETWORK_PROVIDER_GUID: u128 = 0x7dd4_2a49_5329_4832_8dfd_43d9_7915_3a88;

/// Provider identity retained with every normalized source event.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct NetworkProvider {
    pub guid: u128,
    pub name: String,
}

impl NetworkProvider {
    pub fn tcpip() -> Self {
        Self {
            guid: TCPIP_PROVIDER_GUID,
            name: "Microsoft-Windows-TCPIP".to_owned(),
        }
    }

    pub fn kernel_network() -> Self {
        Self {
            guid: KERNEL_NETWORK_PROVIDER_GUID,
            name: "Microsoft-Windows-Kernel-Network".to_owned(),
        }
    }
}

/// Protocol reported by a source event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkProtocol {
    Tcp,
    Udp,
    Other(u8),
}

/// Direction of an explicitly reported byte observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkDirection {
    Transmit,
    Receive,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct NetworkEndpoint {
    pub address: IpAddr,
    pub port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct NetworkTuple {
    pub local: NetworkEndpoint,
    pub remote: NetworkEndpoint,
    pub protocol: NetworkProtocol,
}

/// Semantic class assigned only when the source event provides that evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkEventKind {
    Attempt,
    Established,
    Closed,
    Reconnect,
    Transmit,
    Receive,
    Retransmit,
    ConnectFailed,
    Timeout,
    Reset,
    Other,
}

/// Provider-reported timeout category. This preserves the distinct TCPIP event semantics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TimeoutKind {
    ConnectRequest,
    Retransmission,
    KeepAlive,
    Disconnect,
}

/// A normalized provider record. `source_event_id` is absent before storage
/// assigns its canonical evidence row ID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkEvent {
    pub source_event_id: Option<u64>,
    pub timestamp: SystemTime,
    pub provider: NetworkProvider,
    pub provider_event_id: u16,
    pub provider_event_version: u8,
    pub kind: NetworkEventKind,
    pub protocol: Option<NetworkProtocol>,
    pub tuple: Option<NetworkTuple>,
    pub process_id: Option<u32>,
    pub process_start_key: Option<u64>,
    /// Provider-specific connection identity, such as a TCP control-block key.
    pub connection_source_key: Option<u64>,
    /// Raw provider `NewState` value when a TCPIP schema reports it.
    pub connection_state: Option<u32>,
    pub status: Option<u32>,
    pub bytes: Option<u64>,
    /// Exact count reported by a provider event, when its schema supplies one.
    /// It is kept separate from connection-level counts of observed retransmit records.
    pub reported_retransmission_count: Option<u64>,
    /// The exact TCPIP timeout category for timeout records.
    pub timeout_kind: Option<TimeoutKind>,
    pub direction: NetworkDirection,
    pub process_attribution: ProcessAttribution,
}

impl NetworkEvent {
    pub fn new(provider: NetworkProvider, timestamp: SystemTime, kind: NetworkEventKind) -> Self {
        Self {
            source_event_id: None,
            timestamp,
            provider,
            provider_event_id: 0,
            provider_event_version: 0,
            kind,
            protocol: None,
            tuple: None,
            process_id: None,
            process_start_key: None,
            connection_source_key: None,
            connection_state: None,
            status: None,
            bytes: None,
            reported_retransmission_count: None,
            timeout_kind: None,
            direction: NetworkDirection::Unknown,
            process_attribution: ProcessAttribution::unknown("not resolved"),
        }
    }
}

/// Stable identity for one observed lifetime of a provider connection key.
/// A four-tuple is intentionally absent from this identity.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ConnectionInstanceId {
    pub trace_session_id: String,
    pub provider_guid: u128,
    pub source_key: u64,
    pub generation: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionLifecycle {
    Attempting,
    Established,
    Closed,
    Failed,
    TimedOut,
    Reset,
    /// The provider reused its identity key before a close event was observed.
    IdentityReusedWithoutClose,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkConnection {
    pub id: ConnectionInstanceId,
    pub first_observed_at: SystemTime,
    pub last_observed_at: SystemTime,
    pub ended_at: Option<SystemTime>,
    pub lifecycle: ConnectionLifecycle,
    pub timeout_kind: Option<TimeoutKind>,
    pub tuple: Option<NetworkTuple>,
    pub process_id: Option<u32>,
    pub process_start_key: Option<u64>,
    pub process_attribution: ProcessAttribution,
    pub transmitted_bytes: u64,
    pub received_bytes: u64,
    pub retransmitted_bytes: u64,
    /// Number of retransmit records observed by this collector.
    pub retransmission_count: u64,
    /// Most recent provider-reported retransmit count, without assuming whether
    /// the source value is cumulative or incremental.
    pub reported_retransmission_count: Option<u64>,
    pub observation_count: u64,
    pub source_event_ids: Vec<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ProcessAttribution {
    Resolved {
        process_instance_id: String,
        method: AttributionMethod,
    },
    Unknown {
        reason: String,
    },
    Ambiguous {
        candidate_process_instance_ids: Vec<String>,
        reason: String,
    },
}

impl ProcessAttribution {
    pub fn unknown(reason: impl Into<String>) -> Self {
        Self::Unknown {
            reason: reason.into(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttributionMethod {
    ProcessStartKey,
    ProcessIdAndLifetime,
}

/// The persisted process lifecycle interval used for safe PID attribution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessInstanceInterval {
    pub process_instance_id: String,
    pub process_id: u32,
    pub process_start_key: Option<u64>,
    pub started_at: SystemTime,
    pub ended_at: Option<SystemTime>,
}

pub fn resolve_process_attribution(
    event: &NetworkEvent,
    instances: &[ProcessInstanceInterval],
) -> ProcessAttribution {
    let Some(process_id) = event.process_id else {
        return ProcessAttribution::unknown("provider event did not report a process ID");
    };

    let candidates = instances
        .iter()
        .filter(|instance| instance.process_id == process_id)
        .filter(|instance| {
            instance.started_at <= event.timestamp
                && instance
                    .ended_at
                    .is_none_or(|ended_at| event.timestamp <= ended_at)
        })
        .filter(
            |instance| match (event.process_start_key, instance.process_start_key) {
                (Some(event_key), Some(instance_key)) => event_key == instance_key,
                _ => true,
            },
        )
        .collect::<Vec<_>>();

    match candidates.as_slice() {
        [instance] => ProcessAttribution::Resolved {
            process_instance_id: instance.process_instance_id.clone(),
            method: if event.process_start_key.is_some()
                && instance.process_start_key == event.process_start_key
            {
                AttributionMethod::ProcessStartKey
            } else {
                AttributionMethod::ProcessIdAndLifetime
            },
        },
        [] => ProcessAttribution::unknown(if event.process_start_key.is_some() {
            "no process instance matched the provider process-start key and timestamp"
        } else {
            "no process lifecycle interval matched the PID and timestamp"
        }),
        many => ProcessAttribution::Ambiguous {
            candidate_process_instance_ids: many
                .iter()
                .map(|instance| instance.process_instance_id.clone())
                .collect(),
            reason: "multiple process lifecycle intervals matched the PID and timestamp".to_owned(),
        },
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct ActiveKey {
    provider_guid: u128,
    source_key: u64,
}

/// Deterministic event-to-connection state. Events without provider connection
/// keys are retained by callers but never assigned a fabricated connection.
#[derive(Debug, Clone)]
pub struct ConnectionTracker {
    trace_session_id: String,
    generations: BTreeMap<ActiveKey, u64>,
    active: HashMap<ActiveKey, ConnectionInstanceId>,
    connections: BTreeMap<ConnectionInstanceId, NetworkConnection>,
    event_connections: HashMap<u64, ConnectionInstanceId>,
}

impl ConnectionTracker {
    pub fn new(trace_session_id: impl Into<String>) -> Self {
        Self {
            trace_session_id: trace_session_id.into(),
            generations: BTreeMap::new(),
            active: HashMap::new(),
            connections: BTreeMap::new(),
            event_connections: HashMap::new(),
        }
    }

    /// Apply one source event and return its provider-key-backed connection ID.
    pub fn observe(&mut self, event: &NetworkEvent) -> Option<ConnectionInstanceId> {
        let source_key = event.connection_source_key?;
        let active_key = ActiveKey {
            provider_guid: event.provider.guid,
            source_key,
        };
        let starts_new_lifetime = matches!(
            event.kind,
            NetworkEventKind::Attempt | NetworkEventKind::Reconnect
        ) || (event.kind == NetworkEventKind::Established
            && !self.active.contains_key(&active_key));

        let id = if starts_new_lifetime || !self.active.contains_key(&active_key) {
            if let Some(previous_id) = self.active.remove(&active_key)
                && let Some(previous) = self.connections.get_mut(&previous_id)
            {
                previous.lifecycle = ConnectionLifecycle::IdentityReusedWithoutClose;
                previous.ended_at = Some(event.timestamp);
                previous.last_observed_at = event.timestamp;
            }
            self.create_connection(&active_key, event)
        } else {
            self.active
                .get(&active_key)
                .expect("active connection was checked")
                .clone()
        };

        if let Some(connection) = self.connections.get_mut(&id) {
            update_connection(connection, event);
        }
        if let Some(source_event_id) = event.source_event_id {
            self.event_connections.insert(source_event_id, id.clone());
        }
        if matches!(
            event.kind,
            NetworkEventKind::Closed
                | NetworkEventKind::ConnectFailed
                | NetworkEventKind::Timeout
                | NetworkEventKind::Reset
        ) {
            self.active.remove(&active_key);
        }
        Some(id)
    }

    pub fn get(&self, id: &ConnectionInstanceId) -> Option<&NetworkConnection> {
        self.connections.get(id)
    }

    /// Resolve the exact provider-key generation observed for a stored event.
    /// This remains correct after a provider reuses a connection key.
    pub fn connection_id_for_event(&self, source_event_id: u64) -> Option<&ConnectionInstanceId> {
        self.event_connections.get(&source_event_id)
    }

    pub fn connections(&self) -> impl Iterator<Item = &NetworkConnection> {
        self.connections.values()
    }

    fn create_connection(&mut self, key: &ActiveKey, event: &NetworkEvent) -> ConnectionInstanceId {
        let generation = self.generations.entry(key.clone()).or_default();
        *generation = generation.saturating_add(1);
        let id = ConnectionInstanceId {
            trace_session_id: self.trace_session_id.clone(),
            provider_guid: key.provider_guid,
            source_key: key.source_key,
            generation: *generation,
        };
        self.connections.insert(
            id.clone(),
            NetworkConnection {
                id: id.clone(),
                first_observed_at: event.timestamp,
                last_observed_at: event.timestamp,
                ended_at: None,
                lifecycle: ConnectionLifecycle::Unknown,
                timeout_kind: event.timeout_kind,
                tuple: event.tuple.clone(),
                process_id: event.process_id,
                process_start_key: event.process_start_key,
                process_attribution: event.process_attribution.clone(),
                transmitted_bytes: 0,
                received_bytes: 0,
                retransmitted_bytes: 0,
                retransmission_count: 0,
                reported_retransmission_count: event.reported_retransmission_count,
                observation_count: 0,
                source_event_ids: Vec::new(),
            },
        );
        self.active.insert(key.clone(), id.clone());
        id
    }
}

fn update_connection(connection: &mut NetworkConnection, event: &NetworkEvent) {
    connection.last_observed_at = event.timestamp;
    connection.observation_count = connection.observation_count.saturating_add(1);
    if connection.tuple.is_none() {
        connection.tuple = event.tuple.clone();
    }
    if connection.process_id.is_none() {
        connection.process_id = event.process_id;
    }
    if connection.process_start_key.is_none() {
        connection.process_start_key = event.process_start_key;
    }
    if event.reported_retransmission_count.is_some() {
        connection.reported_retransmission_count = event.reported_retransmission_count;
    }
    if event.timeout_kind.is_some() {
        connection.timeout_kind = event.timeout_kind;
    }
    if !matches!(
        connection.process_attribution,
        ProcessAttribution::Resolved { .. }
    ) && matches!(
        event.process_attribution,
        ProcessAttribution::Resolved { .. }
    ) {
        connection.process_attribution = event.process_attribution.clone();
    }
    if let Some(source_event_id) = event.source_event_id
        && connection.source_event_ids.last() != Some(&source_event_id)
    {
        connection.source_event_ids.push(source_event_id);
    }
    match event.kind {
        NetworkEventKind::Attempt => connection.lifecycle = ConnectionLifecycle::Attempting,
        NetworkEventKind::Established | NetworkEventKind::Reconnect => {
            connection.lifecycle = ConnectionLifecycle::Established
        }
        NetworkEventKind::Closed => {
            connection.lifecycle = ConnectionLifecycle::Closed;
            connection.ended_at = Some(event.timestamp);
        }
        NetworkEventKind::ConnectFailed => {
            connection.lifecycle = ConnectionLifecycle::Failed;
            connection.ended_at = Some(event.timestamp);
        }
        NetworkEventKind::Timeout => {
            connection.lifecycle = ConnectionLifecycle::TimedOut;
            connection.ended_at = Some(event.timestamp);
            connection.timeout_kind = event.timeout_kind;
        }
        NetworkEventKind::Reset => {
            connection.lifecycle = ConnectionLifecycle::Reset;
            connection.ended_at = Some(event.timestamp);
        }
        NetworkEventKind::Transmit => {
            connection.lifecycle = ConnectionLifecycle::Established;
            connection.transmitted_bytes = connection
                .transmitted_bytes
                .saturating_add(event.bytes.unwrap_or_default());
        }
        NetworkEventKind::Receive => {
            connection.lifecycle = ConnectionLifecycle::Established;
            connection.received_bytes = connection
                .received_bytes
                .saturating_add(event.bytes.unwrap_or_default());
        }
        NetworkEventKind::Retransmit => {
            connection.lifecycle = ConnectionLifecycle::Established;
            connection.retransmission_count = connection.retransmission_count.saturating_add(1);
            connection.retransmitted_bytes = connection
                .retransmitted_bytes
                .saturating_add(event.bytes.unwrap_or_default());
        }
        NetworkEventKind::Other => {}
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkAnomalyKind {
    ConnectionBurst,
    ProcessConnectionBurst,
    RepeatedConnectFailure,
    TimeoutBurst,
    ResetBurst,
    HighThroughput,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfidenceLevel {
    Direct,
    Strong,
    Temporal,
    Inferred,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemporalAssociation {
    pub label: String,
    pub start: SystemTime,
    pub end: SystemTime,
    pub source_evidence_ids: Vec<u64>,
    pub explanation: String,
}

impl TemporalAssociation {
    pub fn non_causal(
        label: impl Into<String>,
        start: SystemTime,
        end: SystemTime,
        source_evidence_ids: Vec<u64>,
    ) -> Self {
        Self {
            label: label.into(),
            start,
            end,
            source_evidence_ids,
            explanation: "This observation overlaps in time. It does not establish causation or direction of influence.".to_owned(),
        }
    }
}

/// Time-bounded evidence from a distinct data source, such as a P6 metric run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TemporalEvidence {
    pub label: String,
    pub start: SystemTime,
    pub end: SystemTime,
    pub source_evidence_ids: Vec<u64>,
}

/// Attach overlapping cross-source observations while preserving a non-causal
/// interpretation. Callers should pass only evidence from a selected source
/// and time range, since independent recordings have no implicit identity join.
pub fn attach_temporal_evidence(
    findings: &mut [NetworkAnomaly],
    observations: &[TemporalEvidence],
) {
    for finding in findings {
        for observation in observations.iter().filter(|observation| {
            observation.start <= finding.end && observation.end >= finding.start
        }) {
            finding
                .temporal_associations
                .push(TemporalAssociation::non_causal(
                    observation.label.clone(),
                    observation.start.max(finding.start),
                    observation.end.min(finding.end),
                    observation.source_evidence_ids.clone(),
                ));
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkAnomaly {
    pub rule_id: String,
    pub kind: NetworkAnomalyKind,
    pub start: SystemTime,
    pub end: SystemTime,
    pub observed_value: u64,
    pub threshold: u64,
    pub evidence_event_ids: Vec<u64>,
    pub connection_ids: Vec<ConnectionInstanceId>,
    pub process_attributions: Vec<ProcessAttribution>,
    pub confidence: ConfidenceLevel,
    pub temporal_associations: Vec<TemporalAssociation>,
    pub evidence_description: String,
    pub interpretation_limit: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkAnalysisConfig {
    pub window: Duration,
    pub connection_burst_threshold: usize,
    pub process_connection_burst_threshold: usize,
    pub failure_burst_threshold: usize,
    pub timeout_burst_threshold: usize,
    pub reset_burst_threshold: usize,
    pub throughput_bytes_per_second_threshold: u64,
}

impl Default for NetworkAnalysisConfig {
    fn default() -> Self {
        Self {
            window: Duration::from_secs(10),
            connection_burst_threshold: 100,
            process_connection_burst_threshold: 50,
            failure_burst_threshold: 10,
            timeout_burst_threshold: 10,
            reset_burst_threshold: 20,
            throughput_bytes_per_second_threshold: 100 * 1024 * 1024,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkAnalysisError {
    InvalidConfig,
    Cancelled,
}

impl std::fmt::Display for NetworkAnalysisError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidConfig => formatter.write_str("network analysis config is invalid"),
            Self::Cancelled => formatter.write_str("network analysis was cancelled"),
        }
    }
}

impl std::error::Error for NetworkAnalysisError {}

#[derive(Debug, Default)]
pub struct CancellationToken(AtomicBool);

impl CancellationToken {
    pub fn cancel(&self) {
        self.0.store(true, Ordering::Release);
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

/// Detect deterministic fixed-window network anomalies from persisted events.
/// Events missing a stored source ID remain usable for connection tracking but
/// cannot contribute to an explainable anomaly result.
pub fn analyze_network_events(
    events: &[NetworkEvent],
    connections: &ConnectionTracker,
    config: &NetworkAnalysisConfig,
    cancellation: &CancellationToken,
) -> Result<Vec<NetworkAnomaly>, NetworkAnalysisError> {
    if config.window.is_zero()
        || config.connection_burst_threshold == 0
        || config.process_connection_burst_threshold == 0
        || config.failure_burst_threshold == 0
        || config.timeout_burst_threshold == 0
        || config.reset_burst_threshold == 0
        || config.throughput_bytes_per_second_threshold == 0
    {
        return Err(NetworkAnalysisError::InvalidConfig);
    }
    let mut sorted = events.iter().collect::<Vec<_>>();
    sorted.sort_by_key(|event| (event.timestamp, event.source_event_id));
    let mut output = Vec::new();
    append_count_anomalies(
        &sorted,
        connections,
        config,
        cancellation,
        CountRule {
            event_kind: NetworkEventKind::Timeout,
            threshold: config.timeout_burst_threshold,
            kind: NetworkAnomalyKind::TimeoutBurst,
            rule_id: "tracelens.network.timeout-burst",
        },
        &mut output,
    )?;
    append_count_anomalies(
        &sorted,
        connections,
        config,
        cancellation,
        CountRule {
            event_kind: NetworkEventKind::Attempt,
            threshold: config.connection_burst_threshold,
            kind: NetworkAnomalyKind::ConnectionBurst,
            rule_id: "tracelens.network.connection-burst",
        },
        &mut output,
    )?;
    append_process_connection_anomalies(&sorted, connections, config, cancellation, &mut output)?;
    append_count_anomalies(
        &sorted,
        connections,
        config,
        cancellation,
        CountRule {
            event_kind: NetworkEventKind::ConnectFailed,
            threshold: config.failure_burst_threshold,
            kind: NetworkAnomalyKind::RepeatedConnectFailure,
            rule_id: "tracelens.network.repeated-connect-failure",
        },
        &mut output,
    )?;
    append_count_anomalies(
        &sorted,
        connections,
        config,
        cancellation,
        CountRule {
            event_kind: NetworkEventKind::Reset,
            threshold: config.reset_burst_threshold,
            kind: NetworkAnomalyKind::ResetBurst,
            rule_id: "tracelens.network.reset-burst",
        },
        &mut output,
    )?;
    append_throughput_anomalies(&sorted, connections, config, cancellation, &mut output)?;
    output.sort_by_key(|finding| {
        (
            finding.start,
            finding.kind,
            finding
                .evidence_event_ids
                .first()
                .copied()
                .unwrap_or_default(),
        )
    });
    Ok(output)
}

fn append_process_connection_anomalies(
    events: &[&NetworkEvent],
    connections: &ConnectionTracker,
    config: &NetworkAnalysisConfig,
    cancellation: &CancellationToken,
    output: &mut Vec<NetworkAnomaly>,
) -> Result<(), NetworkAnalysisError> {
    let mut by_process = BTreeMap::<String, Vec<&NetworkEvent>>::new();
    for event in events
        .iter()
        .copied()
        .filter(|event| event.kind == NetworkEventKind::Attempt && event.source_event_id.is_some())
    {
        if let ProcessAttribution::Resolved {
            process_instance_id,
            ..
        } = &event.process_attribution
        {
            by_process
                .entry(process_instance_id.clone())
                .or_default()
                .push(event);
        }
    }

    for process_events in by_process.values() {
        if cancellation.is_cancelled() {
            return Err(NetworkAnalysisError::Cancelled);
        }
        let mut left = 0;
        let mut threshold_crossed = false;
        for right in 0..process_events.len() {
            if cancellation.is_cancelled() {
                return Err(NetworkAnalysisError::Cancelled);
            }
            while process_events[right]
                .timestamp
                .duration_since(process_events[left].timestamp)
                .unwrap_or_default()
                > config.window
            {
                left += 1;
            }
            let count = right - left + 1;
            if count < config.process_connection_burst_threshold {
                threshold_crossed = false;
                continue;
            }
            if threshold_crossed {
                continue;
            }
            threshold_crossed = true;
            output.push(build_anomaly(
                &process_events[left..=right],
                connections,
                config.window,
                AnomalySpec {
                    kind: NetworkAnomalyKind::ProcessConnectionBurst,
                    rule_id: "tracelens.network.process-connection-burst",
                    observed_value: count as u64,
                    threshold: config.process_connection_burst_threshold as u64,
                    evidence_description:
                        "one resolved process instance exceeded the fixed-window connection-attempt threshold",
                },
            ));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy)]
struct CountRule {
    event_kind: NetworkEventKind,
    threshold: usize,
    kind: NetworkAnomalyKind,
    rule_id: &'static str,
}

#[derive(Debug, Clone, Copy)]
struct AnomalySpec {
    kind: NetworkAnomalyKind,
    rule_id: &'static str,
    observed_value: u64,
    threshold: u64,
    evidence_description: &'static str,
}

fn append_count_anomalies(
    events: &[&NetworkEvent],
    connections: &ConnectionTracker,
    config: &NetworkAnalysisConfig,
    cancellation: &CancellationToken,
    rule: CountRule,
    output: &mut Vec<NetworkAnomaly>,
) -> Result<(), NetworkAnalysisError> {
    let matching = events
        .iter()
        .copied()
        .filter(|event| event.kind == rule.event_kind && event.source_event_id.is_some())
        .collect::<Vec<_>>();
    let mut left = 0;
    let mut threshold_crossed = false;
    for right in 0..matching.len() {
        if cancellation.is_cancelled() {
            return Err(NetworkAnalysisError::Cancelled);
        }
        while matching[right]
            .timestamp
            .duration_since(matching[left].timestamp)
            .unwrap_or_default()
            > config.window
        {
            left += 1;
        }
        let count = right - left + 1;
        if count < rule.threshold {
            threshold_crossed = false;
            continue;
        }
        if threshold_crossed {
            continue;
        }
        threshold_crossed = true;
        let window = &matching[left..=right];
        output.push(build_anomaly(
            window,
            connections,
            config.window,
            AnomalySpec {
                kind: rule.kind,
                rule_id: rule.rule_id,
                observed_value: count as u64,
                threshold: rule.threshold as u64,
                evidence_description: "observed source events exceeded a fixed-window count threshold",
            },
        ));
    }
    Ok(())
}

/// Maximum number of representative high-throughput episodes emitted by one
/// network analysis. Qualifying windows that overlap merge into one episode.
pub const MAX_THROUGHPUT_ANOMALIES: usize = 128;
/// Maximum number of exact source event IDs retained in one high-throughput
/// finding. Larger representative windows are explicitly truncated in the
/// finding description.
pub const MAX_THROUGHPUT_EVIDENCE_EVENT_IDS: usize = 10_000;

#[derive(Debug, Clone)]
struct ThroughputEpisode {
    last_qualifying_at: SystemTime,
    best_left: usize,
    best_right: usize,
    best_bytes: u128,
    best_bytes_per_second: u64,
}

impl ThroughputEpisode {
    fn new(
        left: usize,
        right: usize,
        timestamp: SystemTime,
        bytes: u128,
        bytes_per_second: u64,
    ) -> Self {
        Self {
            last_qualifying_at: timestamp,
            best_left: left,
            best_right: right,
            best_bytes: bytes,
            best_bytes_per_second: bytes_per_second,
        }
    }

    fn extend(
        &mut self,
        left: usize,
        right: usize,
        timestamp: SystemTime,
        bytes: u128,
        bytes_per_second: u64,
    ) {
        self.last_qualifying_at = timestamp;
        // Keep the qualifying window with the largest observed byte volume as
        // the episode's representative. Ties retain the earliest window so the
        // choice stays deterministic.
        if bytes > self.best_bytes {
            self.best_left = left;
            self.best_right = right;
            self.best_bytes = bytes;
            self.best_bytes_per_second = bytes_per_second;
        }
    }
}

#[derive(Debug, Default)]
struct ThroughputOutputAccounting {
    emitted: usize,
    omitted: usize,
    last_output_index: Option<usize>,
}

fn emit_throughput_episode(
    matching: &[&NetworkEvent],
    connections: &ConnectionTracker,
    config: &NetworkAnalysisConfig,
    episode: &ThroughputEpisode,
    output: &mut Vec<NetworkAnomaly>,
    accounting: &mut ThroughputOutputAccounting,
) {
    if accounting.emitted >= MAX_THROUGHPUT_ANOMALIES {
        accounting.omitted += 1;
        return;
    }
    let window = &matching[episode.best_left..=episode.best_right];
    let mut anomaly = build_anomaly(
        window,
        connections,
        config.window,
        AnomalySpec {
            kind: NetworkAnomalyKind::HighThroughput,
            rule_id: "tracelens.network.high-throughput",
            observed_value: episode.best_bytes_per_second,
            threshold: config.throughput_bytes_per_second_threshold,
            evidence_description: "provider-reported TCP/UDP transfer bytes across the observed connection events exceeded the bytes-per-second threshold over the event timestamp span",
        },
    );
    let observed_evidence_count = anomaly.evidence_event_ids.len();
    if observed_evidence_count > MAX_THROUGHPUT_EVIDENCE_EVENT_IDS {
        anomaly
            .evidence_event_ids
            .truncate(MAX_THROUGHPUT_EVIDENCE_EVENT_IDS);
        anomaly.evidence_description.push_str(&format!(
            "; evidence_event_ids was truncated to the first {} of {} exact source events in this representative window by the per-finding evidence cap",
            MAX_THROUGHPUT_EVIDENCE_EVENT_IDS, observed_evidence_count
        ));
    }
    output.push(anomaly);
    accounting.emitted += 1;
    accounting.last_output_index = Some(output.len() - 1);
}

fn append_throughput_anomalies(
    events: &[&NetworkEvent],
    connections: &ConnectionTracker,
    config: &NetworkAnalysisConfig,
    cancellation: &CancellationToken,
    output: &mut Vec<NetworkAnomaly>,
) -> Result<(), NetworkAnalysisError> {
    let matching = events
        .iter()
        .copied()
        .filter(|event| {
            matches!(
                event.kind,
                NetworkEventKind::Transmit | NetworkEventKind::Receive
            ) && event.bytes.is_some()
                && event.source_event_id.is_some()
        })
        .collect::<Vec<_>>();
    let mut left = 0usize;
    let mut window_bytes = 0_u128;
    let mut active_episode: Option<ThroughputEpisode> = None;
    let mut accounting = ThroughputOutputAccounting::default();
    for right in 0..matching.len() {
        if cancellation.is_cancelled() {
            return Err(NetworkAnalysisError::Cancelled);
        }
        window_bytes =
            window_bytes.saturating_add(u128::from(matching[right].bytes.unwrap_or_default()));
        while matching[right]
            .timestamp
            .duration_since(matching[left].timestamp)
            .unwrap_or_default()
            > config.window
        {
            window_bytes =
                window_bytes.saturating_sub(u128::from(matching[left].bytes.unwrap_or_default()));
            left += 1;
        }
        let timestamp = matching[right].timestamp;
        // A future qualifying window can only overlap the active episode's
        // last qualifying window when it ends within one window of it. Once
        // that is impossible, finalize the episode so overlapping qualifying
        // windows coalesce into one representative finding.
        if active_episode.as_ref().is_some_and(|episode| {
            timestamp
                .duration_since(episode.last_qualifying_at)
                .unwrap_or_default()
                > config.window
        }) {
            let episode = active_episode.take().expect("checked active episode");
            emit_throughput_episode(
                &matching,
                connections,
                config,
                &episode,
                output,
                &mut accounting,
            );
        }
        let Some(observed_bytes_per_second) =
            bytes_per_second(window_bytes, matching[left].timestamp, timestamp)
        else {
            // A zero-width timestamp interval cannot establish a transfer rate.
            continue;
        };
        if observed_bytes_per_second < config.throughput_bytes_per_second_threshold {
            continue;
        }
        match active_episode.as_mut() {
            Some(episode) => episode.extend(
                left,
                right,
                timestamp,
                window_bytes,
                observed_bytes_per_second,
            ),
            None => {
                active_episode = Some(ThroughputEpisode::new(
                    left,
                    right,
                    timestamp,
                    window_bytes,
                    observed_bytes_per_second,
                ));
            }
        }
    }
    if let Some(episode) = active_episode.take() {
        emit_throughput_episode(
            &matching,
            connections,
            config,
            &episode,
            output,
            &mut accounting,
        );
    }
    if accounting.omitted > 0
        && let Some(index) = accounting.last_output_index
    {
        output[index].evidence_description.push_str(&format!(
            "; {} additional qualifying throughput episode(s) were truncated by the per-rule cap of {} findings",
            accounting.omitted, MAX_THROUGHPUT_ANOMALIES
        ));
    }
    Ok(())
}

fn bytes_per_second(bytes: u128, start: SystemTime, end: SystemTime) -> Option<u64> {
    let elapsed_nanos = end.duration_since(start).ok()?.as_nanos();
    if elapsed_nanos == 0 {
        return None;
    }
    let rate = bytes.saturating_mul(1_000_000_000) / elapsed_nanos;
    Some(rate.min(u128::from(u64::MAX)) as u64)
}

fn build_anomaly(
    events: &[&NetworkEvent],
    connections: &ConnectionTracker,
    window: Duration,
    spec: AnomalySpec,
) -> NetworkAnomaly {
    let start = events.first().map_or(UNIX_EPOCH, |event| event.timestamp);
    let end = events.last().map_or(start, |event| event.timestamp);
    let evidence_event_ids = events
        .iter()
        .filter_map(|event| event.source_event_id)
        .collect::<Vec<_>>();
    let connection_ids = events
        .iter()
        .filter_map(|event| {
            event
                .source_event_id
                .and_then(|id| connections.connection_id_for_event(id))
                .cloned()
        })
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    let process_attributions = events
        .iter()
        .map(|event| event.process_attribution.clone())
        .collect::<std::collections::BTreeSet<_>>();
    let end = if end.duration_since(start).unwrap_or_default() > window {
        start + window
    } else {
        end
    };
    NetworkAnomaly {
        rule_id: spec.rule_id.to_owned(),
        kind: spec.kind,
        start,
        end,
        observed_value: spec.observed_value,
        threshold: spec.threshold,
        evidence_event_ids,
        connection_ids,
        process_attributions: process_attributions.into_iter().collect(),
        confidence: ConfidenceLevel::Inferred,
        temporal_associations: Vec::new(),
        evidence_description: spec.evidence_description.to_owned(),
        interpretation_limit: "This rule identifies an observed network pattern. It does not establish application-level behavior, intent, cause, or direction of influence.".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::UNIX_EPOCH;

    use super::*;

    fn event(at_seconds: u64, kind: NetworkEventKind, source_key: Option<u64>) -> NetworkEvent {
        let mut event = NetworkEvent::new(
            NetworkProvider::tcpip(),
            UNIX_EPOCH + Duration::from_secs(at_seconds),
            kind,
        );
        event.provider_event_id = 1013;
        event.connection_source_key = source_key;
        event.source_event_id = Some(at_seconds + 100);
        event.process_id = Some(44);
        event.tuple = Some(NetworkTuple {
            local: NetworkEndpoint {
                address: IpAddr::V4(Ipv4Addr::LOCALHOST),
                port: 50000,
            },
            remote: NetworkEndpoint {
                address: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)),
                port: 443,
            },
            protocol: NetworkProtocol::Tcp,
        });
        event
    }

    #[test]
    fn tuple_reuse_does_not_merge_provider_connection_keys() {
        let mut tracker = ConnectionTracker::new("trace-1");
        let first = tracker
            .observe(&event(1, NetworkEventKind::Attempt, Some(10)))
            .unwrap();
        let second = tracker
            .observe(&event(2, NetworkEventKind::Attempt, Some(11)))
            .unwrap();
        assert_ne!(first, second);
        assert_eq!(tracker.connections().count(), 2);
    }

    #[test]
    fn reusing_a_closed_provider_key_increments_generation() {
        let mut tracker = ConnectionTracker::new("trace-1");
        let first_event = event(1, NetworkEventKind::Attempt, Some(10));
        let first_event_id = first_event.source_event_id.unwrap();
        let first = tracker.observe(&first_event).unwrap();
        tracker.observe(&event(2, NetworkEventKind::Closed, Some(10)));
        let second = tracker
            .observe(&event(3, NetworkEventKind::Attempt, Some(10)))
            .unwrap();
        assert_eq!(first.source_key, second.source_key);
        assert_eq!(second.generation, first.generation + 1);
        assert_ne!(first, second);
        assert_eq!(
            tracker.connection_id_for_event(first_event_id),
            Some(&first)
        );
    }

    #[test]
    fn key_reuse_without_close_keeps_old_evidence_and_marks_uncertain_end() {
        let mut tracker = ConnectionTracker::new("trace-1");
        let first = tracker
            .observe(&event(1, NetworkEventKind::Attempt, Some(10)))
            .unwrap();
        let second = tracker
            .observe(&event(2, NetworkEventKind::Attempt, Some(10)))
            .unwrap();
        assert_eq!(
            tracker.get(&first).unwrap().lifecycle,
            ConnectionLifecycle::IdentityReusedWithoutClose
        );
        assert_eq!(tracker.get(&first).unwrap().source_event_ids, vec![101]);
        assert_eq!(second.generation, first.generation + 1);
    }

    #[test]
    fn missing_provider_connection_key_never_creates_a_connection() {
        let mut tracker = ConnectionTracker::new("trace-1");
        assert!(
            tracker
                .observe(&event(1, NetworkEventKind::Attempt, None))
                .is_none()
        );
        assert_eq!(tracker.connections().count(), 0);
    }

    #[test]
    fn connection_summary_separates_observed_retransmit_events_from_provider_values() {
        let mut tracker = ConnectionTracker::new("trace-1");
        let mut first = event(1, NetworkEventKind::Retransmit, Some(10));
        first.reported_retransmission_count = Some(4);
        let id = tracker.observe(&first).unwrap();
        let mut second = event(2, NetworkEventKind::Retransmit, Some(10));
        second.reported_retransmission_count = Some(7);
        tracker.observe(&second);

        let connection = tracker.get(&id).unwrap();
        assert_eq!(connection.retransmission_count, 2);
        assert_eq!(connection.reported_retransmission_count, Some(7));
    }

    #[test]
    fn pid_reuse_is_resolved_by_lifecycle_timestamp_and_can_remain_unknown() {
        let instances = vec![
            ProcessInstanceInterval {
                process_instance_id: "first".into(),
                process_id: 44,
                process_start_key: None,
                started_at: UNIX_EPOCH,
                ended_at: Some(UNIX_EPOCH + Duration::from_secs(4)),
            },
            ProcessInstanceInterval {
                process_instance_id: "second".into(),
                process_id: 44,
                process_start_key: None,
                started_at: UNIX_EPOCH + Duration::from_secs(5),
                ended_at: None,
            },
        ];
        let early = event(3, NetworkEventKind::Attempt, Some(1));
        let late = event(6, NetworkEventKind::Attempt, Some(1));
        assert_eq!(
            resolve_process_attribution(&early, &instances),
            ProcessAttribution::Resolved {
                process_instance_id: "first".into(),
                method: AttributionMethod::ProcessIdAndLifetime,
            }
        );
        assert_eq!(
            resolve_process_attribution(&late, &instances),
            ProcessAttribution::Resolved {
                process_instance_id: "second".into(),
                method: AttributionMethod::ProcessIdAndLifetime,
            }
        );
        let mut absent = event(4, NetworkEventKind::Attempt, Some(1));
        absent.timestamp += Duration::from_millis(500);
        assert!(matches!(
            resolve_process_attribution(&absent, &instances),
            ProcessAttribution::Unknown { .. }
        ));
    }

    #[test]
    fn process_start_key_prevents_pid_only_fallback() {
        let mut current = event(3, NetworkEventKind::Attempt, Some(1));
        current.process_start_key = Some(20);
        let instance = ProcessInstanceInterval {
            process_instance_id: "first".into(),
            process_id: 44,
            process_start_key: Some(19),
            started_at: UNIX_EPOCH,
            ended_at: None,
        };
        assert!(matches!(
            resolve_process_attribution(&current, &[instance]),
            ProcessAttribution::Unknown { .. }
        ));
    }

    #[test]
    fn unmatched_provider_start_key_uses_unique_observed_lifetime_only_when_unavailable() {
        let mut current = event(3, NetworkEventKind::Attempt, Some(1));
        current.process_start_key = Some(20);
        let instance = ProcessInstanceInterval {
            process_instance_id: "first".into(),
            process_id: 44,
            process_start_key: None,
            started_at: UNIX_EPOCH,
            ended_at: None,
        };
        assert_eq!(
            resolve_process_attribution(&current, &[instance]),
            ProcessAttribution::Resolved {
                process_instance_id: "first".into(),
                method: AttributionMethod::ProcessIdAndLifetime,
            }
        );
    }

    #[test]
    fn reset_burst_and_high_frequency_rules_keep_source_evidence() {
        let mut events = (0..3)
            .map(|second| event(second, NetworkEventKind::Reset, Some(second + 1)))
            .collect::<Vec<_>>();
        let mut baseline = event(3, NetworkEventKind::Transmit, Some(9));
        baseline.bytes = Some(0);
        baseline.direction = NetworkDirection::Transmit;
        events.push(baseline);
        let mut high = event(4, NetworkEventKind::Transmit, Some(10));
        high.bytes = Some(900);
        high.direction = NetworkDirection::Transmit;
        high.source_event_id = Some(999);
        events.push(high);
        let config = NetworkAnalysisConfig {
            window: Duration::from_secs(5),
            connection_burst_threshold: 100,
            process_connection_burst_threshold: 100,
            failure_burst_threshold: 100,
            timeout_burst_threshold: 100,
            reset_burst_threshold: 3,
            throughput_bytes_per_second_threshold: 100,
        };
        let mut tracker = ConnectionTracker::new("trace-1");
        for network_event in &events {
            tracker.observe(network_event);
        }
        let findings =
            analyze_network_events(&events, &tracker, &config, &CancellationToken::default())
                .unwrap();
        assert!(findings.iter().any(|finding| {
            finding.kind == NetworkAnomalyKind::ResetBurst && finding.evidence_event_ids.len() == 3
        }));
        assert!(findings.iter().any(|finding| {
            finding.kind == NetworkAnomalyKind::HighThroughput
                && finding.evidence_event_ids == vec![103, 999]
                && finding.observed_value == 900
                && finding.threshold == 100
        }));
        assert!(
            findings
                .iter()
                .all(|finding| !finding.interpretation_limit.is_empty())
        );
    }

    #[test]
    fn throughput_uses_observed_span_and_rejects_zero_span_rates() {
        let mut short_burst = event(0, NetworkEventKind::Transmit, Some(20));
        short_burst.bytes = Some(0);
        short_burst.direction = NetworkDirection::Transmit;
        let mut short_burst_end = event(1, NetworkEventKind::Transmit, Some(21));
        short_burst_end.bytes = Some(100_000);
        short_burst_end.direction = NetworkDirection::Transmit;

        let mut full_window_start = event(10, NetworkEventKind::Transmit, Some(22));
        full_window_start.bytes = Some(0);
        full_window_start.direction = NetworkDirection::Transmit;
        let mut full_window_end = event(20, NetworkEventKind::Transmit, Some(23));
        full_window_end.bytes = Some(100_000);
        full_window_end.direction = NetworkDirection::Transmit;

        let config = NetworkAnalysisConfig {
            window: Duration::from_secs(10),
            throughput_bytes_per_second_threshold: 50_000,
            connection_burst_threshold: usize::MAX,
            process_connection_burst_threshold: usize::MAX,
            failure_burst_threshold: usize::MAX,
            timeout_burst_threshold: usize::MAX,
            reset_burst_threshold: usize::MAX,
        };
        let events = vec![
            short_burst,
            short_burst_end,
            full_window_start,
            full_window_end,
        ];
        let mut tracker = ConnectionTracker::new("trace-1");
        for network_event in &events {
            tracker.observe(network_event);
        }
        let findings =
            analyze_network_events(&events, &tracker, &config, &CancellationToken::default())
                .unwrap();
        let throughput_findings = findings
            .iter()
            .filter(|finding| finding.kind == NetworkAnomalyKind::HighThroughput)
            .collect::<Vec<_>>();
        assert_eq!(throughput_findings.len(), 1);
        assert_eq!(throughput_findings[0].evidence_event_ids, vec![100, 101]);
        assert_eq!(throughput_findings[0].observed_value, 100_000);
        assert_eq!(throughput_findings[0].threshold, 50_000);
    }

    #[test]
    fn throughput_is_not_claimed_when_all_observations_share_timestamp() {
        let mut first = event(1, NetworkEventKind::Transmit, Some(30));
        first.bytes = Some(60_000);
        first.direction = NetworkDirection::Transmit;
        let mut second = event(1, NetworkEventKind::Transmit, Some(31));
        second.bytes = Some(60_000);
        second.direction = NetworkDirection::Transmit;
        let events = vec![first, second];
        let mut tracker = ConnectionTracker::new("trace-1");
        for network_event in &events {
            tracker.observe(network_event);
        }
        let findings = analyze_network_events(
            &events,
            &tracker,
            &NetworkAnalysisConfig {
                throughput_bytes_per_second_threshold: 1,
                ..NetworkAnalysisConfig::default()
            },
            &CancellationToken::default(),
        )
        .unwrap();
        assert!(
            findings
                .iter()
                .all(|finding| finding.kind != NetworkAnomalyKind::HighThroughput)
        );
    }

    #[test]
    fn process_connection_burst_requires_resolved_process_instance() {
        let mut events = (0..4)
            .map(|second| event(second, NetworkEventKind::Attempt, Some(second + 1)))
            .collect::<Vec<_>>();
        for (index, network_event) in events.iter_mut().enumerate() {
            network_event.process_attribution = ProcessAttribution::Resolved {
                process_instance_id: if index < 2 { "process-a" } else { "process-b" }.to_owned(),
                method: AttributionMethod::ProcessIdAndLifetime,
            };
        }
        let mut tracker = ConnectionTracker::new("trace-1");
        for network_event in &events {
            tracker.observe(network_event);
        }
        let findings = analyze_network_events(
            &events,
            &tracker,
            &NetworkAnalysisConfig {
                connection_burst_threshold: 100,
                process_connection_burst_threshold: 2,
                failure_burst_threshold: 100,
                reset_burst_threshold: 100,
                throughput_bytes_per_second_threshold: u64::MAX,
                ..NetworkAnalysisConfig::default()
            },
            &CancellationToken::default(),
        )
        .unwrap();
        let process_findings = findings
            .iter()
            .filter(|finding| finding.kind == NetworkAnomalyKind::ProcessConnectionBurst)
            .collect::<Vec<_>>();
        assert_eq!(process_findings.len(), 2);
        assert!(
            process_findings
                .iter()
                .all(|finding| finding.evidence_event_ids.len() >= 2)
        );
    }

    #[test]
    fn temporal_association_explicitly_rejects_causal_interpretation() {
        let association = TemporalAssociation::non_causal(
            "system CPU utilization",
            UNIX_EPOCH,
            UNIX_EPOCH + Duration::from_secs(1),
            vec![1, 2],
        );
        assert!(
            association
                .explanation
                .contains("does not establish causation")
        );
    }

    #[test]
    fn timeout_burst_retains_source_event_evidence_and_kinds() {
        let mut events = (0..3)
            .map(|second| event(second, NetworkEventKind::Timeout, Some(second + 1)))
            .collect::<Vec<_>>();
        events[0].timeout_kind = Some(TimeoutKind::Retransmission);
        events[1].timeout_kind = Some(TimeoutKind::KeepAlive);
        events[2].timeout_kind = Some(TimeoutKind::Disconnect);
        let mut tracker = ConnectionTracker::new("trace-1");
        for network_event in &events {
            tracker.observe(network_event);
        }
        let findings = analyze_network_events(
            &events,
            &tracker,
            &NetworkAnalysisConfig {
                timeout_burst_threshold: 3,
                ..NetworkAnalysisConfig::default()
            },
            &CancellationToken::default(),
        )
        .unwrap();
        assert!(findings.iter().any(|finding| {
            finding.kind == NetworkAnomalyKind::TimeoutBurst
                && finding.evidence_event_ids == vec![100, 101, 102]
        }));
        assert!(events.iter().all(|event| event.timeout_kind.is_some()));
    }

    #[test]
    fn temporal_metric_overlap_is_attached_as_non_causal_evidence() {
        let events = vec![event(2, NetworkEventKind::Reset, Some(7))];
        let mut tracker = ConnectionTracker::new("trace-1");
        for network_event in &events {
            tracker.observe(network_event);
        }
        let mut findings = analyze_network_events(
            &events,
            &tracker,
            &NetworkAnalysisConfig {
                reset_burst_threshold: 1,
                ..NetworkAnalysisConfig::default()
            },
            &CancellationToken::default(),
        )
        .unwrap();
        attach_temporal_evidence(
            &mut findings,
            &[TemporalEvidence {
                label: "system CPU utilization".to_owned(),
                start: UNIX_EPOCH + Duration::from_secs(1),
                end: UNIX_EPOCH + Duration::from_secs(3),
                source_evidence_ids: vec![400],
            }],
        );
        assert_eq!(findings[0].temporal_associations.len(), 1);
        assert!(
            findings[0].temporal_associations[0]
                .explanation
                .contains("does not establish causation")
        );
    }

    #[test]
    fn cancelled_analysis_returns_without_partial_success() {
        let events = (0..10)
            .map(|second| event(second, NetworkEventKind::Attempt, Some(second + 1)))
            .collect::<Vec<_>>();
        let mut tracker = ConnectionTracker::new("trace-1");
        for network_event in &events {
            tracker.observe(network_event);
        }
        let token = CancellationToken::default();
        token.cancel();
        let error = analyze_network_events(
            &events,
            &tracker,
            &NetworkAnalysisConfig {
                connection_burst_threshold: 1,
                ..NetworkAnalysisConfig::default()
            },
            &token,
        )
        .unwrap_err();
        assert_eq!(error, NetworkAnalysisError::Cancelled);
    }

    fn transmit_event(timestamp: SystemTime, source_event_id: u64, bytes: u64) -> NetworkEvent {
        let mut event = NetworkEvent::new(
            NetworkProvider::kernel_network(),
            timestamp,
            NetworkEventKind::Transmit,
        );
        event.source_event_id = Some(source_event_id);
        event.bytes = Some(bytes);
        event.direction = NetworkDirection::Transmit;
        event.connection_source_key = Some(1);
        event
    }

    fn throughput_config(
        window: Duration,
        throughput_bytes_per_second_threshold: u64,
    ) -> NetworkAnalysisConfig {
        NetworkAnalysisConfig {
            window,
            connection_burst_threshold: usize::MAX,
            process_connection_burst_threshold: usize::MAX,
            failure_burst_threshold: usize::MAX,
            timeout_burst_threshold: usize::MAX,
            reset_burst_threshold: usize::MAX,
            throughput_bytes_per_second_threshold,
        }
    }

    #[test]
    fn dense_sustained_throughput_coalesces_overlapping_windows_into_one_finding() {
        let bytes_per_event = 64 * 1024;
        let events = (0..1_000_u64)
            .map(|index| {
                transmit_event(
                    UNIX_EPOCH + Duration::from_millis(index * 5),
                    index + 1,
                    bytes_per_event,
                )
            })
            .collect::<Vec<_>>();
        let mut tracker = ConnectionTracker::new("trace-1");
        for network_event in &events {
            tracker.observe(network_event);
        }
        let findings = analyze_network_events(
            &events,
            &tracker,
            &throughput_config(Duration::from_secs(1), 1_000_000),
            &CancellationToken::default(),
        )
        .unwrap();
        let throughput_findings = findings
            .iter()
            .filter(|finding| finding.kind == NetworkAnomalyKind::HighThroughput)
            .collect::<Vec<_>>();
        assert_eq!(throughput_findings.len(), 1);
        let finding = throughput_findings[0];
        assert_eq!(finding.threshold, 1_000_000);
        // A one-second window holds 201 events spaced 5 ms apart. The
        // representative window is the largest-volume qualifying window.
        assert_eq!(finding.evidence_event_ids.len(), 201);
        assert_eq!(finding.evidence_event_ids, (1..=201).collect::<Vec<_>>());
        assert_eq!(finding.observed_value, 201 * bytes_per_event);
        assert!(finding.observed_value >= finding.threshold);
        assert_eq!(finding.start, UNIX_EPOCH + Duration::from_millis(0));
        assert_eq!(finding.end, UNIX_EPOCH + Duration::from_millis(1_000));
        assert_eq!(finding.connection_ids.len(), 1);
        assert!(
            finding
                .evidence_description
                .contains("bytes-per-second threshold")
        );
    }

    #[test]
    fn throughput_episodes_separated_by_more_than_the_window_keep_exact_evidence() {
        let events = vec![
            transmit_event(UNIX_EPOCH, 1, 0),
            transmit_event(UNIX_EPOCH + Duration::from_secs(1), 2, 1_000),
            transmit_event(UNIX_EPOCH + Duration::from_secs(10), 3, 0),
            transmit_event(UNIX_EPOCH + Duration::from_secs(11), 4, 1_000),
        ];
        let mut tracker = ConnectionTracker::new("trace-1");
        for network_event in &events {
            tracker.observe(network_event);
        }
        let findings = analyze_network_events(
            &events,
            &tracker,
            &throughput_config(Duration::from_secs(1), 100),
            &CancellationToken::default(),
        )
        .unwrap();
        let throughput_findings = findings
            .iter()
            .filter(|finding| finding.kind == NetworkAnomalyKind::HighThroughput)
            .collect::<Vec<_>>();
        assert_eq!(throughput_findings.len(), 2);
        assert_eq!(throughput_findings[0].evidence_event_ids, vec![1, 2]);
        assert_eq!(throughput_findings[1].evidence_event_ids, vec![3, 4]);
        assert_eq!(throughput_findings[0].observed_value, 1_000);
        assert_eq!(throughput_findings[1].observed_value, 1_000);
        assert!(throughput_findings[0].start < throughput_findings[1].start);
    }

    #[test]
    fn throughput_findings_are_capped_with_explicit_truncation() {
        let mut events = Vec::new();
        for index in 0..130_u64 {
            let base = index * 3_000;
            events.push(transmit_event(
                UNIX_EPOCH + Duration::from_millis(base),
                base + 1,
                0,
            ));
            events.push(transmit_event(
                UNIX_EPOCH + Duration::from_millis(base + 1_000),
                base + 2,
                1_000,
            ));
        }
        let mut tracker = ConnectionTracker::new("trace-1");
        for network_event in &events {
            tracker.observe(network_event);
        }
        let findings = analyze_network_events(
            &events,
            &tracker,
            &throughput_config(Duration::from_millis(1_000), 100),
            &CancellationToken::default(),
        )
        .unwrap();
        let throughput_findings = findings
            .iter()
            .filter(|finding| finding.kind == NetworkAnomalyKind::HighThroughput)
            .collect::<Vec<_>>();
        assert_eq!(throughput_findings.len(), MAX_THROUGHPUT_ANOMALIES);
        let last = throughput_findings
            .last()
            .expect("capped findings are nonempty");
        assert!(
            last.evidence_description
                .contains("2 additional qualifying throughput episode(s)")
        );
        assert!(
            last.evidence_description
                .contains("truncated by the per-rule cap")
        );
        assert!(last.evidence_description.contains("128 findings"));
    }

    #[test]
    fn oversized_throughput_evidence_is_truncated_explicitly() {
        let event_count = MAX_THROUGHPUT_EVIDENCE_EVENT_IDS as u64 + 1;
        let events = (0..event_count)
            .map(|index| {
                transmit_event(
                    UNIX_EPOCH + Duration::from_micros(index * 50),
                    index + 1,
                    1_024,
                )
            })
            .collect::<Vec<_>>();
        let mut tracker = ConnectionTracker::new("trace-1");
        for network_event in &events {
            tracker.observe(network_event);
        }
        let findings = analyze_network_events(
            &events,
            &tracker,
            &throughput_config(Duration::from_secs(1), 1),
            &CancellationToken::default(),
        )
        .unwrap();
        let throughput_findings = findings
            .iter()
            .filter(|finding| finding.kind == NetworkAnomalyKind::HighThroughput)
            .collect::<Vec<_>>();
        assert_eq!(throughput_findings.len(), 1);
        let finding = throughput_findings[0];
        assert_eq!(
            finding.evidence_event_ids.len(),
            MAX_THROUGHPUT_EVIDENCE_EVENT_IDS
        );
        assert_eq!(finding.evidence_event_ids.first(), Some(&1));
        assert_eq!(finding.evidence_event_ids.last(), Some(&10_000));
        assert!(finding.observed_value >= finding.threshold);
        assert!(
            finding
                .evidence_description
                .contains("truncated to the first 10000 of 10001 exact source events")
        );
    }
}
