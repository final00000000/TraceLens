//! Evidence-bounded system issue localization and candidate ranking.
//!
//! This module converts persisted P11 rule reports into a unified diagnostic
//! case. It ranks observed signals by evidence strength and collection quality.
//! A ranking is not a claim that one observation caused another.

use std::collections::{BTreeMap, BTreeSet};
use std::time::SystemTime;

use serde::{Deserialize, Serialize};

use crate::rules::{
    DIAGNOSTIC_RUN_REPORT_SCHEMA_VERSION, DiagnosticRunReport, DiagnosticSourceCoverage,
    DiagnosticSourceState, ObservationKind, RuleDataSource, RuleExecutionState, RuleObservation,
};
use crate::{ConfidenceLevel, EvidenceReference, Severity, TimeRange};

pub const ROOT_CAUSE_SCHEMA_VERSION: u32 = 1;
pub const ROOT_CAUSE_ALGORITHM_VERSION: &str = "evidence-ranking-v1";
pub const MAX_DIAGNOSTIC_FINDINGS: usize = 10_000;
pub const MAX_DIAGNOSTIC_EVIDENCE_PER_FINDING: usize = 10_000;
pub const MAX_DIAGNOSTIC_EVIDENCE_TOTAL: usize = 100_000;
pub const MAX_DIAGNOSTIC_SOURCE_OBSERVATIONS: usize = 100_000;

/// The diagnostic scenario represented by a saved task.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticCaseType {
    SystemStall,
    CpuAnomaly,
    DiskIoAnomaly,
    MemoryGrowth,
    SlowApplicationStart,
    NetworkAnomaly,
    FrequentFileActivity,
    Other(String),
}

impl DiagnosticCaseType {
    fn from_scenario_id(value: &str) -> Self {
        match value {
            "system-stall" => Self::SystemStall,
            "cpu-anomaly" => Self::CpuAnomaly,
            "disk-io-anomaly" => Self::DiskIoAnomaly,
            "memory-growth" => Self::MemoryGrowth,
            "slow-application-start" => Self::SlowApplicationStart,
            "network-anomaly" => Self::NetworkAnomaly,
            "frequent-file-access" => Self::FrequentFileActivity,
            other => Self::Other(other.to_owned()),
        }
    }
}

/// An exact, navigable reference to persisted source evidence.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DiagnosticEvidenceReference {
    StoredEvent {
        session_id: i64,
        event_id: i64,
    },
    StoredMetric {
        monitor_run_id: i64,
        metric_id: i64,
    },
    StoredFileActivity {
        session_id: Option<i64>,
        activity_id: i64,
    },
    StoredNetworkEvent {
        session_id: i64,
        network_event_id: i64,
    },
    ProcessInstance {
        session_id: i64,
        process_instance_id: String,
    },
    Relation {
        session_id: i64,
        relation_id: String,
    },
    RuleExecution {
        task_id: i64,
        rule_id: String,
        version: u32,
    },
}

/// Stable process identity. PID-only identity is deliberately not represented.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct DiagnosticProcessReference {
    pub session_id: i64,
    pub process_instance_id: String,
    pub pid: u32,
}

/// Evidence source labels are kept distinct even when timestamps overlap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticEvidenceSource {
    ProcessEvents,
    SystemMetrics,
    FileEvents,
    NetworkEvents,
    ProcessCorrelation,
    RuleEngine,
    Unknown,
}

/// Describes how a record participates in the analysis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceRole {
    DirectObservation,
    RuleMatch,
    CounterEvidence,
    Context,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticEvidence {
    pub reference: DiagnosticEvidenceReference,
    pub source: DiagnosticEvidenceSource,
    /// Exact source-row time is optional. Rule reports retain a match window,
    /// not necessarily the timestamp of each individual row.
    pub timestamp: Option<SystemTime>,
    pub detail: String,
    pub role: EvidenceRole,
    pub process_instance: Option<DiagnosticProcessReference>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticFinding {
    pub finding_id: String,
    pub rule_id: String,
    pub rule_version: u32,
    pub title: String,
    pub summary: String,
    pub severity: Severity,
    pub time_range: TimeRange,
    pub evidence: Vec<DiagnosticEvidence>,
    pub involved_processes: Vec<DiagnosticProcessReference>,
    pub limitations: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CauseEvidenceLevel {
    DirectEvidence,
    StrongCorrelation,
    TemporalCorrelation,
    Inference,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidateCause {
    pub candidate_id: String,
    /// Describes an observed signal or a cautious interpretation. It must not
    /// be phrased as a confirmed causal mechanism without direct proof.
    pub description: String,
    pub process: Option<DiagnosticProcessReference>,
    pub supporting_finding_ids: Vec<String>,
    /// Other sources with overlapping finding windows. These remain context
    /// unless a stable process identity independently joins them.
    pub temporally_overlapping_sources: Vec<DiagnosticEvidenceSource>,
    pub shared_process_evidence: bool,
    pub evidence_references: Vec<DiagnosticEvidenceReference>,
    pub counter_evidence: Vec<String>,
    pub evidence_level: CauseEvidenceLevel,
    /// Bounded ordinal support score, not a probability of causation.
    pub support_score: u8,
    pub ranking_reasons: Vec<String>,
    pub time_range: TimeRange,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticTimelineEntry {
    pub timestamp: SystemTime,
    pub finding_id: String,
    pub title: String,
    pub evidence_references: Vec<DiagnosticEvidenceReference>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticTimeline {
    pub interval: TimeRange,
    pub entries: Vec<DiagnosticTimelineEntry>,
}

/// One explainable issue assembled from persisted rule findings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticCase {
    pub case_id: String,
    pub case_type: DiagnosticCaseType,
    pub start_time: SystemTime,
    pub end_time: SystemTime,
    pub severity: Severity,
    pub affected_processes: Vec<DiagnosticProcessReference>,
    pub related_metrics: Vec<DiagnosticEvidenceReference>,
    pub related_events: Vec<DiagnosticEvidenceReference>,
    pub related_relations: Vec<DiagnosticEvidenceReference>,
    pub candidate_causes: Vec<CandidateCause>,
    pub findings: Vec<DiagnosticFinding>,
    pub evidence: Vec<DiagnosticEvidence>,
    /// Evidence sufficiency for the reported observations, not a causal
    /// probability or a guarantee that the trace contains every event.
    pub confidence: ConfidenceLevel,
    pub source_coverage: Vec<DiagnosticSourceCoverage>,
    pub limitations: Vec<String>,
    pub recommendations: Vec<String>,
}

/// Root-cause analysis output with a stable algorithm version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticReport {
    pub schema_version: u32,
    pub algorithm_version: String,
    pub task_id: i64,
    pub scenario_id: String,
    pub interval: TimeRange,
    pub cases: Vec<DiagnosticCase>,
    pub timeline: DiagnosticTimeline,
    pub limitations: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RootCauseError {
    InvalidInput(String),
    ResourceLimit {
        resource: &'static str,
        observed: usize,
    },
}

impl std::fmt::Display for RootCauseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidInput(message) => write!(f, "invalid diagnostic report: {message}"),
            Self::ResourceLimit { resource, observed } => write!(
                f,
                "diagnostic {resource} count {observed} exceeds the supported limit"
            ),
        }
    }
}

impl std::error::Error for RootCauseError {}

/// Build a P15 case from a stored P11 rule report. Only references retained by
/// the report are carried forward. This adapter does not query SQLite or infer
/// process identities that the P11 report did not preserve.
pub fn analyze_rule_report(
    report: &DiagnosticRunReport,
    session_id: Option<i64>,
    monitor_run_id: Option<i64>,
) -> Result<DiagnosticReport, RootCauseError> {
    analyze_rule_report_with_observations(
        report,
        session_id,
        monitor_run_id,
        &[],
        &report.source_coverage,
    )
}

/// Build cases from a saved P11 report and additional bounded source
/// observations queried by the host. The host supplies source coverage and
/// exact row references. No data is synthesized when a source is missing.
pub fn analyze_rule_report_with_observations(
    report: &DiagnosticRunReport,
    session_id: Option<i64>,
    monitor_run_id: Option<i64>,
    observations: &[RuleObservation],
    observed_coverage: &[DiagnosticSourceCoverage],
) -> Result<DiagnosticReport, RootCauseError> {
    validate_report(report, session_id, monitor_run_id)?;
    validate_observations(&report.interval, observations)?;
    let source_coverage = merge_coverage(&report.source_coverage, observed_coverage);
    let observation_by_reference: BTreeMap<_, _> = observations
        .iter()
        .map(|observation| (observation.evidence.clone(), observation))
        .collect();

    let mut findings = Vec::new();
    let mut total_evidence = 0usize;
    for execution in &report.executions {
        if execution.state != RuleExecutionState::Matched {
            continue;
        }
        for (index, matched) in execution.matches.iter().enumerate() {
            if findings.len() >= MAX_DIAGNOSTIC_FINDINGS {
                return Err(RootCauseError::ResourceLimit {
                    resource: "finding",
                    observed: findings.len().saturating_add(1),
                });
            }
            if matched.evidence_references.len() > MAX_DIAGNOSTIC_EVIDENCE_PER_FINDING {
                return Err(RootCauseError::ResourceLimit {
                    resource: "evidence references per finding",
                    observed: matched.evidence_references.len(),
                });
            }
            total_evidence = total_evidence.saturating_add(matched.evidence_references.len());
            if total_evidence > MAX_DIAGNOSTIC_EVIDENCE_TOTAL {
                return Err(RootCauseError::ResourceLimit {
                    resource: "total evidence reference",
                    observed: total_evidence,
                });
            }
            if matched.time_range.end < matched.time_range.start
                || matched.time_range.start < report.interval.start
                || matched.time_range.end > report.interval.end
            {
                return Err(RootCauseError::InvalidInput(format!(
                    "rule {} contains a match outside the saved task interval",
                    execution.rule_id
                )));
            }
            let mut evidence = Vec::with_capacity(matched.evidence_references.len());
            let mut limitations = Vec::new();
            let mut involved_processes = BTreeSet::new();
            for reference in &matched.evidence_references {
                match map_reference(reference, session_id, monitor_run_id) {
                    Some((mapped_reference, source)) => {
                        let observation = observation_by_reference.get(reference).copied();
                        let process_instance = observation
                            .and_then(|observation| match &observation.kind {
                                ObservationKind::Event {
                                    process_id,
                                    process_instance_id,
                                    ..
                                }
                                | ObservationKind::Metric {
                                    process_id,
                                    process_instance_id,
                                    ..
                                } => (*process_id).zip(process_instance_id.as_deref()),
                            })
                            .and_then(|(pid, process_instance_id)| {
                                let process_session_id = match &mapped_reference {
                                    DiagnosticEvidenceReference::StoredEvent {
                                        session_id, ..
                                    }
                                    | DiagnosticEvidenceReference::StoredNetworkEvent {
                                        session_id,
                                        ..
                                    } => Some(*session_id),
                                    DiagnosticEvidenceReference::StoredFileActivity {
                                        session_id,
                                        ..
                                    } => *session_id,
                                    DiagnosticEvidenceReference::StoredMetric { .. } => session_id,
                                    _ => None,
                                }?;
                                Some(DiagnosticProcessReference {
                                    session_id: process_session_id,
                                    process_instance_id: process_instance_id.to_owned(),
                                    pid,
                                })
                            });
                        if let Some(process) = &process_instance {
                            involved_processes.insert(process.clone());
                        }
                        evidence.push(DiagnosticEvidence {
                            reference: mapped_reference,
                            source,
                            timestamp: observation.map(|item| item.timestamp),
                            detail: matched.explanation.clone(),
                            role: EvidenceRole::DirectObservation,
                            process_instance,
                        });
                    }
                    None => limitations.push(format!(
                        "A {} reference could not be resolved to a navigable stored row.",
                        evidence_source_name(reference)
                    )),
                }
            }
            if evidence.is_empty() {
                limitations.push(
                    "The matched rule did not retain a resolvable source-row reference.".to_owned(),
                );
            }
            findings.push(DiagnosticFinding {
                finding_id: format!("{}:v{}:{index}", execution.rule_id, execution.rule_version),
                rule_id: execution.rule_id.clone(),
                rule_version: execution.rule_version,
                title: execution.rule_id.clone(),
                summary: matched.explanation.clone(),
                severity: execution.severity,
                time_range: matched.time_range.clone(),
                evidence,
                involved_processes: involved_processes.into_iter().collect(),
                limitations,
            });
        }
    }

    let mut additional_findings =
        detect_supported_signals(observations, session_id, monitor_run_id, &findings)?;
    for finding in &additional_findings {
        total_evidence = total_evidence.saturating_add(finding.evidence.len());
    }
    if total_evidence > MAX_DIAGNOSTIC_EVIDENCE_TOTAL {
        return Err(RootCauseError::ResourceLimit {
            resource: "total evidence reference",
            observed: total_evidence,
        });
    }
    findings.append(&mut additional_findings);

    let finding_count = findings.len();
    let mut case = build_case(report, &source_coverage, findings)?;
    rank_candidate_causes(&mut case);
    let timeline = build_timeline(&report.interval, &case.findings);
    let mut limitations = case.limitations.clone();
    limitations.extend(report.notes.iter().cloned());
    limitations.sort();
    limitations.dedup();

    if finding_count == 0 {
        limitations.push(
            "No rule matched in this saved task. This is not evidence that the system had no issue."
                .to_owned(),
        );
    }

    Ok(DiagnosticReport {
        schema_version: ROOT_CAUSE_SCHEMA_VERSION,
        algorithm_version: ROOT_CAUSE_ALGORITHM_VERSION.to_owned(),
        task_id: report.task_id,
        scenario_id: report.scenario_id.clone(),
        interval: report.interval.clone(),
        cases: vec![case],
        timeline,
        limitations,
    })
}

fn validate_report(
    report: &DiagnosticRunReport,
    session_id: Option<i64>,
    monitor_run_id: Option<i64>,
) -> Result<(), RootCauseError> {
    if report.schema_version != DIAGNOSTIC_RUN_REPORT_SCHEMA_VERSION {
        return Err(RootCauseError::InvalidInput(format!(
            "unsupported saved rule report schema version {}",
            report.schema_version
        )));
    }
    if report.task_id <= 0 {
        return Err(RootCauseError::InvalidInput(
            "task ID must be positive".to_owned(),
        ));
    }
    if report.interval.end < report.interval.start {
        return Err(RootCauseError::InvalidInput(
            "report interval end precedes its start".to_owned(),
        ));
    }
    if session_id.is_some_and(|id| id <= 0) || monitor_run_id.is_some_and(|id| id <= 0) {
        return Err(RootCauseError::InvalidInput(
            "session and monitor run IDs must be positive when supplied".to_owned(),
        ));
    }
    Ok(())
}

fn validate_observations(
    interval: &TimeRange,
    observations: &[RuleObservation],
) -> Result<(), RootCauseError> {
    if observations.len() > MAX_DIAGNOSTIC_SOURCE_OBSERVATIONS {
        return Err(RootCauseError::ResourceLimit {
            resource: "source observation",
            observed: observations.len(),
        });
    }
    for observation in observations {
        if observation.timestamp < interval.start || observation.timestamp > interval.end {
            return Err(RootCauseError::InvalidInput(
                "source observation is outside the saved task interval".to_owned(),
            ));
        }
        let reference_matches_source = matches!(
            (observation.source, &observation.evidence),
            (
                RuleDataSource::ProcessEvents,
                EvidenceReference::StoredEvent { .. }
            ) | (
                RuleDataSource::FileEvents,
                EvidenceReference::StoredFileActivity { .. }
            ) | (
                RuleDataSource::NetworkEvents,
                EvidenceReference::StoredNetworkEvent { .. }
            ) | (
                RuleDataSource::SystemMetrics,
                EvidenceReference::MetricSample { .. }
            )
        );
        if !reference_matches_source {
            return Err(RootCauseError::InvalidInput(
                "source observation kind does not match its stored evidence reference".to_owned(),
            ));
        }
        let (process_id, process_instance_id) = match &observation.kind {
            ObservationKind::Event {
                process_id,
                process_instance_id,
                ..
            }
            | ObservationKind::Metric {
                process_id,
                process_instance_id,
                ..
            } => (*process_id, process_instance_id.as_deref()),
        };
        if process_instance_id
            .is_some_and(|identity| identity.trim().is_empty() || identity.len() > 256)
            || (process_instance_id.is_some() && process_id.is_none())
        {
            return Err(RootCauseError::InvalidInput(
                "process-instance observation identity must be bounded and include a PID"
                    .to_owned(),
            ));
        }
        if let ObservationKind::Metric { value, .. } = observation.kind
            && !value.is_finite()
        {
            return Err(RootCauseError::InvalidInput(
                "source metric contains a non-finite value".to_owned(),
            ));
        }
    }
    Ok(())
}

fn merge_coverage(
    saved: &[DiagnosticSourceCoverage],
    observed: &[DiagnosticSourceCoverage],
) -> Vec<DiagnosticSourceCoverage> {
    let mut merged: BTreeMap<RuleDataSource, DiagnosticSourceCoverage> = BTreeMap::new();
    for coverage in saved.iter().chain(observed) {
        merged
            .entry(coverage.source)
            .and_modify(|existing| {
                existing.state = merge_coverage_state(existing.state, coverage.state);
                existing.observed_records =
                    existing.observed_records.max(coverage.observed_records);
                existing.losses_reported = existing.losses_reported.max(coverage.losses_reported);
                existing.query_limit_reached |= coverage.query_limit_reached;
                if !coverage.explanation.is_empty()
                    && !existing.explanation.contains(&coverage.explanation)
                {
                    existing.explanation.push_str(" P15 query: ");
                    existing.explanation.push_str(&coverage.explanation);
                }
            })
            .or_insert_with(|| coverage.clone());
    }
    merged.into_values().collect()
}

fn merge_coverage_state(
    left: DiagnosticSourceState,
    right: DiagnosticSourceState,
) -> DiagnosticSourceState {
    use DiagnosticSourceState as State;
    match (left, right) {
        (State::Partial, _) | (_, State::Partial) => State::Partial,
        (State::Unavailable, State::Available) | (State::Available, State::Unavailable) => {
            State::Partial
        }
        (State::Unavailable, _) | (_, State::Unavailable) => State::Unavailable,
        (State::NotRequested, State::Available) | (State::Available, State::NotRequested) => {
            State::Partial
        }
        (State::NotRequested, State::NotRequested) => State::NotRequested,
        (State::Available, State::Available) => State::Available,
    }
}

fn detect_supported_signals(
    observations: &[RuleObservation],
    session_id: Option<i64>,
    monitor_run_id: Option<i64>,
    existing_findings: &[DiagnosticFinding],
) -> Result<Vec<DiagnosticFinding>, RootCauseError> {
    let existing_rules: BTreeSet<_> = existing_findings
        .iter()
        .map(|finding| finding.rule_id.as_str())
        .collect();
    let mut findings = Vec::new();
    let mut metrics: BTreeMap<(String, Option<String>), Vec<&RuleObservation>> = BTreeMap::new();
    for observation in observations {
        if observation.source == RuleDataSource::SystemMetrics
            && let ObservationKind::Metric {
                metric_type,
                process_instance_id,
                ..
            } = &observation.kind
        {
            metrics
                .entry((metric_type.clone(), process_instance_id.clone()))
                .or_default()
                .push(observation);
        }
    }
    for samples in metrics.values_mut() {
        samples.sort_by_key(|item| item.timestamp);
    }

    detect_metric_thresholds(
        &metrics,
        &existing_rules,
        &mut findings,
        session_id,
        monitor_run_id,
        existing_findings.len(),
    )?;
    detect_sustained_cpu(
        &metrics,
        &existing_rules,
        &mut findings,
        session_id,
        monitor_run_id,
        existing_findings.len(),
    )?;
    detect_memory_pressure(
        observations,
        &existing_rules,
        &mut findings,
        session_id,
        monitor_run_id,
        existing_findings.len(),
    )?;
    detect_memory_growth(
        &metrics,
        &existing_rules,
        &mut findings,
        session_id,
        monitor_run_id,
        existing_findings.len(),
    )?;
    detect_event_bursts(
        observations,
        &existing_rules,
        &mut findings,
        session_id,
        monitor_run_id,
        existing_findings.len(),
    )?;
    detect_slow_start_activity(
        observations,
        &existing_rules,
        &mut findings,
        session_id,
        monitor_run_id,
        existing_findings.len(),
    )?;
    Ok(findings)
}

fn detect_metric_thresholds(
    metric_groups: &BTreeMap<(String, Option<String>), Vec<&RuleObservation>>,
    existing_rules: &BTreeSet<&str>,
    findings: &mut Vec<DiagnosticFinding>,
    session_id: Option<i64>,
    monitor_run_id: Option<i64>,
    existing_finding_count: usize,
) -> Result<(), RootCauseError> {
    let thresholds = [
        (
            "system_cpu_utilization_percent",
            95.0,
            "tracelens.p15.system-cpu-high",
            "High system CPU utilization",
            Severity::Warning,
            "%",
        ),
        (
            "process_cpu_utilization_percent",
            90.0,
            "tracelens.p15.process-cpu-high",
            "High process CPU utilization",
            Severity::Warning,
            "%",
        ),
        (
            "disk_average_read_response_milliseconds",
            50.0,
            "tracelens.p15.disk-read-latency-high",
            "Elevated sampled disk read response time",
            Severity::Warning,
            "ms",
        ),
        (
            "disk_average_write_response_milliseconds",
            50.0,
            "tracelens.p15.disk-write-latency-high",
            "Elevated sampled disk write response time",
            Severity::Warning,
            "ms",
        ),
        (
            "disk_queue_length",
            2.0,
            "tracelens.p15.disk-queue-high",
            "Elevated sampled disk queue length",
            Severity::Warning,
            "requests",
        ),
        (
            "disk_read_bytes_per_second",
            100_000_000.0,
            "tracelens.p15.disk-read-throughput-high",
            "High sampled disk read throughput",
            Severity::Warning,
            "bytes/second",
        ),
        (
            "disk_read_operations_per_second",
            1_000.0,
            "tracelens.p15.disk-read-iops-high",
            "High sampled disk read IOPS",
            Severity::Warning,
            "operations/second",
        ),
        (
            "disk_write_operations_per_second",
            1_000.0,
            "tracelens.p15.disk-write-iops-high",
            "High sampled disk write IOPS",
            Severity::Warning,
            "operations/second",
        ),
        (
            "disk_write_bytes_per_second",
            100_000_000.0,
            "tracelens.p15.disk-write-throughput-high",
            "High sampled disk write throughput",
            Severity::Warning,
            "bytes/second",
        ),
        (
            "disk_active_percent",
            90.0,
            "tracelens.p15.disk-active-high",
            "High sampled disk active time",
            Severity::Warning,
            "%",
        ),
        (
            "process_io_read_bytes_per_second",
            100_000_000.0,
            "tracelens.p15.process-disk-read-high",
            "High process-level I/O read rate",
            Severity::Warning,
            "bytes/second",
        ),
        (
            "process_io_write_bytes_per_second",
            100_000_000.0,
            "tracelens.p15.process-disk-write-high",
            "High process-level I/O write rate",
            Severity::Warning,
            "bytes/second",
        ),
        (
            "network_total_download_bytes_per_second",
            100_000_000.0,
            "tracelens.p15.network-download-throughput-high",
            "High total network download throughput",
            Severity::Warning,
            "bytes/second",
        ),
        (
            "network_total_upload_bytes_per_second",
            100_000_000.0,
            "tracelens.p15.network-upload-throughput-high",
            "High total network upload throughput",
            Severity::Warning,
            "bytes/second",
        ),
        (
            "tcp_connection_count",
            1_000.0,
            "tracelens.p15.tcp-connection-count-high",
            "High sampled TCP connection count",
            Severity::Warning,
            "connections",
        ),
        (
            "process_tcp_connection_count",
            500.0,
            "tracelens.p15.process-tcp-connection-count-high",
            "High sampled process TCP connection count",
            Severity::Warning,
            "connections",
        ),
    ];
    for (metric_type, threshold, rule_id, title, severity, unit) in thresholds {
        if existing_rules.contains(rule_id) {
            continue;
        }
        for ((group_type, process_key), samples) in metric_groups {
            if group_type != metric_type
                || ((metric_type.starts_with("process_")) && process_key.is_none())
            {
                continue;
            }
            let matching: Vec<_> = samples
                .iter()
                .copied()
                .filter(|observation| {
                    matches!(
                        observation.kind,
                        ObservationKind::Metric { value, .. } if value >= threshold
                    )
                })
                .collect();
            if matching.is_empty() {
                continue;
            }
            let maximum = matching
                .iter()
                .filter_map(|observation| match observation.kind {
                    ObservationKind::Metric { value, .. } => Some(value),
                    ObservationKind::Event { .. } => None,
                })
                .fold(f64::NEG_INFINITY, f64::max);
            let summary = format!(
                "{} reached {:.2} {unit} (configured P15 threshold {:.2} {unit}); the measurement is an observed signal, not a causal explanation.",
                title, maximum, threshold
            );
            findings.push(finding_from_observations(
                rule_id,
                title,
                &summary,
                severity,
                &matching,
                session_id,
                monitor_run_id,
            )?);
            ensure_finding_limit(existing_finding_count.saturating_add(findings.len()))?;
        }
    }

    Ok(())
}

fn detect_memory_pressure(
    observations: &[RuleObservation],
    existing_rules: &BTreeSet<&str>,
    findings: &mut Vec<DiagnosticFinding>,
    session_id: Option<i64>,
    monitor_run_id: Option<i64>,
    existing_finding_count: usize,
) -> Result<(), RootCauseError> {
    let rule_id = "tracelens.p15.system-memory-pressure";
    if existing_rules.contains(rule_id) {
        return Ok(());
    }
    let mut memory_by_time: BTreeMap<
        SystemTime,
        (Option<&RuleObservation>, Option<&RuleObservation>),
    > = BTreeMap::new();
    for observation in observations {
        if observation.source != RuleDataSource::SystemMetrics {
            continue;
        }
        if let ObservationKind::Metric {
            metric_type,
            process_instance_id: None,
            ..
        } = &observation.kind
        {
            let entry = memory_by_time.entry(observation.timestamp).or_default();
            if metric_type == "physical_memory_total_bytes" {
                entry.0 = Some(observation);
            } else if metric_type == "physical_memory_used_bytes" {
                entry.1 = Some(observation);
            }
        }
    }
    let mut high: Vec<&RuleObservation> = Vec::new();
    let mut peak_ratio = 0.0f64;
    for (total, used) in memory_by_time.into_values() {
        if let (Some(total_observation), Some(used_observation)) = (total, used)
            && let (
                ObservationKind::Metric { value: total, .. },
                ObservationKind::Metric { value: used, .. },
            ) = (&total_observation.kind, &used_observation.kind)
            && *total > 0.0
            && *used / *total >= 0.95
        {
            peak_ratio = peak_ratio.max(*used / *total);
            high.push(total_observation);
            high.push(used_observation);
        }
    }
    if !high.is_empty() {
        let summary = format!(
            "System physical memory use reached {:.1}% of the sampled total. This is a pressure signal, not proof of process memory leakage.",
            peak_ratio * 100.0
        );
        findings.push(finding_from_observations(
            rule_id,
            "High sampled physical-memory use",
            &summary,
            Severity::Warning,
            &high,
            session_id,
            monitor_run_id,
        )?);
        ensure_finding_limit(existing_finding_count.saturating_add(findings.len()))?;
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct SustainedCpuRule {
    threshold: f64,
    rule_id: &'static str,
    title: &'static str,
}

const MIN_SUSTAINED_CPU_DURATION: std::time::Duration = std::time::Duration::from_secs(30);

fn detect_sustained_cpu(
    metric_groups: &BTreeMap<(String, Option<String>), Vec<&RuleObservation>>,
    existing_rules: &BTreeSet<&str>,
    findings: &mut Vec<DiagnosticFinding>,
    session_id: Option<i64>,
    monitor_run_id: Option<i64>,
    existing_finding_count: usize,
) -> Result<(), RootCauseError> {
    const MAX_SAMPLE_GAP: std::time::Duration = std::time::Duration::from_secs(5);
    for (metric_type, rule) in [
        (
            "system_cpu_utilization_percent",
            SustainedCpuRule {
                threshold: 95.0,
                rule_id: "tracelens.p15.system-cpu-sustained-high",
                title: "Sustained high system CPU utilization",
            },
        ),
        (
            "process_cpu_utilization_percent",
            SustainedCpuRule {
                threshold: 90.0,
                rule_id: "tracelens.p15.process-cpu-sustained-high",
                title: "Sustained high process CPU utilization",
            },
        ),
    ] {
        if existing_rules.contains(rule.rule_id) {
            continue;
        }
        for ((group_type, process_instance_id), samples) in metric_groups {
            if group_type != metric_type
                || (metric_type.starts_with("process_") && process_instance_id.is_none())
            {
                continue;
            }
            let mut run = Vec::new();
            let mut previous_timestamp = None;
            for sample in samples {
                let value = match sample.kind {
                    ObservationKind::Metric { value, .. } => value,
                    ObservationKind::Event { .. } => continue,
                };
                let gap = previous_timestamp.map(|previous| {
                    sample
                        .timestamp
                        .duration_since(previous)
                        .unwrap_or_default()
                });
                if value < rule.threshold || gap.is_some_and(|gap| gap > MAX_SAMPLE_GAP) {
                    if run.len() >= 3 {
                        emit_sustained_cpu_run(
                            &run,
                            rule,
                            session_id,
                            monitor_run_id,
                            findings,
                            existing_finding_count,
                        )?;
                    }
                    run.clear();
                }
                if value >= rule.threshold {
                    run.push(*sample);
                    previous_timestamp = Some(sample.timestamp);
                } else {
                    previous_timestamp = None;
                }
            }
            if run.len() >= 3 {
                emit_sustained_cpu_run(
                    &run,
                    rule,
                    session_id,
                    monitor_run_id,
                    findings,
                    existing_finding_count,
                )?;
            }
        }
    }
    Ok(())
}

fn emit_sustained_cpu_run(
    run: &[&RuleObservation],
    rule: SustainedCpuRule,
    session_id: Option<i64>,
    monitor_run_id: Option<i64>,
    findings: &mut Vec<DiagnosticFinding>,
    existing_finding_count: usize,
) -> Result<(), RootCauseError> {
    let (Some(first), Some(last)) = (run.first(), run.last()) else {
        return Ok(());
    };
    let duration = last
        .timestamp
        .duration_since(first.timestamp)
        .unwrap_or_default();
    if duration < MIN_SUSTAINED_CPU_DURATION {
        return Ok(());
    }
    let summary = format!(
        "{} remained at or above {:.1}% for {:.1} seconds across {} samples, with no observed sample gap over 5 seconds. This establishes a sustained utilization signal, not why CPU was used.",
        rule.title,
        rule.threshold,
        duration.as_secs_f64(),
        run.len()
    );
    findings.push(finding_from_observations(
        rule.rule_id,
        rule.title,
        &summary,
        Severity::Warning,
        run,
        session_id,
        monitor_run_id,
    )?);
    ensure_finding_limit(existing_finding_count.saturating_add(findings.len()))?;
    Ok(())
}

fn detect_memory_growth(
    metric_groups: &BTreeMap<(String, Option<String>), Vec<&RuleObservation>>,
    existing_rules: &BTreeSet<&str>,
    findings: &mut Vec<DiagnosticFinding>,
    session_id: Option<i64>,
    monitor_run_id: Option<i64>,
    existing_finding_count: usize,
) -> Result<(), RootCauseError> {
    for (metric_type, rule_id, title) in [
        (
            "process_working_set_bytes",
            "tracelens.p15.process-working-set-growth",
            "Sustained process working-set growth",
        ),
        (
            "process_private_bytes",
            "tracelens.p15.process-private-memory-growth",
            "Sustained process private-memory growth",
        ),
    ] {
        if existing_rules.contains(rule_id) {
            continue;
        }
        for ((group_type, process_instance_id), samples) in metric_groups {
            if group_type != metric_type || process_instance_id.is_none() || samples.len() < 3 {
                continue;
            }
            let Some(first) = samples.first().copied() else {
                continue;
            };
            let Some(last) = samples.last().copied() else {
                continue;
            };
            let (
                ObservationKind::Metric { value: initial, .. },
                ObservationKind::Metric {
                    value: final_value, ..
                },
            ) = (&first.kind, &last.kind)
            else {
                continue;
            };
            let delta = *final_value - *initial;
            let relative_growth = if *initial > 0.0 {
                delta / *initial
            } else if delta > 0.0 {
                1.0
            } else {
                0.0
            };
            const MIN_ABSOLUTE_GROWTH_BYTES: f64 = 64.0 * 1024.0 * 1024.0;
            if delta < MIN_ABSOLUTE_GROWTH_BYTES || relative_growth < 0.25 {
                continue;
            }
            let span = last
                .timestamp
                .duration_since(first.timestamp)
                .unwrap_or_default()
                .as_secs_f64();
            if span <= 0.0 {
                continue;
            }
            let observations = samples.to_vec();
            let summary = format!(
                "{} increased by {:.1} MiB ({:.1}%) across {} samples in {:.1} seconds. This is a measured growth trend and does not establish a memory leak.",
                title,
                delta / (1024.0 * 1024.0),
                relative_growth * 100.0,
                observations.len(),
                span
            );
            findings.push(finding_from_observations(
                rule_id,
                title,
                &summary,
                Severity::Warning,
                &observations,
                session_id,
                monitor_run_id,
            )?);
            ensure_finding_limit(existing_finding_count.saturating_add(findings.len()))?;
        }
    }
    Ok(())
}

fn detect_event_bursts(
    observations: &[RuleObservation],
    existing_rules: &BTreeSet<&str>,
    findings: &mut Vec<DiagnosticFinding>,
    session_id: Option<i64>,
    monitor_run_id: Option<i64>,
    existing_finding_count: usize,
) -> Result<(), RootCauseError> {
    let burst_rules = [
        (
            "process.start",
            10usize,
            "tracelens.p15.process-creation-burst",
            "Short-window process creation burst",
        ),
        (
            "network.connect_failed",
            10,
            "tracelens.p15.network-connect-failure-burst",
            "Short-window TCP connection failure burst",
        ),
        (
            "network.reset",
            10,
            "tracelens.p15.network-reset-burst",
            "Short-window TCP reset burst",
        ),
        (
            "network.reconnect",
            10,
            "tracelens.p15.network-reconnect-burst",
            "Short-window TCP reconnect burst",
        ),
        (
            "file.*",
            100,
            "tracelens.p15.file-activity-burst",
            "Short-window file activity burst",
        ),
    ];
    for (event_name, minimum, rule_id, title) in burst_rules {
        if existing_rules.contains(rule_id) {
            continue;
        }
        let mut matching: Vec<_> = observations
            .iter()
            .filter(|observation| {
                observation.source == source_for_event_name(event_name)
                    && matches!(&observation.kind, ObservationKind::Event { event_type, .. }
                        if if event_name == "file.*" { event_type.starts_with("file.") } else { event_type == event_name })
            })
            .collect();
        matching.sort_by_key(|observation| observation.timestamp);
        if matching.len() < minimum {
            continue;
        }
        let mut left = 0usize;
        let mut best: Option<(usize, usize)> = None;
        for right in 0..matching.len() {
            while matching[right]
                .timestamp
                .duration_since(matching[left].timestamp)
                .unwrap_or_default()
                > std::time::Duration::from_secs(60)
            {
                left += 1;
            }
            if right + 1 - left >= minimum
                && best.is_none_or(|(best_left, best_right)| {
                    right + 1 - left > best_right + 1 - best_left
                })
            {
                best = Some((left, right));
            }
        }
        let Some((start, end)) = best else {
            continue;
        };
        let burst = &matching[start..=end];
        let source_name = if event_name == "file.*" {
            "file activity"
        } else {
            event_name
        };
        let summary = format!(
            "Observed {} {} events in a 60-second window. This is an event-rate signal and does not by itself establish an application or system cause.",
            burst.len(),
            source_name
        );
        let selected: Vec<_> = burst.to_vec();
        findings.push(finding_from_observations(
            rule_id,
            title,
            &summary,
            Severity::Warning,
            &selected,
            session_id,
            monitor_run_id,
        )?);
        ensure_finding_limit(existing_finding_count.saturating_add(findings.len()))?;
    }
    Ok(())
}

fn source_for_event_name(event_name: &str) -> RuleDataSource {
    if event_name.starts_with("network.") {
        RuleDataSource::NetworkEvents
    } else if event_name.starts_with("file.") {
        RuleDataSource::FileEvents
    } else {
        RuleDataSource::ProcessEvents
    }
}

fn detect_slow_start_activity(
    observations: &[RuleObservation],
    existing_rules: &BTreeSet<&str>,
    findings: &mut Vec<DiagnosticFinding>,
    session_id: Option<i64>,
    monitor_run_id: Option<i64>,
    existing_finding_count: usize,
) -> Result<(), RootCauseError> {
    const MIN_STARTUP_ACTIVITY_DELAY: std::time::Duration = std::time::Duration::from_secs(5);
    let rule_id = "tracelens.p15.slow-first-observed-activity";
    if existing_rules.contains(rule_id) {
        return Ok(());
    }
    let mut starts: BTreeMap<(u32, String), &RuleObservation> = BTreeMap::new();
    for observation in observations {
        if observation.source != RuleDataSource::ProcessEvents {
            continue;
        }
        if let ObservationKind::Event {
            event_type,
            process_id: Some(process_id),
            process_instance_id: Some(process_instance_id),
            ..
        } = &observation.kind
            && event_type == "process.start"
        {
            starts.insert((*process_id, process_instance_id.clone()), observation);
        }
    }
    for ((process_id, process_instance_id), start) in starts {
        let first_activity = observations
            .iter()
            .filter(|observation| {
                matches!(
                    observation.source,
                    RuleDataSource::FileEvents | RuleDataSource::NetworkEvents
                ) && observation.timestamp > start.timestamp
                    && matches!(
                        &observation.kind,
                        ObservationKind::Event {
                            process_id: Some(observed_pid),
                            process_instance_id: Some(observed_instance),
                            ..
                        } if *observed_pid == process_id && observed_instance == &process_instance_id
                    )
            })
            .min_by_key(|observation| observation.timestamp);
        let Some(first_activity) = first_activity else {
            continue;
        };
        let Some(duration) = first_activity
            .timestamp
            .duration_since(start.timestamp)
            .ok()
        else {
            continue;
        };
        if duration < MIN_STARTUP_ACTIVITY_DELAY {
            continue;
        }
        let selected = vec![start, first_activity];
        let summary = format!(
            "The process's first observed associated file or TCP activity occurred {:.1} seconds after process creation. This is an observable activity interval, not application-ready time.",
            duration.as_secs_f64()
        );
        findings.push(finding_from_observations(
            rule_id,
            "Delayed first observed process activity",
            &summary,
            Severity::Warning,
            &selected,
            session_id,
            monitor_run_id,
        )?);
        ensure_finding_limit(existing_finding_count.saturating_add(findings.len()))?;
    }
    Ok(())
}

fn finding_from_observations(
    rule_id: &str,
    title: &str,
    summary: &str,
    severity: Severity,
    observations: &[&RuleObservation],
    session_id: Option<i64>,
    monitor_run_id: Option<i64>,
) -> Result<DiagnosticFinding, RootCauseError> {
    if observations.is_empty() {
        return Err(RootCauseError::InvalidInput(
            "cannot build a finding without source observations".to_owned(),
        ));
    }
    if observations.len() > MAX_DIAGNOSTIC_EVIDENCE_PER_FINDING {
        return Err(RootCauseError::ResourceLimit {
            resource: "evidence references per finding",
            observed: observations.len(),
        });
    }
    let mut evidence = Vec::new();
    let mut limitations = Vec::new();
    let mut involved_processes = BTreeSet::new();
    for observation in observations {
        let mapped_reference = map_reference(&observation.evidence, session_id, monitor_run_id);
        let (process_id, process_instance_id) = match &observation.kind {
            ObservationKind::Event {
                process_id,
                process_instance_id,
                ..
            }
            | ObservationKind::Metric {
                process_id,
                process_instance_id,
                ..
            } => (*process_id, process_instance_id.as_deref()),
        };
        let process_instance = mapped_reference.as_ref().and_then(|_| {
            process_id
                .zip(process_instance_id)
                .and_then(|(pid, process_instance_id)| {
                    session_id.map(|session_id| DiagnosticProcessReference {
                        session_id,
                        process_instance_id: process_instance_id.to_owned(),
                        pid,
                    })
                })
        });
        if let Some(process) = &process_instance {
            involved_processes.insert(process.clone());
        }
        if let Some((reference, source)) = mapped_reference {
            evidence.push(DiagnosticEvidence {
                reference,
                source,
                timestamp: Some(observation.timestamp),
                detail: summary.to_owned(),
                role: EvidenceRole::DirectObservation,
                process_instance,
            });
        } else {
            limitations.push(format!(
                "A {:?} source row could not be mapped to a navigable stored reference.",
                observation.source
            ));
        }
    }
    if evidence.is_empty() {
        limitations.push("No source row could be resolved for this finding.".to_owned());
    }
    deduplicate_evidence(&mut evidence);
    let start = observations
        .iter()
        .map(|item| item.timestamp)
        .min()
        .expect("observations were checked as non-empty");
    let end = observations
        .iter()
        .map(|item| item.timestamp)
        .max()
        .expect("observations were checked as non-empty");
    let first_reference = evidence
        .first()
        .map(|item| format!("{:?}", item.reference))
        .unwrap_or_else(|| "unresolved".to_owned());
    let timestamp_key = start
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    Ok(DiagnosticFinding {
        finding_id: format!("{rule_id}:{timestamp_key}:{first_reference}"),
        rule_id: rule_id.to_owned(),
        rule_version: 1,
        title: title.to_owned(),
        summary: summary.to_owned(),
        severity,
        time_range: TimeRange { start, end },
        evidence,
        involved_processes: involved_processes.into_iter().collect(),
        limitations,
    })
}

fn ensure_finding_limit(count: usize) -> Result<(), RootCauseError> {
    if count > MAX_DIAGNOSTIC_FINDINGS {
        return Err(RootCauseError::ResourceLimit {
            resource: "finding",
            observed: count,
        });
    }
    Ok(())
}

fn build_case(
    report: &DiagnosticRunReport,
    source_coverage: &[DiagnosticSourceCoverage],
    findings: Vec<DiagnosticFinding>,
) -> Result<DiagnosticCase, RootCauseError> {
    if report.interval.end < report.interval.start {
        return Err(RootCauseError::InvalidInput(
            "case interval end precedes its start".to_owned(),
        ));
    }
    let mut evidence = Vec::new();
    let mut affected_processes = BTreeSet::new();
    let mut related_metrics = BTreeSet::new();
    let mut related_events = BTreeSet::new();
    let mut related_relations = BTreeSet::new();
    for finding in &findings {
        evidence.extend(finding.evidence.iter().cloned());
        affected_processes.extend(finding.involved_processes.iter().cloned());
        for item in &finding.evidence {
            match item.reference {
                DiagnosticEvidenceReference::StoredMetric { .. } => {
                    related_metrics.insert(item.reference.clone());
                }
                DiagnosticEvidenceReference::StoredEvent { .. }
                | DiagnosticEvidenceReference::StoredFileActivity { .. }
                | DiagnosticEvidenceReference::StoredNetworkEvent { .. } => {
                    related_events.insert(item.reference.clone());
                }
                DiagnosticEvidenceReference::Relation { .. } => {
                    related_relations.insert(item.reference.clone());
                }
                DiagnosticEvidenceReference::ProcessInstance { .. }
                | DiagnosticEvidenceReference::RuleExecution { .. } => {}
            }
        }
    }
    deduplicate_evidence(&mut evidence);

    let severity = findings
        .iter()
        .map(|finding| finding.severity)
        .max_by_key(|severity| severity_rank(*severity))
        .unwrap_or(Severity::Informational);
    let start_time = findings
        .iter()
        .map(|finding| finding.time_range.start)
        .min()
        .unwrap_or(report.interval.start);
    let end_time = findings
        .iter()
        .map(|finding| finding.time_range.end)
        .max()
        .unwrap_or(report.interval.end);
    let confidence = confidence_for(&findings, source_coverage);
    let mut limitations = Vec::new();
    limitations.push(
        "Candidate ordering describes evidence support and collection quality. It does not establish causation."
            .to_owned(),
    );
    limitations.push(
        "Process instances are attached only after a unique same-session P7 lifecycle match on PID and timestamp. P7 relation IDs are not currently joined into this case."
            .to_owned(),
    );
    limitations.extend(
        findings
            .iter()
            .flat_map(|finding| finding.limitations.iter().cloned()),
    );
    for coverage in source_coverage {
        if coverage.state != DiagnosticSourceState::Available
            || coverage.losses_reported > 0
            || coverage.query_limit_reached
        {
            limitations.push(format!(
                "{:?} coverage is {:?}, with {} reported loss units and query limit reached={}.",
                coverage.source,
                coverage.state,
                coverage.losses_reported,
                coverage.query_limit_reached
            ));
        }
    }
    let case_type = DiagnosticCaseType::from_scenario_id(&report.scenario_id);
    limitations.extend(case_specific_limitations(&case_type));
    limitations.sort();
    limitations.dedup();

    let recommendations = recommendations_for(&case_type, source_coverage);
    let mut case = DiagnosticCase {
        case_id: format!("task-{}", report.task_id),
        case_type,
        start_time,
        end_time,
        severity,
        affected_processes: affected_processes.into_iter().collect(),
        related_metrics: related_metrics.into_iter().collect(),
        related_events: related_events.into_iter().collect(),
        related_relations: related_relations.into_iter().collect(),
        candidate_causes: Vec::new(),
        findings,
        evidence,
        confidence,
        source_coverage: source_coverage.to_vec(),
        limitations,
        recommendations,
    };
    case.candidate_causes = candidates_for_case(&case);
    Ok(case)
}

/// Deterministically ranks the case's candidates using evidence, source
/// diversity, window overlap, data coverage, and explicit counter-evidence.
pub fn rank_candidate_causes(case: &mut DiagnosticCase) {
    let finding_by_id: BTreeMap<_, _> = case
        .findings
        .iter()
        .map(|finding| (finding.finding_id.as_str(), finding))
        .collect();
    let source_coverage = &case.source_coverage;
    let case_window = case_interval(case);
    for candidate in &mut case.candidate_causes {
        let mut sources = BTreeSet::new();
        let mut evidence_ids = BTreeSet::new();
        let mut direct_evidence_count = 0usize;
        for finding_id in &candidate.supporting_finding_ids {
            if let Some(finding) = finding_by_id.get(finding_id.as_str()) {
                for evidence in &finding.evidence {
                    sources.insert(evidence.source);
                    evidence_ids.insert(evidence.reference.clone());
                    if evidence.role == EvidenceRole::DirectObservation {
                        direct_evidence_count += 1;
                    }
                }
            }
        }
        sources.extend(candidate.temporally_overlapping_sources.iter().copied());
        let shared_process = candidate.shared_process_evidence;
        let level = if evidence_ids.is_empty() {
            CauseEvidenceLevel::Unknown
        } else if shared_process && sources.len() >= 2 {
            CauseEvidenceLevel::StrongCorrelation
        } else if sources.len() >= 2 {
            CauseEvidenceLevel::TemporalCorrelation
        } else if direct_evidence_count > 0 {
            CauseEvidenceLevel::DirectEvidence
        } else {
            CauseEvidenceLevel::Inference
        };
        candidate.evidence_level = level.clone();
        candidate.evidence_references = evidence_ids.into_iter().collect();
        candidate.ranking_reasons.clear();

        if candidate.evidence_level == CauseEvidenceLevel::Unknown {
            candidate.support_score = 0;
            candidate.ranking_reasons.push(
                "No resolvable source evidence is attached, so the candidate remains unranked."
                    .to_owned(),
            );
            continue;
        }

        let mut score = match level {
            CauseEvidenceLevel::DirectEvidence => 45i32,
            CauseEvidenceLevel::StrongCorrelation => 55,
            CauseEvidenceLevel::TemporalCorrelation => 35,
            CauseEvidenceLevel::Inference => 20,
            CauseEvidenceLevel::Unknown => 0,
        };
        candidate.ranking_reasons.push(format!(
            "Evidence classification {:?} contributes the base score.",
            candidate.evidence_level
        ));
        let strongest_severity = candidate
            .supporting_finding_ids
            .iter()
            .filter_map(|id| finding_by_id.get(id.as_str()).copied())
            .map(|finding| finding.severity)
            .max_by_key(|severity| severity_rank(*severity));
        let severity_points = match strongest_severity {
            Some(Severity::High) => 15,
            Some(Severity::Warning) => 10,
            Some(Severity::Informational) | None => 3,
        };
        score += severity_points;
        candidate.ranking_reasons.push(format!(
            "Finding severity contributes {severity_points} points."
        ));

        let evidence_points = (candidate.evidence_references.len().min(10) * 2) as i32;
        score += evidence_points;
        candidate.ranking_reasons.push(format!(
            "{} unique source references contribute {evidence_points} points.",
            candidate.evidence_references.len()
        ));

        let diversity_points = (sources.len().saturating_sub(1).min(3) * 8) as i32;
        score += diversity_points;
        candidate.ranking_reasons.push(format!(
            "{} independent source categories contribute {diversity_points} points.",
            sources.len()
        ));

        let overlap_points = candidate
            .supporting_finding_ids
            .iter()
            .filter_map(|id| finding_by_id.get(id.as_str()).copied())
            .map(|finding| overlap_score(&case_window, &finding.time_range))
            .max()
            .unwrap_or(0);
        score += overlap_points;
        candidate.ranking_reasons.push(format!(
            "Time-window overlap contributes {overlap_points} points and remains correlation evidence."
        ));

        let relevant_sources: BTreeSet<_> = sources.iter().copied().collect();
        let mut quality_penalty = 0i32;
        for source in relevant_sources {
            let Some(rule_source) = rule_source_for_evidence(source) else {
                quality_penalty += 8;
                continue;
            };
            match source_coverage
                .iter()
                .find(|item| item.source == rule_source)
            {
                Some(coverage) => {
                    match coverage.state {
                        DiagnosticSourceState::Available => {}
                        DiagnosticSourceState::Partial => quality_penalty += 10,
                        DiagnosticSourceState::Unavailable => quality_penalty += 20,
                        DiagnosticSourceState::NotRequested => quality_penalty += 12,
                    }
                    if coverage.losses_reported > 0 {
                        quality_penalty += 5;
                    }
                    if coverage.query_limit_reached {
                        quality_penalty += 8;
                    }
                }
                None => quality_penalty += 8,
            }
        }
        quality_penalty = quality_penalty.min(35);
        score -= quality_penalty;
        candidate.ranking_reasons.push(format!(
            "Source coverage and loss metadata reduce the score by {quality_penalty} points."
        ));

        let counter_penalty = candidate.counter_evidence.len().min(4) as i32 * 8;
        score -= counter_penalty;
        candidate.ranking_reasons.push(format!(
            "{} explicit counter-evidence items reduce the score by {counter_penalty} points.",
            candidate.counter_evidence.len()
        ));
        candidate.support_score = score.clamp(0, 100) as u8;
    }
    case.candidate_causes.sort_by(|left, right| {
        right
            .support_score
            .cmp(&left.support_score)
            .then_with(|| {
                cause_level_rank(&right.evidence_level).cmp(&cause_level_rank(&left.evidence_level))
            })
            .then_with(|| left.candidate_id.cmp(&right.candidate_id))
    });
}

fn candidates_for_case(case: &DiagnosticCase) -> Vec<CandidateCause> {
    let source_indexes = build_source_indexes(&case.findings);
    let process_indexes = build_process_indexes(&case.findings);
    case.findings
        .iter()
        .map(|finding| {
            let own_sources: BTreeSet<_> =
                finding.evidence.iter().map(|item| item.source).collect();
            let temporally_overlapping_sources: Vec<_> = source_indexes
                .iter()
                .filter(|(source, index)| {
                    !own_sources.contains(source)
                        && index.overlaps(finding.time_range.start, finding.time_range.end)
                })
                .map(|(source, _)| *source)
                .collect();
            let shared_process_evidence = finding.involved_processes.iter().any(|process| {
                process_indexes
                    .iter()
                    .any(|((source, indexed_process), index)| {
                        !own_sources.contains(source)
                            && indexed_process == process
                            && index.overlaps(finding.time_range.start, finding.time_range.end)
                    })
            });
            CandidateCause {
                candidate_id: format!("candidate:{}", finding.finding_id),
                description: format!("Observed signal: {}", finding.summary),
                process: (finding.involved_processes.len() == 1)
                    .then(|| finding.involved_processes[0].clone()),
                supporting_finding_ids: vec![finding.finding_id.clone()],
                temporally_overlapping_sources,
                shared_process_evidence,
                evidence_references: finding
                    .evidence
                    .iter()
                    .map(|item| item.reference.clone())
                    .collect(),
                counter_evidence: Vec::new(),
                evidence_level: if finding.evidence.is_empty() {
                    CauseEvidenceLevel::Unknown
                } else {
                    CauseEvidenceLevel::DirectEvidence
                },
                support_score: 0,
                ranking_reasons: Vec::new(),
                time_range: finding.time_range.clone(),
            }
        })
        .collect()
}

#[derive(Default)]
struct IntervalIndex {
    starts: Vec<SystemTime>,
    prefix_max_end: Vec<SystemTime>,
}

impl IntervalIndex {
    fn from_ranges(mut ranges: Vec<(SystemTime, SystemTime)>) -> Self {
        ranges.sort_by_key(|(start, end)| (*start, *end));
        let mut starts = Vec::with_capacity(ranges.len());
        let mut prefix_max_end = Vec::with_capacity(ranges.len());
        let mut maximum_end = None;
        for (start, end) in ranges {
            maximum_end = Some(maximum_end.map_or(end, |previous: SystemTime| previous.max(end)));
            starts.push(start);
            prefix_max_end.push(maximum_end.unwrap_or(end));
        }
        Self {
            starts,
            prefix_max_end,
        }
    }

    fn overlaps(&self, start: SystemTime, end: SystemTime) -> bool {
        let eligible = self.starts.partition_point(|item| *item <= end);
        eligible > 0 && self.prefix_max_end[eligible - 1] >= start
    }
}

fn build_source_indexes(
    findings: &[DiagnosticFinding],
) -> BTreeMap<DiagnosticEvidenceSource, IntervalIndex> {
    let mut ranges: BTreeMap<DiagnosticEvidenceSource, Vec<(SystemTime, SystemTime)>> =
        BTreeMap::new();
    for finding in findings {
        let sources: BTreeSet<_> = finding.evidence.iter().map(|item| item.source).collect();
        for source in sources {
            ranges
                .entry(source)
                .or_default()
                .push((finding.time_range.start, finding.time_range.end));
        }
    }
    ranges
        .into_iter()
        .map(|(source, source_ranges)| (source, IntervalIndex::from_ranges(source_ranges)))
        .collect()
}

fn build_process_indexes(
    findings: &[DiagnosticFinding],
) -> BTreeMap<(DiagnosticEvidenceSource, DiagnosticProcessReference), IntervalIndex> {
    let mut ranges: BTreeMap<
        (DiagnosticEvidenceSource, DiagnosticProcessReference),
        Vec<(SystemTime, SystemTime)>,
    > = BTreeMap::new();
    for finding in findings {
        let sources: BTreeSet<_> = finding.evidence.iter().map(|item| item.source).collect();
        for source in sources {
            for process in &finding.involved_processes {
                ranges
                    .entry((source, process.clone()))
                    .or_default()
                    .push((finding.time_range.start, finding.time_range.end));
            }
        }
    }
    ranges
        .into_iter()
        .map(|(key, process_ranges)| (key, IntervalIndex::from_ranges(process_ranges)))
        .collect()
}

fn map_reference(
    reference: &EvidenceReference,
    expected_session_id: Option<i64>,
    monitor_run_id: Option<i64>,
) -> Option<(DiagnosticEvidenceReference, DiagnosticEvidenceSource)> {
    match reference {
        EvidenceReference::StoredEvent {
            session_id,
            event_id,
        } if *session_id > 0
            && *event_id > 0
            && expected_session_id.is_none_or(|expected| expected == *session_id) =>
        {
            Some((
                DiagnosticEvidenceReference::StoredEvent {
                    session_id: *session_id,
                    event_id: *event_id,
                },
                DiagnosticEvidenceSource::ProcessEvents,
            ))
        }
        EvidenceReference::StoredFileActivity {
            activity_id,
            session_id,
        } if *activity_id > 0
            && session_id.is_none_or(|id| id > 0)
            && session_id.is_none_or(|actual| {
                expected_session_id.is_none_or(|expected| expected == actual)
            }) =>
        {
            Some((
                DiagnosticEvidenceReference::StoredFileActivity {
                    session_id: *session_id,
                    activity_id: *activity_id,
                },
                DiagnosticEvidenceSource::FileEvents,
            ))
        }
        EvidenceReference::StoredNetworkEvent {
            network_event_id,
            session_id,
        } if *session_id > 0
            && *network_event_id > 0
            && expected_session_id.is_none_or(|expected| expected == *session_id) =>
        {
            Some((
                DiagnosticEvidenceReference::StoredNetworkEvent {
                    session_id: *session_id,
                    network_event_id: *network_event_id,
                },
                DiagnosticEvidenceSource::NetworkEvents,
            ))
        }
        EvidenceReference::MetricSample { sample_id, .. } => {
            let metric_id = sample_id.parse::<i64>().ok().filter(|id| *id > 0)?;
            let monitor_run_id = monitor_run_id.filter(|id| *id > 0)?;
            Some((
                DiagnosticEvidenceReference::StoredMetric {
                    monitor_run_id,
                    metric_id,
                },
                DiagnosticEvidenceSource::SystemMetrics,
            ))
        }
        _ => None,
    }
}

fn evidence_source_name(reference: &EvidenceReference) -> &'static str {
    match reference {
        EvidenceReference::StoredEvent { .. } => "process event",
        EvidenceReference::StoredFileActivity { .. } => "file activity",
        EvidenceReference::StoredNetworkEvent { .. } => "network event",
        EvidenceReference::MetricSample { .. } => "metric sample",
    }
}

fn confidence_for(
    findings: &[DiagnosticFinding],
    coverage: &[DiagnosticSourceCoverage],
) -> ConfidenceLevel {
    if findings.is_empty()
        || findings.iter().any(|finding| finding.evidence.is_empty())
        || coverage.iter().any(|item| {
            item.state != DiagnosticSourceState::Available
                || item.losses_reported > 0
                || item.query_limit_reached
        })
    {
        ConfidenceLevel::Low
    } else {
        // Provider coverage cannot be established from a query result alone.
        // Keep this at Moderate even when all tracked counters are zero.
        ConfidenceLevel::Moderate
    }
}

fn case_specific_limitations(case_type: &DiagnosticCaseType) -> Vec<String> {
    let mut limitations = Vec::new();
    match case_type {
        DiagnosticCaseType::SystemStall => limitations.push(
            "CPU, disk, memory, process, file, and network overlap is not proof of the cause of a stall."
                .to_owned(),
        ),
        DiagnosticCaseType::CpuAnomaly => limitations.push(
            "Thread scheduling events and sampled call stacks are unavailable, so no thread- or function-level cause is asserted."
                .to_owned(),
        ),
        DiagnosticCaseType::DiskIoAnomaly => limitations.push(
            "Process I/O counters and interface or disk rates retain their source-specific measurement scopes."
                .to_owned(),
        ),
        DiagnosticCaseType::MemoryGrowth => limitations.push(
            "A memory increase is an observed trend. Heap allocation evidence is unavailable, so this is not a memory-leak finding."
                .to_owned(),
        ),
        DiagnosticCaseType::SlowApplicationStart => limitations.push(
            "Startup timing covers process creation and first observed activity only. Application-internal readiness phases are unavailable."
                .to_owned(),
        ),
        DiagnosticCaseType::NetworkAnomaly => limitations.push(
            "TCP-layer observations do not establish an application-layer failure."
                .to_owned(),
        ),
        DiagnosticCaseType::FrequentFileActivity => limitations.push(
            "File activity observations do not prove file-content changes, and USN records do not identify an actor."
                .to_owned(),
        ),
        DiagnosticCaseType::Other(_) => {}
    }
    limitations
}

fn recommendations_for(
    case_type: &DiagnosticCaseType,
    coverage: &[DiagnosticSourceCoverage],
) -> Vec<String> {
    let needed = required_sources(case_type);
    let mut recommendations = Vec::new();
    for source in needed {
        match coverage.iter().find(|item| item.source == source) {
            Some(item)
                if item.state == DiagnosticSourceState::Available
                    && item.losses_reported == 0
                    && !item.query_limit_reached => {}
            Some(_item) => recommendations.push(format!(
                "Repeat the diagnostic with {:?} available and review its reported loss or query-limit state.",
                source
            )),
            None => recommendations.push(format!(
                "Collect {:?} in the same time window before drawing a cross-source conclusion.",
                source
            )),
        }
    }
    if recommendations.is_empty() {
        recommendations.push(
            "Inspect the cited source rows and compare an adjacent baseline window before treating a ranked signal as a cause."
                .to_owned(),
        );
    }
    recommendations
}

fn required_sources(case_type: &DiagnosticCaseType) -> Vec<RuleDataSource> {
    match case_type {
        DiagnosticCaseType::SystemStall => vec![
            RuleDataSource::SystemMetrics,
            RuleDataSource::ProcessEvents,
            RuleDataSource::FileEvents,
            RuleDataSource::NetworkEvents,
        ],
        DiagnosticCaseType::CpuAnomaly => {
            vec![RuleDataSource::SystemMetrics, RuleDataSource::ProcessEvents]
        }
        DiagnosticCaseType::DiskIoAnomaly => vec![
            RuleDataSource::SystemMetrics,
            RuleDataSource::ProcessEvents,
            RuleDataSource::FileEvents,
        ],
        DiagnosticCaseType::MemoryGrowth => {
            vec![RuleDataSource::SystemMetrics, RuleDataSource::ProcessEvents]
        }
        DiagnosticCaseType::SlowApplicationStart => vec![
            RuleDataSource::ProcessEvents,
            RuleDataSource::SystemMetrics,
            RuleDataSource::FileEvents,
        ],
        DiagnosticCaseType::NetworkAnomaly => {
            vec![RuleDataSource::NetworkEvents, RuleDataSource::SystemMetrics]
        }
        DiagnosticCaseType::FrequentFileActivity => {
            vec![RuleDataSource::FileEvents, RuleDataSource::ProcessEvents]
        }
        DiagnosticCaseType::Other(_) => Vec::new(),
    }
}

fn build_timeline(interval: &TimeRange, findings: &[DiagnosticFinding]) -> DiagnosticTimeline {
    let mut entries: Vec<_> = findings
        .iter()
        .map(|finding| DiagnosticTimelineEntry {
            timestamp: finding.time_range.start,
            finding_id: finding.finding_id.clone(),
            title: finding.title.clone(),
            evidence_references: finding
                .evidence
                .iter()
                .map(|item| item.reference.clone())
                .collect(),
        })
        .collect();
    entries.sort_by(|left, right| {
        left.timestamp
            .cmp(&right.timestamp)
            .then_with(|| left.finding_id.cmp(&right.finding_id))
    });
    DiagnosticTimeline {
        interval: interval.clone(),
        entries,
    }
}

fn deduplicate_evidence(evidence: &mut Vec<DiagnosticEvidence>) {
    let mut by_reference = BTreeMap::new();
    for item in evidence.drain(..) {
        by_reference.entry(item.reference.clone()).or_insert(item);
    }
    *evidence = by_reference.into_values().collect();
}

fn case_interval(case: &DiagnosticCase) -> TimeRange {
    TimeRange {
        start: case.start_time,
        end: case.end_time,
    }
}

fn overlap_score(window: &TimeRange, finding: &TimeRange) -> i32 {
    if !time_ranges_overlap(window, finding) {
        return 0;
    }
    let total = window.duration();
    if total.is_zero() {
        return 10;
    }
    let start = window.start.max(finding.start);
    let end = window.end.min(finding.end);
    let overlap = end.duration_since(start).unwrap_or_default();
    let ratio = overlap.as_secs_f64() / total.as_secs_f64();
    (ratio.clamp(0.0, 1.0) * 10.0).round() as i32
}

fn time_ranges_overlap(left: &TimeRange, right: &TimeRange) -> bool {
    left.start <= right.end && right.start <= left.end
}

fn severity_rank(severity: Severity) -> u8 {
    match severity {
        Severity::Informational => 0,
        Severity::Warning => 1,
        Severity::High => 2,
    }
}

fn cause_level_rank(level: &CauseEvidenceLevel) -> u8 {
    match level {
        CauseEvidenceLevel::Unknown => 0,
        CauseEvidenceLevel::Inference => 1,
        CauseEvidenceLevel::TemporalCorrelation => 2,
        CauseEvidenceLevel::DirectEvidence => 3,
        CauseEvidenceLevel::StrongCorrelation => 4,
    }
}

fn rule_source_for_evidence(source: DiagnosticEvidenceSource) -> Option<RuleDataSource> {
    match source {
        DiagnosticEvidenceSource::ProcessEvents | DiagnosticEvidenceSource::ProcessCorrelation => {
            Some(RuleDataSource::ProcessEvents)
        }
        DiagnosticEvidenceSource::SystemMetrics => Some(RuleDataSource::SystemMetrics),
        DiagnosticEvidenceSource::FileEvents => Some(RuleDataSource::FileEvents),
        DiagnosticEvidenceSource::NetworkEvents => Some(RuleDataSource::NetworkEvents),
        DiagnosticEvidenceSource::RuleEngine | DiagnosticEvidenceSource::Unknown => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::{DiagnosticSourceCoverage, RuleExecution, RuleMatch};
    use std::time::Duration;

    fn t(seconds: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(seconds)
    }

    fn range(start: u64, end: u64) -> TimeRange {
        TimeRange {
            start: t(start),
            end: t(end),
        }
    }

    fn reference(source: DiagnosticEvidenceSource, id: i64) -> DiagnosticEvidence {
        let reference = match source {
            DiagnosticEvidenceSource::ProcessEvents => DiagnosticEvidenceReference::StoredEvent {
                session_id: 1,
                event_id: id,
            },
            DiagnosticEvidenceSource::SystemMetrics => DiagnosticEvidenceReference::StoredMetric {
                monitor_run_id: 2,
                metric_id: id,
            },
            DiagnosticEvidenceSource::FileEvents => {
                DiagnosticEvidenceReference::StoredFileActivity {
                    session_id: Some(1),
                    activity_id: id,
                }
            }
            DiagnosticEvidenceSource::NetworkEvents => {
                DiagnosticEvidenceReference::StoredNetworkEvent {
                    session_id: 1,
                    network_event_id: id,
                }
            }
            DiagnosticEvidenceSource::ProcessCorrelation
            | DiagnosticEvidenceSource::RuleEngine
            | DiagnosticEvidenceSource::Unknown => DiagnosticEvidenceReference::RuleExecution {
                task_id: 3,
                rule_id: "test.rule".to_owned(),
                version: 1,
            },
        };
        DiagnosticEvidence {
            reference,
            source,
            timestamp: Some(t(5)),
            detail: "test observation".to_owned(),
            role: EvidenceRole::DirectObservation,
            process_instance: None,
        }
    }

    fn finding(
        id: &str,
        evidence: Vec<DiagnosticEvidence>,
        interval: TimeRange,
    ) -> DiagnosticFinding {
        DiagnosticFinding {
            finding_id: id.to_owned(),
            rule_id: format!("rule.{id}"),
            rule_version: 1,
            title: id.to_owned(),
            summary: format!("observed {id}"),
            severity: Severity::Warning,
            time_range: interval,
            evidence,
            involved_processes: Vec::new(),
            limitations: Vec::new(),
        }
    }

    fn case(
        findings: Vec<DiagnosticFinding>,
        coverage: Vec<DiagnosticSourceCoverage>,
    ) -> DiagnosticCase {
        DiagnosticCase {
            case_id: "test".to_owned(),
            case_type: DiagnosticCaseType::SystemStall,
            start_time: t(0),
            end_time: t(10),
            severity: Severity::Warning,
            affected_processes: Vec::new(),
            related_metrics: Vec::new(),
            related_events: Vec::new(),
            related_relations: Vec::new(),
            candidate_causes: Vec::new(),
            evidence: findings
                .iter()
                .flat_map(|item| item.evidence.clone())
                .collect(),
            findings,
            confidence: ConfidenceLevel::Low,
            source_coverage: coverage,
            limitations: Vec::new(),
            recommendations: Vec::new(),
        }
    }

    fn coverage(source: RuleDataSource, state: DiagnosticSourceState) -> DiagnosticSourceCoverage {
        DiagnosticSourceCoverage {
            source,
            observed_records: 5,
            query_limit_reached: false,
            losses_reported: 0,
            state,
            explanation: "test coverage".to_owned(),
        }
    }

    fn report(scenario_id: &str) -> DiagnosticRunReport {
        DiagnosticRunReport {
            schema_version: DIAGNOSTIC_RUN_REPORT_SCHEMA_VERSION,
            task_id: 25,
            scenario_id: scenario_id.to_owned(),
            interval: range(0, 120),
            source_coverage: Vec::new(),
            executions: Vec::new(),
            notes: Vec::new(),
        }
    }

    fn metric_observation(
        seconds: u64,
        metric_id: i64,
        metric_type: &str,
        value: f64,
        process_instance_id: Option<&str>,
    ) -> RuleObservation {
        RuleObservation {
            timestamp: t(seconds),
            source: RuleDataSource::SystemMetrics,
            evidence: EvidenceReference::MetricSample {
                source: "test-pdh".to_owned(),
                sample_id: metric_id.to_string(),
            },
            kind: ObservationKind::Metric {
                metric_type: metric_type.to_owned(),
                value,
                process_id: process_instance_id.map(|_| 41),
                process_instance_id: process_instance_id.map(ToOwned::to_owned),
            },
        }
    }

    fn event_observation(
        seconds: u64,
        event_id: i64,
        source: RuleDataSource,
        event_type: &str,
    ) -> RuleObservation {
        RuleObservation {
            timestamp: t(seconds),
            source,
            evidence: EvidenceReference::StoredEvent {
                session_id: 1,
                event_id,
            },
            kind: ObservationKind::Event {
                event_type: event_type.to_owned(),
                provider: Some("test-provider".to_owned()),
                process_id: None,
                process_instance_id: None,
            },
        }
    }

    fn network_observation(seconds: u64, event_id: i64, event_type: &str) -> RuleObservation {
        RuleObservation {
            timestamp: t(seconds),
            source: RuleDataSource::NetworkEvents,
            evidence: EvidenceReference::StoredNetworkEvent {
                network_event_id: event_id,
                session_id: 1,
            },
            kind: ObservationKind::Event {
                event_type: event_type.to_owned(),
                provider: Some("test-network-provider".to_owned()),
                process_id: None,
                process_instance_id: None,
            },
        }
    }

    #[test]
    fn source_observations_create_threshold_findings_with_exact_metric_ids() {
        let result = analyze_rule_report_with_observations(
            &report("cpu-anomaly"),
            Some(1),
            Some(2),
            &[metric_observation(
                10,
                77,
                "process_cpu_utilization_percent",
                96.0,
                Some("pid-41-start-1"),
            )],
            &[coverage(
                RuleDataSource::SystemMetrics,
                DiagnosticSourceState::Available,
            )],
        )
        .unwrap();
        let finding = result.cases[0]
            .findings
            .iter()
            .find(|finding| finding.rule_id == "tracelens.p15.process-cpu-high")
            .unwrap();
        assert_eq!(finding.evidence.len(), 1);
        assert_eq!(
            finding.evidence[0].reference,
            DiagnosticEvidenceReference::StoredMetric {
                monitor_run_id: 2,
                metric_id: 77
            }
        );
        assert_eq!(finding.involved_processes.len(), 1);
        assert_eq!(finding.involved_processes[0].pid, 41);
        assert!(finding.summary.contains("observed signal"));
    }

    #[test]
    fn sustained_system_cpu_requires_and_preserves_a_full_high_sample_run() {
        let observations: Vec<_> = (0..=30)
            .step_by(5)
            .enumerate()
            .map(|(index, seconds)| {
                metric_observation(
                    seconds,
                    i64::try_from(index + 1).unwrap(),
                    "system_cpu_utilization_percent",
                    96.0,
                    None,
                )
            })
            .collect();

        let result = analyze_rule_report_with_observations(
            &report("cpu-anomaly"),
            Some(1),
            Some(2),
            &observations,
            &[coverage(
                RuleDataSource::SystemMetrics,
                DiagnosticSourceState::Available,
            )],
        )
        .unwrap();
        let finding = result.cases[0]
            .findings
            .iter()
            .find(|finding| finding.rule_id == "tracelens.p15.system-cpu-sustained-high")
            .unwrap();

        assert_eq!(finding.time_range, range(0, 30));
        assert_eq!(finding.evidence.len(), 7);
        assert!(finding.summary.contains("30.0 seconds across 7 samples"));
        assert!(finding.summary.contains("not why CPU was used"));
    }

    #[test]
    fn sustained_process_cpu_does_not_bridge_a_large_sample_gap() {
        let times = [0, 5, 10, 20, 25, 30, 35, 40, 45, 50];
        let observations: Vec<_> = times
            .into_iter()
            .enumerate()
            .map(|(index, seconds)| {
                metric_observation(
                    seconds,
                    i64::try_from(index + 1).unwrap(),
                    "process_cpu_utilization_percent",
                    92.0,
                    Some("process:1:41"),
                )
            })
            .collect();

        let result = analyze_rule_report_with_observations(
            &report("cpu-anomaly"),
            Some(1),
            Some(2),
            &observations,
            &[coverage(
                RuleDataSource::SystemMetrics,
                DiagnosticSourceState::Available,
            )],
        )
        .unwrap();
        let finding = result.cases[0]
            .findings
            .iter()
            .find(|finding| finding.rule_id == "tracelens.p15.process-cpu-sustained-high")
            .unwrap_or_else(|| panic!("findings: {:#?}", result.cases[0].findings));

        assert_eq!(finding.time_range, range(20, 50));
        assert_eq!(finding.evidence.len(), 7);
        assert_eq!(finding.involved_processes.len(), 1);
        assert!(finding.summary.contains("30.0 seconds across 7 samples"));
    }

    #[test]
    fn short_high_cpu_run_is_not_reported_as_sustained() {
        let observations: Vec<_> = (0..=25)
            .step_by(5)
            .enumerate()
            .map(|(index, seconds)| {
                metric_observation(
                    seconds,
                    i64::try_from(index + 1).unwrap(),
                    "system_cpu_utilization_percent",
                    99.0,
                    None,
                )
            })
            .collect();

        let result = analyze_rule_report_with_observations(
            &report("cpu-anomaly"),
            None,
            Some(2),
            &observations,
            &[coverage(
                RuleDataSource::SystemMetrics,
                DiagnosticSourceState::Available,
            )],
        )
        .unwrap();

        assert!(
            result.cases[0]
                .findings
                .iter()
                .any(|finding| finding.rule_id == "tracelens.p15.system-cpu-high")
        );
        assert!(
            !result.cases[0]
                .findings
                .iter()
                .any(|finding| finding.rule_id == "tracelens.p15.system-cpu-sustained-high")
        );
    }

    #[test]
    fn exact_shared_lifecycle_identity_supports_cross_source_correlation() {
        let metric_reference = EvidenceReference::MetricSample {
            source: "test-pdh".to_owned(),
            sample_id: "77".to_owned(),
        };
        let network_reference = EvidenceReference::StoredNetworkEvent {
            network_event_id: 88,
            session_id: 1,
        };
        let mut saved = report("system-stall");
        saved.source_coverage = vec![
            coverage(
                RuleDataSource::SystemMetrics,
                DiagnosticSourceState::Available,
            ),
            coverage(
                RuleDataSource::NetworkEvents,
                DiagnosticSourceState::Available,
            ),
        ];
        saved.executions = vec![
            RuleExecution {
                rule_id: "cpu.window".to_owned(),
                rule_version: 1,
                priority: 1,
                severity: Severity::Warning,
                state: RuleExecutionState::Matched,
                matches: vec![RuleMatch {
                    time_range: range(10, 20),
                    evidence_references: vec![metric_reference.clone()],
                    evidence_count: 1,
                    explanation: "CPU window matched".to_owned(),
                }],
                explanation: "matched".to_owned(),
            },
            RuleExecution {
                rule_id: "network.reset".to_owned(),
                rule_version: 1,
                priority: 1,
                severity: Severity::Warning,
                state: RuleExecutionState::Matched,
                matches: vec![RuleMatch {
                    time_range: range(10, 20),
                    evidence_references: vec![network_reference.clone()],
                    evidence_count: 1,
                    explanation: "TCP reset observed".to_owned(),
                }],
                explanation: "matched".to_owned(),
            },
        ];
        let observations = [
            RuleObservation {
                timestamp: t(15),
                source: RuleDataSource::SystemMetrics,
                evidence: metric_reference,
                kind: ObservationKind::Metric {
                    metric_type: "process_cpu_utilization_percent".to_owned(),
                    value: 75.0,
                    process_id: Some(41),
                    process_instance_id: Some("process:1:7".to_owned()),
                },
            },
            RuleObservation {
                timestamp: t(16),
                source: RuleDataSource::NetworkEvents,
                evidence: network_reference,
                kind: ObservationKind::Event {
                    event_type: "network.reset".to_owned(),
                    provider: Some("test-provider".to_owned()),
                    process_id: Some(41),
                    process_instance_id: Some("process:1:7".to_owned()),
                },
            },
        ];
        let result = analyze_rule_report_with_observations(
            &saved,
            Some(1),
            Some(2),
            &observations,
            &saved.source_coverage,
        )
        .unwrap();
        let case = &result.cases[0];
        assert_eq!(case.affected_processes.len(), 1);
        assert_eq!(case.affected_processes[0].pid, 41);
        assert_eq!(case.candidate_causes.len(), 2);
        assert!(
            case.candidate_causes
                .iter()
                .all(|candidate| candidate.evidence_level == CauseEvidenceLevel::StrongCorrelation)
        );
    }

    #[test]
    fn process_memory_growth_is_reported_as_a_trend_not_a_leak() {
        let observations = [
            metric_observation(
                1,
                11,
                "process_private_bytes",
                200.0 * 1024.0 * 1024.0,
                Some("instance-a"),
            ),
            metric_observation(
                30,
                12,
                "process_private_bytes",
                250.0 * 1024.0 * 1024.0,
                Some("instance-a"),
            ),
            metric_observation(
                60,
                13,
                "process_private_bytes",
                300.0 * 1024.0 * 1024.0,
                Some("instance-a"),
            ),
        ];
        let result = analyze_rule_report_with_observations(
            &report("memory-growth"),
            None,
            Some(2),
            &observations,
            &[coverage(
                RuleDataSource::SystemMetrics,
                DiagnosticSourceState::Available,
            )],
        )
        .unwrap();
        let finding = result.cases[0]
            .findings
            .iter()
            .find(|finding| finding.rule_id == "tracelens.p15.process-private-memory-growth")
            .unwrap();
        assert_eq!(finding.evidence.len(), 3);
        assert!(finding.summary.contains("does not establish a memory leak"));
    }

    #[test]
    fn process_creation_burst_uses_only_rows_inside_its_time_window() {
        let observations: Vec<_> = (0..12)
            .map(|id| {
                event_observation(
                    id,
                    i64::try_from(id + 1).unwrap(),
                    RuleDataSource::ProcessEvents,
                    "process.start",
                )
            })
            .collect();
        let result = analyze_rule_report_with_observations(
            &report("system-stall"),
            Some(1),
            None,
            &observations,
            &[coverage(
                RuleDataSource::ProcessEvents,
                DiagnosticSourceState::Available,
            )],
        )
        .unwrap();
        let finding = result.cases[0]
            .findings
            .iter()
            .find(|finding| finding.rule_id == "tracelens.p15.process-creation-burst")
            .unwrap();
        assert_eq!(finding.evidence.len(), 12);
        assert_eq!(finding.time_range, range(0, 11));
        assert!(finding.summary.contains("does not by itself establish"));
    }

    #[test]
    fn multi_process_burst_does_not_assign_one_arbitrary_candidate_owner() {
        let mut observations: Vec<_> = (0..12)
            .map(|id| {
                event_observation(
                    id,
                    i64::try_from(id + 1).unwrap(),
                    RuleDataSource::ProcessEvents,
                    "process.start",
                )
            })
            .collect();
        for (index, observation) in observations.iter_mut().enumerate() {
            let pid = if index % 2 == 0 { 41 } else { 42 };
            if let ObservationKind::Event {
                process_id,
                process_instance_id,
                ..
            } = &mut observation.kind
            {
                *process_id = Some(pid);
                *process_instance_id = Some(format!("process:1:{pid}"));
            }
        }

        let result = analyze_rule_report_with_observations(
            &report("system-stall"),
            Some(1),
            None,
            &observations,
            &[coverage(
                RuleDataSource::ProcessEvents,
                DiagnosticSourceState::Available,
            )],
        )
        .unwrap();
        let finding = result.cases[0]
            .findings
            .iter()
            .find(|finding| finding.rule_id == "tracelens.p15.process-creation-burst")
            .unwrap();
        assert_eq!(finding.involved_processes.len(), 2);

        let candidate = result.cases[0]
            .candidate_causes
            .iter()
            .find(|candidate| candidate.supporting_finding_ids == [finding.finding_id.clone()])
            .unwrap();
        assert!(candidate.process.is_none());
    }

    #[test]
    fn startup_activity_delay_uses_unique_process_instance_evidence() {
        let process_instance_id = "process:1:101".to_owned();
        let observations = [
            RuleObservation {
                timestamp: t(1),
                source: RuleDataSource::ProcessEvents,
                evidence: EvidenceReference::StoredEvent {
                    session_id: 1,
                    event_id: 101,
                },
                kind: ObservationKind::Event {
                    event_type: "process.start".to_owned(),
                    provider: Some("Kernel-Process".to_owned()),
                    process_id: Some(55),
                    process_instance_id: Some(process_instance_id.clone()),
                },
            },
            RuleObservation {
                timestamp: t(10),
                source: RuleDataSource::FileEvents,
                evidence: EvidenceReference::StoredFileActivity {
                    activity_id: 202,
                    session_id: Some(1),
                },
                kind: ObservationKind::Event {
                    event_type: "file.read".to_owned(),
                    provider: Some("Kernel-FileIo".to_owned()),
                    process_id: Some(55),
                    process_instance_id: Some(process_instance_id),
                },
            },
        ];
        let result = analyze_rule_report_with_observations(
            &report("slow-application-start"),
            Some(1),
            None,
            &observations,
            &[
                coverage(
                    RuleDataSource::ProcessEvents,
                    DiagnosticSourceState::Available,
                ),
                coverage(RuleDataSource::FileEvents, DiagnosticSourceState::Available),
            ],
        )
        .unwrap();
        let finding = result.cases[0]
            .findings
            .iter()
            .find(|finding| finding.rule_id == "tracelens.p15.slow-first-observed-activity")
            .unwrap();
        assert_eq!(finding.time_range, range(1, 10));
        assert_eq!(finding.involved_processes.len(), 1);
        assert!(finding.summary.contains("not application-ready time"));
        assert_eq!(finding.evidence.len(), 2);
    }

    #[test]
    fn memory_pressure_uses_paired_total_and_used_rows() {
        let result = analyze_rule_report_with_observations(
            &report("system-stall"),
            None,
            Some(2),
            &[
                metric_observation(15, 31, "physical_memory_total_bytes", 16_000.0, None),
                metric_observation(15, 32, "physical_memory_used_bytes", 15_300.0, None),
            ],
            &[coverage(
                RuleDataSource::SystemMetrics,
                DiagnosticSourceState::Available,
            )],
        )
        .unwrap();
        let finding = result.cases[0]
            .findings
            .iter()
            .find(|finding| finding.rule_id == "tracelens.p15.system-memory-pressure")
            .unwrap();
        assert_eq!(finding.evidence.len(), 2);
        assert!(
            finding
                .summary
                .contains("not proof of process memory leakage")
        );
    }

    #[test]
    fn tcp_reset_burst_retains_network_event_references() {
        let observations: Vec<_> = (0..12)
            .map(|id| network_observation(id, i64::try_from(id + 1).unwrap(), "network.reset"))
            .collect();
        let result = analyze_rule_report_with_observations(
            &report("network-anomaly"),
            Some(1),
            None,
            &observations,
            &[coverage(
                RuleDataSource::NetworkEvents,
                DiagnosticSourceState::Available,
            )],
        )
        .unwrap();
        let finding = result.cases[0]
            .findings
            .iter()
            .find(|finding| finding.rule_id == "tracelens.p15.network-reset-burst")
            .unwrap();
        assert_eq!(finding.evidence.len(), 12);
        assert!(finding.evidence.iter().all(|evidence| matches!(
            evidence.reference,
            DiagnosticEvidenceReference::StoredNetworkEvent { session_id: 1, .. }
        )));
    }

    #[test]
    fn invalid_or_non_finite_source_observations_are_rejected() {
        let outside = metric_observation(121, 4, "system_cpu_utilization_percent", 40.0, None);
        assert!(matches!(
            analyze_rule_report_with_observations(
                &report("cpu-anomaly"),
                None,
                Some(2),
                &[outside],
                &[]
            ),
            Err(RootCauseError::InvalidInput(_))
        ));
        let invalid_identity = RuleObservation {
            timestamp: t(20),
            source: RuleDataSource::ProcessEvents,
            evidence: EvidenceReference::StoredEvent {
                session_id: 1,
                event_id: 1,
            },
            kind: ObservationKind::Event {
                event_type: "process.start".to_owned(),
                provider: None,
                process_id: None,
                process_instance_id: Some("process:1:1".to_owned()),
            },
        };
        assert!(matches!(
            analyze_rule_report_with_observations(
                &report("system-stall"),
                Some(1),
                None,
                &[invalid_identity],
                &[]
            ),
            Err(RootCauseError::InvalidInput(_))
        ));
        let not_finite =
            metric_observation(20, 5, "system_cpu_utilization_percent", f64::NAN, None);
        assert!(matches!(
            analyze_rule_report_with_observations(
                &report("cpu-anomaly"),
                None,
                Some(2),
                &[not_finite],
                &[]
            ),
            Err(RootCauseError::InvalidInput(_))
        ));
        let mismatched_reference = RuleObservation {
            timestamp: t(20),
            source: RuleDataSource::NetworkEvents,
            evidence: EvidenceReference::StoredEvent {
                session_id: 1,
                event_id: 1,
            },
            kind: ObservationKind::Event {
                event_type: "network.reset".to_owned(),
                provider: None,
                process_id: None,
                process_instance_id: None,
            },
        };
        assert!(matches!(
            analyze_rule_report_with_observations(
                &report("network-anomaly"),
                Some(1),
                None,
                &[mismatched_reference],
                &[]
            ),
            Err(RootCauseError::InvalidInput(_))
        ));
    }

    #[test]
    fn oversized_source_observation_batch_is_rejected_before_analysis() {
        let observation = event_observation(20, 1, RuleDataSource::ProcessEvents, "process.start");
        let observations = vec![observation; MAX_DIAGNOSTIC_SOURCE_OBSERVATIONS + 1];
        assert!(matches!(
            analyze_rule_report_with_observations(
                &report("system-stall"),
                Some(1),
                None,
                &observations,
                &[]
            ),
            Err(RootCauseError::ResourceLimit {
                resource: "source observation",
                observed
            }) if observed == MAX_DIAGNOSTIC_SOURCE_OBSERVATIONS + 1
        ));
    }

    #[test]
    fn source_coverage_merging_keeps_the_weaker_state_and_larger_loss_count() {
        let result = analyze_rule_report_with_observations(
            &DiagnosticRunReport {
                source_coverage: vec![DiagnosticSourceCoverage {
                    losses_reported: 3,
                    explanation: "saved report loss".to_owned(),
                    ..coverage(
                        RuleDataSource::SystemMetrics,
                        DiagnosticSourceState::Available,
                    )
                }],
                ..report("cpu-anomaly")
            },
            None,
            Some(2),
            &[],
            &[DiagnosticSourceCoverage {
                losses_reported: 7,
                explanation: "source requery loss".to_owned(),
                ..coverage(
                    RuleDataSource::SystemMetrics,
                    DiagnosticSourceState::Partial,
                )
            }],
        )
        .unwrap();
        let merged = &result.cases[0].source_coverage[0];
        assert_eq!(merged.state, DiagnosticSourceState::Partial);
        assert_eq!(merged.losses_reported, 7);
        assert!(merged.explanation.contains("source requery loss"));
    }

    #[test]
    fn single_metric_finding_remains_direct_evidence_not_a_causal_claim() {
        let mut value = case(
            vec![finding(
                "cpu-high",
                vec![reference(DiagnosticEvidenceSource::SystemMetrics, 10)],
                range(2, 8),
            )],
            vec![coverage(
                RuleDataSource::SystemMetrics,
                DiagnosticSourceState::Available,
            )],
        );
        value.candidate_causes = candidates_for_case(&value);
        rank_candidate_causes(&mut value);
        assert_eq!(
            value.candidate_causes[0].evidence_level,
            CauseEvidenceLevel::DirectEvidence
        );
        assert!(
            value.candidate_causes[0]
                .ranking_reasons
                .iter()
                .any(|reason| reason.contains("correlation evidence"))
        );
    }

    #[test]
    fn independent_overlapping_sources_are_temporal_correlation() {
        let findings = vec![
            finding(
                "cpu-high",
                vec![reference(DiagnosticEvidenceSource::SystemMetrics, 10)],
                range(2, 8),
            ),
            finding(
                "disk-high",
                vec![reference(DiagnosticEvidenceSource::FileEvents, 11)],
                range(4, 9),
            ),
        ];
        let mut value = case(
            findings,
            vec![
                coverage(
                    RuleDataSource::SystemMetrics,
                    DiagnosticSourceState::Available,
                ),
                coverage(RuleDataSource::FileEvents, DiagnosticSourceState::Available),
            ],
        );
        value.candidate_causes = candidates_for_case(&value);
        rank_candidate_causes(&mut value);
        assert!(value.candidate_causes.iter().all(|candidate| {
            candidate.evidence_level == CauseEvidenceLevel::TemporalCorrelation
        }));
        assert!(value.candidate_causes.iter().all(|candidate| {
            candidate
                .ranking_reasons
                .iter()
                .any(|reason| reason.contains("correlation evidence"))
        }));
    }

    #[test]
    fn shared_stable_process_identity_across_sources_is_strong_correlation() {
        let process = DiagnosticProcessReference {
            session_id: 1,
            process_instance_id: "instance-44-a".to_owned(),
            pid: 44,
        };
        let findings = vec![
            DiagnosticFinding {
                involved_processes: vec![process.clone()],
                ..finding(
                    "process-cpu",
                    vec![reference(DiagnosticEvidenceSource::SystemMetrics, 10)],
                    range(2, 8),
                )
            },
            DiagnosticFinding {
                involved_processes: vec![process],
                ..finding(
                    "process-file-io",
                    vec![reference(DiagnosticEvidenceSource::FileEvents, 11)],
                    range(4, 9),
                )
            },
        ];
        let mut value = case(
            findings,
            vec![
                coverage(
                    RuleDataSource::SystemMetrics,
                    DiagnosticSourceState::Available,
                ),
                coverage(RuleDataSource::FileEvents, DiagnosticSourceState::Available),
            ],
        );
        value.candidate_causes = candidates_for_case(&value);
        rank_candidate_causes(&mut value);
        assert!(value.candidate_causes.iter().all(|candidate| {
            candidate.evidence_level == CauseEvidenceLevel::StrongCorrelation
        }));
    }

    #[test]
    fn incomplete_coverage_and_counter_evidence_lower_rank() {
        let mut value = case(
            vec![finding(
                "disk-high",
                vec![reference(DiagnosticEvidenceSource::SystemMetrics, 12)],
                range(0, 10),
            )],
            vec![coverage(
                RuleDataSource::SystemMetrics,
                DiagnosticSourceState::Partial,
            )],
        );
        value.candidate_causes = candidates_for_case(&value);
        let baseline = {
            let mut copy = value.clone();
            rank_candidate_causes(&mut copy);
            copy.candidate_causes[0].support_score
        };
        value.candidate_causes[0]
            .counter_evidence
            .push("A same-window disk counter remained within its baseline range.".to_owned());
        rank_candidate_causes(&mut value);
        assert!(value.candidate_causes[0].support_score < baseline);
        assert!(
            value.candidate_causes[0]
                .ranking_reasons
                .iter()
                .any(|reason| reason.contains("counter-evidence"))
        );
    }

    #[test]
    fn missing_references_are_unknown_and_never_rank_as_a_cause() {
        let mut value = case(
            vec![finding("unresolved", Vec::new(), range(0, 10))],
            Vec::new(),
        );
        value.candidate_causes = candidates_for_case(&value);
        rank_candidate_causes(&mut value);
        assert_eq!(
            value.candidate_causes[0].evidence_level,
            CauseEvidenceLevel::Unknown
        );
        assert_eq!(value.candidate_causes[0].support_score, 0);
    }

    #[test]
    fn separate_process_instances_do_not_merge_across_pid_reuse() {
        let first = DiagnosticProcessReference {
            session_id: 1,
            process_instance_id: "pid-44-start-a".to_owned(),
            pid: 44,
        };
        let second = DiagnosticProcessReference {
            session_id: 1,
            process_instance_id: "pid-44-start-b".to_owned(),
            pid: 44,
        };
        assert_ne!(first, second);
        let mut value = case(
            vec![
                DiagnosticFinding {
                    involved_processes: vec![first.clone()],
                    ..finding(
                        "first",
                        vec![reference(DiagnosticEvidenceSource::ProcessEvents, 1)],
                        range(1, 3),
                    )
                },
                DiagnosticFinding {
                    involved_processes: vec![second.clone()],
                    ..finding(
                        "second",
                        vec![reference(DiagnosticEvidenceSource::NetworkEvents, 2)],
                        range(2, 4),
                    )
                },
            ],
            vec![
                coverage(
                    RuleDataSource::ProcessEvents,
                    DiagnosticSourceState::Available,
                ),
                coverage(
                    RuleDataSource::NetworkEvents,
                    DiagnosticSourceState::Available,
                ),
            ],
        );
        value.candidate_causes = candidates_for_case(&value);
        rank_candidate_causes(&mut value);
        assert!(value.candidate_causes.iter().all(|candidate| {
            candidate.evidence_level == CauseEvidenceLevel::TemporalCorrelation
        }));
    }

    #[test]
    fn historical_rule_report_preserves_exact_evidence_ids_and_time_window() {
        let report = DiagnosticRunReport {
            schema_version: 1,
            task_id: 7,
            scenario_id: "cpu-anomaly".to_owned(),
            interval: range(0, 20),
            source_coverage: vec![coverage(
                RuleDataSource::SystemMetrics,
                DiagnosticSourceState::Available,
            )],
            executions: vec![RuleExecution {
                rule_id: "cpu.high".to_owned(),
                rule_version: 1,
                priority: 10,
                severity: Severity::Warning,
                state: RuleExecutionState::Matched,
                matches: vec![RuleMatch {
                    time_range: range(4, 8),
                    evidence_references: vec![EvidenceReference::MetricSample {
                        source: "PDH".to_owned(),
                        sample_id: "31".to_owned(),
                    }],
                    evidence_count: 1,
                    explanation: "CPU sample crossed the configured threshold".to_owned(),
                }],
                explanation: "matched".to_owned(),
            }],
            notes: Vec::new(),
        };
        let result = analyze_rule_report(&report, Some(5), Some(2)).unwrap();
        assert_eq!(result.timeline.interval, range(0, 20));
        assert_eq!(result.cases[0].findings.len(), 1);
        assert_eq!(
            result.cases[0].findings[0].evidence[0].reference,
            DiagnosticEvidenceReference::StoredMetric {
                monitor_run_id: 2,
                metric_id: 31
            }
        );
        assert_eq!(result.cases[0].case_type, DiagnosticCaseType::CpuAnomaly);
        let encoded = serde_json::to_string(&result).unwrap();
        let decoded: DiagnosticReport = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, result);
    }

    #[test]
    fn mismatched_session_evidence_is_omitted_with_a_limit_notice() {
        let report = DiagnosticRunReport {
            schema_version: 1,
            task_id: 9,
            scenario_id: "network-anomaly".to_owned(),
            interval: range(0, 20),
            source_coverage: vec![coverage(
                RuleDataSource::ProcessEvents,
                DiagnosticSourceState::Available,
            )],
            executions: vec![RuleExecution {
                rule_id: "process.event".to_owned(),
                rule_version: 1,
                priority: 1,
                severity: Severity::Warning,
                state: RuleExecutionState::Matched,
                matches: vec![RuleMatch {
                    time_range: range(5, 10),
                    evidence_references: vec![EvidenceReference::StoredEvent {
                        session_id: 4,
                        event_id: 22,
                    }],
                    evidence_count: 1,
                    explanation: "event match".to_owned(),
                }],
                explanation: "matched".to_owned(),
            }],
            notes: Vec::new(),
        };
        let result = analyze_rule_report(&report, Some(5), None).unwrap();
        assert!(result.cases[0].evidence.is_empty());
        assert_eq!(result.cases[0].confidence, ConfidenceLevel::Low);
        assert!(
            result.cases[0]
                .limitations
                .iter()
                .any(|note| { note.contains("reference could not be resolved") })
        );
    }

    #[test]
    fn no_rule_match_is_not_reported_as_proof_of_no_issue() {
        let report = DiagnosticRunReport {
            schema_version: 1,
            task_id: 8,
            scenario_id: "memory-growth".to_owned(),
            interval: range(0, 60),
            source_coverage: vec![coverage(
                RuleDataSource::SystemMetrics,
                DiagnosticSourceState::Available,
            )],
            executions: Vec::new(),
            notes: Vec::new(),
        };
        let result = analyze_rule_report(&report, None, Some(2)).unwrap();
        assert_eq!(result.cases[0].confidence, ConfidenceLevel::Low);
        assert!(
            result
                .limitations
                .iter()
                .any(|note| note.contains("not evidence that the system had no issue"))
        );
        assert!(result.cases[0].affected_processes.is_empty());
    }

    #[test]
    fn large_report_is_bounded_and_rejected_explicitly() {
        let mut report = DiagnosticRunReport {
            schema_version: 1,
            task_id: 1,
            scenario_id: "cpu-anomaly".to_owned(),
            interval: range(0, 10),
            source_coverage: Vec::new(),
            executions: Vec::new(),
            notes: Vec::new(),
        };
        let references = vec![EvidenceReference::StoredEvent {
            session_id: 1,
            event_id: 1,
        }];
        report.executions.push(RuleExecution {
            rule_id: "large".to_owned(),
            rule_version: 1,
            priority: 1,
            severity: Severity::Warning,
            state: RuleExecutionState::Matched,
            matches: (0..=MAX_DIAGNOSTIC_FINDINGS)
                .map(|index| RuleMatch {
                    time_range: range(0, 1),
                    evidence_references: references.clone(),
                    evidence_count: 1,
                    explanation: format!("finding {index}"),
                })
                .collect(),
            explanation: "large run".to_owned(),
        });
        assert!(matches!(
            analyze_rule_report(&report, Some(1), None),
            Err(RootCauseError::ResourceLimit { .. })
        ));
    }
}
