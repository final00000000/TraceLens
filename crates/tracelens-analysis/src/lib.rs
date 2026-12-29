//! Explainable, deterministic diagnostics over caller-supplied trace evidence.
//!
//! This crate does not collect data. Callers must provide timestamped metric
//! samples and event references, along with an explicit completeness report.
//! Missing completeness metadata is treated as unknown, never as complete.

use std::collections::BTreeMap;
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};

pub mod performance;
pub mod profiler;
pub mod root_cause;
pub mod rules;
pub mod scenarios;

pub const DIAGNOSTIC_SCHEMA_VERSION: u32 = 1;
pub const CPU_SPIKE_RULE_ID: &str = "tracelens.cpu.threshold-run";
pub const DISK_IO_SPIKE_RULE_ID: &str = "tracelens.disk-io.threshold-run";
pub const ABNORMAL_EXIT_RULE_ID: &str = "tracelens.process.unexpected-exit-status";
pub const FILE_ACTIVITY_RULE_ID: &str = "tracelens.file.activity-frequency";

/// A closed time interval used by an analysis request or a source record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeRange {
    pub start: SystemTime,
    pub end: SystemTime,
}

impl TimeRange {
    pub fn new(start: SystemTime, end: SystemTime) -> Result<Self, AnalysisError> {
        if end < start {
            return Err(AnalysisError::InvalidInput(
                "time range end precedes its start".to_owned(),
            ));
        }
        Ok(Self { start, end })
    }

    fn contains(&self, other: &Self) -> bool {
        self.start <= other.start && other.end <= self.end
    }

    fn overlaps(&self, other: &Self) -> bool {
        self.start <= other.end && other.start <= self.end
    }

    fn duration(&self) -> Duration {
        self.end.duration_since(self.start).unwrap_or_default()
    }
}

/// Stable references to the original event or metric record used by a finding.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EvidenceReference {
    StoredEvent {
        session_id: i64,
        event_id: i64,
    },
    StoredFileActivity {
        activity_id: i64,
        session_id: Option<i64>,
    },
    StoredNetworkEvent {
        network_event_id: i64,
        session_id: i64,
    },
    MetricSample {
        source: String,
        sample_id: String,
    },
}

/// A small, human-readable projection of one referenced source record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceRecord {
    pub reference: EvidenceReference,
    pub timestamp: SystemTime,
    pub detail: String,
}

/// Metric families normalized for the first diagnostic rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MetricKind {
    CpuUtilizationPercent,
    DiskIoBytesPerSecond,
}

impl MetricKind {
    fn unit(self) -> &'static str {
        match self {
            Self::CpuUtilizationPercent => "%",
            Self::DiskIoBytesPerSecond => "bytes/second",
        }
    }

    fn source(self) -> DataSource {
        match self {
            Self::CpuUtilizationPercent => DataSource::CpuMetrics,
            Self::DiskIoBytesPerSecond => DataSource::DiskIoMetrics,
        }
    }
}

/// One measured value over a stated interval. CPU values are percentages from
/// 0 through 100. Disk values are normalized bytes per second.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MetricSample {
    /// Stable identity assigned by the source adapter.
    pub sample_id: String,
    /// Provider, counter, or other named source of this sample.
    pub source: String,
    pub interval: TimeRange,
    pub metric: MetricKind,
    /// `None` means system-wide. A process ID scopes process-specific metrics.
    pub process_id: Option<u32>,
    /// Disk/device scope when supplied by the provider.
    pub device: Option<String>,
    pub value: f64,
}

/// File operation types counted by the file-activity rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileOperation {
    Create,
    Read,
    Write,
    Delete,
    Rename,
    Other,
}

/// A normalized file operation with an identity for its original event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileActivityObservation {
    pub timestamp: SystemTime,
    pub process_id: u32,
    /// Optional caller-provided grouping label. Callers may redact or bucket it.
    pub resource_label: Option<String>,
    pub operation: FileOperation,
    pub reference: EvidenceReference,
}

/// A process exit record. An absent exit status is insufficient to evaluate
/// the configured unexpected-status rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessExitObservation {
    pub timestamp: SystemTime,
    pub process_id: u32,
    pub image_name: Option<String>,
    pub exit_status: Option<i64>,
    pub reference: EvidenceReference,
}

/// Data sources for which completeness can be reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DataSource {
    CpuMetrics,
    DiskIoMetrics,
    ProcessExitEvents,
    FileActivityEvents,
}

/// What the source adapter can assert about its coverage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompletenessState {
    /// The adapter has affirmative coverage evidence for the entire interval.
    Complete,
    /// The adapter knows that part of the interval or record set is missing.
    Partial,
    /// The adapter cannot establish whether coverage is complete.
    Unknown,
}

/// Distinct loss counters that can weaken a finding's evidence quality.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LossCounters {
    pub etw_events: u64,
    pub etw_buffers: u64,
    pub collector_queue: u64,
    pub storage_queue: u64,
    pub decode_errors: u64,
}

/// Source and interval coverage supplied by the data adapter. Zero loss
/// counters alone do not establish complete coverage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataCompleteness {
    pub source: DataSource,
    pub interval: TimeRange,
    pub state: CompletenessState,
    pub observed_records: u64,
    pub expected_records: Option<u64>,
    pub losses: LossCounters,
    pub missing_intervals: Vec<TimeRange>,
    pub notes: Vec<String>,
}

/// All evidence available to one analysis run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AnalysisInput {
    /// `None` for data not yet associated with a persisted TraceLens session.
    pub session_id: Option<i64>,
    pub interval: TimeRange,
    pub metric_samples: Vec<MetricSample>,
    pub file_activity: Vec<FileActivityObservation>,
    pub process_exits: Vec<ProcessExitObservation>,
    pub completeness: Vec<DataCompleteness>,
}

/// Settings that define the exact rule evaluated by the engine.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AnalysisConfig {
    pub cpu: MetricThresholdRule,
    pub disk_io: MetricThresholdRule,
    pub unexpected_exit_status: UnexpectedExitRule,
    pub file_activity: FileActivityRule,
    /// Maximum number of source references embedded in one finding. Truncation
    /// is represented explicitly and the full evidence count is retained.
    pub max_evidence_per_finding: usize,
}

/// A sustained threshold rule over metric samples.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MetricThresholdRule {
    pub threshold: f64,
    pub minimum_consecutive_samples: usize,
    pub maximum_gap_between_samples: Duration,
}

/// A nonzero or otherwise unexpected status is a rule match only when the
/// observed status differs from this configured expected status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnexpectedExitRule {
    pub expected_status: i64,
}

/// A fixed-window count rule for file operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileActivityRule {
    pub window: Duration,
    pub minimum_operations: usize,
}

impl Default for AnalysisConfig {
    fn default() -> Self {
        Self {
            cpu: MetricThresholdRule {
                threshold: 90.0,
                minimum_consecutive_samples: 2,
                maximum_gap_between_samples: Duration::from_secs(2),
            },
            disk_io: MetricThresholdRule {
                threshold: 100_000_000.0,
                minimum_consecutive_samples: 2,
                maximum_gap_between_samples: Duration::from_secs(2),
            },
            unexpected_exit_status: UnexpectedExitRule { expected_status: 0 },
            file_activity: FileActivityRule {
                window: Duration::from_secs(60),
                minimum_operations: 100,
            },
            max_evidence_per_finding: 10_000,
        }
    }
}

/// Severity communicates triage priority, not impact or root cause.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Informational,
    Warning,
    High,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleCategory {
    Cpu,
    DiskIo,
    ProcessExit,
    FileActivity,
}

/// A finding reports the rule, observed value, source references, coverage,
/// confidence rationale, and limits on interpretation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    pub schema_version: u32,
    pub session_id: Option<i64>,
    pub rule_id: String,
    pub rule_version: u32,
    pub category: RuleCategory,
    pub severity: Severity,
    pub title: String,
    pub summary: String,
    pub subject: String,
    pub interval: TimeRange,
    pub parameters: BTreeMap<String, String>,
    pub observed_value: f64,
    pub unit: String,
    pub threshold: String,
    pub evidence: Vec<EvidenceRecord>,
    pub total_evidence_count: u64,
    pub evidence_truncated: bool,
    pub completeness: Vec<DataCompleteness>,
    pub confidence: Confidence,
    pub interpretation_limit: String,
}

/// Confidence is the strength of the observation against the stated rule. It
/// is not a probability that one event caused another.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Confidence {
    pub level: ConfidenceLevel,
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfidenceLevel {
    Low,
    Moderate,
    High,
}

/// Per-rule status includes rules that could not run because a source was
/// unavailable or the supplied records lacked required fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleAssessment {
    pub rule_id: String,
    pub state: RuleAssessmentState,
    pub observations_considered: u64,
    pub findings_emitted: u64,
    pub explanation: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleAssessmentState {
    Evaluated,
    InsufficientData,
}

/// Complete result of a deterministic diagnostic run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiagnosticReport {
    pub schema_version: u32,
    pub session_id: Option<i64>,
    pub interval: TimeRange,
    pub findings: Vec<Finding>,
    pub assessments: Vec<RuleAssessment>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnalysisError {
    InvalidInput(String),
}

impl std::fmt::Display for AnalysisError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidInput(message) => write!(f, "invalid diagnostic input: {message}"),
        }
    }
}

impl std::error::Error for AnalysisError {}

/// Run all P4 rules. This function is pure and performs no collection,
/// persistence, networking, or background work.
pub fn analyze(
    input: &AnalysisInput,
    config: &AnalysisConfig,
) -> Result<DiagnosticReport, AnalysisError> {
    validate_input(input, config)?;
    let mut findings = Vec::new();
    let mut assessments = Vec::with_capacity(4);

    analyze_metric_rule(
        input,
        config,
        MetricKind::CpuUtilizationPercent,
        &config.cpu,
        CPU_SPIKE_RULE_ID,
        RuleCategory::Cpu,
        "CPU utilization threshold run",
        &mut findings,
        &mut assessments,
    );
    analyze_metric_rule(
        input,
        config,
        MetricKind::DiskIoBytesPerSecond,
        &config.disk_io,
        DISK_IO_SPIKE_RULE_ID,
        RuleCategory::DiskIo,
        "Disk I/O throughput threshold run",
        &mut findings,
        &mut assessments,
    );
    analyze_process_exits(input, config, &mut findings, &mut assessments);
    analyze_file_activity(input, config, &mut findings, &mut assessments);

    findings.sort_by(|left, right| {
        left.interval
            .start
            .cmp(&right.interval.start)
            .then_with(|| left.rule_id.cmp(&right.rule_id))
            .then_with(|| left.subject.cmp(&right.subject))
            .then_with(|| left.summary.cmp(&right.summary))
    });
    assessments.sort_by(|left, right| left.rule_id.cmp(&right.rule_id));

    Ok(DiagnosticReport {
        schema_version: DIAGNOSTIC_SCHEMA_VERSION,
        session_id: input.session_id,
        interval: input.interval.clone(),
        findings,
        assessments,
    })
}

fn validate_input(input: &AnalysisInput, config: &AnalysisConfig) -> Result<(), AnalysisError> {
    if input.interval.end < input.interval.start {
        return invalid("analysis interval end precedes its start");
    }
    if input.session_id.is_some_and(|id| id <= 0) {
        return invalid("session ID must be positive when supplied");
    }
    for (name, rule) in [("CPU", &config.cpu), ("disk I/O", &config.disk_io)] {
        if !rule.threshold.is_finite() || rule.threshold < 0.0 {
            return invalid(format!("{name} threshold must be finite and nonnegative"));
        }
        if rule.minimum_consecutive_samples == 0 {
            return invalid(format!("{name} minimum sample count must be positive"));
        }
    }
    if config.cpu.threshold > 100.0 {
        return invalid("CPU percentage threshold must not exceed 100");
    }
    if config.file_activity.window.is_zero() || config.file_activity.minimum_operations == 0 {
        return invalid("file activity window and operation threshold must be positive");
    }
    if config.max_evidence_per_finding == 0 {
        return invalid("maximum evidence per finding must be positive");
    }

    for sample in &input.metric_samples {
        if sample.sample_id.trim().is_empty() || sample.source.trim().is_empty() {
            return invalid("metric sample source and ID must not be empty");
        }
        validate_contained_range(&input.interval, &sample.interval, "metric sample")?;
        if !sample.value.is_finite() || sample.value < 0.0 {
            return invalid(format!(
                "metric sample {} must have a finite nonnegative value",
                sample.sample_id
            ));
        }
        if sample.metric == MetricKind::CpuUtilizationPercent && sample.value > 100.0 {
            return invalid(format!(
                "CPU sample {} exceeds 100 percent",
                sample.sample_id
            ));
        }
    }
    for observation in &input.file_activity {
        validate_point(&input.interval, observation.timestamp, "file activity")?;
        validate_reference(&observation.reference)?;
        validate_session_reference(input.session_id, &observation.reference)?;
        if observation
            .resource_label
            .as_ref()
            .is_some_and(|label| label.trim().is_empty())
        {
            return invalid("file activity resource label must not be empty when supplied");
        }
    }
    for exit in &input.process_exits {
        validate_point(&input.interval, exit.timestamp, "process exit")?;
        validate_reference(&exit.reference)?;
        validate_session_reference(input.session_id, &exit.reference)?;
    }
    for coverage in &input.completeness {
        validate_contained_range(&input.interval, &coverage.interval, "completeness")?;
        for missing in &coverage.missing_intervals {
            validate_contained_range(&coverage.interval, missing, "missing interval")?;
        }
    }
    Ok(())
}

fn validate_contained_range(
    parent: &TimeRange,
    child: &TimeRange,
    label: &str,
) -> Result<(), AnalysisError> {
    if child.end < child.start {
        return invalid(format!("{label} interval end precedes its start"));
    }
    if !parent.contains(child) {
        return invalid(format!("{label} interval is outside the analysis interval"));
    }
    Ok(())
}

fn validate_point(
    parent: &TimeRange,
    timestamp: SystemTime,
    label: &str,
) -> Result<(), AnalysisError> {
    if timestamp < parent.start || timestamp > parent.end {
        return invalid(format!(
            "{label} timestamp is outside the analysis interval"
        ));
    }
    Ok(())
}

fn validate_reference(reference: &EvidenceReference) -> Result<(), AnalysisError> {
    match reference {
        EvidenceReference::StoredEvent {
            session_id,
            event_id,
        } if *session_id <= 0 || *event_id <= 0 => {
            invalid("stored event evidence IDs must be positive")
        }
        EvidenceReference::StoredFileActivity {
            activity_id,
            session_id,
        } if *activity_id <= 0 || session_id.is_some_and(|value| value <= 0) => {
            invalid("stored file activity evidence IDs must be positive")
        }
        EvidenceReference::StoredNetworkEvent {
            network_event_id,
            session_id,
        } if *network_event_id <= 0 || *session_id <= 0 => {
            invalid("stored network evidence IDs must be positive")
        }
        EvidenceReference::MetricSample { source, sample_id }
            if source.trim().is_empty() || sample_id.trim().is_empty() =>
        {
            invalid("metric evidence source and sample ID must not be empty")
        }
        _ => Ok(()),
    }
}

fn validate_session_reference(
    analysis_session_id: Option<i64>,
    reference: &EvidenceReference,
) -> Result<(), AnalysisError> {
    if let (Some(analysis_session_id), EvidenceReference::StoredEvent { session_id, .. }) =
        (analysis_session_id, reference)
        && analysis_session_id != *session_id
    {
        return invalid("stored event evidence belongs to a different session");
    }
    if let (
        Some(analysis_session_id),
        EvidenceReference::StoredFileActivity {
            session_id: Some(session_id),
            ..
        },
    ) = (analysis_session_id, reference)
        && analysis_session_id != *session_id
    {
        return invalid("stored file activity evidence belongs to a different session");
    }
    if let (Some(analysis_session_id), EvidenceReference::StoredNetworkEvent { session_id, .. }) =
        (analysis_session_id, reference)
        && analysis_session_id != *session_id
    {
        return invalid("stored network evidence belongs to a different session");
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn analyze_metric_rule(
    input: &AnalysisInput,
    config: &AnalysisConfig,
    metric: MetricKind,
    rule: &MetricThresholdRule,
    rule_id: &str,
    category: RuleCategory,
    title: &str,
    findings: &mut Vec<Finding>,
    assessments: &mut Vec<RuleAssessment>,
) {
    let mut groups: BTreeMap<(Option<u32>, Option<String>), Vec<&MetricSample>> = BTreeMap::new();
    for sample in input
        .metric_samples
        .iter()
        .filter(|sample| sample.metric == metric)
    {
        groups
            .entry((sample.process_id, sample.device.clone()))
            .or_default()
            .push(sample);
    }

    let observations = groups.values().map(Vec::len).sum::<usize>() as u64;
    let source_available = observations > 0
        || input
            .completeness
            .iter()
            .any(|coverage| coverage.source == metric.source());
    if !source_available {
        assessments.push(assessment(
            rule_id,
            RuleAssessmentState::InsufficientData,
            observations,
            0,
            format!(
                "{} source data was not supplied",
                metric_source_label(metric)
            ),
        ));
        return;
    }

    for ((process_id, device), mut samples) in groups {
        samples.sort_by(|left, right| {
            left.interval
                .start
                .cmp(&right.interval.start)
                .then_with(|| left.interval.end.cmp(&right.interval.end))
                .then_with(|| left.source.cmp(&right.source))
                .then_with(|| left.sample_id.cmp(&right.sample_id))
        });
        let mut run = Vec::new();
        for sample in samples {
            let continues = run.last().is_none_or(|previous: &&MetricSample| {
                let gap = sample
                    .interval
                    .start
                    .duration_since(previous.interval.end)
                    .unwrap_or_default();
                gap <= rule.maximum_gap_between_samples
            });
            if sample.value >= rule.threshold {
                if !continues {
                    emit_metric_run(
                        input,
                        config,
                        metric,
                        rule,
                        rule_id,
                        category,
                        title,
                        process_id,
                        device.as_deref(),
                        &run,
                        findings,
                    );
                    run.clear();
                }
                run.push(sample);
            } else {
                emit_metric_run(
                    input,
                    config,
                    metric,
                    rule,
                    rule_id,
                    category,
                    title,
                    process_id,
                    device.as_deref(),
                    &run,
                    findings,
                );
                run.clear();
            }
        }
        emit_metric_run(
            input,
            config,
            metric,
            rule,
            rule_id,
            category,
            title,
            process_id,
            device.as_deref(),
            &run,
            findings,
        );
    }

    let emitted = findings
        .iter()
        .filter(|finding| finding.rule_id == rule_id)
        .count() as u64;
    assessments.push(assessment(
        rule_id,
        RuleAssessmentState::Evaluated,
        observations,
        emitted,
        format!(
            "evaluated {observations} {} samples using threshold {} {} and at least {} consecutive samples",
            metric_source_label(metric),
            rule.threshold,
            metric.unit(),
            rule.minimum_consecutive_samples
        ),
    ));
}

#[allow(clippy::too_many_arguments)]
fn emit_metric_run(
    input: &AnalysisInput,
    config: &AnalysisConfig,
    metric: MetricKind,
    rule: &MetricThresholdRule,
    rule_id: &str,
    category: RuleCategory,
    title: &str,
    process_id: Option<u32>,
    device: Option<&str>,
    run: &[&MetricSample],
    findings: &mut Vec<Finding>,
) {
    if run.len() < rule.minimum_consecutive_samples {
        return;
    }
    let interval = TimeRange {
        start: run[0].interval.start,
        end: run[run.len() - 1].interval.end,
    };
    let max_value = run
        .iter()
        .map(|sample| sample.value)
        .fold(f64::NEG_INFINITY, f64::max);
    let evidence = run
        .iter()
        .map(|sample| EvidenceRecord {
            reference: EvidenceReference::MetricSample {
                source: sample.source.clone(),
                sample_id: sample.sample_id.clone(),
            },
            timestamp: sample.interval.end,
            detail: format!(
                "{:?} measured {} {} over {:?}..{:?}",
                metric,
                sample.value,
                metric.unit(),
                sample.interval.start,
                sample.interval.end
            ),
        })
        .collect::<Vec<_>>();
    let subject = match (process_id, device) {
        (Some(pid), Some(device)) => format!("process {pid}, device {device}"),
        (Some(pid), None) => format!("process {pid}"),
        (None, Some(device)) => format!("system, device {device}"),
        (None, None) => "system-wide".to_owned(),
    };
    let completeness =
        matching_completeness(input, metric.source(), &interval, evidence.len() as u64);
    let confidence = confidence_for(
        &completeness,
        &interval,
        "threshold samples are directly referenced",
    );
    findings.push(build_finding(input, config, FindingDraft {
        rule_id,
        category,
        severity: Severity::Warning,
        title,
        summary: format!(
            "{} reached {} {} or higher for {} consecutive samples. This reports a threshold pattern and does not identify a cause.",
            metric_source_label(metric),
            rule.threshold,
            metric.unit(),
            run.len()
        ),
        subject,
        interval,
        parameters: BTreeMap::from([
            ("threshold".to_owned(), rule.threshold.to_string()),
            (
                "minimum_consecutive_samples".to_owned(),
                rule.minimum_consecutive_samples.to_string(),
            ),
            (
                "maximum_gap_ms".to_owned(),
                rule.maximum_gap_between_samples.as_millis().to_string(),
            ),
        ]),
        observed_value: max_value,
        unit: metric.unit(),
        threshold: format!("{} {}", rule.threshold, metric.unit()),
        evidence,
        completeness,
        confidence,
        interpretation_limit: "A threshold match describes the measured interval. It does not establish a system-wide performance cause or user impact.".to_owned(),
    }));
}

fn analyze_process_exits(
    input: &AnalysisInput,
    config: &AnalysisConfig,
    findings: &mut Vec<Finding>,
    assessments: &mut Vec<RuleAssessment>,
) {
    let known_statuses = input
        .process_exits
        .iter()
        .filter(|exit| exit.exit_status.is_some())
        .collect::<Vec<_>>();
    let source_available = !input.process_exits.is_empty()
        || input
            .completeness
            .iter()
            .any(|coverage| coverage.source == DataSource::ProcessExitEvents);
    if !source_available {
        assessments.push(assessment(
            ABNORMAL_EXIT_RULE_ID,
            RuleAssessmentState::InsufficientData,
            0,
            0,
            "process exit records were not supplied".to_owned(),
        ));
        return;
    }
    if known_statuses.is_empty() && !input.process_exits.is_empty() {
        assessments.push(assessment(
            ABNORMAL_EXIT_RULE_ID,
            RuleAssessmentState::InsufficientData,
            input.process_exits.len() as u64,
            0,
            "exit records have no exit status, so the configured expected-status rule cannot be evaluated".to_owned(),
        ));
        return;
    }

    for exit in &known_statuses {
        let status = exit.exit_status.expect("known status was filtered above");
        if status == config.unexpected_exit_status.expected_status {
            continue;
        }
        let interval = TimeRange {
            start: exit.timestamp,
            end: exit.timestamp,
        };
        let evidence = vec![EvidenceRecord {
            reference: exit.reference.clone(),
            timestamp: exit.timestamp,
            detail: format!("process {} exited with status {status}", exit.process_id),
        }];
        let subject = exit.image_name.as_ref().map_or_else(
            || format!("process {}", exit.process_id),
            |image| format!("process {} ({image})", exit.process_id),
        );
        let completeness =
            matching_completeness(input, DataSource::ProcessExitEvents, &interval, 1);
        let confidence = confidence_for(
            &completeness,
            &interval,
            "exit status is present in the referenced event",
        );
        findings.push(build_finding(input, config, FindingDraft {
            rule_id: ABNORMAL_EXIT_RULE_ID,
            category: RuleCategory::ProcessExit,
            severity: Severity::Warning,
            title: "Process exit status differed from expectation",
            summary: format!(
                "Process {} exited with status {status}, which differs from configured expected status {}. This rule reports a status deviation and does not classify a crash or explain why the process exited.",
                exit.process_id, config.unexpected_exit_status.expected_status
            ),
            subject,
            interval,
            parameters: BTreeMap::from([(
                "expected_status".to_owned(),
                config.unexpected_exit_status.expected_status.to_string(),
            )]),
            observed_value: status as f64,
            unit: "exit status",
            threshold: format!("expected {}", config.unexpected_exit_status.expected_status),
            evidence,
            completeness,
            confidence,
            interpretation_limit: "A status deviation alone does not prove a crash, user-visible failure, or causal relationship with other events.".to_owned(),
        }));
    }
    let emitted = findings
        .iter()
        .filter(|finding| finding.rule_id == ABNORMAL_EXIT_RULE_ID)
        .count() as u64;
    let missing_statuses = input.process_exits.len() - known_statuses.len();
    let explanation = if missing_statuses == 0 {
        format!(
            "compared {} recorded exit statuses with configured expected status {}",
            known_statuses.len(),
            config.unexpected_exit_status.expected_status
        )
    } else {
        format!(
            "compared {} recorded exit statuses with configured expected status {}; {} other exit records had no status",
            known_statuses.len(),
            config.unexpected_exit_status.expected_status,
            missing_statuses
        )
    };
    assessments.push(assessment(
        ABNORMAL_EXIT_RULE_ID,
        RuleAssessmentState::Evaluated,
        known_statuses.len() as u64,
        emitted,
        explanation,
    ));
}

fn analyze_file_activity(
    input: &AnalysisInput,
    config: &AnalysisConfig,
    findings: &mut Vec<Finding>,
    assessments: &mut Vec<RuleAssessment>,
) {
    let source_available = !input.file_activity.is_empty()
        || input
            .completeness
            .iter()
            .any(|coverage| coverage.source == DataSource::FileActivityEvents);
    if !source_available {
        assessments.push(assessment(
            FILE_ACTIVITY_RULE_ID,
            RuleAssessmentState::InsufficientData,
            0,
            0,
            "file activity events were not supplied".to_owned(),
        ));
        return;
    }
    if input.interval.duration() < config.file_activity.window {
        assessments.push(assessment(
            FILE_ACTIVITY_RULE_ID,
            RuleAssessmentState::InsufficientData,
            input.file_activity.len() as u64,
            0,
            "analysis interval is shorter than the configured file-activity window".to_owned(),
        ));
        return;
    }

    let window_ns = config.file_activity.window.as_nanos();
    let mut groups: BTreeMap<(u32, Option<String>, u128), Vec<&FileActivityObservation>> =
        BTreeMap::new();
    for event in &input.file_activity {
        let offset = event
            .timestamp
            .duration_since(input.interval.start)
            .unwrap_or_default()
            .as_nanos();
        let bucket_offset = if event.timestamp == input.interval.end
            && offset > 0
            && offset.is_multiple_of(window_ns)
        {
            offset - 1
        } else {
            offset
        };
        let bucket = bucket_offset / window_ns;
        groups
            .entry((event.process_id, event.resource_label.clone(), bucket))
            .or_default()
            .push(event);
    }

    let mut evaluated_observations = 0_u64;
    for ((process_id, resource_label, bucket), mut events) in groups {
        events.sort_by(|left, right| {
            left.timestamp
                .cmp(&right.timestamp)
                .then_with(|| left.reference.cmp(&right.reference))
        });
        let bucket_offset = window_ns.saturating_mul(bucket);
        let bucket_start = input
            .interval
            .start
            .checked_add(duration_from_nanos(bucket_offset))
            .unwrap_or(input.interval.end);
        let bucket_end = bucket_start
            .checked_add(config.file_activity.window)
            .unwrap_or(input.interval.end)
            .min(input.interval.end);
        if bucket_start
            .checked_add(config.file_activity.window)
            .is_none_or(|window_end| window_end > input.interval.end)
        {
            continue;
        }
        evaluated_observations += events.len() as u64;
        if events.len() < config.file_activity.minimum_operations {
            continue;
        }
        let interval = TimeRange {
            start: bucket_start,
            end: bucket_end,
        };
        let evidence = events
            .iter()
            .map(|event| EvidenceRecord {
                reference: event.reference.clone(),
                timestamp: event.timestamp,
                detail: format!(
                    "{:?} file activity by process {}",
                    event.operation, event.process_id
                ),
            })
            .collect::<Vec<_>>();
        let subject = resource_label.map_or_else(
            || format!("process {process_id}"),
            |label| format!("process {process_id}, resource {label}"),
        );
        let completeness = matching_completeness(
            input,
            DataSource::FileActivityEvents,
            &interval,
            evidence.len() as u64,
        );
        let confidence = confidence_for(
            &completeness,
            &interval,
            "every counted operation has an event reference",
        );
        findings.push(build_finding(input, config, FindingDraft {
            rule_id: FILE_ACTIVITY_RULE_ID,
            category: RuleCategory::FileActivity,
            severity: Severity::Warning,
            title: "High file activity frequency",
            summary: format!(
                "Observed {} file operations by process {} in a {} second window, meeting the configured minimum of {}. This count does not identify whether the activity is harmful.",
                events.len(), process_id, config.file_activity.window.as_secs_f64(), config.file_activity.minimum_operations
            ),
            subject,
            interval,
            parameters: BTreeMap::from([
                ("window_ms".to_owned(), config.file_activity.window.as_millis().to_string()),
                (
                    "minimum_operations".to_owned(),
                    config.file_activity.minimum_operations.to_string(),
                ),
            ]),
            observed_value: events.len() as f64,
            unit: "operations/window",
            threshold: format!("at least {} operations", config.file_activity.minimum_operations),
            evidence,
            completeness,
            confidence,
            interpretation_limit: "Operation frequency alone does not establish unusual intent, data loss, disk saturation, or causation.".to_owned(),
        }));
    }
    let emitted = findings
        .iter()
        .filter(|finding| finding.rule_id == FILE_ACTIVITY_RULE_ID)
        .count() as u64;
    let partial_window_observations = input.file_activity.len() as u64 - evaluated_observations;
    let explanation = if partial_window_observations == 0 {
        format!(
            "counted file operations in complete windows of {} ms with threshold {}",
            config.file_activity.window.as_millis(),
            config.file_activity.minimum_operations
        )
    } else {
        format!(
            "counted {} file operations in complete windows of {} ms with threshold {}; {} operations in the partial trailing window were not evaluated",
            evaluated_observations,
            config.file_activity.window.as_millis(),
            config.file_activity.minimum_operations,
            partial_window_observations
        )
    };
    assessments.push(assessment(
        FILE_ACTIVITY_RULE_ID,
        RuleAssessmentState::Evaluated,
        evaluated_observations,
        emitted,
        explanation,
    ));
}

struct FindingDraft<'a> {
    rule_id: &'a str,
    category: RuleCategory,
    severity: Severity,
    title: &'a str,
    summary: String,
    subject: String,
    interval: TimeRange,
    parameters: BTreeMap<String, String>,
    observed_value: f64,
    unit: &'a str,
    threshold: String,
    evidence: Vec<EvidenceRecord>,
    completeness: Vec<DataCompleteness>,
    confidence: Confidence,
    interpretation_limit: String,
}

fn build_finding(
    input: &AnalysisInput,
    config: &AnalysisConfig,
    draft: FindingDraft<'_>,
) -> Finding {
    let total_evidence_count = draft.evidence.len() as u64;
    let evidence_truncated = draft.evidence.len() > config.max_evidence_per_finding;
    let evidence = draft
        .evidence
        .into_iter()
        .take(config.max_evidence_per_finding)
        .collect();
    Finding {
        schema_version: DIAGNOSTIC_SCHEMA_VERSION,
        session_id: input.session_id,
        rule_id: draft.rule_id.to_owned(),
        rule_version: 1,
        category: draft.category,
        severity: draft.severity,
        title: draft.title.to_owned(),
        summary: draft.summary,
        subject: draft.subject,
        interval: draft.interval,
        parameters: draft.parameters,
        observed_value: draft.observed_value,
        unit: draft.unit.to_owned(),
        threshold: draft.threshold,
        evidence,
        total_evidence_count,
        evidence_truncated,
        completeness: draft.completeness,
        confidence: draft.confidence,
        interpretation_limit: draft.interpretation_limit,
    }
}

fn matching_completeness(
    input: &AnalysisInput,
    source: DataSource,
    interval: &TimeRange,
    fallback_observed: u64,
) -> Vec<DataCompleteness> {
    let mut records = input
        .completeness
        .iter()
        .filter(|coverage| coverage.source == source && coverage.interval.overlaps(interval))
        .cloned()
        .collect::<Vec<_>>();
    if records.is_empty() {
        records.push(DataCompleteness {
            source,
            interval: interval.clone(),
            state: CompletenessState::Unknown,
            observed_records: fallback_observed,
            expected_records: None,
            losses: LossCounters::default(),
            missing_intervals: Vec::new(),
            notes: vec!["source adapter did not provide completeness metadata".to_owned()],
        });
    }
    records.sort_by(|left, right| {
        left.interval
            .start
            .cmp(&right.interval.start)
            .then_with(|| left.interval.end.cmp(&right.interval.end))
    });
    records
}

fn confidence_for(
    completeness: &[DataCompleteness],
    interval: &TimeRange,
    evidence_reason: &str,
) -> Confidence {
    let mut reasons = vec![evidence_reason.to_owned()];
    let has_full_coverage = completeness
        .iter()
        .any(|coverage| coverage.interval.contains(interval));
    let all_coverage_is_sound = completeness.iter().all(|coverage| {
        coverage.state == CompletenessState::Complete
            && coverage.losses.etw_events == 0
            && coverage.losses.etw_buffers == 0
            && coverage.losses.collector_queue == 0
            && coverage.losses.storage_queue == 0
            && coverage.losses.decode_errors == 0
            && coverage.missing_intervals.is_empty()
            && coverage
                .expected_records
                .is_none_or(|expected| expected == coverage.observed_records)
    });
    let fully_covered = has_full_coverage && all_coverage_is_sound;
    if fully_covered {
        reasons.push(
            "source adapter reported complete coverage with no recorded losses or gaps".to_owned(),
        );
        Confidence {
            level: ConfidenceLevel::High,
            reasons,
        }
    } else {
        reasons.push(
            "coverage is partial or unknown, or the source reported losses or gaps".to_owned(),
        );
        Confidence {
            level: ConfidenceLevel::Low,
            reasons,
        }
    }
}

fn metric_source_label(metric: MetricKind) -> &'static str {
    match metric {
        MetricKind::CpuUtilizationPercent => "CPU",
        MetricKind::DiskIoBytesPerSecond => "disk I/O",
    }
}

fn assessment(
    rule_id: &str,
    state: RuleAssessmentState,
    observations_considered: u64,
    findings_emitted: u64,
    explanation: String,
) -> RuleAssessment {
    RuleAssessment {
        rule_id: rule_id.to_owned(),
        state,
        observations_considered,
        findings_emitted,
        explanation,
    }
}

fn duration_from_nanos(nanos: u128) -> Duration {
    let seconds = (nanos / 1_000_000_000).min(u64::MAX as u128) as u64;
    let subsec_nanos = (nanos % 1_000_000_000) as u32;
    Duration::new(seconds, subsec_nanos)
}

fn invalid<T>(message: impl Into<String>) -> Result<T, AnalysisError> {
    Err(AnalysisError::InvalidInput(message.into()))
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use super::*;

    fn at(seconds: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(seconds)
    }

    fn range(start: u64, end: u64) -> TimeRange {
        TimeRange::new(at(start), at(end)).unwrap()
    }

    fn complete(source: DataSource, start: u64, end: u64, count: u64) -> DataCompleteness {
        DataCompleteness {
            source,
            interval: range(start, end),
            state: CompletenessState::Complete,
            observed_records: count,
            expected_records: Some(count),
            losses: LossCounters::default(),
            missing_intervals: Vec::new(),
            notes: Vec::new(),
        }
    }

    fn metric_sample(
        id: &str,
        start: u64,
        end: u64,
        metric: MetricKind,
        value: f64,
    ) -> MetricSample {
        MetricSample {
            sample_id: id.to_owned(),
            source: "fixture-counter".to_owned(),
            interval: range(start, end),
            metric,
            process_id: None,
            device: None,
            value,
        }
    }

    fn empty_input() -> AnalysisInput {
        AnalysisInput {
            session_id: Some(7),
            interval: range(0, 120),
            metric_samples: Vec::new(),
            file_activity: Vec::new(),
            process_exits: Vec::new(),
            completeness: Vec::new(),
        }
    }

    fn event_reference(event_id: i64) -> EvidenceReference {
        EvidenceReference::StoredEvent {
            session_id: 7,
            event_id,
        }
    }

    #[test]
    fn cpu_and_disk_findings_include_metric_references_and_exact_parameters() {
        let mut input = empty_input();
        input.metric_samples = vec![
            metric_sample("cpu-1", 1, 2, MetricKind::CpuUtilizationPercent, 91.0),
            metric_sample("cpu-2", 2, 3, MetricKind::CpuUtilizationPercent, 96.0),
            metric_sample(
                "disk-1",
                10,
                11,
                MetricKind::DiskIoBytesPerSecond,
                110_000_000.0,
            ),
            metric_sample(
                "disk-2",
                11,
                12,
                MetricKind::DiskIoBytesPerSecond,
                120_000_000.0,
            ),
        ];
        input.completeness = vec![
            complete(DataSource::CpuMetrics, 0, 120, 2),
            complete(DataSource::DiskIoMetrics, 0, 120, 2),
        ];
        let report = analyze(&input, &AnalysisConfig::default()).unwrap();
        assert_eq!(report.findings.len(), 2);
        let cpu = report
            .findings
            .iter()
            .find(|finding| finding.rule_id == CPU_SPIKE_RULE_ID)
            .unwrap();
        assert_eq!(cpu.evidence.len(), 2);
        assert_eq!(
            cpu.evidence[0].reference,
            EvidenceReference::MetricSample {
                source: "fixture-counter".to_owned(),
                sample_id: "cpu-1".to_owned()
            }
        );
        assert_eq!(cpu.parameters["threshold"], "90");
        assert_eq!(cpu.confidence.level, ConfidenceLevel::High);
        let disk = report
            .findings
            .iter()
            .find(|finding| finding.rule_id == DISK_IO_SPIKE_RULE_ID)
            .unwrap();
        assert_eq!(disk.observed_value, 120_000_000.0);
        assert_eq!(disk.unit, "bytes/second");
    }

    #[test]
    fn threshold_is_inclusive_and_runs_must_meet_minimum_sample_count() {
        let mut input = empty_input();
        input.metric_samples = vec![
            metric_sample("at", 1, 2, MetricKind::CpuUtilizationPercent, 90.0),
            metric_sample("at-again", 2, 3, MetricKind::CpuUtilizationPercent, 90.0),
            metric_sample("low", 3, 4, MetricKind::CpuUtilizationPercent, 89.9),
            metric_sample("single", 5, 6, MetricKind::CpuUtilizationPercent, 99.0),
        ];
        let report = analyze(&input, &AnalysisConfig::default()).unwrap();
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.findings[0].observed_value, 90.0);
        assert!(report.assessments.iter().any(|assessment| {
            assessment.rule_id == CPU_SPIKE_RULE_ID
                && assessment.state == RuleAssessmentState::Evaluated
                && assessment.observations_considered == 4
        }));
    }

    #[test]
    fn metric_sample_gap_splits_runs_and_invalid_cpu_values_are_rejected() {
        let mut input = empty_input();
        input.metric_samples = vec![
            metric_sample("first", 1, 2, MetricKind::CpuUtilizationPercent, 95.0),
            metric_sample("second", 10, 11, MetricKind::CpuUtilizationPercent, 96.0),
        ];
        let report = analyze(&input, &AnalysisConfig::default()).unwrap();
        assert!(report.findings.is_empty());

        input.metric_samples[0].value = 100.1;
        assert!(matches!(
            analyze(&input, &AnalysisConfig::default()),
            Err(AnalysisError::InvalidInput(_))
        ));
    }

    #[test]
    fn unknown_or_lost_coverage_reduces_confidence() {
        let mut input = empty_input();
        input.metric_samples = vec![
            metric_sample("one", 1, 2, MetricKind::CpuUtilizationPercent, 92.0),
            metric_sample("two", 2, 3, MetricKind::CpuUtilizationPercent, 93.0),
        ];
        let report = analyze(&input, &AnalysisConfig::default()).unwrap();
        assert_eq!(report.findings[0].confidence.level, ConfidenceLevel::Low);
        assert_eq!(
            report.findings[0].completeness[0].state,
            CompletenessState::Unknown
        );

        input.completeness = vec![DataCompleteness {
            losses: LossCounters {
                collector_queue: 1,
                ..LossCounters::default()
            },
            ..complete(DataSource::CpuMetrics, 0, 120, 2)
        }];
        let report = analyze(&input, &AnalysisConfig::default()).unwrap();
        assert_eq!(report.findings[0].confidence.level, ConfidenceLevel::Low);
        assert_eq!(report.findings[0].completeness[0].losses.collector_queue, 1);
    }

    #[test]
    fn missing_metric_and_file_sources_are_reported_as_unassessed() {
        let report = analyze(&empty_input(), &AnalysisConfig::default()).unwrap();
        for id in [
            CPU_SPIKE_RULE_ID,
            DISK_IO_SPIKE_RULE_ID,
            FILE_ACTIVITY_RULE_ID,
        ] {
            assert!(report.assessments.iter().any(|assessment| {
                assessment.rule_id == id
                    && assessment.state == RuleAssessmentState::InsufficientData
            }));
        }
        assert!(report.findings.is_empty());
    }

    #[test]
    fn exit_status_deviation_is_detected_but_unknown_status_is_not_called_abnormal() {
        let mut input = empty_input();
        input.process_exits = vec![
            ProcessExitObservation {
                timestamp: at(10),
                process_id: 31,
                image_name: Some("worker.exe".to_owned()),
                exit_status: Some(5),
                reference: event_reference(100),
            },
            ProcessExitObservation {
                timestamp: at(11),
                process_id: 32,
                image_name: None,
                exit_status: Some(0),
                reference: event_reference(101),
            },
            ProcessExitObservation {
                timestamp: at(12),
                process_id: 33,
                image_name: None,
                exit_status: None,
                reference: event_reference(102),
            },
        ];
        input.completeness = vec![complete(DataSource::ProcessExitEvents, 0, 120, 3)];
        let report = analyze(&input, &AnalysisConfig::default()).unwrap();
        assert_eq!(report.findings.len(), 1);
        let finding = &report.findings[0];
        assert_eq!(finding.rule_id, ABNORMAL_EXIT_RULE_ID);
        assert_eq!(finding.evidence[0].reference, event_reference(100));
        assert!(finding.summary.contains("does not classify a crash"));
        assert_eq!(finding.confidence.level, ConfidenceLevel::High);
        assert!(report.assessments.iter().any(|assessment| {
            assessment.rule_id == ABNORMAL_EXIT_RULE_ID && assessment.observations_considered == 2
        }));
    }

    #[test]
    fn exit_without_status_yields_insufficient_data() {
        let mut input = empty_input();
        input.process_exits.push(ProcessExitObservation {
            timestamp: at(4),
            process_id: 5,
            image_name: None,
            exit_status: None,
            reference: event_reference(200),
        });
        let report = analyze(&input, &AnalysisConfig::default()).unwrap();
        assert!(report.findings.is_empty());
        assert!(report.assessments.iter().any(|assessment| {
            assessment.rule_id == ABNORMAL_EXIT_RULE_ID
                && assessment.state == RuleAssessmentState::InsufficientData
        }));
    }

    #[test]
    fn complete_exit_source_with_no_exits_is_evaluated_without_findings() {
        let mut input = empty_input();
        input.completeness = vec![complete(DataSource::ProcessExitEvents, 0, 120, 0)];
        let report = analyze(&input, &AnalysisConfig::default()).unwrap();
        assert!(report.findings.is_empty());
        assert!(report.assessments.iter().any(|assessment| {
            assessment.rule_id == ABNORMAL_EXIT_RULE_ID
                && assessment.state == RuleAssessmentState::Evaluated
                && assessment.observations_considered == 0
        }));
    }

    #[test]
    fn stored_evidence_must_match_the_requested_session() {
        let mut input = empty_input();
        input.file_activity.push(FileActivityObservation {
            timestamp: at(5),
            process_id: 8,
            resource_label: None,
            operation: FileOperation::Read,
            reference: EvidenceReference::StoredEvent {
                session_id: 8,
                event_id: 10,
            },
        });
        assert!(matches!(
            analyze(&input, &AnalysisConfig::default()),
            Err(AnalysisError::InvalidInput(message)) if message.contains("different session")
        ));
    }

    #[test]
    fn file_frequency_counts_by_process_resource_and_fixed_window() {
        let mut input = empty_input();
        let mut config = AnalysisConfig::default();
        config.file_activity.minimum_operations = 3;
        for event_id in 1..=3 {
            input.file_activity.push(FileActivityObservation {
                timestamp: at(event_id),
                process_id: 44,
                resource_label: Some("volume:C".to_owned()),
                operation: FileOperation::Read,
                reference: event_reference(event_id as i64),
            });
        }
        input.file_activity.push(FileActivityObservation {
            timestamp: at(61),
            process_id: 44,
            resource_label: Some("volume:C".to_owned()),
            operation: FileOperation::Write,
            reference: event_reference(61),
        });
        input.completeness = vec![complete(DataSource::FileActivityEvents, 0, 120, 4)];
        let report = analyze(&input, &config).unwrap();
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.findings[0].total_evidence_count, 3);
        assert!(report.findings[0].subject.contains("volume:C"));
        assert!(
            report.findings[0]
                .evidence
                .iter()
                .all(|item| { matches!(item.reference, EvidenceReference::StoredEvent { .. }) })
        );
    }

    #[test]
    fn file_evidence_truncation_is_explicit_and_counts_remain_exact() {
        let mut input = empty_input();
        input.file_activity = (1..=4)
            .map(|event_id| FileActivityObservation {
                timestamp: at(event_id),
                process_id: 88,
                resource_label: None,
                operation: FileOperation::Read,
                reference: event_reference(event_id as i64),
            })
            .collect();
        let mut config = AnalysisConfig::default();
        config.file_activity.minimum_operations = 4;
        config.max_evidence_per_finding = 2;
        let report = analyze(&input, &config).unwrap();
        assert_eq!(report.findings[0].evidence.len(), 2);
        assert_eq!(report.findings[0].total_evidence_count, 4);
        assert!(report.findings[0].evidence_truncated);
    }

    #[test]
    fn file_window_boundary_and_partial_tail_are_reported_consistently() {
        let mut input = empty_input();
        let mut config = AnalysisConfig::default();
        config.file_activity.minimum_operations = 2;
        input.file_activity = vec![
            FileActivityObservation {
                timestamp: at(60),
                process_id: 12,
                resource_label: None,
                operation: FileOperation::Read,
                reference: event_reference(60),
            },
            FileActivityObservation {
                timestamp: at(120),
                process_id: 12,
                resource_label: None,
                operation: FileOperation::Write,
                reference: event_reference(120),
            },
        ];
        let report = analyze(&input, &config).unwrap();
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.findings[0].total_evidence_count, 2);
        assert_eq!(report.findings[0].interval, range(60, 120));

        input.interval = range(0, 90);
        input.file_activity = vec![
            FileActivityObservation {
                timestamp: at(61),
                process_id: 12,
                resource_label: None,
                operation: FileOperation::Read,
                reference: event_reference(61),
            },
            FileActivityObservation {
                timestamp: at(70),
                process_id: 12,
                resource_label: None,
                operation: FileOperation::Read,
                reference: event_reference(70),
            },
        ];
        let report = analyze(&input, &config).unwrap();
        assert!(report.findings.is_empty());
        let assessment = report
            .assessments
            .iter()
            .find(|assessment| assessment.rule_id == FILE_ACTIVITY_RULE_ID)
            .unwrap();
        assert_eq!(assessment.observations_considered, 0);
        assert!(assessment.explanation.contains("2 operations"));
        assert!(assessment.explanation.contains("partial trailing window"));
    }

    #[test]
    fn analysis_rejects_out_of_range_and_unidentified_evidence() {
        let mut input = empty_input();
        input.file_activity.push(FileActivityObservation {
            timestamp: at(121),
            process_id: 1,
            resource_label: None,
            operation: FileOperation::Read,
            reference: event_reference(1),
        });
        assert!(matches!(
            analyze(&input, &AnalysisConfig::default()),
            Err(AnalysisError::InvalidInput(_))
        ));
    }
}
