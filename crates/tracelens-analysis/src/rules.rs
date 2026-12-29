//! Versioned, typed rule definitions and bounded deterministic replay.
//!
//! Rule evaluation consumes records already authorized and loaded by the host.
//! It does not collect system data or access storage.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};

use crate::{EvidenceReference, Severity, TimeRange};

pub const RULE_DEFINITION_SCHEMA_VERSION: u32 = 1;
pub const DIAGNOSTIC_RUN_REPORT_SCHEMA_VERSION: u32 = 1;
pub const MAX_RULES_PER_RUN: usize = 1_000;
pub const MAX_OBSERVATIONS_PER_RUN: usize = 100_000;
/// A shared deterministic work budget for validation, scans, sorting, and
/// evidence expansion across every rule in one replay request.
pub const MAX_RULE_OPERATIONS_PER_RUN: usize = 10_000_000;
pub const MAX_RULE_MATCHES: usize = 128;
pub const MAX_EVIDENCE_REFERENCES_PER_MATCH: usize = 1_024;
pub const MAX_EVIDENCE_REFERENCES_PER_RULE: usize = 8_192;
pub const MAX_RULE_CONDITION_DEPTH: usize = 8;
pub const MAX_RULE_CONDITION_NODES: usize = 64;
pub const MAX_RULE_WINDOW: Duration = Duration::from_secs(7 * 24 * 60 * 60);
const OUTPUT_TRUNCATED_NOTE: &str = "Rule output was truncated at the per-rule match or evidence limits; additional matching evidence was omitted.";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleDataSource {
    ProcessEvents,
    FileEvents,
    NetworkEvents,
    SystemMetrics,
}

/// Durable rule identity. A rule ID can have several stored versions, while a
/// rule set may enable only one version at a time.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RuleDefinition {
    pub schema_version: u32,
    pub rule_id: String,
    pub name: String,
    pub description: String,
    pub version: u32,
    pub priority: i32,
    pub enabled: bool,
    pub conditions: RuleCondition,
    pub data_sources: Vec<RuleDataSource>,
    pub severity: Severity,
    pub result_description: String,
    /// Optional author-supplied calibration references. The host must authorize
    /// and resolve these separately. They never become runtime match evidence.
    #[serde(default)]
    pub evidence_references: Vec<EvidenceReference>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RuleCondition {
    EventMatches {
        event_type: Option<String>,
        provider: Option<String>,
        process_id: Option<u32>,
    },
    MetricCompare {
        metric_type: String,
        operator: ComparisonOperator,
        threshold: f64,
    },
    MetricTrend {
        metric_type: String,
        minimum_samples: u32,
        minimum_increase: f64,
        window: Duration,
        process_instance_id: Option<String>,
    },
    AllWithinWindow {
        conditions: Vec<RuleCondition>,
        window: Duration,
    },
    CountInWindow {
        event: EventPredicate,
        window: Duration,
        minimum_count: u32,
    },
    All {
        conditions: Vec<RuleCondition>,
    },
    Any {
        conditions: Vec<RuleCondition>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventPredicate {
    pub event_type: Option<String>,
    pub provider: Option<String>,
    pub process_id: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComparisonOperator {
    GreaterThan,
    GreaterThanOrEqual,
    Equal,
    LessThanOrEqual,
    LessThan,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RuleObservation {
    pub timestamp: SystemTime,
    pub source: RuleDataSource,
    pub evidence: EvidenceReference,
    pub kind: ObservationKind,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ObservationKind {
    Event {
        event_type: String,
        provider: Option<String>,
        process_id: Option<u32>,
        /// Session-scoped identity supplied by a trusted host-side lifecycle
        /// join. PID by itself never populates this field.
        process_instance_id: Option<String>,
    },
    Metric {
        metric_type: String,
        value: f64,
        process_id: Option<u32>,
        process_instance_id: Option<String>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleExecutionState {
    Disabled,
    EvaluatedNoMatch,
    Matched,
    InsufficientData,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RuleMatch {
    pub time_range: TimeRange,
    pub evidence_references: Vec<EvidenceReference>,
    pub evidence_count: u64,
    pub explanation: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RuleExecution {
    pub rule_id: String,
    pub rule_version: u32,
    pub priority: i32,
    pub severity: Severity,
    pub state: RuleExecutionState,
    pub matches: Vec<RuleMatch>,
    pub explanation: String,
}

/// Versioned summary persisted for one automated diagnostic task. Source
/// completeness is explicit and stays separate from finding confidence.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiagnosticRunReport {
    pub schema_version: u32,
    pub task_id: i64,
    pub scenario_id: String,
    pub interval: TimeRange,
    pub source_coverage: Vec<DiagnosticSourceCoverage>,
    pub executions: Vec<RuleExecution>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticSourceCoverage {
    pub source: RuleDataSource,
    pub observed_records: u64,
    pub query_limit_reached: bool,
    pub losses_reported: u64,
    pub state: DiagnosticSourceState,
    pub explanation: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticSourceState {
    Available,
    Partial,
    Unavailable,
    NotRequested,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleError {
    InvalidDefinition(String),
    DuplicateVersion { rule_id: String, version: u32 },
    MultipleEnabledVersions { rule_id: String },
    TooManyRules(usize),
    TooManyObservations(usize),
    OutputLimit(String),
    ResourceLimit,
    Cancelled,
}

impl std::fmt::Display for RuleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidDefinition(message) => write!(f, "invalid rule definition: {message}"),
            Self::DuplicateVersion { rule_id, version } => {
                write!(f, "rule {rule_id} version {version} is duplicated")
            }
            Self::MultipleEnabledVersions { rule_id } => {
                write!(f, "rule {rule_id} has more than one enabled version")
            }
            Self::TooManyRules(count) => write!(f, "rule count {count} exceeds the run limit"),
            Self::TooManyObservations(count) => {
                write!(f, "observation count {count} exceeds the run limit")
            }
            Self::OutputLimit(message) => write!(f, "rule output limit exceeded: {message}"),
            Self::ResourceLimit => f.write_str("rule replay exceeded its shared operation budget"),
            Self::Cancelled => f.write_str("rule replay was cancelled"),
        }
    }
}

impl std::error::Error for RuleError {}

pub fn validate_rule(rule: &RuleDefinition) -> Result<(), RuleError> {
    if rule.schema_version != RULE_DEFINITION_SCHEMA_VERSION {
        return invalid(format!(
            "unsupported rule schema version {}",
            rule.schema_version
        ));
    }
    if rule.rule_id.trim().is_empty()
        || rule.name.trim().is_empty()
        || rule.description.trim().is_empty()
        || rule.result_description.trim().is_empty()
    {
        return invalid("rule identity and descriptions must not be empty");
    }
    if rule.rule_id.len() > 256
        || rule.name.len() > 256
        || rule.description.len() > 4_096
        || rule.result_description.len() > 4_096
    {
        return invalid("rule identity or description exceeds supported text limits");
    }
    if rule.version == 0 {
        return invalid("rule version must be positive");
    }
    if rule.data_sources.is_empty() {
        return invalid("a rule must declare at least one data source");
    }
    if rule.evidence_references.len() > MAX_EVIDENCE_REFERENCES_PER_MATCH {
        return invalid("rule calibration evidence exceeds its reference limit");
    }
    for reference in &rule.evidence_references {
        validate_definition_reference(reference)?;
    }
    let mut sources = BTreeSet::new();
    if rule
        .data_sources
        .iter()
        .any(|source| !sources.insert(*source))
    {
        return invalid("rule data sources must not contain duplicates");
    }
    let mut nodes = 0;
    validate_condition(&rule.conditions, 0, &mut nodes)?;
    validate_condition_sources(&rule.conditions, &rule.data_sources)
}

fn validate_condition_sources(
    condition: &RuleCondition,
    declared_sources: &[RuleDataSource],
) -> Result<(), RuleError> {
    let requires_metrics = matches!(
        condition,
        RuleCondition::MetricCompare { .. } | RuleCondition::MetricTrend { .. }
    );
    if requires_metrics && !declared_sources.contains(&RuleDataSource::SystemMetrics) {
        return invalid("metric conditions must declare the system_metrics data source");
    }
    let requires_events = matches!(
        condition,
        RuleCondition::EventMatches { .. } | RuleCondition::CountInWindow { .. }
    );
    if requires_events
        && !declared_sources.iter().any(|source| {
            matches!(
                source,
                RuleDataSource::ProcessEvents
                    | RuleDataSource::FileEvents
                    | RuleDataSource::NetworkEvents
            )
        })
    {
        return invalid("event conditions must declare an event data source");
    }
    match condition {
        RuleCondition::AllWithinWindow { conditions, .. }
        | RuleCondition::All { conditions }
        | RuleCondition::Any { conditions } => {
            for child in conditions {
                validate_condition_sources(child, declared_sources)?;
            }
        }
        RuleCondition::EventMatches { .. }
        | RuleCondition::MetricCompare { .. }
        | RuleCondition::MetricTrend { .. }
        | RuleCondition::CountInWindow { .. } => {}
    }
    Ok(())
}

pub fn validate_rule_set(rules: &[RuleDefinition]) -> Result<(), RuleError> {
    if rules.len() > MAX_RULES_PER_RUN {
        return Err(RuleError::TooManyRules(rules.len()));
    }
    let mut versions = BTreeSet::new();
    let mut enabled_versions = BTreeSet::new();
    for rule in rules {
        validate_rule(rule)?;
        if !versions.insert((rule.rule_id.as_str(), rule.version)) {
            return Err(RuleError::DuplicateVersion {
                rule_id: rule.rule_id.clone(),
                version: rule.version,
            });
        }
        if rule.enabled && !enabled_versions.insert(rule.rule_id.as_str()) {
            return Err(RuleError::MultipleEnabledVersions {
                rule_id: rule.rule_id.clone(),
            });
        }
    }
    Ok(())
}

pub fn evaluate_rule(
    rule: &RuleDefinition,
    observations: &[RuleObservation],
) -> Result<RuleExecution, RuleError> {
    let cancellation = AtomicBool::new(false);
    let mut budget = ExecutionBudget::new(&cancellation, MAX_RULE_OPERATIONS_PER_RUN);
    budget.spend(MAX_RULE_CONDITION_NODES + rule.evidence_references.len())?;
    validate_rule(rule)?;
    validate_replay_observations(observations, &mut budget)?;
    evaluate_validated_rule(rule, observations, &mut budget)
}

/// Replay a bounded ordered rule set. Higher-priority rules are evaluated
/// first, with rule ID as a stable tie-breaker. Priority does not suppress
/// other matching rules.
pub fn evaluate_rules(
    rules: &[RuleDefinition],
    observations: &[RuleObservation],
    cancellation: &AtomicBool,
) -> Result<Vec<RuleExecution>, RuleError> {
    let mut budget = ExecutionBudget::new(cancellation, MAX_RULE_OPERATIONS_PER_RUN);
    if rules.len() > MAX_RULES_PER_RUN {
        return Err(RuleError::TooManyRules(rules.len()));
    }
    for rule in rules {
        budget.spend(MAX_RULE_CONDITION_NODES + rule.evidence_references.len())?;
    }
    validate_rule_set(rules)?;
    validate_replay_observations(observations, &mut budget)?;
    let mut sorted = rules.iter().collect::<Vec<_>>();
    budget.sorting(sorted.len())?;
    sorted.sort_by(|left, right| {
        right
            .priority
            .cmp(&left.priority)
            .then_with(|| left.rule_id.cmp(&right.rule_id))
            .then_with(|| right.version.cmp(&left.version))
    });
    sorted
        .into_iter()
        .map(|rule| evaluate_validated_rule(rule, observations, &mut budget))
        .collect()
}

struct ExecutionBudget<'a> {
    remaining: usize,
    cancellation: &'a AtomicBool,
}

impl<'a> ExecutionBudget<'a> {
    fn new(cancellation: &'a AtomicBool, operations: usize) -> Self {
        Self {
            remaining: operations,
            cancellation,
        }
    }

    fn spend(&mut self, operations: usize) -> Result<(), RuleError> {
        if self.cancellation.load(Ordering::Acquire) {
            return Err(RuleError::Cancelled);
        }
        self.remaining = self
            .remaining
            .checked_sub(operations)
            .ok_or(RuleError::ResourceLimit)?;
        Ok(())
    }

    fn sorting(&mut self, count: usize) -> Result<(), RuleError> {
        let comparisons = count.saturating_mul(count.max(1).ilog2() as usize + 1);
        self.spend(comparisons)
    }
}

fn validate_replay_observations(
    observations: &[RuleObservation],
    budget: &mut ExecutionBudget<'_>,
) -> Result<(), RuleError> {
    if observations.len() > MAX_OBSERVATIONS_PER_RUN {
        return Err(RuleError::TooManyObservations(observations.len()));
    }
    for observation in observations {
        budget.spend(1)?;
        validate_observation(observation)?;
    }
    Ok(())
}

fn evaluate_validated_rule(
    rule: &RuleDefinition,
    observations: &[RuleObservation],
    budget: &mut ExecutionBudget<'_>,
) -> Result<RuleExecution, RuleError> {
    budget.spend(1)?;
    let base = |state, matches, explanation: String| RuleExecution {
        rule_id: rule.rule_id.clone(),
        rule_version: rule.version,
        priority: rule.priority,
        severity: rule.severity,
        state,
        matches,
        explanation,
    };
    if !rule.enabled {
        return Ok(base(
            RuleExecutionState::Disabled,
            Vec::new(),
            "rule is disabled".to_owned(),
        ));
    }
    let mut declared_observations = Vec::new();
    for item in observations {
        budget.spend(1)?;
        if rule.data_sources.contains(&item.source) {
            declared_observations.push(item);
        }
    }
    if declared_observations.is_empty() {
        return Ok(base(
            RuleExecutionState::InsufficientData,
            Vec::new(),
            "none of the rule's declared data sources were supplied".to_owned(),
        ));
    }
    let evaluated = evaluate_condition(&rule.conditions, &declared_observations, budget)?;
    let ConditionEvaluation { matches, truncated } = evaluated;
    let total_evidence = matches
        .iter()
        .map(|item| item.evidence_references.len())
        .sum::<usize>();
    if matches.len() > MAX_RULE_MATCHES {
        return Err(RuleError::OutputLimit(format!(
            "{} matches exceed the per-rule maximum of {MAX_RULE_MATCHES}",
            matches.len()
        )));
    }
    if total_evidence > MAX_EVIDENCE_REFERENCES_PER_RULE {
        return Err(RuleError::OutputLimit(format!(
            "{total_evidence} evidence references exceed the per-rule maximum of {MAX_EVIDENCE_REFERENCES_PER_RULE}"
        )));
    }
    let state = if matches.is_empty() {
        if condition_data_sufficient(&rule.conditions, &declared_observations, budget)? {
            RuleExecutionState::EvaluatedNoMatch
        } else {
            RuleExecutionState::InsufficientData
        }
    } else {
        RuleExecutionState::Matched
    };
    let mut explanation = if state == RuleExecutionState::Matched {
        rule.result_description.clone()
    } else if state == RuleExecutionState::InsufficientData {
        "required metric samples, process identities, or event sources were not supplied".to_owned()
    } else {
        "supplied observations did not satisfy the rule conditions".to_owned()
    };
    if truncated {
        explanation.push(' ');
        explanation.push_str(OUTPUT_TRUNCATED_NOTE);
    }
    Ok(base(state, matches, explanation))
}

/// Result of evaluating one condition tree node. Bounded conditions report a
/// deterministic prefix of matches instead of failing the whole task; the flag
/// records that at least one match or evidence reference was omitted.
struct ConditionEvaluation {
    matches: Vec<RuleMatch>,
    truncated: bool,
}

impl ConditionEvaluation {
    fn complete(matches: Vec<RuleMatch>) -> Self {
        Self {
            matches,
            truncated: false,
        }
    }

    fn bounded(matches: Vec<RuleMatch>, truncated: bool) -> Self {
        Self { matches, truncated }
    }
}

fn ensure_truncation_marker(matches: &mut [RuleMatch]) {
    if matches
        .iter()
        .any(|item| item.explanation.to_ascii_lowercase().contains("truncated"))
    {
        return;
    }
    if let Some(last) = matches.last_mut() {
        last.explanation.push_str(
            "; additional matching evidence or matches were truncated by the per-rule output limits",
        );
    }
}

fn evaluate_condition(
    condition: &RuleCondition,
    observations: &[&RuleObservation],
    budget: &mut ExecutionBudget<'_>,
) -> Result<ConditionEvaluation, RuleError> {
    budget.spend(1)?;
    match condition {
        RuleCondition::EventMatches {
            event_type,
            provider,
            process_id,
        } => {
            let predicate = EventPredicate {
                event_type: event_type.clone(),
                provider: provider.clone(),
                process_id: *process_id,
            };
            bounded_observation_matches(observations, "event matched", budget, |observation| {
                event_matches(&predicate, observation)
            })
        }
        RuleCondition::MetricCompare {
            metric_type,
            operator,
            threshold,
        } => bounded_observation_matches(
            observations,
            "metric matched threshold",
            budget,
            |observation| {
                matches!(
                    &observation.kind,
                    ObservationKind::Metric { metric_type: observed, value, .. }
                        if observed == metric_type && compare(*value, *operator, *threshold)
                )
            },
        ),
        RuleCondition::MetricTrend {
            metric_type,
            minimum_samples,
            minimum_increase,
            window,
            process_instance_id,
        } => {
            let mut groups: BTreeMap<Option<String>, Vec<&RuleObservation>> = BTreeMap::new();
            for observation in observations.iter().copied() {
                budget.spend(1)?;
                if let ObservationKind::Metric {
                    metric_type: observed_type,
                    process_instance_id: observed_process,
                    value,
                    ..
                } = &observation.kind
                    && observed_type == metric_type
                    && process_instance_id
                        .as_ref()
                        .is_none_or(|required| observed_process.as_ref() == Some(required))
                    && (!metric_type.starts_with("process_") || observed_process.is_some())
                    && value.is_finite()
                {
                    groups
                        .entry(observed_process.clone())
                        .or_default()
                        .push(observation);
                }
            }
            let mut results = Vec::new();
            let mut total_references = 0usize;
            let mut truncated = false;
            'processes: for (process, mut samples) in groups {
                budget.sorting(samples.len())?;
                samples.sort_by_key(|sample| sample.timestamp);
                let mut start = 0;
                for end in 0..samples.len() {
                    budget.spend(1)?;
                    while start < end
                        && samples[end]
                            .timestamp
                            .duration_since(samples[start].timestamp)
                            .unwrap_or_default()
                            > *window
                    {
                        budget.spend(1)?;
                        start += 1;
                    }
                    let span = &samples[start..=end];
                    if span.len() < *minimum_samples as usize {
                        continue;
                    }
                    let first = span.first().expect("non-empty metric window");
                    let last = span.last().expect("non-empty metric window");
                    let (
                        ObservationKind::Metric {
                            value: first_value, ..
                        },
                        ObservationKind::Metric {
                            value: last_value, ..
                        },
                    ) = (&first.kind, &last.kind)
                    else {
                        continue;
                    };
                    if last_value - first_value < *minimum_increase {
                        continue;
                    }
                    if results.len() >= MAX_RULE_MATCHES
                        || total_references >= MAX_EVIDENCE_REFERENCES_PER_RULE
                    {
                        truncated = true;
                        break 'processes;
                    }
                    let mut refs = span
                        .iter()
                        .map(|sample| sample.evidence.clone())
                        .collect::<Vec<_>>();
                    budget.sorting(refs.len())?;
                    refs.sort();
                    refs.dedup();
                    let observed_references = refs.len();
                    let remaining_references =
                        MAX_EVIDENCE_REFERENCES_PER_RULE.saturating_sub(total_references);
                    let cap = MAX_EVIDENCE_REFERENCES_PER_MATCH.min(remaining_references);
                    let mut explanation = format!(
                        "{metric_type} increased by {:.3} within the configured window for process instance {}",
                        last_value - first_value,
                        process.as_deref().unwrap_or("system scope")
                    );
                    if refs.len() > cap {
                        let limit = if cap == MAX_EVIDENCE_REFERENCES_PER_MATCH {
                            "per-match"
                        } else {
                            "per-rule"
                        };
                        refs.truncate(cap);
                        explanation.push_str(&format!(
                            "; evidence references truncated to {} of {observed_references} by the {limit} output limit",
                            refs.len()
                        ));
                        truncated = true;
                    }
                    total_references += refs.len();
                    results.push(RuleMatch {
                        time_range: TimeRange {
                            start: first.timestamp,
                            end: last.timestamp,
                        },
                        evidence_count: refs.len() as u64,
                        evidence_references: refs,
                        explanation,
                    });
                }
            }
            let (mut matches, deduplicated_truncated) = deduplicate_matches(results, budget)?;
            let truncated = truncated || deduplicated_truncated;
            if truncated {
                ensure_truncation_marker(&mut matches);
            }
            Ok(ConditionEvaluation::bounded(matches, truncated))
        }
        RuleCondition::CountInWindow {
            event,
            window,
            minimum_count,
        } => {
            let mut matching = Vec::new();
            for observation in observations.iter().copied() {
                budget.spend(1)?;
                if event_matches(event, observation) {
                    matching.push(observation);
                }
            }
            budget.sorting(matching.len())?;
            matching.sort_by(|left, right| {
                left.timestamp
                    .cmp(&right.timestamp)
                    .then_with(|| left.evidence.cmp(&right.evidence))
            });
            count_in_window(&matching, *window, *minimum_count as usize, budget)
        }
        RuleCondition::AllWithinWindow { conditions, window } => {
            let mut child_outputs = Vec::with_capacity(conditions.len());
            for child in conditions {
                let output = evaluate_condition(child, observations, budget)?;
                if output.matches.is_empty() {
                    return Ok(ConditionEvaluation::bounded(Vec::new(), output.truncated));
                }
                child_outputs.push(output);
            }
            combine_within_window(child_outputs, *window, budget)
        }
        RuleCondition::All { conditions } => {
            let mut combined = Vec::new();
            let mut child_truncated = false;
            for child in conditions {
                let output = evaluate_condition(child, observations, budget)?;
                if output.matches.is_empty() {
                    return Ok(ConditionEvaluation::bounded(Vec::new(), output.truncated));
                }
                child_truncated |= output.truncated;
                combined.extend(output.matches);
            }
            let (matches, truncated) = combine_matches(combined, budget)?;
            let mut matches = matches;
            if child_truncated {
                ensure_truncation_marker(&mut matches);
            }
            Ok(ConditionEvaluation::bounded(
                matches,
                child_truncated || truncated,
            ))
        }
        RuleCondition::Any { conditions } => {
            let mut combined = Vec::new();
            let mut child_truncated = false;
            for child in conditions {
                let output = evaluate_condition(child, observations, budget)?;
                child_truncated |= output.truncated;
                combined.extend(output.matches);
            }
            let (matches, truncated) = deduplicate_matches(combined, budget)?;
            let mut matches = matches;
            if child_truncated {
                ensure_truncation_marker(&mut matches);
            }
            Ok(ConditionEvaluation::bounded(
                matches,
                child_truncated || truncated,
            ))
        }
    }
}

/// Called only for a replay with no match. A missing branch of an OR rule can
/// still contain a match, so all branches require sufficient data before the
/// engine may assert that the complete rule was evaluated without a match.
fn condition_data_sufficient(
    condition: &RuleCondition,
    observations: &[&RuleObservation],
    budget: &mut ExecutionBudget<'_>,
) -> Result<bool, RuleError> {
    budget.spend(1)?;
    match condition {
        RuleCondition::MetricCompare { metric_type, .. } => {
            for observation in observations {
                budget.spend(1)?;
                if matches!(&observation.kind, ObservationKind::Metric { metric_type: observed, .. } if observed == metric_type)
                {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        RuleCondition::MetricTrend {
            metric_type,
            minimum_samples,
            window,
            process_instance_id,
            ..
        } => {
            let mut groups: BTreeMap<Option<&str>, Vec<SystemTime>> = BTreeMap::new();
            for observation in observations {
                budget.spend(1)?;
                if let ObservationKind::Metric {
                    metric_type: observed,
                    process_instance_id: process,
                    ..
                } = &observation.kind
                    && observed == metric_type
                    && process_instance_id
                        .as_ref()
                        .is_none_or(|required| process.as_ref() == Some(required))
                    && (!metric_type.starts_with("process_") || process.is_some())
                {
                    groups
                        .entry(process.as_deref())
                        .or_default()
                        .push(observation.timestamp);
                }
            }
            for samples in groups.values_mut() {
                budget.sorting(samples.len())?;
                samples.sort();
                let mut start = 0;
                for end in 0..samples.len() {
                    budget.spend(1)?;
                    while start < end
                        && samples[end]
                            .duration_since(samples[start])
                            .unwrap_or_default()
                            > *window
                    {
                        budget.spend(1)?;
                        start += 1;
                    }
                    if end - start + 1 >= *minimum_samples as usize {
                        return Ok(true);
                    }
                }
            }
            Ok(false)
        }
        RuleCondition::EventMatches { .. } | RuleCondition::CountInWindow { .. } => {
            for observation in observations {
                budget.spend(1)?;
                if matches!(observation.kind, ObservationKind::Event { .. }) {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        RuleCondition::All { conditions }
        | RuleCondition::Any { conditions }
        | RuleCondition::AllWithinWindow { conditions, .. } => {
            for child in conditions {
                if !condition_data_sufficient(child, observations, budget)? {
                    return Ok(false);
                }
            }
            Ok(true)
        }
    }
}

fn event_matches(predicate: &EventPredicate, observation: &RuleObservation) -> bool {
    let ObservationKind::Event {
        event_type,
        provider,
        process_id,
        ..
    } = &observation.kind
    else {
        return false;
    };
    predicate
        .event_type
        .as_ref()
        .is_none_or(|expected| expected == event_type)
        && predicate
            .provider
            .as_ref()
            .is_none_or(|expected| provider.as_ref() == Some(expected))
        && predicate
            .process_id
            .is_none_or(|expected| *process_id == Some(expected))
}

/// Convert matching observations into at most `MAX_RULE_MATCHES` single-event
/// matches ordered deterministically by timestamp and evidence. Each match
/// carries one evidence reference, well within the per-match and per-rule
/// reference caps. Additional matching observations set the truncation flag
/// instead of failing the rule.
fn bounded_observation_matches(
    observations: &[&RuleObservation],
    explanation: &str,
    budget: &mut ExecutionBudget<'_>,
    mut matches_observation: impl FnMut(&RuleObservation) -> bool,
) -> Result<ConditionEvaluation, RuleError> {
    let mut matches = Vec::new();
    for observation in observations.iter().copied() {
        budget.spend(1)?;
        if matches_observation(observation) {
            matches.push(single_observation_match(observation, explanation));
        }
    }
    if matches.len() > 1 {
        budget.sorting(matches.len())?;
        matches.sort_by(|left, right| {
            left.time_range
                .start
                .cmp(&right.time_range.start)
                .then_with(|| left.time_range.end.cmp(&right.time_range.end))
                .then_with(|| left.evidence_references.cmp(&right.evidence_references))
        });
    }
    let cap = MAX_RULE_MATCHES.min(MAX_EVIDENCE_REFERENCES_PER_RULE);
    let truncated = matches.len() > cap;
    if truncated {
        matches.truncate(cap);
        ensure_truncation_marker(&mut matches);
    }
    Ok(ConditionEvaluation::bounded(matches, truncated))
}

fn single_observation_match(observation: &RuleObservation, explanation: &str) -> RuleMatch {
    RuleMatch {
        time_range: TimeRange {
            start: observation.timestamp,
            end: observation.timestamp,
        },
        evidence_references: vec![observation.evidence.clone()],
        evidence_count: 1,
        explanation: explanation.to_owned(),
    }
}

/// Coalesce overlapping qualifying `CountInWindow` windows into representative
/// windows using a greedy interval cover. Every emitted match still spans at
/// most the configured window and contains at least `minimum_count` matching
/// events. A window that exceeds the per-match evidence reference cap is split
/// into balanced segments that all satisfy `minimum_count`; if no such split
/// fits within the cap, segments remain at least `minimum_count` events and
/// their evidence references are explicitly truncated. Output caps truncate
/// deterministically and are reported in the match and execution explanations
/// instead of failing the run.
fn count_in_window(
    matching: &[&RuleObservation],
    window: Duration,
    minimum_count: usize,
    budget: &mut ExecutionBudget<'_>,
) -> Result<ConditionEvaluation, RuleError> {
    let mut qualifying: Vec<(usize, usize)> = Vec::new();
    let mut left = 0usize;
    for right in 0..matching.len() {
        budget.spend(1)?;
        while matching[right]
            .timestamp
            .duration_since(matching[left].timestamp)
            .unwrap_or_default()
            > window
        {
            budget.spend(1)?;
            left += 1;
        }
        if right - left + 1 >= minimum_count {
            qualifying.push((left, right));
        }
    }
    if qualifying.is_empty() {
        return Ok(ConditionEvaluation::complete(Vec::new()));
    }
    let mut results = Vec::new();
    let mut total_references = 0usize;
    let mut truncated = false;
    let mut pos = qualifying[0].0;
    let mut next_window = 0usize;
    while pos < matching.len() {
        if results.len() >= MAX_RULE_MATCHES || total_references >= MAX_EVIDENCE_REFERENCES_PER_RULE
        {
            if next_window < qualifying.len() {
                truncated = true;
            }
            break;
        }
        let mut best: Option<usize> = None;
        while next_window < qualifying.len() && qualifying[next_window].0 <= pos {
            best = Some(next_window);
            next_window += 1;
        }
        let Some(best_index) = best else {
            if next_window < qualifying.len() {
                pos = qualifying[next_window].0;
                continue;
            }
            break;
        };
        let (window_left, window_right) = qualifying[best_index];
        if window_right < pos {
            if next_window < qualifying.len() {
                pos = qualifying[next_window].0;
                continue;
            }
            break;
        }
        let window_event_count = window_right - window_left + 1;
        let chunk_sizes = count_in_window_segment_sizes(
            matching,
            window_left,
            window_right,
            minimum_count,
            budget,
        )?;
        let mut chunk_start = window_left;
        let mut exhausted = false;
        for chunk_size in chunk_sizes {
            if results.len() >= MAX_RULE_MATCHES
                || total_references >= MAX_EVIDENCE_REFERENCES_PER_RULE
            {
                truncated = true;
                exhausted = true;
                break;
            }
            let remaining_references =
                MAX_EVIDENCE_REFERENCES_PER_RULE.saturating_sub(total_references);
            // Never emit a segment whose retained evidence falls below the
            // minimum count when the per-match cap could have held it; omit
            // any remaining segments and flag truncation instead.
            if remaining_references < minimum_count.min(MAX_EVIDENCE_REFERENCES_PER_MATCH) {
                truncated = true;
                exhausted = true;
                break;
            }
            let chunk_end = chunk_start + chunk_size;
            let chunk_slice = &matching[chunk_start..chunk_end];
            let chunk_event_count = chunk_slice.len();
            let mut seen = BTreeSet::new();
            for observation in chunk_slice {
                budget.spend(1)?;
                seen.insert(observation.evidence.clone());
            }
            let chunk_reference_count = seen.len();
            let mut references = seen.into_iter().collect::<Vec<_>>();
            let cap = MAX_EVIDENCE_REFERENCES_PER_MATCH.min(remaining_references);
            let chunk_truncated = references.len() > cap;
            if chunk_truncated {
                references.truncate(cap);
                truncated = true;
            }
            let start = chunk_slice
                .first()
                .expect("non-empty matching window")
                .timestamp;
            let end = chunk_slice
                .last()
                .expect("non-empty matching window")
                .timestamp;
            let whole_window = chunk_start == window_left && chunk_end == window_right + 1;
            let mut explanation = if whole_window {
                format!("{window_event_count} matching events occurred in the configured window")
            } else {
                format!(
                    "{window_event_count} matching events occurred in the configured window; evidence references were split into bounded segments (this segment covers {chunk_event_count} events and retains {} of {chunk_reference_count} references)",
                    references.len()
                )
            };
            if chunk_truncated {
                let limit = if cap == MAX_EVIDENCE_REFERENCES_PER_MATCH {
                    "per-match"
                } else {
                    "per-rule"
                };
                explanation.push_str(&format!(
                    "; evidence references truncated to {} of {chunk_reference_count} by the {limit} output limit",
                    references.len()
                ));
            }
            total_references += references.len();
            // Preserve the represented event count when evidence references
            // had to be capped below the configured minimum count (only
            // possible when minimum_count exceeds the per-match reference
            // cap or duplicate references collapse the retained set).
            let evidence_count =
                if chunk_event_count >= minimum_count && references.len() < minimum_count {
                    chunk_event_count as u64
                } else {
                    references.len() as u64
                };
            results.push(RuleMatch {
                time_range: TimeRange { start, end },
                evidence_count,
                evidence_references: references,
                explanation,
            });
            chunk_start = chunk_end;
        }
        if exhausted {
            break;
        }
        debug_assert_eq!(chunk_start, window_right + 1);
        pos = window_right + 1;
    }
    if truncated {
        ensure_truncation_marker(&mut results);
    }
    Ok(ConditionEvaluation::bounded(results, truncated))
}

/// Choose deterministic, balanced event-count segments for one qualifying
/// window. Every returned segment contains at least `minimum_count` events
/// and the sizes always sum to the window event count.
fn count_in_window_segment_sizes(
    matching: &[&RuleObservation],
    window_left: usize,
    window_right: usize,
    minimum_count: usize,
    budget: &mut ExecutionBudget<'_>,
) -> Result<Vec<usize>, RuleError> {
    let event_count = window_right - window_left + 1;
    if event_count <= MAX_EVIDENCE_REFERENCES_PER_MATCH {
        return Ok(vec![event_count]);
    }
    // A window whose distinct evidence already fits the per-match cap does
    // not need splitting even if it holds more events than the cap.
    let mut unique = BTreeSet::new();
    for observation in &matching[window_left..=window_right] {
        budget.spend(1)?;
        unique.insert(observation.evidence.clone());
    }
    if unique.len() <= MAX_EVIDENCE_REFERENCES_PER_MATCH {
        return Ok(vec![event_count]);
    }
    let minimum_segments = event_count.div_ceil(MAX_EVIDENCE_REFERENCES_PER_MATCH);
    if event_count / minimum_segments >= minimum_count {
        return Ok(balanced_chunk_sizes(event_count, minimum_segments));
    }
    // Splitting into cap-sized segments cannot satisfy the minimum count for
    // every segment. Use the largest number of segments that still meets the
    // minimum count and let the reference cap truncate oversized segments
    // with an explicit note.
    let segments = (event_count / minimum_count).max(1);
    Ok(balanced_chunk_sizes(event_count, segments))
}

fn balanced_chunk_sizes(total: usize, chunks: usize) -> Vec<usize> {
    let base = total / chunks;
    let extra = total % chunks;
    (0..chunks)
        .map(|index| base + usize::from(index < extra))
        .collect()
}

fn combine_matches(
    matches: Vec<RuleMatch>,
    budget: &mut ExecutionBudget<'_>,
) -> Result<(Vec<RuleMatch>, bool), RuleError> {
    if matches.is_empty() {
        return Ok((Vec::new(), false));
    }
    let start = matches
        .iter()
        .map(|item| item.time_range.start)
        .min()
        .unwrap_or(SystemTime::UNIX_EPOCH);
    let end = matches
        .iter()
        .map(|item| item.time_range.end)
        .max()
        .unwrap_or(SystemTime::UNIX_EPOCH);
    let mut refs = matches
        .iter()
        .flat_map(|item| item.evidence_references.iter().cloned())
        .collect::<Vec<_>>();
    budget.sorting(refs.len())?;
    refs.sort();
    refs.dedup();
    let observed_references = refs.len();
    let mut truncated = false;
    if refs.len() > MAX_EVIDENCE_REFERENCES_PER_MATCH {
        refs.truncate(MAX_EVIDENCE_REFERENCES_PER_MATCH);
        truncated = true;
    }
    let mut explanation = "all configured conditions matched within the replay interval".to_owned();
    if truncated {
        explanation.push_str(&format!(
            "; evidence references truncated to {} of {observed_references} by the per-match output limit",
            refs.len()
        ));
    }
    Ok((
        vec![RuleMatch {
            time_range: TimeRange { start, end },
            evidence_count: refs.len() as u64,
            evidence_references: refs,
            explanation,
        }],
        truncated,
    ))
}

fn deduplicate_matches(
    mut matches: Vec<RuleMatch>,
    budget: &mut ExecutionBudget<'_>,
) -> Result<(Vec<RuleMatch>, bool), RuleError> {
    budget.sorting(matches.len())?;
    let mut unique = BTreeMap::new();
    for item in matches.drain(..) {
        budget.sorting(item.evidence_references.len())?;
        let mut refs = item.evidence_references;
        refs.sort();
        refs.dedup();
        let key = (item.time_range.start, item.time_range.end, refs.clone());
        let normalized = RuleMatch {
            time_range: item.time_range,
            evidence_count: refs.len() as u64,
            evidence_references: refs,
            explanation: item.explanation,
        };
        unique.entry(key).or_insert(normalized);
    }
    let all = unique.into_values().collect::<Vec<_>>();
    let mut results = Vec::new();
    let mut total_references = 0usize;
    let mut truncated = false;
    for mut item in all {
        if results.len() >= MAX_RULE_MATCHES || total_references >= MAX_EVIDENCE_REFERENCES_PER_RULE
        {
            truncated = true;
            break;
        }
        let remaining = MAX_EVIDENCE_REFERENCES_PER_RULE - total_references;
        let cap = MAX_EVIDENCE_REFERENCES_PER_MATCH.min(remaining);
        if item.evidence_references.len() > cap {
            let observed = item.evidence_references.len();
            let limit = if cap == MAX_EVIDENCE_REFERENCES_PER_MATCH {
                "per-match"
            } else {
                "per-rule"
            };
            item.evidence_references.truncate(cap);
            item.evidence_count = cap as u64;
            item.explanation.push_str(&format!(
                "; evidence references truncated to {} of {observed} by the {limit} output limit",
                cap
            ));
            truncated = true;
        }
        total_references += item.evidence_references.len();
        results.push(item);
    }
    if truncated {
        ensure_truncation_marker(&mut results);
    }
    Ok((results, truncated))
}

/// Combine child conditions so that at least one match from every child falls
/// inside one shared window. Matches are clustered into representative maximal
/// windows instead of materializing the full Cartesian product. Output caps
/// truncate deterministically and are reported explicitly.
fn combine_within_window(
    child_outputs: Vec<ConditionEvaluation>,
    window: Duration,
    budget: &mut ExecutionBudget<'_>,
) -> Result<ConditionEvaluation, RuleError> {
    if child_outputs.is_empty() {
        return Ok(ConditionEvaluation::complete(Vec::new()));
    }
    let child_count = child_outputs.len();
    if child_count == 1 {
        return Ok(child_outputs
            .into_iter()
            .next()
            .expect("single child output"));
    }
    let full_child_mask = if child_count == 64 {
        u64::MAX
    } else {
        (1u64 << child_count) - 1
    };
    let mut truncated = false;
    let mut entries: Vec<(usize, RuleMatch)> = Vec::new();
    for (child_index, output) in child_outputs.into_iter().enumerate() {
        truncated |= output.truncated;
        for mut matched in output.matches {
            budget.spend(1)?;
            matched.evidence_references.sort();
            matched.evidence_references.dedup();
            matched.evidence_count = matched.evidence_references.len() as u64;
            entries.push((child_index, matched));
        }
    }
    budget.sorting(entries.len())?;
    entries.sort_by(|(left_child, left), (right_child, right)| {
        left.time_range
            .start
            .cmp(&right.time_range.start)
            .then_with(|| left.time_range.end.cmp(&right.time_range.end))
            .then_with(|| left_child.cmp(right_child))
            .then_with(|| left.evidence_references.cmp(&right.evidence_references))
    });
    let mut consumed = vec![false; entries.len()];
    let mut results: Vec<RuleMatch> = Vec::new();
    let mut total_references = 0usize;
    let mut cursor = 0usize;
    while let Some(anchor_index) = (cursor..entries.len()).find(|&index| !consumed[index]) {
        cursor = anchor_index + 1;
        budget.spend(1)?;
        if results.len() >= MAX_RULE_MATCHES || total_references >= MAX_EVIDENCE_REFERENCES_PER_RULE
        {
            truncated = true;
            break;
        }
        let anchor = &entries[anchor_index].1;
        let anchor_start = anchor.time_range.start;
        let anchor_end = anchor.time_range.end;
        if anchor_end.duration_since(anchor_start).unwrap_or_default() > window {
            consumed[anchor_index] = true;
            continue;
        }
        budget.spend(entries.len() + 1)?;
        let mut selected: Vec<usize> = entries
            .iter()
            .enumerate()
            .filter(|(index, (_, matched))| {
                !consumed[*index]
                    && matched.time_range.start >= anchor_start
                    && matched
                        .time_range
                        .end
                        .duration_since(anchor_start)
                        .unwrap_or_default()
                        <= window
            })
            .map(|(index, _)| index)
            .collect();
        let mut selected_mask = selected
            .iter()
            .fold(0u64, |mask, &index| mask | (1u64 << entries[index].0));
        if selected_mask != full_child_mask {
            let mut candidate_ends: Vec<SystemTime> = vec![anchor_end];
            for (_, matched) in &entries {
                let end = matched.time_range.end;
                if end > anchor_end
                    && end.duration_since(anchor_start).unwrap_or_default() <= window
                {
                    candidate_ends.push(end);
                }
            }
            budget.sorting(candidate_ends.len())?;
            candidate_ends.sort();
            candidate_ends.dedup();
            let mut fallback: Option<(Vec<usize>, u64)> = None;
            for max_end in candidate_ends {
                budget.spend(entries.len() + 1)?;
                let candidate: Vec<usize> = entries
                    .iter()
                    .enumerate()
                    .filter(|(_, (_, matched))| {
                        matched.time_range.end <= max_end
                            && matched.time_range.start <= max_end
                            && max_end
                                .duration_since(matched.time_range.start)
                                .unwrap_or_default()
                                <= window
                    })
                    .map(|(index, _)| index)
                    .collect();
                let mask = candidate
                    .iter()
                    .fold(0u64, |mask, &index| mask | (1u64 << entries[index].0));
                if mask == full_child_mask {
                    fallback = Some((candidate, mask));
                    break;
                }
            }
            match fallback {
                Some((candidate, mask)) => {
                    selected = candidate;
                    selected_mask = mask;
                }
                None => {
                    consumed[anchor_index] = true;
                    continue;
                }
            }
        }
        debug_assert_eq!(selected_mask, full_child_mask);
        let mut group_start = anchor_start;
        let mut group_end = anchor_end;
        let mut references = Vec::new();
        for &index in &selected {
            let matched = &entries[index].1;
            group_start = group_start.min(matched.time_range.start);
            group_end = group_end.max(matched.time_range.end);
            references.extend(matched.evidence_references.iter().cloned());
        }
        budget.sorting(references.len())?;
        references.sort();
        references.dedup();
        let group_reference_count = references.len();
        let remaining_references =
            MAX_EVIDENCE_REFERENCES_PER_RULE.saturating_sub(total_references);
        let cap = MAX_EVIDENCE_REFERENCES_PER_MATCH.min(remaining_references);
        let mut group_truncated = false;
        if references.len() > cap {
            references.truncate(cap);
            group_truncated = true;
            truncated = true;
        }
        let mut explanation =
            format!("all configured conditions matched within a {window:?} interval");
        if group_truncated {
            let limit = if cap == MAX_EVIDENCE_REFERENCES_PER_MATCH {
                "per-match"
            } else {
                "per-rule"
            };
            explanation.push_str(&format!(
                "; evidence references truncated to {} of {group_reference_count} by the {limit} output limit",
                references.len()
            ));
        }
        total_references += references.len();
        results.push(RuleMatch {
            time_range: TimeRange {
                start: group_start,
                end: group_end,
            },
            evidence_count: references.len() as u64,
            evidence_references: references,
            explanation,
        });
        for &index in &selected {
            consumed[index] = true;
        }
    }
    if results.len() > 1 {
        budget.sorting(results.len())?;
        results.sort_by(|left, right| {
            left.time_range
                .start
                .cmp(&right.time_range.start)
                .then_with(|| left.time_range.end.cmp(&right.time_range.end))
                .then_with(|| left.evidence_references.cmp(&right.evidence_references))
        });
        results.dedup_by(|left, right| {
            left.time_range == right.time_range
                && left.evidence_references == right.evidence_references
        });
    }
    if truncated {
        ensure_truncation_marker(&mut results);
    }
    Ok(ConditionEvaluation::bounded(results, truncated))
}

fn compare(value: f64, operator: ComparisonOperator, threshold: f64) -> bool {
    match operator {
        ComparisonOperator::GreaterThan => value > threshold,
        ComparisonOperator::GreaterThanOrEqual => value >= threshold,
        ComparisonOperator::Equal => value == threshold,
        ComparisonOperator::LessThanOrEqual => value <= threshold,
        ComparisonOperator::LessThan => value < threshold,
    }
}

fn validate_condition(
    condition: &RuleCondition,
    depth: usize,
    nodes: &mut usize,
) -> Result<(), RuleError> {
    *nodes += 1;
    if depth > MAX_RULE_CONDITION_DEPTH || *nodes > MAX_RULE_CONDITION_NODES {
        return invalid("condition tree exceeds its depth or node limit");
    }
    match condition {
        RuleCondition::EventMatches {
            event_type,
            provider,
            process_id,
        } => validate_event_fields(event_type.as_deref(), provider.as_deref(), *process_id),
        RuleCondition::MetricCompare {
            metric_type,
            threshold,
            ..
        } => {
            if metric_type.trim().is_empty() || metric_type.len() > 256 || !threshold.is_finite() {
                return invalid("metric type must be non-empty and threshold finite");
            }
            Ok(())
        }
        RuleCondition::MetricTrend {
            metric_type,
            minimum_samples,
            minimum_increase,
            window,
            process_instance_id,
        } => {
            if metric_type.trim().is_empty()
                || metric_type.len() > 256
                || *minimum_samples < 2
                || !minimum_increase.is_finite()
                || *minimum_increase <= 0.0
                || window.is_zero()
                || *window > MAX_RULE_WINDOW
                || process_instance_id
                    .as_ref()
                    .is_some_and(|id| id.trim().is_empty())
            {
                return invalid("metric trend fields are outside supported limits");
            }
            Ok(())
        }
        RuleCondition::CountInWindow {
            event,
            window,
            minimum_count,
        } => {
            validate_event_fields(
                event.event_type.as_deref(),
                event.provider.as_deref(),
                event.process_id,
            )?;
            if window.is_zero() || *window > MAX_RULE_WINDOW || *minimum_count == 0 {
                return invalid("event window or count is outside supported limits");
            }
            Ok(())
        }
        RuleCondition::AllWithinWindow { conditions, window } => {
            if conditions.is_empty() || window.is_zero() || *window > MAX_RULE_WINDOW {
                return invalid("combined time window or child list is outside supported limits");
            }
            for child in conditions {
                validate_condition(child, depth + 1, nodes)?;
            }
            Ok(())
        }
        RuleCondition::All { conditions } | RuleCondition::Any { conditions } => {
            if conditions.is_empty() {
                return invalid("combined conditions must not be empty");
            }
            for child in conditions {
                validate_condition(child, depth + 1, nodes)?;
            }
            Ok(())
        }
    }
}

fn validate_event_fields(
    event_type: Option<&str>,
    provider: Option<&str>,
    process_id: Option<u32>,
) -> Result<(), RuleError> {
    if event_type.is_none_or(|value| value.trim().is_empty())
        && provider.is_none_or(|value| value.trim().is_empty())
        && process_id.is_none()
    {
        return invalid("event predicates must constrain an event type, provider, or process ID");
    }
    if event_type.is_some_and(|value| value.trim().is_empty() || value.len() > 256)
        || provider.is_some_and(|value| value.trim().is_empty() || value.len() > 256)
    {
        return invalid("event predicate text exceeds 256 bytes");
    }
    Ok(())
}

fn validate_observation(observation: &RuleObservation) -> Result<(), RuleError> {
    let valid_shape = match (
        &observation.source,
        &observation.kind,
        &observation.evidence,
    ) {
        (
            RuleDataSource::ProcessEvents,
            ObservationKind::Event { .. },
            EvidenceReference::StoredEvent {
                session_id,
                event_id,
            },
        ) => *session_id > 0 && *event_id > 0,
        (
            RuleDataSource::FileEvents,
            ObservationKind::Event { .. },
            EvidenceReference::StoredEvent {
                session_id,
                event_id,
            },
        ) => *session_id > 0 && *event_id > 0,
        (
            RuleDataSource::FileEvents,
            ObservationKind::Event { .. },
            EvidenceReference::StoredFileActivity {
                activity_id,
                session_id,
            },
        ) => *activity_id > 0 && session_id.is_none_or(|id| id > 0),
        (
            RuleDataSource::NetworkEvents,
            ObservationKind::Event { .. },
            EvidenceReference::StoredEvent {
                session_id,
                event_id,
            },
        ) => *session_id > 0 && *event_id > 0,
        (
            RuleDataSource::NetworkEvents,
            ObservationKind::Event { .. },
            EvidenceReference::StoredNetworkEvent {
                network_event_id,
                session_id,
            },
        ) => *network_event_id > 0 && *session_id > 0,
        (
            RuleDataSource::SystemMetrics,
            ObservationKind::Metric { .. },
            EvidenceReference::MetricSample { source, sample_id },
        ) => {
            !source.trim().is_empty()
                && source.len() <= 256
                && !sample_id.trim().is_empty()
                && sample_id.len() <= 256
        }
        _ => false,
    };
    if !valid_shape {
        return invalid("observation data source, value kind, and evidence reference do not agree");
    }

    match &observation.kind {
        ObservationKind::Event {
            event_type,
            provider,
            ..
        } => {
            if event_type.trim().is_empty() || event_type.len() > 256 {
                return invalid("observation event type must be non-empty and at most 256 bytes");
            }
            if provider
                .as_ref()
                .is_some_and(|value| value.trim().is_empty() || value.len() > 256)
            {
                return invalid("observation provider must be non-empty and at most 256 bytes");
            }
        }
        ObservationKind::Metric {
            metric_type,
            value,
            process_instance_id,
            ..
        } => {
            if metric_type.trim().is_empty()
                || metric_type.len() > 256
                || !value.is_finite()
                || process_instance_id
                    .as_ref()
                    .is_some_and(|id| id.trim().is_empty() || id.len() > 256)
            {
                return invalid("observation metric fields are outside supported limits");
            }
        }
    }
    Ok(())
}

fn validate_definition_reference(reference: &EvidenceReference) -> Result<(), RuleError> {
    let valid = match reference {
        EvidenceReference::StoredEvent {
            session_id,
            event_id,
        } => *session_id > 0 && *event_id > 0,
        EvidenceReference::StoredFileActivity {
            activity_id,
            session_id,
        } => *activity_id > 0 && session_id.is_none_or(|id| id > 0),
        EvidenceReference::StoredNetworkEvent {
            network_event_id,
            session_id,
        } => *network_event_id > 0 && *session_id > 0,
        EvidenceReference::MetricSample { source, sample_id } => {
            !source.trim().is_empty()
                && source.len() <= 256
                && !sample_id.trim().is_empty()
                && sample_id.len() <= 256
        }
    };
    if !valid {
        return invalid("rule calibration evidence has an invalid identity or shape");
    }
    Ok(())
}

fn invalid<T>(message: impl Into<String>) -> Result<T, RuleError> {
    Err(RuleError::InvalidDefinition(message.into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(id: &str, version: u32, priority: i32, condition: RuleCondition) -> RuleDefinition {
        RuleDefinition {
            schema_version: RULE_DEFINITION_SCHEMA_VERSION,
            rule_id: id.to_owned(),
            name: format!("Rule {id}"),
            description: "Test rule".to_owned(),
            version,
            priority,
            enabled: true,
            conditions: condition,
            data_sources: vec![RuleDataSource::ProcessEvents],
            severity: Severity::Warning,
            result_description: "Evidence matched".to_owned(),
            evidence_references: Vec::new(),
        }
    }

    fn event(timestamp: u64, kind: &str, pid: u32, id: i64) -> RuleObservation {
        RuleObservation {
            timestamp: SystemTime::UNIX_EPOCH + Duration::from_secs(timestamp),
            source: RuleDataSource::ProcessEvents,
            evidence: EvidenceReference::StoredEvent {
                session_id: 7,
                event_id: id,
            },
            kind: ObservationKind::Event {
                event_type: kind.to_owned(),
                provider: Some("Kernel-Process".to_owned()),
                process_id: Some(pid),
                process_instance_id: None,
            },
        }
    }

    fn metric(timestamp: u64, metric_type: &str, value: f64, id: &str) -> RuleObservation {
        RuleObservation {
            timestamp: SystemTime::UNIX_EPOCH + Duration::from_secs(timestamp),
            source: RuleDataSource::SystemMetrics,
            evidence: EvidenceReference::MetricSample {
                source: "windows-pdh".to_owned(),
                sample_id: id.to_owned(),
            },
            kind: ObservationKind::Metric {
                metric_type: metric_type.to_owned(),
                value,
                process_id: None,
                process_instance_id: None,
            },
        }
    }

    fn process_metric(timestamp: u64, value: f64, id: usize) -> RuleObservation {
        RuleObservation {
            timestamp: SystemTime::UNIX_EPOCH + Duration::from_secs(timestamp),
            source: RuleDataSource::SystemMetrics,
            evidence: EvidenceReference::MetricSample {
                source: "windows-pdh".to_owned(),
                sample_id: format!("sample-{id}"),
            },
            kind: ObservationKind::Metric {
                metric_type: "process_private_bytes".to_owned(),
                value,
                process_id: Some(77),
                process_instance_id: Some("session=4,pid=77,created=123".to_owned()),
            },
        }
    }

    #[test]
    fn event_rule_preserves_original_evidence() {
        let definition = rule(
            "process.start",
            1,
            10,
            RuleCondition::EventMatches {
                event_type: Some("process_start".to_owned()),
                provider: Some("Kernel-Process".to_owned()),
                process_id: None,
            },
        );
        let result = evaluate_rule(&definition, &[event(4, "process_start", 33, 18)]).unwrap();
        assert_eq!(result.state, RuleExecutionState::Matched);
        assert_eq!(
            result.matches[0].evidence_references,
            vec![EvidenceReference::StoredEvent {
                session_id: 7,
                event_id: 18
            }]
        );
    }

    #[test]
    fn declared_sources_filter_other_valid_observations() {
        let mut definition = rule(
            "process.exit",
            1,
            0,
            RuleCondition::EventMatches {
                event_type: Some("process_exit".to_owned()),
                provider: None,
                process_id: None,
            },
        );
        definition.data_sources = vec![RuleDataSource::ProcessEvents];
        let process_event = event(2, "process_start", 8, 1);
        let file_event = RuleObservation {
            timestamp: SystemTime::UNIX_EPOCH + Duration::from_secs(3),
            source: RuleDataSource::FileEvents,
            evidence: EvidenceReference::StoredFileActivity {
                activity_id: 2,
                session_id: Some(7),
            },
            kind: ObservationKind::Event {
                event_type: "process_exit".to_owned(),
                provider: Some("Kernel-FileIo".to_owned()),
                process_id: Some(8),
                process_instance_id: None,
            },
        };
        let result = evaluate_rule(&definition, &[process_event, file_event]).unwrap();
        assert_eq!(result.state, RuleExecutionState::EvaluatedNoMatch);
        assert!(result.matches.is_empty());
    }

    #[test]
    fn event_predicates_can_filter_by_process_id_alone() {
        let definition = rule(
            "process.pid",
            1,
            0,
            RuleCondition::EventMatches {
                event_type: None,
                provider: None,
                process_id: Some(33),
            },
        );
        assert!(validate_rule(&definition).is_ok());
        assert_eq!(
            evaluate_rule(&definition, &[event(1, "process_start", 33, 1)])
                .unwrap()
                .state,
            RuleExecutionState::Matched
        );
    }

    #[test]
    fn rejects_rules_whose_conditions_use_undeclared_sources() {
        let mut definition = rule(
            "cpu.high",
            1,
            0,
            RuleCondition::MetricCompare {
                metric_type: "cpu".to_owned(),
                operator: ComparisonOperator::GreaterThanOrEqual,
                threshold: 90.0,
            },
        );
        assert!(matches!(
            validate_rule(&definition),
            Err(RuleError::InvalidDefinition(message))
                if message.contains("system_metrics")
        ));
        definition.data_sources = vec![RuleDataSource::SystemMetrics];
        assert!(validate_rule(&definition).is_ok());
    }

    #[test]
    fn combined_metric_conditions_require_a_shared_time_window() {
        let mut definition = rule(
            "system.stall",
            1,
            0,
            RuleCondition::AllWithinWindow {
                conditions: vec![
                    RuleCondition::MetricCompare {
                        metric_type: "cpu".to_owned(),
                        operator: ComparisonOperator::GreaterThanOrEqual,
                        threshold: 90.0,
                    },
                    RuleCondition::MetricCompare {
                        metric_type: "disk".to_owned(),
                        operator: ComparisonOperator::GreaterThanOrEqual,
                        threshold: 50.0,
                    },
                ],
                window: Duration::from_secs(10),
            },
        );
        definition.data_sources = vec![RuleDataSource::SystemMetrics];
        let close = [
            metric(1, "cpu", 95.0, "cpu-1"),
            metric(9, "disk", 60.0, "disk-1"),
        ];
        assert_eq!(
            evaluate_rule(&definition, &close).unwrap().state,
            RuleExecutionState::Matched
        );
        let far_apart = [
            metric(1, "cpu", 95.0, "cpu-1"),
            metric(30, "disk", 60.0, "disk-1"),
        ];
        assert_eq!(
            evaluate_rule(&definition, &far_apart).unwrap().state,
            RuleExecutionState::EvaluatedNoMatch
        );
    }

    #[test]
    fn invalid_observations_are_reported_and_event_matches_truncate_at_cap() {
        let definition = rule(
            "process.start",
            1,
            0,
            RuleCondition::EventMatches {
                event_type: Some("process_start".to_owned()),
                provider: None,
                process_id: None,
            },
        );
        let mut invalid = event(1, "process_start", 3, 1);
        if let ObservationKind::Event { provider, .. } = &mut invalid.kind {
            *provider = Some(String::new());
        }
        assert!(matches!(
            evaluate_rule(&definition, &[invalid]),
            Err(RuleError::InvalidDefinition(_))
        ));

        let boundary = (1..=MAX_RULE_MATCHES)
            .map(|id| event(id as u64, "process_start", 3, id as i64))
            .collect::<Vec<_>>();
        let exact = evaluate_rule(&definition, &boundary).unwrap();
        assert_eq!(exact.state, RuleExecutionState::Matched);
        assert_eq!(exact.matches.len(), MAX_RULE_MATCHES);
        assert!(!exact.explanation.to_ascii_lowercase().contains("truncated"));

        let many = (1..=MAX_RULE_MATCHES + 1)
            .map(|id| event(id as u64, "process_start", 3, id as i64))
            .collect::<Vec<_>>();
        let result = evaluate_rule(&definition, &many).unwrap();
        assert_eq!(result.state, RuleExecutionState::Matched);
        assert_eq!(result.matches.len(), MAX_RULE_MATCHES);
        assert!(
            result
                .explanation
                .to_ascii_lowercase()
                .contains("truncated")
        );
        assert!(result.matches.iter().all(|matched| {
            matched.evidence_references.len() == 1 && matched.evidence_count == 1
        }));
        assert!(
            result
                .matches
                .last()
                .unwrap()
                .explanation
                .to_ascii_lowercase()
                .contains("truncated")
        );
        let total = result
            .matches
            .iter()
            .map(|matched| matched.evidence_references.len())
            .sum::<usize>();
        assert!(total <= MAX_EVIDENCE_REFERENCES_PER_RULE);
        assert_eq!(evaluate_rule(&definition, &many).unwrap(), result);
        let mut replayed = many.clone();
        replayed.reverse();
        assert_eq!(evaluate_rule(&definition, &replayed).unwrap(), result);
    }

    #[test]
    fn count_window_and_all_condition_composition_work() {
        let definition = rule(
            "process.burst",
            3,
            2,
            RuleCondition::All {
                conditions: vec![
                    RuleCondition::CountInWindow {
                        event: EventPredicate {
                            event_type: Some("process_start".to_owned()),
                            provider: None,
                            process_id: Some(33),
                        },
                        window: Duration::from_secs(10),
                        minimum_count: 2,
                    },
                    RuleCondition::EventMatches {
                        event_type: Some("process_exit".to_owned()),
                        provider: None,
                        process_id: Some(33),
                    },
                ],
            },
        );
        let records = [
            event(1, "process_start", 33, 1),
            event(4, "process_start", 33, 2),
            event(8, "process_exit", 33, 3),
        ];
        let result = evaluate_rule(&definition, &records).unwrap();
        assert_eq!(result.state, RuleExecutionState::Matched);
        assert_eq!(result.matches[0].evidence_count, 3);
    }

    #[test]
    fn process_memory_trends_do_not_merge_unknown_process_instances() {
        let mut definition = rule(
            "memory.growth",
            1,
            0,
            RuleCondition::MetricTrend {
                metric_type: "process_private_bytes".to_owned(),
                minimum_samples: 3,
                minimum_increase: 100.0,
                window: Duration::from_secs(60),
                process_instance_id: None,
            },
        );
        definition.data_sources = vec![RuleDataSource::SystemMetrics];
        let interleaved = [
            metric(1, "process_private_bytes", 100.0, "a1"),
            metric(2, "process_private_bytes", 10.0, "b1"),
            metric(3, "process_private_bytes", 200.0, "a2"),
            metric(4, "process_private_bytes", 20.0, "b2"),
        ];
        assert_eq!(
            evaluate_rule(&definition, &interleaved).unwrap().state,
            RuleExecutionState::InsufficientData
        );
    }

    #[test]
    fn legacy_rule_json_defaults_calibration_evidence_to_empty() {
        let definition = rule(
            "legacy.start",
            1,
            0,
            RuleCondition::EventMatches {
                event_type: Some("process_start".to_owned()),
                provider: None,
                process_id: None,
            },
        );
        let mut legacy = serde_json::to_value(&definition).unwrap();
        legacy
            .as_object_mut()
            .unwrap()
            .remove("evidence_references");
        let restored: RuleDefinition = serde_json::from_value(legacy).unwrap();
        assert!(restored.evidence_references.is_empty());
        assert_eq!(restored, definition);
    }

    #[test]
    fn calibration_evidence_is_validated_and_never_used_as_match_evidence() {
        let mut definition = rule(
            "process.start",
            1,
            0,
            RuleCondition::EventMatches {
                event_type: Some("process_start".to_owned()),
                provider: None,
                process_id: None,
            },
        );
        let calibration = EvidenceReference::StoredEvent {
            session_id: 7,
            event_id: 999,
        };
        definition.evidence_references = vec![calibration.clone()];
        let run = evaluate_rule(&definition, &[event(1, "process_start", 1, 2)]).unwrap();
        assert_eq!(
            run.matches[0].evidence_references,
            vec![event(1, "process_start", 1, 2).evidence]
        );
        assert!(!run.matches[0].evidence_references.contains(&calibration));
        let no_match = evaluate_rule(&definition, &[event(1, "process_exit", 1, 3)]).unwrap();
        assert_eq!(no_match.state, RuleExecutionState::EvaluatedNoMatch);
        assert!(no_match.matches.is_empty());

        for invalid_reference in [
            EvidenceReference::StoredEvent {
                session_id: 0,
                event_id: 1,
            },
            EvidenceReference::StoredFileActivity {
                activity_id: -1,
                session_id: None,
            },
            EvidenceReference::StoredNetworkEvent {
                session_id: 1,
                network_event_id: 0,
            },
            EvidenceReference::MetricSample {
                source: String::new(),
                sample_id: "m1".to_owned(),
            },
        ] {
            definition.evidence_references = vec![invalid_reference];
            assert!(matches!(
                validate_rule(&definition),
                Err(RuleError::InvalidDefinition(_))
            ));
        }
    }

    #[test]
    fn absent_target_metric_is_insufficient_even_when_other_metrics_exist() {
        let mut definition = rule(
            "cpu.high",
            1,
            0,
            RuleCondition::MetricCompare {
                metric_type: "cpu".to_owned(),
                operator: ComparisonOperator::GreaterThanOrEqual,
                threshold: 90.0,
            },
        );
        definition.data_sources = vec![RuleDataSource::SystemMetrics];
        assert_eq!(
            evaluate_rule(&definition, &[metric(1, "disk", 100.0, "d1")])
                .unwrap()
                .state,
            RuleExecutionState::InsufficientData
        );
        assert_eq!(
            evaluate_rule(&definition, &[metric(1, "cpu", 10.0, "c1")])
                .unwrap()
                .state,
            RuleExecutionState::EvaluatedNoMatch
        );

        definition.conditions = RuleCondition::Any {
            conditions: vec![
                definition.conditions.clone(),
                RuleCondition::MetricCompare {
                    metric_type: "disk".to_owned(),
                    operator: ComparisonOperator::GreaterThanOrEqual,
                    threshold: 90.0,
                },
            ],
        };
        assert_eq!(
            evaluate_rule(&definition, &[metric(1, "cpu", 10.0, "c1")])
                .unwrap()
                .state,
            RuleExecutionState::InsufficientData
        );
        assert_eq!(
            evaluate_rule(&definition, &[metric(1, "cpu", 100.0, "c1")])
                .unwrap()
                .state,
            RuleExecutionState::Matched
        );
    }

    #[test]
    fn operation_budget_is_shared_across_no_match_rules() {
        let definitions = (0..MAX_RULES_PER_RUN)
            .map(|id| {
                rule(
                    &format!("no-match-{id}"),
                    1,
                    0,
                    RuleCondition::EventMatches {
                        event_type: Some("process_exit".to_owned()),
                        provider: None,
                        process_id: None,
                    },
                )
            })
            .collect::<Vec<_>>();
        let observations = (1..=10_000)
            .map(|id| event(id, "process_start", 1, id as i64))
            .collect::<Vec<_>>();
        assert_eq!(
            evaluate_rules(&definitions, &observations, &AtomicBool::new(false)),
            Err(RuleError::ResourceLimit)
        );
    }

    #[test]
    fn historical_event_replay_is_deterministic_for_unsorted_input() {
        let definition = rule(
            "history.burst",
            2,
            0,
            RuleCondition::CountInWindow {
                event: EventPredicate {
                    event_type: Some("process_start".to_owned()),
                    provider: None,
                    process_id: None,
                },
                window: Duration::from_secs(10),
                minimum_count: 2,
            },
        );
        let original = [
            event(1, "process_start", 1, 1),
            event(3, "process_start", 2, 2),
        ];
        let replayed = [original[1].clone(), original[0].clone()];
        assert_eq!(
            evaluate_rule(&definition, &original).unwrap(),
            evaluate_rule(&definition, &replayed).unwrap()
        );
    }

    #[test]
    fn cancellation_is_checked_before_budget_exhaustion_and_between_work_items() {
        let cancellation = AtomicBool::new(false);
        let mut budget = ExecutionBudget::new(&cancellation, 1);
        budget.spend(1).unwrap();
        cancellation.store(true, Ordering::Release);
        assert_eq!(budget.spend(1), Err(RuleError::Cancelled));
    }

    #[test]
    fn enabled_versions_are_unambiguous_and_priority_is_deterministic() {
        let condition = RuleCondition::EventMatches {
            event_type: Some("process_start".to_owned()),
            provider: None,
            process_id: None,
        };
        let low = rule("a", 1, 1, condition.clone());
        let high = rule("b", 1, 10, condition.clone());
        let mut disabled_old = rule("a", 2, -1, condition);
        disabled_old.enabled = false;
        let runs = evaluate_rules(
            &[low.clone(), high, disabled_old],
            &[event(1, "process_start", 2, 1)],
            &AtomicBool::new(false),
        )
        .unwrap();
        assert_eq!(runs[0].rule_id, "b");
        assert_eq!(runs[1].rule_version, 1);
        assert!(matches!(
            validate_rule_set(&[low.clone(), low]),
            Err(RuleError::DuplicateVersion { .. })
        ));
    }

    #[test]
    fn missing_sources_and_cancelled_replay_are_explicit() {
        let definition = rule(
            "process.start",
            1,
            0,
            RuleCondition::EventMatches {
                event_type: Some("process_start".to_owned()),
                provider: None,
                process_id: None,
            },
        );
        let missing = evaluate_rule(&definition, &[]).unwrap();
        assert_eq!(missing.state, RuleExecutionState::InsufficientData);
        let cancel = AtomicBool::new(true);
        assert_eq!(
            evaluate_rules(&[definition], &[], &cancel),
            Err(RuleError::Cancelled)
        );
    }

    #[test]
    fn metric_condition_uses_typed_metric_observations() {
        let mut definition = rule(
            "cpu.high",
            1,
            20,
            RuleCondition::MetricCompare {
                metric_type: "cpu.utilization_percent".to_owned(),
                operator: ComparisonOperator::GreaterThanOrEqual,
                threshold: 90.0,
            },
        );
        definition.data_sources = vec![RuleDataSource::SystemMetrics];
        let observation = RuleObservation {
            timestamp: SystemTime::UNIX_EPOCH + Duration::from_secs(1),
            source: RuleDataSource::SystemMetrics,
            evidence: EvidenceReference::MetricSample {
                source: "pdh".to_owned(),
                sample_id: "cpu-1".to_owned(),
            },
            kind: ObservationKind::Metric {
                metric_type: "cpu.utilization_percent".to_owned(),
                value: 91.0,
                process_id: None,
                process_instance_id: None,
            },
        };
        assert_eq!(
            evaluate_rule(&definition, &[observation]).unwrap().state,
            RuleExecutionState::Matched
        );
    }

    #[test]
    fn process_memory_trend_is_scoped_to_one_process_instance() {
        let mut definition = rule(
            "memory.growth",
            1,
            20,
            RuleCondition::MetricTrend {
                metric_type: "process_private_bytes".to_owned(),
                minimum_samples: 3,
                minimum_increase: 100.0,
                window: Duration::from_secs(60),
                process_instance_id: None,
            },
        );
        definition.data_sources = vec![RuleDataSource::SystemMetrics];
        let observations = [100.0, 125.0, 225.0]
            .into_iter()
            .enumerate()
            .map(|(index, value)| RuleObservation {
                timestamp: SystemTime::UNIX_EPOCH + Duration::from_secs(index as u64 * 10),
                source: RuleDataSource::SystemMetrics,
                evidence: EvidenceReference::MetricSample {
                    source: "pdh".to_owned(),
                    sample_id: index.to_string(),
                },
                kind: ObservationKind::Metric {
                    metric_type: "process_private_bytes".to_owned(),
                    value,
                    process_id: Some(77),
                    process_instance_id: Some("session=4,pid=77,created=123".to_owned()),
                },
            })
            .collect::<Vec<_>>();
        let result = evaluate_rule(&definition, &observations).unwrap();
        assert_eq!(result.state, RuleExecutionState::Matched);
        assert!(result.matches.iter().any(|item| item.evidence_count == 3));
    }

    fn file_event(millis: u64, id: i64) -> RuleObservation {
        RuleObservation {
            timestamp: SystemTime::UNIX_EPOCH + Duration::from_millis(millis),
            source: RuleDataSource::FileEvents,
            evidence: EvidenceReference::StoredFileActivity {
                activity_id: id,
                session_id: Some(7),
            },
            kind: ObservationKind::Event {
                event_type: "file.write".to_owned(),
                provider: Some("NT Kernel FileIo".to_owned()),
                process_id: Some(33),
                process_instance_id: None,
            },
        }
    }

    fn file_burst_rule(minimum_count: u32, window: Duration) -> RuleDefinition {
        let mut definition = rule(
            "file.burst",
            1,
            0,
            RuleCondition::CountInWindow {
                event: EventPredicate {
                    event_type: None,
                    provider: Some("NT Kernel FileIo".to_owned()),
                    process_id: None,
                },
                window,
                minimum_count,
            },
        );
        definition.data_sources = vec![RuleDataSource::FileEvents];
        definition
    }

    #[test]
    fn count_in_window_coalesces_dense_burst_into_one_bounded_window() {
        let definition = file_burst_rule(100, Duration::from_secs(10));
        // 162 Kernel FileIo observations inside one 10 second span routinely
        // overflowed the old per-endpoint output and aborted the task.
        let observations = (1..=162)
            .map(|index| file_event(1_000 + (index as u64 - 1) * 50, index))
            .collect::<Vec<_>>();
        let result = evaluate_rule(&definition, &observations).unwrap();
        assert_eq!(result.state, RuleExecutionState::Matched);
        assert_eq!(result.matches.len(), 1);
        let matched = &result.matches[0];
        assert_eq!(matched.evidence_count, 162);
        assert_eq!(matched.evidence_references.len(), 162);
        assert!(
            matched
                .time_range
                .end
                .duration_since(matched.time_range.start)
                .unwrap()
                <= Duration::from_secs(10)
        );
        assert!(
            !result
                .explanation
                .to_ascii_lowercase()
                .contains("truncated")
        );
        let mut replayed = observations.clone();
        replayed.reverse();
        assert_eq!(
            evaluate_rule(&definition, &observations).unwrap(),
            evaluate_rule(&definition, &replayed).unwrap()
        );
    }

    #[test]
    fn count_in_window_sustained_thirty_second_burst_stays_bounded_and_complete() {
        let definition = file_burst_rule(100, Duration::from_secs(10));
        // Ten events per second for 30 seconds: a single continuous qualifying
        // episode whose overlapping windows used to emit nearly 200 matches.
        let observations = (0..300)
            .map(|index| file_event(index * 100, index as i64 + 1))
            .collect::<Vec<_>>();
        let result = evaluate_rule(&definition, &observations).unwrap();
        assert_eq!(result.state, RuleExecutionState::Matched);
        assert!(
            !result
                .explanation
                .to_ascii_lowercase()
                .contains("truncated")
        );
        assert!(result.matches.len() <= 4);
        assert!(result.matches.iter().all(|matched| {
            matched.evidence_count >= 100
                && matched
                    .time_range
                    .end
                    .duration_since(matched.time_range.start)
                    .unwrap()
                    <= Duration::from_secs(10)
        }));
        let mut covered = BTreeSet::new();
        for matched in &result.matches {
            covered.extend(matched.evidence_references.iter().cloned());
        }
        assert_eq!(covered.len(), 300);
        let mut replayed = observations.clone();
        replayed.reverse();
        assert_eq!(
            evaluate_rule(&definition, &observations).unwrap(),
            evaluate_rule(&definition, &replayed).unwrap()
        );
    }

    #[test]
    fn count_in_window_splits_oversized_window_into_balanced_qualifying_segments() {
        let definition = file_burst_rule(100, Duration::from_secs(10));
        let observations = (0..1_100_i64)
            .map(|index| file_event(index as u64, index + 1))
            .collect::<Vec<_>>();
        let result = evaluate_rule(&definition, &observations).unwrap();
        assert_eq!(result.state, RuleExecutionState::Matched);
        assert_eq!(result.matches.len(), 2);
        assert!(
            !result
                .explanation
                .to_ascii_lowercase()
                .contains("truncated")
        );
        assert!(result.matches.iter().all(|matched| {
            matched.evidence_count >= 100
                && matched.evidence_references.len() <= MAX_EVIDENCE_REFERENCES_PER_MATCH
        }));
        let total = result
            .matches
            .iter()
            .map(|matched| matched.evidence_references.len())
            .sum::<usize>();
        assert_eq!(total, 1_100);
    }

    #[test]
    fn count_in_window_truncates_at_rule_evidence_cap_with_explicit_flag() {
        let definition = file_burst_rule(100, Duration::from_secs(10));
        let observations = (0..9_000)
            .map(|index| file_event(index, index as i64 + 1))
            .collect::<Vec<_>>();
        let result = evaluate_rule(&definition, &observations).unwrap();
        assert_eq!(result.state, RuleExecutionState::Matched);
        assert!(result.matches.len() <= MAX_RULE_MATCHES);
        let total = result
            .matches
            .iter()
            .map(|matched| matched.evidence_references.len())
            .sum::<usize>();
        assert_eq!(total, MAX_EVIDENCE_REFERENCES_PER_RULE);
        assert!(
            result
                .matches
                .iter()
                .all(|matched| matched.evidence_references.len()
                    <= MAX_EVIDENCE_REFERENCES_PER_MATCH)
        );
        assert!(
            result
                .explanation
                .to_ascii_lowercase()
                .contains("truncated")
        );
        assert!(result.matches.iter().any(|matched| {
            matched
                .explanation
                .to_ascii_lowercase()
                .contains("truncated")
        }));
        let valid = observations
            .iter()
            .map(|observation| observation.evidence.clone())
            .collect::<BTreeSet<_>>();
        for matched in &result.matches {
            assert!(
                matched
                    .evidence_references
                    .iter()
                    .all(|reference| valid.contains(reference))
            );
        }
    }

    #[test]
    fn count_in_window_truncates_after_match_cap_with_explicit_flag() {
        let mut definition = rule(
            "process.burst",
            1,
            0,
            RuleCondition::CountInWindow {
                event: EventPredicate {
                    event_type: Some("process_start".to_owned()),
                    provider: None,
                    process_id: Some(33),
                },
                window: Duration::from_secs(1),
                minimum_count: 2,
            },
        );
        definition.data_sources = vec![RuleDataSource::ProcessEvents];
        let observations = (0..200_i64)
            .flat_map(|burst| {
                let base = burst as u64 * 3;
                [
                    event(base, "process_start", 33, burst * 2 + 1),
                    event(base + 1, "process_start", 33, burst * 2 + 2),
                ]
            })
            .collect::<Vec<_>>();
        let result = evaluate_rule(&definition, &observations).unwrap();
        assert_eq!(result.state, RuleExecutionState::Matched);
        assert_eq!(result.matches.len(), MAX_RULE_MATCHES);
        assert!(
            result
                .explanation
                .to_ascii_lowercase()
                .contains("truncated")
        );
        assert!(
            result
                .matches
                .last()
                .unwrap()
                .explanation
                .to_ascii_lowercase()
                .contains("truncated")
        );
    }

    #[test]
    fn all_within_window_clusters_sustained_thirty_second_metrics() {
        let mut definition = rule(
            "system.stall",
            1,
            0,
            RuleCondition::AllWithinWindow {
                conditions: vec![
                    RuleCondition::MetricCompare {
                        metric_type: "cpu".to_owned(),
                        operator: ComparisonOperator::GreaterThanOrEqual,
                        threshold: 85.0,
                    },
                    RuleCondition::MetricCompare {
                        metric_type: "disk_read_bytes_per_second".to_owned(),
                        operator: ComparisonOperator::GreaterThanOrEqual,
                        threshold: 50_000_000.0,
                    },
                ],
                window: Duration::from_secs(10),
            },
        );
        definition.data_sources = vec![RuleDataSource::SystemMetrics];
        let mut observations = Vec::new();
        for second in 0..30 {
            observations.push(metric(second, "cpu", 92.0, &format!("cpu-{second}")));
            for scope in ["physical", "logical", "total"] {
                observations.push(metric(
                    second,
                    "disk_read_bytes_per_second",
                    80_000_000.0,
                    &format!("disk-{scope}-{second}"),
                ));
            }
        }
        let result = evaluate_rule(&definition, &observations).unwrap();
        assert_eq!(result.state, RuleExecutionState::Matched);
        assert!(
            !result
                .explanation
                .to_ascii_lowercase()
                .contains("truncated")
        );
        assert!(result.matches.len() <= 4);
        assert!(result.matches.iter().all(|matched| {
            matched
                .time_range
                .end
                .duration_since(matched.time_range.start)
                .unwrap()
                <= Duration::from_secs(10)
        }));
        let covered = result
            .matches
            .iter()
            .flat_map(|matched| matched.evidence_references.iter().cloned())
            .collect::<BTreeSet<_>>();
        assert_eq!(covered.len(), 120);
        let mut replayed = observations.clone();
        replayed.reverse();
        assert_eq!(
            evaluate_rule(&definition, &observations).unwrap(),
            evaluate_rule(&definition, &replayed).unwrap()
        );
    }

    #[test]
    fn all_within_window_covers_later_overlaps_with_shared_evidence() {
        let mut definition = rule(
            "overlap",
            1,
            0,
            RuleCondition::AllWithinWindow {
                conditions: vec![
                    RuleCondition::MetricCompare {
                        metric_type: "a".to_owned(),
                        operator: ComparisonOperator::GreaterThanOrEqual,
                        threshold: 1.0,
                    },
                    RuleCondition::MetricCompare {
                        metric_type: "b".to_owned(),
                        operator: ComparisonOperator::GreaterThanOrEqual,
                        threshold: 1.0,
                    },
                ],
                window: Duration::from_secs(10),
            },
        );
        definition.data_sources = vec![RuleDataSource::SystemMetrics];
        let observations = [
            metric(1, "b", 2.0, "b1"),
            metric(9, "a", 2.0, "a9"),
            metric(15, "b", 2.0, "b15"),
        ];
        let result = evaluate_rule(&definition, &observations).unwrap();
        assert_eq!(result.state, RuleExecutionState::Matched);
        assert_eq!(result.matches.len(), 2);
        assert!(result.matches.iter().all(|matched| {
            matched
                .time_range
                .end
                .duration_since(matched.time_range.start)
                .unwrap()
                <= Duration::from_secs(10)
        }));
        let covered = result
            .matches
            .iter()
            .flat_map(|matched| matched.evidence_references.iter().cloned())
            .collect::<BTreeSet<_>>();
        assert_eq!(covered.len(), 3);
    }

    #[test]
    fn all_within_window_truncates_oversized_group_with_explicit_flag() {
        let mut definition = rule(
            "combined.burst",
            1,
            0,
            RuleCondition::AllWithinWindow {
                conditions: vec![
                    RuleCondition::CountInWindow {
                        event: EventPredicate {
                            event_type: Some("file.write".to_owned()),
                            provider: Some("NT Kernel FileIo".to_owned()),
                            process_id: None,
                        },
                        window: Duration::from_secs(10),
                        minimum_count: 100,
                    },
                    RuleCondition::MetricCompare {
                        metric_type: "cpu".to_owned(),
                        operator: ComparisonOperator::GreaterThanOrEqual,
                        threshold: 85.0,
                    },
                ],
                window: Duration::from_secs(10),
            },
        );
        definition.data_sources = vec![RuleDataSource::FileEvents, RuleDataSource::SystemMetrics];
        let mut observations = (0..8_500_i64)
            .map(|index| file_event(index as u64, index + 1))
            .collect::<Vec<_>>();
        observations.push(metric(4, "cpu", 95.0, "cpu-4"));
        let result = evaluate_rule(&definition, &observations).unwrap();
        assert_eq!(result.state, RuleExecutionState::Matched);
        assert!(result.matches.len() <= MAX_RULE_MATCHES);
        let total = result
            .matches
            .iter()
            .map(|matched| matched.evidence_references.len())
            .sum::<usize>();
        assert!(total <= MAX_EVIDENCE_REFERENCES_PER_RULE);
        assert!(
            result
                .matches
                .iter()
                .all(|matched| matched.evidence_references.len()
                    <= MAX_EVIDENCE_REFERENCES_PER_MATCH)
        );
        assert!(
            result
                .explanation
                .to_ascii_lowercase()
                .contains("truncated")
        );
        assert!(result.matches.iter().any(|matched| {
            matched
                .explanation
                .to_ascii_lowercase()
                .contains("truncated")
        }));
    }

    #[test]
    fn metric_compare_truncates_at_match_cap_without_failing() {
        let mut definition = rule(
            "cpu.high",
            1,
            20,
            RuleCondition::MetricCompare {
                metric_type: "cpu.utilization_percent".to_owned(),
                operator: ComparisonOperator::GreaterThanOrEqual,
                threshold: 90.0,
            },
        );
        definition.data_sources = vec![RuleDataSource::SystemMetrics];
        let observations = (0..MAX_RULE_MATCHES + 10)
            .map(|index| {
                metric(
                    index as u64,
                    "cpu.utilization_percent",
                    95.0,
                    &format!("cpu-{index}"),
                )
            })
            .collect::<Vec<_>>();
        let result = evaluate_rule(&definition, &observations).unwrap();
        assert_eq!(result.state, RuleExecutionState::Matched);
        assert_eq!(result.matches.len(), MAX_RULE_MATCHES);
        assert!(
            result
                .explanation
                .to_ascii_lowercase()
                .contains("truncated")
        );
        assert!(result.matches.iter().all(|matched| {
            matched.evidence_references.len() == 1
                && matched.evidence_count == 1
                && matched.explanation.contains("metric matched threshold")
        }));
        assert!(result.matches.iter().any(|matched| {
            matched
                .explanation
                .to_ascii_lowercase()
                .contains("truncated")
        }));
        let total = result
            .matches
            .iter()
            .map(|matched| matched.evidence_references.len())
            .sum::<usize>();
        assert!(total <= MAX_EVIDENCE_REFERENCES_PER_RULE);
        let valid = observations
            .iter()
            .map(|observation| observation.evidence.clone())
            .collect::<BTreeSet<_>>();
        assert!(
            result
                .matches
                .iter()
                .flat_map(|matched| matched.evidence_references.iter())
                .all(|reference| valid.contains(reference))
        );
        assert_eq!(evaluate_rule(&definition, &observations).unwrap(), result);
        let mut replayed = observations.clone();
        replayed.reverse();
        assert_eq!(evaluate_rule(&definition, &replayed).unwrap(), result);

        let exact = evaluate_rule(&definition, &observations[..MAX_RULE_MATCHES]).unwrap();
        assert_eq!(exact.matches.len(), MAX_RULE_MATCHES);
        assert!(!exact.explanation.to_ascii_lowercase().contains("truncated"));
    }

    #[test]
    fn metric_trend_truncates_oversized_span_with_explicit_note() {
        let mut definition = rule(
            "memory.growth",
            1,
            20,
            RuleCondition::MetricTrend {
                metric_type: "process_private_bytes".to_owned(),
                minimum_samples: 1_100,
                minimum_increase: 1.0,
                window: Duration::from_secs(3_600),
                process_instance_id: None,
            },
        );
        definition.data_sources = vec![RuleDataSource::SystemMetrics];
        let observations = (0..1_100_usize)
            .map(|index| process_metric(index as u64, index as f64, index))
            .collect::<Vec<_>>();
        let result = evaluate_rule(&definition, &observations).unwrap();
        assert_eq!(result.state, RuleExecutionState::Matched);
        assert_eq!(result.matches.len(), 1);
        let matched = &result.matches[0];
        assert_eq!(
            matched.evidence_count,
            MAX_EVIDENCE_REFERENCES_PER_MATCH as u64
        );
        assert_eq!(
            matched.evidence_references.len(),
            MAX_EVIDENCE_REFERENCES_PER_MATCH
        );
        assert!(
            matched
                .explanation
                .to_ascii_lowercase()
                .contains("truncated to 1024 of 1100 by the per-match output limit")
        );
        assert!(
            result
                .explanation
                .to_ascii_lowercase()
                .contains("truncated")
        );
        let valid = observations
            .iter()
            .map(|observation| observation.evidence.clone())
            .collect::<BTreeSet<_>>();
        assert!(
            matched
                .evidence_references
                .iter()
                .all(|reference| valid.contains(reference))
        );

        let mut replayed = observations.clone();
        replayed.reverse();
        assert_eq!(evaluate_rule(&definition, &replayed).unwrap(), result);
    }

    #[test]
    fn metric_trend_bounds_matches_and_rule_evidence_with_explicit_flags() {
        let mut definition = rule(
            "memory.growth",
            1,
            20,
            RuleCondition::MetricTrend {
                metric_type: "process_private_bytes".to_owned(),
                minimum_samples: 1_024,
                minimum_increase: 1.0,
                window: Duration::from_secs(3_600),
                process_instance_id: None,
            },
        );
        definition.data_sources = vec![RuleDataSource::SystemMetrics];
        let observations = (0..1_200_usize)
            .map(|index| process_metric(index as u64, index as f64, index))
            .collect::<Vec<_>>();
        let result = evaluate_rule(&definition, &observations).unwrap();
        assert_eq!(result.state, RuleExecutionState::Matched);
        assert!(
            result
                .explanation
                .to_ascii_lowercase()
                .contains("truncated")
        );
        assert!(result.matches.len() <= MAX_RULE_MATCHES);
        let total = result
            .matches
            .iter()
            .map(|matched| matched.evidence_references.len())
            .sum::<usize>();
        assert_eq!(total, MAX_EVIDENCE_REFERENCES_PER_RULE);
        assert_eq!(result.matches.len(), 8);
        assert!(result.matches.iter().all(|matched| {
            matched.evidence_references.len() == MAX_EVIDENCE_REFERENCES_PER_MATCH
                && matched.evidence_count == MAX_EVIDENCE_REFERENCES_PER_MATCH as u64
        }));
        assert!(
            !result.matches[0]
                .explanation
                .to_ascii_lowercase()
                .contains("truncated")
        );
        assert!(result.matches[1..].iter().all(|matched| {
            matched
                .explanation
                .to_ascii_lowercase()
                .contains("truncated")
        }));
        let mut replayed = observations.clone();
        replayed.reverse();
        assert_eq!(evaluate_rule(&definition, &replayed).unwrap(), result);
    }

    #[test]
    fn count_in_window_never_emits_segments_below_minimum_count() {
        let window = Duration::from_secs(10);
        // 1025 unique events with minimum 513/600/1024 cannot be split into
        // cap-sized segments that all meet the minimum. Emit one merged match
        // with explicitly truncated evidence instead of a sub-minimum tail.
        for minimum_count in [513, 600, 1_024] {
            let definition = file_burst_rule(minimum_count, window);
            let observations = (0..1_025_i64)
                .map(|index| file_event(index as u64, index + 1))
                .collect::<Vec<_>>();
            let result = evaluate_rule(&definition, &observations).unwrap();
            assert_eq!(result.state, RuleExecutionState::Matched);
            assert_eq!(result.matches.len(), 1);
            let matched = &result.matches[0];
            assert!(matched.evidence_count >= minimum_count as u64);
            assert_eq!(
                matched.evidence_references.len(),
                MAX_EVIDENCE_REFERENCES_PER_MATCH
            );
            assert!(
                matched
                    .explanation
                    .to_ascii_lowercase()
                    .contains("truncated to 1024 of 1025")
            );
            assert!(
                result
                    .explanation
                    .to_ascii_lowercase()
                    .contains("truncated")
            );
            let span = matched
                .time_range
                .end
                .duration_since(matched.time_range.start)
                .unwrap();
            assert!(span <= window);
        }

        // A minimum count above the per-match reference cap still represents
        // the full qualifying window instead of emitting a sub-minimum match.
        let definition = file_burst_rule(1_200, window);
        let observations = (0..2_050_i64)
            .map(|index| file_event(index as u64, index + 1))
            .collect::<Vec<_>>();
        let result = evaluate_rule(&definition, &observations).unwrap();
        assert_eq!(result.state, RuleExecutionState::Matched);
        assert_eq!(result.matches.len(), 1);
        let matched = &result.matches[0];
        assert_eq!(matched.evidence_count, 2_050);
        assert_eq!(
            matched.evidence_references.len(),
            MAX_EVIDENCE_REFERENCES_PER_MATCH
        );
        assert!(
            matched
                .explanation
                .to_ascii_lowercase()
                .contains("truncated to 1024 of 2050")
        );
    }

    #[test]
    fn count_in_window_balanced_segments_meet_minimum_count_and_respect_rule_cap() {
        let window = Duration::from_secs(10);
        // 2050 events split into 684/683/683 balanced segments; a fixed
        // ceil-sized target would have emitted a sub-minimum 682-event tail.
        let definition = file_burst_rule(683, window);
        let observations = (0..2_050_i64)
            .map(|index| file_event(index as u64, index + 1))
            .collect::<Vec<_>>();
        let result = evaluate_rule(&definition, &observations).unwrap();
        assert_eq!(result.state, RuleExecutionState::Matched);
        assert_eq!(result.matches.len(), 3);
        assert!(
            !result
                .explanation
                .to_ascii_lowercase()
                .contains("truncated")
        );
        assert!(
            result
                .matches
                .iter()
                .all(|matched| matched.evidence_count >= 683)
        );
        assert_eq!(
            result
                .matches
                .iter()
                .map(|matched| matched.evidence_references.len())
                .sum::<usize>(),
            2_050
        );

        // 9000 events with minimum 600: the per-rule evidence budget can hold
        // eight complete segments. The remaining partial budget is below the
        // minimum count, so the tail is omitted with an explicit flag.
        let definition = file_burst_rule(600, window);
        let observations = (0..9_000_i64)
            .map(|index| file_event(index as u64, index + 1))
            .collect::<Vec<_>>();
        let result = evaluate_rule(&definition, &observations).unwrap();
        assert_eq!(result.state, RuleExecutionState::Matched);
        assert!(result.matches.len() <= MAX_RULE_MATCHES);
        assert!(
            result
                .matches
                .iter()
                .all(|matched| matched.evidence_count >= 600)
        );
        let total = result
            .matches
            .iter()
            .map(|matched| matched.evidence_references.len())
            .sum::<usize>();
        assert!(total <= MAX_EVIDENCE_REFERENCES_PER_RULE);
        assert_eq!(result.matches.len(), 8);
        assert!(
            result
                .explanation
                .to_ascii_lowercase()
                .contains("truncated")
        );
        assert!(result.matches.iter().any(|matched| {
            matched
                .explanation
                .to_ascii_lowercase()
                .contains("truncated")
        }));
    }
}
