use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::evidence::{
    EvidenceContext, EvidenceError, EvidenceReference, MetricObservation, ProcessInstanceReference,
    SourceCoverage, SourceCoverageState,
};
use crate::query::{QueryGoal, QueryPlan, SourceKind};

pub const ASSISTANT_REPORT_SCHEMA_VERSION: u32 = 1;
const MAX_DRAFT_TEXT_CHARS: usize = 4_000;
const MAX_CLAIMS: usize = 20;
const MAX_CLAIM_REFERENCES: usize = 20;
const MAX_SUGGESTIONS: usize = 10;
const MAX_CONFIRMED_FACTS: usize = 50;
const MAX_KEY_METRICS: usize = 100;
const MAX_RELATED_EVENTS: usize = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssistantClaimClass {
    EvidenceBasedInference,
    UnverifiedHypothesis,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssistantClaim {
    pub class: AssistantClaimClass,
    pub text: String,
    pub evidence: Vec<EvidenceReference>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelDraft {
    pub summary: String,
    pub summary_evidence: Vec<EvidenceReference>,
    pub possible_causes: Vec<AssistantClaim>,
    pub further_data: Vec<String>,
    pub suggestions: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfirmedFact {
    pub description: String,
    pub timestamp_unix_ms: Option<i64>,
    pub evidence: EvidenceReference,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceStrength {
    None,
    Limited,
    Moderate,
    Broad,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MetricFact {
    pub evidence: EvidenceReference,
    pub metric: MetricObservation,
    pub timestamp_unix_ms: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssistantReport {
    pub schema_version: u32,
    pub question: String,
    pub goal: QueryGoal,
    pub from_unix_ms: i64,
    pub through_unix_ms: i64,
    pub generated_at_unix_ms: i64,
    pub summary: String,
    pub summary_evidence: Vec<EvidenceReference>,
    pub confirmed_facts: Vec<ConfirmedFact>,
    pub involved_processes: Vec<ProcessInstanceReference>,
    pub key_metrics: Vec<MetricFact>,
    pub related_events: Vec<EvidenceReference>,
    pub possible_causes: Vec<AssistantClaim>,
    pub unverified_hypotheses: Vec<AssistantClaim>,
    pub evidence_strength: EvidenceStrength,
    pub source_coverage: Vec<SourceCoverage>,
    pub further_data: Vec<String>,
    pub suggestions: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReportError {
    InvalidDraft,
    UnknownEvidenceReference,
    Evidence(EvidenceError),
}

impl std::fmt::Display for ReportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidDraft => {
                f.write_str("model response does not match the bounded report schema")
            }
            Self::UnknownEvidenceReference => {
                f.write_str("model response cited evidence not present in the query result")
            }
            Self::Evidence(error) => write!(f, "invalid assistant evidence: {error}"),
        }
    }
}

impl std::error::Error for ReportError {}

impl From<EvidenceError> for ReportError {
    fn from(value: EvidenceError) -> Self {
        Self::Evidence(value)
    }
}

pub fn validate_model_draft(
    draft: &ModelDraft,
    context: &EvidenceContext,
) -> Result<(), ReportError> {
    context.validate()?;
    if draft.summary.trim().is_empty()
        || draft.summary.chars().count() > MAX_DRAFT_TEXT_CHARS
        || draft.summary.chars().any(char::is_control)
        || draft.possible_causes.len() > MAX_CLAIMS
        || draft.summary_evidence.len() > MAX_CLAIM_REFERENCES
        || draft.further_data.len() > MAX_SUGGESTIONS
        || draft.suggestions.len() > MAX_SUGGESTIONS
    {
        return Err(ReportError::InvalidDraft);
    }
    let allowed = context.references();
    if (!context.records.is_empty() && draft.summary_evidence.is_empty())
        || draft
            .summary_evidence
            .iter()
            .any(|reference| !allowed.contains(reference))
    {
        return Err(
            if draft
                .summary_evidence
                .iter()
                .any(|reference| !allowed.contains(reference))
            {
                ReportError::UnknownEvidenceReference
            } else {
                ReportError::InvalidDraft
            },
        );
    }
    for claim in &draft.possible_causes {
        if claim.text.trim().is_empty()
            || claim.text.chars().count() > 1_000
            || claim.text.chars().any(char::is_control)
            || claim.evidence.len() > MAX_CLAIM_REFERENCES
        {
            return Err(ReportError::InvalidDraft);
        }
        if claim.class == AssistantClaimClass::EvidenceBasedInference && claim.evidence.is_empty() {
            return Err(ReportError::InvalidDraft);
        }
        if claim
            .evidence
            .iter()
            .any(|reference| !allowed.contains(reference))
        {
            return Err(ReportError::UnknownEvidenceReference);
        }
    }
    for text in draft.further_data.iter().chain(&draft.suggestions) {
        if text.trim().is_empty()
            || text.chars().count() > 500
            || text.chars().any(char::is_control)
        {
            return Err(ReportError::InvalidDraft);
        }
    }
    Ok(())
}

pub fn assemble_report(
    plan: &QueryPlan,
    context: &EvidenceContext,
    draft: ModelDraft,
    generated_at_unix_ms: i64,
) -> Result<AssistantReport, ReportError> {
    plan.validate().map_err(|_| ReportError::InvalidDraft)?;
    validate_model_draft(&draft, context)?;
    if generated_at_unix_ms < 0 {
        return Err(ReportError::InvalidDraft);
    }

    let mut process_ids = BTreeSet::new();
    let mut confirmed_facts = Vec::new();
    let mut key_metrics = Vec::new();
    let mut related_events = Vec::new();
    for record in &context.records {
        if let Some(process) = &record.process_instance_id {
            process_ids.insert(process.clone());
        }
        if let Some(metric) = &record.metric {
            if let Some(process) = &metric.process_instance_id {
                process_ids.insert(process.clone());
            }
            if metric.value.is_some() {
                key_metrics.push(MetricFact {
                    evidence: record.reference.clone(),
                    metric: metric.clone(),
                    timestamp_unix_ms: record.timestamp_unix_ms,
                });
            }
        }
        match record.reference {
            EvidenceReference::ProcessEvent { .. }
            | EvidenceReference::FileActivity { .. }
            | EvidenceReference::NetworkEvent { .. }
            | EvidenceReference::Relation { .. }
            | EvidenceReference::Rule { .. } => related_events.push(record.reference.clone()),
            EvidenceReference::MetricSample { .. }
            | EvidenceReference::DiagnosticHistory { .. }
            | EvidenceReference::KnowledgeCase { .. } => {}
        }
        if record.source != SourceKind::HistoricalKnowledge {
            confirmed_facts.push(ConfirmedFact {
                description: record.summary.clone(),
                timestamp_unix_ms: record.timestamp_unix_ms,
                evidence: record.reference.clone(),
            });
        }
    }
    let confirmed_total = confirmed_facts.len();
    let metric_total = key_metrics.len();
    let related_event_total = related_events.len();
    confirmed_facts.truncate(MAX_CONFIRMED_FACTS);
    key_metrics.truncate(MAX_KEY_METRICS);
    related_events.truncate(MAX_RELATED_EVENTS);

    let mut possible_causes = Vec::new();
    let mut unverified_hypotheses = Vec::new();
    for claim in draft.possible_causes {
        match claim.class {
            AssistantClaimClass::EvidenceBasedInference => possible_causes.push(claim),
            AssistantClaimClass::UnverifiedHypothesis => unverified_hypotheses.push(claim),
        }
    }
    let evidence_strength = evidence_strength(context);
    let failed_sources = failed_source_labels(context);
    let mut limitations = Vec::new();
    if !failed_sources.is_empty() {
        limitations.push(format!(
            "One or more source queries failed and could not be completed ({}). Results may be incomplete.",
            failed_sources.join(", ")
        ));
    }
    if context.records.is_empty() {
        limitations.push(if failed_sources.is_empty() {
            "No persisted observations matched this query window. No cause can be assessed."
                .to_owned()
        } else {
            "No stored observations were available because one or more source queries failed. \
             No cause can be assessed."
                .to_owned()
        });
    }
    if context
        .coverage
        .iter()
        .any(|item| item.limit_reached || item.state == SourceCoverageState::Partial)
    {
        limitations
            .push("One or more source queries were partial or reached a record limit.".to_owned());
    }
    if context
        .coverage
        .iter()
        .any(|item| item.state == SourceCoverageState::Unsupported)
    {
        limitations.push(
            "One or more requested data sources are unsupported in the current recording."
                .to_owned(),
        );
    }
    if plan.goal == QueryGoal::StartupActivity {
        limitations.push("Stored process creation events do not measure application readiness or internal startup duration.".to_owned());
    }
    if context
        .records
        .iter()
        .any(|record| record.process_instance_id.is_none())
    {
        limitations.push(
            "Some observations do not have a confirmed process-instance association.".to_owned(),
        );
    }
    if confirmed_total > confirmed_facts.len() {
        limitations.push(format!(
            "Showing {} of {} confirmed observations; the report omits the remainder.",
            confirmed_facts.len(),
            confirmed_total
        ));
    }
    if metric_total > key_metrics.len() {
        limitations.push(format!(
            "Showing {} of {} key metrics; the report omits the remainder.",
            key_metrics.len(),
            metric_total
        ));
    }
    if related_event_total > related_events.len() {
        limitations.push(format!(
            "Showing {} of {} related events; the report omits the remainder.",
            related_events.len(),
            related_event_total
        ));
    }
    limitations.push(
        "Temporal overlap is evidence of timing only and does not establish causation.".to_owned(),
    );

    Ok(AssistantReport {
        schema_version: ASSISTANT_REPORT_SCHEMA_VERSION,
        question: plan.question.clone(),
        goal: plan.goal,
        from_unix_ms: plan.from_unix_ms,
        through_unix_ms: plan.through_unix_ms,
        generated_at_unix_ms,
        summary: if context.records.is_empty() {
            no_records_summary(&failed_sources).to_owned()
        } else {
            let mut summary = draft.summary;
            if !failed_sources.is_empty() {
                summary.push_str(&format!(
                    " One or more source queries failed ({}); results are incomplete.",
                    failed_sources.join(", ")
                ));
            }
            summary
        },
        summary_evidence: if context.records.is_empty() {
            Vec::new()
        } else {
            draft.summary_evidence
        },
        confirmed_facts,
        involved_processes: process_ids.into_iter().collect(),
        key_metrics,
        related_events,
        possible_causes,
        unverified_hypotheses,
        evidence_strength,
        source_coverage: context.coverage.clone(),
        further_data: draft.further_data,
        suggestions: draft.suggestions,
        limitations,
    })
}

pub fn local_evidence_report(
    plan: &QueryPlan,
    context: &EvidenceContext,
    generated_at_unix_ms: i64,
) -> Result<AssistantReport, ReportError> {
    let failed_sources = failed_source_labels(context);
    let summary = if context.records.is_empty() {
        no_records_summary(&failed_sources).to_owned()
    } else {
        format!(
            "TraceLens found {} stored observation(s) across {} source(s) in the selected window. This local summary describes observations and does not infer causation.",
            context.records.len(),
            context
                .coverage
                .iter()
                .filter(|coverage| coverage.observed_records > 0)
                .count()
        )
    };
    let further_data = if plan.goal == QueryGoal::StartupActivity {
        vec!["Collect an application-specific ready signal or startup marker to measure readiness duration.".to_owned()]
    } else if context.records.is_empty() {
        if failed_sources.is_empty() {
            vec!["Select a session or monitor run with data in this time range, or start a new recording.".to_owned()]
        } else {
            vec![
                "Retry the query or inspect the failed source coverage before drawing conclusions."
                    .to_owned(),
            ]
        }
    } else {
        Vec::new()
    };
    assemble_report(
        plan,
        context,
        ModelDraft {
            summary,
            summary_evidence: context
                .records
                .iter()
                .take(MAX_CLAIM_REFERENCES)
                .map(|record| record.reference.clone())
                .collect(),
            possible_causes: Vec::new(),
            further_data,
            suggestions: Vec::new(),
        },
        generated_at_unix_ms,
    )
}

fn source_label(source: SourceKind) -> &'static str {
    match source {
        SourceKind::ProcessEvents => "process events",
        SourceKind::Metrics => "metrics",
        SourceKind::FileActivity => "file activity",
        SourceKind::NetworkActivity => "network activity",
        SourceKind::ProcessRelations => "process relations",
        SourceKind::DiagnosticRules => "diagnostic rules",
        SourceKind::HistoricalKnowledge => "historical knowledge",
    }
}

fn failed_source_labels(context: &EvidenceContext) -> Vec<&'static str> {
    context
        .coverage
        .iter()
        .filter(|coverage| coverage.state == SourceCoverageState::Failed)
        .map(|coverage| source_label(coverage.source))
        .collect()
}

fn no_records_summary(failed_sources: &[&'static str]) -> &'static str {
    if failed_sources.is_empty() {
        "No matching stored evidence was found for this time range."
    } else {
        "Stored evidence could not be queried because one or more source queries failed; \
         no conclusion can be drawn for this time range."
    }
}

fn evidence_strength(context: &EvidenceContext) -> EvidenceStrength {
    let degraded = context.coverage.iter().any(|coverage| {
        matches!(
            coverage.state,
            SourceCoverageState::Partial | SourceCoverageState::Failed
        ) || coverage.limit_reached
    });
    if context.records.is_empty() {
        return if degraded {
            EvidenceStrength::Limited
        } else {
            EvidenceStrength::None
        };
    }
    let partial = degraded;
    let populated_sources = context
        .coverage
        .iter()
        .filter(|item| item.observed_records > 0)
        .count();
    if partial {
        EvidenceStrength::Limited
    } else if populated_sources >= 3 && context.records.len() >= 20 {
        EvidenceStrength::Broad
    } else {
        EvidenceStrength::Moderate
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AssistantClaim, AssistantClaimClass, ModelDraft, ReportError, assemble_report,
        local_evidence_report, validate_model_draft,
    };
    use crate::evidence::{
        EvidenceContext, EvidenceRecord, EvidenceReference, MetricObservation, SensitiveDetails,
        SourceCoverage, SourceCoverageState,
    };
    use crate::query::{QueryGoal, QueryScope, SourceKind, plan_query};

    fn fixture() -> (crate::QueryPlan, EvidenceContext) {
        let plan = plan_query(
            "刚才电脑为什么突然卡顿？",
            QueryScope {
                from_unix_ms: 1_000,
                through_unix_ms: 10_000,
                session_id: Some(7),
                monitor_run_id: Some(9),
            },
        )
        .unwrap();
        let context = EvidenceContext {
            records: vec![EvidenceRecord {
                reference: EvidenceReference::ProcessEvent {
                    session_id: 7,
                    event_id: 5,
                },
                source: SourceKind::ProcessEvents,
                timestamp_unix_ms: Some(5_000),
                summary: "Process started".to_owned(),
                process_instance_id: None,
                metric: None,
                sensitive: SensitiveDetails::default(),
            }],
            coverage: vec![SourceCoverage {
                source: SourceKind::ProcessEvents,
                observed_records: 1,
                state: SourceCoverageState::Available,
                limit_reached: false,
            }],
        };
        (plan, context)
    }

    #[test]
    fn rejects_model_citations_that_were_not_returned_by_storage() {
        let (_, context) = fixture();
        let draft = ModelDraft {
            summary: "An observation exists.".to_owned(),
            summary_evidence: vec![EvidenceReference::ProcessEvent {
                session_id: 7,
                event_id: 5,
            }],
            possible_causes: vec![AssistantClaim {
                class: AssistantClaimClass::EvidenceBasedInference,
                text: "A cause is claimed.".to_owned(),
                evidence: vec![EvidenceReference::ProcessEvent {
                    session_id: 7,
                    event_id: 999,
                }],
            }],
            further_data: Vec::new(),
            suggestions: Vec::new(),
        };
        assert_eq!(
            validate_model_draft(&draft, &context),
            Err(ReportError::UnknownEvidenceReference)
        );
    }

    #[test]
    fn historical_knowledge_is_citable_without_becoming_a_confirmed_fact() {
        let (mut plan, _) = fixture();
        plan.goal = QueryGoal::HistoricalKnowledge;
        plan.sources = vec![SourceKind::HistoricalKnowledge];
        plan.session_id = None;
        plan.monitor_run_id = None;
        let reference = EvidenceReference::DiagnosticHistory { history_id: 73 };
        let context = EvidenceContext {
            records: vec![EvidenceRecord {
                reference: reference.clone(),
                source: SourceKind::HistoricalKnowledge,
                timestamp_unix_ms: Some(1_500),
                summary: "Saved diagnostic record 73 · CPU anomaly · 2025-02-03".to_owned(),
                process_instance_id: None,
                metric: None,
                sensitive: SensitiveDetails::default(),
            }],
            coverage: vec![SourceCoverage {
                source: SourceKind::HistoricalKnowledge,
                observed_records: 1,
                state: SourceCoverageState::Available,
                limit_reached: false,
            }],
        };
        let draft = ModelDraft {
            summary: "The local history contains one CPU anomaly diagnosis.".to_owned(),
            summary_evidence: vec![reference.clone()],
            possible_causes: Vec::new(),
            further_data: Vec::new(),
            suggestions: Vec::new(),
        };
        let report = assemble_report(&plan, &context, draft, 2_000).unwrap();
        assert_eq!(report.summary_evidence, vec![reference]);
        assert!(report.confirmed_facts.is_empty());
    }

    #[test]
    fn inference_requires_evidence_and_hypothesis_stays_separate() {
        let (_, context) = fixture();
        let no_evidence = ModelDraft {
            summary: "Possible issue.".to_owned(),
            summary_evidence: vec![EvidenceReference::ProcessEvent {
                session_id: 7,
                event_id: 5,
            }],
            possible_causes: vec![AssistantClaim {
                class: AssistantClaimClass::EvidenceBasedInference,
                text: "This inference has no support.".to_owned(),
                evidence: Vec::new(),
            }],
            further_data: Vec::new(),
            suggestions: Vec::new(),
        };
        assert_eq!(
            validate_model_draft(&no_evidence, &context),
            Err(ReportError::InvalidDraft)
        );

        let hypothesis = ModelDraft {
            summary: "Possible issue.".to_owned(),
            summary_evidence: vec![EvidenceReference::ProcessEvent {
                session_id: 7,
                event_id: 5,
            }],
            possible_causes: vec![AssistantClaim {
                class: AssistantClaimClass::UnverifiedHypothesis,
                text: "This needs verification.".to_owned(),
                evidence: Vec::new(),
            }],
            further_data: Vec::new(),
            suggestions: Vec::new(),
        };
        let report = assemble_report(&fixture().0, &context, hypothesis, 20_000).unwrap();
        assert!(report.possible_causes.is_empty());
        assert_eq!(report.unverified_hypotheses.len(), 1);
    }

    #[test]
    fn no_data_is_reported_without_claims_or_fake_evidence() {
        let (plan, mut context) = fixture();
        context.records.clear();
        context.coverage[0].state = SourceCoverageState::NoData;
        context.coverage[0].observed_records = 0;
        let report = local_evidence_report(&plan, &context, 20_000).unwrap();
        assert_eq!(report.evidence_strength, super::EvidenceStrength::None);
        assert!(report.confirmed_facts.is_empty());
        assert!(report.related_events.is_empty());
        assert!(report.summary.contains("No matching"));
    }

    #[test]
    fn strict_model_draft_rejects_extra_tool_calls_and_uncited_summary() {
        let valid_shape = r#"{
            "summary":"Observed process activity",
            "summary_evidence":[{"kind":"process_event","session_id":7,"event_id":5}],
            "possible_causes":[],
            "further_data":[],
            "suggestions":[]
        }"#;
        let draft: ModelDraft = serde_json::from_str(valid_shape).unwrap();
        assert!(validate_model_draft(&draft, &fixture().1).is_ok());

        let with_tool_call = valid_shape.replace(
            "\"suggestions\":[]",
            "\"suggestions\":[],\"tool_call\":{\"command\":\"powershell\"}",
        );
        assert!(serde_json::from_str::<ModelDraft>(&with_tool_call).is_err());

        let mut uncited = draft;
        uncited.summary_evidence.clear();
        assert_eq!(
            validate_model_draft(&uncited, &fixture().1),
            Err(ReportError::InvalidDraft)
        );
    }

    #[test]
    fn report_notes_startup_duration_measurement_boundary() {
        let plan = plan_query(
            "哪个应用启动最慢？",
            QueryScope {
                from_unix_ms: 1_000,
                through_unix_ms: 10_000,
                session_id: Some(7),
                monitor_run_id: None,
            },
        )
        .unwrap();
        let context = fixture().1;
        let report = local_evidence_report(&plan, &context, 20_000).unwrap();
        assert!(
            report
                .limitations
                .iter()
                .any(|limit| limit.contains("readiness"))
        );
    }

    #[test]
    fn failed_source_coverage_is_reported_instead_of_no_matching_evidence() {
        let (plan, mut context) = fixture();
        context.records.clear();
        context.coverage[0].state = SourceCoverageState::Failed;
        context.coverage[0].observed_records = 0;
        let report = local_evidence_report(&plan, &context, 20_000).unwrap();
        assert_eq!(report.evidence_strength, super::EvidenceStrength::Limited);
        assert!(report.summary.contains("failed"), "{}", report.summary);
        assert!(!report.summary.contains("No matching"));
        assert!(
            report
                .limitations
                .iter()
                .any(|limit| limit.contains("failed") && limit.contains("process events"))
        );
        assert!(
            report
                .limitations
                .iter()
                .any(|limit| limit.contains("could not be completed"))
        );
        assert!(
            report
                .further_data
                .iter()
                .any(|item| item.contains("Retry"))
        );

        let draft = ModelDraft {
            summary: "A model claim without evidence.".to_owned(),
            summary_evidence: Vec::new(),
            possible_causes: Vec::new(),
            further_data: Vec::new(),
            suggestions: Vec::new(),
        };
        let report = assemble_report(&plan, &context, draft, 20_000).unwrap();
        assert!(report.summary.contains("failed"), "{}", report.summary);
        assert!(!report.summary.contains("No matching"));
        assert!(
            report
                .limitations
                .iter()
                .any(|limit| limit.contains("process events"))
        );
    }

    #[test]
    fn partial_source_failure_is_listed_alongside_available_evidence() {
        let (plan, mut context) = fixture();
        context.coverage.push(SourceCoverage {
            source: SourceKind::Metrics,
            observed_records: 0,
            state: SourceCoverageState::Failed,
            limit_reached: false,
        });
        let report = local_evidence_report(&plan, &context, 20_000).unwrap();
        assert_eq!(report.evidence_strength, super::EvidenceStrength::Limited);
        assert!(report.summary.contains("failed"), "{}", report.summary);
        assert!(report.summary.contains("metrics"), "{}", report.summary);
        assert!(
            report
                .limitations
                .iter()
                .any(|limit| limit.contains("failed") && limit.contains("metrics"))
        );
    }

    #[test]
    fn report_discloses_bounded_confirmed_fact_metric_and_event_counts() {
        let (plan, _) = fixture();
        let mut records = Vec::new();
        for index in 1..=199 {
            records.push(EvidenceRecord {
                reference: EvidenceReference::ProcessEvent {
                    session_id: 7,
                    event_id: index,
                },
                source: SourceKind::ProcessEvents,
                timestamp_unix_ms: Some(5_000),
                summary: "Process started".to_owned(),
                process_instance_id: None,
                metric: None,
                sensitive: SensitiveDetails::default(),
            });
        }
        for index in 1..=101 {
            records.push(EvidenceRecord {
                reference: EvidenceReference::MetricSample {
                    monitor_run_id: 9,
                    metric_id: index,
                },
                source: SourceKind::Metrics,
                timestamp_unix_ms: Some(5_000),
                summary: "CPU sample".to_owned(),
                process_instance_id: None,
                metric: Some(MetricObservation {
                    metric_type: "cpu_utilization_percent".to_owned(),
                    value: Some(50.0),
                    unit: "%".to_owned(),
                    source: "test".to_owned(),
                    collection_status: "available".to_owned(),
                    process_instance_id: None,
                }),
                sensitive: SensitiveDetails::default(),
            });
        }
        let context = EvidenceContext {
            records,
            coverage: vec![
                SourceCoverage {
                    source: SourceKind::ProcessEvents,
                    observed_records: 199,
                    state: SourceCoverageState::Available,
                    limit_reached: false,
                },
                SourceCoverage {
                    source: SourceKind::Metrics,
                    observed_records: 101,
                    state: SourceCoverageState::Available,
                    limit_reached: false,
                },
            ],
        };
        let report = local_evidence_report(&plan, &context, 20_000).unwrap();
        assert_eq!(report.confirmed_facts.len(), 50);
        assert_eq!(report.key_metrics.len(), 100);
        assert_eq!(report.related_events.len(), 100);
        assert!(
            report
                .limitations
                .iter()
                .any(|limit| limit.contains("Showing 50 of 300 confirmed observations")),
            "{:?}",
            report.limitations
        );
        assert!(
            report
                .limitations
                .iter()
                .any(|limit| limit.contains("Showing 100 of 101 key metrics"))
        );
        assert!(
            report
                .limitations
                .iter()
                .any(|limit| limit.contains("Showing 100 of 199 related events"))
        );
    }
}
