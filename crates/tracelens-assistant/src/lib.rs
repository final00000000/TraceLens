//! Local-first, evidence-bounded diagnostic assistance.
//!
//! This crate never opens a database or performs a system operation. Hosts
//! provide a bounded evidence bundle through the typed query layer, then may
//! pass a redacted payload to an explicitly configured model provider.

mod evidence;
mod knowledge;
mod provider;
mod query;
mod report;

pub use evidence::{
    EvidenceContext, EvidenceRecord, EvidenceReference, MetricObservation,
    ProcessInstanceReference, SensitiveDetails, SourceCoverage, SourceCoverageState,
    build_model_payload,
};
pub use knowledge::{
    KnowledgeIntent, KnowledgeQuestion, KnowledgeRecordKind, classify_knowledge_question,
};
pub use provider::{
    AiProvider, CancellationToken, CompletionRequest, ModelProvider, ProviderConfig, ProviderError,
    ProviderKind, validate_endpoint,
};
pub use query::{
    MAX_EVIDENCE_RECORDS, MAX_QUERY_TEXT_BYTES, MAX_QUERY_WINDOW_MS, QueryFilters, QueryGoal,
    QueryPlan, QueryPlanError, QueryScope, ReturnField, SourceKind, classify_question, plan_query,
};
pub use report::{
    AssistantClaim, AssistantClaimClass, AssistantReport, ConfirmedFact, EvidenceStrength,
    ModelDraft, assemble_report, local_evidence_report, validate_model_draft,
};
