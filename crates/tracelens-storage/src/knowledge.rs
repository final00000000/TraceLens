//! Local diagnostic history, case notes, and report export metadata.

use std::collections::BTreeSet;
use std::time::SystemTime;

use rusqlite::types::{Type, Value};
use rusqlite::{Connection, OptionalExtension, Row, TransactionBehavior, params, params_from_iter};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tracelens_analysis::root_cause::{
    DiagnosticCaseType, DiagnosticEvidenceReference, DiagnosticProcessReference, DiagnosticReport,
    ROOT_CAUSE_ALGORITHM_VERSION, ROOT_CAUSE_SCHEMA_VERSION, analyze_rule_report,
};
use tracelens_analysis::{ConfidenceLevel, Severity};

use super::{
    DiagnosticTaskState, EventStore, MAX_REPORT_JSON_BYTES, system_time_to_unix_ns,
    unix_ns_to_system_time,
};
use crate::StorageError;

pub const MAX_KNOWLEDGE_PAGE_SIZE: usize = 100;
const MAX_TITLE_BYTES: usize = 256;
const MAX_TEXT_BYTES: usize = 8192;
const MAX_TAGS: usize = 32;
const MAX_TAG_BYTES: usize = 64;
const MAX_CASE_EVIDENCE: usize = 256;
const MAX_CANDIDATES: usize = 32;
const MAX_AI_INFERENCES: usize = 32;
const MAX_CANDIDATE_EVIDENCE: usize = 32;

const HISTORY_COLUMNS: &str = "h.history_id, h.task_id, h.title, h.notes, h.tags_json, h.archived,
    h.created_at_unix_ns, h.updated_at_unix_ns, h.start_unix_ns, h.end_unix_ns,
    h.scenario_id, h.case_type_json, h.severity_json, h.algorithm_version";
const CASE_COLUMNS: &str = "c.case_id, c.history_id, c.task_id, c.title, c.problem_description,
    c.environment, c.symptoms, c.diagnostic_process, c.solution, c.tags_json,
    c.created_at_unix_ns, c.evidence_json, c.candidates_json, c.evidence_truncated,
    c.confirmation_json, c.confidence_json, c.archived";
const EXPORT_COLUMNS: &str = "e.export_id, e.history_id, e.template, e.format,
    e.redacted, e.created_at_unix_ns";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KnowledgeCursor {
    pub created_at: SystemTime,
    pub id: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewDiagnosticHistory {
    pub task_id: i64,
    pub title: String,
    pub notes: String,
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateDiagnosticHistory {
    pub history_id: i64,
    pub title: String,
    pub notes: String,
    pub tags: Vec<String>,
    pub archived: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredDiagnosticHistory {
    pub history_id: i64,
    pub task_id: i64,
    pub title: String,
    pub notes: String,
    pub tags: Vec<String>,
    pub archived: bool,
    pub created_at: SystemTime,
    pub updated_at: SystemTime,
    pub start: SystemTime,
    pub end: SystemTime,
    pub scenario_id: String,
    pub case_type: DiagnosticCaseType,
    pub severity: Severity,
    pub algorithm_version: String,
}

impl StoredDiagnosticHistory {
    pub fn cursor(&self) -> KnowledgeCursor {
        KnowledgeCursor {
            created_at: self.created_at,
            id: self.history_id,
        }
    }
}

#[derive(Debug, Clone)]
pub struct DiagnosticHistoryQuery {
    /// Inclusive overlap with the captured diagnostic interval.
    pub start: Option<SystemTime>,
    pub end: Option<SystemTime>,
    pub process: Option<DiagnosticProcessReference>,
    pub case_type: Option<DiagnosticCaseType>,
    pub severity: Option<Severity>,
    pub scenario_id: Option<String>,
    pub tag: Option<String>,
    pub keyword: Option<String>,
    pub include_archived: bool,
    pub before: Option<KnowledgeCursor>,
    pub limit: usize,
}

impl Default for DiagnosticHistoryQuery {
    fn default() -> Self {
        Self {
            start: None,
            end: None,
            process: None,
            case_type: None,
            severity: None,
            scenario_id: None,
            tag: None,
            keyword: None,
            include_archived: false,
            before: None,
            limit: 50,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserConfirmedCause {
    pub description: String,
    /// On save, this is set by the local host at the time of confirmation.
    pub confirmed_at: SystemTime,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KnowledgeCandidateOrigin {
    RuleFinding,
    AiInference,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnowledgeCandidate {
    pub description: String,
    pub origin: KnowledgeCandidateOrigin,
    pub evidence: Vec<DiagnosticEvidenceReference>,
}

/// JSON envelope for indexed candidates. Databases written before candidate
/// truncation was tracked separately stored a bare candidate array; decoding
/// accepts both forms while new writes always retain both flags.
#[derive(Serialize)]
struct PersistedCandidates<'a> {
    candidates: &'a [KnowledgeCandidate],
    candidates_truncated: bool,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum StoredCandidatesJson {
    Legacy(Vec<KnowledgeCandidate>),
    Tagged {
        candidates: Vec<KnowledgeCandidate>,
        #[serde(default)]
        candidates_truncated: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewKnowledgeCase {
    pub history_id: i64,
    pub title: String,
    pub problem_description: String,
    pub environment: String,
    pub symptoms: String,
    pub diagnostic_process: String,
    pub solution: String,
    pub tags: Vec<String>,
    /// Only an explicit user confirmation may authorize populating this field.
    pub confirmation: Option<UserConfirmedCause>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredKnowledgeCase {
    pub case_id: i64,
    /// Clears only if an unreferenced history entry is removed. History entries
    /// referenced by a case are archived instead so this link and its full P15
    /// snapshot remain available. The underlying task persists either way.
    pub history_id: Option<i64>,
    pub task_id: i64,
    pub title: String,
    pub problem_description: String,
    pub environment: String,
    pub symptoms: String,
    pub diagnostic_process: String,
    pub solution: String,
    pub tags: Vec<String>,
    pub created_at: SystemTime,
    pub evidence: Vec<DiagnosticEvidenceReference>,
    pub observed_candidates: Vec<KnowledgeCandidate>,
    /// True when the indexed case keeps only a bounded sample of citations.
    /// Candidate-count truncation is reported separately by
    /// [`StoredKnowledgeCase::candidates_truncated`].
    pub evidence_truncated: bool,
    /// True when the indexed case keeps only a bounded sample of rule
    /// candidates or AI inferences, independently of evidence truncation.
    pub candidates_truncated: bool,
    pub confirmation: Option<UserConfirmedCause>,
    pub confidence: ConfidenceLevel,
    pub archived: bool,
}

impl StoredKnowledgeCase {
    pub fn cursor(&self) -> KnowledgeCursor {
        KnowledgeCursor {
            created_at: self.created_at,
            id: self.case_id,
        }
    }
}

#[derive(Debug, Clone)]
pub struct KnowledgeCaseQuery {
    pub keyword: Option<String>,
    pub tag: Option<String>,
    pub start: Option<SystemTime>,
    pub end: Option<SystemTime>,
    pub before: Option<KnowledgeCursor>,
    pub include_archived: bool,
    pub limit: usize,
}

impl Default for KnowledgeCaseQuery {
    fn default() -> Self {
        Self {
            keyword: None,
            tag: None,
            start: None,
            end: None,
            before: None,
            include_archived: false,
            limit: 50,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewKnowledgeExport {
    pub history_id: Option<i64>,
    pub template: String,
    pub format: String,
    pub redacted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredKnowledgeExport {
    pub export_id: i64,
    pub history_id: Option<i64>,
    pub template: String,
    pub format: String,
    pub redacted: bool,
    pub created_at: SystemTime,
}

impl StoredKnowledgeExport {
    pub fn cursor(&self) -> KnowledgeCursor {
        KnowledgeCursor {
            created_at: self.created_at,
            id: self.export_id,
        }
    }
}

impl EventStore {
    /// Save a P15 snapshot reconstructed from a completed P11 task.
    pub fn create_diagnostic_history(
        &mut self,
        input: &NewDiagnosticHistory,
    ) -> Result<StoredDiagnosticHistory, StorageError> {
        self.persist_diagnostic_history(input, None)
    }

    /// Save the observation-enriched P15 snapshot already built by the host.
    /// This method accepts trusted local analyzer output, never model output.
    pub fn create_diagnostic_history_from_report(
        &mut self,
        input: &NewDiagnosticHistory,
        report: DiagnosticReport,
    ) -> Result<StoredDiagnosticHistory, StorageError> {
        self.persist_diagnostic_history(input, Some(report))
    }

    fn persist_diagnostic_history(
        &mut self,
        input: &NewDiagnosticHistory,
        report: Option<DiagnosticReport>,
    ) -> Result<StoredDiagnosticHistory, StorageError> {
        validate_text("history title", &input.title, MAX_TITLE_BYTES, true)?;
        validate_text("history notes", &input.notes, MAX_TEXT_BYTES, false)?;
        let tags = normalize_tags(&input.tags)?;
        let task = self.get_diagnostic_task(input.task_id)?;
        let original = task
            .report
            .as_ref()
            .filter(|_| task.state == DiagnosticTaskState::Completed)
            .ok_or_else(|| invalid("diagnostic history requires a completed task with a report"))?;
        let report = match report {
            Some(report) => report,
            None => analyze_rule_report(original, task.session_id, task.monitor_run_id)
                .map_err(|error| StorageError::Analysis(error.to_string()))?,
        };
        if report.schema_version != ROOT_CAUSE_SCHEMA_VERSION
            || report.algorithm_version != ROOT_CAUSE_ALGORITHM_VERSION
            || report.task_id != task.task_id
            || report.scenario_id != task.scenario_id
            || report.interval != original.interval
            || report.cases.len() != 1
        {
            return Err(invalid(
                "diagnostic snapshot does not match its source task",
            ));
        }
        let case = &report.cases[0];
        let now = system_time_to_unix_ns(SystemTime::now())?;
        let report_json = encode(&report)?;
        if report_json.len() > MAX_REPORT_JSON_BYTES {
            return Err(invalid(
                "diagnostic snapshot exceeds the storage size limit",
            ));
        }
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| StorageError::sqlite("begin diagnostic history creation", error))?;
        transaction
            .execute(
                "INSERT INTO diagnostic_history (
                task_id, title, notes, tags_json, created_at_unix_ns, updated_at_unix_ns,
                start_unix_ns, end_unix_ns, scenario_id, case_type_json, severity_json,
                algorithm_version, report_json
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                params![
                    input.task_id,
                    input.title.trim(),
                    input.notes,
                    encode(&tags)?,
                    now,
                    system_time_to_unix_ns(report.interval.start)?,
                    system_time_to_unix_ns(report.interval.end)?,
                    report.scenario_id,
                    encode(&case.case_type)?,
                    encode(&case.severity)?,
                    report.algorithm_version,
                    report_json,
                ],
            )
            .map_err(|error| StorageError::sqlite("create diagnostic history", error))?;
        let id = transaction.last_insert_rowid();
        replace_tags(&transaction, TagTable::History, id, &tags)?;
        {
            let mut insert = transaction
                .prepare_cached(
                    "INSERT OR IGNORE INTO diagnostic_history_processes (
                     history_id, session_id, process_instance_id, pid
                 ) VALUES (?1, ?2, ?3, ?4)",
                )
                .map_err(|error| StorageError::sqlite("prepare diagnostic process index", error))?;
            for process in &case.affected_processes {
                validate_process(process)?;
                insert
                    .execute(params![
                        id,
                        process.session_id,
                        process.process_instance_id,
                        process.pid
                    ])
                    .map_err(|error| {
                        StorageError::sqlite("index diagnostic history process", error)
                    })?;
            }
        }
        transaction
            .commit()
            .map_err(|error| StorageError::sqlite("commit diagnostic history", error))?;
        self.get_diagnostic_history(id)
    }

    pub fn update_diagnostic_history(
        &mut self,
        update: &UpdateDiagnosticHistory,
    ) -> Result<StoredDiagnosticHistory, StorageError> {
        validate_text("history title", &update.title, MAX_TITLE_BYTES, true)?;
        validate_text("history notes", &update.notes, MAX_TEXT_BYTES, false)?;
        let tags = normalize_tags(&update.tags)?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| StorageError::sqlite("begin diagnostic history update", error))?;
        let changed = transaction
            .execute(
                "UPDATE diagnostic_history SET title = ?1, notes = ?2, tags_json = ?3,
                 archived = ?4, updated_at_unix_ns = MAX(updated_at_unix_ns, ?5)
             WHERE history_id = ?6",
                params![
                    update.title.trim(),
                    update.notes,
                    encode(&tags)?,
                    update.archived,
                    system_time_to_unix_ns(SystemTime::now())?,
                    update.history_id
                ],
            )
            .map_err(|error| StorageError::sqlite("update diagnostic history", error))?;
        if changed == 0 {
            return Err(invalid("diagnostic history entry does not exist"));
        }
        replace_tags(&transaction, TagTable::History, update.history_id, &tags)?;
        transaction
            .commit()
            .map_err(|error| StorageError::sqlite("commit history update", error))?;
        self.get_diagnostic_history(update.history_id)
    }

    pub fn get_diagnostic_history(&self, id: i64) -> Result<StoredDiagnosticHistory, StorageError> {
        self.connection
            .query_row(
                &format!(
                    "SELECT {HISTORY_COLUMNS} FROM diagnostic_history h WHERE h.history_id = ?1"
                ),
                [id],
                history_from_row,
            )
            .optional()
            .map_err(|error| StorageError::sqlite("read diagnostic history", error))?
            .ok_or_else(|| invalid("diagnostic history entry does not exist"))
    }

    pub fn get_diagnostic_history_report(&self, id: i64) -> Result<DiagnosticReport, StorageError> {
        self.connection
            .query_row(
                "SELECT report_json FROM diagnostic_history WHERE history_id = ?1",
                [id],
                |row| json_from_row(row, 0),
            )
            .optional()
            .map_err(|error| StorageError::sqlite("read saved diagnostic snapshot", error))?
            .ok_or_else(|| invalid("diagnostic history entry does not exist"))
    }

    pub fn search_diagnostic_history(
        &self,
        query: &DiagnosticHistoryQuery,
    ) -> Result<Vec<StoredDiagnosticHistory>, StorageError> {
        let mut page = Page::new(format!(
            "SELECT {HISTORY_COLUMNS} FROM diagnostic_history h WHERE 1"
        ));
        validate_range(query.start, query.end)?;
        if !query.include_archived {
            page.sql.push_str(" AND h.archived = 0");
        }
        if let Some(start) = query.start {
            page.condition("h.end_unix_ns >= ?", system_time_to_unix_ns(start)?);
        }
        if let Some(end) = query.end {
            page.condition("h.start_unix_ns <= ?", system_time_to_unix_ns(end)?);
        }
        if let Some(process) = &query.process {
            validate_process(process)?;
            page.sql.push_str(
                " AND h.history_id IN (
                SELECT p.history_id FROM diagnostic_history_processes p
                WHERE p.session_id = ? AND p.process_instance_id = ? AND p.pid = ?)",
            );
            page.values.extend([
                process.session_id.into(),
                process.process_instance_id.clone().into(),
                i64::from(process.pid).into(),
            ]);
        }
        if let Some(case_type) = &query.case_type {
            page.condition("h.case_type_json = ?", encode(case_type)?);
        }
        if let Some(severity) = query.severity {
            page.condition("h.severity_json = ?", encode(&severity)?);
        }
        if let Some(scenario) = &query.scenario_id {
            validate_text("scenario ID", scenario, 128, true)?;
            page.condition("h.scenario_id = ?", scenario.clone());
        }
        if let Some(tag) = &query.tag {
            page.condition(
                "h.history_id IN (
                SELECT t.history_id FROM diagnostic_history_tags t WHERE t.tag = ?)",
                normalize_tag(tag)?,
            );
        }
        if let Some(keyword) = &query.keyword {
            page.condition(
                "instr(lower(h.title || char(10) || h.notes), lower(?)) > 0",
                keyword_value(keyword)?,
            );
        }
        page.finish(
            "h.created_at_unix_ns",
            "h.history_id",
            query.before,
            query.limit,
        )?;
        page.run(
            &self.connection,
            "search diagnostic history",
            history_from_row,
        )
    }

    /// Delete history metadata. When a knowledge case or export still
    /// references the entry, the row is archived instead so the linked
    /// references and the full P15 snapshot remain consistent. The source
    /// diagnostic task and raw evidence are never deleted here.
    pub fn delete_diagnostic_history(&mut self, id: i64) -> Result<(), StorageError> {
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| StorageError::sqlite("begin diagnostic history deletion", error))?;
        let exists: bool = transaction
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM diagnostic_history WHERE history_id = ?1)",
                [id],
                |row| row.get(0),
            )
            .map_err(|error| {
                StorageError::sqlite("read diagnostic history before deletion", error)
            })?;
        if !exists {
            return Err(invalid("diagnostic history entry does not exist"));
        }
        let linked: bool = transaction
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM knowledge_cases WHERE history_id = ?1)
                     OR EXISTS(SELECT 1 FROM knowledge_exports WHERE history_id = ?1)",
                [id],
                |row| row.get(0),
            )
            .map_err(|error| StorageError::sqlite("check diagnostic history references", error))?;
        if linked {
            transaction
                .execute(
                    "UPDATE diagnostic_history SET archived = 1,
                     updated_at_unix_ns = MAX(updated_at_unix_ns, ?1)
                     WHERE history_id = ?2",
                    params![system_time_to_unix_ns(SystemTime::now())?, id],
                )
                .map_err(|error| {
                    StorageError::sqlite("archive linked diagnostic history", error)
                })?;
        } else {
            transaction
                .execute("DELETE FROM diagnostic_history WHERE history_id = ?1", [id])
                .map_err(|error| StorageError::sqlite("delete diagnostic history", error))?;
        }
        transaction
            .commit()
            .map_err(|error| StorageError::sqlite("commit diagnostic history deletion", error))?;
        Ok(())
    }

    pub fn save_knowledge_case(
        &mut self,
        input: &NewKnowledgeCase,
    ) -> Result<StoredKnowledgeCase, StorageError> {
        self.save_knowledge_case_with_inferences(input, &[])
    }

    /// Save a knowledge case while preserving host-accepted AI inferences as
    /// [`KnowledgeCandidateOrigin::AiInference`] candidates. AI inferences stay
    /// separate from P15 rule-derived candidates and from the optional
    /// user-confirmed cause, which this method never populates from model data.
    pub fn save_knowledge_case_with_inferences(
        &mut self,
        input: &NewKnowledgeCase,
        ai_inferences: &[KnowledgeCandidate],
    ) -> Result<StoredKnowledgeCase, StorageError> {
        validate_text("case title", &input.title, MAX_TITLE_BYTES, true)?;
        validate_text(
            "case problem description",
            &input.problem_description,
            MAX_TEXT_BYTES,
            true,
        )?;
        for (name, text) in [
            ("case environment", &input.environment),
            ("case symptoms", &input.symptoms),
            ("case diagnostic process", &input.diagnostic_process),
            ("case solution", &input.solution),
        ] {
            validate_text(name, text, MAX_TEXT_BYTES, false)?;
        }
        let tags = normalize_tags(&input.tags)?;
        let report = self.get_diagnostic_history_report(input.history_id)?;
        let case = report.cases.first().ok_or_else(|| {
            StorageError::CorruptData("saved snapshot contains no diagnostic case".into())
        })?;
        let now = SystemTime::now();
        let confirmation = input
            .confirmation
            .as_ref()
            .map(|cause| {
                validate_text(
                    "user confirmed cause",
                    &cause.description,
                    MAX_TEXT_BYTES,
                    true,
                )?;
                encode(&UserConfirmedCause {
                    description: cause.description.trim().into(),
                    confirmed_at: now,
                })
            })
            .transpose()?;
        let (ai_candidates, ai_candidates_truncated, ai_evidence_truncated) =
            validate_ai_inferences(ai_inferences)?;
        let mut all_evidence = BTreeSet::new();
        let mut evidence_truncated = false;
        for entry in &case.evidence {
            if all_evidence.len() >= MAX_CASE_EVIDENCE && !all_evidence.contains(&entry.reference) {
                evidence_truncated = true;
                break;
            }
            all_evidence.insert(entry.reference.clone());
        }
        let mut candidates_truncated =
            case.candidate_causes.len() > MAX_CANDIDATES || ai_candidates_truncated;
        let mut observed_candidates = case
            .candidate_causes
            .iter()
            .take(MAX_CANDIDATES)
            .map(|cause| {
                if cause.evidence_references.len() > MAX_CANDIDATE_EVIDENCE {
                    evidence_truncated = true;
                }
                KnowledgeCandidate {
                    description: cause.description.clone(),
                    origin: KnowledgeCandidateOrigin::RuleFinding,
                    evidence: cause
                        .evidence_references
                        .iter()
                        .take(MAX_CANDIDATE_EVIDENCE)
                        .cloned()
                        .collect(),
                }
            })
            .collect::<Vec<_>>();
        evidence_truncated |= ai_evidence_truncated;
        observed_candidates.extend(ai_candidates);
        if observed_candidates.len() > MAX_CANDIDATES + MAX_AI_INFERENCES {
            observed_candidates.truncate(MAX_CANDIDATES + MAX_AI_INFERENCES);
            candidates_truncated = true;
        }
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| StorageError::sqlite("begin knowledge case creation", error))?;
        transaction.execute(
            "INSERT INTO knowledge_cases (
                history_id, task_id, title, problem_description, environment, symptoms, diagnostic_process,
                solution, tags_json, created_at_unix_ns, evidence_json, candidates_json,
                evidence_truncated, confirmation_json, confidence_json
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
            params![input.history_id, report.task_id, input.title.trim(), input.problem_description,
                input.environment, input.symptoms, input.diagnostic_process, input.solution,
                encode(&tags)?, system_time_to_unix_ns(now)?, encode(&all_evidence)?,
                encode_candidates(&observed_candidates, candidates_truncated)?,
                evidence_truncated, confirmation, encode(&case.confidence)?],
        ).map_err(|error| StorageError::sqlite("create knowledge case", error))?;
        let id = transaction.last_insert_rowid();
        replace_tags(&transaction, TagTable::Case, id, &tags)?;
        transaction
            .commit()
            .map_err(|error| StorageError::sqlite("commit knowledge case", error))?;
        self.get_knowledge_case(id)
    }

    /// Append host-accepted AI inferences to an existing case without changing
    /// rule-derived candidates, evidence flags, or the user-confirmed cause.
    pub fn add_knowledge_case_ai_inferences(
        &mut self,
        case_id: i64,
        ai_inferences: &[KnowledgeCandidate],
    ) -> Result<StoredKnowledgeCase, StorageError> {
        let case = self.get_knowledge_case(case_id)?;
        let (mut new_inferences, new_candidates_truncated, new_evidence_truncated) =
            validate_ai_inferences(ai_inferences)?;
        let existing_ai = case
            .observed_candidates
            .iter()
            .filter(|candidate| candidate.origin == KnowledgeCandidateOrigin::AiInference)
            .count();
        let remaining_ai = MAX_AI_INFERENCES.saturating_sub(existing_ai);
        let mut candidates_truncated = case.candidates_truncated || new_candidates_truncated;
        if new_inferences.len() > remaining_ai {
            candidates_truncated = true;
        }
        new_inferences.truncate(remaining_ai);
        let mut observed_candidates = case.observed_candidates;
        observed_candidates.extend(new_inferences);
        if observed_candidates.len() > MAX_CANDIDATES + MAX_AI_INFERENCES {
            observed_candidates.truncate(MAX_CANDIDATES + MAX_AI_INFERENCES);
            candidates_truncated = true;
        }
        let evidence_truncated = case.evidence_truncated || new_evidence_truncated;
        self.connection
            .execute(
                "UPDATE knowledge_cases SET candidates_json = ?1, evidence_truncated = ?2
                 WHERE case_id = ?3",
                params![
                    encode_candidates(&observed_candidates, candidates_truncated)?,
                    evidence_truncated,
                    case_id
                ],
            )
            .map_err(|error| StorageError::sqlite("update knowledge case inferences", error))?;
        self.get_knowledge_case(case_id)
    }

    pub fn get_knowledge_case(&self, id: i64) -> Result<StoredKnowledgeCase, StorageError> {
        self.connection
            .query_row(
                &format!("SELECT {CASE_COLUMNS} FROM knowledge_cases c WHERE c.case_id = ?1"),
                [id],
                case_from_row,
            )
            .optional()
            .map_err(|error| StorageError::sqlite("read knowledge case", error))?
            .ok_or_else(|| invalid("knowledge case does not exist"))
    }

    pub fn archive_knowledge_case(
        &mut self,
        id: i64,
        archived: bool,
    ) -> Result<StoredKnowledgeCase, StorageError> {
        let changed = self
            .connection
            .execute(
                "UPDATE knowledge_cases SET archived = ?1 WHERE case_id = ?2",
                params![archived, id],
            )
            .map_err(|error| StorageError::sqlite("archive knowledge case", error))?;
        if changed == 0 {
            return Err(invalid("knowledge case does not exist"));
        }
        self.get_knowledge_case(id)
    }

    pub fn search_knowledge_cases(
        &self,
        query: &KnowledgeCaseQuery,
    ) -> Result<Vec<StoredKnowledgeCase>, StorageError> {
        let mut page = Page::new(format!(
            "SELECT {CASE_COLUMNS} FROM knowledge_cases c WHERE 1"
        ));
        validate_range(query.start, query.end)?;
        if !query.include_archived {
            page.sql.push_str(" AND c.archived = 0");
        }
        if let Some(start) = query.start {
            page.condition("c.created_at_unix_ns >= ?", system_time_to_unix_ns(start)?);
        }
        if let Some(end) = query.end {
            page.condition("c.created_at_unix_ns <= ?", system_time_to_unix_ns(end)?);
        }
        if let Some(tag) = &query.tag {
            page.condition(
                "c.case_id IN (SELECT t.case_id FROM knowledge_case_tags t WHERE t.tag = ?)",
                normalize_tag(tag)?,
            );
        }
        if let Some(keyword) = &query.keyword {
            page.condition(
                "instr(lower(c.title || char(10) || c.problem_description || char(10) ||
                c.symptoms || char(10) || c.solution), lower(?)) > 0",
                keyword_value(keyword)?,
            );
        }
        page.finish(
            "c.created_at_unix_ns",
            "c.case_id",
            query.before,
            query.limit,
        )?;
        page.run(&self.connection, "search knowledge cases", case_from_row)
    }

    /// Store successful export metadata only. File names, paths, and contents
    /// remain outside the knowledge database.
    pub fn record_knowledge_export(
        &mut self,
        input: &NewKnowledgeExport,
    ) -> Result<StoredKnowledgeExport, StorageError> {
        validate_text("report template", &input.template, 128, true)?;
        if !matches!(input.format.as_str(), "json" | "markdown" | "html" | "pdf") {
            return Err(invalid("unknown knowledge export format"));
        }
        let now = system_time_to_unix_ns(SystemTime::now())?;
        self.connection.execute(
            "INSERT INTO knowledge_exports (history_id, template, format, redacted, created_at_unix_ns)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![input.history_id, input.template.trim(), input.format, input.redacted, now],
        ).map_err(|error| StorageError::sqlite("record knowledge export", error))?;
        self.connection
            .query_row(
                &format!("SELECT {EXPORT_COLUMNS} FROM knowledge_exports e WHERE e.export_id = ?1"),
                [self.connection.last_insert_rowid()],
                export_from_row,
            )
            .map_err(|error| StorageError::sqlite("read recorded export", error))
    }

    pub fn list_knowledge_exports(
        &self,
        before: Option<KnowledgeCursor>,
        limit: usize,
    ) -> Result<Vec<StoredKnowledgeExport>, StorageError> {
        let mut page = Page::new(format!(
            "SELECT {EXPORT_COLUMNS} FROM knowledge_exports e WHERE 1"
        ));
        page.finish("e.created_at_unix_ns", "e.export_id", before, limit)?;
        page.run(&self.connection, "list knowledge exports", export_from_row)
    }
}

fn history_from_row(row: &Row<'_>) -> rusqlite::Result<StoredDiagnosticHistory> {
    Ok(StoredDiagnosticHistory {
        history_id: row.get(0)?,
        task_id: row.get(1)?,
        title: row.get(2)?,
        notes: row.get(3)?,
        tags: json_from_row(row, 4)?,
        archived: row.get(5)?,
        created_at: time_from_row(row, 6)?,
        updated_at: time_from_row(row, 7)?,
        start: time_from_row(row, 8)?,
        end: time_from_row(row, 9)?,
        scenario_id: row.get(10)?,
        case_type: json_from_row(row, 11)?,
        severity: json_from_row(row, 12)?,
        algorithm_version: row.get(13)?,
    })
}

fn case_from_row(row: &Row<'_>) -> rusqlite::Result<StoredKnowledgeCase> {
    let confirmation: Option<String> = row.get(14)?;
    let (observed_candidates, candidates_truncated) = candidates_from_row(row, 12)?;
    Ok(StoredKnowledgeCase {
        case_id: row.get(0)?,
        history_id: row.get(1)?,
        task_id: row.get(2)?,
        title: row.get(3)?,
        problem_description: row.get(4)?,
        environment: row.get(5)?,
        symptoms: row.get(6)?,
        diagnostic_process: row.get(7)?,
        solution: row.get(8)?,
        tags: json_from_row(row, 9)?,
        created_at: time_from_row(row, 10)?,
        evidence: json_from_row(row, 11)?,
        observed_candidates,
        evidence_truncated: row.get(13)?,
        candidates_truncated,
        confirmation: confirmation
            .as_deref()
            .map(|value| decode(value, 14))
            .transpose()?,
        confidence: json_from_row(row, 15)?,
        archived: row.get(16)?,
    })
}

fn candidates_from_row(
    row: &Row<'_>,
    index: usize,
) -> rusqlite::Result<(Vec<KnowledgeCandidate>, bool)> {
    let raw = row.get_ref(index)?.as_str()?;
    let candidates: StoredCandidatesJson = decode(raw, index)?;
    Ok(match candidates {
        StoredCandidatesJson::Legacy(candidates) => (candidates, false),
        StoredCandidatesJson::Tagged {
            candidates,
            candidates_truncated,
        } => (candidates, candidates_truncated),
    })
}

fn export_from_row(row: &Row<'_>) -> rusqlite::Result<StoredKnowledgeExport> {
    Ok(StoredKnowledgeExport {
        export_id: row.get(0)?,
        history_id: row.get(1)?,
        template: row.get(2)?,
        format: row.get(3)?,
        redacted: row.get(4)?,
        created_at: time_from_row(row, 5)?,
    })
}

fn time_from_row(row: &Row<'_>, index: usize) -> rusqlite::Result<SystemTime> {
    unix_ns_to_system_time(row.get(index)?).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(index, Type::Integer, Box::new(error))
    })
}

fn json_from_row<T: DeserializeOwned>(row: &Row<'_>, index: usize) -> rusqlite::Result<T> {
    decode(row.get_ref(index)?.as_str()?, index)
}

fn decode<T: DeserializeOwned>(json: &str, index: usize) -> rusqlite::Result<T> {
    serde_json::from_str(json).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(index, Type::Text, Box::new(error))
    })
}

fn encode(value: &impl Serialize) -> Result<String, StorageError> {
    serde_json::to_string(value)
        .map_err(|error| invalid(format!("encode knowledge record: {error}")))
}

fn invalid(message: impl Into<String>) -> StorageError {
    StorageError::InvalidInput(message.into())
}

fn validate_text(field: &str, value: &str, max: usize, required: bool) -> Result<(), StorageError> {
    if value.len() > max || value.contains('\0') || (required && value.trim().is_empty()) {
        return Err(invalid(format!(
            "{field} must fit within {max} bytes and contain valid text"
        )));
    }
    Ok(())
}

fn validate_range(start: Option<SystemTime>, end: Option<SystemTime>) -> Result<(), StorageError> {
    if start.zip(end).is_some_and(|(start, end)| start > end) {
        return Err(invalid("knowledge query start is after its end"));
    }
    Ok(())
}

fn validate_process(process: &DiagnosticProcessReference) -> Result<(), StorageError> {
    if process.session_id <= 0 {
        return Err(invalid("process filter requires a positive session ID"));
    }
    validate_text(
        "process instance ID",
        &process.process_instance_id,
        512,
        true,
    )
}

fn keyword_value(keyword: &str) -> Result<String, StorageError> {
    validate_text("knowledge query keyword", keyword, MAX_TITLE_BYTES, true)?;
    Ok(keyword.trim().to_owned())
}

fn normalize_tag(tag: &str) -> Result<String, StorageError> {
    validate_text("knowledge tag", tag, MAX_TAG_BYTES, true)?;
    Ok(tag.trim().to_ascii_lowercase())
}

fn encode_candidates(
    candidates: &[KnowledgeCandidate],
    candidates_truncated: bool,
) -> Result<String, StorageError> {
    if candidates_truncated {
        encode(&PersistedCandidates {
            candidates,
            candidates_truncated,
        })
    } else {
        // Keep the original bare-array representation when nothing was
        // truncated so existing SQLite consumers see the same shape.
        encode(&candidates)
    }
}

fn validate_ai_inferences(
    ai_inferences: &[KnowledgeCandidate],
) -> Result<(Vec<KnowledgeCandidate>, bool, bool), StorageError> {
    let candidates_truncated = ai_inferences.len() > MAX_AI_INFERENCES;
    let mut evidence_truncated = false;
    let mut candidates = Vec::with_capacity(ai_inferences.len().min(MAX_AI_INFERENCES));
    for inference in ai_inferences.iter().take(MAX_AI_INFERENCES) {
        if inference.origin != KnowledgeCandidateOrigin::AiInference {
            return Err(invalid(
                "AI inference candidates must retain AiInference provenance",
            ));
        }
        validate_text(
            "AI inference description",
            &inference.description,
            MAX_TEXT_BYTES,
            true,
        )?;
        if inference.evidence.len() > MAX_CANDIDATE_EVIDENCE {
            evidence_truncated = true;
        }
        candidates.push(KnowledgeCandidate {
            description: inference.description.trim().to_owned(),
            origin: KnowledgeCandidateOrigin::AiInference,
            evidence: inference
                .evidence
                .iter()
                .take(MAX_CANDIDATE_EVIDENCE)
                .cloned()
                .collect(),
        });
    }
    Ok((candidates, candidates_truncated, evidence_truncated))
}

fn normalize_tags(tags: &[String]) -> Result<Vec<String>, StorageError> {
    if tags.len() > MAX_TAGS {
        return Err(invalid(format!(
            "a knowledge record can contain up to {MAX_TAGS} tags"
        )));
    }
    let mut tags = tags
        .iter()
        .map(|tag| normalize_tag(tag))
        .collect::<Result<Vec<_>, _>>()?;
    tags.sort_unstable();
    tags.dedup();
    Ok(tags)
}

enum TagTable {
    History,
    Case,
}

fn replace_tags(
    connection: &Connection,
    table: TagTable,
    id: i64,
    tags: &[String],
) -> Result<(), StorageError> {
    let (delete, insert) = match table {
        TagTable::History => (
            "DELETE FROM diagnostic_history_tags WHERE history_id = ?1",
            "INSERT INTO diagnostic_history_tags (history_id, tag) VALUES (?1, ?2)",
        ),
        TagTable::Case => (
            "DELETE FROM knowledge_case_tags WHERE case_id = ?1",
            "INSERT INTO knowledge_case_tags (case_id, tag) VALUES (?1, ?2)",
        ),
    };
    connection
        .execute(delete, [id])
        .map_err(|error| StorageError::sqlite("clear knowledge tags", error))?;
    let mut statement = connection
        .prepare_cached(insert)
        .map_err(|error| StorageError::sqlite("prepare knowledge tag index", error))?;
    for tag in tags {
        statement
            .execute(params![id, tag])
            .map_err(|error| StorageError::sqlite("index knowledge tag", error))?;
    }
    Ok(())
}

struct Page {
    sql: String,
    values: Vec<Value>,
}

impl Page {
    fn new(sql: String) -> Self {
        Self {
            sql,
            values: Vec::new(),
        }
    }

    fn condition(&mut self, sql: &'static str, value: impl Into<Value>) {
        self.sql.push_str(" AND ");
        self.sql.push_str(sql);
        self.values.push(value.into());
    }

    fn finish(
        &mut self,
        time_column: &'static str,
        id_column: &'static str,
        before: Option<KnowledgeCursor>,
        limit: usize,
    ) -> Result<(), StorageError> {
        if !(1..=MAX_KNOWLEDGE_PAGE_SIZE).contains(&limit) {
            return Err(invalid(format!(
                "knowledge page size must be in 1..={MAX_KNOWLEDGE_PAGE_SIZE}"
            )));
        }
        if let Some(before) = before {
            if before.id <= 0 {
                return Err(invalid("knowledge cursor ID must be positive"));
            }
            self.sql
                .push_str(&format!(" AND ({time_column}, {id_column}) < (?, ?)"));
            self.values.extend([
                system_time_to_unix_ns(before.created_at)?.into(),
                before.id.into(),
            ]);
        }
        self.sql.push_str(&format!(
            " ORDER BY {time_column} DESC, {id_column} DESC LIMIT ?"
        ));
        self.values.push((limit as i64).into());
        Ok(())
    }

    fn run<T>(
        self,
        connection: &Connection,
        context: &'static str,
        decode_row: impl FnMut(&Row<'_>) -> rusqlite::Result<T>,
    ) -> Result<Vec<T>, StorageError> {
        let mut statement = connection
            .prepare_cached(&self.sql)
            .map_err(|error| StorageError::sqlite(context, error))?;
        let rows = statement
            .query_map(params_from_iter(self.values), decode_row)
            .map_err(|error| StorageError::sqlite(context, error))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|error| StorageError::sqlite(context, error))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, UNIX_EPOCH};

    use super::*;
    use crate::store::{
        DiagnosticTaskUpdate, EventStore, MIGRATION_0001, MIGRATION_0002, MIGRATION_0003,
        MIGRATION_0004, MIGRATION_0005, MIGRATION_0006, MIGRATION_0007,
    };
    use rusqlite::{Connection, params};
    use tracelens_analysis::root_cause::{
        CandidateCause, CauseEvidenceLevel, DiagnosticCase, DiagnosticCaseType, DiagnosticEvidence,
        DiagnosticEvidenceReference, DiagnosticEvidenceSource, DiagnosticProcessReference,
        DiagnosticReport, DiagnosticTimeline, EvidenceRole, ROOT_CAUSE_ALGORITHM_VERSION,
        ROOT_CAUSE_SCHEMA_VERSION,
    };
    use tracelens_analysis::rules::DiagnosticRunReport;
    use tracelens_analysis::{ConfidenceLevel, Severity, TimeRange};

    static NEXT_TEMP: AtomicU64 = AtomicU64::new(1);

    struct Fixture {
        path: std::path::PathBuf,
        store: EventStore,
        task_id: i64,
    }

    impl Fixture {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "tracelens-knowledge-{}-{}.sqlite3",
                std::process::id(),
                NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
            ));
            let mut store = EventStore::open(&path).unwrap();
            let task = store
                .create_diagnostic_task("cpu-anomaly", Duration::from_secs(60))
                .unwrap();
            for state in [
                DiagnosticTaskState::CheckingSources,
                DiagnosticTaskState::Collecting,
                DiagnosticTaskState::Analyzing,
            ] {
                store
                    .update_diagnostic_task(&DiagnosticTaskUpdate {
                        task_id: task.task_id,
                        state,
                        session_id: None,
                        monitor_run_id: None,
                        error_message: None,
                        report: None,
                    })
                    .unwrap();
            }
            let report = DiagnosticRunReport {
                schema_version: 1,
                task_id: task.task_id,
                scenario_id: task.scenario_id,
                interval: TimeRange {
                    start: UNIX_EPOCH + Duration::from_secs(1),
                    end: UNIX_EPOCH + Duration::from_secs(4),
                },
                source_coverage: Vec::new(),
                executions: Vec::new(),
                notes: Vec::new(),
            };
            store
                .update_diagnostic_task(&DiagnosticTaskUpdate {
                    task_id: task.task_id,
                    state: DiagnosticTaskState::Completed,
                    session_id: None,
                    monitor_run_id: None,
                    error_message: None,
                    report: Some(report),
                })
                .unwrap();
            Self {
                path,
                store,
                task_id: task.task_id,
            }
        }
    }

    fn interval(start: u64, end: u64) -> TimeRange {
        TimeRange {
            start: UNIX_EPOCH + Duration::from_secs(start),
            end: UNIX_EPOCH + Duration::from_secs(end),
        }
    }

    fn stored_event_ref(event_id: i64) -> DiagnosticEvidenceReference {
        DiagnosticEvidenceReference::StoredEvent {
            session_id: 1,
            event_id,
        }
    }

    fn candidate_cause(index: usize, evidence_count: usize) -> CandidateCause {
        CandidateCause {
            candidate_id: format!("cause-{index}"),
            description: format!("Observed candidate signal {index}"),
            process: None,
            supporting_finding_ids: Vec::new(),
            temporally_overlapping_sources: Vec::new(),
            shared_process_evidence: false,
            evidence_references: (0..evidence_count)
                .map(|offset| stored_event_ref((index * 1_000 + offset + 1) as i64))
                .collect(),
            counter_evidence: Vec::new(),
            evidence_level: CauseEvidenceLevel::Inference,
            support_score: 0,
            ranking_reasons: Vec::new(),
            time_range: interval(1, 4),
        }
    }

    fn ai_inference(description: &str, evidence_count: usize) -> KnowledgeCandidate {
        KnowledgeCandidate {
            description: description.to_owned(),
            origin: KnowledgeCandidateOrigin::AiInference,
            evidence: (0..evidence_count)
                .map(|offset| stored_event_ref(offset as i64 + 1))
                .collect(),
        }
    }

    fn create_completed_task(
        store: &mut EventStore,
        scenario_id: &str,
        report_interval: TimeRange,
    ) -> i64 {
        let task = store
            .create_diagnostic_task(scenario_id, Duration::from_secs(60))
            .unwrap();
        for state in [
            DiagnosticTaskState::CheckingSources,
            DiagnosticTaskState::Collecting,
            DiagnosticTaskState::Analyzing,
        ] {
            store
                .update_diagnostic_task(&DiagnosticTaskUpdate {
                    task_id: task.task_id,
                    state,
                    session_id: None,
                    monitor_run_id: None,
                    error_message: None,
                    report: None,
                })
                .unwrap();
        }
        let report = DiagnosticRunReport {
            schema_version: 1,
            task_id: task.task_id,
            scenario_id: scenario_id.to_owned(),
            interval: report_interval,
            source_coverage: Vec::new(),
            executions: Vec::new(),
            notes: Vec::new(),
        };
        store
            .update_diagnostic_task(&DiagnosticTaskUpdate {
                task_id: task.task_id,
                state: DiagnosticTaskState::Completed,
                session_id: None,
                monitor_run_id: None,
                error_message: None,
                report: Some(report),
            })
            .unwrap();
        task.task_id
    }

    #[allow(clippy::too_many_arguments)]
    fn create_history(
        store: &mut EventStore,
        scenario_id: &str,
        title: &str,
        notes: &str,
        tags: &[&str],
        report_interval: TimeRange,
        case_type: DiagnosticCaseType,
        severity: Severity,
        candidate_causes: Vec<CandidateCause>,
        evidence_count: usize,
        processes: Vec<DiagnosticProcessReference>,
    ) -> StoredDiagnosticHistory {
        let task_id = create_completed_task(store, scenario_id, report_interval.clone());
        let evidence = (0..evidence_count)
            .map(|index| DiagnosticEvidence {
                reference: stored_event_ref((index + 1) as i64),
                source: DiagnosticEvidenceSource::ProcessEvents,
                timestamp: None,
                detail: format!("evidence row {index}"),
                role: EvidenceRole::DirectObservation,
                process_instance: None,
            })
            .collect();
        let report = DiagnosticReport {
            schema_version: ROOT_CAUSE_SCHEMA_VERSION,
            algorithm_version: ROOT_CAUSE_ALGORITHM_VERSION.to_owned(),
            task_id,
            scenario_id: scenario_id.to_owned(),
            interval: report_interval.clone(),
            cases: vec![DiagnosticCase {
                case_id: "case-1".to_owned(),
                case_type,
                start_time: report_interval.start,
                end_time: report_interval.end,
                severity,
                affected_processes: processes,
                related_metrics: Vec::new(),
                related_events: Vec::new(),
                related_relations: Vec::new(),
                candidate_causes,
                findings: Vec::new(),
                evidence,
                confidence: ConfidenceLevel::Moderate,
                source_coverage: Vec::new(),
                limitations: Vec::new(),
                recommendations: Vec::new(),
            }],
            timeline: DiagnosticTimeline {
                interval: report_interval,
                entries: Vec::new(),
            },
            limitations: Vec::new(),
        };
        store
            .create_diagnostic_history_from_report(
                &NewDiagnosticHistory {
                    task_id,
                    title: title.to_owned(),
                    notes: notes.to_owned(),
                    tags: tags.iter().map(|tag| (*tag).to_owned()).collect(),
                },
                report,
            )
            .unwrap()
    }

    fn history_ids(store: &EventStore, query: DiagnosticHistoryQuery) -> Vec<i64> {
        let mut ids = store
            .search_diagnostic_history(&query)
            .unwrap()
            .into_iter()
            .map(|history| history.history_id)
            .collect::<Vec<_>>();
        ids.sort_unstable();
        ids
    }

    fn simple_case(history_id: i64, title: &str) -> NewKnowledgeCase {
        NewKnowledgeCase {
            history_id,
            title: title.to_owned(),
            problem_description: "Observed issue".to_owned(),
            environment: String::new(),
            symptoms: String::new(),
            diagnostic_process: String::new(),
            solution: String::new(),
            tags: Vec::new(),
            confirmation: None,
        }
    }

    #[test]
    fn history_search_archive_delete_and_reopen_preserve_source_task() {
        let mut fixture = Fixture::new();
        let history = fixture
            .store
            .create_diagnostic_history(&NewDiagnosticHistory {
                task_id: fixture.task_id,
                title: "CPU observation".into(),
                notes: "observed interval".into(),
                tags: vec!["CPU".into(), "triage".into()],
            })
            .unwrap();
        assert_eq!(history.tags, vec!["cpu", "triage"]);
        assert_eq!(
            fixture
                .store
                .get_diagnostic_history_report(history.history_id)
                .unwrap()
                .task_id,
            fixture.task_id
        );
        assert_eq!(
            fixture
                .store
                .search_diagnostic_history(&DiagnosticHistoryQuery {
                    tag: Some("cpu".into()),
                    keyword: Some("observation".into()),
                    ..Default::default()
                })
                .unwrap()
                .len(),
            1
        );
        fixture
            .store
            .update_diagnostic_history(&UpdateDiagnosticHistory {
                history_id: history.history_id,
                title: history.title.clone(),
                notes: history.notes.clone(),
                tags: history.tags.clone(),
                archived: true,
            })
            .unwrap();
        assert!(
            fixture
                .store
                .search_diagnostic_history(&DiagnosticHistoryQuery::default())
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            fixture
                .store
                .search_diagnostic_history(&DiagnosticHistoryQuery {
                    include_archived: true,
                    ..Default::default()
                })
                .unwrap()
                .len(),
            1
        );
        drop(fixture.store);
        fixture.store = EventStore::open(&fixture.path).unwrap();
        assert!(
            fixture
                .store
                .get_diagnostic_history(history.history_id)
                .unwrap()
                .archived
        );
        fixture
            .store
            .delete_diagnostic_history(history.history_id)
            .unwrap();
        assert!(
            fixture
                .store
                .get_diagnostic_history(history.history_id)
                .is_err()
        );
        assert_eq!(
            fixture
                .store
                .get_diagnostic_task(fixture.task_id)
                .unwrap()
                .state,
            DiagnosticTaskState::Completed
        );
    }

    #[test]
    fn knowledge_case_keeps_unconfirmed_cause_out_of_confirmed_fact() {
        let mut fixture = Fixture::new();
        let history = fixture
            .store
            .create_diagnostic_history(&NewDiagnosticHistory {
                task_id: fixture.task_id,
                title: "Observed issue".into(),
                notes: String::new(),
                tags: Vec::new(),
            })
            .unwrap();
        let knowledge = fixture
            .store
            .save_knowledge_case(&NewKnowledgeCase {
                history_id: history.history_id,
                title: "CPU observation".into(),
                problem_description: "CPU activity was observed".into(),
                environment: String::new(),
                symptoms: "brief slowdown".into(),
                diagnostic_process: "compared metrics".into(),
                solution: String::new(),
                tags: vec!["cpu".into()],
                confirmation: None,
            })
            .unwrap();
        assert!(knowledge.confirmation.is_none());
        assert!(knowledge.observed_candidates.is_empty());
        fixture
            .store
            .archive_knowledge_case(knowledge.case_id, true)
            .unwrap();
        assert!(
            fixture
                .store
                .search_knowledge_cases(&KnowledgeCaseQuery::default())
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            fixture
                .store
                .search_knowledge_cases(&KnowledgeCaseQuery {
                    include_archived: true,
                    ..Default::default()
                })
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn query_limits_and_case_confirmation_are_validated_and_distinct() {
        let mut fixture = Fixture::new();
        assert!(
            fixture
                .store
                .search_diagnostic_history(&DiagnosticHistoryQuery {
                    limit: MAX_KNOWLEDGE_PAGE_SIZE + 1,
                    ..Default::default()
                })
                .is_err()
        );
        assert!(
            fixture
                .store
                .search_knowledge_cases(&KnowledgeCaseQuery {
                    limit: 0,
                    ..Default::default()
                })
                .is_err()
        );
        let history = fixture
            .store
            .create_diagnostic_history(&NewDiagnosticHistory {
                task_id: fixture.task_id,
                title: "Observed issue".into(),
                notes: String::new(),
                tags: Vec::new(),
            })
            .unwrap();
        let knowledge = fixture
            .store
            .save_knowledge_case(&NewKnowledgeCase {
                history_id: history.history_id,
                title: "Confirmed cause".into(),
                problem_description: "issue".into(),
                environment: String::new(),
                symptoms: String::new(),
                diagnostic_process: String::new(),
                solution: "restart service".into(),
                tags: Vec::new(),
                confirmation: Some(UserConfirmedCause {
                    description: "confirmed by operator".into(),
                    confirmed_at: UNIX_EPOCH,
                }),
            })
            .unwrap();
        assert_eq!(
            knowledge.confirmation.unwrap().description,
            "confirmed by operator"
        );
        let export = fixture
            .store
            .record_knowledge_export(&NewKnowledgeExport {
                history_id: Some(history.history_id),
                template: "system-overview".into(),
                format: "markdown".into(),
                redacted: true,
            })
            .unwrap();
        assert!(export.redacted);
        assert_eq!(
            fixture.store.list_knowledge_exports(None, 10).unwrap(),
            vec![export]
        );
    }

    #[test]
    fn deleting_linked_history_archives_snapshot_and_preserves_links() {
        let mut fixture = Fixture::new();
        let history = create_history(
            &mut fixture.store,
            "cpu-anomaly",
            "Linked history",
            "snapshot note",
            &["cpu"],
            interval(1, 4),
            DiagnosticCaseType::CpuAnomaly,
            Severity::Warning,
            vec![candidate_cause(0, 1)],
            1,
            vec![DiagnosticProcessReference {
                session_id: 1,
                process_instance_id: "instance-1".to_owned(),
                pid: 42,
            }],
        );
        let case = fixture
            .store
            .save_knowledge_case(&simple_case(history.history_id, "Linked case"))
            .unwrap();
        let export = fixture
            .store
            .record_knowledge_export(&NewKnowledgeExport {
                history_id: Some(history.history_id),
                template: "system-overview".into(),
                format: "markdown".into(),
                redacted: true,
            })
            .unwrap();

        fixture
            .store
            .delete_diagnostic_history(history.history_id)
            .unwrap();

        let preserved = fixture
            .store
            .get_diagnostic_history(history.history_id)
            .unwrap();
        assert!(preserved.archived);
        assert_eq!(
            fixture
                .store
                .get_diagnostic_history_report(history.history_id)
                .unwrap()
                .task_id,
            history.task_id
        );
        let linked_case = fixture.store.get_knowledge_case(case.case_id).unwrap();
        assert_eq!(linked_case.history_id, Some(history.history_id));
        let exports = fixture.store.list_knowledge_exports(None, 10).unwrap();
        assert_eq!(exports.len(), 1);
        assert_eq!(exports[0].export_id, export.export_id);
        assert_eq!(exports[0].history_id, Some(history.history_id));
        assert!(
            fixture
                .store
                .search_diagnostic_history(&DiagnosticHistoryQuery::default())
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            fixture
                .store
                .search_diagnostic_history(&DiagnosticHistoryQuery {
                    include_archived: true,
                    ..Default::default()
                })
                .unwrap()
                .len(),
            1
        );
        // A new case can still be captured from the archived snapshot.
        let second = fixture
            .store
            .save_knowledge_case(&simple_case(history.history_id, "Second linked case"))
            .unwrap();
        assert_eq!(second.task_id, history.task_id);
        assert_eq!(second.history_id, Some(history.history_id));
    }

    #[test]
    fn history_delete_cascades_indexes_and_schema_fk_keeps_cases_consistent() {
        let mut fixture = Fixture::new();
        let process = DiagnosticProcessReference {
            session_id: 1,
            process_instance_id: "instance-1".to_owned(),
            pid: 42,
        };
        let unlinked = create_history(
            &mut fixture.store,
            "cpu-anomaly",
            "Unlinked history",
            "",
            &["triage"],
            interval(1, 4),
            DiagnosticCaseType::CpuAnomaly,
            Severity::Warning,
            Vec::new(),
            0,
            vec![process.clone()],
        );
        fixture
            .store
            .delete_diagnostic_history(unlinked.history_id)
            .unwrap();
        assert!(
            fixture
                .store
                .get_diagnostic_history(unlinked.history_id)
                .is_err()
        );
        let tag_rows: i64 = fixture
            .store
            .connection
            .query_row(
                "SELECT COUNT(*) FROM diagnostic_history_tags WHERE history_id = ?1",
                [unlinked.history_id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(tag_rows, 0);
        let process_rows: i64 = fixture
            .store
            .connection
            .query_row(
                "SELECT COUNT(*) FROM diagnostic_history_processes WHERE history_id = ?1",
                [unlinked.history_id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(process_rows, 0);
        assert_eq!(
            fixture
                .store
                .get_diagnostic_task(fixture.task_id)
                .unwrap()
                .state,
            DiagnosticTaskState::Completed
        );

        // The schema-level foreign keys remain authoritative for a direct row
        // removal: tags and process indexes cascade, case/export links clear.
        let linked = create_history(
            &mut fixture.store,
            "cpu-anomaly",
            "Schema cascade history",
            "",
            &["schema"],
            interval(1, 4),
            DiagnosticCaseType::CpuAnomaly,
            Severity::Warning,
            Vec::new(),
            0,
            vec![process],
        );
        let case = fixture
            .store
            .save_knowledge_case(&simple_case(linked.history_id, "Schema linked case"))
            .unwrap();
        let export = fixture
            .store
            .record_knowledge_export(&NewKnowledgeExport {
                history_id: Some(linked.history_id),
                template: "system-overview".into(),
                format: "markdown".into(),
                redacted: false,
            })
            .unwrap();
        fixture
            .store
            .connection
            .execute(
                "DELETE FROM diagnostic_history WHERE history_id = ?1",
                [linked.history_id],
            )
            .unwrap();
        assert!(
            fixture
                .store
                .get_diagnostic_history(linked.history_id)
                .is_err()
        );
        assert_eq!(
            fixture
                .store
                .get_knowledge_case(case.case_id)
                .unwrap()
                .history_id,
            None
        );
        let exports = fixture.store.list_knowledge_exports(None, 10).unwrap();
        assert_eq!(exports[0].export_id, export.export_id);
        assert_eq!(exports[0].history_id, None);
        let tag_rows: i64 = fixture
            .store
            .connection
            .query_row(
                "SELECT COUNT(*) FROM diagnostic_history_tags WHERE history_id = ?1",
                [linked.history_id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(tag_rows, 0);
    }

    #[test]
    fn knowledge_case_separates_candidate_and_evidence_truncation_flags() {
        let mut fixture = Fixture::new();
        let many_candidates = (0..MAX_CANDIDATES + 1)
            .map(|index| candidate_cause(index, 1))
            .collect::<Vec<_>>();
        let history = create_history(
            &mut fixture.store,
            "cpu-anomaly",
            "Many candidates",
            "",
            &[],
            interval(1, 4),
            DiagnosticCaseType::CpuAnomaly,
            Severity::Warning,
            many_candidates,
            0,
            Vec::new(),
        );
        let case = fixture
            .store
            .save_knowledge_case(&simple_case(history.history_id, "Candidate cap"))
            .unwrap();
        assert!(case.candidates_truncated);
        assert!(!case.evidence_truncated);
        assert_eq!(case.observed_candidates.len(), MAX_CANDIDATES);
        assert!(
            case.observed_candidates
                .iter()
                .all(|candidate| candidate.origin == KnowledgeCandidateOrigin::RuleFinding)
        );

        let history = create_history(
            &mut fixture.store,
            "cpu-anomaly",
            "Long candidate evidence",
            "",
            &[],
            interval(1, 4),
            DiagnosticCaseType::CpuAnomaly,
            Severity::Warning,
            vec![
                candidate_cause(0, MAX_CANDIDATE_EVIDENCE + 1),
                candidate_cause(1, 1),
            ],
            0,
            Vec::new(),
        );
        let case = fixture
            .store
            .save_knowledge_case(&simple_case(history.history_id, "Evidence cap"))
            .unwrap();
        assert!(!case.candidates_truncated);
        assert!(case.evidence_truncated);
        assert_eq!(case.observed_candidates.len(), 2);
        assert_eq!(
            case.observed_candidates[0].evidence.len(),
            MAX_CANDIDATE_EVIDENCE
        );

        let history = create_history(
            &mut fixture.store,
            "cpu-anomaly",
            "Case evidence overflow",
            "",
            &[],
            interval(1, 4),
            DiagnosticCaseType::CpuAnomaly,
            Severity::Warning,
            Vec::new(),
            MAX_CASE_EVIDENCE + 1,
            Vec::new(),
        );
        let case = fixture
            .store
            .save_knowledge_case(&simple_case(history.history_id, "Case evidence cap"))
            .unwrap();
        assert!(case.evidence_truncated);
        assert!(!case.candidates_truncated);
        assert_eq!(case.evidence.len(), MAX_CASE_EVIDENCE);
    }

    #[test]
    fn knowledge_case_persists_ai_inferences_with_separate_provenance() {
        let mut fixture = Fixture::new();
        let history = create_history(
            &mut fixture.store,
            "cpu-anomaly",
            "AI provenance history",
            "",
            &[],
            interval(1, 4),
            DiagnosticCaseType::CpuAnomaly,
            Severity::Warning,
            vec![candidate_cause(0, 1)],
            1,
            Vec::new(),
        );
        let input = NewKnowledgeCase {
            history_id: history.history_id,
            title: "AI provenance case".into(),
            problem_description: "CPU issue with an AI hypothesis".into(),
            environment: String::new(),
            symptoms: String::new(),
            diagnostic_process: String::new(),
            solution: String::new(),
            tags: Vec::new(),
            confirmation: Some(UserConfirmedCause {
                description: "confirmed by operator".into(),
                confirmed_at: UNIX_EPOCH,
            }),
        };
        let ai = vec![ai_inference("AI hypothesis: cache pressure", 2)];
        let case = fixture
            .store
            .save_knowledge_case_with_inferences(&input, &ai)
            .unwrap();
        assert_eq!(
            case.confirmation.as_ref().unwrap().description,
            "confirmed by operator"
        );
        assert_eq!(case.observed_candidates.len(), 2);
        assert_eq!(
            case.observed_candidates[0].origin,
            KnowledgeCandidateOrigin::RuleFinding
        );
        assert_eq!(
            case.observed_candidates[1].origin,
            KnowledgeCandidateOrigin::AiInference
        );
        assert_eq!(
            case.observed_candidates[1].description,
            "AI hypothesis: cache pressure"
        );
        assert_eq!(case.observed_candidates[1].evidence.len(), 2);
        assert!(!case.candidates_truncated);
        assert!(!case.evidence_truncated);

        drop(fixture.store);
        fixture.store = EventStore::open(&fixture.path).unwrap();
        let reopened = fixture.store.get_knowledge_case(case.case_id).unwrap();
        assert_eq!(reopened.observed_candidates, case.observed_candidates);
        assert_eq!(
            reopened.confirmation.unwrap().description,
            "confirmed by operator"
        );

        let added = fixture
            .store
            .add_knowledge_case_ai_inferences(
                case.case_id,
                &[ai_inference("AI hypothesis: handle leak", 1)],
            )
            .unwrap();
        assert_eq!(added.observed_candidates.len(), 3);
        assert_eq!(added.observed_candidates[0], case.observed_candidates[0]);
        assert_eq!(
            added.observed_candidates[2].origin,
            KnowledgeCandidateOrigin::AiInference
        );
        assert_eq!(
            added.confirmation.as_ref().unwrap().description,
            "confirmed by operator"
        );

        // Rule-derived provenance cannot be smuggled through the AI path.
        let mut smuggled = ai_inference("smuggled rule", 0);
        smuggled.origin = KnowledgeCandidateOrigin::RuleFinding;
        assert!(
            fixture
                .store
                .save_knowledge_case_with_inferences(&input, std::slice::from_ref(&smuggled))
                .is_err()
        );
        assert!(
            fixture
                .store
                .add_knowledge_case_ai_inferences(case.case_id, &[smuggled])
                .is_err()
        );

        // More AI inferences than the bounded slot count sets only the
        // candidate truncation flag.
        let history_without_candidates = create_history(
            &mut fixture.store,
            "cpu-anomaly",
            "AI truncation history",
            "",
            &[],
            interval(1, 4),
            DiagnosticCaseType::CpuAnomaly,
            Severity::Warning,
            Vec::new(),
            0,
            Vec::new(),
        );
        let many = (0..MAX_AI_INFERENCES + 1)
            .map(|index| ai_inference(&format!("AI hypothesis {index}"), 1))
            .collect::<Vec<_>>();
        let truncated = fixture
            .store
            .save_knowledge_case_with_inferences(
                &simple_case(history_without_candidates.history_id, "AI cap case"),
                &many,
            )
            .unwrap();
        assert!(truncated.candidates_truncated);
        assert!(!truncated.evidence_truncated);
        assert_eq!(truncated.observed_candidates.len(), MAX_AI_INFERENCES);
        assert!(
            truncated
                .observed_candidates
                .iter()
                .all(|candidate| candidate.origin == KnowledgeCandidateOrigin::AiInference)
        );

        let history_without_candidates = create_history(
            &mut fixture.store,
            "cpu-anomaly",
            "AI evidence history",
            "",
            &[],
            interval(1, 4),
            DiagnosticCaseType::CpuAnomaly,
            Severity::Warning,
            Vec::new(),
            0,
            Vec::new(),
        );
        let long = fixture
            .store
            .save_knowledge_case_with_inferences(
                &simple_case(history_without_candidates.history_id, "AI evidence case"),
                &[ai_inference(
                    "AI hypothesis with long evidence",
                    MAX_CANDIDATE_EVIDENCE + 1,
                )],
            )
            .unwrap();
        assert!(long.evidence_truncated);
        assert!(!long.candidates_truncated);
        assert_eq!(
            long.observed_candidates[0].evidence.len(),
            MAX_CANDIDATE_EVIDENCE
        );

        // Rows written with the legacy bare candidate array still decode.
        let legacy = serde_json::to_string(&added.observed_candidates).unwrap();
        fixture
            .store
            .connection
            .execute(
                "UPDATE knowledge_cases SET candidates_json = ?1 WHERE case_id = ?2",
                params![legacy, added.case_id],
            )
            .unwrap();
        let decoded = fixture.store.get_knowledge_case(added.case_id).unwrap();
        assert_eq!(decoded.observed_candidates, added.observed_candidates);
        assert!(!decoded.candidates_truncated);
    }

    #[test]
    fn keyset_pages_handle_tied_timestamps_for_histories_cases_and_exports() {
        let mut fixture = Fixture::new();
        let mut histories = Vec::new();
        for index in 0..5 {
            histories.push(
                fixture
                    .store
                    .create_diagnostic_history(&NewDiagnosticHistory {
                        task_id: fixture.task_id,
                        title: format!("History {index}"),
                        notes: String::new(),
                        tags: Vec::new(),
                    })
                    .unwrap(),
            );
        }
        fixture
            .store
            .connection
            .execute(
                "UPDATE diagnostic_history SET created_at_unix_ns = 1000, updated_at_unix_ns = 1000",
                [],
            )
            .unwrap();
        let first_page = fixture
            .store
            .search_diagnostic_history(&DiagnosticHistoryQuery {
                limit: 2,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(
            first_page
                .iter()
                .map(|history| history.history_id)
                .collect::<Vec<_>>(),
            vec![histories[4].history_id, histories[3].history_id]
        );
        let second_page = fixture
            .store
            .search_diagnostic_history(&DiagnosticHistoryQuery {
                before: first_page.last().map(StoredDiagnosticHistory::cursor),
                limit: 2,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(
            second_page
                .iter()
                .map(|history| history.history_id)
                .collect::<Vec<_>>(),
            vec![histories[2].history_id, histories[1].history_id]
        );
        let third_page = fixture
            .store
            .search_diagnostic_history(&DiagnosticHistoryQuery {
                before: second_page.last().map(StoredDiagnosticHistory::cursor),
                limit: 2,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(
            third_page
                .iter()
                .map(|history| history.history_id)
                .collect::<Vec<_>>(),
            vec![histories[0].history_id]
        );
        assert!(
            fixture
                .store
                .search_diagnostic_history(&DiagnosticHistoryQuery {
                    before: third_page.last().map(StoredDiagnosticHistory::cursor),
                    limit: 2,
                    ..Default::default()
                })
                .unwrap()
                .is_empty()
        );
        assert!(
            fixture
                .store
                .search_diagnostic_history(&DiagnosticHistoryQuery {
                    before: Some(KnowledgeCursor {
                        created_at: UNIX_EPOCH,
                        id: 0,
                    }),
                    ..Default::default()
                })
                .is_err()
        );

        let mut cases = Vec::new();
        for index in 0..3 {
            cases.push(
                fixture
                    .store
                    .save_knowledge_case(&simple_case(
                        histories[0].history_id,
                        &format!("Case {index}"),
                    ))
                    .unwrap(),
            );
        }
        fixture
            .store
            .connection
            .execute("UPDATE knowledge_cases SET created_at_unix_ns = 2000", [])
            .unwrap();
        let case_page = fixture
            .store
            .search_knowledge_cases(&KnowledgeCaseQuery {
                limit: 2,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(
            case_page
                .iter()
                .map(|case| case.case_id)
                .collect::<Vec<_>>(),
            vec![cases[2].case_id, cases[1].case_id]
        );
        let case_tail = fixture
            .store
            .search_knowledge_cases(&KnowledgeCaseQuery {
                before: case_page.last().map(StoredKnowledgeCase::cursor),
                limit: 2,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(
            case_tail
                .iter()
                .map(|case| case.case_id)
                .collect::<Vec<_>>(),
            vec![cases[0].case_id]
        );

        let mut exports = Vec::new();
        for _ in 0..3 {
            exports.push(
                fixture
                    .store
                    .record_knowledge_export(&NewKnowledgeExport {
                        history_id: Some(histories[0].history_id),
                        template: "system-overview".into(),
                        format: "json".into(),
                        redacted: false,
                    })
                    .unwrap(),
            );
        }
        fixture
            .store
            .connection
            .execute("UPDATE knowledge_exports SET created_at_unix_ns = 3000", [])
            .unwrap();
        let export_page = fixture.store.list_knowledge_exports(None, 2).unwrap();
        assert_eq!(
            export_page
                .iter()
                .map(|export| export.export_id)
                .collect::<Vec<_>>(),
            vec![exports[2].export_id, exports[1].export_id]
        );
        let export_tail = fixture
            .store
            .list_knowledge_exports(export_page.last().map(StoredKnowledgeExport::cursor), 2)
            .unwrap();
        assert_eq!(
            export_tail
                .iter()
                .map(|export| export.export_id)
                .collect::<Vec<_>>(),
            vec![exports[0].export_id]
        );
    }

    #[test]
    fn history_and_case_filters_cover_overlap_type_severity_process_tag_and_keyword() {
        let mut fixture = Fixture::new();
        let process_one = DiagnosticProcessReference {
            session_id: 1,
            process_instance_id: "instance-10".to_owned(),
            pid: 10,
        };
        let process_two = DiagnosticProcessReference {
            session_id: 2,
            process_instance_id: "instance-20".to_owned(),
            pid: 20,
        };
        let cpu = create_history(
            &mut fixture.store,
            "cpu-anomaly",
            "Alpha CPU stall",
            "first note",
            &["cpu", "triage"],
            interval(10, 20),
            DiagnosticCaseType::CpuAnomaly,
            Severity::Warning,
            Vec::new(),
            0,
            vec![process_one.clone()],
        );
        let disk = create_history(
            &mut fixture.store,
            "disk-io-anomaly",
            "Beta disk latency",
            "second note",
            &["disk"],
            interval(30, 40),
            DiagnosticCaseType::DiskIoAnomaly,
            Severity::High,
            Vec::new(),
            0,
            vec![process_two],
        );
        let network = create_history(
            &mut fixture.store,
            "network-anomaly",
            "Gamma network reset",
            "third note",
            &["net"],
            interval(50, 60),
            DiagnosticCaseType::NetworkAnomaly,
            Severity::Informational,
            Vec::new(),
            0,
            Vec::new(),
        );

        let mut all = vec![cpu.history_id, disk.history_id, network.history_id];
        all.sort_unstable();
        assert_eq!(
            history_ids(&fixture.store, DiagnosticHistoryQuery::default()),
            all
        );
        assert_eq!(
            history_ids(
                &fixture.store,
                DiagnosticHistoryQuery {
                    start: Some(UNIX_EPOCH + Duration::from_secs(25)),
                    end: Some(UNIX_EPOCH + Duration::from_secs(45)),
                    ..Default::default()
                }
            ),
            vec![disk.history_id]
        );
        let mut overlap = vec![cpu.history_id, disk.history_id];
        overlap.sort_unstable();
        assert_eq!(
            history_ids(
                &fixture.store,
                DiagnosticHistoryQuery {
                    start: Some(UNIX_EPOCH + Duration::from_secs(20)),
                    end: Some(UNIX_EPOCH + Duration::from_secs(30)),
                    ..Default::default()
                }
            ),
            overlap
        );
        assert_eq!(
            history_ids(
                &fixture.store,
                DiagnosticHistoryQuery {
                    case_type: Some(DiagnosticCaseType::CpuAnomaly),
                    ..Default::default()
                }
            ),
            vec![cpu.history_id]
        );
        assert_eq!(
            history_ids(
                &fixture.store,
                DiagnosticHistoryQuery {
                    severity: Some(Severity::High),
                    ..Default::default()
                }
            ),
            vec![disk.history_id]
        );
        assert_eq!(
            history_ids(
                &fixture.store,
                DiagnosticHistoryQuery {
                    scenario_id: Some("network-anomaly".into()),
                    ..Default::default()
                }
            ),
            vec![network.history_id]
        );
        assert_eq!(
            history_ids(
                &fixture.store,
                DiagnosticHistoryQuery {
                    process: Some(process_one),
                    ..Default::default()
                }
            ),
            vec![cpu.history_id]
        );
        assert_eq!(
            history_ids(
                &fixture.store,
                DiagnosticHistoryQuery {
                    tag: Some("CPU".into()),
                    ..Default::default()
                }
            ),
            vec![cpu.history_id]
        );
        assert_eq!(
            history_ids(
                &fixture.store,
                DiagnosticHistoryQuery {
                    keyword: Some("BETA".into()),
                    ..Default::default()
                }
            ),
            vec![disk.history_id]
        );
        assert!(
            fixture
                .store
                .search_diagnostic_history(&DiagnosticHistoryQuery {
                    start: Some(UNIX_EPOCH + Duration::from_secs(50)),
                    end: Some(UNIX_EPOCH + Duration::from_secs(10)),
                    ..Default::default()
                })
                .is_err()
        );
        assert!(
            fixture
                .store
                .search_diagnostic_history(&DiagnosticHistoryQuery {
                    keyword: Some("   ".into()),
                    ..Default::default()
                })
                .is_err()
        );
        assert!(
            fixture
                .store
                .search_diagnostic_history(&DiagnosticHistoryQuery {
                    tag: Some("x".repeat(MAX_TAG_BYTES + 1)),
                    ..Default::default()
                })
                .is_err()
        );
        assert!(
            fixture
                .store
                .search_diagnostic_history(&DiagnosticHistoryQuery {
                    process: Some(DiagnosticProcessReference {
                        session_id: 0,
                        process_instance_id: "instance".into(),
                        pid: 1,
                    }),
                    ..Default::default()
                })
                .is_err()
        );

        fixture
            .store
            .update_diagnostic_history(&UpdateDiagnosticHistory {
                history_id: disk.history_id,
                title: disk.title.clone(),
                notes: disk.notes.clone(),
                tags: disk.tags.clone(),
                archived: true,
            })
            .unwrap();
        let mut active = vec![cpu.history_id, network.history_id];
        active.sort_unstable();
        assert_eq!(
            history_ids(&fixture.store, DiagnosticHistoryQuery::default()),
            active
        );
        assert_eq!(
            history_ids(
                &fixture.store,
                DiagnosticHistoryQuery {
                    include_archived: true,
                    ..Default::default()
                }
            ),
            all
        );

        let mut case_input = simple_case(cpu.history_id, "Alpha CPU case");
        case_input.problem_description = "cpu saturation observed".into();
        case_input.tags = vec!["CPU".into(), "triage".into()];
        let case = fixture.store.save_knowledge_case(&case_input).unwrap();
        assert_eq!(
            fixture
                .store
                .search_knowledge_cases(&KnowledgeCaseQuery {
                    keyword: Some("SATURATION".into()),
                    ..Default::default()
                })
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            fixture
                .store
                .search_knowledge_cases(&KnowledgeCaseQuery {
                    tag: Some("cpu".into()),
                    ..Default::default()
                })
                .unwrap()
                .len(),
            1
        );
        fixture
            .store
            .connection
            .execute(
                "UPDATE knowledge_cases SET created_at_unix_ns = 5000000000000 WHERE case_id = ?1",
                [case.case_id],
            )
            .unwrap();
        assert!(
            fixture
                .store
                .search_knowledge_cases(&KnowledgeCaseQuery {
                    start: Some(UNIX_EPOCH + Duration::from_secs(6_000)),
                    end: Some(UNIX_EPOCH + Duration::from_secs(7_000)),
                    ..Default::default()
                })
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            fixture
                .store
                .search_knowledge_cases(&KnowledgeCaseQuery {
                    start: Some(UNIX_EPOCH + Duration::from_secs(4_000)),
                    end: Some(UNIX_EPOCH + Duration::from_secs(6_000)),
                    ..Default::default()
                })
                .unwrap()
                .len(),
            1
        );
        assert!(
            fixture
                .store
                .search_knowledge_cases(&KnowledgeCaseQuery {
                    start: Some(UNIX_EPOCH + Duration::from_secs(7_000)),
                    end: Some(UNIX_EPOCH + Duration::from_secs(6_000)),
                    ..Default::default()
                })
                .is_err()
        );
    }

    #[test]
    fn create_diagnostic_history_from_report_validates_snapshot_identity() {
        let mut fixture = Fixture::new();
        let original_interval = interval(1, 4);
        let valid_report = |task_id: i64,
                            scenario: &str,
                            report_interval: TimeRange,
                            cases: usize| DiagnosticReport {
            schema_version: ROOT_CAUSE_SCHEMA_VERSION,
            algorithm_version: ROOT_CAUSE_ALGORITHM_VERSION.to_owned(),
            task_id,
            scenario_id: scenario.to_owned(),
            interval: report_interval.clone(),
            cases: (0..cases)
                .map(|index| DiagnosticCase {
                    case_id: format!("case-{index}"),
                    case_type: DiagnosticCaseType::CpuAnomaly,
                    start_time: report_interval.start,
                    end_time: report_interval.end,
                    severity: Severity::Warning,
                    affected_processes: Vec::new(),
                    related_metrics: Vec::new(),
                    related_events: Vec::new(),
                    related_relations: Vec::new(),
                    candidate_causes: Vec::new(),
                    findings: Vec::new(),
                    evidence: Vec::new(),
                    confidence: ConfidenceLevel::Moderate,
                    source_coverage: Vec::new(),
                    limitations: Vec::new(),
                    recommendations: Vec::new(),
                })
                .collect(),
            timeline: DiagnosticTimeline {
                interval: report_interval,
                entries: Vec::new(),
            },
            limitations: Vec::new(),
        };
        let input = NewDiagnosticHistory {
            task_id: fixture.task_id,
            title: "Validated snapshot".into(),
            notes: String::new(),
            tags: Vec::new(),
        };
        let valid = fixture
            .store
            .create_diagnostic_history_from_report(
                &input,
                valid_report(fixture.task_id, "cpu-anomaly", original_interval.clone(), 1),
            )
            .unwrap();
        assert_eq!(valid.task_id, fixture.task_id);

        for report in [
            valid_report(
                fixture.task_id + 1,
                "cpu-anomaly",
                original_interval.clone(),
                1,
            ),
            valid_report(
                fixture.task_id,
                "network-anomaly",
                original_interval.clone(),
                1,
            ),
            valid_report(fixture.task_id, "cpu-anomaly", interval(1, 5), 1),
            valid_report(fixture.task_id, "cpu-anomaly", original_interval.clone(), 2),
        ] {
            assert!(
                fixture
                    .store
                    .create_diagnostic_history_from_report(&input, report)
                    .is_err()
            );
        }
        let mut wrong_schema =
            valid_report(fixture.task_id, "cpu-anomaly", original_interval.clone(), 1);
        wrong_schema.schema_version = ROOT_CAUSE_SCHEMA_VERSION + 1;
        assert!(
            fixture
                .store
                .create_diagnostic_history_from_report(&input, wrong_schema)
                .is_err()
        );
        let mut wrong_algorithm =
            valid_report(fixture.task_id, "cpu-anomaly", original_interval, 1);
        wrong_algorithm.algorithm_version = "other-algorithm".into();
        assert!(
            fixture
                .store
                .create_diagnostic_history_from_report(&input, wrong_algorithm)
                .is_err()
        );
    }

    #[test]
    fn knowledge_input_validation_rejects_bad_titles_tags_and_missing_records() {
        let mut fixture = Fixture::new();
        for title in [String::new(), "   ".into(), "x".repeat(MAX_TITLE_BYTES + 1)] {
            assert!(
                fixture
                    .store
                    .create_diagnostic_history(&NewDiagnosticHistory {
                        task_id: fixture.task_id,
                        title,
                        notes: String::new(),
                        tags: Vec::new(),
                    })
                    .is_err()
            );
        }
        assert!(
            fixture
                .store
                .create_diagnostic_history(&NewDiagnosticHistory {
                    task_id: fixture.task_id,
                    title: "Too many tags".into(),
                    notes: String::new(),
                    tags: (0..=MAX_TAGS).map(|index| format!("tag-{index}")).collect(),
                })
                .is_err()
        );
        let history = fixture
            .store
            .create_diagnostic_history(&NewDiagnosticHistory {
                task_id: fixture.task_id,
                title: "Valid history".into(),
                notes: String::new(),
                tags: vec!["valid".into()],
            })
            .unwrap();
        assert!(
            fixture
                .store
                .update_diagnostic_history(&UpdateDiagnosticHistory {
                    history_id: 9_999,
                    title: "Missing".into(),
                    notes: String::new(),
                    tags: Vec::new(),
                    archived: false,
                })
                .is_err()
        );
        assert!(
            fixture
                .store
                .save_knowledge_case(&simple_case(9_999, "Missing history"))
                .is_err()
        );
        assert!(
            fixture
                .store
                .save_knowledge_case(&simple_case(history.history_id, "   "))
                .is_err()
        );
        assert!(fixture.store.archive_knowledge_case(9_999, true).is_err());
        assert!(
            fixture
                .store
                .record_knowledge_export(&NewKnowledgeExport {
                    history_id: Some(history.history_id),
                    template: " ".into(),
                    format: "markdown".into(),
                    redacted: false,
                })
                .is_err()
        );
        assert!(
            fixture
                .store
                .record_knowledge_export(&NewKnowledgeExport {
                    history_id: Some(history.history_id),
                    template: "system-overview".into(),
                    format: "docx".into(),
                    redacted: false,
                })
                .is_err()
        );
        assert!(
            fixture
                .store
                .record_knowledge_export(&NewKnowledgeExport {
                    history_id: Some(9_999),
                    template: "system-overview".into(),
                    format: "markdown".into(),
                    redacted: false,
                })
                .is_err()
        );
        assert!(fixture.store.delete_diagnostic_history(9_999).is_err());
        assert!(fixture.store.list_knowledge_exports(None, 0).is_err());
        assert!(
            fixture
                .store
                .list_knowledge_exports(None, MAX_KNOWLEDGE_PAGE_SIZE + 1)
                .is_err()
        );
    }

    #[test]
    fn upgrading_v7_database_preserves_tasks_and_creates_knowledge_schema() {
        let path = std::env::temp_dir().join(format!(
            "tracelens-knowledge-upgrade-{}-{}.sqlite3",
            std::process::id(),
            NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
        ));
        {
            let connection = Connection::open(&path).unwrap();
            for (version, migration) in [
                (1, MIGRATION_0001),
                (2, MIGRATION_0002),
                (3, MIGRATION_0003),
                (4, MIGRATION_0004),
                (5, MIGRATION_0005),
                (6, MIGRATION_0006),
                (7, MIGRATION_0007),
            ] {
                connection.execute_batch(migration).unwrap();
                connection
                    .pragma_update(None, "user_version", version)
                    .unwrap();
            }
            let report = DiagnosticRunReport {
                schema_version: 1,
                task_id: 1,
                scenario_id: "cpu-anomaly".into(),
                interval: interval(10, 20),
                source_coverage: Vec::new(),
                executions: Vec::new(),
                notes: Vec::new(),
            };
            connection
                .execute(
                    "INSERT INTO diagnostic_tasks(
                        task_id, scenario_id, state, created_at_unix_ns,
                        updated_at_unix_ns, timeout_at_unix_ns, report_json
                     ) VALUES (1, 'cpu-anomaly', 'completed', 10, 20, 100, ?1)",
                    params![serde_json::to_string(&report).unwrap()],
                )
                .unwrap();
            connection
                .execute(
                    "INSERT INTO profiler_runs(
                        run_id, name, state, depth, started_at_unix_ns,
                        ended_at_unix_ns, config_json
                     ) VALUES (1, 'existing profile', 'completed', 'light', 10, 20, '{}')",
                    [],
                )
                .unwrap();
        }

        let mut store = EventStore::open(&path).unwrap();
        assert_eq!(store.schema_version().unwrap(), 8);
        let task = store.get_diagnostic_task(1).unwrap();
        assert_eq!(task.state, DiagnosticTaskState::Completed);
        assert_eq!(task.scenario_id, "cpu-anomaly");
        assert_eq!(task.report.as_ref().unwrap().task_id, 1);
        let profiler_runs: i64 = store
            .connection
            .query_row("SELECT COUNT(*) FROM profiler_runs", [], |row| row.get(0))
            .unwrap();
        assert_eq!(profiler_runs, 1);
        let knowledge_tables: i64 = store
            .connection
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name IN (
                    'diagnostic_history', 'diagnostic_history_processes',
                    'diagnostic_history_tags', 'knowledge_cases', 'knowledge_case_tags',
                    'knowledge_exports'
                 )",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(knowledge_tables, 6);
        let knowledge_indexes: i64 = store
            .connection
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name IN (
                    'idx_diagnostic_history_creation', 'idx_diagnostic_history_active',
                    'idx_diagnostic_history_scenario', 'idx_diagnostic_history_case_type',
                    'idx_diagnostic_history_severity', 'idx_diagnostic_history_interval',
                    'idx_diagnostic_history_process', 'idx_diagnostic_history_tag',
                    'idx_knowledge_case_creation', 'idx_knowledge_case_history',
                    'idx_knowledge_case_active', 'idx_knowledge_case_tag',
                    'idx_knowledge_export_creation', 'idx_knowledge_export_history'
                 )",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(knowledge_indexes, 14);

        let history = store
            .create_diagnostic_history(&NewDiagnosticHistory {
                task_id: 1,
                title: "Upgraded history".into(),
                notes: String::new(),
                tags: vec!["upgrade".into()],
            })
            .unwrap();
        let case = store
            .save_knowledge_case(&simple_case(history.history_id, "Upgraded case"))
            .unwrap();
        assert_eq!(case.history_id, Some(history.history_id));
        drop(store);
        let _ = std::fs::remove_file(&path);
    }
}
