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
    /// Clears if the history entry is removed. The underlying task persists.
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
    pub evidence_truncated: bool,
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

    pub fn delete_diagnostic_history(&mut self, id: i64) -> Result<(), StorageError> {
        let changed = self
            .connection
            .execute("DELETE FROM diagnostic_history WHERE history_id = ?1", [id])
            .map_err(|error| StorageError::sqlite("delete diagnostic history", error))?;
        if changed == 0 {
            return Err(invalid("diagnostic history entry does not exist"));
        }
        Ok(())
    }

    pub fn save_knowledge_case(
        &mut self,
        input: &NewKnowledgeCase,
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
        let mut all_evidence = BTreeSet::new();
        let mut evidence_truncated = case.candidate_causes.len() > MAX_CANDIDATES;
        for entry in &case.evidence {
            if all_evidence.len() >= MAX_CASE_EVIDENCE && !all_evidence.contains(&entry.reference) {
                evidence_truncated = true;
                break;
            }
            all_evidence.insert(entry.reference.clone());
        }
        let observed_candidates = case
            .candidate_causes
            .iter()
            .take(MAX_CANDIDATES)
            .map(|cause| {
                evidence_truncated |= cause.evidence_references.len() > MAX_CANDIDATE_EVIDENCE;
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
                encode(&observed_candidates)?, evidence_truncated, confirmation, encode(&case.confidence)?],
        ).map_err(|error| StorageError::sqlite("create knowledge case", error))?;
        let id = transaction.last_insert_rowid();
        replace_tags(&transaction, TagTable::Case, id, &tags)?;
        transaction
            .commit()
            .map_err(|error| StorageError::sqlite("commit knowledge case", error))?;
        self.get_knowledge_case(id)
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
        observed_candidates: json_from_row(row, 12)?,
        evidence_truncated: row.get(13)?,
        confirmation: confirmation
            .as_deref()
            .map(|value| decode(value, 14))
            .transpose()?,
        confidence: json_from_row(row, 15)?,
        archived: row.get(16)?,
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
    use crate::store::{DiagnosticTaskUpdate, EventStore};
    use tracelens_analysis::TimeRange;
    use tracelens_analysis::rules::DiagnosticRunReport;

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
}
