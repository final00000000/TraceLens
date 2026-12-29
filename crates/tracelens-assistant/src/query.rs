use serde::{Deserialize, Serialize};

/// Maximum question length in Unicode scalar values (characters).
///
/// The desktop multiline editor applies the same character count through
/// `char_limit`, so multibyte Chinese or emoji text is not rejected early. The
/// constant name is retained for API compatibility with existing callers.
pub const MAX_QUERY_TEXT_BYTES: usize = 1_024;
pub const MAX_QUERY_WINDOW_MS: i64 = 7 * 24 * 60 * 60 * 1_000;
pub const MAX_EVIDENCE_RECORDS: usize = 300;
pub const MAX_RECORDS_PER_SOURCE: usize = 100;
pub const MAX_RETURN_FIELDS: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QueryGoal {
    SystemStall,
    DiskActivity,
    ProcessExits,
    StartupActivity,
    NetworkActivity,
    MemoryGrowth,
    RecentAnomalies,
    TimeWindowSummary,
    HistoricalKnowledge,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceKind {
    ProcessEvents,
    Metrics,
    FileActivity,
    NetworkActivity,
    ProcessRelations,
    DiagnosticRules,
    HistoricalKnowledge,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReturnField {
    EvidenceReference,
    Timestamp,
    Source,
    Summary,
    ProcessInstance,
    MetricObservation,
    SensitiveDetails,
    SourceCoverage,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QueryFilters {
    pub process_id: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueryScope {
    pub from_unix_ms: i64,
    pub through_unix_ms: i64,
    pub session_id: Option<i64>,
    pub monitor_run_id: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QueryPlan {
    pub question: String,
    pub goal: QueryGoal,
    pub from_unix_ms: i64,
    pub through_unix_ms: i64,
    pub session_id: Option<i64>,
    pub monitor_run_id: Option<i64>,
    pub filters: QueryFilters,
    pub sources: Vec<SourceKind>,
    pub return_fields: Vec<ReturnField>,
    pub records_per_source: usize,
    pub total_record_limit: usize,
}

impl QueryPlan {
    pub fn validate(&self) -> Result<(), QueryPlanError> {
        validate_question_text(&self.question)?;
        if self.from_unix_ms < 0 || self.through_unix_ms < self.from_unix_ms {
            return Err(QueryPlanError::InvalidTimeRange);
        }
        if self.through_unix_ms.saturating_sub(self.from_unix_ms) > MAX_QUERY_WINDOW_MS
            && !self.sources.contains(&SourceKind::HistoricalKnowledge)
        {
            return Err(QueryPlanError::TimeWindowTooLarge);
        }
        if self.session_id.is_some_and(|id| id <= 0)
            || self.monitor_run_id.is_some_and(|id| id <= 0)
            || self.filters.process_id == Some(0)
        {
            return Err(QueryPlanError::InvalidScope);
        }
        if self.records_per_source == 0
            || self.records_per_source > MAX_RECORDS_PER_SOURCE
            || self.total_record_limit == 0
            || self.total_record_limit > MAX_EVIDENCE_RECORDS
        {
            return Err(QueryPlanError::InvalidLimits);
        }
        if self.sources.is_empty() || self.sources.len() > 6 {
            return Err(QueryPlanError::InvalidSources);
        }
        let unique_fields = self
            .return_fields
            .iter()
            .collect::<std::collections::BTreeSet<_>>();
        if self.return_fields.is_empty()
            || self.return_fields.len() > MAX_RETURN_FIELDS
            || unique_fields.len() != self.return_fields.len()
        {
            return Err(QueryPlanError::InvalidReturnFields);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueryPlanError {
    InvalidQuestion,
    InvalidTimeRange,
    TimeWindowTooLarge,
    InvalidScope,
    InvalidLimits,
    InvalidSources,
    InvalidReturnFields,
}

impl std::fmt::Display for QueryPlanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidQuestion => f.write_str(
                "question is empty, exceeds the 1,024-character limit, or contains unsupported control characters",
            ),
            Self::InvalidTimeRange => f.write_str("query time range is invalid"),
            Self::TimeWindowTooLarge => {
                f.write_str("AI queries are limited to a seven-day time window")
            }
            Self::InvalidScope => f.write_str("selected session or monitor run is invalid"),
            Self::InvalidLimits => f.write_str("AI query limits are outside the allowed bounds"),
            Self::InvalidSources => f.write_str("AI query source set is invalid"),
            Self::InvalidReturnFields => f.write_str("AI query return-field set is invalid"),
        }
    }
}

impl std::error::Error for QueryPlanError {}

/// Matches the desktop multiline editor: the limit is counted in characters and
/// line breaks/tabs are safe multiline content, while other control characters
/// remain rejected.
fn validate_question_text(question: &str) -> Result<(), QueryPlanError> {
    if question.trim().is_empty() || question.chars().count() > MAX_QUERY_TEXT_BYTES {
        return Err(QueryPlanError::InvalidQuestion);
    }
    if question
        .chars()
        .any(|character| character.is_control() && !matches!(character, '\n' | '\r' | '\t'))
    {
        return Err(QueryPlanError::InvalidQuestion);
    }
    Ok(())
}

pub fn classify_question(question: &str) -> QueryGoal {
    let normalized = question.to_lowercase();
    if contains_any(&normalized, &["卡顿", "冻结", "hang", "stutter", "lag"]) {
        QueryGoal::SystemStall
    } else if contains_any(&normalized, &["磁盘", "disk", "i/o", "io "]) {
        QueryGoal::DiskActivity
    } else if contains_any(
        &normalized,
        &["异常退出", "崩溃", "退出", "exited", "crash"],
    ) {
        QueryGoal::ProcessExits
    } else if contains_any(&normalized, &["启动", "startup", "launch"]) {
        QueryGoal::StartupActivity
    } else if contains_any(&normalized, &["网络", "连接", "network", "connection"]) {
        QueryGoal::NetworkActivity
    } else if contains_any(&normalized, &["内存", "memory", "working set"]) {
        QueryGoal::MemoryGrowth
    } else if contains_any(&normalized, &["异常", "anomal", "problem", "issue"]) {
        QueryGoal::RecentAnomalies
    } else {
        QueryGoal::TimeWindowSummary
    }
}

pub fn plan_query(question: &str, scope: QueryScope) -> Result<QueryPlan, QueryPlanError> {
    validate_question_text(question)?;
    let question = question.trim();
    let goal = classify_question(question);
    let sources = match goal {
        QueryGoal::SystemStall | QueryGoal::RecentAnomalies | QueryGoal::TimeWindowSummary => {
            vec![
                SourceKind::ProcessEvents,
                SourceKind::Metrics,
                SourceKind::FileActivity,
                SourceKind::NetworkActivity,
                SourceKind::ProcessRelations,
                SourceKind::DiagnosticRules,
            ]
        }
        QueryGoal::DiskActivity => vec![
            SourceKind::Metrics,
            SourceKind::FileActivity,
            SourceKind::ProcessEvents,
        ],
        QueryGoal::ProcessExits | QueryGoal::StartupActivity => {
            vec![SourceKind::ProcessEvents, SourceKind::ProcessRelations]
        }
        QueryGoal::NetworkActivity => {
            vec![SourceKind::NetworkActivity, SourceKind::ProcessRelations]
        }
        QueryGoal::MemoryGrowth => vec![SourceKind::Metrics, SourceKind::ProcessRelations],
        QueryGoal::HistoricalKnowledge => vec![SourceKind::HistoricalKnowledge],
    };
    let plan = QueryPlan {
        question: question.to_owned(),
        goal,
        from_unix_ms: scope.from_unix_ms,
        through_unix_ms: scope.through_unix_ms,
        session_id: scope.session_id,
        monitor_run_id: scope.monitor_run_id,
        filters: QueryFilters::default(),
        sources,
        return_fields: vec![
            ReturnField::EvidenceReference,
            ReturnField::Timestamp,
            ReturnField::Source,
            ReturnField::Summary,
            ReturnField::ProcessInstance,
            ReturnField::MetricObservation,
            ReturnField::SourceCoverage,
        ],
        records_per_source: MAX_RECORDS_PER_SOURCE,
        total_record_limit: MAX_EVIDENCE_RECORDS,
    };
    plan.validate()?;
    Ok(plan)
}

fn contains_any(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|needle| haystack.contains(needle))
}

#[cfg(test)]
mod tests {
    use super::{
        MAX_EVIDENCE_RECORDS, MAX_QUERY_TEXT_BYTES, MAX_QUERY_WINDOW_MS, QueryGoal, QueryPlanError,
        QueryScope, SourceKind, classify_question, plan_query,
    };

    fn scope(window_ms: i64) -> QueryScope {
        QueryScope {
            from_unix_ms: 1_000_000,
            through_unix_ms: 1_000_000 + window_ms,
            session_id: Some(4),
            monitor_run_id: Some(8),
        }
    }

    #[test]
    fn maps_supported_natural_language_to_fixed_query_goals() {
        assert_eq!(
            classify_question("刚才电脑为什么突然卡顿？"),
            QueryGoal::SystemStall
        );
        assert_eq!(
            classify_question("哪个进程占用了大量磁盘？"),
            QueryGoal::DiskActivity
        );
        assert_eq!(
            classify_question("最近有哪些进程异常退出？"),
            QueryGoal::ProcessExits
        );
        assert_eq!(
            classify_question("which process has many network connections?"),
            QueryGoal::NetworkActivity
        );
        assert_eq!(
            classify_question("哪个进程内存持续增长？"),
            QueryGoal::MemoryGrowth
        );
    }

    #[test]
    fn query_plan_uses_only_allowlisted_sources_and_limits() {
        let plan = plan_query("哪个进程产生了大量网络连接", scope(60_000)).unwrap();
        assert_eq!(plan.goal, QueryGoal::NetworkActivity);
        assert_eq!(
            plan.sources,
            [SourceKind::NetworkActivity, SourceKind::ProcessRelations]
        );
        assert_eq!(plan.total_record_limit, MAX_EVIDENCE_RECORDS);
        assert!(plan.validate().is_ok());
    }

    #[test]
    fn rejects_injection_sized_questions_and_oversized_time_windows() {
        assert!(plan_query(&"x".repeat(MAX_QUERY_TEXT_BYTES + 1), scope(1)).is_err());
        assert!(plan_query(&"x".repeat(MAX_QUERY_TEXT_BYTES), scope(1)).is_ok());
        assert!(plan_query("events; DROP TABLE events", scope(1)).is_ok());
        assert!(plan_query("recent", scope(MAX_QUERY_WINDOW_MS + 1)).is_err());
        assert!(
            plan_query(
                "recent",
                QueryScope {
                    through_unix_ms: 0,
                    ..scope(1)
                }
            )
            .is_err()
        );
    }

    #[test]
    fn question_limits_count_characters_and_allow_multiline_newlines() {
        let chinese = "诊".repeat(MAX_QUERY_TEXT_BYTES);
        assert!(chinese.len() > MAX_QUERY_TEXT_BYTES);
        let plan = plan_query(&chinese, scope(60_000)).unwrap();
        assert_eq!(plan.question, chinese);
        assert_eq!(
            plan_query(&"诊".repeat(MAX_QUERY_TEXT_BYTES + 1), scope(1)),
            Err(QueryPlanError::InvalidQuestion)
        );

        let emoji = "🧪".repeat(MAX_QUERY_TEXT_BYTES);
        assert!(plan_query(&emoji, scope(1)).is_ok());
        assert_eq!(
            plan_query(&"🧪".repeat(MAX_QUERY_TEXT_BYTES + 1), scope(1)),
            Err(QueryPlanError::InvalidQuestion)
        );

        let multiline = "刚才电脑为什么突然卡顿？\n请对比第二行\r\n第三行\t详情";
        let plan = plan_query(multiline, scope(60_000)).unwrap();
        assert_eq!(plan.goal, QueryGoal::SystemStall);
        assert_eq!(plan.question, multiline);
    }

    #[test]
    fn question_validation_rejects_empty_whitespace_and_dangerous_controls() {
        for invalid in [
            "",
            "   ",
            "\n\t\r",
            "line\0two",
            "line\u{0007}two",
            "line\u{001b}two",
            "line\u{007f}two",
            "line\u{0085}two",
        ] {
            assert_eq!(
                plan_query(invalid, scope(1)),
                Err(QueryPlanError::InvalidQuestion),
                "plan_query accepted invalid question {invalid:?}"
            );
            let mut plan = plan_query("recent", scope(1)).unwrap();
            plan.question = invalid.to_owned();
            assert_eq!(
                plan.validate(),
                Err(QueryPlanError::InvalidQuestion),
                "direct validation accepted invalid question {invalid:?}"
            );
        }

        let mut plan = plan_query("recent", scope(1)).unwrap();
        plan.question = "line one\nline two".to_owned();
        assert!(plan.validate().is_ok());
        plan.question = "诊".repeat(MAX_QUERY_TEXT_BYTES);
        assert!(plan.validate().is_ok());
        plan.question = "诊".repeat(MAX_QUERY_TEXT_BYTES + 1);
        assert_eq!(plan.validate(), Err(QueryPlanError::InvalidQuestion));
    }

    #[test]
    fn generic_question_has_bounded_time_window_summary() {
        let plan = plan_query("某个时间段发生了什么", scope(60_000)).unwrap();
        assert_eq!(plan.goal, QueryGoal::TimeWindowSummary);
        assert_eq!(plan.sources.len(), 6);
    }

    #[test]
    fn query_plan_validates_filters_fields_and_limits_without_building_sql() {
        let mut plan = plan_query("最近有哪些进程异常退出？", scope(60_000)).unwrap();
        plan.filters.process_id = Some(0);
        assert_eq!(plan.validate(), Err(super::QueryPlanError::InvalidScope));

        plan.filters.process_id = Some(42);
        plan.return_fields.push(plan.return_fields[0]);
        assert_eq!(
            plan.validate(),
            Err(super::QueryPlanError::InvalidReturnFields)
        );
    }

    #[test]
    fn historical_knowledge_allows_old_bounded_records_without_weakening_live_limits() {
        let mut plan = plan_query(
            "query history",
            QueryScope {
                from_unix_ms: 1_000,
                through_unix_ms: 2_000,
                session_id: None,
                monitor_run_id: None,
            },
        )
        .unwrap();
        plan.goal = QueryGoal::HistoricalKnowledge;
        plan.sources = vec![SourceKind::HistoricalKnowledge];
        plan.from_unix_ms = 0;
        plan.through_unix_ms = 10 * MAX_QUERY_WINDOW_MS;
        assert!(plan.validate().is_ok());
        plan.sources = vec![SourceKind::ProcessEvents];
        assert_eq!(plan.validate(), Err(QueryPlanError::TimeWindowTooLarge));
    }
}
