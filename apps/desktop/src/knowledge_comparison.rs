use std::collections::BTreeMap;

use tracelens_analysis::rules::{DiagnosticSourceState, RuleExecutionState};
use tracelens_storage::{StoredDiagnosticHistory, StoredDiagnosticTask};

pub(crate) const MAX_RECORDS: usize = 8;

#[derive(Debug)]
pub(crate) struct Comparison {
    pub records: Vec<StoredDiagnosticHistory>,
    pub limitations: Vec<String>,
    pub matching_windows: bool,
    pub matching_rules: bool,
    pub anomaly_matches: Vec<usize>,
}

pub(crate) fn compare(
    records: Vec<StoredDiagnosticHistory>,
    tasks: &[StoredDiagnosticTask],
) -> Comparison {
    let mut result = Comparison {
        records,
        limitations: Vec::new(),
        matching_windows: false,
        matching_rules: false,
        anomaly_matches: Vec::new(),
    };
    let reports: Option<Vec<_>> = tasks.iter().map(|task| task.report.as_ref()).collect();
    let Some(reports) = reports else {
        result
            .limitations
            .push("At least one source report is missing.".into());
        return result;
    };
    let Some((first, rest)) = reports.split_first() else {
        return result;
    };
    result.matching_windows = rest.iter().all(|report| report.interval == first.interval);
    if !result.matching_windows {
        result.limitations.push(
            "Reported time windows differ. Matching coverage windows cannot be verified.".into(),
        );
    }

    let same_sources = tasks.iter().all(|task| {
        task.session_id == tasks[0].session_id && task.monitor_run_id == tasks[0].monitor_run_id
    }) && (tasks[0].session_id.is_some() || tasks[0].monitor_run_id.is_some());
    if !same_sources {
        result.limitations.push("Different or missing source recordings. Capture configuration, host environment and declared sampling cadence are not available for a cross-recording comparison.".into());
    }
    let has_complete_sources = |report: &tracelens_analysis::rules::DiagnosticRunReport| {
        !report.source_coverage.is_empty()
            && report.source_coverage.iter().all(|source| {
                source.state == DiagnosticSourceState::Available
                    && !source.query_limit_reached
                    && source.losses_reported == 0
            })
    };
    let source_set = |report: &tracelens_analysis::rules::DiagnosticRunReport| {
        report
            .source_coverage
            .iter()
            .map(|row| (row.source, row.observed_records))
            .collect::<BTreeMap<_, _>>()
    };
    let complete = reports.iter().all(|report| has_complete_sources(report))
        && reports
            .iter()
            .all(|report| source_set(report) == source_set(first));
    if !complete {
        result.limitations.push("Source sets, observed counts or completeness differ. Missing, lost and truncated data prevent numeric comparison.".into());
    }
    let rules = |report: &tracelens_analysis::rules::DiagnosticRunReport| {
        report
            .executions
            .iter()
            .map(|execution| (execution.rule_id.clone(), execution.rule_version))
            .collect::<BTreeMap<_, _>>()
    };
    result.matching_rules = !first.executions.is_empty()
        && reports
            .iter()
            .all(|report| rules(report) == rules(first) && report.scenario_id == first.scenario_id)
        && reports.iter().all(|report| {
            report.executions.iter().all(|execution| {
                matches!(
                    execution.state,
                    RuleExecutionState::Matched | RuleExecutionState::EvaluatedNoMatch
                )
            })
        });
    if !result.matching_rules {
        result.limitations.push("Scenario, evaluated rule versions or execution completeness differ. Anomaly frequencies are not comparable.".into());
    }
    if result.matching_rules && result.matching_windows && same_sources && complete {
        result.anomaly_matches = reports
            .iter()
            .map(|report| {
                report
                    .executions
                    .iter()
                    .map(|execution| execution.matches.len())
                    .sum()
            })
            .collect();
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, UNIX_EPOCH};
    use tracelens_analysis::root_cause::DiagnosticCaseType;
    use tracelens_analysis::rules::{DiagnosticRunReport, RuleDataSource};
    use tracelens_storage::{DiagnosticTaskState, StoredDiagnosticHistory};

    fn history(id: i64, task_id: i64) -> StoredDiagnosticHistory {
        StoredDiagnosticHistory {
            history_id: id,
            task_id,
            title: format!("run {id}"),
            notes: String::new(),
            tags: Vec::new(),
            archived: false,
            created_at: UNIX_EPOCH,
            updated_at: UNIX_EPOCH,
            start: UNIX_EPOCH,
            end: UNIX_EPOCH + Duration::from_secs(60),
            scenario_id: "cpu-anomaly".into(),
            case_type: DiagnosticCaseType::CpuAnomaly,
            severity: tracelens_analysis::Severity::Warning,
            algorithm_version: "evidence-ranking-v1".into(),
        }
    }

    fn task(id: i64, session_id: i64, run_id: i64, observed: u64) -> StoredDiagnosticTask {
        StoredDiagnosticTask {
            task_id: id,
            scenario_id: "cpu-anomaly".into(),
            state: DiagnosticTaskState::Completed,
            created_at: UNIX_EPOCH,
            updated_at: UNIX_EPOCH,
            timeout_at: UNIX_EPOCH + Duration::from_secs(600),
            session_id: Some(session_id),
            monitor_run_id: Some(run_id),
            error_message: None,
            report: Some(DiagnosticRunReport {
                schema_version: 1,
                task_id: id,
                scenario_id: "cpu-anomaly".into(),
                interval: tracelens_analysis::TimeRange {
                    start: UNIX_EPOCH,
                    end: UNIX_EPOCH + Duration::from_secs(60),
                },
                source_coverage: vec![tracelens_analysis::rules::DiagnosticSourceCoverage {
                    source: RuleDataSource::ProcessEvents,
                    observed_records: observed,
                    query_limit_reached: false,
                    losses_reported: 0,
                    state: DiagnosticSourceState::Available,
                    explanation: "records observed".into(),
                }],
                executions: Vec::new(),
                notes: Vec::new(),
            }),
        }
    }

    #[test]
    fn different_recordings_withheld_from_comparison() {
        let result = compare(
            vec![history(1, 1), history(2, 2)],
            &[task(1, 10, 20, 4), task(2, 11, 21, 4)],
        );
        assert!(result.anomaly_matches.is_empty());
        assert!(!result.limitations.is_empty());
        assert!(
            result
                .limitations
                .iter()
                .any(|note| note.contains("Different or missing source recordings"))
        );
    }

    #[test]
    fn incomplete_source_coverage_is_explained() {
        let mut second = task(2, 10, 20, 5);
        second.report.as_mut().unwrap().source_coverage[0].losses_reported = 1;
        second.report.as_mut().unwrap().source_coverage[0].state = DiagnosticSourceState::Partial;
        let result = compare(
            vec![history(1, 1), history(2, 2)],
            &[task(1, 10, 20, 5), second],
        );
        assert!(result.anomaly_matches.is_empty());
        assert!(
            result
                .limitations
                .iter()
                .any(|note| note.contains("completeness differ"))
        );
    }

    #[test]
    fn bounds_comparison_record_count() {
        assert_eq!(MAX_RECORDS, 8);
    }
}
