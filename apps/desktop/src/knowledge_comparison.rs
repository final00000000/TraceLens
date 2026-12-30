use std::collections::BTreeMap;

use eframe::egui::{self, Label};
use tracelens_analysis::Severity;
use tracelens_analysis::rules::{DiagnosticSourceState, RuleExecutionState};
use tracelens_storage::{StoredDiagnosticHistory, StoredDiagnosticTask};

use crate::theme::{Palette, Tone};
use crate::ui_kit::{
    self, Card, IconKind, badge, display_text, divider, heading, info_banner, mono, muted,
    stat_number, warning_banner,
};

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
        result.limitations.push("至少缺少一份源报告。".into());
        return result;
    };
    let Some((first, rest)) = reports.split_first() else {
        return result;
    };
    result.matching_windows = rest.iter().all(|report| report.interval == first.interval);
    if !result.matching_windows {
        result
            .limitations
            .push("报告的时间窗口不一致，无法验证覆盖窗口是否匹配。".into());
    }

    let same_sources = tasks.iter().all(|task| {
        task.session_id == tasks[0].session_id && task.monitor_run_id == tasks[0].monitor_run_id
    }) && (tasks[0].session_id.is_some() || tasks[0].monitor_run_id.is_some());
    if !same_sources {
        result.limitations.push(
            "源录制不同或缺失。跨录制对比无法获取采集配置、主机环境和声明的采样节奏。".into(),
        );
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
        result.limitations.push(
            "源集合、观察计数或完整性不一致。缺失、丢失和截断的数据导致无法进行数值对比。".into(),
        );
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
        result
            .limitations
            .push("场景、已评估的规则版本或执行完整性不一致，异常频率不可比较。".into());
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

/// Simplified Chinese label for a diagnostic severity badge.
pub(crate) fn severity_label(severity: Severity) -> &'static str {
    match severity {
        Severity::Informational => "信息",
        Severity::Warning => "警告",
        Severity::High => "高",
    }
}

/// Semantic tone for a diagnostic severity badge.
pub(crate) fn severity_tone(severity: Severity) -> Tone {
    match severity {
        Severity::Informational => Tone::Neutral,
        Severity::Warning => Tone::Warning,
        Severity::High => Tone::Danger,
    }
}

/// Render a comparison result: comparability conditions, every withheld-record
/// limitation as an explicit warning, and side-by-side record cards. A numeric
/// anomaly count is shown only when [`compare`] actually produced one; otherwise
/// each card states that no numeric comparison was generated.
pub(crate) fn render_comparison(ui: &mut egui::Ui, comparison: &Comparison) {
    let palette = Palette::for_ui(ui);
    ui.horizontal_wrapped(|ui| {
        ui.add(Label::new(heading("对比结果").color(palette.text)));
        let _ = badge(
            ui,
            if comparison.matching_windows {
                "时间窗口一致"
            } else {
                "时间窗口不一致"
            },
            if comparison.matching_windows {
                Tone::Success
            } else {
                Tone::Warning
            },
        );
        let _ = badge(
            ui,
            if comparison.matching_rules {
                "规则版本一致"
            } else {
                "规则版本不一致"
            },
            if comparison.matching_rules {
                Tone::Success
            } else {
                Tone::Warning
            },
        );
    });
    ui.add_space(8.0);
    for limitation in &comparison.limitations {
        let _ = warning_banner(ui, limitation.clone());
        ui.add_space(6.0);
    }
    let withheld = comparison.anomaly_matches.is_empty();
    if comparison.records.is_empty() {
        let _ = ui_kit::empty_state(
            ui,
            IconKind::AdvancedAnalysis,
            "没有可对比的记录",
            "未加载到所选的诊断记录。",
        );
        return;
    }
    for (chunk_index, chunk) in comparison.records.chunks(3).enumerate() {
        let columns = chunk.len().max(1);
        ui.columns(columns, |cols| {
            for (offset, record) in chunk.iter().enumerate() {
                let column = &mut cols[offset];
                let _ = Card::new().show(column, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.add(
                        Label::new(display_text(record.title.clone(), 15.0).color(palette.text))
                            .wrap(),
                    );
                    ui.add_space(6.0);
                    ui.horizontal_wrapped(|ui| {
                        let _ = badge(
                            ui,
                            severity_label(record.severity),
                            severity_tone(record.severity),
                        );
                        if record.archived {
                            let _ = badge(ui, "已归档", Tone::Warning);
                        }
                    });
                    ui.add_space(4.0);
                    ui.add(
                        Label::new(
                            mono(format!("任务 {}", record.task_id))
                                .size(12.0)
                                .color(palette.text_secondary),
                        )
                        .wrap(),
                    );
                    ui.add(
                        Label::new(
                            mono(format!("历史 #{}", record.history_id))
                                .size(12.0)
                                .color(palette.text_muted),
                        )
                        .wrap(),
                    );
                    ui.add(Label::new(muted(format!("场景 {}", record.scenario_id))).wrap());
                    ui.add_space(10.0);
                    let _ = divider(ui);
                    if let Some(matches) = comparison.anomaly_matches.get(chunk_index * 3 + offset)
                    {
                        ui.add(Label::new(muted("匹配的规则观察")));
                        ui.add(Label::new(
                            stat_number(matches.to_string()).color(palette.accent),
                        ));
                    } else {
                        let _ = badge(ui, "未生成数值对比", Tone::Warning);
                        ui.add_space(4.0);
                        ui.add(
                            Label::new(muted(if comparison.limitations.is_empty() {
                                "报告中不包含兼容的指标序列。"
                            } else {
                                "原因见上方限制说明。"
                            }))
                            .wrap(),
                        );
                    }
                });
            }
        });
        ui.add_space(8.0);
    }
    if withheld && comparison.limitations.is_empty() {
        let _ = info_banner(ui, "未生成数值对比。报告中不包含兼容的指标序列。");
    }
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
                .any(|note| note.contains("源录制不同或缺失"))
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
                .any(|note| note.contains("完整性不一致"))
        );
    }

    #[test]
    fn bounds_comparison_record_count() {
        assert_eq!(MAX_RECORDS, 8);
    }
}
