use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::SystemTime;

use eframe::egui;
use tracelens_analysis::Severity;
use tracelens_analysis::root_cause::{
    DiagnosticCaseType, DiagnosticProcessReference, DiagnosticReport,
};
use tracelens_export::{
    RedactionOptions, ReportConfidence, ReportDocument, ReportEvidence, ReportFinding,
    ReportFormat, ReportPreview, ReportProcess, ReportTemplate,
};
use tracelens_storage::{
    DiagnosticHistoryQuery, KnowledgeCaseQuery, KnowledgeCursor, NewDiagnosticHistory,
    NewKnowledgeCase, NewKnowledgeExport, StorageService, StoredDiagnosticHistory,
    StoredKnowledgeCase, StoredKnowledgeExport, UpdateDiagnosticHistory, UserConfirmedCause,
};

use crate::app::SharedStorage;

const KNOWLEDGE_PAGE_SIZE: usize = 50;
const PREVIEW_EXCERPT_CHARS: usize = 12_000;
const DEFAULT_CASE_ENVIRONMENT: &str = "此诊断任务未保留环境元数据。";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KnowledgeTab {
    History,
    Cases,
    Compare,
    Reports,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PreviewKey {
    history_id: i64,
    template: ReportTemplate,
    options_key: String,
}

#[derive(Debug)]
struct CachedPreview {
    key: PreviewKey,
    preview: std::sync::Arc<ReportPreview>,
    markdown_excerpt: String,
    excerpt_truncated: bool,
    finding_count: usize,
    evidence_count: usize,
    uncertainty_count: usize,
}

#[derive(Debug)]
enum ExportOutcome {
    Written,
    WrittenWithoutMetadata { path: String, error: String },
}

#[derive(Debug)]
enum KnowledgeResult {
    Histories {
        generation: u64,
        append: bool,
        before: Option<KnowledgeCursor>,
        result: Result<Vec<StoredDiagnosticHistory>, String>,
    },
    Cases {
        generation: u64,
        append: bool,
        before: Option<KnowledgeCursor>,
        result: Result<Vec<StoredKnowledgeCase>, String>,
    },
    Exports {
        generation: u64,
        result: Result<Vec<StoredKnowledgeExport>, String>,
    },
    Report {
        generation: u64,
        history_id: i64,
        result: Result<DiagnosticReport, String>,
    },
    Preview {
        generation: u64,
        key: PreviewKey,
        result: Result<CachedPreview, String>,
    },
    HistoryCreated(Result<StoredDiagnosticHistory, String>),
    HistoryUpdated(Result<StoredDiagnosticHistory, String>),
    HistoryDeleted(i64, Result<(), String>),
    OpenedHistory(i64, Result<StoredDiagnosticHistory, String>),
    CaseSaved(Result<StoredKnowledgeCase, String>),
    CaseArchived(Result<StoredKnowledgeCase, String>),
    OpenedCase(i64, Result<StoredKnowledgeCase, String>),
    Exported(Result<ExportOutcome, String>),
    Compared(Result<crate::knowledge_comparison::Comparison, String>),
}

pub(crate) struct KnowledgeCenter {
    storage: SharedStorage,
    tab: KnowledgeTab,
    keyword: String,
    tag_filter: String,
    scenario_filter: String,
    process_filter: Option<DiagnosticProcessReference>,
    process_filter_input: String,
    process_filter_error: Option<String>,
    severity_filter: Option<Severity>,
    time_filter_days: Option<u64>,
    include_archived: bool,
    histories: Vec<StoredDiagnosticHistory>,
    history_has_more: bool,
    history_generation: u64,
    history_loading: bool,
    cases: Vec<StoredKnowledgeCase>,
    cases_has_more: bool,
    cases_generation: u64,
    cases_loading: bool,
    exports: Vec<StoredKnowledgeExport>,
    exports_generation: u64,
    selected_history: Option<i64>,
    selected_case: Option<i64>,
    pinned_history: Option<StoredDiagnosticHistory>,
    pinned_case: Option<StoredKnowledgeCase>,
    pending_delete_history: Option<i64>,
    compare_ids: Vec<i64>,
    comparison: Option<crate::knowledge_comparison::Comparison>,
    report: Option<(i64, DiagnosticReport)>,
    report_generation: u64,
    preview_cache: Option<CachedPreview>,
    preview_pending: Option<PreviewKey>,
    preview_error: Option<(PreviewKey, String)>,
    preview_generation: u64,
    report_template: ReportTemplate,
    report_format: ReportFormat,
    redaction: RedactionOptions,
    output_path: String,
    report_process_filter: String,
    note_edit: String,
    tag_edit: String,
    title_edit: String,
    case_draft_history: Option<i64>,
    case_title: String,
    case_problem: String,
    case_environment: String,
    case_symptoms: String,
    case_process: String,
    case_solution: String,
    case_tags: String,
    confirm_cause: bool,
    confirmed_cause: String,
    status: String,
    pending: Vec<Receiver<KnowledgeResult>>,
}

impl KnowledgeCenter {
    pub(crate) fn new(storage: SharedStorage) -> Self {
        Self {
            storage,
            tab: KnowledgeTab::History,
            keyword: String::new(),
            tag_filter: String::new(),
            scenario_filter: String::new(),
            process_filter: None,
            process_filter_input: String::new(),
            process_filter_error: None,
            severity_filter: None,
            time_filter_days: None,
            include_archived: false,
            histories: Vec::new(),
            history_has_more: false,
            history_generation: 0,
            history_loading: false,
            cases: Vec::new(),
            cases_has_more: false,
            cases_generation: 0,
            cases_loading: false,
            exports: Vec::new(),
            exports_generation: 0,
            selected_history: None,
            selected_case: None,
            pinned_history: None,
            pinned_case: None,
            pending_delete_history: None,
            compare_ids: Vec::new(),
            comparison: None,
            report: None,
            report_generation: 0,
            preview_cache: None,
            preview_pending: None,
            preview_error: None,
            preview_generation: 0,
            report_template: ReportTemplate::SystemOverview,
            report_format: ReportFormat::Markdown,
            redaction: RedactionOptions::default(),
            output_path: String::new(),
            report_process_filter: String::new(),
            note_edit: String::new(),
            tag_edit: String::new(),
            title_edit: String::new(),
            case_draft_history: None,
            case_title: String::new(),
            case_problem: String::new(),
            case_environment: DEFAULT_CASE_ENVIRONMENT.into(),
            case_symptoms: String::new(),
            case_process: String::new(),
            case_solution: String::new(),
            case_tags: String::new(),
            confirm_cause: false,
            confirmed_cause: String::new(),
            status: "搜索会加载已保存的本地记录，不会创建示例案例。".into(),
            pending: Vec::new(),
        }
    }

    pub(crate) fn open_record(&mut self, id: i64, kind: tracelens_assistant::KnowledgeRecordKind) {
        match kind {
            tracelens_assistant::KnowledgeRecordKind::History => {
                self.tab = KnowledgeTab::History;
                self.include_archived = true;
                self.selected_history = Some(id);
                self.pinned_history = None;
                self.pending_delete_history = None;
                self.reset_case_draft_for(Some(id));
                self.title_edit.clear();
                self.note_edit.clear();
                self.tag_edit.clear();
                self.load_report(id);
                let shared = self.storage.clone();
                self.launch(move || {
                    KnowledgeResult::OpenedHistory(
                        id,
                        storage_call(&shared, move |service| service.get_diagnostic_history(id)),
                    )
                });
                self.search();
            }
            tracelens_assistant::KnowledgeRecordKind::Case => {
                self.tab = KnowledgeTab::Cases;
                self.include_archived = true;
                self.selected_case = Some(id);
                self.pinned_case = None;
                self.load_cases_and_exports();
                let shared = self.storage.clone();
                self.launch(move || {
                    KnowledgeResult::OpenedCase(
                        id,
                        storage_call(&shared, move |service| service.get_knowledge_case(id)),
                    )
                });
            }
        }
    }

    pub(crate) fn save_diagnostic(&mut self, task_id: i64, report: DiagnosticReport) {
        let scenario = scenario_display_title(&report.scenario_id);
        let input = NewDiagnosticHistory {
            task_id,
            title: format!("{scenario} · 任务 {task_id}"),
            notes: String::new(),
            tags: Vec::new(),
        };
        let shared = self.storage.clone();
        self.launch(move || {
            let result = storage_call(&shared, move |service| {
                service.create_diagnostic_history_from_report(input, report)
            });
            KnowledgeResult::HistoryCreated(result)
        });
    }

    fn reset_case_fields(&mut self) {
        self.case_title.clear();
        self.case_problem.clear();
        self.case_environment = DEFAULT_CASE_ENVIRONMENT.into();
        self.case_symptoms.clear();
        self.case_process.clear();
        self.case_solution.clear();
        self.case_tags.clear();
        self.confirm_cause = false;
        self.confirmed_cause.clear();
    }

    fn reset_case_draft_for(&mut self, history_id: Option<i64>) {
        self.reset_case_fields();
        self.case_draft_history = history_id;
    }

    fn clear_case_draft_after_save(&mut self) {
        self.reset_case_fields();
        self.case_draft_history = self.selected_history;
    }

    fn case_form_ready(&self, history_id: i64) -> bool {
        self.case_draft_history == Some(history_id)
            && !self.case_title.trim().is_empty()
            && !self.case_problem.trim().is_empty()
    }

    fn select_history_entry(&mut self, entry: &StoredDiagnosticHistory) {
        let changed = self.selected_history != Some(entry.history_id);
        self.selected_history = Some(entry.history_id);
        self.title_edit = entry.title.clone();
        self.note_edit = entry.notes.clone();
        self.tag_edit = entry.tags.join(", ");
        if self
            .pinned_history
            .as_ref()
            .is_some_and(|pinned| pinned.history_id != entry.history_id)
        {
            self.pinned_history = None;
        }
        if changed || self.case_draft_history != Some(entry.history_id) {
            self.pending_delete_history = None;
            self.reset_case_draft_for(Some(entry.history_id));
        }
        self.load_report(entry.history_id);
    }

    fn apply_process_filter_input(&mut self) {
        match parse_process_filter(&self.process_filter_input) {
            Ok(filter) => {
                self.process_filter = filter;
                self.process_filter_error = None;
            }
            Err(error) => {
                self.process_filter = None;
                self.process_filter_error = Some(error);
            }
        }
    }

    fn sync_history_edits(&mut self) {
        let Some(id) = self.selected_history else {
            return;
        };
        let selected = self
            .histories
            .iter()
            .find(|entry| entry.history_id == id)
            .cloned()
            .or_else(|| {
                self.pinned_history
                    .as_ref()
                    .filter(|entry| entry.history_id == id)
                    .cloned()
            });
        if let Some(entry) = selected {
            self.title_edit = entry.title.clone();
            self.note_edit = entry.notes.clone();
            self.tag_edit = entry.tags.join(", ");
        }
    }

    pub(crate) fn render(&mut self, ui: &mut egui::Ui) {
        self.poll();
        ui.heading("知识库");
        ui.label("本地诊断历史与用户整理的案例。规则发现和 AI 推断与用户确认的根因保持分离。");
        ui.horizontal(|ui| {
            for (tab, label) in [
                (KnowledgeTab::History, "诊断历史"),
                (KnowledgeTab::Cases, "案例库"),
                (KnowledgeTab::Compare, "对比"),
                (KnowledgeTab::Reports, "报告与导出"),
            ] {
                if ui.selectable_label(self.tab == tab, label).clicked() {
                    self.tab = tab;
                }
            }
        });
        let cases_tab = self.tab == KnowledgeTab::Cases;
        ui.horizontal(|ui| {
            ui.label("关键词");
            ui.text_edit_singleline(&mut self.keyword);
            ui.label("标签");
            ui.text_edit_singleline(&mut self.tag_filter);
            if !cases_tab {
                ui.label("场景");
                ui.text_edit_singleline(&mut self.scenario_filter);
            }
            ui.checkbox(&mut self.include_archived, "包含已归档");
            if ui.button("搜索本地记录").clicked() {
                if !cases_tab && let Some(error) = &self.process_filter_error {
                    self.status = error.clone();
                } else {
                    self.search();
                }
            }
        });
        if cases_tab {
            ui.small("关键词、标签、时间和归档筛选适用于已保存的案例。场景、严重程度和进程筛选仅适用于诊断历史。");
        }
        ui.horizontal(|ui| {
            if !cases_tab {
                egui::ComboBox::from_id_salt("knowledge-severity-filter")
                    .selected_text(self.severity_filter.map_or("所有严重程度", |severity| {
                        match severity {
                            Severity::Informational => "信息",
                            Severity::Warning => "警告",
                            Severity::High => "高",
                        }
                    }))
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut self.severity_filter, None, "所有严重程度");
                        for (severity, label) in [
                            (Severity::Informational, "信息"),
                            (Severity::Warning, "警告"),
                            (Severity::High, "高"),
                        ] {
                            ui.selectable_value(&mut self.severity_filter, Some(severity), label);
                        }
                    });
            }
            egui::ComboBox::from_id_salt("knowledge-time-filter")
                .selected_text(self.time_filter_days.map_or("全部时间", |days| match days {
                    1 => "最近 1 天",
                    7 => "最近 7 天",
                    30 => "最近 30 天",
                    _ => "最近 365 天",
                }))
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut self.time_filter_days, None, "全部时间");
                    for (days, label) in [
                        (1, "最近 1 天"),
                        (7, "最近 7 天"),
                        (30, "最近 30 天"),
                        (365, "最近 365 天"),
                    ] {
                        ui.selectable_value(&mut self.time_filter_days, Some(days), label);
                    }
                });
            if !cases_tab {
                let process_options = self
                    .report
                    .as_ref()
                    .map(|(_, report)| {
                        let mut options = report
                            .cases
                            .iter()
                            .flat_map(|case| case.affected_processes.iter().cloned())
                            .collect::<Vec<_>>();
                        options.sort();
                        options.dedup();
                        options
                    })
                    .unwrap_or_default();
                let previous_process = self.process_filter.clone();
                egui::ComboBox::from_id_salt("knowledge-process-filter")
                    .selected_text(self.process_filter.as_ref().map_or_else(
                        || "所有进程实例".to_owned(),
                        |process| format!("PID {} · {}", process.pid, process.process_instance_id),
                    ))
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut self.process_filter, None, "所有进程实例");
                        for process in process_options {
                            ui.selectable_value(
                                &mut self.process_filter,
                                Some(process.clone()),
                                format!("PID {} · {}", process.pid, process.process_instance_id),
                            );
                        }
                    });
                if self.process_filter != previous_process {
                    self.process_filter_input = self
                        .process_filter
                        .as_ref()
                        .map(format_process_filter)
                        .unwrap_or_default();
                    self.process_filter_error = None;
                }
            }
        });
        if !cases_tab {
            ui.horizontal(|ui| {
                ui.label("进程筛选（session_id | process_instance_id | pid）");
                if ui
                    .add(
                        egui::TextEdit::singleline(&mut self.process_filter_input)
                            .desired_width(320.0)
                            .hint_text("可选，例如 1 | process:1:42 | 1337"),
                    )
                    .changed()
                {
                    self.apply_process_filter_input();
                }
                if let Some(error) = &self.process_filter_error {
                    ui.colored_label(ui.visuals().warn_fg_color, error);
                }
            });
        }
        ui.separator();
        match self.tab {
            KnowledgeTab::History => self.render_history(ui),
            KnowledgeTab::Cases => self.render_cases(ui),
            KnowledgeTab::Compare => self.render_compare(ui),
            KnowledgeTab::Reports => self.render_reports(ui),
        }
        ui.separator();
        ui.small(&self.status);
    }

    fn search(&mut self) {
        self.histories.clear();
        self.history_has_more = false;
        self.cases.clear();
        self.cases_has_more = false;
        self.load_history_page(None, false);
        self.load_case_page(None, false);
        self.load_exports();
    }

    fn load_history_page(&mut self, before: Option<KnowledgeCursor>, append: bool) {
        if append && self.history_loading {
            return;
        }
        let generation = if append {
            self.history_generation
        } else {
            self.history_generation = self.history_generation.wrapping_add(1);
            self.history_generation
        };
        self.history_loading = true;
        let shared = self.storage.clone();
        let keyword = nonempty(&self.keyword);
        let tag = nonempty(&self.tag_filter);
        let scenario_id = nonempty(&self.scenario_filter);
        let process = self.process_filter.clone();
        let severity = self.severity_filter;
        let end = self.time_filter_days.map(|_| SystemTime::now());
        let start = self.time_filter_days.and_then(|days| {
            SystemTime::now()
                .checked_sub(std::time::Duration::from_secs(days.saturating_mul(86_400)))
        });
        let include_archived = self.include_archived;
        let launched = self.launch(move || {
            let query = DiagnosticHistoryQuery {
                start,
                end,
                process,
                severity,
                scenario_id,
                keyword: keyword.clone(),
                tag: tag.clone(),
                before,
                include_archived,
                limit: KNOWLEDGE_PAGE_SIZE + 1,
                ..DiagnosticHistoryQuery::default()
            };
            let histories = storage_call(&shared, move |service| {
                service.search_diagnostic_history(query)
            });
            KnowledgeResult::Histories {
                generation,
                append,
                before,
                result: histories,
            }
        });
        if !launched {
            self.history_loading = false;
        }
    }

    fn load_case_page(&mut self, before: Option<KnowledgeCursor>, append: bool) {
        if append && self.cases_loading {
            return;
        }
        let generation = if append {
            self.cases_generation
        } else {
            self.cases_generation = self.cases_generation.wrapping_add(1);
            self.cases_generation
        };
        self.cases_loading = true;
        let shared = self.storage.clone();
        let keyword = nonempty(&self.keyword);
        let tag = nonempty(&self.tag_filter);
        let end = self.time_filter_days.map(|_| SystemTime::now());
        let start = self.time_filter_days.and_then(|days| {
            SystemTime::now()
                .checked_sub(std::time::Duration::from_secs(days.saturating_mul(86_400)))
        });
        let include_archived = self.include_archived;
        let launched = self.launch(move || {
            let query = KnowledgeCaseQuery {
                keyword,
                tag,
                start,
                end,
                before,
                include_archived,
                limit: KNOWLEDGE_PAGE_SIZE + 1,
            };
            KnowledgeResult::Cases {
                generation,
                append,
                before,
                result: storage_call(&shared, move |service| {
                    service.search_knowledge_cases(query)
                }),
            }
        });
        if !launched {
            self.cases_loading = false;
        }
    }

    fn load_cases_and_exports(&mut self) {
        self.cases.clear();
        self.cases_has_more = false;
        self.load_case_page(None, false);
        self.load_exports();
    }

    fn load_exports(&mut self) {
        self.exports_generation = self.exports_generation.wrapping_add(1);
        let generation = self.exports_generation;
        let shared = self.storage.clone();
        self.launch(move || KnowledgeResult::Exports {
            generation,
            result: storage_call(&shared, |service| {
                service.list_knowledge_exports(None, KNOWLEDGE_PAGE_SIZE)
            }),
        });
    }

    fn render_history(&mut self, ui: &mut egui::Ui) {
        ui.columns(2, |columns| {
            columns[0].label(format!("{} 条已保存诊断，每页 50 条", self.histories.len()));
            let mut displayed = self.histories.clone();
            if let Some(pinned) = self.pinned_history.clone()
                && self.selected_history == Some(pinned.history_id)
                && !displayed.iter().any(|entry| entry.history_id == pinned.history_id)
            {
                displayed.insert(0, pinned);
            }
            egui::ScrollArea::vertical().id_salt("knowledge-history-list").show(&mut columns[0], |ui| {
                for entry in displayed {
                    ui.horizontal(|ui| {
                        if ui.selectable_label(self.selected_history == Some(entry.history_id), format!("{} · {}", entry.title, entry.case_type_label())).clicked() {
                            self.select_history_entry(&entry);
                        }
                        if ui.small_button(if self.compare_ids.contains(&entry.history_id) { "✓" } else { "+" }).on_hover_text("选择以进行对比").clicked() {
                            if self.compare_ids.contains(&entry.history_id) { self.compare_ids.retain(|id| *id != entry.history_id); }
                            else if self.compare_ids.len() < crate::knowledge_comparison::MAX_RECORDS { self.compare_ids.push(entry.history_id); }
                        }
                    });
                    ui.small(format!("任务 {} · {:?} · {:?} · 算法 {}{}", entry.task_id, entry.severity, entry.start, entry.algorithm_version, if entry.archived { " · 已归档" } else { "" }));
                }
            });
            if self.history_has_more
                && columns[0]
                    .add_enabled(!self.history_loading, egui::Button::new("加载更早的诊断"))
                    .clicked()
            {
                let before = self.histories.last().map(StoredDiagnosticHistory::cursor);
                self.load_history_page(before, true);
            }
            columns[1].label("记录详情");
            let selected_entry = self.selected_history.and_then(|id| {
                self.histories
                    .iter()
                    .find(|entry| entry.history_id == id)
                    .cloned()
                    .or_else(|| {
                        self.pinned_history
                            .as_ref()
                            .filter(|entry| entry.history_id == id)
                            .cloned()
                    })
            });
            if let Some(entry) = selected_entry {
                columns[1].text_edit_singleline(&mut self.title_edit);
                columns[1].text_edit_multiline(&mut self.note_edit);
                columns[1].horizontal(|ui| {
                    ui.label("标签（以逗号分隔）");
                    ui.text_edit_singleline(&mut self.tag_edit);
                });
                if columns[1].button("保存标题、备注和标签").clicked() {
                    let shared = self.storage.clone();
                    let update = UpdateDiagnosticHistory { history_id: entry.history_id, title: self.title_edit.clone(), notes: self.note_edit.clone(), tags: parse_tags(&self.tag_edit), archived: entry.archived };
                    self.launch(move || KnowledgeResult::HistoryUpdated(storage_call(&shared, move |service| service.update_diagnostic_history(update))));
                }
                columns[1].horizontal(|ui| {
                    if ui.button(if entry.archived { "取消归档" } else { "归档" }).clicked() {
                        let shared = self.storage.clone();
                        let update = UpdateDiagnosticHistory { history_id: entry.history_id, title: entry.title.clone(), notes: entry.notes.clone(), tags: entry.tags.clone(), archived: !entry.archived };
                        self.launch(move || KnowledgeResult::HistoryUpdated(storage_call(&shared, move |service| service.update_diagnostic_history(update))));
                    }
                    if self.pending_delete_history != Some(entry.history_id)
                        && ui.button("删除历史记录").clicked()
                    {
                        self.pending_delete_history = Some(entry.history_id);
                        self.status = format!(
                            "请查看警告并确认删除历史元数据 #{}。",
                            entry.history_id
                        );
                    }
                });
                if self.pending_delete_history == Some(entry.history_id) {
                    let linked_cases = self
                        .cases
                        .iter()
                        .filter(|case| case.history_id == Some(entry.history_id))
                        .count();
                    columns[1].colored_label(
                        columns[1].visuals().warn_fg_color,
                        format!(
                            "确认删除历史元数据 #{}。有 {linked_cases} 个已加载案例关联到此记录。若该记录仍被案例或导出引用，将仅归档并保留已保存的报告快照；否则删除元数据。源诊断任务和原始证据始终保留。",
                            entry.history_id
                        ),
                    );
                    columns[1].horizontal(|ui| {
                        if ui.button("确认删除历史记录").clicked() {
                            let shared = self.storage.clone();
                            let id = entry.history_id;
                            self.pending_delete_history = None;
                            self.launch(move || KnowledgeResult::HistoryDeleted(id, storage_call(&shared, move |service| service.delete_diagnostic_history(id))));
                        }
                        if ui.button("取消删除").clicked() {
                            self.pending_delete_history = None;
                            self.status = "已取消删除。".into();
                        }
                    });
                }
                self.render_case_form(&mut columns[1], &entry);
                self.render_report_preview(&mut columns[1], entry.history_id);
            } else {
                columns[1].label("请选择一条已保存的诊断。打开“诊断”并选择“保存到知识库”以创建记录。");
            }
        });
    }

    fn render_case_form(&mut self, ui: &mut egui::Ui, history: &StoredDiagnosticHistory) {
        ui.collapsing("保存知识案例", |ui| {
            ui.small(format!(
                "目标已保存诊断 #{} · {}",
                history.history_id, history.title
            ));
            if self.case_draft_history != Some(history.history_id) {
                ui.colored_label(
                    ui.visuals().warn_fg_color,
                    "该案例草稿不属于所选诊断。请重新选择诊断以开始匹配的草稿。",
                );
            }
            ui.text_edit_singleline(&mut self.case_title);
            ui.label("问题描述");
            ui.text_edit_multiline(&mut self.case_problem);
            ui.label("环境");
            ui.text_edit_multiline(&mut self.case_environment);
            ui.label("观察到的症状");
            ui.text_edit_multiline(&mut self.case_symptoms);
            ui.label("诊断过程与解决方案");
            ui.text_edit_multiline(&mut self.case_process);
            ui.text_edit_multiline(&mut self.case_solution);
            ui.text_edit_singleline(&mut self.case_tags);
            ui.checkbox(&mut self.confirm_cause, "我明确确认此案例的根因");
            if self.confirm_cause {
                ui.text_edit_multiline(&mut self.confirmed_cause);
                ui.small("仅此处输入的文字会作为用户确认的根因保存。现有的规则和 AI 候选项保留其原始来源标签。");
            }
            let ready = self.case_form_ready(history.history_id);
            if ui.add_enabled(ready, egui::Button::new("从该诊断保存案例")).clicked() {
                let input = NewKnowledgeCase {
                    history_id: history.history_id,
                    title: self.case_title.trim().to_owned(),
                    problem_description: self.case_problem.trim().to_owned(),
                    environment: self.case_environment.trim().to_owned(),
                    symptoms: self.case_symptoms.trim().to_owned(),
                    diagnostic_process: self.case_process.trim().to_owned(),
                    solution: self.case_solution.trim().to_owned(),
                    tags: parse_tags(&self.case_tags),
                    confirmation: (self.confirm_cause && !self.confirmed_cause.trim().is_empty()).then(|| UserConfirmedCause {
                        description: self.confirmed_cause.trim().to_owned(),
                        confirmed_at: SystemTime::now(),
                    }),
                };
                let shared = self.storage.clone();
                self.launch(move || KnowledgeResult::CaseSaved(storage_call(&shared, move |service| service.save_knowledge_case(input))));
            }
        });
    }

    fn render_cases(&mut self, ui: &mut egui::Ui) {
        ui.label(format!(
            "{} 个本地案例。未经确认的推断仍为候选项，绝不会被改写为已确认事实。",
            self.cases.len()
        ));
        let mut displayed = self.cases.clone();
        if let Some(pinned) = self.pinned_case.clone()
            && self.selected_case == Some(pinned.case_id)
            && !displayed.iter().any(|case| case.case_id == pinned.case_id)
        {
            displayed.insert(0, pinned);
        }
        egui::ScrollArea::vertical()
            .id_salt("knowledge-case-list")
            .show(ui, |ui| {
                for case in displayed {
                    ui.group(|ui| {
                        let title = format!(
                            "{} · 案例 {} · 任务 {}",
                            case.title, case.case_id, case.task_id
                        );
                        if ui
                            .selectable_label(self.selected_case == Some(case.case_id), title)
                            .clicked()
                        {
                            self.selected_case = Some(case.case_id);
                            if self
                                .pinned_case
                                .as_ref()
                                .is_some_and(|pinned| pinned.case_id != case.case_id)
                            {
                                self.pinned_case = None;
                            }
                        }
                        ui.label(&case.problem_description);
                        ui.small(format!("环境 · {}", case.environment));
                        ui.small(format!("症状 · {}", case.symptoms));
                        ui.small(format!("诊断过程 · {}", case.diagnostic_process));
                        ui.small(format!("解决方案 · {}", case.solution));
                        if let Some(cause) = &case.confirmation {
                            ui.label(format!("用户确认的根因 · {}", cause.description));
                        } else {
                            ui.label("未保存用户确认的根因。");
                        }
                        for candidate in &case.observed_candidates {
                            ui.small(format!(
                                "{:?} 候选 · {} · {} 条证据引用",
                                candidate.origin,
                                candidate.description,
                                candidate.evidence.len()
                            ));
                        }
                        if case.evidence_truncated {
                            if case.history_id.is_some() {
                                ui.colored_label(
                                    ui.visuals().warn_fg_color,
                                    "建立索引时证据引用已被截断。请打开源历史查看完整报告。",
                                );
                            } else {
                                ui.colored_label(
                                    ui.visuals().warn_fg_color,
                                    "建立索引时证据引用已被截断。关联的源历史已不可用。",
                                );
                            }
                        }
                        if case.candidates_truncated {
                            ui.colored_label(
                                ui.visuals().warn_fg_color,
                                "建立索引时候选根因数量超过上限，部分候选项未保存。",
                            );
                        }
                        ui.small(format!("标签 · {}", case.tags.join(", ")));
                        if let Some(history_id) = case.history_id
                            && ui.button("打开源诊断").clicked()
                        {
                            self.open_record(
                                history_id,
                                tracelens_assistant::KnowledgeRecordKind::History,
                            );
                        }
                        if ui
                            .button(if case.archived {
                                "恢复案例"
                            } else {
                                "归档案例"
                            })
                            .clicked()
                        {
                            let shared = self.storage.clone();
                            let id = case.case_id;
                            let archived = !case.archived;
                            self.launch(move || {
                                KnowledgeResult::CaseArchived(storage_call(
                                    &shared,
                                    move |service| service.archive_knowledge_case(id, archived),
                                ))
                            });
                        }
                    });
                }
            });
        if self.cases_has_more
            && ui
                .add_enabled(!self.cases_loading, egui::Button::new("加载更早的案例"))
                .clicked()
        {
            let before = self.cases.last().map(StoredKnowledgeCase::cursor);
            self.load_case_page(before, true);
        }
    }

    fn render_compare(&mut self, ui: &mut egui::Ui) {
        ui.label(format!(
            "已选择 {} 条 · 最多 {} 条。对比使用已保存的任务元数据，绝不假定不同录制可相互比较。",
            self.compare_ids.len(),
            crate::knowledge_comparison::MAX_RECORDS
        ));
        if ui.button("对比所选诊断").clicked() {
            self.load_comparison();
        }
        for history in &self.histories {
            if self.compare_ids.contains(&history.history_id) {
                ui.label(format!(
                    "{} · 任务 {} · {} · {:?}",
                    history.title, history.task_id, history.scenario_id, history.severity
                ));
            }
        }
        ui.separator();
        ui.label("对比条件");
        ui.label("要求源录制 ID、分析时间窗口、场景与规则版本完全一致，且源覆盖完整一致。当前数据结构不持久化主机标识、采集配置或声明的指标采样节奏，因此不提供跨录制的数值对比。");
        if let Some(comparison) = &self.comparison {
            ui.label("对比结果");
            for (record, count) in comparison.records.iter().zip(&comparison.anomaly_matches) {
                ui.label(format!("{} · {} 条匹配的规则观察", record.title, count));
            }
            for limitation in &comparison.limitations {
                ui.colored_label(ui.visuals().warn_fg_color, limitation);
            }
            if comparison.anomaly_matches.is_empty() && comparison.limitations.is_empty() {
                ui.label("未生成数值对比。报告中不包含兼容的指标序列。");
            }
        }
    }

    fn load_comparison(&mut self) {
        if self.compare_ids.len() < 2 {
            self.status = "请至少选择两条诊断记录。".into();
            return;
        }
        let selected = self
            .compare_ids
            .iter()
            .filter_map(|id| {
                self.histories
                    .iter()
                    .find(|entry| entry.history_id == *id)
                    .cloned()
            })
            .collect::<Vec<_>>();
        if selected.len() != self.compare_ids.len() {
            self.status = "部分所选历史记录尚未加载。请重新搜索记录。".into();
            return;
        }
        self.comparison = None;
        let task_ids = selected
            .iter()
            .map(|entry| entry.task_id)
            .collect::<Vec<_>>();
        let shared = self.storage.clone();
        self.launch(move || {
            let mut tasks = Vec::with_capacity(task_ids.len());
            for id in task_ids {
                match storage_call(&shared, move |service| service.get_diagnostic_task(id)) {
                    Ok(task) => tasks.push(task),
                    Err(error) => return KnowledgeResult::Compared(Err(error)),
                }
            }
            KnowledgeResult::Compared(Ok(crate::knowledge_comparison::compare(selected, &tasks)))
        });
        self.status = "正在后台对比已保存任务的来源信息与有界规则输出。".into();
    }

    fn render_reports(&mut self, ui: &mut egui::Ui) {
        ui.label("报告模板");
        egui::ComboBox::from_id_salt("knowledge-template")
            .selected_text(self.report_template.label())
            .show_ui(ui, |ui| {
                for template in ReportTemplate::ALL {
                    ui.selectable_value(&mut self.report_template, template, template.label());
                }
            });
        egui::ComboBox::from_id_salt("knowledge-format")
            .selected_text(self.report_format.label())
            .show_ui(ui, |ui| {
                for format in ReportFormat::ALL {
                    ui.selectable_value(&mut self.report_format, format, format.label());
                }
            });
        ui.checkbox(&mut self.redaction.redact_usernames, "脱敏用户名");
        ui.checkbox(&mut self.redaction.redact_paths, "脱敏文件路径");
        ui.checkbox(&mut self.redaction.redact_addresses, "脱敏 IP 地址");
        ui.checkbox(&mut self.redaction.redact_command_lines, "脱敏命令行");
        ui.checkbox(&mut self.redaction.include_process_details, "包含进程详情");
        ui.label("允许的进程实例 ID（以逗号分隔，可选）");
        ui.text_edit_singleline(&mut self.report_process_filter);
        self.redaction.allowed_process_ids =
            nonempty(&self.report_process_filter).map(|value| parse_tags(&value));
        if ui.button("刷新所选历史的报告预览").clicked()
            && let Some(id) = self.selected_history
        {
            self.load_report(id);
        }
        if let Some(id) = self.selected_history {
            self.render_report_preview(ui, id);
        } else {
            ui.label("请先选择一条诊断历史记录。");
        }
        ui.separator();
        ui.label("导出历史");
        for export in &self.exports {
            ui.small(format!(
                "{} · {} · 已脱敏={} · {:?}",
                export.template, export.format, export.redacted, export.created_at
            ));
        }
    }

    fn render_report_preview(&mut self, ui: &mut egui::Ui, history_id: i64) {
        let Some((loaded_id, report)) = self.report.as_ref() else {
            ui.label("加载中，或暂无已保存的 P15 报告。");
            return;
        };
        if *loaded_id != history_id {
            ui.label("正在加载已保存的诊断报告…");
            return;
        }
        let report = report.clone();
        let options_key = format!(
            "{}:{}:{}:{}:{}:{:?}",
            self.redaction.redact_usernames,
            self.redaction.redact_paths,
            self.redaction.redact_addresses,
            self.redaction.redact_command_lines,
            self.redaction.include_process_details,
            self.redaction.allowed_process_ids
        );
        let key = PreviewKey {
            history_id,
            template: self.report_template,
            options_key,
        };
        let cache_matches = self
            .preview_cache
            .as_ref()
            .is_some_and(|cached| cached.key == key);
        if !cache_matches {
            if self.preview_pending.as_ref() == Some(&key) {
                ui.label("正在渲染经隐私审查的报告预览…");
                return;
            }
            if let Some((error_key, error)) = &self.preview_error
                && error_key == &key
            {
                ui.colored_label(ui.visuals().error_fg_color, error);
                return;
            }
            self.preview_generation = self.preview_generation.wrapping_add(1);
            let generation = self.preview_generation;
            let template = self.report_template;
            let options = self.redaction.clone();
            let worker_key = key.clone();
            let launched = self.launch(move || {
                let result = document_from_report(&report, template)
                    .map(|document| {
                        let preview = ReportPreview::new(&document, &options);
                        let markdown = preview.markdown();
                        let excerpt_truncated = markdown.chars().count() > PREVIEW_EXCERPT_CHARS;
                        let markdown_excerpt =
                            markdown.chars().take(PREVIEW_EXCERPT_CHARS).collect();
                        CachedPreview {
                            key: worker_key.clone(),
                            preview: std::sync::Arc::new(preview),
                            markdown_excerpt,
                            excerpt_truncated,
                            finding_count: document.findings.len(),
                            evidence_count: document.evidence.len(),
                            uncertainty_count: document.uncertainties.len(),
                        }
                    })
                    .map_err(|error| format!("报告模型错误：{error}"));
                KnowledgeResult::Preview {
                    generation,
                    key: worker_key,
                    result,
                }
            });
            if launched {
                self.preview_pending = Some(key);
                self.preview_error = None;
            } else {
                self.preview_pending = None;
                self.preview_error = Some((key, self.status.clone()));
            }
            ui.label("正在渲染经隐私审查的报告预览…");
            return;
        }
        let Some(cached) = self
            .preview_cache
            .as_ref()
            .filter(|cached| cached.key == key)
        else {
            return;
        };
        let preview = std::sync::Arc::clone(&cached.preview);
        let markdown_excerpt = cached.markdown_excerpt.clone();
        let excerpt_truncated = cached.excerpt_truncated;
        let finding_count = cached.finding_count;
        let evidence_count = cached.evidence_count;
        let uncertainty_count = cached.uncertainty_count;
        let redacted_categories = preview.privacy().redacted.clone();
        let retained_categories = preview.privacy().retained.clone();
        ui.group(|ui| {
            ui.label(format!(
                "隐私预览 · 已脱敏字段 {:?} · 保留字段 {:?}",
                redacted_categories, retained_categories
            ));
            ui.small(tracelens_export::ReportPrivacy::limitations());
            ui.label("导出内容可能包含");
            ui.label(format!(
                "{} 项发现，{} 条证据引用，{} 条不确定性说明",
                finding_count, evidence_count, uncertainty_count
            ));
            egui::ScrollArea::vertical()
                .max_height(120.0)
                .show(ui, |ui| {
                    ui.monospace(&markdown_excerpt);
                    if excerpt_truncated {
                        ui.small("预览节选限制为 12,000 个字符。导出使用完整的已脱敏报告。");
                    }
                });
            ui.label("目标路径（仅限新文件）");
            ui.text_edit_singleline(&mut self.output_path);
            if ui
                .add_enabled(
                    !self.output_path.trim().is_empty(),
                    egui::Button::new(format!("导出 {}", self.report_format.extension())),
                )
                .clicked()
            {
                let path = std::path::PathBuf::from(self.output_path.trim());
                let format = self.report_format;
                let template = self.report_template;
                let redacted = !preview.privacy().redacted.is_empty();
                let shared = self.storage.clone();
                self.launch(move || {
                    let display_path = path.display().to_string();
                    if let Err(error) = export_report_to_file(&preview, format, &path) {
                        return KnowledgeResult::Exported(Err(error));
                    }
                    let input = export_metadata_input(Some(history_id), template, format, redacted);
                    match storage_call(&shared, move |service| {
                        service.record_knowledge_export(input)
                    }) {
                        Ok(_) => KnowledgeResult::Exported(Ok(ExportOutcome::Written)),
                        Err(error) => {
                            KnowledgeResult::Exported(Ok(ExportOutcome::WrittenWithoutMetadata {
                                path: display_path,
                                error,
                            }))
                        }
                    }
                });
            }
        });
    }

    fn load_report(&mut self, history_id: i64) {
        self.report = None;
        self.preview_cache = None;
        self.preview_pending = None;
        self.preview_error = None;
        self.preview_generation = self.preview_generation.wrapping_add(1);
        self.report_generation = self.report_generation.wrapping_add(1);
        let generation = self.report_generation;
        let shared = self.storage.clone();
        let launched = self.launch(move || KnowledgeResult::Report {
            generation,
            history_id,
            result: storage_call(&shared, move |service| {
                service.get_diagnostic_history_report(history_id)
            }),
        });
        let _ = launched;
    }

    fn launch(&mut self, operation: impl FnOnce() -> KnowledgeResult + Send + 'static) -> bool {
        if self.pending.len() >= 16 {
            self.status = "知识库后台任务已达 16 个的上限。请等待结果后再提交新请求。".into();
            return false;
        }
        let (sender, receiver) = mpsc::channel();
        match thread::Builder::new()
            .name("tracelens-knowledge-query".into())
            .spawn(move || {
                let _ = sender.send(operation());
            }) {
            Ok(_worker) => {
                self.pending.push(receiver);
                true
            }
            Err(error) => {
                self.status = format!("无法启动后台任务：{error}");
                false
            }
        }
    }

    fn poll(&mut self) {
        let mut index = 0;
        while index < self.pending.len() {
            match self.pending[index].try_recv() {
                Ok(result) => {
                    self.pending.swap_remove(index);
                    self.handle_result(result);
                }
                Err(mpsc::TryRecvError::Empty) => index += 1,
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.pending.swap_remove(index);
                    self.status = "后台任务已结束但未返回结果。".into();
                }
            }
        }
    }

    fn handle_result(&mut self, result: KnowledgeResult) {
        match result {
            KnowledgeResult::Histories {
                generation,
                append,
                before,
                result,
            } => {
                if generation != self.history_generation {
                    return;
                }
                self.history_loading = false;
                match result {
                    Ok(mut rows) => {
                        let has_more = rows.len() > KNOWLEDGE_PAGE_SIZE;
                        rows.truncate(KNOWLEDGE_PAGE_SIZE);
                        if append {
                            let current_last =
                                self.histories.last().map(StoredDiagnosticHistory::cursor);
                            if before.is_none() || current_last != before {
                                return;
                            }
                            self.histories.extend(rows);
                        } else {
                            self.histories = rows;
                            self.sync_history_edits();
                        }
                        self.history_has_more = has_more;
                        self.status =
                            format!("已加载 {} 条本地诊断历史记录。", self.histories.len());
                    }
                    Err(error) => self.status = error,
                }
            }
            KnowledgeResult::Cases {
                generation,
                append,
                before,
                result,
            } => {
                if generation != self.cases_generation {
                    return;
                }
                self.cases_loading = false;
                match result {
                    Ok(mut rows) => {
                        let has_more = rows.len() > KNOWLEDGE_PAGE_SIZE;
                        rows.truncate(KNOWLEDGE_PAGE_SIZE);
                        if append {
                            let current_last = self.cases.last().map(StoredKnowledgeCase::cursor);
                            if before.is_none() || current_last != before {
                                return;
                            }
                            self.cases.extend(rows);
                        } else {
                            self.cases = rows;
                        }
                        self.cases_has_more = has_more;
                    }
                    Err(error) => self.status = error,
                }
            }
            KnowledgeResult::Exports { generation, result } => {
                if generation != self.exports_generation {
                    return;
                }
                match result {
                    Ok(rows) => self.exports = rows,
                    Err(error) => self.status = error,
                }
            }
            KnowledgeResult::Report {
                generation,
                history_id,
                result,
            } => {
                if generation != self.report_generation || self.selected_history != Some(history_id)
                {
                    return;
                }
                match result {
                    Ok(report) => self.report = Some((history_id, report)),
                    Err(error) => self.status = error,
                }
            }
            KnowledgeResult::Preview {
                generation,
                key,
                result,
            } => {
                if generation != self.preview_generation
                    || self.preview_pending.as_ref() != Some(&key)
                {
                    return;
                }
                self.preview_pending = None;
                match result {
                    Ok(cached) => {
                        self.preview_cache = Some(cached);
                        self.preview_error = None;
                    }
                    Err(error) => {
                        self.preview_cache = None;
                        self.preview_error = Some((key, error));
                    }
                }
            }
            KnowledgeResult::HistoryCreated(Ok(history)) => {
                self.status = format!("已保存诊断历史 {}。", history.history_id);
                let id = history.history_id;
                self.selected_history = Some(id);
                self.pinned_history = Some(history.clone());
                self.pending_delete_history = None;
                self.title_edit = history.title.clone();
                self.note_edit = history.notes.clone();
                self.tag_edit = history.tags.join(", ");
                self.reset_case_draft_for(Some(id));
                self.load_report(id);
                self.search();
            }
            KnowledgeResult::HistoryUpdated(Ok(history)) => {
                self.status = format!("已更新诊断历史 {}。", history.history_id);
                let id = history.history_id;
                if self.selected_history == Some(id)
                    || self
                        .pinned_history
                        .as_ref()
                        .is_some_and(|pinned| pinned.history_id == id)
                {
                    self.pinned_history = Some(history.clone());
                }
                if self.selected_history == Some(id) {
                    self.title_edit = history.title;
                    self.note_edit = history.notes;
                    self.tag_edit = history.tags.join(", ");
                }
                self.search();
            }
            KnowledgeResult::HistoryDeleted(id, Ok(())) => {
                self.histories.retain(|row| row.history_id != id);
                if self
                    .pinned_history
                    .as_ref()
                    .is_some_and(|pinned| pinned.history_id == id)
                {
                    self.pinned_history = None;
                }
                self.pending_delete_history = None;
                if self.selected_history == Some(id) {
                    self.selected_history = None;
                    self.report = None;
                    self.report_generation = self.report_generation.wrapping_add(1);
                    self.preview_cache = None;
                    self.preview_pending = None;
                    self.preview_error = None;
                    self.preview_generation = self.preview_generation.wrapping_add(1);
                    self.reset_case_draft_for(None);
                    self.title_edit.clear();
                    self.note_edit.clear();
                    self.tag_edit.clear();
                }
                self.status = format!(
                    "已处理历史元数据 {id}。若存在关联案例或导出，记录已归档并保留报告快照；否则已删除元数据。源任务和原始证据保持不变，关联案例保留其元数据。"
                );
                self.load_cases_and_exports();
            }
            KnowledgeResult::OpenedHistory(id, Ok(history)) => {
                if self.selected_history == Some(id) {
                    self.title_edit = history.title.clone();
                    self.note_edit = history.notes.clone();
                    self.tag_edit = history.tags.join(", ");
                    self.pinned_history = Some(history);
                }
            }
            KnowledgeResult::OpenedCase(id, Ok(case)) => {
                if self.selected_case == Some(id) {
                    self.pinned_case = Some(case);
                }
            }
            KnowledgeResult::CaseSaved(Ok(case)) => {
                self.status = format!("已保存案例 {}。规则和 AI 候选项仍未确认。", case.case_id);
                if self.case_draft_history == case.history_id {
                    self.clear_case_draft_after_save();
                }
                self.load_cases_and_exports();
            }
            KnowledgeResult::CaseArchived(Ok(case)) => {
                self.status = if case.archived {
                    format!("已归档案例 {}。", case.case_id)
                } else {
                    format!("已恢复案例 {}。", case.case_id)
                };
                if self
                    .pinned_case
                    .as_ref()
                    .is_some_and(|pinned| pinned.case_id == case.case_id)
                {
                    self.pinned_case = Some(case);
                }
                self.load_cases_and_exports();
            }
            KnowledgeResult::Exported(Ok(ExportOutcome::Written)) => {
                self.status = "报告已导出。导出元数据已在本地记录。".into();
                self.load_exports();
            }
            KnowledgeResult::Exported(Ok(ExportOutcome::WrittenWithoutMetadata {
                path,
                error,
            })) => {
                self.status = format!("报告已写入 {path}，但无法保存本地导出历史记录：{error}");
                self.load_exports();
            }
            KnowledgeResult::Exported(Err(error)) => self.status = error,
            KnowledgeResult::Compared(Ok(comparison)) => {
                self.status = "对比已完成。当无法确认录制可比性时，不提供数值指标差异。".into();
                self.comparison = Some(comparison);
            }
            KnowledgeResult::HistoryCreated(Err(error))
            | KnowledgeResult::HistoryUpdated(Err(error))
            | KnowledgeResult::HistoryDeleted(_, Err(error))
            | KnowledgeResult::OpenedHistory(_, Err(error))
            | KnowledgeResult::CaseSaved(Err(error))
            | KnowledgeResult::CaseArchived(Err(error))
            | KnowledgeResult::OpenedCase(_, Err(error))
            | KnowledgeResult::Compared(Err(error)) => self.status = error,
        }
    }
}

fn storage_call<T: Send + 'static>(
    shared: &SharedStorage,
    create: impl FnOnce(
        &StorageService,
    ) -> Result<
        Receiver<Result<T, tracelens_storage::StorageError>>,
        tracelens_storage::StorageError,
    >,
) -> Result<T, String> {
    let reply = {
        let guard = shared
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let service = guard.as_ref().ok_or_else(|| "存储尚未就绪。".to_owned())?;
        create(service).map_err(|error| error.to_string())?
    };
    reply
        .recv()
        .map_err(|error| format!("存储回复失败：{error}"))?
        .map_err(|error| error.to_string())
}

fn document_from_report(
    report: &DiagnosticReport,
    template: ReportTemplate,
) -> Result<ReportDocument, tracelens_export::ReportError> {
    let mut document = ReportDocument::new(
        template,
        SystemTime::now(),
        report.interval.start,
        report.interval.end,
    )?;
    document.title = format!("TraceLens 诊断报告 · {}", report.scenario_id);
    document
        .environment
        .push("主机标识和 Windows 构建版本未随此诊断任务持久化。".into());
    document.data_sources.push(format!(
        "分析算法 {} · 数据结构版本 {}",
        report.algorithm_version, report.schema_version
    ));
    let mut matched_cases = 0usize;
    let mut excluded_case_types = Vec::new();
    for case in &report.cases {
        if !template_includes_case(template, &case.case_type) {
            excluded_case_types.push(format!("{:?}", case.case_type));
            continue;
        }
        matched_cases += 1;
        for source in &case.source_coverage {
            document.data_sources.push(format!(
                "{:?} · {:?} · {} 行 · 丢失 {} · 查询上限 {}",
                source.source,
                source.state,
                source.observed_records,
                source.losses_reported,
                source.query_limit_reached
            ));
        }
        for limitation in &case.limitations {
            document.uncertainties.push(limitation.clone());
        }
        for candidate in &case.candidate_causes {
            document.findings.push(ReportFinding {
                text: format!(
                    "候选根因（{:?}）· {} · 支持分数 {}。排序原因：{}",
                    candidate.evidence_level,
                    candidate.description,
                    candidate.support_score,
                    candidate.ranking_reasons.join("; ")
                ),
                confidence: ReportConfidence::Inference,
                process: candidate.process.as_ref().map(|process| ReportProcess {
                    instance_id: process.process_instance_id.clone(),
                    name: format!("PID {}", process.pid),
                    command_line: None,
                }),
            });
        }
        for finding in &case.findings {
            document.findings.push(ReportFinding {
                text: format!(
                    "规则发现 · {} · {} · {:?} · {:?}",
                    finding.title, finding.summary, finding.severity, finding.time_range
                ),
                confidence: ReportConfidence::Fact,
                process: finding
                    .involved_processes
                    .first()
                    .map(|process| ReportProcess {
                        instance_id: process.process_instance_id.clone(),
                        name: format!("PID {}", process.pid),
                        command_line: None,
                    }),
            });
        }
        for evidence in &case.evidence {
            document.evidence.push(ReportEvidence {
                source: format!("{:?}", evidence.source),
                reference_id: serde_json::to_string(&evidence.reference)
                    .unwrap_or_else(|_| "unavailable-reference".into()),
                summary: evidence.detail.clone(),
                timestamp: evidence.timestamp,
            });
        }
        for recommendation in &case.recommendations {
            document
                .uncertainties
                .push(format!("建议进一步分析 · {recommendation}"));
        }
    }
    if matched_cases == 0 && !report.cases.is_empty() {
        document.uncertainties.push(format!(
            "所选“{}”模板排除了所有已保存的诊断案例类型（{}）。这些被排除案例类型的发现和源覆盖已故意省略。",
            template.label(),
            excluded_case_types.join(", ")
        ));
    }
    document
        .uncertainties
        .extend(report.limitations.iter().cloned());
    if document.data_sources.is_empty() {
        if matched_cases == 0 && !report.cases.is_empty() {
            document
                .data_sources
                .push("未包含源覆盖行，因为没有已保存案例匹配所选模板。".into());
        } else {
            document.data_sources.push("未持久化任何源覆盖行。".into());
        }
    }
    Ok(document)
}

fn template_includes_case(template: ReportTemplate, case_type: &DiagnosticCaseType) -> bool {
    match template {
        ReportTemplate::SystemOverview | ReportTemplate::Custom => true,
        ReportTemplate::Stutter => *case_type == DiagnosticCaseType::SystemStall,
        ReportTemplate::Cpu => *case_type == DiagnosticCaseType::CpuAnomaly,
        ReportTemplate::Memory => *case_type == DiagnosticCaseType::MemoryGrowth,
        ReportTemplate::Disk => *case_type == DiagnosticCaseType::DiskIoAnomaly,
        ReportTemplate::Network => *case_type == DiagnosticCaseType::NetworkAnomaly,
        ReportTemplate::FileActivity => *case_type == DiagnosticCaseType::FrequentFileActivity,
    }
}

fn export_format_key(format: ReportFormat) -> &'static str {
    match format {
        ReportFormat::Json => "json",
        ReportFormat::Markdown => "markdown",
        ReportFormat::Html => "html",
        ReportFormat::Pdf => "pdf",
    }
}

fn export_template_key(template: ReportTemplate) -> &'static str {
    match template {
        ReportTemplate::SystemOverview => "system-overview",
        ReportTemplate::Stutter => "stutter",
        ReportTemplate::Cpu => "cpu",
        ReportTemplate::Memory => "memory",
        ReportTemplate::Disk => "disk",
        ReportTemplate::Network => "network",
        ReportTemplate::FileActivity => "file-activity",
        ReportTemplate::Custom => "custom",
    }
}

fn export_metadata_input(
    history_id: Option<i64>,
    template: ReportTemplate,
    format: ReportFormat,
    redacted: bool,
) -> NewKnowledgeExport {
    NewKnowledgeExport {
        history_id,
        template: export_template_key(template).into(),
        format: export_format_key(format).into(),
        redacted,
    }
}

fn export_report_to_file(
    preview: &ReportPreview,
    format: ReportFormat,
    path: &std::path::Path,
) -> Result<(), String> {
    preview
        .write(path, format)
        .map_err(|error| error.to_string())
}

fn format_process_filter(process: &DiagnosticProcessReference) -> String {
    format!(
        "{} | {} | {}",
        process.session_id, process.process_instance_id, process.pid
    )
}

fn parse_process_filter(value: &str) -> Result<Option<DiagnosticProcessReference>, String> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(None);
    }
    let parts = value.split('|').map(str::trim).collect::<Vec<_>>();
    if parts.len() != 3 {
        return Err(
            "进程筛选必须使用 session_id | process_instance_id | pid，例如 1 | process:1:42 | 1337。"
                .to_owned(),
        );
    }
    let session_id = parts[0]
        .parse::<i64>()
        .ok()
        .filter(|id| *id > 0)
        .ok_or_else(|| "进程筛选的 session_id 必须为正整数。".to_owned())?;
    if parts[1].is_empty() || parts[1].len() > 512 || parts[1].contains('\0') {
        return Err("进程筛选的 process_instance_id 必须包含 1 到 512 个有效字符。".to_owned());
    }
    let pid = parts[2]
        .parse::<u32>()
        .map_err(|_| "进程筛选的 pid 必须为无符号整数。".to_owned())?;
    Ok(Some(DiagnosticProcessReference {
        session_id,
        process_instance_id: parts[1].to_owned(),
        pid,
    }))
}

fn nonempty(value: &str) -> Option<String> {
    let value = value.trim();
    (!value.is_empty()).then(|| value.to_owned())
}
fn parse_tags(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|tag| !tag.is_empty())
        .map(str::to_owned)
        .take(32)
        .collect()
}
fn scenario_display_title(scenario_id: &str) -> String {
    match scenario_id {
        "system-stall" => "系统卡顿".to_owned(),
        "cpu-anomaly" => "CPU 异常".to_owned(),
        "memory-growth" => "内存增长".to_owned(),
        "disk-io-anomaly" => "磁盘 I/O 异常".to_owned(),
        "slow-application-start" => "应用启动缓慢".to_owned(),
        "network-anomaly" => "网络异常".to_owned(),
        "frequent-file-access" => "文件活动频繁".to_owned(),
        other => title_case(&other.replace('-', " ")),
    }
}
fn title_case(value: &str) -> String {
    value
        .split_whitespace()
        .map(|word| {
            let mut chars = word.chars();
            chars.next().map_or_else(String::new, |first| {
                first.to_uppercase().collect::<String>() + chars.as_str()
            })
        })
        .collect::<Vec<_>>()
        .join(" ")
}

trait HistoryCaseTypeLabel {
    fn case_type_label(&self) -> &'static str;
}
impl HistoryCaseTypeLabel for StoredDiagnosticHistory {
    fn case_type_label(&self) -> &'static str {
        match &self.case_type {
            DiagnosticCaseType::SystemStall => "系统卡顿",
            DiagnosticCaseType::CpuAnomaly => "CPU 异常",
            DiagnosticCaseType::DiskIoAnomaly => "磁盘 I/O 异常",
            DiagnosticCaseType::MemoryGrowth => "内存增长",
            DiagnosticCaseType::SlowApplicationStart => "应用启动缓慢",
            DiagnosticCaseType::NetworkAnomaly => "网络异常",
            DiagnosticCaseType::FrequentFileActivity => "文件活动频繁",
            DiagnosticCaseType::Other(_) => "其他",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, UNIX_EPOCH};
    use tracelens_analysis::TimeRange;
    use tracelens_analysis::rules::DiagnosticRunReport;
    use tracelens_storage::{
        DiagnosticTaskState, DiagnosticTaskUpdate, EventStore, StorageServiceOptions,
    };

    static NEXT_TEMP: AtomicU64 = AtomicU64::new(1);

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "tracelens-knowledge-desktop-{}-{}",
                std::process::id(),
                NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn history_fixture(id: i64) -> StoredDiagnosticHistory {
        let timestamp = UNIX_EPOCH + Duration::from_secs(id as u64);
        StoredDiagnosticHistory {
            history_id: id,
            task_id: id + 100,
            title: format!("record {id}"),
            notes: String::new(),
            tags: vec!["triage".into()],
            archived: false,
            created_at: timestamp,
            updated_at: timestamp,
            start: timestamp,
            end: timestamp + Duration::from_secs(10),
            scenario_id: "cpu-anomaly".to_owned(),
            case_type: DiagnosticCaseType::CpuAnomaly,
            severity: Severity::High,
            algorithm_version: "test".to_owned(),
        }
    }

    fn seed_completed_task(store: &mut EventStore) -> i64 {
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
            scenario_id: task.scenario_id.clone(),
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
        task.task_id
    }

    fn push_result(center: &mut KnowledgeCenter, result: KnowledgeResult) {
        let (sender, receiver) = mpsc::channel();
        sender.send(result).unwrap();
        center.pending.push(receiver);
    }

    fn wait_until(
        center: &mut KnowledgeCenter,
        mut predicate: impl FnMut(&KnowledgeCenter) -> bool,
    ) -> bool {
        for _ in 0..300 {
            center.poll();
            if predicate(center) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        false
    }

    #[test]
    fn report_templates_keep_findings_in_the_matching_case_category() {
        assert!(template_includes_case(
            ReportTemplate::Cpu,
            &DiagnosticCaseType::CpuAnomaly
        ));
        assert!(!template_includes_case(
            ReportTemplate::Cpu,
            &DiagnosticCaseType::MemoryGrowth
        ));
        assert!(template_includes_case(
            ReportTemplate::SystemOverview,
            &DiagnosticCaseType::MemoryGrowth
        ));
        assert!(template_includes_case(
            ReportTemplate::Custom,
            &DiagnosticCaseType::Other("custom".into())
        ));
    }

    #[test]
    fn export_metadata_uses_canonical_lowercase_keys_for_all_formats() {
        let directory = TestDirectory::new();
        let mut store = EventStore::open(directory.0.join("export.sqlite3")).unwrap();
        for (format, expected) in [
            (ReportFormat::Json, "json"),
            (ReportFormat::Markdown, "markdown"),
            (ReportFormat::Html, "html"),
            (ReportFormat::Pdf, "pdf"),
        ] {
            let input = export_metadata_input(None, ReportTemplate::SystemOverview, format, true);
            assert_eq!(input.format, expected);
            assert_eq!(input.template, "system-overview");
            let stored = store.record_knowledge_export(&input).unwrap();
            assert_eq!(stored.format, expected);
        }
        assert_eq!(store.list_knowledge_exports(None, 10).unwrap().len(), 4);
    }

    #[test]
    fn export_write_success_is_distinct_from_metadata_warning() {
        let directory = TestDirectory::new();
        let document = ReportDocument::new(
            ReportTemplate::SystemOverview,
            UNIX_EPOCH,
            UNIX_EPOCH,
            UNIX_EPOCH + Duration::from_secs(5),
        )
        .unwrap();
        let preview = ReportPreview::new(&document, &RedactionOptions::default());
        let path = directory.0.join("report.md");
        export_report_to_file(&preview, ReportFormat::Markdown, &path).unwrap();
        assert!(
            fs::read_to_string(&path)
                .unwrap()
                .contains("System overview")
        );

        let mut center = KnowledgeCenter::new(Arc::new(Mutex::new(None)));
        push_result(
            &mut center,
            KnowledgeResult::Exported(Ok(ExportOutcome::WrittenWithoutMetadata {
                path: path.display().to_string(),
                error: "metadata unavailable".into(),
            })),
        );
        center.poll();
        assert!(center.status.contains("已写入"));
        assert!(center.status.contains("无法保存本地导出历史记录"));
        assert!(center.status.contains("metadata unavailable"));

        push_result(
            &mut center,
            KnowledgeResult::Exported(Ok(ExportOutcome::Written)),
        );
        center.poll();
        assert!(center.status.contains("导出元数据已在本地记录"));
    }

    #[test]
    fn pagination_enables_after_fifty_history_and_case_rows_and_supports_filters() {
        let directory = TestDirectory::new();
        let database = directory.0.join("pagination.sqlite3");
        {
            let mut store = EventStore::open(&database).unwrap();
            let task_id = seed_completed_task(&mut store);
            for index in 0..55_i64 {
                store
                    .create_diagnostic_history(&NewDiagnosticHistory {
                        task_id,
                        title: format!("saved record {index:02}"),
                        notes: String::new(),
                        tags: vec!["triage".into()],
                    })
                    .unwrap();
            }
            let history = store
                .search_diagnostic_history(&DiagnosticHistoryQuery {
                    limit: 1,
                    ..DiagnosticHistoryQuery::default()
                })
                .unwrap()
                .remove(0);
            for index in 0..55_i64 {
                store
                    .save_knowledge_case(&NewKnowledgeCase {
                        history_id: history.history_id,
                        title: format!("saved case {index:02}"),
                        problem_description: "desc".into(),
                        environment: String::new(),
                        symptoms: String::new(),
                        diagnostic_process: String::new(),
                        solution: String::new(),
                        tags: vec!["triage".into()],
                        confirmation: None,
                    })
                    .unwrap();
            }
        }
        let service = StorageService::start(StorageServiceOptions::new(
            &database,
            directory.0.join("etl"),
        ))
        .unwrap();
        let shared = Arc::new(Mutex::new(Some(service)));
        let mut center = KnowledgeCenter::new(shared);

        center.search();
        assert!(wait_until(&mut center, |center| {
            center.histories.len() == KNOWLEDGE_PAGE_SIZE && !center.history_loading
        }));
        assert!(center.history_has_more);
        assert_eq!(center.histories.len(), 50);
        let first_last = center.histories.last().unwrap().cursor();
        center.load_history_page(Some(first_last), true);
        // A duplicate continuation while the first append is in flight is ignored.
        center.load_history_page(Some(first_last), true);
        assert!(wait_until(&mut center, |center| {
            center.histories.len() == 55 && !center.history_loading
        }));
        assert!(!center.history_has_more);
        assert_eq!(
            center
                .histories
                .iter()
                .map(|entry| entry.history_id)
                .collect::<std::collections::BTreeSet<_>>()
                .len(),
            55
        );
        let oldest_history_id = center
            .histories
            .iter()
            .map(|entry| entry.history_id)
            .min()
            .unwrap();

        assert!(wait_until(&mut center, |center| {
            center.cases.len() == KNOWLEDGE_PAGE_SIZE && !center.cases_loading
        }));
        assert!(center.cases_has_more);
        let first_case_last = center.cases.last().unwrap().cursor();
        center.load_case_page(Some(first_case_last), true);
        assert!(wait_until(&mut center, |center| {
            center.cases.len() == 55 && !center.cases_loading
        }));
        assert!(!center.cases_has_more);
        assert_eq!(
            center
                .cases
                .iter()
                .map(|case| case.case_id)
                .collect::<std::collections::BTreeSet<_>>()
                .len(),
            55
        );
        let oldest_case_id = center.cases.iter().map(|case| case.case_id).min().unwrap();

        center.keyword = "record".into();
        center.tag_filter = "triage".into();
        center.search();
        assert!(wait_until(&mut center, |center| {
            center.histories.len() == KNOWLEDGE_PAGE_SIZE && !center.history_loading
        }));
        assert!(center.history_has_more);
        let cursor = center.histories.last().unwrap().cursor();
        center.load_history_page(Some(cursor), true);
        assert!(wait_until(&mut center, |center| {
            center.histories.len() == 55 && !center.history_loading
        }));
        assert!(!center.history_has_more);

        center.keyword = "record 1".into();
        center.tag_filter.clear();
        center.search();
        assert!(wait_until(&mut center, |center| {
            center.histories.len() == 10 && !center.history_loading
        }));
        assert!(!center.history_has_more);
        assert!(
            center
                .histories
                .iter()
                .all(|entry| entry.title.contains("record 1"))
        );

        // Deep links materialize records that the active filters or first page hide.
        center.keyword = "no-such-record".into();
        center.open_record(
            oldest_history_id,
            tracelens_assistant::KnowledgeRecordKind::History,
        );
        assert!(wait_until(&mut center, |center| {
            !center.history_loading
                && center
                    .pinned_history
                    .as_ref()
                    .is_some_and(|entry| entry.history_id == oldest_history_id)
                && center
                    .report
                    .as_ref()
                    .is_some_and(|(id, _)| *id == oldest_history_id)
        }));
        assert!(
            center
                .histories
                .iter()
                .all(|entry| entry.history_id != oldest_history_id)
        );

        center.open_record(
            oldest_case_id,
            tracelens_assistant::KnowledgeRecordKind::Case,
        );
        assert!(wait_until(&mut center, |center| {
            !center.cases_loading
                && center
                    .pinned_case
                    .as_ref()
                    .is_some_and(|case| case.case_id == oldest_case_id)
        }));
        assert!(
            center
                .cases
                .iter()
                .all(|case| case.case_id != oldest_case_id)
        );
    }

    #[test]
    fn case_draft_is_rekeyed_and_guarded_when_history_selection_changes() {
        let mut center = KnowledgeCenter::new(Arc::new(Mutex::new(None)));
        center.selected_history = Some(1);
        center.select_history_entry(&history_fixture(1));
        center.case_title = "draft for first".into();
        center.case_problem = "problem".into();
        center.case_solution = "solution".into();
        center.case_environment = "env".into();
        center.confirm_cause = true;
        center.confirmed_cause = "confirmed cause".into();
        assert!(center.case_form_ready(1));
        assert!(!center.case_form_ready(2));

        center.select_history_entry(&history_fixture(2));
        assert_eq!(center.case_draft_history, Some(2));
        assert!(center.case_title.is_empty());
        assert!(center.case_problem.is_empty());
        assert!(center.case_solution.is_empty());
        assert!(center.confirmed_cause.is_empty());
        assert!(!center.confirm_cause);
        assert_eq!(center.case_environment, DEFAULT_CASE_ENVIRONMENT);
        assert!(!center.case_form_ready(2));

        center.case_title = "draft for second".into();
        center.case_problem = "problem".into();
        assert!(center.case_form_ready(2));
        center.clear_case_draft_after_save();
        assert!(center.case_title.is_empty());
        assert!(!center.case_form_ready(2));
    }

    #[test]
    fn poll_preserves_followup_reloads_for_updates_cases_and_exports() {
        let directory = TestDirectory::new();
        let database = directory.0.join("followup.sqlite3");
        let (history, case) = {
            let mut store = EventStore::open(&database).unwrap();
            let task_id = seed_completed_task(&mut store);
            let history = store
                .create_diagnostic_history(&NewDiagnosticHistory {
                    task_id,
                    title: "follow-up history".into(),
                    notes: String::new(),
                    tags: Vec::new(),
                })
                .unwrap();
            let case = store
                .save_knowledge_case(&NewKnowledgeCase {
                    history_id: history.history_id,
                    title: "follow-up case".into(),
                    problem_description: "desc".into(),
                    environment: String::new(),
                    symptoms: String::new(),
                    diagnostic_process: String::new(),
                    solution: String::new(),
                    tags: Vec::new(),
                    confirmation: None,
                })
                .unwrap();
            store
                .record_knowledge_export(&NewKnowledgeExport {
                    history_id: Some(history.history_id),
                    template: "system-overview".into(),
                    format: "markdown".into(),
                    redacted: false,
                })
                .unwrap();
            (history, case)
        };
        let service = StorageService::start(StorageServiceOptions::new(
            &database,
            directory.0.join("etl"),
        ))
        .unwrap();
        let shared = Arc::new(Mutex::new(Some(service)));
        let mut center = KnowledgeCenter::new(shared);
        center.search();
        assert!(wait_until(&mut center, |center| {
            center.histories.len() == 1
                && center.cases.len() == 1
                && center.exports.len() == 1
                && !center.history_loading
                && !center.cases_loading
        }));

        push_result(
            &mut center,
            KnowledgeResult::HistoryUpdated(Ok(history.clone())),
        );
        assert!(wait_until(&mut center, |center| {
            center.histories.len() == 1 && !center.history_loading
        }));

        center.case_title = "draft".into();
        center.case_problem = "draft".into();
        center.case_draft_history = Some(history.history_id);
        push_result(&mut center, KnowledgeResult::CaseSaved(Ok(case.clone())));
        assert!(wait_until(&mut center, |center| {
            center.cases.len() == 1 && !center.cases_loading
        }));
        assert!(center.case_title.is_empty());

        push_result(&mut center, KnowledgeResult::CaseArchived(Ok(case.clone())));
        assert!(wait_until(&mut center, |center| {
            center.cases.len() == 1 && !center.cases_loading
        }));

        center.exports.clear();
        push_result(
            &mut center,
            KnowledgeResult::Exported(Ok(ExportOutcome::Written)),
        );
        assert!(wait_until(&mut center, |center| {
            center.exports.len() == 1
        }));
    }

    #[test]
    fn stale_generation_and_mismatched_cursor_responses_are_discarded() {
        let mut center = KnowledgeCenter::new(Arc::new(Mutex::new(None)));
        center.history_generation = 3;
        center.history_loading = true;
        push_result(
            &mut center,
            KnowledgeResult::Histories {
                generation: 2,
                append: false,
                before: None,
                result: Ok(vec![history_fixture(1)]),
            },
        );
        center.poll();
        assert!(center.histories.is_empty());
        assert!(center.history_loading);

        push_result(
            &mut center,
            KnowledgeResult::Histories {
                generation: 3,
                append: false,
                before: None,
                result: Ok(vec![history_fixture(2)]),
            },
        );
        center.poll();
        assert_eq!(center.histories.len(), 1);
        assert!(!center.history_loading);

        let existing = history_fixture(10);
        center.histories = vec![existing.clone()];
        center.history_loading = true;
        push_result(
            &mut center,
            KnowledgeResult::Histories {
                generation: 3,
                append: true,
                before: Some(history_fixture(999).cursor()),
                result: Ok(vec![history_fixture(9)]),
            },
        );
        center.poll();
        assert_eq!(center.histories.len(), 1);
        assert_eq!(center.histories[0].history_id, 10);

        center.history_loading = true;
        push_result(
            &mut center,
            KnowledgeResult::Histories {
                generation: 3,
                append: true,
                before: Some(existing.cursor()),
                result: Ok(vec![history_fixture(9)]),
            },
        );
        center.poll();
        assert_eq!(
            center
                .histories
                .iter()
                .map(|entry| entry.history_id)
                .collect::<Vec<_>>(),
            vec![10, 9]
        );

        center.selected_history = Some(2);
        center.report_generation = 5;
        center.status = "unchanged".into();
        push_result(
            &mut center,
            KnowledgeResult::Report {
                generation: 4,
                history_id: 2,
                result: Err("stale report".into()),
            },
        );
        center.poll();
        assert_eq!(center.status, "unchanged");
        push_result(
            &mut center,
            KnowledgeResult::Report {
                generation: 5,
                history_id: 1,
                result: Err("wrong report".into()),
            },
        );
        center.poll();
        assert_eq!(center.status, "unchanged");
        push_result(
            &mut center,
            KnowledgeResult::Report {
                generation: 5,
                history_id: 2,
                result: Err("current report".into()),
            },
        );
        center.poll();
        assert_eq!(center.status, "current report");
    }

    #[test]
    fn mismatched_template_explains_why_the_report_is_empty() {
        let directory = TestDirectory::new();
        let mut store = EventStore::open(directory.0.join("template.sqlite3")).unwrap();
        let task_id = seed_completed_task(&mut store);
        let history = store
            .create_diagnostic_history(&NewDiagnosticHistory {
                task_id,
                title: "CPU snapshot".into(),
                notes: String::new(),
                tags: Vec::new(),
            })
            .unwrap();
        let report = store
            .get_diagnostic_history_report(history.history_id)
            .unwrap();
        let mismatched = document_from_report(&report, ReportTemplate::Memory).unwrap();
        assert!(mismatched.uncertainties.iter().any(|note| {
            note.contains("排除了所有已保存的诊断案例类型") && note.contains("CpuAnomaly")
        }));
        let matching = document_from_report(&report, ReportTemplate::Cpu).unwrap();
        assert!(
            !matching
                .uncertainties
                .iter()
                .any(|note| note.contains("排除了所有已保存的诊断案例类型"))
        );
    }

    #[test]
    fn process_filter_text_round_trips_and_rejects_invalid_input() {
        let process = DiagnosticProcessReference {
            session_id: 7,
            process_instance_id: "process:7:42".into(),
            pid: 1234,
        };
        let encoded = format_process_filter(&process);
        assert_eq!(
            parse_process_filter(&encoded).unwrap(),
            Some(process.clone())
        );
        assert_eq!(parse_process_filter("   ").unwrap(), None);
        assert!(parse_process_filter("1:process:1:42:1234").is_err());
        assert!(parse_process_filter("0 | process:7:42 | 1234").is_err());
        assert!(parse_process_filter("1 |  | 1234").is_err());
        assert!(parse_process_filter("1 | process:7:42 | not-a-pid").is_err());
    }
}
