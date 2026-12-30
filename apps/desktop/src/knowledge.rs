use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::SystemTime;

use eframe::egui::{
    self, Align, Color32, CornerRadius, Label, Layout, Margin, Rect, Sense, Shape, Stroke,
    StrokeKind, UiBuilder, pos2, vec2,
};
use tracelens_analysis::Severity;
use tracelens_analysis::root_cause::{
    DiagnosticCaseType, DiagnosticProcessReference, DiagnosticReport,
};
use tracelens_export::{
    RedactionOptions, ReportConfidence, ReportDocument, ReportEvidence, ReportFinding,
    ReportFormat, ReportPreview, ReportProcess, ReportTemplate,
};
use tracelens_storage::{
    DiagnosticHistoryQuery, KnowledgeCandidateOrigin, KnowledgeCaseQuery, KnowledgeCursor,
    NewDiagnosticHistory, NewKnowledgeCase, NewKnowledgeExport, StorageService,
    StoredDiagnosticHistory, StoredKnowledgeCase, StoredKnowledgeExport, UpdateDiagnosticHistory,
    UserConfirmedCause,
};

use crate::app::SharedStorage;
use crate::knowledge_comparison::{MAX_RECORDS, severity_label, severity_tone};
use crate::theme::{Palette, Tone, mix};
use crate::ui_icons::{IconKind, paint_icon};
use crate::ui_kit::{
    self, Card, Motion, badge, body, body_small, collapsible, display_text, divider, empty_state,
    empty_state_with_action, error_banner, error_state_with_action, ghost_button,
    ghost_button_icon, heading, icon_button, keycap, loading_state, mono, muted, page_header,
    panel, pill_button, primary_button_icon, search_input, secondary_button_icon, section_label,
    success_banner, warning_banner,
};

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
    history_error: Option<String>,
    cases: Vec<StoredKnowledgeCase>,
    cases_has_more: bool,
    cases_generation: u64,
    cases_loading: bool,
    cases_error: Option<String>,
    exports: Vec<StoredKnowledgeExport>,
    exports_generation: u64,
    exports_error: Option<String>,
    selected_history: Option<i64>,
    selected_case: Option<i64>,
    pinned_history: Option<StoredDiagnosticHistory>,
    pinned_case: Option<StoredKnowledgeCase>,
    pending_delete_history: Option<i64>,
    compare_ids: Vec<i64>,
    comparison: Option<crate::knowledge_comparison::Comparison>,
    report: Option<(i64, DiagnosticReport)>,
    report_error: Option<(i64, String)>,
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
            history_error: None,
            cases: Vec::new(),
            cases_has_more: false,
            cases_generation: 0,
            cases_loading: false,
            cases_error: None,
            exports: Vec::new(),
            exports_generation: 0,
            exports_error: None,
            selected_history: None,
            selected_case: None,
            pinned_history: None,
            pinned_case: None,
            pending_delete_history: None,
            compare_ids: Vec::new(),
            comparison: None,
            report: None,
            report_error: None,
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
        let palette = Palette::for_ui(ui);
        page_header(
            ui,
            "知识库",
            "本地诊断历史与用户整理的案例。规则发现和 AI 推断与用户确认的根因保持分离。",
            |ui| {
                let _ = badge(ui, "仅本地存储", Tone::Neutral);
            },
        );
        ui.horizontal_wrapped(|ui| {
            for (tab, label) in [
                (KnowledgeTab::History, "诊断历史"),
                (KnowledgeTab::Cases, "案例库"),
                (KnowledgeTab::Compare, "对比"),
                (KnowledgeTab::Reports, "报告与导出"),
            ] {
                if pill_button(ui, label, self.tab == tab).clicked() {
                    self.tab = tab;
                }
            }
        });
        ui.add_space(12.0);

        let cases_tab = self.tab == KnowledgeTab::Cases;
        let mut trigger_search = false;
        panel(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                filter_field(ui, 250.0, "关键词", |ui| {
                    let response = search_input(
                        ui,
                        "knowledge_keyword",
                        &mut self.keyword,
                        "搜索本地诊断历史与案例…",
                    );
                    if response.has_focus() && ui.input(|input| input.key_pressed(egui::Key::Enter))
                    {
                        trigger_search = true;
                    }
                });
                filter_field(ui, 150.0, "标签", |ui| {
                    let response = ui.add(
                        egui::TextEdit::singleline(&mut self.tag_filter)
                            .desired_width(f32::INFINITY)
                            .hint_text("例如 triage"),
                    );
                    if response.has_focus() && ui.input(|input| input.key_pressed(egui::Key::Enter))
                    {
                        trigger_search = true;
                    }
                });
                if !cases_tab {
                    filter_field(ui, 150.0, "场景", |ui| {
                        let response = ui.add(
                            egui::TextEdit::singleline(&mut self.scenario_filter)
                                .desired_width(f32::INFINITY)
                                .hint_text("例如 cpu-anomaly"),
                        );
                        if response.has_focus()
                            && ui.input(|input| input.key_pressed(egui::Key::Enter))
                        {
                            trigger_search = true;
                        }
                    });
                }
            });
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                if !cases_tab {
                    ui.add(Label::new(
                        body_small("严重程度").color(palette.text_secondary),
                    ));
                    for (severity, label) in [
                        (None, "所有严重程度"),
                        (Some(Severity::Informational), "信息"),
                        (Some(Severity::Warning), "警告"),
                        (Some(Severity::High), "高"),
                    ] {
                        if pill_button(ui, label, self.severity_filter == severity).clicked() {
                            self.severity_filter = severity;
                        }
                    }
                    ui.add_space(8.0);
                }
                ui.add(Label::new(
                    body_small("时间范围").color(palette.text_secondary),
                ));
                for (days, label) in [
                    (None, "全部时间"),
                    (Some(1), "最近 1 天"),
                    (Some(7), "最近 7 天"),
                    (Some(30), "最近 30 天"),
                    (Some(365), "最近 365 天"),
                ] {
                    if pill_button(ui, label, self.time_filter_days == days).clicked() {
                        self.time_filter_days = days;
                    }
                }
                ui.add_space(8.0);
                if pill_button(ui, "包含已归档", self.include_archived).clicked() {
                    self.include_archived = !self.include_archived;
                }
            });
            if !cases_tab {
                ui.add_space(8.0);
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
                ui.horizontal_wrapped(|ui| {
                    filter_field(ui, 200.0, "进程实例", |ui| {
                        let previous_process = self.process_filter.clone();
                        egui::ComboBox::from_id_salt("knowledge-process-filter")
                            .width(200.0)
                            .selected_text(self.process_filter.as_ref().map_or_else(
                                || "所有进程实例".to_owned(),
                                |process| {
                                    format!("PID {} · {}", process.pid, process.process_instance_id)
                                },
                            ))
                            .show_ui(ui, |ui| {
                                ui.selectable_value(&mut self.process_filter, None, "所有进程实例");
                                for process in process_options {
                                    ui.selectable_value(
                                        &mut self.process_filter,
                                        Some(process.clone()),
                                        format!(
                                            "PID {} · {}",
                                            process.pid, process.process_instance_id
                                        ),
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
                    });
                    filter_field(
                        ui,
                        330.0,
                        "进程筛选（session_id | process_instance_id | pid）",
                        |ui| {
                            let response = ui.add(
                                egui::TextEdit::singleline(&mut self.process_filter_input)
                                    .desired_width(f32::INFINITY)
                                    .hint_text("可选，例如 1 | process:1:42 | 1337"),
                            );
                            if response.changed() {
                                self.apply_process_filter_input();
                            }
                            if response.has_focus()
                                && ui.input(|input| input.key_pressed(egui::Key::Enter))
                            {
                                trigger_search = true;
                            }
                        },
                    );
                });
                if let Some(error) = self.process_filter_error.clone() {
                    ui.add_space(6.0);
                    let _ = error_banner(ui, error);
                }
            }
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                if primary_button_icon(ui, IconKind::Search, "搜索本地记录").clicked() {
                    trigger_search = true;
                }
                let _ = keycap(ui, "Enter");
            });
            if cases_tab {
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    let _ = paint_icon(ui, IconKind::Info, 14.0, palette.text_muted);
                    ui.add(
                        Label::new(muted(
                            "关键词、标签、时间和归档筛选适用于已保存的案例。场景、严重程度和进程筛选仅适用于诊断历史。",
                        ))
                        .wrap(),
                    );
                });
            }
        });
        if trigger_search {
            self.submit_search(cases_tab);
        }
        ui.add_space(16.0);
        match self.tab {
            KnowledgeTab::History => self.render_history(ui),
            KnowledgeTab::Cases => self.render_cases(ui),
            KnowledgeTab::Compare => self.render_compare(ui),
            KnowledgeTab::Reports => self.render_reports(ui),
        }
        ui.add_space(8.0);
        divider(ui);
        ui.horizontal(|ui| {
            let _ = paint_icon(ui, IconKind::Info, 14.0, palette.text_muted);
            ui.add(Label::new(muted(self.status.clone())).wrap());
        });
    }

    fn has_history_filters(&self) -> bool {
        !self.keyword.trim().is_empty()
            || !self.tag_filter.trim().is_empty()
            || !self.scenario_filter.trim().is_empty()
            || self.process_filter.is_some()
            || self.severity_filter.is_some()
            || self.time_filter_days.is_some()
    }

    fn has_case_filters(&self) -> bool {
        !self.keyword.trim().is_empty()
            || !self.tag_filter.trim().is_empty()
            || self.time_filter_days.is_some()
    }

    fn submit_search(&mut self, cases_tab: bool) {
        if !cases_tab && let Some(error) = &self.process_filter_error {
            self.status = error.clone();
        } else {
            self.search();
        }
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
        self.history_error = None;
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
        self.cases_error = None;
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
        self.exports_error = None;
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
        let palette = Palette::for_ui(ui);
        let mut displayed = self.histories.clone();
        if let Some(pinned) = self.pinned_history.clone()
            && self.selected_history == Some(pinned.history_id)
            && !displayed
                .iter()
                .any(|entry| entry.history_id == pinned.history_id)
        {
            displayed.insert(0, pinned);
        }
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
        let history_count = self.histories.len();
        let has_filters = self.has_history_filters();
        let loading = self.history_loading;
        let has_more = self.history_has_more;
        let history_error = self.history_error.clone();

        two_pane(ui, 0.42, move |left, right| {
            left.add(
                Label::new(
                    body_small(format!("{} 条已保存诊断，每页 50 条", history_count))
                        .color(palette.text_secondary),
                )
                .wrap(),
            );
            left.add_space(8.0);
            if displayed.is_empty() {
                if loading {
                    let _ = loading_state(left, "正在查询本地诊断历史…");
                } else if let Some(error) = history_error.clone() {
                    let mut retry = false;
                    let _ = error_state_with_action(left, "无法加载诊断历史", error, |ui| {
                        if secondary_button_icon(ui, IconKind::Refresh, "重试").clicked() {
                            retry = true;
                        }
                    });
                    if retry {
                        self.submit_search(false);
                    }
                } else if has_filters {
                    let _ = empty_state(
                        left,
                        IconKind::Filter,
                        "当前筛选条件没有匹配的诊断",
                        "调整关键词、标签、时间、严重程度或进程筛选后重新搜索。",
                    );
                } else {
                    let _ = empty_state_with_action(
                        left,
                        IconKind::KnowledgeBase,
                        "尚未加载本地诊断记录",
                        "点击“搜索本地记录”查询已保存的本地诊断历史与案例，不会创建示例记录。",
                        |ui| {
                            if primary_button_icon(ui, IconKind::Search, "搜索本地记录").clicked()
                            {
                                self.submit_search(false);
                            }
                        },
                    );
                }
            } else {
                if let Some(error) = history_error {
                    let _ = error_banner(left, error);
                    left.add_space(8.0);
                }
                egui::ScrollArea::vertical()
                    .id_salt("knowledge-history-list")
                    .max_height(560.0)
                    .show(left, |ui| {
                        for entry in &displayed {
                            let selected = self.selected_history == Some(entry.history_id);
                            let in_compare = self.compare_ids.contains(&entry.history_id);
                            let row_id =
                                ui.make_persistent_id(("knowledge-history-row", entry.history_id));
                            let (response, _) = selectable_row(
                                ui,
                                row_id,
                                selected,
                                30.0,
                                |ui| {
                                    let title_color = if selected {
                                        palette.accent
                                    } else {
                                        palette.text
                                    };
                                    ui.add(
                                        Label::new(
                                            display_text(entry.title.clone(), 14.5)
                                                .color(title_color),
                                        )
                                        .wrap(),
                                    );
                                    ui.add_space(4.0);
                                    ui.horizontal_wrapped(|ui| {
                                        let _ = badge(
                                            ui,
                                            severity_label(entry.severity),
                                            severity_tone(entry.severity),
                                        );
                                        let _ = badge(ui, entry.case_type_label(), Tone::Neutral);
                                        if entry.archived {
                                            let _ = badge(ui, "已归档", Tone::Warning);
                                        }
                                    });
                                    ui.add_space(2.0);
                                    ui.horizontal_wrapped(|ui| {
                                        ui.add(Label::new(
                                            mono(format!("任务 {}", entry.task_id))
                                                .size(12.0)
                                                .color(palette.text_muted),
                                        ));
                                        ui.add(Label::new(
                                            mono(format!("算法 {}", entry.algorithm_version))
                                                .size(12.0)
                                                .color(palette.text_muted),
                                        ));
                                        ui.add(
                                            Label::new(muted(format!("{:?}", entry.start))).wrap(),
                                        );
                                    });
                                },
                                |ui| {
                                    let icon = if in_compare {
                                        IconKind::Check
                                    } else {
                                        IconKind::Plus
                                    };
                                    let tip = if in_compare {
                                        "取消选择以进行对比"
                                    } else {
                                        "选择以进行对比"
                                    };
                                    if icon_button(ui, icon, tip).clicked() {
                                        if in_compare {
                                            self.compare_ids.retain(|id| *id != entry.history_id);
                                        } else if self.compare_ids.len() < MAX_RECORDS {
                                            self.compare_ids.push(entry.history_id);
                                        }
                                    }
                                },
                            );
                            if response.clicked() {
                                self.select_history_entry(entry);
                            }
                            ui.add_space(8.0);
                        }
                    });
                if has_more {
                    left.add_space(8.0);
                    let clicked = left
                        .add_enabled_ui(!self.history_loading, |ui| {
                            secondary_button_icon(ui, IconKind::ArrowDown, "加载更早的诊断")
                                .clicked()
                        })
                        .inner;
                    if clicked {
                        let before = self.histories.last().map(StoredDiagnosticHistory::cursor);
                        self.load_history_page(before, true);
                    }
                }
            }

            if let Some(entry) = selected_entry {
                self.render_history_detail(right, &entry);
                right.add_space(12.0);
                self.render_case_form(right, &entry);
                right.add_space(12.0);
                self.render_report_preview(right, entry.history_id);
            } else {
                let _ = empty_state(
                    right,
                    IconKind::KnowledgeBase,
                    "未选择诊断记录",
                    "请选择左侧已保存的诊断。打开“诊断”并选择“保存到知识库”以创建记录。",
                );
            }
        });
    }

    fn render_history_detail(&mut self, ui: &mut egui::Ui, entry: &StoredDiagnosticHistory) {
        let palette = Palette::for_ui(ui);
        let mut save_clicked = false;
        let mut archive_clicked = false;
        let mut delete_clicked = false;
        knowledge_card(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.add(Label::new(heading(entry.title.clone()).color(palette.text)).wrap());
                let _ = badge(ui, entry.case_type_label(), Tone::Neutral);
                let _ = badge(
                    ui,
                    severity_label(entry.severity),
                    severity_tone(entry.severity),
                );
                if entry.archived {
                    let _ = badge(ui, "已归档", Tone::Warning);
                }
            });
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                ui.add(Label::new(
                    mono(format!("历史 #{}", entry.history_id))
                        .size(12.0)
                        .color(palette.text_muted),
                ));
                ui.add(Label::new(
                    mono(format!("任务 {}", entry.task_id))
                        .size(12.0)
                        .color(palette.text_muted),
                ));
                ui.add(Label::new(
                    mono(format!("算法 {}", entry.algorithm_version))
                        .size(12.0)
                        .color(palette.text_muted),
                ));
            });
            ui.horizontal_wrapped(|ui| {
                ui.add(Label::new(muted(format!("创建 {:?}", entry.created_at))).wrap());
                ui.add(Label::new(muted(format!("更新 {:?}", entry.updated_at))).wrap());
            });
            divider(ui);
            field_label(ui, "标题");
            text_field(ui, &mut self.title_edit, "诊断历史标题");
            ui.add_space(8.0);
            field_label(ui, "备注");
            multiline_field(ui, &mut self.note_edit, "补充备注（仅保存到本地）", 3);
            ui.add_space(8.0);
            field_label(ui, "标签（以逗号分隔）");
            text_field(ui, &mut self.tag_edit, "例如 triage, cpu");
            let parsed_tags = parse_tags(&self.tag_edit);
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                if parsed_tags.is_empty() {
                    ui.add(Label::new(muted("暂无标签")).wrap());
                } else {
                    for tag in &parsed_tags {
                        let _ = badge(ui, tag.clone(), Tone::Neutral);
                    }
                }
            });
            ui.add_space(10.0);
            ui.horizontal_wrapped(|ui| {
                if primary_button_icon(ui, IconKind::Check, "保存标题、备注和标签").clicked()
                {
                    save_clicked = true;
                }
                if secondary_button_icon(
                    ui,
                    IconKind::Archive,
                    if entry.archived {
                        "取消归档"
                    } else {
                        "归档"
                    },
                )
                .clicked()
                {
                    archive_clicked = true;
                }
                if self.pending_delete_history != Some(entry.history_id)
                    && ghost_button_icon(ui, IconKind::Trash, "删除历史记录").clicked()
                {
                    delete_clicked = true;
                }
            });
            if delete_clicked {
                self.pending_delete_history = Some(entry.history_id);
                self.status = format!("请查看警告并确认删除历史元数据 #{}。", entry.history_id);
            }
            if self.pending_delete_history == Some(entry.history_id) {
                let linked_cases = self
                    .cases
                    .iter()
                    .filter(|case| case.history_id == Some(entry.history_id))
                    .count();
                ui.add_space(10.0);
                let _ = warning_banner(
                    ui,
                    format!(
                        "确认删除历史元数据 #{}。有 {linked_cases} 个已加载案例关联到此记录。若该记录仍被案例或导出引用，将仅归档并保留已保存的报告快照；否则删除元数据。源诊断任务和原始证据始终保留。",
                        entry.history_id
                    ),
                );
                ui.add_space(6.0);
                let mut confirm_delete = false;
                let mut cancel_delete = false;
                ui.horizontal_wrapped(|ui| {
                    if secondary_button_icon(ui, IconKind::Trash, "确认删除历史记录").clicked()
                    {
                        confirm_delete = true;
                    }
                    if ghost_button(ui, "取消删除").clicked() {
                        cancel_delete = true;
                    }
                });
                if confirm_delete {
                    let shared = self.storage.clone();
                    let id = entry.history_id;
                    self.pending_delete_history = None;
                    self.launch(move || {
                        KnowledgeResult::HistoryDeleted(
                            id,
                            storage_call(&shared, move |service| {
                                service.delete_diagnostic_history(id)
                            }),
                        )
                    });
                }
                if cancel_delete {
                    self.pending_delete_history = None;
                    self.status = "已取消删除。".into();
                }
            }
        });
        if save_clicked {
            let shared = self.storage.clone();
            let update = UpdateDiagnosticHistory {
                history_id: entry.history_id,
                title: self.title_edit.clone(),
                notes: self.note_edit.clone(),
                tags: parse_tags(&self.tag_edit),
                archived: entry.archived,
            };
            self.launch(move || {
                KnowledgeResult::HistoryUpdated(storage_call(&shared, move |service| {
                    service.update_diagnostic_history(update)
                }))
            });
        }
        if archive_clicked {
            let shared = self.storage.clone();
            let update = UpdateDiagnosticHistory {
                history_id: entry.history_id,
                title: entry.title.clone(),
                notes: entry.notes.clone(),
                tags: entry.tags.clone(),
                archived: !entry.archived,
            };
            self.launch(move || {
                KnowledgeResult::HistoryUpdated(storage_call(&shared, move |service| {
                    service.update_diagnostic_history(update)
                }))
            });
        }
    }

    fn render_case_form(&mut self, ui: &mut egui::Ui, history: &StoredDiagnosticHistory) {
        knowledge_card(ui, |ui| {
            let _ = collapsible(
                ui,
                ("knowledge_case_form", history.history_id),
                "保存知识案例",
                false,
                |ui| {
                    ui.add(
                        Label::new(muted(format!(
                            "目标已保存诊断 #{}，{}",
                            history.history_id, history.title
                        )))
                        .wrap(),
                    );
                    if self.case_draft_history != Some(history.history_id) {
                        ui.add_space(6.0);
                        let _ = warning_banner(
                            ui,
                            "该案例草稿不属于所选诊断。请重新选择诊断以开始匹配的草稿。",
                        );
                    }
                    ui.add_space(8.0);
                    field_label(ui, "案例标题");
                    text_field(ui, &mut self.case_title, "输入案例标题");
                    ui.add_space(8.0);
                    field_label(ui, "问题描述");
                    multiline_field(ui, &mut self.case_problem, "描述问题现象与影响", 3);
                    ui.add_space(8.0);
                    field_label(ui, "环境");
                    multiline_field(ui, &mut self.case_environment, "记录系统或环境信息", 2);
                    ui.add_space(8.0);
                    field_label(ui, "观察到的症状");
                    multiline_field(ui, &mut self.case_symptoms, "记录观察到的症状", 2);
                    ui.add_space(8.0);
                    field_label(ui, "诊断过程与解决方案");
                    multiline_field(ui, &mut self.case_process, "诊断过程", 2);
                    ui.add_space(4.0);
                    multiline_field(ui, &mut self.case_solution, "解决方案", 2);
                    ui.add_space(8.0);
                    field_label(ui, "标签（以逗号分隔）");
                    text_field(ui, &mut self.case_tags, "例如 triage, cpu");
                    ui.add_space(10.0);
                    if pill_button(ui, "我明确确认此案例的根因", self.confirm_cause).clicked()
                    {
                        self.confirm_cause = !self.confirm_cause;
                    }
                    if self.confirm_cause {
                        ui.add_space(6.0);
                        field_label(ui, "确认的根因内容");
                        multiline_field(
                            ui,
                            &mut self.confirmed_cause,
                            "仅此处输入的文字会作为用户确认的根因保存",
                            2,
                        );
                        ui.add_space(4.0);
                        ui.add(
                            Label::new(muted(
                                "仅此处输入的文字会作为用户确认的根因保存。现有的规则和 AI 候选项保留其原始来源标签。",
                            ))
                            .wrap(),
                        );
                    }
                    ui.add_space(10.0);
                    let ready = self.case_form_ready(history.history_id);
                    let mut save_case = false;
                    ui.add_enabled_ui(ready, |ui| {
                        if primary_button_icon(ui, IconKind::Check, "从该诊断保存案例").clicked()
                        {
                            save_case = true;
                        }
                    });
                    if save_case {
                        let input = NewKnowledgeCase {
                            history_id: history.history_id,
                            title: self.case_title.trim().to_owned(),
                            problem_description: self.case_problem.trim().to_owned(),
                            environment: self.case_environment.trim().to_owned(),
                            symptoms: self.case_symptoms.trim().to_owned(),
                            diagnostic_process: self.case_process.trim().to_owned(),
                            solution: self.case_solution.trim().to_owned(),
                            tags: parse_tags(&self.case_tags),
                            confirmation: (self.confirm_cause
                                && !self.confirmed_cause.trim().is_empty())
                            .then(|| UserConfirmedCause {
                                description: self.confirmed_cause.trim().to_owned(),
                                confirmed_at: SystemTime::now(),
                            }),
                        };
                        let shared = self.storage.clone();
                        self.launch(move || {
                            KnowledgeResult::CaseSaved(storage_call(&shared, move |service| {
                                service.save_knowledge_case(input)
                            }))
                        });
                    }
                },
            );
        });
    }

    fn render_cases(&mut self, ui: &mut egui::Ui) {
        let palette = Palette::for_ui(ui);
        let mut displayed = self.cases.clone();
        if let Some(pinned) = self.pinned_case.clone()
            && self.selected_case == Some(pinned.case_id)
            && !displayed.iter().any(|case| case.case_id == pinned.case_id)
        {
            displayed.insert(0, pinned);
        }
        let selected_case = self
            .selected_case
            .and_then(|id| displayed.iter().find(|case| case.case_id == id).cloned());
        let case_count = self.cases.len();
        let has_filters = self.has_case_filters();
        let loading = self.cases_loading;
        let has_more = self.cases_has_more;
        let cases_error = self.cases_error.clone();

        two_pane(ui, 0.42, move |left, right| {
            left.add(
                Label::new(
                    body_small(format!(
                        "{} 个本地案例。未经确认的推断仍为候选项，绝不会被改写为已确认事实。",
                        case_count
                    ))
                    .color(palette.text_secondary),
                )
                .wrap(),
            );
            left.add_space(8.0);
            if displayed.is_empty() {
                if loading {
                    let _ = loading_state(left, "正在查询本地案例…");
                } else if let Some(error) = cases_error.clone() {
                    let mut retry = false;
                    let _ = error_state_with_action(left, "无法加载本地案例", error, |ui| {
                        if secondary_button_icon(ui, IconKind::Refresh, "重试").clicked() {
                            retry = true;
                        }
                    });
                    if retry {
                        self.submit_search(true);
                    }
                } else if has_filters {
                    let _ = empty_state(
                        left,
                        IconKind::Filter,
                        "当前筛选条件没有匹配的案例",
                        "调整关键词、标签或时间范围后重新搜索。",
                    );
                } else {
                    let _ = empty_state_with_action(
                        left,
                        IconKind::KnowledgeBase,
                        "尚未加载本地案例",
                        "点击“搜索本地记录”查询已保存的案例；未经确认的推断仍为候选项。",
                        |ui| {
                            if primary_button_icon(ui, IconKind::Search, "搜索本地记录").clicked()
                            {
                                self.submit_search(true);
                            }
                        },
                    );
                }
            } else {
                if let Some(error) = cases_error {
                    let _ = error_banner(left, error);
                    left.add_space(8.0);
                }
                egui::ScrollArea::vertical()
                    .id_salt("knowledge-case-list")
                    .max_height(560.0)
                    .show(left, |ui| {
                        for case in &displayed {
                            let selected = self.selected_case == Some(case.case_id);
                            let row_id =
                                ui.make_persistent_id(("knowledge-case-row", case.case_id));
                            let (response, _) = selectable_row(
                                ui,
                                row_id,
                                selected,
                                0.0,
                                |ui| {
                                    let title_color = if selected {
                                        palette.accent
                                    } else {
                                        palette.text
                                    };
                                    ui.add(
                                        Label::new(
                                            display_text(case.title.clone(), 14.5)
                                                .color(title_color),
                                        )
                                        .wrap(),
                                    );
                                    ui.add_space(4.0);
                                    ui.horizontal_wrapped(|ui| {
                                        let _ = badge(
                                            ui,
                                            format!("案例 {}", case.case_id),
                                            Tone::Neutral,
                                        );
                                        let _ = badge(
                                            ui,
                                            format!("任务 {}", case.task_id),
                                            Tone::Neutral,
                                        );
                                        if case.archived {
                                            let _ = badge(ui, "已归档", Tone::Warning);
                                        }
                                        if case.confirmation.is_some() {
                                            let _ = badge(ui, "已确认根因", Tone::Success);
                                        }
                                    });
                                    if !case.tags.is_empty() {
                                        ui.add_space(2.0);
                                        ui.horizontal_wrapped(|ui| {
                                            for tag in case.tags.iter().take(4) {
                                                let _ = badge(ui, tag.clone(), Tone::Neutral);
                                            }
                                            if case.tags.len() > 4 {
                                                let _ = badge(
                                                    ui,
                                                    format!("+{}", case.tags.len() - 4),
                                                    Tone::Neutral,
                                                );
                                            }
                                        });
                                    }
                                    ui.add(
                                        Label::new(muted(format!("{:?}", case.created_at))).wrap(),
                                    );
                                },
                                |_ui| {},
                            );
                            if response.clicked() {
                                self.selected_case = Some(case.case_id);
                                if self
                                    .pinned_case
                                    .as_ref()
                                    .is_some_and(|pinned| pinned.case_id != case.case_id)
                                {
                                    self.pinned_case = None;
                                }
                            }
                            ui.add_space(8.0);
                        }
                    });
                if has_more {
                    left.add_space(8.0);
                    let clicked = left
                        .add_enabled_ui(!self.cases_loading, |ui| {
                            secondary_button_icon(ui, IconKind::ArrowDown, "加载更早的案例")
                                .clicked()
                        })
                        .inner;
                    if clicked {
                        let before = self.cases.last().map(StoredKnowledgeCase::cursor);
                        self.load_case_page(before, true);
                    }
                }
            }

            if let Some(case) = selected_case {
                self.render_case_detail(right, &case);
            } else {
                let _ = empty_state(
                    right,
                    IconKind::KnowledgeBase,
                    "未选择案例",
                    "请选择左侧已保存的案例，查看问题描述、用户确认的根因与候选证据。",
                );
            }
        });
    }

    fn render_case_detail(&mut self, ui: &mut egui::Ui, case: &StoredKnowledgeCase) {
        let palette = Palette::for_ui(ui);
        let mut open_source = false;
        let mut toggle_archive = false;
        knowledge_card(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.add(Label::new(heading(case.title.clone()).color(palette.text)).wrap());
                let _ = badge(ui, format!("案例 {}", case.case_id), Tone::Neutral);
                let _ = badge(ui, format!("任务 {}", case.task_id), Tone::Neutral);
                if case.archived {
                    let _ = badge(ui, "已归档", Tone::Warning);
                }
            });
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                if let Some(history_id) = case.history_id {
                    ui.add(Label::new(
                        mono(format!("源历史 #{}", history_id))
                            .size(12.0)
                            .color(palette.text_muted),
                    ));
                }
                ui.add(Label::new(
                    mono(format!("关联任务 {}", case.task_id))
                        .size(12.0)
                        .color(palette.text_muted),
                ));
                ui.add(Label::new(muted(format!("创建 {:?}", case.created_at))).wrap());
            });
            divider(ui);
            field_label(ui, "问题描述");
            ui.add(Label::new(body(case.problem_description.clone())).wrap());
            ui.add_space(10.0);
            field_label(ui, "环境");
            ui.add(Label::new(body(case.environment.clone())).wrap());
            ui.add_space(10.0);
            field_label(ui, "观察到的症状");
            ui.add(Label::new(body(case.symptoms.clone())).wrap());
            ui.add_space(10.0);
            field_label(ui, "诊断过程");
            ui.add(Label::new(body(case.diagnostic_process.clone())).wrap());
            ui.add_space(10.0);
            field_label(ui, "解决方案");
            ui.add(Label::new(body(case.solution.clone())).wrap());
            ui.add_space(10.0);
            if let Some(cause) = &case.confirmation {
                let _ = success_banner(ui, format!("用户确认的根因：{}", cause.description));
            } else {
                ui.add(Label::new(muted("未保存用户确认的根因。")).wrap());
            }
            ui.add_space(12.0);
            field_label(ui, "候选根因（未确认）");
            ui.add_space(4.0);
            if case.observed_candidates.is_empty() {
                ui.add(Label::new(muted("未保存候选项。")).wrap());
            } else {
                egui::Frame::new()
                    .fill(palette.raised)
                    .stroke(Stroke::new(1.0, palette.border))
                    .corner_radius(CornerRadius::same(ui_kit::RADIUS_CONTROL))
                    .inner_margin(Margin::symmetric(12, 10))
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        for (index, candidate) in case.observed_candidates.iter().enumerate() {
                            if index > 0 {
                                divider(ui);
                            }
                            let (origin_label, origin_tone) = candidate_origin(candidate.origin);
                            ui.horizontal_wrapped(|ui| {
                                let _ = badge(ui, origin_label, origin_tone);
                                ui.add(Label::new(
                                    mono(format!("{} 条证据引用", candidate.evidence.len()))
                                        .size(12.0)
                                        .color(palette.text_muted),
                                ));
                            });
                            ui.add_space(4.0);
                            ui.add(Label::new(body(candidate.description.clone())).wrap());
                        }
                    });
            }
            if case.evidence_truncated {
                ui.add_space(8.0);
                let _ = warning_banner(
                    ui,
                    if case.history_id.is_some() {
                        "建立索引时证据引用已被截断。请打开源历史查看完整报告。"
                    } else {
                        "建立索引时证据引用已被截断。关联的源历史已不可用。"
                    },
                );
            }
            if case.candidates_truncated {
                ui.add_space(8.0);
                let _ = warning_banner(ui, "建立索引时候选根因数量超过上限，部分候选项未保存。");
            }
            ui.add_space(10.0);
            ui.horizontal_wrapped(|ui| {
                ui.add(Label::new(body_small("标签").color(palette.text_secondary)));
                if case.tags.is_empty() {
                    ui.add(Label::new(muted("无标签")).wrap());
                } else {
                    for tag in &case.tags {
                        let _ = badge(ui, tag.clone(), Tone::Neutral);
                    }
                }
            });
            ui.add_space(10.0);
            ui.horizontal_wrapped(|ui| {
                if case.history_id.is_some()
                    && secondary_button_icon(ui, IconKind::ExternalLink, "打开源诊断").clicked()
                {
                    open_source = true;
                }
                if secondary_button_icon(
                    ui,
                    IconKind::Archive,
                    if case.archived {
                        "恢复案例"
                    } else {
                        "归档案例"
                    },
                )
                .clicked()
                {
                    toggle_archive = true;
                }
            });
        });
        if open_source && let Some(history_id) = case.history_id {
            self.open_record(
                history_id,
                tracelens_assistant::KnowledgeRecordKind::History,
            );
        }
        if toggle_archive {
            let shared = self.storage.clone();
            let id = case.case_id;
            let archived = !case.archived;
            self.launch(move || {
                KnowledgeResult::CaseArchived(storage_call(&shared, move |service| {
                    service.archive_knowledge_case(id, archived)
                }))
            });
        }
    }

    fn render_compare(&mut self, ui: &mut egui::Ui) {
        let palette = Palette::for_ui(ui);
        let selected = self
            .histories
            .iter()
            .filter(|history| self.compare_ids.contains(&history.history_id))
            .cloned()
            .collect::<Vec<_>>();
        ui.horizontal_wrapped(|ui| {
            ui.add(
                Label::new(
                    body_small(format!(
                        "已选择 {} 条，最多 {} 条。",
                        self.compare_ids.len(),
                        MAX_RECORDS
                    ))
                    .color(palette.text_secondary),
                )
                .wrap(),
            );
            if primary_button_icon(ui, IconKind::Activity, "对比所选诊断").clicked() {
                self.load_comparison();
            }
        });
        ui.add(
            Label::new(muted(
                "对比使用已保存的任务元数据，绝不假定不同录制可相互比较。",
            ))
            .wrap(),
        );
        ui.add_space(10.0);
        if self.compare_ids.is_empty() {
            ui.add(
                Label::new(muted(
                    "尚未选择诊断记录。请到“诊断历史”页点击记录右侧的 + 加入对比。",
                ))
                .wrap(),
            );
        } else {
            knowledge_card(ui, |ui| {
                if selected.is_empty() {
                    ui.add(
                        Label::new(muted(
                            "所选记录当前不在已加载列表中。请重新搜索记录后再对比。",
                        ))
                        .wrap(),
                    );
                } else {
                    for (index, history) in selected.iter().enumerate() {
                        if index > 0 {
                            divider(ui);
                        }
                        ui.horizontal_wrapped(|ui| {
                            ui.add(Label::new(
                                mono(format!("#{}", history.history_id))
                                    .size(12.0)
                                    .color(palette.text_muted),
                            ));
                            ui.add(
                                Label::new(
                                    display_text(history.title.clone(), 14.5).color(palette.text),
                                )
                                .wrap(),
                            );
                            let _ = badge(
                                ui,
                                severity_label(history.severity),
                                severity_tone(history.severity),
                            );
                            let _ = badge(ui, history.case_type_label(), Tone::Neutral);
                            ui.add(Label::new(
                                mono(format!("任务 {}", history.task_id))
                                    .size(12.0)
                                    .color(palette.text_muted),
                            ));
                            ui.add(Label::new(
                                mono(history.scenario_id.clone())
                                    .size(12.0)
                                    .color(palette.text_muted),
                            ));
                            if history.archived {
                                let _ = badge(ui, "已归档", Tone::Warning);
                            }
                        });
                    }
                }
            });
        }
        ui.add_space(12.0);
        knowledge_card(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                let _ = paint_icon(ui, IconKind::Shield, 16.0, palette.accent);
                ui.add(Label::new(heading("对比条件").color(palette.text)));
            });
            ui.add_space(6.0);
            ui.add(
                Label::new(body(
                    "要求源录制 ID、分析时间窗口、场景与规则版本完全一致，且源覆盖完整一致。当前数据结构不持久化主机标识、采集配置或声明的指标采样节奏，因此不提供跨录制的数值对比。",
                ))
                .wrap(),
            );
        });
        ui.add_space(12.0);
        if let Some(comparison) = &self.comparison {
            crate::knowledge_comparison::render_comparison(ui, comparison);
        } else if self.compare_ids.len() < 2 {
            let _ = empty_state(
                ui,
                IconKind::AdvancedAnalysis,
                "尚未选择足够的诊断",
                format!(
                    "请至少选择两条诊断记录。可在“诊断历史”页点击记录右侧的 + 加入对比，最多 {} 条。",
                    MAX_RECORDS
                ),
            );
        } else {
            let _ = empty_state(
                ui,
                IconKind::AdvancedAnalysis,
                "尚未运行对比",
                "点击“对比所选诊断”检查源录制、时间窗口、规则版本与源覆盖是否可比。",
            );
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
        let palette = Palette::for_ui(ui);
        let exports_error = self.exports_error.clone();
        let selected_title = self.selected_history.and_then(|id| {
            self.histories
                .iter()
                .find(|entry| entry.history_id == id)
                .or_else(|| {
                    self.pinned_history
                        .as_ref()
                        .filter(|entry| entry.history_id == id)
                })
                .map(|entry| entry.title.clone())
        });
        knowledge_card(ui, |ui| {
            ui.add(Label::new(section_label("报告模板与脱敏")));
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                ui.add(Label::new(body_small("模板").color(palette.text_secondary)));
                egui::ComboBox::from_id_salt("knowledge-template")
                    .width(240.0)
                    .selected_text(self.report_template.label())
                    .show_ui(ui, |ui| {
                        for template in ReportTemplate::ALL {
                            ui.selectable_value(
                                &mut self.report_template,
                                template,
                                template.label(),
                            );
                        }
                    });
            });
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                ui.add(Label::new(
                    body_small("导出格式").color(palette.text_secondary),
                ));
                for format in ReportFormat::ALL {
                    if pill_button(ui, format.label(), self.report_format == format).clicked() {
                        self.report_format = format;
                    }
                }
            });
            ui.add_space(10.0);
            ui.add(Label::new(section_label("脱敏选项")));
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                if pill_button(ui, "脱敏用户名", self.redaction.redact_usernames).clicked() {
                    self.redaction.redact_usernames = !self.redaction.redact_usernames;
                }
                if pill_button(ui, "脱敏文件路径", self.redaction.redact_paths).clicked() {
                    self.redaction.redact_paths = !self.redaction.redact_paths;
                }
                if pill_button(ui, "脱敏 IP 地址", self.redaction.redact_addresses).clicked() {
                    self.redaction.redact_addresses = !self.redaction.redact_addresses;
                }
                if pill_button(ui, "脱敏命令行", self.redaction.redact_command_lines).clicked()
                {
                    self.redaction.redact_command_lines = !self.redaction.redact_command_lines;
                }
                if pill_button(ui, "包含进程详情", self.redaction.include_process_details).clicked()
                {
                    self.redaction.include_process_details =
                        !self.redaction.include_process_details;
                }
            });
            ui.add_space(10.0);
            field_label(ui, "允许的进程实例 ID（以逗号分隔，可选）");
            ui.add(
                egui::TextEdit::singleline(&mut self.report_process_filter)
                    .desired_width(320.0)
                    .hint_text("可选，以逗号分隔"),
            );
            self.redaction.allowed_process_ids =
                nonempty(&self.report_process_filter).map(|value| parse_tags(&value));
            ui.add_space(10.0);
            ui.horizontal_wrapped(|ui| {
                if secondary_button_icon(ui, IconKind::Refresh, "刷新所选历史的报告预览").clicked()
                    && let Some(id) = self.selected_history
                {
                    self.load_report(id);
                }
                if let Some(id) = self.selected_history {
                    let _ = badge(ui, format!("当前历史 #{id}"), Tone::Accent);
                    if let Some(title) = &selected_title {
                        ui.add(Label::new(body_small(title).color(palette.text_secondary)).wrap());
                    }
                } else {
                    ui.add(Label::new(muted("请先选择一条诊断历史记录。")).wrap());
                }
            });
        });
        ui.add_space(12.0);
        if let Some(id) = self.selected_history {
            self.render_report_preview(ui, id);
        } else {
            let _ = empty_state(
                ui,
                IconKind::KnowledgeBase,
                "未选择诊断历史",
                "请先选择一条诊断历史记录。可在“诊断历史”页选择记录后再导出报告。",
            );
        }
        ui.add_space(12.0);
        knowledge_card(ui, |ui| {
            ui.add(Label::new(section_label("导出历史")));
            ui.add_space(8.0);
            if let Some(error) = &exports_error {
                let _ = error_banner(ui, error.clone());
                ui.add_space(6.0);
            }
            if self.exports.is_empty() {
                if exports_error.is_none() {
                    ui.add(
                        Label::new(muted(
                            "暂无本地导出记录。成功导出报告后，模板、格式与脱敏状态会记录在此。",
                        ))
                        .wrap(),
                    );
                }
            } else {
                for (index, export) in self.exports.iter().enumerate() {
                    if index > 0 {
                        divider(ui);
                    }
                    ui.horizontal_wrapped(|ui| {
                        let _ = badge(ui, export.format.clone(), Tone::Neutral);
                        if export.redacted {
                            let _ = badge(ui, "已脱敏", Tone::Success);
                        } else {
                            let _ = badge(ui, "未脱敏", Tone::Warning);
                        }
                        ui.add(Label::new(
                            mono(export.template.clone())
                                .size(12.0)
                                .color(palette.text_secondary),
                        ));
                        if let Some(history_id) = export.history_id {
                            ui.add(Label::new(
                                mono(format!("历史 #{history_id}"))
                                    .size(12.0)
                                    .color(palette.text_muted),
                            ));
                        }
                        ui.add(Label::new(muted(format!("导出 #{}", export.export_id))));
                    });
                    ui.add_space(2.0);
                    ui.add(Label::new(muted(format!("{:?}", export.created_at))).wrap());
                }
            }
        });
    }

    fn render_report_preview(&mut self, ui: &mut egui::Ui, history_id: i64) {
        if let Some((failed_id, error)) = self.report_error.clone()
            && failed_id == history_id
        {
            let mut retry = false;
            let _ = error_state_with_action(ui, "无法加载已保存的报告", error, |ui| {
                if secondary_button_icon(ui, IconKind::Refresh, "重试").clicked() {
                    retry = true;
                }
            });
            if retry {
                self.load_report(history_id);
            }
            return;
        }
        let Some((loaded_id, report)) = self.report.as_ref() else {
            let _ = empty_state(
                ui,
                IconKind::KnowledgeBase,
                "暂无已保存的报告",
                "正在加载，或暂无已保存的 P15 报告。",
            );
            return;
        };
        if *loaded_id != history_id {
            let _ = loading_state(ui, "正在加载已保存的诊断报告…");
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
                let _ = loading_state(ui, "正在渲染经隐私审查的报告预览…");
                return;
            }
            if let Some((error_key, error)) = &self.preview_error
                && error_key == &key
            {
                let _ = error_banner(ui, error.clone());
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
            let _ = loading_state(ui, "正在渲染经隐私审查的报告预览…");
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
        let redacted = !redacted_categories.is_empty();
        let palette = Palette::for_ui(ui);

        knowledge_card(ui, |ui| {
            ui.add(Label::new(heading("隐私预览").color(palette.text)));
            ui.add_space(8.0);
            privacy_category_row(ui, "已脱敏字段", &redacted_categories, Tone::Success);
            ui.add_space(4.0);
            privacy_category_row(ui, "保留字段", &retained_categories, Tone::Warning);
            ui.add_space(10.0);
            let _ = warning_banner(ui, tracelens_export::ReportPrivacy::limitations());
            ui.add_space(12.0);
            ui.horizontal_wrapped(|ui| {
                inline_metric(ui, "项发现", finding_count);
                inline_metric(ui, "条证据引用", evidence_count);
                inline_metric(ui, "条不确定性说明", uncertainty_count);
            });
            ui.add_space(12.0);
            divider(ui);
            ui.add(Label::new(section_label("预览节选")));
            ui.add_space(6.0);
            code_block(
                ui,
                ("knowledge_preview", history_id),
                &markdown_excerpt,
                120.0,
            );
            if excerpt_truncated {
                ui.add_space(4.0);
                ui.add(
                    Label::new(muted(
                        "预览节选限制为 12,000 个字符。导出使用完整的已脱敏报告。",
                    ))
                    .wrap(),
                );
            }
            ui.add_space(12.0);
            field_label(ui, "目标路径（仅限新文件）");
            ui.add(
                egui::TextEdit::singleline(&mut self.output_path)
                    .desired_width(f32::INFINITY)
                    .hint_text("输入新的文件路径"),
            );
            ui.add_space(10.0);
            let can_export = !self.output_path.trim().is_empty();
            let format = self.report_format;
            let extension = format.extension();
            let mut export_clicked = false;
            ui.add_enabled_ui(can_export, |ui| {
                if primary_button_icon(ui, IconKind::Download, format!("导出 {extension}"))
                    .clicked()
                {
                    export_clicked = true;
                }
            });
            if export_clicked {
                let path = std::path::PathBuf::from(self.output_path.trim());
                let template = self.report_template;
                let shared = self.storage.clone();
                let preview_export = std::sync::Arc::clone(&preview);
                self.launch(move || {
                    let display_path = path.display().to_string();
                    if let Err(error) = export_report_to_file(&preview_export, format, &path) {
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
        self.report_error = None;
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
                        self.history_error = None;
                        self.status =
                            format!("已加载 {} 条本地诊断历史记录。", self.histories.len());
                    }
                    Err(error) => {
                        self.status = error.clone();
                        self.history_error = Some(error);
                    }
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
                        self.cases_error = None;
                    }
                    Err(error) => {
                        self.status = error.clone();
                        self.cases_error = Some(error);
                    }
                }
            }
            KnowledgeResult::Exports { generation, result } => {
                if generation != self.exports_generation {
                    return;
                }
                match result {
                    Ok(rows) => {
                        self.exports = rows;
                        self.exports_error = None;
                    }
                    Err(error) => {
                        self.status = error.clone();
                        self.exports_error = Some(error);
                    }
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
                    Ok(report) => {
                        self.report = Some((history_id, report));
                        self.report_error = None;
                    }
                    Err(error) => {
                        self.status = error.clone();
                        self.report_error = Some((history_id, error));
                    }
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
                self.selected_case = Some(case.case_id);
                self.pinned_case = Some(case.clone());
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

fn knowledge_card<R>(
    ui: &mut egui::Ui,
    add_contents: impl FnOnce(&mut egui::Ui) -> R,
) -> egui::InnerResponse<R> {
    Card::new().show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        add_contents(ui)
    })
}

fn filter_field<R>(
    ui: &mut egui::Ui,
    width: f32,
    label: &str,
    add_contents: impl FnOnce(&mut egui::Ui) -> R,
) -> R {
    ui.allocate_ui_with_layout(vec2(width, 0.0), Layout::top_down(Align::Min), |ui| {
        ui.set_width(width);
        ui.add(Label::new(section_label(label)));
        ui.add_space(2.0);
        add_contents(ui)
    })
    .inner
}

fn selectable_row<R>(
    ui: &mut egui::Ui,
    id: egui::Id,
    selected: bool,
    trailing_width: f32,
    add_contents: impl FnOnce(&mut egui::Ui) -> R,
    trailing: impl FnOnce(&mut egui::Ui),
) -> (egui::Response, R) {
    let palette = Palette::for_ui(ui);
    let motion = Motion::for_ui(ui);
    let enabled = ui.is_enabled();
    let bg_idx = ui.painter().add(Shape::Noop);
    let out = egui::Frame::new()
        .inner_margin(Margin::symmetric(12, 10))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                let spacing = ui.spacing().item_spacing.x;
                let trailing_total = if trailing_width > 0.0 {
                    trailing_width + spacing
                } else {
                    0.0
                };
                let left_width = (ui.available_width() - trailing_total).max(80.0);
                let left = ui.allocate_ui_with_layout(
                    vec2(left_width, 0.0),
                    Layout::top_down(Align::Min),
                    |ui| {
                        ui.set_min_width(left_width);
                        ui.set_max_width(left_width);
                        add_contents(ui)
                    },
                );
                let response = ui.interact(left.response.rect, id, Sense::click());
                if trailing_width > 0.0 {
                    trailing(ui);
                }
                (response, left.inner)
            })
            .inner
        });
    let (response, content) = out.inner;
    let rect = out.response.rect;
    let focus_idx = ui.painter().add(Shape::Noop);
    let hover_t = motion.hover(ui, id.with("row-hover"), enabled && out.response.hovered());
    let select_t = motion.select(ui, id.with("row-select"), selected);
    let hovered_fill = mix(palette.panel, palette.hover, hover_t);
    let selected_fill = mix(palette.accent_soft_strong, palette.hover, hover_t * 0.25);
    let fill = mix(hovered_fill, selected_fill, select_t);
    let border = mix(
        mix(palette.border, palette.border_strong, hover_t),
        palette.accent_border,
        select_t,
    );
    ui.painter().set(
        bg_idx,
        Shape::Rect(egui::epaint::RectShape::new(
            rect,
            CornerRadius::same(ui_kit::RADIUS_CARD),
            fill,
            Stroke::new(1.0, border),
            StrokeKind::Inside,
        )),
    );
    if enabled && response.has_focus() {
        ui.painter().set(
            focus_idx,
            Shape::Rect(egui::epaint::RectShape::new(
                rect.expand(2.0),
                CornerRadius::same(ui_kit::RADIUS_CARD + 2),
                Color32::TRANSPARENT,
                Stroke::new(1.5, palette.accent),
                StrokeKind::Middle,
            )),
        );
    } else {
        ui.painter().set(focus_idx, Shape::Noop);
    }
    let response = response.on_hover_cursor(egui::CursorIcon::PointingHand);
    (response, content)
}

fn two_pane<R>(
    ui: &mut egui::Ui,
    left_fraction: f32,
    add_contents: impl FnOnce(&mut egui::Ui, &mut egui::Ui) -> R,
) -> R {
    let spacing = ui.spacing().item_spacing.x;
    let total_width = ui.available_width();
    let usable = (total_width - spacing).max(0.0);
    let left_width =
        (usable * left_fraction.clamp(0.25, 0.75)).clamp(200.0, (usable - 200.0).max(200.0));
    let right_width = (usable - left_width).max(160.0);
    let top_left = ui.cursor().min;
    let bottom = ui.max_rect().right_bottom().y;
    let mut left_ui = ui.new_child(
        UiBuilder::new()
            .max_rect(Rect::from_min_max(
                top_left,
                pos2(top_left.x + left_width, bottom),
            ))
            .layout(Layout::top_down(Align::Min)),
    );
    left_ui.set_width(left_width);
    let mut right_ui = ui.new_child(
        UiBuilder::new()
            .max_rect(Rect::from_min_max(
                pos2(top_left.x + left_width + spacing, top_left.y),
                pos2(top_left.x + total_width, bottom),
            ))
            .layout(Layout::top_down(Align::Min)),
    );
    right_ui.set_width(right_width);
    let result = add_contents(&mut left_ui, &mut right_ui);
    let max_height = left_ui.min_size().y.max(right_ui.min_size().y);
    ui.advance_cursor_after_rect(Rect::from_min_size(top_left, vec2(total_width, max_height)));
    result
}

fn field_label(ui: &mut egui::Ui, label: &str) {
    ui.add(Label::new(section_label(label)).wrap());
}

fn text_field(ui: &mut egui::Ui, value: &mut String, hint: &str) {
    ui.add(
        egui::TextEdit::singleline(value)
            .desired_width(f32::INFINITY)
            .hint_text(hint),
    );
}

fn multiline_field(ui: &mut egui::Ui, value: &mut String, hint: &str, rows: usize) {
    ui.add(
        egui::TextEdit::multiline(value)
            .desired_width(f32::INFINITY)
            .desired_rows(rows)
            .hint_text(hint),
    );
}

fn code_block(
    ui: &mut egui::Ui,
    id_salt: impl std::hash::Hash + std::fmt::Debug,
    text: &str,
    max_height: f32,
) {
    let palette = Palette::for_ui(ui);
    let _ = egui::Frame::new()
        .fill(palette.code_bg)
        .stroke(Stroke::new(1.0, palette.border))
        .corner_radius(CornerRadius::same(ui_kit::RADIUS_CONTROL))
        .inner_margin(Margin::same(12))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            egui::ScrollArea::vertical()
                .id_salt(id_salt)
                .max_height(max_height)
                .show(ui, |ui| {
                    ui.add(Label::new(mono(text.to_owned()).size(12.0)).wrap());
                });
        });
}

fn inline_metric(ui: &mut egui::Ui, label: &str, value: usize) {
    let palette = Palette::for_ui(ui);
    ui.vertical(|ui| {
        ui.add(Label::new(
            display_text(value.to_string(), 20.0).color(palette.text),
        ));
        ui.add(Label::new(muted(label)));
    });
    ui.add_space(16.0);
}

fn privacy_category_row(ui: &mut egui::Ui, label: &str, categories: &[&'static str], tone: Tone) {
    let palette = Palette::for_ui(ui);
    ui.horizontal_wrapped(|ui| {
        ui.add(Label::new(body_small(label).color(palette.text_secondary)));
        if categories.is_empty() {
            ui.add(Label::new(muted("无")).wrap());
        } else {
            for category in categories {
                let _ = badge(ui, (*category).to_owned(), tone);
            }
        }
    });
}

fn candidate_origin(origin: KnowledgeCandidateOrigin) -> (&'static str, Tone) {
    match origin {
        KnowledgeCandidateOrigin::RuleFinding => ("规则发现候选", Tone::Accent),
        KnowledgeCandidateOrigin::AiInference => ("AI 推断候选", Tone::Signal),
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
        DiagnosticTaskState, DiagnosticTaskUpdate, EventStore, KnowledgeCandidate,
        StorageServiceOptions,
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

    #[test]
    fn knowledge_tabs_render_in_both_themes_and_motion_modes() {
        for mode in [
            crate::theme::ThemeMode::Dark,
            crate::theme::ThemeMode::Light,
        ] {
            for reduced in [false, true] {
                let ctx = eframe::egui::Context::default();
                mode.apply_with_options(&ctx, crate::theme::ACCENT_ION, reduced);
                let mut center = KnowledgeCenter::new(Arc::new(Mutex::new(None)));
                center.histories = vec![history_fixture(1), history_fixture(2)];
                center.selected_history = Some(1);
                center.title_edit = "record 1".into();
                center.note_edit = "notes".into();
                center.tag_edit = "triage".into();
                center.cases = vec![StoredKnowledgeCase {
                    case_id: 1,
                    history_id: Some(1),
                    task_id: 101,
                    title: "record 1 案例".into(),
                    problem_description: "问题描述".into(),
                    environment: "环境".into(),
                    symptoms: "症状".into(),
                    diagnostic_process: "诊断过程".into(),
                    solution: "解决方案".into(),
                    tags: vec!["triage".into(), "cpu".into()],
                    created_at: UNIX_EPOCH,
                    evidence: Vec::new(),
                    observed_candidates: vec![KnowledgeCandidate {
                        description: "规则候选".into(),
                        origin: KnowledgeCandidateOrigin::RuleFinding,
                        evidence: Vec::new(),
                    }],
                    evidence_truncated: true,
                    candidates_truncated: false,
                    confirmation: Some(UserConfirmedCause {
                        description: "用户确认的根因".into(),
                        confirmed_at: UNIX_EPOCH,
                    }),
                    confidence: tracelens_analysis::ConfidenceLevel::Moderate,
                    archived: false,
                }];
                center.selected_case = Some(1);
                center.compare_ids = vec![1, 2];
                center.comparison = Some(crate::knowledge_comparison::Comparison {
                    records: center.histories.clone(),
                    limitations: vec!["源录制不同或缺失。".into()],
                    matching_windows: true,
                    matching_rules: false,
                    anomaly_matches: Vec::new(),
                });
                let interval = tracelens_analysis::TimeRange {
                    start: UNIX_EPOCH,
                    end: UNIX_EPOCH + Duration::from_secs(10),
                };
                let report = DiagnosticReport {
                    schema_version: 1,
                    algorithm_version: "test".into(),
                    task_id: 101,
                    scenario_id: "cpu-anomaly".into(),
                    interval: interval.clone(),
                    cases: Vec::new(),
                    timeline: tracelens_analysis::root_cause::DiagnosticTimeline {
                        interval,
                        entries: Vec::new(),
                    },
                    limitations: vec!["限制说明".into()],
                };
                let document = document_from_report(&report, center.report_template).unwrap();
                let preview = ReportPreview::new(&document, &center.redaction);
                let markdown = preview.markdown();
                let excerpt_truncated = markdown.chars().count() > PREVIEW_EXCERPT_CHARS;
                let markdown_excerpt = markdown.chars().take(PREVIEW_EXCERPT_CHARS).collect();
                let options_key = format!(
                    "{}:{}:{}:{}:{}:{:?}",
                    center.redaction.redact_usernames,
                    center.redaction.redact_paths,
                    center.redaction.redact_addresses,
                    center.redaction.redact_command_lines,
                    center.redaction.include_process_details,
                    center.redaction.allowed_process_ids
                );
                center.report = Some((1, report));
                center.output_path = "out.md".into();
                center.preview_cache = Some(CachedPreview {
                    key: PreviewKey {
                        history_id: 1,
                        template: center.report_template,
                        options_key,
                    },
                    preview: std::sync::Arc::new(preview),
                    markdown_excerpt,
                    excerpt_truncated,
                    finding_count: document.findings.len(),
                    evidence_count: document.evidence.len(),
                    uncertainty_count: document.uncertainties.len(),
                });
                for tab in [
                    KnowledgeTab::History,
                    KnowledgeTab::Cases,
                    KnowledgeTab::Compare,
                    KnowledgeTab::Reports,
                ] {
                    center.tab = tab;
                    let input = eframe::egui::RawInput {
                        screen_rect: Some(eframe::egui::Rect::from_min_size(
                            pos2(0.0, 0.0),
                            vec2(1100.0, 1600.0),
                        )),
                        ..Default::default()
                    };
                    let output = ctx.run_ui(input, |ui| center.render(ui));
                    assert!(
                        !output.shapes.is_empty(),
                        "knowledge tab {tab:?} should paint in {mode:?} reduced={reduced}"
                    );
                    output.drop_without_applying_deltas();
                }

                let mut failing = KnowledgeCenter::new(Arc::new(Mutex::new(None)));
                failing.history_error = Some("存储尚未就绪。".into());
                failing.cases_error = Some("存储尚未就绪。".into());
                failing.selected_history = Some(1);
                failing.report_error = Some((1, "无法读取报告。".into()));
                for tab in [
                    KnowledgeTab::History,
                    KnowledgeTab::Cases,
                    KnowledgeTab::Reports,
                ] {
                    failing.tab = tab;
                    let input = eframe::egui::RawInput {
                        screen_rect: Some(eframe::egui::Rect::from_min_size(
                            pos2(0.0, 0.0),
                            vec2(1100.0, 1600.0),
                        )),
                        ..Default::default()
                    };
                    let output = ctx.run_ui(input, |ui| failing.render(ui));
                    assert!(
                        !output.shapes.is_empty(),
                        "knowledge error state {tab:?} should paint in {mode:?} reduced={reduced}"
                    );
                    output.drop_without_applying_deltas();
                }
            }
        }
    }
}
