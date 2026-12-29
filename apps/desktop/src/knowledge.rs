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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KnowledgeTab {
    History,
    Cases,
    Compare,
    Reports,
}

#[derive(Debug)]
enum KnowledgeResult {
    Histories {
        append: bool,
        result: Result<Vec<StoredDiagnosticHistory>, String>,
    },
    Cases {
        append: bool,
        result: Result<Vec<StoredKnowledgeCase>, String>,
    },
    Exports(Result<Vec<StoredKnowledgeExport>, String>),
    Report(i64, Result<DiagnosticReport, String>),
    HistoryCreated(Result<StoredDiagnosticHistory, String>),
    HistoryUpdated(Result<StoredDiagnosticHistory, String>),
    HistoryDeleted(i64, Result<(), String>),
    CaseSaved(Result<StoredKnowledgeCase, String>),
    CaseArchived(Result<StoredKnowledgeCase, String>),
    Exported(Result<(), String>),
    Compared(Result<crate::knowledge_comparison::Comparison, String>),
}

struct CachedPreview {
    history_id: i64,
    template: ReportTemplate,
    options_key: String,
    preview: ReportPreview,
    markdown_excerpt: String,
    finding_count: usize,
    evidence_count: usize,
    uncertainty_count: usize,
}

pub(crate) struct KnowledgeCenter {
    storage: SharedStorage,
    tab: KnowledgeTab,
    keyword: String,
    tag_filter: String,
    scenario_filter: String,
    process_filter: Option<DiagnosticProcessReference>,
    severity_filter: Option<Severity>,
    time_filter_days: Option<u64>,
    include_archived: bool,
    histories: Vec<StoredDiagnosticHistory>,
    history_has_more: bool,
    cases: Vec<StoredKnowledgeCase>,
    cases_has_more: bool,
    exports: Vec<StoredKnowledgeExport>,
    selected_history: Option<i64>,
    selected_case: Option<i64>,
    compare_ids: Vec<i64>,
    comparison: Option<crate::knowledge_comparison::Comparison>,
    report: Option<(i64, DiagnosticReport)>,
    preview_cache: Option<CachedPreview>,
    report_template: ReportTemplate,
    report_format: ReportFormat,
    redaction: RedactionOptions,
    output_path: String,
    report_process_filter: String,
    note_edit: String,
    tag_edit: String,
    title_edit: String,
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
            severity_filter: None,
            time_filter_days: None,
            include_archived: false,
            histories: Vec::new(),
            history_has_more: false,
            cases: Vec::new(),
            cases_has_more: false,
            exports: Vec::new(),
            selected_history: None,
            selected_case: None,
            compare_ids: Vec::new(),
            comparison: None,
            report: None,
            preview_cache: None,
            report_template: ReportTemplate::SystemOverview,
            report_format: ReportFormat::Markdown,
            redaction: RedactionOptions::default(),
            output_path: String::new(),
            report_process_filter: String::new(),
            note_edit: String::new(),
            tag_edit: String::new(),
            title_edit: String::new(),
            case_title: String::new(),
            case_problem: String::new(),
            case_environment: "Environment metadata not retained by this diagnostic task.".into(),
            case_symptoms: String::new(),
            case_process: String::new(),
            case_solution: String::new(),
            case_tags: String::new(),
            confirm_cause: false,
            confirmed_cause: String::new(),
            status: "Search loads saved local records. No example cases are created.".into(),
            pending: Vec::new(),
        }
    }

    pub(crate) fn open_record(&mut self, id: i64, kind: tracelens_assistant::KnowledgeRecordKind) {
        match kind {
            tracelens_assistant::KnowledgeRecordKind::History => {
                self.tab = KnowledgeTab::History;
                self.selected_history = Some(id);
                self.include_archived = true;
                self.search();
                self.load_report(id);
            }
            tracelens_assistant::KnowledgeRecordKind::Case => {
                self.tab = KnowledgeTab::Cases;
                self.selected_case = Some(id);
                self.include_archived = true;
                self.load_cases_and_exports();
            }
        }
    }

    pub(crate) fn save_diagnostic(&mut self, task_id: i64, report: DiagnosticReport) {
        let scenario = report.scenario_id.replace('-', " ");
        let input = NewDiagnosticHistory {
            task_id,
            title: format!("{} · task {task_id}", title_case(&scenario)),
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

    pub(crate) fn render(&mut self, ui: &mut egui::Ui) {
        self.poll();
        ui.heading("Knowledge Base");
        ui.label("Local diagnostic history and user-curated cases. Rule findings and AI inferences remain separate from user-confirmed causes.");
        ui.horizontal(|ui| {
            for (tab, label) in [
                (KnowledgeTab::History, "Diagnostic history"),
                (KnowledgeTab::Cases, "Case library"),
                (KnowledgeTab::Compare, "Compare"),
                (KnowledgeTab::Reports, "Reports and exports"),
            ] {
                if ui.selectable_label(self.tab == tab, label).clicked() {
                    self.tab = tab;
                }
            }
        });
        ui.horizontal(|ui| {
            ui.label("Keyword");
            ui.text_edit_singleline(&mut self.keyword);
            ui.label("Tag");
            ui.text_edit_singleline(&mut self.tag_filter);
            ui.label("Scenario");
            ui.text_edit_singleline(&mut self.scenario_filter);
            ui.checkbox(&mut self.include_archived, "Include archived");
            if ui.button("Search local records").clicked() {
                self.search();
            }
        });
        ui.horizontal(|ui| {
            egui::ComboBox::from_id_salt("knowledge-severity-filter")
                .selected_text(self.severity_filter.map_or("All severities", |severity| {
                    match severity {
                        Severity::Informational => "Informational",
                        Severity::Warning => "Warning",
                        Severity::High => "High",
                    }
                }))
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut self.severity_filter, None, "All severities");
                    for (severity, label) in [
                        (Severity::Informational, "Informational"),
                        (Severity::Warning, "Warning"),
                        (Severity::High, "High"),
                    ] {
                        ui.selectable_value(&mut self.severity_filter, Some(severity), label);
                    }
                });
            egui::ComboBox::from_id_salt("knowledge-time-filter")
                .selected_text(self.time_filter_days.map_or("All time", |days| match days {
                    1 => "Last day",
                    7 => "Last 7 days",
                    30 => "Last 30 days",
                    _ => "Last 365 days",
                }))
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut self.time_filter_days, None, "All time");
                    for (days, label) in [
                        (1, "Last day"),
                        (7, "Last 7 days"),
                        (30, "Last 30 days"),
                        (365, "Last 365 days"),
                    ] {
                        ui.selectable_value(&mut self.time_filter_days, Some(days), label);
                    }
                });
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
            egui::ComboBox::from_id_salt("knowledge-process-filter")
                .selected_text(self.process_filter.as_ref().map_or_else(
                    || "All process instances".to_owned(),
                    |process| format!("PID {} · {}", process.pid, process.process_instance_id),
                ))
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut self.process_filter, None, "All process instances");
                    for process in process_options {
                        ui.selectable_value(
                            &mut self.process_filter,
                            Some(process.clone()),
                            format!("PID {} · {}", process.pid, process.process_instance_id),
                        );
                    }
                });
        });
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
        self.cases.clear();
        self.history_has_more = false;
        self.cases_has_more = false;
        self.load_history_page(None, false);
        self.load_case_page(None, false);
        self.load_exports();
    }

    fn load_history_page(&mut self, before: Option<KnowledgeCursor>, append: bool) {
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
        self.launch(move || {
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
                limit: 50,
                ..DiagnosticHistoryQuery::default()
            };
            let histories = storage_call(&shared, move |service| {
                service.search_diagnostic_history(query)
            });
            KnowledgeResult::Histories {
                append,
                result: histories,
            }
        });
    }

    fn load_case_page(&mut self, before: Option<KnowledgeCursor>, append: bool) {
        let shared = self.storage.clone();
        let keyword = nonempty(&self.keyword);
        let tag = nonempty(&self.tag_filter);
        let end = self.time_filter_days.map(|_| SystemTime::now());
        let start = self.time_filter_days.and_then(|days| {
            SystemTime::now()
                .checked_sub(std::time::Duration::from_secs(days.saturating_mul(86_400)))
        });
        let include_archived = self.include_archived;
        self.launch(move || {
            let query = KnowledgeCaseQuery {
                keyword,
                tag,
                start,
                end,
                before,
                include_archived,
                limit: 50,
            };
            KnowledgeResult::Cases {
                append,
                result: storage_call(&shared, move |service| {
                    service.search_knowledge_cases(query)
                }),
            }
        });
    }

    fn load_cases_and_exports(&mut self) {
        self.cases.clear();
        self.cases_has_more = false;
        self.load_case_page(None, false);
        self.load_exports();
    }

    fn load_exports(&mut self) {
        let shared = self.storage.clone();
        self.launch(move || {
            KnowledgeResult::Exports(storage_call(&shared, |service| {
                service.list_knowledge_exports(None, 50)
            }))
        });
    }

    fn render_history(&mut self, ui: &mut egui::Ui) {
        ui.columns(2, |columns| {
            columns[0].label(format!("{} saved diagnostic(s), page size 50", self.histories.len()));
            egui::ScrollArea::vertical().id_salt("knowledge-history-list").show(&mut columns[0], |ui| {
                for entry in self.histories.clone() {
                    ui.horizontal(|ui| {
                        if ui.selectable_label(self.selected_history == Some(entry.history_id), format!("{} · {}", entry.title, entry.case_type_label())).clicked() {
                            self.selected_history = Some(entry.history_id);
                            self.title_edit = entry.title.clone();
                            self.note_edit = entry.notes.clone();
                            self.tag_edit = entry.tags.join(", ");
                            self.load_report(entry.history_id);
                        }
                        if ui.small_button(if self.compare_ids.contains(&entry.history_id) { "✓" } else { "+" }).on_hover_text("Select for comparison").clicked() {
                            if self.compare_ids.contains(&entry.history_id) { self.compare_ids.retain(|id| *id != entry.history_id); }
                            else if self.compare_ids.len() < crate::knowledge_comparison::MAX_RECORDS { self.compare_ids.push(entry.history_id); }
                        }
                    });
                    ui.small(format!("Task {} · {:?} · {:?} · algorithm {}{}", entry.task_id, entry.severity, entry.start, entry.algorithm_version, if entry.archived { " · archived" } else { "" }));
                }
            });
            if self.history_has_more && columns[0].button("Load older diagnostics").clicked() {
                let before = self.histories.last().map(StoredDiagnosticHistory::cursor);
                self.load_history_page(before, true);
            }
            columns[1].label("Record details");
            if let Some(entry) = self.histories.iter().find(|entry| Some(entry.history_id) == self.selected_history).cloned() {
                columns[1].text_edit_singleline(&mut self.title_edit);
                columns[1].text_edit_multiline(&mut self.note_edit);
                columns[1].horizontal(|ui| {
                    ui.label("Tags, comma separated");
                    ui.text_edit_singleline(&mut self.tag_edit);
                });
                if columns[1].button("Save title, notes and tags").clicked() {
                    let shared = self.storage.clone();
                    let update = UpdateDiagnosticHistory { history_id: entry.history_id, title: self.title_edit.clone(), notes: self.note_edit.clone(), tags: parse_tags(&self.tag_edit), archived: entry.archived };
                    self.launch(move || KnowledgeResult::HistoryUpdated(storage_call(&shared, move |service| service.update_diagnostic_history(update))));
                }
                columns[1].horizontal(|ui| {
                    if ui.button(if entry.archived { "Unarchive" } else { "Archive" }).clicked() {
                        let shared = self.storage.clone();
                        let update = UpdateDiagnosticHistory { history_id: entry.history_id, title: entry.title.clone(), notes: entry.notes.clone(), tags: entry.tags.clone(), archived: !entry.archived };
                        self.launch(move || KnowledgeResult::HistoryUpdated(storage_call(&shared, move |service| service.update_diagnostic_history(update))));
                    }
                    if ui.button("Delete history record").clicked() {
                        let shared = self.storage.clone();
                        let id = entry.history_id;
                        self.launch(move || KnowledgeResult::HistoryDeleted(id, storage_call(&shared, move |service| service.delete_diagnostic_history(id))));
                    }
                });
                self.render_case_form(&mut columns[1], &entry);
                self.render_report_preview(&mut columns[1], entry.history_id);
            } else {
                columns[1].label("Select a saved diagnostic. Open Diagnostics and choose ‘Save to Knowledge Base’ to create a record.");
            }
        });
    }

    fn render_case_form(&mut self, ui: &mut egui::Ui, history: &StoredDiagnosticHistory) {
        ui.collapsing("Save a knowledge case", |ui| {
            ui.text_edit_singleline(&mut self.case_title);
            ui.label("Problem description");
            ui.text_edit_multiline(&mut self.case_problem);
            ui.label("Environment");
            ui.text_edit_multiline(&mut self.case_environment);
            ui.label("Observed symptoms");
            ui.text_edit_multiline(&mut self.case_symptoms);
            ui.label("Diagnostic process and solution");
            ui.text_edit_multiline(&mut self.case_process);
            ui.text_edit_multiline(&mut self.case_solution);
            ui.text_edit_singleline(&mut self.case_tags);
            ui.checkbox(&mut self.confirm_cause, "I explicitly confirm a cause for this case");
            if self.confirm_cause {
                ui.text_edit_multiline(&mut self.confirmed_cause);
                ui.small("Only text entered here is stored as a user-confirmed cause. Existing rule and AI candidates keep their original source labels.");
            }
            let ready = !self.case_title.trim().is_empty() && !self.case_problem.trim().is_empty();
            if ui.add_enabled(ready, egui::Button::new("Save case from this diagnosis")).clicked() {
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
        ui.label(format!("{} local case(s). Unconfirmed inferences remain candidates and are never rewritten as confirmed facts.", self.cases.len()));
        egui::ScrollArea::vertical().id_salt("knowledge-case-list").show(ui, |ui| {
            for case in self.cases.clone() {
                ui.group(|ui| {
                    let title = format!("{} · case {} · task {}", case.title, case.case_id, case.task_id);
                    if ui.selectable_label(self.selected_case == Some(case.case_id), title).clicked() { self.selected_case = Some(case.case_id); }
                    ui.label(&case.problem_description);
                    ui.small(format!("Environment · {}", case.environment));
                    ui.small(format!("Symptoms · {}", case.symptoms));
                    ui.small(format!("Diagnostic process · {}", case.diagnostic_process));
                    ui.small(format!("Solution · {}", case.solution));
                    if let Some(cause) = &case.confirmation {
                        ui.label(format!("User-confirmed cause · {}", cause.description));
                    } else {
                        ui.label("No user-confirmed cause stored.");
                    }
                    for candidate in &case.observed_candidates {
                        ui.small(format!("{:?} candidate · {} · {} evidence reference(s)", candidate.origin, candidate.description, candidate.evidence.len()));
                    }
                    if case.evidence_truncated { ui.colored_label(ui.visuals().warn_fg_color, "Evidence citations were bounded when indexed. Open the source history for the full report."); }
                    ui.small(format!("Tags · {}", case.tags.join(", ")));
                    if let Some(history_id) = case.history_id
                        && ui.button("Open source diagnostic").clicked()
                    {
                        self.open_record(history_id, tracelens_assistant::KnowledgeRecordKind::History);
                    }
                    if ui
                        .button(if case.archived { "Restore case" } else { "Archive case" })
                        .clicked()
                    {
                        let shared = self.storage.clone();
                        let id = case.case_id;
                        let archived = !case.archived;
                        self.launch(move || KnowledgeResult::CaseArchived(storage_call(&shared, move |service| service.archive_knowledge_case(id, archived))));
                    }
                });
            }
        });
        if self.cases_has_more && ui.button("Load older cases").clicked() {
            let before = self.cases.last().map(StoredKnowledgeCase::cursor);
            self.load_case_page(before, true);
        }
    }

    fn render_compare(&mut self, ui: &mut egui::Ui) {
        ui.label(format!("{} selected · maximum {}. Comparison uses saved task metadata and never assumes different recordings are comparable.", self.compare_ids.len(), crate::knowledge_comparison::MAX_RECORDS));
        if ui.button("Compare selected diagnostics").clicked() {
            self.load_comparison();
        }
        for history in &self.histories {
            if self.compare_ids.contains(&history.history_id) {
                ui.label(format!(
                    "{} · task {} · {} · {:?}",
                    history.title, history.task_id, history.scenario_id, history.severity
                ));
            }
        }
        ui.separator();
        ui.label("Comparison gates");
        ui.label("Requires matching source recording IDs, exact analysis windows, scenario and rule versions, plus complete matching source coverage. The current schema does not persist host identity, capture configuration or declared metric cadence, so cross-recording numeric comparisons are withheld.");
        if let Some(comparison) = &self.comparison {
            ui.label("Comparison result");
            for (record, count) in comparison.records.iter().zip(&comparison.anomaly_matches) {
                ui.label(format!(
                    "{} · {} matched rule observation(s)",
                    record.title, count
                ));
            }
            for limitation in &comparison.limitations {
                ui.colored_label(ui.visuals().warn_fg_color, limitation);
            }
            if comparison.anomaly_matches.is_empty() && comparison.limitations.is_empty() {
                ui.label("No numeric comparison was produced. The reports do not contain a compatible metric series.");
            }
        }
    }

    fn load_comparison(&mut self) {
        if self.compare_ids.len() < 2 {
            self.status = "Select at least two diagnostic records.".into();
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
            self.status =
                "Some selected history records are not loaded. Search the records again.".into();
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
        self.status =
            "Comparing saved task provenance and bounded rule output in the background.".into();
    }

    fn render_reports(&mut self, ui: &mut egui::Ui) {
        ui.label("Report templates");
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
        ui.checkbox(&mut self.redaction.redact_usernames, "Redact usernames");
        ui.checkbox(&mut self.redaction.redact_paths, "Redact file paths");
        ui.checkbox(&mut self.redaction.redact_addresses, "Redact IP addresses");
        ui.checkbox(
            &mut self.redaction.redact_command_lines,
            "Redact command lines",
        );
        ui.checkbox(
            &mut self.redaction.include_process_details,
            "Include process details",
        );
        ui.label("Allowed process instance IDs (comma separated, optional)");
        ui.text_edit_singleline(&mut self.report_process_filter);
        self.redaction.allowed_process_ids =
            nonempty(&self.report_process_filter).map(|value| parse_tags(&value));
        if ui
            .button("Refresh report preview for selected history")
            .clicked()
            && let Some(id) = self.selected_history
        {
            self.load_report(id);
        }
        if let Some(id) = self.selected_history {
            self.render_report_preview(ui, id);
        } else {
            ui.label("Select a diagnostic history record first.");
        }
        ui.separator();
        ui.label("Export history");
        for export in &self.exports {
            ui.small(format!(
                "{} · {} · redacted={} · {:?}",
                export.template, export.format, export.redacted, export.created_at
            ));
        }
    }

    fn render_report_preview(&mut self, ui: &mut egui::Ui, history_id: i64) {
        let Some((loaded_id, report)) = self.report.as_ref() else {
            ui.label("Loading or no saved P15 report available.");
            return;
        };
        if *loaded_id != history_id {
            ui.label("Loading saved diagnostic report…");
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
        let refresh = self.preview_cache.as_ref().is_none_or(|cached| {
            cached.history_id != history_id
                || cached.template != self.report_template
                || cached.options_key != options_key
        });
        if refresh {
            let document = match document_from_report(&report, self.report_template) {
                Ok(document) => document,
                Err(error) => {
                    ui.colored_label(
                        ui.visuals().error_fg_color,
                        format!("Report model error: {error}"),
                    );
                    return;
                }
            };
            let preview = ReportPreview::new(&document, &self.redaction);
            let markdown = preview.markdown();
            let markdown_excerpt = markdown.chars().take(12_000).collect();
            self.preview_cache = Some(CachedPreview {
                history_id,
                template: self.report_template,
                options_key,
                preview,
                markdown_excerpt,
                finding_count: document.findings.len(),
                evidence_count: document.evidence.len(),
                uncertainty_count: document.uncertainties.len(),
            });
        }
        let Some(cached) = self.preview_cache.as_ref() else {
            return;
        };
        let preview = cached.preview.clone();
        let markdown_excerpt = cached.markdown_excerpt.clone();
        let finding_count = cached.finding_count;
        let evidence_count = cached.evidence_count;
        let uncertainty_count = cached.uncertainty_count;
        let redacted_categories = preview.privacy().redacted.clone();
        let retained_categories = preview.privacy().retained.clone();
        ui.group(|ui| {
            ui.label(format!(
                "Privacy preview · redacted fields {:?} · retained fields {:?}",
                redacted_categories,
                retained_categories
            ));
            ui.small(tracelens_export::ReportPrivacy::limitations());
            ui.label("Export may contain");
            ui.label(format!(
                "{} finding(s), {} evidence citation(s), {} uncertainty note(s)",
                finding_count,
                evidence_count,
                uncertainty_count
            ));
            egui::ScrollArea::vertical()
                .max_height(120.0)
                .show(ui, |ui| {
                    ui.monospace(&markdown_excerpt);
                    if markdown_excerpt.len() >= 12_000 {
                        ui.small("Preview excerpt is limited to 12,000 characters. The export uses the full sanitized report.");
                    }
                });
            ui.label("Destination path (new file only)");
            ui.text_edit_singleline(&mut self.output_path);
            if ui
                .add_enabled(
                    !self.output_path.trim().is_empty(),
                    egui::Button::new(format!("Export {}", self.report_format.extension())),
                )
                .clicked()
            {
                let path = std::path::PathBuf::from(self.output_path.trim());
                let format = self.report_format;
                let template = self.report_template;
                let redacted = !preview.privacy().redacted.is_empty();
                let shared = self.storage.clone();
                self.launch(move || {
                    let result = preview
                        .render(format)
                        .map_err(|error| error.to_string())
                        .and_then(|bytes| {
                            std::fs::OpenOptions::new()
                                .write(true)
                                .create_new(true)
                                .open(&path)
                                .and_then(|mut file| {
                                    std::io::Write::write_all(&mut file, &bytes)?;
                                    file.sync_all()
                                })
                                .map_err(|error| format!("write {}: {error}", path.display()))
                        });
                    let result = if result.is_ok() {
                        let input = NewKnowledgeExport {
                            history_id: Some(history_id),
                            template: template.label().into(),
                            format: format.label().into(),
                            redacted,
                        };
                        storage_call(&shared, move |service| {
                            service.record_knowledge_export(input)
                        })
                        .map(|_| ())
                    } else {
                        result
                    };
                    KnowledgeResult::Exported(result)
                });
            }
        });
    }

    fn load_report(&mut self, history_id: i64) {
        self.report = None;
        self.preview_cache = None;
        let shared = self.storage.clone();
        self.launch(move || {
            KnowledgeResult::Report(
                history_id,
                storage_call(&shared, move |service| {
                    service.get_diagnostic_history_report(history_id)
                }),
            )
        });
    }

    fn launch(&mut self, operation: impl FnOnce() -> KnowledgeResult + Send + 'static) {
        if self.pending.len() >= 16 {
            self.status = "Knowledge background work is at its 16-task limit. Wait for a result before submitting another request.".into();
            return;
        }
        let (sender, receiver) = mpsc::channel();
        match thread::Builder::new()
            .name("tracelens-knowledge-query".into())
            .spawn(move || {
                let _ = sender.send(operation());
            }) {
            Ok(_worker) => self.pending.push(receiver),
            Err(error) => self.status = format!("Could not start background task: {error}"),
        }
    }

    fn poll(&mut self) {
        let mut pending = Vec::new();
        let receivers = std::mem::take(&mut self.pending);
        for receiver in receivers {
            match receiver.try_recv() {
                Ok(result) => match result {
                    KnowledgeResult::Histories {
                        append,
                        result: Ok(rows),
                    } => {
                        self.history_has_more =
                            rows.len() == tracelens_storage::MAX_KNOWLEDGE_PAGE_SIZE;
                        if append {
                            self.histories.extend(rows);
                        } else {
                            self.histories = rows;
                        }
                        if let Some(entry) = self
                            .histories
                            .iter()
                            .find(|entry| Some(entry.history_id) == self.selected_history)
                        {
                            self.title_edit = entry.title.clone();
                            self.note_edit = entry.notes.clone();
                            self.tag_edit = entry.tags.join(", ");
                        }
                        self.status = format!(
                            "Loaded {} local diagnostic history record(s).",
                            self.histories.len()
                        );
                    }
                    KnowledgeResult::Histories {
                        result: Err(error), ..
                    }
                    | KnowledgeResult::Cases {
                        result: Err(error), ..
                    }
                    | KnowledgeResult::Exports(Err(error))
                    | KnowledgeResult::HistoryCreated(Err(error))
                    | KnowledgeResult::HistoryUpdated(Err(error))
                    | KnowledgeResult::HistoryDeleted(_, Err(error))
                    | KnowledgeResult::CaseSaved(Err(error))
                    | KnowledgeResult::CaseArchived(Err(error))
                    | KnowledgeResult::Exported(Err(error))
                    | KnowledgeResult::Compared(Err(error)) => self.status = error,
                    KnowledgeResult::Cases {
                        append,
                        result: Ok(rows),
                    } => {
                        self.cases_has_more =
                            rows.len() == tracelens_storage::MAX_KNOWLEDGE_PAGE_SIZE;
                        if append {
                            self.cases.extend(rows);
                        } else {
                            self.cases = rows;
                        }
                    }
                    KnowledgeResult::Exports(Ok(rows)) => self.exports = rows,
                    KnowledgeResult::Report(id, Ok(report)) => self.report = Some((id, report)),
                    KnowledgeResult::Report(_, Err(error)) => self.status = error,
                    KnowledgeResult::HistoryCreated(Ok(history)) => {
                        self.status = format!("Saved diagnostic history {}.", history.history_id);
                        self.selected_history = Some(history.history_id);
                        self.search();
                    }
                    KnowledgeResult::HistoryUpdated(Ok(history)) => {
                        self.status = format!("Updated diagnostic history {}.", history.history_id);
                        self.search();
                    }
                    KnowledgeResult::HistoryDeleted(id, Ok(())) => {
                        self.histories.retain(|row| row.history_id != id);
                        self.selected_history = None;
                        self.status = format!(
                            "Deleted history metadata {id}. Source task and raw evidence remain intact."
                        );
                    }
                    KnowledgeResult::CaseSaved(Ok(case)) => {
                        self.status = format!(
                            "Saved case {}. Rule and AI candidates remain unconfirmed.",
                            case.case_id
                        );
                        self.load_cases_and_exports();
                    }
                    KnowledgeResult::CaseArchived(Ok(case)) => {
                        self.status = format!("Archived case {}.", case.case_id);
                        self.load_cases_and_exports();
                    }
                    KnowledgeResult::Exported(Ok(())) => {
                        self.status =
                            "Report exported. Export metadata was recorded locally.".into();
                        self.load_cases_and_exports();
                    }
                    KnowledgeResult::Compared(Ok(comparison)) => {
                        self.status = "Comparison finished. Numeric metric deltas are withheld when recording comparability cannot be established.".into();
                        self.comparison = Some(comparison);
                    }
                },
                Err(mpsc::TryRecvError::Empty) => pending.push(receiver),
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.status = "Background task ended without a result.".into()
                }
            }
        }
        self.pending = pending;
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
        let service = guard
            .as_ref()
            .ok_or_else(|| "Storage is not ready.".to_owned())?;
        create(service).map_err(|error| error.to_string())?
    };
    reply
        .recv()
        .map_err(|error| format!("storage reply failed: {error}"))?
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
    document.title = format!("TraceLens diagnostic report · {}", report.scenario_id);
    document.environment.push(
        "Host identity and Windows build were not persisted with this diagnostic task.".into(),
    );
    document.data_sources.push(format!(
        "Analysis algorithm {} · schema {}",
        report.algorithm_version, report.schema_version
    ));
    for case in &report.cases {
        if !template_includes_case(template, &case.case_type) {
            continue;
        }
        for source in &case.source_coverage {
            document.data_sources.push(format!(
                "{:?} · {:?} · {} rows · losses {} · query limit {}",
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
                    "Candidate cause ({:?}) · {} · support score {}. Ranking reasons: {}",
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
                    "Rule finding · {} · {} · {:?} · {:?}",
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
                .push(format!("Further analysis recommended · {recommendation}"));
        }
    }
    document
        .uncertainties
        .extend(report.limitations.iter().cloned());
    if document.data_sources.is_empty() {
        document
            .data_sources
            .push("No source coverage rows were persisted.".into());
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
            DiagnosticCaseType::SystemStall => "System stall",
            DiagnosticCaseType::CpuAnomaly => "CPU anomaly",
            DiagnosticCaseType::DiskIoAnomaly => "Disk I/O anomaly",
            DiagnosticCaseType::MemoryGrowth => "Memory growth",
            DiagnosticCaseType::SlowApplicationStart => "Slow application start",
            DiagnosticCaseType::NetworkAnomaly => "Network anomaly",
            DiagnosticCaseType::FrequentFileActivity => "Frequent file activity",
            DiagnosticCaseType::Other(_) => "Other",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::template_includes_case;
    use tracelens_analysis::root_cause::DiagnosticCaseType;
    use tracelens_export::ReportTemplate;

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
}
