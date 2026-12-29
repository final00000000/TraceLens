//! User-confirmed diagnostic workflows, rule management, and plugin controls.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime};

use eframe::egui;
use tracelens_analysis::root_cause::{
    DiagnosticEvidenceReference as RootEvidenceReference, DiagnosticReport as RootCauseReport,
};
use tracelens_analysis::rules::{
    DiagnosticRunReport, DiagnosticSourceCoverage, DiagnosticSourceState, ObservationKind,
    RuleDataSource, RuleDefinition, RuleExecution, RuleObservation, evaluate_rules,
};
use tracelens_analysis::scenarios::{
    BUILTIN_SCENARIOS, DiagnosticScenarioTemplate, builtin_rule_definitions,
};
use tracelens_metrics::{MetricSource, SamplingSchedule};
use tracelens_model::{ProcessAction, TraceEventKind};
use tracelens_network::NetworkEventKind;
use tracelens_profiles::{PluginCapability, PluginStatus};
use tracelens_storage::{
    DiagnosticTaskState, DiagnosticTaskUpdate, EventOrder, EventQuery, FileActivityQuery,
    MetricOrder, MetricQuery, NetworkEventQuery, ProcessInstanceQuery, StorageError,
    StorageService, StoredDiagnosticTask,
};

use crate::app::SharedStorage;
use crate::diagnostic_plugins::{PluginCommand, PluginWorker};

const HISTORY_LIMIT: usize = 50;
const REPLAY_ROW_LIMIT: usize = 10_000;
const PLUGIN_STATUS_LIMIT: usize = 128;

type TaskReply = Receiver<Result<StoredDiagnosticTask, StorageError>>;
type RulesReply = Receiver<Result<Vec<RuleDefinition>, String>>;
type HistoryReply = Receiver<Result<Vec<StoredDiagnosticTask>, StorageError>>;
type ExecutionsReply = Receiver<Result<Vec<RuleExecution>, StorageError>>;
type WorkerReply = Receiver<Result<StoredDiagnosticTask, String>>;

#[derive(Clone)]
enum WorkflowMode {
    Collect,
    Replay {
        source_task_id: i64,
        session_id: Option<i64>,
        monitor_run_id: Option<i64>,
        interval: tracelens_analysis::TimeRange,
        rule: Option<Box<RuleDefinition>>,
    },
}

struct WorkflowWorker {
    cancellation: Arc<AtomicBool>,
    reply: WorkerReply,
    handle: JoinHandle<()>,
}

struct RootAnalysisWorker {
    task_id: i64,
    reply: Receiver<Result<RootCauseReport, String>>,
    handle: JoinHandle<()>,
}

/// State for the Diagnostics page. Collection and replay execute off the UI thread.
pub(crate) struct DiagnosticsCenter {
    shared_storage: SharedStorage,
    selected_scenario: String,
    consent_open: bool,
    preflight_reply: Option<Receiver<Result<String, String>>>,
    preflight: Option<Result<String, String>>,
    create_reply: Option<(WorkflowMode, TaskReply)>,
    worker: Option<WorkflowWorker>,
    root_analysis_worker: Option<RootAnalysisWorker>,
    root_report: Option<(i64, Result<RootCauseReport, String>)>,
    completed_workers: Vec<JoinHandle<()>>,
    history_reply: Option<HistoryReply>,
    history: Vec<StoredDiagnosticTask>,
    selected_task_id: Option<i64>,
    selected_task: Option<StoredDiagnosticTask>,
    executions_reply: Option<(i64, ExecutionsReply)>,
    executions: Vec<RuleExecution>,
    rules_reply: Option<RulesReply>,
    rules: Vec<RuleDefinition>,
    rules_seeded: bool,
    edited_rule: Option<RuleDefinition>,
    edited_rule_json: String,
    plugin_worker: Option<PluginWorker>,
    plugin_busy: bool,
    plugin_manifest_path: String,
    plugin_module_path: String,
    plugin_statuses: Vec<PluginStatus>,
    plugin_error: Option<String>,
    plugin_input: String,
    plugin_output: Option<String>,
    initialized: bool,
    status: String,
}

impl DiagnosticsCenter {
    pub(crate) fn new(shared_storage: SharedStorage) -> Self {
        let (plugin_worker, plugin_error) = match PluginWorker::start() {
            Ok(worker) => (Some(worker), None),
            Err(error) => (None, Some(error)),
        };
        Self {
            shared_storage,
            selected_scenario: BUILTIN_SCENARIOS[0].scenario_id.to_owned(),
            consent_open: false,
            preflight_reply: None,
            preflight: None,
            create_reply: None,
            worker: None,
            root_analysis_worker: None,
            root_report: None,
            completed_workers: Vec::new(),
            history_reply: None,
            history: Vec::new(),
            selected_task_id: None,
            selected_task: None,
            executions_reply: None,
            executions: Vec::new(),
            rules_reply: None,
            rules: Vec::new(),
            rules_seeded: false,
            edited_rule: None,
            edited_rule_json: String::new(),
            plugin_worker,
            plugin_busy: false,
            plugin_manifest_path: String::new(),
            plugin_module_path: String::new(),
            plugin_statuses: Vec::new(),
            plugin_error,
            plugin_input: "{}".to_owned(),
            plugin_output: None,
            initialized: false,
            status: "Waiting for local storage".to_owned(),
        }
    }

    pub(crate) fn poll(&mut self) {
        let mut unfinished_workers = Vec::new();
        for handle in self.completed_workers.drain(..) {
            if handle.is_finished() {
                if handle.join().is_err() {
                    self.plugin_error = Some("a diagnostic setup worker panicked".to_owned());
                }
            } else {
                unfinished_workers.push(handle);
            }
        }
        self.completed_workers = unfinished_workers;
        if let Some(reply) = self.preflight_reply.take() {
            match reply.try_recv() {
                Ok(result) => self.preflight = Some(result),
                Err(mpsc::TryRecvError::Empty) => self.preflight_reply = Some(reply),
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.preflight =
                        Some(Err("Permission preflight worker disconnected.".to_owned()))
                }
            }
        }
        if self.plugin_busy
            && let Some(worker) = &self.plugin_worker
        {
            match worker.poll() {
                Ok(Some(update)) => {
                    self.plugin_statuses = update.statuses;
                    self.plugin_output = update.output;
                    self.plugin_error = update.error;
                    self.plugin_busy = false;
                }
                Ok(None) => {}
                Err(error) => {
                    self.plugin_error = Some(error);
                    self.plugin_busy = false;
                }
            }
        }
        if !self.initialized && self.storage_ready() {
            self.initialized = true;
            self.seed_and_load_rules();
            self.refresh_history();
        }
        if let Some(reply) = self.rules_reply.take() {
            match reply.try_recv() {
                Ok(Ok(rules)) => {
                    self.rules = rules;
                    self.rules_seeded = true;
                }
                Ok(Err(error)) => self.plugin_error = Some(error),
                Err(mpsc::TryRecvError::Empty) => self.rules_reply = Some(reply),
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.plugin_error = Some("rule-list worker disconnected".to_owned())
                }
            }
        }
        if let Some(reply) = self.history_reply.take() {
            match reply.try_recv() {
                Ok(Ok(history)) => self.history = history,
                Ok(Err(error)) => self.plugin_error = Some(error.to_string()),
                Err(mpsc::TryRecvError::Empty) => self.history_reply = Some(reply),
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.plugin_error = Some("diagnostic history worker disconnected".to_owned())
                }
            }
        }
        if let Some((mode, reply)) = self.create_reply.take() {
            match reply.try_recv() {
                Ok(Ok(task)) => self.launch_worker(task, mode),
                Ok(Err(error)) => self.plugin_error = Some(error.to_string()),
                Err(mpsc::TryRecvError::Empty) => self.create_reply = Some((mode, reply)),
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.plugin_error = Some("diagnostic task creation disconnected".to_owned())
                }
            }
        }
        if let Some(worker) = self.worker.take() {
            match worker.reply.try_recv() {
                Ok(Ok(task)) => {
                    self.completed_workers.push(worker.handle);
                    self.selected_task_id = Some(task.task_id);
                    self.selected_task = Some(task);
                    self.status = "Diagnostic task completed".to_owned();
                    self.load_executions();
                    self.refresh_history();
                }
                Ok(Err(error)) => {
                    self.completed_workers.push(worker.handle);
                    self.status = format!("Diagnostic task failed · {error}");
                    self.plugin_error = Some(error);
                    self.refresh_history();
                }
                Err(mpsc::TryRecvError::Empty) => self.worker = Some(worker),
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.completed_workers.push(worker.handle);
                    self.status = "Diagnostic worker disconnected".to_owned();
                }
            }
        }
        if let Some((task_id, reply)) = self.executions_reply.take() {
            match reply.try_recv() {
                Ok(Ok(executions)) => self.executions = executions,
                Ok(Err(error)) => self.plugin_error = Some(error.to_string()),
                Err(mpsc::TryRecvError::Empty) => self.executions_reply = Some((task_id, reply)),
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.plugin_error = Some("rule execution history disconnected".to_owned())
                }
            }
        }
        if let Some(worker) = self.root_analysis_worker.take() {
            match worker.reply.try_recv() {
                Ok(result) => {
                    self.completed_workers.push(worker.handle);
                    if self.selected_task_id == Some(worker.task_id) {
                        self.root_report = Some((worker.task_id, result));
                    }
                }
                Err(mpsc::TryRecvError::Empty) => self.root_analysis_worker = Some(worker),
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.completed_workers.push(worker.handle);
                    if self.selected_task_id == Some(worker.task_id) {
                        self.root_report = Some((
                            worker.task_id,
                            Err("root-cause analysis worker disconnected".to_owned()),
                        ));
                    }
                }
            }
        }
        self.schedule_root_analysis();
    }

    pub(crate) fn render(
        &mut self,
        ui: &mut egui::Ui,
    ) -> Option<crate::assistant::AssistantNavigation> {
        self.poll();
        ui.heading("Diagnostics & Extensions");
        ui.label("Local rule-driven diagnostics with bounded, user-requested collection.");
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            ui.selectable_value(
                &mut self.selected_scenario,
                "system-stall".to_owned(),
                "System stall",
            );
            ui.selectable_value(&mut self.selected_scenario, "cpu-anomaly".to_owned(), "CPU");
            ui.selectable_value(
                &mut self.selected_scenario,
                "memory-growth".to_owned(),
                "Memory",
            );
            ui.selectable_value(
                &mut self.selected_scenario,
                "disk-io-anomaly".to_owned(),
                "Disk I/O",
            );
            ui.selectable_value(
                &mut self.selected_scenario,
                "slow-application-start".to_owned(),
                "Startup",
            );
            ui.selectable_value(
                &mut self.selected_scenario,
                "network-anomaly".to_owned(),
                "Network",
            );
            ui.selectable_value(
                &mut self.selected_scenario,
                "frequent-file-access".to_owned(),
                "File activity",
            );
        });

        if let Some(scenario) = scenario(&self.selected_scenario) {
            self.render_scenario(ui, scenario);
        }
        ui.add_space(12.0);
        ui.group(|ui| {
            ui.label(egui::RichText::new("AUTOMATED TASK").strong());
            ui.label(&self.status);
            if self.worker.is_some() {
                if ui.button("Stop diagnostic task").clicked() {
                    if let Some(worker) = &self.worker {
                        worker.cancellation.store(true, Ordering::Release);
                    }
                    self.status = "Cancellation requested. Collectors will be stopped.".to_owned();
                }
            } else if self.create_reply.is_none() && self.worker.is_none() {
                if ui
                    .add_enabled(
                        self.rules_seeded,
                        egui::Button::new("Review collection and continue…"),
                    )
                    .clicked()
                {
                    self.review_collection();
                }
                if !self.rules_seeded {
                    ui.small("The local rule catalog is loading or unavailable. Collection cannot start yet.");
                }
            }
        });
        if self.consent_open {
            self.render_consent_window(ui.ctx());
        }
        let navigation = self.render_task_detail(ui);
        self.render_rule_manager(ui);
        self.render_plugin_manager(ui);
        self.render_history(ui);
        if let Some(error) = &self.plugin_error {
            ui.colored_label(egui::Color32::LIGHT_RED, error);
        }
        navigation
    }

    fn schedule_root_analysis(&mut self) {
        let Some(task) = self.selected_task.clone() else {
            self.root_report = None;
            return;
        };
        if self
            .root_report
            .as_ref()
            .is_some_and(|(task_id, _)| *task_id == task.task_id)
            || self
                .root_analysis_worker
                .as_ref()
                .is_some_and(|worker| worker.task_id == task.task_id)
        {
            return;
        }
        if self.root_analysis_worker.is_some() {
            return;
        }
        let Some(report) = task.report else {
            self.root_report = Some((
                task.task_id,
                Err("This task has no saved rule report.".to_owned()),
            ));
            return;
        };
        self.root_report = None;
        let task_id = task.task_id;
        let session_id = task.session_id;
        let monitor_run_id = task.monitor_run_id;
        let shared_storage = Arc::clone(&self.shared_storage);
        let (sender, reply) = mpsc::sync_channel(1);
        match thread::Builder::new()
            .name(format!("tracelens-root-analysis-{task_id}"))
            .spawn(move || {
                let requested_sources = [
                    RuleDataSource::ProcessEvents,
                    RuleDataSource::SystemMetrics,
                    RuleDataSource::FileEvents,
                    RuleDataSource::NetworkEvents,
                ];
                let (observations, observed_coverage, query_notes) = load_observations(
                    &shared_storage,
                    session_id,
                    monitor_run_id,
                    &requested_sources,
                    &report.interval,
                );
                let mut report = report;
                report.notes.extend(query_notes);
                let result = tracelens_analysis::root_cause::analyze_rule_report_with_observations(
                    &report,
                    session_id,
                    monitor_run_id,
                    &observations,
                    &observed_coverage,
                )
                .map_err(|error| error.to_string());
                let _ = sender.send(result);
            }) {
            Ok(handle) => {
                self.root_analysis_worker = Some(RootAnalysisWorker {
                    task_id,
                    reply,
                    handle,
                });
            }
            Err(error) => {
                self.root_report = Some((
                    task_id,
                    Err(format!("start root-cause analysis worker: {error}")),
                ));
            }
        }
    }

    fn render_scenario(&mut self, ui: &mut egui::Ui, scenario: &DiagnosticScenarioTemplate) {
        ui.group(|ui| {
            ui.label(egui::RichText::new(scenario.name).strong());
            ui.label(scenario.description);
            ui.label(format!(
                "Recommended collection · {} seconds",
                scenario.recommended_duration.as_secs()
            ));
            ui.label(format!(
                "Providers · {}",
                scenario.required_providers.join(", ")
            ));
            ui.label(format!(
                "Metrics · {}",
                if scenario.required_metrics.is_empty() {
                    "none".to_owned()
                } else {
                    scenario.required_metrics.join(", ")
                }
            ));
            ui.label(format!(
                "Rules · {}",
                if scenario.rule_ids.is_empty() {
                    "none for this measurement boundary".to_owned()
                } else {
                    scenario.rule_ids.join(", ")
                }
            ));
            for limitation in scenario.measurement_limitations {
                ui.small(format!("Boundary · {limitation}"));
            }
        });
    }

    fn render_consent_window(&mut self, context: &egui::Context) {
        let Some(scenario) = scenario(&self.selected_scenario) else {
            self.consent_open = false;
            return;
        };
        let mut open = self.consent_open;
        let mut start_collection = false;
        let mut close_window = false;
        egui::Window::new("Confirm diagnostic collection")
            .collapsible(false)
            .resizable(false)
            .open(&mut open)
            .show(context, |ui| {
                ui.label(format!("TraceLens will collect locally for up to {} seconds.", scenario.recommended_duration.as_secs()));
                ui.label("Current collection starts the existing process, file, and network ETW session together. Scenario-specific provider selection is not available in this build.");
                ui.label("System metrics will run in a separate local monitor. No packet payloads are collected or uploaded.");
                ui.label("ETW providers can require an elevated process token. Actual provider startup is checked and any failure is recorded.");
                match &self.preflight {
                    Some(Ok(message)) => { ui.label(message); }
                    Some(Err(message)) => { ui.colored_label(egui::Color32::LIGHT_RED, message); }
                    None => { ui.spinner(); ui.label("Checking platform and token permissions before collection…"); }
                }
                ui.horizontal(|ui| {
                    if ui.add_enabled(self.preflight.as_ref().is_some_and(Result::is_ok), egui::Button::new("Start this one-time task")).clicked() {
                        self.begin_task(scenario);
                        start_collection = true;
                    }
                    if ui.button("Cancel").clicked() {
                        close_window = true;
                    }
                });
            });
        self.consent_open = open;
        if start_collection {
            self.begin_task(scenario);
            self.consent_open = false;
        } else if close_window {
            self.consent_open = false;
        }
    }

    fn review_collection(&mut self) {
        self.consent_open = true;
        self.preflight = None;
        let (sender, reply) = mpsc::sync_channel(1);
        match thread::Builder::new()
            .name("tracelens-diagnostic-preflight".to_owned())
            .spawn(move || {
                let _ = sender.send(collection_preflight());
            }) {
            Ok(handle) => {
                self.completed_workers.push(handle);
                self.preflight_reply = Some(reply);
            }
            Err(error) => {
                self.preflight = Some(Err(format!("Start permission preflight: {error}")))
            }
        }
    }

    fn begin_task(&mut self, scenario: &DiagnosticScenarioTemplate) {
        let Some(reply) = self.with_service(|service| {
            service.create_diagnostic_task(
                scenario.scenario_id,
                scenario.recommended_duration + Duration::from_secs(120),
            )
        }) else {
            self.plugin_error = Some("local storage is not ready".to_owned());
            return;
        };
        match reply {
            Ok(reply) => {
                self.status = format!("Creating {} task…", scenario.name);
                self.create_reply = Some((WorkflowMode::Collect, reply));
            }
            Err(error) => self.plugin_error = Some(error.to_string()),
        }
    }

    fn launch_worker(&mut self, task: StoredDiagnosticTask, mode: WorkflowMode) {
        let cancellation = Arc::new(AtomicBool::new(false));
        let worker_cancel = Arc::clone(&cancellation);
        let shared = Arc::clone(&self.shared_storage);
        let scenario_id = task.scenario_id.clone();
        let (sender, reply) = mpsc::sync_channel(1);
        let task_id = task.task_id;
        let spawn = thread::Builder::new()
            .name(format!("tracelens-diagnostic-{}", task.task_id))
            .spawn(move || {
                let result = run_diagnostic_task(shared, task, &scenario_id, worker_cancel, mode);
                let _ = sender.send(result);
            });
        match spawn {
            Ok(handle) => {
                self.status = "Running one-time collection and diagnostic replay".to_owned();
                self.worker = Some(WorkflowWorker {
                    cancellation,
                    reply,
                    handle,
                });
            }
            Err(error) => {
                let message = format!("start diagnostic worker: {error}");
                self.status = format!("Diagnostic task failed · {message}");
                self.plugin_error = Some(message.clone());
                let _ = call_storage(&self.shared_storage, |service| {
                    service.update_diagnostic_task(DiagnosticTaskUpdate {
                        task_id,
                        state: DiagnosticTaskState::Failed,
                        session_id: None,
                        monitor_run_id: None,
                        error_message: Some(message),
                        report: None,
                    })
                });
                self.refresh_history();
            }
        }
    }

    fn render_task_detail(
        &mut self,
        ui: &mut egui::Ui,
    ) -> Option<crate::assistant::AssistantNavigation> {
        let mut navigation = None;
        if let Some(task) = &self.selected_task {
            ui.group(|ui| {
                ui.label(egui::RichText::new("LATEST REPORT").strong());
                ui.label(format!(
                    "Task {} · {} · {:?}",
                    task.task_id, task.scenario_id, task.state
                ));
                if let Some(report) = &task.report {
                    ui.label(format!(
                        "Interval · {:?} to {:?}",
                        report.interval.start, report.interval.end
                    ));
                    for coverage in &report.source_coverage {
                        ui.label(format!(
                            "{:?} · {:?} · {} records · loss {} · limit reached {} · {}",
                            coverage.source,
                            coverage.state,
                            coverage.observed_records,
                            coverage.losses_reported,
                            coverage.query_limit_reached,
                            coverage.explanation
                        ));
                    }
                    for note in &report.notes {
                        ui.small(note);
                    }
                }
                for execution in &self.executions {
                    ui.label(format!(
                        "{} v{} · {:?} · {:?} · {}",
                        execution.rule_id,
                        execution.rule_version,
                        execution.state,
                        execution.severity,
                        execution.explanation
                    ));
                    for matched in &execution.matches {
                        ui.small(format!(
                            "{} · {} evidence references · {:?}",
                            matched.explanation, matched.evidence_count, matched.time_range
                        ));
                        for reference in &matched.evidence_references {
                            ui.small(format!("Evidence · {reference:?}"));
                        }
                    }
                }
            });
            ui.group(|ui| {
                ui.label(egui::RichText::new("P15 SYSTEM ISSUE ANALYSIS").strong());
                match self.root_report.as_ref() {
                    Some((task_id, Ok(report))) if *task_id == task.task_id => {
                        if ui.button("Save to Knowledge Base").clicked() {
                            navigation = Some(crate::assistant::AssistantNavigation::SaveDiagnostic {
                                task_id: *task_id,
                                report: Box::new(report.clone()),
                            });
                        }
                        ui.label(format!(
                            "{} finding(s) · {} candidate(s) · confidence {:?}",
                            report.cases.first().map_or(0, |case| case.findings.len()),
                            report.cases.first().map_or(0, |case| case.candidate_causes.len()),
                            report.cases.first().map_or(
                                tracelens_analysis::ConfidenceLevel::Low,
                                |case| case.confidence
                            )
                        ));
                        ui.small(
                            "Evidence support is ranked ordinally. Time overlap is correlation and does not establish causation.",
                        );
                        if let Some(case) = report.cases.first() {
                            ui.label(format!(
                                "Case · {:?} · {:?} to {:?}",
                                case.case_type, case.start_time, case.end_time
                            ));
                            ui.label(format!(
                                "Process instances · {} · related metrics · {} · events · {} · relations · {}",
                                case.affected_processes.len(),
                                case.related_metrics.len(),
                                case.related_events.len(),
                                case.related_relations.len()
                            ));
                            ui.collapsing("Issue timeline", |ui| {
                                for entry in report.timeline.entries.iter().take(100) {
                                    ui.horizontal_wrapped(|ui| {
                                        ui.label(format!(
                                            "{:?} · {}",
                                            entry.timestamp, entry.title
                                        ));
                                        for reference in entry.evidence_references.iter().take(4) {
                                            if ui.small_button(format!("Open {}", evidence_label(reference))).clicked() {
                                                navigation = root_evidence_navigation(reference);
                                            }
                                        }
                                    });
                                }
                                if report.timeline.entries.len() > 100 {
                                    ui.small(format!(
                                        "Showing 100 of {} timeline entries.",
                                        report.timeline.entries.len()
                                    ));
                                }
                                if report.timeline.entries.is_empty() {
                                    ui.label("No rule-match timeline entries were available for this task.");
                                }
                            });
                            for candidate in case.candidate_causes.iter().take(20) {
                                ui.collapsing(
                                    format!(
                                        "{} · {:?} · support {} / 100",
                                        candidate.description,
                                        candidate.evidence_level,
                                        candidate.support_score
                                    ),
                                    |ui| {
                                        ui.label(format!(
                                            "Window · {:?} to {:?}",
                                            candidate.time_range.start,
                                            candidate.time_range.end
                                        ));
                                        if let Some(process) = &candidate.process {
                                            ui.label(format!(
                                                "Process instance · PID {} · {}",
                                                process.pid, process.process_instance_id
                                            ));
                                        } else {
                                            ui.small("No process-instance identity was retained for this finding.");
                                        }
                                        for reason in &candidate.ranking_reasons {
                                            ui.small(reason);
                                        }
                                        for counter in &candidate.counter_evidence {
                                            ui.colored_label(egui::Color32::LIGHT_BLUE, format!("Counter-evidence · {counter}"));
                                        }
                                        ui.horizontal_wrapped(|ui| {
                                            for reference in candidate.evidence_references.iter().take(12) {
                                                if ui.small_button(format!("Open {}", evidence_label(reference))).clicked() {
                                                    navigation = root_evidence_navigation(reference);
                                                }
                                            }
                                        });
                                        if candidate.evidence_references.len() > 12 {
                                            ui.small(format!(
                                                "Showing 12 of {} evidence references.",
                                                candidate.evidence_references.len()
                                            ));
                                        }
                                    },
                                );
                            }
                            if case.candidate_causes.len() > 20 {
                                ui.small(format!(
                                    "Showing the top 20 of {} ranked candidates.",
                                    case.candidate_causes.len()
                                ));
                            }
                            ui.collapsing("Data limits and recommendations", |ui| {
                                for coverage in &case.source_coverage {
                                    ui.small(format!(
                                        "Query {:?} · {:?} · {} rows · loss {} · limit reached {} · {}",
                                        coverage.source,
                                        coverage.state,
                                        coverage.observed_records,
                                        coverage.losses_reported,
                                        coverage.query_limit_reached,
                                        coverage.explanation
                                    ));
                                }
                                for limitation in &case.limitations {
                                    ui.small(format!("Limit · {limitation}"));
                                }
                                for recommendation in &case.recommendations {
                                    ui.small(format!("Next · {recommendation}"));
                                }
                            });
                        }
                    }
                    Some((task_id, Err(error))) if *task_id == task.task_id => {
                        ui.colored_label(egui::Color32::LIGHT_RED, error);
                    }
                    _ => {
                        ui.spinner();
                        ui.label("Building the bounded case and evidence ranking in the background…");
                    }
                }
            });
        }
        navigation
    }

    fn render_rule_manager(&mut self, ui: &mut egui::Ui) {
        ui.collapsing("Diagnostic rules", |ui| {
            if !self.rules_seeded {
                ui.label("Loading versioned rules…");
            }
            let mut toggle_version = None;
            let mut selected_rule = None;
            for rule in &self.rules {
                ui.horizontal(|ui| {
                    if ui
                        .selectable_label(
                            self.edited_rule.as_ref().is_some_and(|edited| {
                                edited.rule_id == rule.rule_id && edited.version == rule.version
                            }),
                            format!(
                                "{} v{} · {}",
                                rule.name,
                                rule.version,
                                if rule.enabled { "enabled" } else { "disabled" }
                            ),
                        )
                        .clicked()
                    {
                        selected_rule = Some(rule.clone());
                    }
                    if ui
                        .button(if rule.enabled { "Disable" } else { "Enable" })
                        .clicked()
                    {
                        toggle_version = Some((rule.rule_id.clone(), rule.version));
                    }
                });
            }
            if let Some((id, version)) = toggle_version {
                self.toggle_rule(&id, version);
            }
            if let Some(rule) = selected_rule {
                self.edited_rule_json = serde_json::to_string_pretty(&rule).unwrap_or_default();
                self.edited_rule = Some(rule);
            }
            if let Some(original) = self.edited_rule.clone() {
                ui.separator();
                ui.label(format!(
                    "Edit {} · current version {}",
                    original.rule_id, original.version
                ));
                ui.label("Edit versioned JSON to change conditions, sources, priority, severity, and descriptions.");
                ui.add(egui::TextEdit::multiline(&mut self.edited_rule_json).desired_rows(12));
                if ui.button("Validate and save as a new rule version").clicked() {
                    match serde_json::from_str::<RuleDefinition>(&self.edited_rule_json) {
                        Ok(mut next) if next.rule_id == original.rule_id => {
                            let Some(version) = self.rules.iter()
                                .filter(|rule| rule.rule_id == original.rule_id)
                                .map(|rule| rule.version)
                                .max()
                                .unwrap_or(original.version)
                                .checked_add(1) else {
                                    self.plugin_error = Some("Rule version has reached the supported maximum.".to_owned());
                                    return;
                                };
                            next.version = version;
                            next.enabled = true;
                            match tracelens_analysis::rules::validate_rule(&next) {
                                Ok(()) => self.save_rule(next),
                                Err(error) => self.plugin_error = Some(error.to_string()),
                            }
                        }
                        Ok(_) => {
                            self.plugin_error = Some(
                                "A rule edit must keep its rule_id stable.".to_owned(),
                            )
                        }
                        Err(error) => {
                            self.plugin_error = Some(format!("Invalid rule JSON: {error}"))
                        }
                    }
                }
            }
        });
    }

    fn render_plugin_manager(&mut self, ui: &mut egui::Ui) {
        ui.collapsing("WASM plugin manager", |ui| {
            ui.label("Core WASM modules run without WASI or host imports. Extensions start disabled.");
            ui.small("Plugins process only the JSON you submit here. Registration and enablement last until the app closes. Automatic collection does not share data with plugins.");
            let available = !self.plugin_busy && self.plugin_worker.is_some();
            ui.horizontal(|ui| {
                ui.label("Manifest");
                ui.text_edit_singleline(&mut self.plugin_manifest_path);
            });
            ui.horizontal(|ui| {
                ui.label("WASM module");
                ui.text_edit_singleline(&mut self.plugin_module_path);
            });
            if ui.add_enabled(available, egui::Button::new("Register selected package")).clicked() {
                self.submit_plugin(PluginCommand::Register {
                    manifest: self.plugin_manifest_path.clone(),
                    module: self.plugin_module_path.clone(),
                });
            }
            ui.label("Explicit plugin test input");
            ui.add(egui::TextEdit::multiline(&mut self.plugin_input).desired_rows(4).char_limit(1024 * 1024));
            let mut command = None;
            for status in self.plugin_statuses.iter().take(PLUGIN_STATUS_LIMIT) {
                ui.collapsing(format!("{} · {}.{}.{}", status.manifest.name, status.manifest.version.major, status.manifest.version.minor, status.manifest.version.patch), |ui| {
                    ui.label(&status.manifest.description);
                    ui.small(format!("{} · ABI {}.{} · {:?}", status.manifest.plugin_id, status.manifest.abi_version.major, status.manifest.abi_version.minor, status.manifest.capabilities));
                    if ui.add_enabled(available, egui::Button::new(if status.enabled { "Disable" } else { "Enable" })).clicked() {
                        command = Some(PluginCommand::Enable { plugin_id: status.manifest.plugin_id.clone(), enabled: !status.enabled });
                    }
                    if status.manifest.capabilities.contains(&PluginCapability::RuleExtension)
                        && ui.add_enabled(available && status.enabled, egui::Button::new("Run rule on this JSON")).clicked()
                    {
                        command = Some(PluginCommand::Rule { plugin_id: status.manifest.plugin_id.clone(), input: self.plugin_input.clone() });
                    }
                    if status.manifest.capabilities.contains(&PluginCapability::DataParser)
                        && ui.add_enabled(available && status.enabled, egui::Button::new("Parse this JSON")).clicked()
                    {
                        command = Some(PluginCommand::Parse { plugin_id: status.manifest.plugin_id.clone(), input: self.plugin_input.clone() });
                    }
                });
            }
            if let Some(command) = command {
                self.submit_plugin(command);
            }
            if self.plugin_busy {
                ui.spinner();
                ui.label("Plugin operation is running in the background.");
            }
            if let Some(output) = &self.plugin_output {
                egui::ScrollArea::vertical().max_height(240.0).show(ui, |ui| { ui.code(output); });
            }
            ui.small(format!("Registry limit · {PLUGIN_STATUS_LIMIT}. Plugin files are loaded only from paths explicitly entered by the user."));
        });
    }

    fn submit_plugin(&mut self, command: PluginCommand) {
        if self.plugin_busy {
            return;
        }
        let result = self
            .plugin_worker
            .as_ref()
            .ok_or_else(|| "plugin host is unavailable".to_owned())
            .and_then(|worker| worker.submit(command));
        match result {
            Ok(()) => self.plugin_busy = true,
            Err(error) => self.plugin_error = Some(error),
        }
    }

    fn render_history(&mut self, ui: &mut egui::Ui) {
        ui.collapsing("Diagnostic history", |ui| {
            if ui.button("Refresh task history").clicked() {
                self.refresh_history();
            }
            let mut selected = None;
            for task in &self.history {
                let label = format!(
                    "#{} · {} · {:?} · {:?}",
                    task.task_id, task.scenario_id, task.state, task.updated_at
                );
                if ui
                    .selectable_label(self.selected_task_id == Some(task.task_id), label)
                    .clicked()
                {
                    selected = Some(task.clone());
                }
            }
            if let Some(task) = selected {
                self.selected_task_id = Some(task.task_id);
                self.selected_task = Some(task);
                self.load_executions();
            }
            let can_replay = self.rules_seeded
                && self.worker.is_none()
                && self.create_reply.is_none()
                && self.selected_task.as_ref().is_some_and(|task| task.report.is_some());
            ui.small("Replay reads the selected task's persisted time window and starts no collectors. It records a new diagnostic task.");
            if ui.add_enabled(can_replay, egui::Button::new("Replay selected history with enabled rules")).clicked() {
                self.begin_replay(None);
            }
            if ui.add_enabled(can_replay && self.edited_rule.is_some(), egui::Button::new("Test edited rule against selected history")).clicked() {
                let parsed = serde_json::from_str::<RuleDefinition>(&self.edited_rule_json);
                match (self.edited_rule.as_ref(), parsed) {
                    (Some(original), Ok(mut rule)) if rule.rule_id == original.rule_id => {
                        rule.enabled = true;
                        match rule.version.checked_add(1) {
                            Some(version) => rule.version = version,
                            None => {
                                self.plugin_error = Some("Rule version has reached the supported maximum.".to_owned());
                                return;
                            }
                        }
                        match tracelens_analysis::rules::validate_rule(&rule) {
                            Ok(()) => self.begin_replay(Some(rule)),
                            Err(error) => self.plugin_error = Some(error.to_string()),
                        }
                    }
                    (_, Ok(_)) => self.plugin_error = Some("A rule test must keep its rule_id stable.".to_owned()),
                    (_, Err(error)) => self.plugin_error = Some(format!("Invalid edited rule JSON: {error}")),
                }
            }
        });
    }

    fn begin_replay(&mut self, rule: Option<RuleDefinition>) {
        let Some(source) = self.selected_task.as_ref() else {
            return;
        };
        let Some(report) = source.report.as_ref() else {
            return;
        };
        let mode = WorkflowMode::Replay {
            source_task_id: source.task_id,
            session_id: source.session_id,
            monitor_run_id: source.monitor_run_id,
            interval: report.interval.clone(),
            rule: rule.map(Box::new),
        };
        match self.with_service(|service| {
            service.create_diagnostic_task(&source.scenario_id, Duration::from_secs(120))
        }) {
            Some(Ok(reply)) => {
                self.create_reply = Some((mode, reply));
                self.status = "Creating historical replay task…".to_owned();
            }
            Some(Err(error)) => self.plugin_error = Some(error.to_string()),
            None => self.plugin_error = Some("local storage is not ready".to_owned()),
        }
    }

    fn seed_and_load_rules(&mut self) {
        let builtins = builtin_rule_definitions();
        let Some(list_reply) =
            self.with_service(|service| service.list_rule_definitions(false, 512))
        else {
            return;
        };
        let Ok(list_reply) = list_reply else {
            self.plugin_error = Some("could not request rule definitions".to_owned());
            return;
        };
        let shared = Arc::clone(&self.shared_storage);
        let (sender, reply) = mpsc::sync_channel(1);
        let spawn = thread::Builder::new()
            .name("tracelens-rule-seed".to_owned())
            .spawn(move || {
                let result = list_reply.recv().map_err(|_| StorageError::WorkerStopped);
                let result = result.and_then(|result| result);
                if let Ok(existing) = result {
                    let existing_ids = existing
                        .iter()
                        .map(|rule| (rule.rule_id.as_str(), rule.version))
                        .collect::<std::collections::BTreeSet<_>>();
                    for rule in builtins {
                        if !existing_ids.contains(&(rule.rule_id.as_str(), rule.version)) {
                            let call = call_storage(&shared, |service| {
                                service.upsert_rule_definition(rule)
                            });
                            if let Ok(Ok(receiver)) = call {
                                let _ = receiver.recv();
                            }
                        }
                    }
                }
                let result =
                    call_storage(&shared, |service| service.list_rule_definitions(false, 512))
                        .map_err(|error| error.to_string())
                        .and_then(|reply| reply.map_err(|error| error.to_string()))
                        .and_then(|reply| reply.recv().map_err(|error| error.to_string()))
                        .and_then(|result| result.map_err(|error| error.to_string()));
                let _ = sender.send(result);
            });
        match spawn {
            Ok(_) => self.rules_reply = Some(reply),
            Err(error) => self.plugin_error = Some(format!("start rule seed worker: {error}")),
        }
    }

    fn save_rule(&mut self, rule: RuleDefinition) {
        let Some(result) = self.with_service(|service| service.upsert_rule_definition(rule)) else {
            return;
        };
        match result {
            Ok(reply) => {
                let shared = Arc::clone(&self.shared_storage);
                let (sender, rules_reply) = mpsc::sync_channel(1);
                let spawned = thread::Builder::new()
                    .name("tracelens-rule-save".to_owned())
                    .spawn(move || {
                        let saved = reply
                            .recv()
                            .map_err(|error| error.to_string())
                            .and_then(|result| result.map_err(|error| error.to_string()));
                        let result = saved.and_then(|_| {
                            let listing = call_storage(&shared, |service| {
                                service.list_rule_definitions(false, 512)
                            })?;
                            let listing = listing.map_err(|error| error.to_string())?;
                            listing
                                .recv()
                                .map_err(|error| error.to_string())?
                                .map_err(|error| error.to_string())
                        });
                        let _ = sender.send(result);
                    });
                if let Err(error) = spawned {
                    self.plugin_error = Some(format!("start rule save worker: {error}"));
                } else {
                    self.rules_reply = Some(rules_reply);
                }
                self.status = "Saving rule version…".to_owned();
            }
            Err(error) => self.plugin_error = Some(error.to_string()),
        }
    }

    fn toggle_rule(&mut self, rule_id: &str, version: u32) {
        if let Some(mut rule) = self
            .rules
            .iter()
            .find(|rule| rule.rule_id == rule_id && rule.version == version)
            .cloned()
        {
            rule.enabled = !rule.enabled;
            self.save_rule(rule);
        }
    }

    fn refresh_history(&mut self) {
        if self.history_reply.is_some() {
            return;
        }
        if let Some(Ok(reply)) =
            self.with_service(|service| service.list_diagnostic_tasks(None, HISTORY_LIMIT))
        {
            self.history_reply = Some(reply);
        }
    }

    fn load_executions(&mut self) {
        let Some(task_id) = self.selected_task_id else {
            return;
        };
        if let Some(Ok(reply)) =
            self.with_service(|service| service.list_rule_executions(task_id, 512))
        {
            self.executions_reply = Some((task_id, reply));
        }
    }

    fn storage_ready(&self) -> bool {
        self.shared_storage
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some()
    }

    fn with_service<R>(&self, operation: impl FnOnce(&StorageService) -> R) -> Option<R> {
        self.shared_storage
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map(operation)
    }
}

impl Drop for DiagnosticsCenter {
    fn drop(&mut self) {
        if let Some(worker) = &self.worker {
            worker.cancellation.store(true, Ordering::Release);
        }
        if let Some(worker) = self.worker.take() {
            let _ = worker.handle.join();
        }
        for handle in self.completed_workers.drain(..) {
            let _ = handle.join();
        }
    }
}

fn scenario(id: &str) -> Option<&'static DiagnosticScenarioTemplate> {
    BUILTIN_SCENARIOS
        .iter()
        .find(|scenario| scenario.scenario_id == id)
}

fn should_mark_task_failed(state: DiagnosticTaskState) -> bool {
    !matches!(
        state,
        DiagnosticTaskState::Completed
            | DiagnosticTaskState::Cancelled
            | DiagnosticTaskState::TimedOut
            | DiagnosticTaskState::Failed
            | DiagnosticTaskState::Interrupted
    )
}

fn select_scenario_rules(
    rules: Vec<RuleDefinition>,
    scenario: &DiagnosticScenarioTemplate,
) -> Vec<RuleDefinition> {
    let builtin_ids = builtin_rule_definitions()
        .into_iter()
        .map(|rule| rule.rule_id)
        .collect::<std::collections::BTreeSet<_>>();
    rules
        .into_iter()
        .filter(|rule| {
            rule.enabled
                && (scenario.rule_ids.contains(&rule.rule_id.as_str())
                    || !builtin_ids.contains(&rule.rule_id))
        })
        .collect()
}

fn run_diagnostic_task(
    shared: SharedStorage,
    task: StoredDiagnosticTask,
    scenario_id: &str,
    cancellation: Arc<AtomicBool>,
    mode: WorkflowMode,
) -> Result<StoredDiagnosticTask, String> {
    let task_id = task.task_id;
    let result = run_diagnostic_task_inner(shared.clone(), task, scenario_id, cancellation, mode);
    if let Err(error) = &result
        && let Ok(current) = query(&shared, |service| service.get_diagnostic_task(task_id))
        && should_mark_task_failed(current.state)
    {
        let _ = update_task(
            &shared,
            task_id,
            DiagnosticTaskState::Failed,
            current.session_id,
            current.monitor_run_id,
            Some(error.clone()),
        );
    }
    result
}

fn run_diagnostic_task_inner(
    shared: SharedStorage,
    task: StoredDiagnosticTask,
    scenario_id: &str,
    cancellation: Arc<AtomicBool>,
    mode: WorkflowMode,
) -> Result<StoredDiagnosticTask, String> {
    let scenario =
        scenario(scenario_id).ok_or_else(|| format!("unknown scenario {scenario_id}"))?;
    let task_id = task.task_id;
    update_task(
        &shared,
        task_id,
        DiagnosticTaskState::CheckingSources,
        None,
        None,
        None,
    )?;

    check_task_control(&shared, &task, &cancellation, None, None)?;
    let catalog = query(&shared, |service| service.list_rule_definitions(true, 512))?;
    if catalog.len() == 512 {
        return Err("The enabled rule catalog reached the 512-row replay limit. Disable unused rules before replay.".to_owned());
    }
    let mut enabled_rules = select_scenario_rules(catalog, scenario);
    if let WorkflowMode::Replay {
        rule: Some(rule), ..
    } = &mode
    {
        let mut selected = (**rule).clone();
        selected.enabled = true;
        enabled_rules = vec![selected];
    }
    let enabled_ids = enabled_rules
        .iter()
        .map(|rule| rule.rule_id.as_str())
        .collect::<std::collections::BTreeSet<_>>();
    let mut rule_notes = scenario
        .rule_ids
        .iter()
        .filter(|rule_id| !enabled_ids.contains(**rule_id))
        .map(|rule_id| format!("Scenario rule {rule_id} is disabled or unavailable."))
        .collect::<Vec<_>>();
    let mut required_sources = vec![RuleDataSource::ProcessEvents];
    for source in enabled_rules
        .iter()
        .flat_map(|rule| rule.data_sources.iter())
    {
        if !required_sources.contains(source) {
            required_sources.push(*source);
        }
    }
    if !scenario.required_metrics.is_empty()
        && !required_sources.contains(&RuleDataSource::SystemMetrics)
    {
        required_sources.push(RuleDataSource::SystemMetrics);
    }

    if let WorkflowMode::Replay {
        source_task_id,
        session_id,
        monitor_run_id,
        interval,
        ..
    } = mode
    {
        rule_notes.push(format!("Historical replay of task {source_task_id} using current selected rule versions. No collection was started."));
        return analyze_task(
            &shared,
            &task,
            &cancellation,
            ReplayPlan {
                session_id,
                monitor_run_id,
                interval,
                rules: enabled_rules,
                requested_sources: required_sources,
                notes: rule_notes,
            },
        );
    }

    let mut session_id = None;
    let mut monitor_run_id = None;
    let mut startup_errors = Vec::new();
    let metric_name = format!("P11 {} {}", scenario.name, task_id);
    if required_sources.contains(&RuleDataSource::SystemMetrics) {
        match call_storage(&shared, |service| {
            service.start_metric_run(
                metric_name,
                create_metric_source,
                SamplingSchedule::default(),
            )
        }) {
            Ok(Ok(reply)) => match reply.recv() {
                Ok(Ok(run)) => monitor_run_id = Some(run.run_id),
                Ok(Err(error)) => {
                    startup_errors.push(format!("metric monitor startup failed: {error}"))
                }
                Err(error) => startup_errors.push(format!("metric monitor reply failed: {error}")),
            },
            Ok(Err(error)) => startup_errors.push(error.to_string()),
            Err(error) => startup_errors.push(error),
        }
    }
    match call_storage(&shared, |service| {
        service.start_live_session(format!("P11 {} {}", scenario.name, task_id))
    }) {
        Ok(Ok(reply)) => match reply.recv() {
            Ok(Ok(session)) => session_id = Some(session.session_id),
            Ok(Err(error)) => startup_errors.push(format!("ETW session startup failed: {error}")),
            Err(error) => startup_errors.push(format!("ETW session reply failed: {error}")),
        },
        Ok(Err(error)) => startup_errors.push(error.to_string()),
        Err(error) => startup_errors.push(error),
    }
    if session_id.is_none() && monitor_run_id.is_none() {
        let message = startup_errors.join("; ");
        update_task(
            &shared,
            task_id,
            DiagnosticTaskState::Failed,
            None,
            None,
            Some(message.clone()),
        )?;
        return Err(message);
    }
    if let Err(error) = update_task(
        &shared,
        task_id,
        DiagnosticTaskState::Collecting,
        session_id,
        monitor_run_id,
        None,
    ) {
        let mut cleanup_errors = Vec::new();
        if let Some(id) = session_id
            && let Err(cleanup) = stop_live(&shared, id)
        {
            cleanup_errors.push(format!("ETW cleanup failed: {cleanup}"));
        }
        if let Some(id) = monitor_run_id
            && let Err(cleanup) = stop_metrics(&shared, id)
        {
            cleanup_errors.push(format!("metric cleanup failed: {cleanup}"));
        }
        let cleanup = if cleanup_errors.is_empty() {
            String::new()
        } else {
            format!("; {}", cleanup_errors.join("; "))
        };
        return Err(format!("persist collecting state: {error}{cleanup}"));
    }

    let deadline = std::time::Instant::now() + scenario.recommended_duration;
    let mut timed_out = false;
    while std::time::Instant::now() < deadline {
        if cancellation.load(Ordering::Acquire) {
            break;
        }
        if SystemTime::now() >= task.timeout_at {
            timed_out = true;
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    let mut stop_errors = Vec::new();
    if let Some(id) = session_id
        && let Err(error) = stop_live(&shared, id)
    {
        stop_errors.push(format!("stop ETW session {id}: {error}"));
    }
    if let Some(id) = monitor_run_id
        && let Err(error) = stop_metrics(&shared, id)
    {
        stop_errors.push(format!("stop metric run {id}: {error}"));
    }
    if !stop_errors.is_empty() {
        let message = stop_errors.join("; ");
        let _ = update_task(
            &shared,
            task_id,
            DiagnosticTaskState::Failed,
            session_id,
            monitor_run_id,
            Some(message.clone()),
        );
        return Err(message);
    }
    if cancellation.load(Ordering::Acquire) {
        update_task(
            &shared,
            task_id,
            DiagnosticTaskState::Cancelled,
            session_id,
            monitor_run_id,
            Some("stopped by user".to_owned()),
        )?;
        return Err("diagnostic task cancelled by user".to_owned());
    }
    if timed_out {
        update_task(
            &shared,
            task_id,
            DiagnosticTaskState::TimedOut,
            session_id,
            monitor_run_id,
            Some("diagnostic task exceeded its durable timeout".to_owned()),
        )?;
        return Err("diagnostic task timed out".to_owned());
    }

    let interval = tracelens_analysis::TimeRange {
        start: task.created_at,
        end: SystemTime::now(),
    };
    analyze_task(
        &shared,
        &task,
        &cancellation,
        ReplayPlan {
            session_id,
            monitor_run_id,
            interval,
            rules: enabled_rules,
            requested_sources: required_sources,
            notes: startup_errors.into_iter().chain(rule_notes).collect(),
        },
    )
}

struct ReplayPlan {
    session_id: Option<i64>,
    monitor_run_id: Option<i64>,
    interval: tracelens_analysis::TimeRange,
    rules: Vec<RuleDefinition>,
    requested_sources: Vec<RuleDataSource>,
    notes: Vec<String>,
}

fn check_task_control(
    shared: &SharedStorage,
    task: &StoredDiagnosticTask,
    cancellation: &AtomicBool,
    session_id: Option<i64>,
    monitor_run_id: Option<i64>,
) -> Result<(), String> {
    let (state, message) = if cancellation.load(Ordering::Acquire) {
        (
            DiagnosticTaskState::Cancelled,
            "Diagnostic task cancelled by user",
        )
    } else if SystemTime::now() >= task.timeout_at {
        (
            DiagnosticTaskState::TimedOut,
            "Diagnostic task exceeded its durable timeout",
        )
    } else {
        return Ok(());
    };
    update_task(
        shared,
        task.task_id,
        state,
        session_id,
        monitor_run_id,
        Some(message.to_owned()),
    )?;
    Err(message.to_owned())
}

fn analyze_task(
    shared: &SharedStorage,
    task: &StoredDiagnosticTask,
    cancellation: &AtomicBool,
    plan: ReplayPlan,
) -> Result<StoredDiagnosticTask, String> {
    let ReplayPlan {
        session_id,
        monitor_run_id,
        interval,
        rules,
        requested_sources,
        notes,
    } = plan;
    check_task_control(shared, task, cancellation, session_id, monitor_run_id)?;
    update_task(
        shared,
        task.task_id,
        DiagnosticTaskState::Analyzing,
        session_id,
        monitor_run_id,
        None,
    )?;
    let (observations, source_coverage, query_notes) = load_observations(
        shared,
        session_id,
        monitor_run_id,
        &requested_sources,
        &interval,
    );
    check_task_control(shared, task, cancellation, session_id, monitor_run_id)?;
    let evaluated = evaluate_rules(&rules, &observations, cancellation);
    // Inspect control state before propagating a cancelled evaluator result.
    check_task_control(shared, task, cancellation, session_id, monitor_run_id)?;
    let executions = evaluated.map_err(|error| error.to_string())?;
    for execution in &executions {
        check_task_control(shared, task, cancellation, session_id, monitor_run_id)?;
        query(shared, |service| {
            service.save_rule_execution(task.task_id, execution.clone())
        })?;
    }
    check_task_control(shared, task, cancellation, session_id, monitor_run_id)?;
    let report = DiagnosticRunReport {
        schema_version: tracelens_analysis::rules::DIAGNOSTIC_RUN_REPORT_SCHEMA_VERSION,
        task_id: task.task_id,
        scenario_id: task.scenario_id.clone(),
        interval,
        source_coverage,
        executions,
        notes: query_notes.into_iter().chain(notes).collect(),
    };
    query(shared, |service| {
        service.update_diagnostic_task(DiagnosticTaskUpdate {
            task_id: task.task_id,
            state: DiagnosticTaskState::Completed,
            session_id,
            monitor_run_id,
            error_message: None,
            report: Some(report),
        })
    })
}

fn load_observations(
    shared: &SharedStorage,
    session_id: Option<i64>,
    monitor_run_id: Option<i64>,
    requested_sources: &[RuleDataSource],
    interval: &tracelens_analysis::TimeRange,
) -> (
    Vec<RuleObservation>,
    Vec<DiagnosticSourceCoverage>,
    Vec<String>,
) {
    let mut observations = Vec::new();
    let mut coverage = Vec::new();
    let mut notes = Vec::new();
    if requested_sources.contains(&RuleDataSource::ProcessEvents) {
        let Some(id) = session_id else {
            coverage.push(unavailable_coverage(RuleDataSource::ProcessEvents));
            notes.push("Process event collection did not start for this task.".to_owned());
            for source in [RuleDataSource::FileEvents, RuleDataSource::NetworkEvents] {
                if requested_sources.contains(&source) {
                    coverage.push(unavailable_coverage(source));
                }
            }
            return load_remaining_sources(
                shared,
                monitor_run_id,
                requested_sources,
                interval,
                observations,
                coverage,
                notes,
            );
        };
        match query(shared, |service| {
            service.query_events(EventQuery {
                session_id: id,
                after: None,
                from: Some(interval.start),
                through: Some(interval.end),
                process_id: None,
                order: EventOrder::OldestFirst,
                limit: REPLAY_ROW_LIMIT,
            })
        }) {
            Ok(rows) => {
                let limit_reached = rows.len() == REPLAY_ROW_LIMIT;
                let loss = query(shared, |service| service.get_session(id))
                    .ok()
                    .map_or(0, |session| {
                        session.etw_events_lost
                            + session.etw_log_buffers_lost
                            + session.etw_realtime_buffers_lost
                            + session.collector_queue_drops
                            + session.storage_queue_drops
                            + session.decode_errors
                            + session.callback_panics
                    });
                for row in &rows {
                    let TraceEventKind::Process(event) = &row.event.kind;
                    observations.push(RuleObservation {
                        timestamp: row.event.timestamp,
                        source: RuleDataSource::ProcessEvents,
                        evidence: tracelens_analysis::EvidenceReference::StoredEvent {
                            session_id: row.session_id,
                            event_id: row.event_id,
                        },
                        kind: ObservationKind::Event {
                            event_type: match event.action {
                                ProcessAction::Started => "process.start",
                                ProcessAction::Exited => "process.exit",
                            }
                            .to_owned(),
                            provider: Some("NT Kernel Process".to_owned()),
                            process_id: Some(event.process_id),
                            process_instance_id: None,
                        },
                    });
                }
                coverage.push(source_coverage(
                    RuleDataSource::ProcessEvents,
                    rows.len(),
                    limit_reached,
                    loss,
                ));
            }
            Err(error) => {
                notes.push(format!("process-event query failed: {error}"));
                coverage.push(unavailable_coverage(RuleDataSource::ProcessEvents));
            }
        }
        if requested_sources.contains(&RuleDataSource::FileEvents) {
            match query(shared, |service| {
                service.query_file_activity(FileActivityQuery {
                    session_id: Some(id),
                    after: None,
                    from: Some(interval.start),
                    through: Some(interval.end),
                    process_id: None,
                    operation: None,
                    path_contains: None,
                    file_identity: None,
                    source: None,
                    order: EventOrder::OldestFirst,
                    limit: REPLAY_ROW_LIMIT,
                })
            }) {
                Ok(rows) => {
                    let limit_reached = rows.len() == REPLAY_ROW_LIMIT;
                    for row in &rows {
                        if let Some(timestamp) = row.event.timestamp {
                            observations.push(RuleObservation {
                                timestamp,
                                source: RuleDataSource::FileEvents,
                                evidence:
                                    tracelens_analysis::EvidenceReference::StoredFileActivity {
                                        activity_id: row.activity_id,
                                        session_id: row.session_id,
                                    },
                                kind: ObservationKind::Event {
                                    event_type: format!("file.{:?}", row.event.operation)
                                        .to_lowercase(),
                                    provider: Some("NT Kernel FileIo".to_owned()),
                                    process_id: row.event.process_id,
                                    process_instance_id: None,
                                },
                            });
                        }
                    }
                    coverage.push(source_coverage(
                        RuleDataSource::FileEvents,
                        rows.len(),
                        limit_reached,
                        0,
                    ));
                }
                Err(error) => {
                    notes.push(format!("file-event query failed: {error}"));
                    coverage.push(unavailable_coverage(RuleDataSource::FileEvents));
                }
            }
        }
        if requested_sources.contains(&RuleDataSource::NetworkEvents) {
            // Historical rows remain queryable after the live collector has
            // stopped. Do not use the current in-memory collector status as a
            // gate for persisted session data.
            let session_loss = query(shared, |service| service.get_session(id));
            match query(shared, |service| {
                service.query_network_events(NetworkEventQuery {
                    session_id: Some(id),
                    after: None,
                    from: Some(interval.start),
                    through: Some(interval.end),
                    process_id: None,
                    provider_guid: None,
                    event_kind: None,
                    order: EventOrder::OldestFirst,
                    limit: REPLAY_ROW_LIMIT,
                })
            }) {
                Ok(rows) => {
                    let limit_reached = rows.len() == REPLAY_ROW_LIMIT;
                    for row in &rows {
                        observations.push(RuleObservation {
                            timestamp: row.event.timestamp,
                            source: RuleDataSource::NetworkEvents,
                            evidence: tracelens_analysis::EvidenceReference::StoredNetworkEvent {
                                network_event_id: row.network_event_id,
                                session_id: row.session_id,
                            },
                            kind: ObservationKind::Event {
                                event_type: network_event_name(row.event.kind).to_owned(),
                                provider: Some(row.event.provider.name.clone()),
                                process_id: row.event.process_id,
                                process_instance_id: None,
                            },
                        });
                    }
                    coverage.push(source_coverage(
                        RuleDataSource::NetworkEvents,
                        rows.len(),
                        limit_reached,
                        session_loss.as_ref().map_or(0, |session| {
                            session.etw_events_lost
                                + session.etw_log_buffers_lost
                                + session.etw_realtime_buffers_lost
                                + session.collector_queue_drops
                                + session.storage_queue_drops
                                + session.decode_errors
                                + session.callback_panics
                        }),
                    ));
                    if session_loss.is_err() {
                        if let Some(status) = coverage.last_mut() {
                            status.explanation.push_str(
                                " Session-wide loss counters could not be loaded for the historical network query.",
                            );
                        }
                    } else if let Some(status) = coverage.last_mut() {
                        status.explanation.push_str(
                            " Loss counters are session-wide because historical network-specific counters are not retained.",
                        );
                    }
                }
                Err(error) => {
                    notes.push(format!("network-event query failed: {error}"));
                    coverage.push(unavailable_coverage(RuleDataSource::NetworkEvents));
                }
            }
        }
    } else {
        if requested_sources.contains(&RuleDataSource::FileEvents) {
            coverage.push(unavailable_coverage(RuleDataSource::FileEvents));
        }
        if requested_sources.contains(&RuleDataSource::NetworkEvents) {
            coverage.push(unavailable_coverage(RuleDataSource::NetworkEvents));
        }
    }
    let (mut observations, mut coverage, mut notes) = load_remaining_sources(
        shared,
        monitor_run_id,
        requested_sources,
        interval,
        observations,
        coverage,
        notes,
    );
    if let Some(id) = session_id {
        resolve_process_instances(
            shared,
            id,
            interval,
            &mut observations,
            &mut coverage,
            &mut notes,
        );
    }
    (observations, coverage, notes)
}

#[derive(Default)]
struct ProcessInstanceIntervals<'a> {
    instances: Vec<&'a tracelens_correlation::ProcessInstance>,
    prefix_max_end: Vec<Option<SystemTime>>,
    prefix_has_open_end: Vec<bool>,
}

fn resolve_process_instances(
    shared: &SharedStorage,
    session_id: i64,
    interval: &tracelens_analysis::TimeRange,
    observations: &mut [RuleObservation],
    coverage: &mut [DiagnosticSourceCoverage],
    notes: &mut Vec<String>,
) {
    let instances = query(shared, |service| {
        service.query_process_instances(ProcessInstanceQuery {
            session_id,
            after: None,
            from: Some(interval.start),
            through: Some(interval.end),
            process_id: None,
            algorithm_version: None,
            limit: REPLAY_ROW_LIMIT,
        })
    });
    let instances = match instances {
        Ok(instances) => instances,
        Err(error) => {
            notes.push(format!(
                "Process-instance correlation query failed; PIDs remain unjoined: {error}"
            ));
            if let Some(process_coverage) = coverage
                .iter_mut()
                .find(|item| item.source == RuleDataSource::ProcessEvents)
            {
                if process_coverage.state == DiagnosticSourceState::Available {
                    process_coverage.state = DiagnosticSourceState::Partial;
                }
                process_coverage.explanation.push_str(
                    " Process-instance correlation could not be queried, so process ownership is incomplete.",
                );
            }
            return;
        }
    };
    let process_query_limited = instances.len() == REPLAY_ROW_LIMIT;
    let mut instances_by_pid: std::collections::BTreeMap<u32, ProcessInstanceIntervals<'_>> =
        std::collections::BTreeMap::new();
    for instance in &instances {
        instances_by_pid
            .entry(instance.process_id)
            .or_default()
            .instances
            .push(instance);
    }
    for intervals in instances_by_pid.values_mut() {
        intervals
            .instances
            .sort_by_key(|instance| instance.start_timestamp);
        let mut max_end: Option<SystemTime> = None;
        let mut has_open_end = false;
        for instance in &intervals.instances {
            if let Some(end) = instance.end_timestamp {
                max_end = Some(max_end.map_or(end, |previous| previous.max(end)));
            } else {
                has_open_end = true;
            }
            intervals.prefix_max_end.push(max_end);
            intervals.prefix_has_open_end.push(has_open_end);
        }
    }
    let mut ambiguous = 0usize;
    for observation in observations {
        let process_id = match &observation.kind {
            ObservationKind::Event { process_id, .. }
            | ObservationKind::Metric { process_id, .. } => *process_id,
        };
        let Some(process_id) = process_id else {
            continue;
        };
        let mut matches = Vec::with_capacity(2);
        if let Some(intervals) = instances_by_pid.get(&process_id) {
            let mut cursor = intervals
                .instances
                .partition_point(|instance| instance.start_timestamp <= observation.timestamp);
            while cursor > 0 {
                let prefix_index = cursor - 1;
                if !intervals.prefix_has_open_end[prefix_index]
                    && intervals.prefix_max_end[prefix_index]
                        .is_some_and(|max_end| max_end < observation.timestamp)
                {
                    break;
                }
                cursor -= 1;
                let instance = intervals.instances[cursor];
                if instance
                    .end_timestamp
                    .is_none_or(|end| observation.timestamp <= end)
                {
                    matches.push(instance);
                    if matches.len() == 2 {
                        break;
                    }
                }
            }
        }
        let process_instance_id = if let [instance] = matches.as_slice() {
            Some(instance.id.to_string())
        } else {
            if matches.len() > 1 {
                ambiguous = ambiguous.saturating_add(1);
            }
            None
        };
        match &mut observation.kind {
            ObservationKind::Event {
                process_instance_id: resolved,
                ..
            }
            | ObservationKind::Metric {
                process_instance_id: resolved,
                ..
            } => {
                if process_instance_id.is_some() {
                    *resolved = process_instance_id;
                }
            }
        }
    }
    if process_query_limited || ambiguous > 0 {
        if let Some(process_coverage) = coverage
            .iter_mut()
            .find(|item| item.source == RuleDataSource::ProcessEvents)
        {
            process_coverage.state = DiagnosticSourceState::Partial;
            process_coverage.query_limit_reached |= process_query_limited;
            process_coverage.explanation.push_str(&format!(
                " Process-instance correlation considered {} lifecycle rows and left {ambiguous} PID/time matches ambiguous.",
                instances.len()
            ));
        }
        if process_query_limited {
            notes.push(format!(
                "Process-instance correlation reached its {REPLAY_ROW_LIMIT}-row limit."
            ));
        }
        if ambiguous > 0 {
            notes.push(format!(
                "{ambiguous} observation(s) matched multiple process instances and were left unassociated."
            ));
        }
    }
}

fn load_remaining_sources(
    shared: &SharedStorage,
    monitor_run_id: Option<i64>,
    requested_sources: &[RuleDataSource],
    interval: &tracelens_analysis::TimeRange,
    mut observations: Vec<RuleObservation>,
    mut coverage: Vec<DiagnosticSourceCoverage>,
    mut notes: Vec<String>,
) -> (
    Vec<RuleObservation>,
    Vec<DiagnosticSourceCoverage>,
    Vec<String>,
) {
    if requested_sources.contains(&RuleDataSource::SystemMetrics) {
        if let Some(run_id) = monitor_run_id {
            match query(shared, |service| {
                service.query_metrics(MetricQuery {
                    run_id,
                    after: None,
                    from: Some(interval.start),
                    through: Some(interval.end),
                    metric_type: None,
                    process_id: None,
                    process_creation_time_100ns: None,
                    limit: REPLAY_ROW_LIMIT,
                    order: MetricOrder::OldestFirst,
                })
            }) {
                Ok(rows) => {
                    let limit_reached = rows.len() == REPLAY_ROW_LIMIT;
                    let unavailable = rows
                        .iter()
                        .filter(|row| {
                            row.sample.metric_value.is_none()
                                || row.sample.collection_status
                                    != tracelens_metrics::CollectionStatus::Available
                        })
                        .count();
                    for row in &rows {
                        if let Some(value) = row.sample.metric_value {
                            observations.push(RuleObservation {
                                timestamp: row.sample.timestamp,
                                source: RuleDataSource::SystemMetrics,
                                evidence: tracelens_analysis::EvidenceReference::MetricSample {
                                    source: row.sample.source.clone(),
                                    sample_id: row.metric_id.to_string(),
                                },
                                kind: ObservationKind::Metric {
                                    metric_type: normalized_metric_name(row.sample.metric_type)
                                        .to_owned(),
                                    value,
                                    process_id: row
                                        .sample
                                        .process_instance_id
                                        .map(|id| id.process_id),
                                    process_instance_id: row
                                        .sample
                                        .process_instance_id
                                        .as_ref()
                                        .map(|id| format!("{id:?}")),
                                },
                            });
                        }
                    }
                    let dropped_samples = query(shared, |service| service.get_monitor_run(run_id))
                        .ok()
                        .map_or(0, |run| run.dropped_samples);
                    coverage.push(metric_source_coverage(
                        rows.len(),
                        unavailable,
                        limit_reached,
                        dropped_samples,
                    ));
                }
                Err(error) => {
                    notes.push(format!("metric query failed: {error}"));
                    coverage.push(unavailable_coverage(RuleDataSource::SystemMetrics));
                }
            }
        } else {
            coverage.push(unavailable_coverage(RuleDataSource::SystemMetrics));
            notes.push("Metric collection did not start for this task.".to_owned());
        }
    }
    (observations, coverage, notes)
}

fn network_event_name(kind: NetworkEventKind) -> &'static str {
    match kind {
        NetworkEventKind::Attempt => "network.attempt",
        NetworkEventKind::Established => "network.established",
        NetworkEventKind::Closed => "network.closed",
        NetworkEventKind::Reconnect => "network.reconnect",
        NetworkEventKind::Transmit => "network.transmit",
        NetworkEventKind::Receive => "network.receive",
        NetworkEventKind::Retransmit => "network.retransmit",
        NetworkEventKind::ConnectFailed => "network.connect_failed",
        NetworkEventKind::Timeout => "network.timeout",
        NetworkEventKind::Reset => "network.reset",
        NetworkEventKind::Other => "network.other",
    }
}

fn evidence_label(reference: &RootEvidenceReference) -> &'static str {
    match reference {
        RootEvidenceReference::StoredEvent { .. } => "process event",
        RootEvidenceReference::StoredMetric { .. } => "metric",
        RootEvidenceReference::StoredFileActivity { .. } => "file activity",
        RootEvidenceReference::StoredNetworkEvent { .. } => "network event",
        RootEvidenceReference::ProcessInstance { .. } => "process instance",
        RootEvidenceReference::Relation { .. } => "relation",
        RootEvidenceReference::RuleExecution { .. } => "rule",
    }
}

pub(crate) fn root_evidence_navigation(
    reference: &RootEvidenceReference,
) -> Option<crate::assistant::AssistantNavigation> {
    use tracelens_assistant::EvidenceReference;

    let reference = match reference {
        RootEvidenceReference::StoredEvent {
            session_id,
            event_id,
        } => EvidenceReference::ProcessEvent {
            session_id: *session_id,
            event_id: *event_id,
        },
        RootEvidenceReference::StoredMetric {
            monitor_run_id,
            metric_id,
        } => EvidenceReference::MetricSample {
            monitor_run_id: *monitor_run_id,
            metric_id: *metric_id,
        },
        RootEvidenceReference::StoredFileActivity {
            session_id,
            activity_id,
        } => EvidenceReference::FileActivity {
            session_id: *session_id,
            activity_id: *activity_id,
        },
        RootEvidenceReference::StoredNetworkEvent {
            session_id,
            network_event_id,
        } => EvidenceReference::NetworkEvent {
            session_id: *session_id,
            network_event_id: *network_event_id,
        },
        RootEvidenceReference::ProcessInstance { .. } => return None,
        RootEvidenceReference::Relation {
            session_id,
            relation_id,
        } => EvidenceReference::Relation {
            session_id: *session_id,
            relation_id: relation_id.clone(),
        },
        RootEvidenceReference::RuleExecution {
            task_id,
            rule_id,
            version,
        } => EvidenceReference::Rule {
            task_id: *task_id,
            rule_id: rule_id.clone(),
            version: *version,
        },
    };
    Some(crate::assistant::AssistantNavigation::Evidence {
        reference,
        record: None,
    })
}

#[cfg(test)]
fn network_loss_count(status: &tracelens_storage::NetworkCollectorLiveStatus) -> u64 {
    u64::from(status.collector.etw_events_lost)
        + u64::from(status.collector.etw_log_buffers_lost)
        + u64::from(status.collector.etw_realtime_buffers_lost)
        + status.collector.queue_dropped_events
        + status.storage.dropped_events
}

fn normalized_metric_name(metric: tracelens_metrics::MetricType) -> &'static str {
    use tracelens_metrics::MetricType as M;
    match metric {
        M::SystemCpuUtilizationPercent => "system_cpu_utilization_percent",
        M::CpuCoreUtilizationPercent => "cpu_core_utilization_percent",
        M::ProcessCpuUtilizationPercent => "process_cpu_utilization_percent",
        M::ProcessCpuTimeNanoseconds => "process_cpu_time_nanoseconds",
        M::CpuFrequencyMegahertz => "cpu_frequency_megahertz",
        M::ContextSwitchesPerSecond => "context_switches_per_second",
        M::PhysicalMemoryTotalBytes => "physical_memory_total_bytes",
        M::PhysicalMemoryUsedBytes => "physical_memory_used_bytes",
        M::PhysicalMemoryAvailableBytes => "physical_memory_available_bytes",
        M::CommitMemoryUsedBytes => "commit_memory_used_bytes",
        M::CommitMemoryLimitBytes => "commit_memory_limit_bytes",
        M::ProcessWorkingSetBytes => "process_working_set_bytes",
        M::ProcessPrivateBytes => "process_private_bytes",
        M::ProcessMemoryDeltaBytes => "process_memory_delta_bytes",
        M::DiskReadBytesPerSecond => "disk_read_bytes_per_second",
        M::DiskWriteBytesPerSecond => "disk_write_bytes_per_second",
        M::DiskReadOperationsPerSecond => "disk_read_operations_per_second",
        M::DiskWriteOperationsPerSecond => "disk_write_operations_per_second",
        M::DiskAverageReadResponseMilliseconds => "disk_average_read_response_milliseconds",
        M::DiskAverageWriteResponseMilliseconds => "disk_average_write_response_milliseconds",
        M::DiskQueueLength => "disk_queue_length",
        M::DiskActivePercent => "disk_active_percent",
        M::ProcessIoReadBytesPerSecond => "process_io_read_bytes_per_second",
        M::ProcessIoWriteBytesPerSecond => "process_io_write_bytes_per_second",
        M::NetworkDownloadBytesPerSecond => "network_download_bytes_per_second",
        M::NetworkUploadBytesPerSecond => "network_upload_bytes_per_second",
        M::NetworkTotalDownloadBytesPerSecond => "network_total_download_bytes_per_second",
        M::NetworkTotalUploadBytesPerSecond => "network_total_upload_bytes_per_second",
        M::TcpConnectionCount => "tcp_connection_count",
        M::ProcessTcpConnectionCount => "process_tcp_connection_count",
        M::GpuEngineUtilizationPercent => "gpu_engine_utilization_percent",
        M::GpuDedicatedMemoryBytes => "gpu_dedicated_memory_bytes",
        M::GpuSharedMemoryBytes => "gpu_shared_memory_bytes",
        M::TemperatureCelsius => "temperature_celsius",
        M::PowerWatts => "power_watts",
    }
}

fn source_coverage(
    source: RuleDataSource,
    rows: usize,
    limited: bool,
    loss: u64,
) -> DiagnosticSourceCoverage {
    DiagnosticSourceCoverage {
        source,
        observed_records: rows as u64,
        query_limit_reached: limited,
        losses_reported: loss,
        state: if limited || loss > 0 {
            DiagnosticSourceState::Partial
        } else {
            DiagnosticSourceState::Available
        },
        explanation: format!(
            "Loaded {rows} stored records. Reported losses: {loss}. Query limit reached: {limited}."
        ),
    }
}

fn metric_source_coverage(
    rows: usize,
    unavailable: usize,
    limited: bool,
    dropped_samples: u64,
) -> DiagnosticSourceCoverage {
    DiagnosticSourceCoverage {
        source: RuleDataSource::SystemMetrics,
        observed_records: rows as u64,
        query_limit_reached: limited,
        losses_reported: dropped_samples,
        state: if rows == 0 {
            DiagnosticSourceState::Unavailable
        } else if limited || unavailable > 0 || dropped_samples > 0 {
            DiagnosticSourceState::Partial
        } else {
            DiagnosticSourceState::Available
        },
        explanation: format!(
            "Loaded {rows} real SQLite metric samples. {unavailable} rows reported a non-available collection status. {dropped_samples} samples were dropped by ingestion. Query limit is {REPLAY_ROW_LIMIT}."
        ),
    }
}

fn unavailable_coverage(source: RuleDataSource) -> DiagnosticSourceCoverage {
    DiagnosticSourceCoverage {
        source,
        observed_records: 0,
        query_limit_reached: false,
        losses_reported: 0,
        state: DiagnosticSourceState::Unavailable,
        explanation: "The source could not be loaded for this task.".to_owned(),
    }
}

fn update_task(
    shared: &SharedStorage,
    task_id: i64,
    state: DiagnosticTaskState,
    session_id: Option<i64>,
    monitor_run_id: Option<i64>,
    error_message: Option<String>,
) -> Result<StoredDiagnosticTask, String> {
    let receiver = call_storage(shared, |service| {
        service.update_diagnostic_task(DiagnosticTaskUpdate {
            task_id,
            state,
            session_id,
            monitor_run_id,
            error_message,
            report: None,
        })
    })?
    .map_err(|error| error.to_string())?;
    await_storage(receiver)
}

fn stop_live(shared: &SharedStorage, session_id: i64) -> Result<(), String> {
    let receiver = call_storage(shared, |service| service.stop_live_session(session_id))?
        .map_err(|error| error.to_string())?;
    await_storage(receiver).map(|_| ())
}

fn stop_metrics(shared: &SharedStorage, run_id: i64) -> Result<(), String> {
    let receiver = call_storage(shared, |service| service.stop_metric_run(run_id))?
        .map_err(|error| error.to_string())?;
    await_storage(receiver).map(|_| ())
}

fn query<T>(
    shared: &SharedStorage,
    operation: impl FnOnce(&StorageService) -> Result<Receiver<Result<T, StorageError>>, StorageError>,
) -> Result<T, String> {
    let receiver = call_storage(shared, operation)?.map_err(|error| error.to_string())?;
    await_storage(receiver)
}

fn call_storage<T>(
    shared: &SharedStorage,
    operation: impl FnOnce(&StorageService) -> T,
) -> Result<T, String> {
    let guard = shared
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard
        .as_ref()
        .map(operation)
        .ok_or_else(|| "local storage is unavailable".to_owned())
}

fn await_storage<T>(receiver: Receiver<Result<T, StorageError>>) -> Result<T, String> {
    receiver
        .recv()
        .map_err(|error| format!("storage worker stopped: {error}"))
        .and_then(|result| result.map_err(|error| error.to_string()))
}

fn create_metric_source() -> Result<Box<dyn MetricSource>, String> {
    #[cfg(windows)]
    {
        Ok(
            Box::new(tracelens_platform_windows::WindowsMetricSource::new())
                as Box<dyn MetricSource>,
        )
    }
    #[cfg(not(windows))]
    {
        Err("real Windows system metrics are only available on Windows".to_owned())
    }
}

fn collection_preflight() -> Result<String, String> {
    #[cfg(windows)]
    {
        let elevated = tracelens_platform_windows::current_process_token_is_elevated()
            .map_err(|error| format!("Query current Windows token permissions: {error}"))?;
        Ok(format!(
            "Windows metric and ETW adapters are installed in this build. Current token elevated · {elevated}. This token check is advisory. Individual providers can still be unavailable or reject startup. Partial collection is reported in source coverage."
        ))
    }
    #[cfg(not(windows))]
    {
        Err(
            "Live diagnostics require Windows. Historical rule replay remains available."
                .to_owned(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::PathBuf;
    use std::sync::atomic::AtomicU64;
    use std::time::UNIX_EPOCH;
    use tracelens_analysis::EvidenceReference;
    use tracelens_analysis::rules::RuleExecutionState;
    use tracelens_metrics::MetricType;
    use tracelens_model::{ProcessAction, ProcessEvent, TraceEvent, TraceEventKind};
    use tracelens_storage::{
        MonitorRunState, SessionState, SessionStatistics, StorageServiceOptions,
    };

    static NEXT_TEST_DIRECTORY: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn root_cause_metric_evidence_navigation_preserves_exact_run_and_row_ids() {
        let navigation = root_evidence_navigation(&RootEvidenceReference::StoredMetric {
            monitor_run_id: 9,
            metric_id: 27,
        })
        .unwrap();
        assert!(matches!(
            navigation,
            crate::assistant::AssistantNavigation::Evidence {
                reference: tracelens_assistant::EvidenceReference::MetricSample {
                    monitor_run_id: 9,
                    metric_id: 27,
                },
                record: None,
            }
        ));
    }

    #[test]
    fn root_cause_raw_event_navigation_preserves_session_and_event_ids() {
        let navigation = root_evidence_navigation(&RootEvidenceReference::StoredEvent {
            session_id: 3,
            event_id: 41,
        })
        .unwrap();
        assert!(matches!(
            navigation,
            crate::assistant::AssistantNavigation::Evidence {
                reference: tracelens_assistant::EvidenceReference::ProcessEvent {
                    session_id: 3,
                    event_id: 41,
                },
                record: None,
            }
        ));
    }

    struct DiagnosticTestDirectory(PathBuf);

    impl DiagnosticTestDirectory {
        fn new() -> Self {
            let sequence = NEXT_TEST_DIRECTORY.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "tracelens-p11-diagnostic-test-{}-{sequence}",
                std::process::id()
            ));
            std::fs::create_dir_all(&path).expect("create dedicated diagnostic test directory");
            Self(path)
        }
    }

    impl Drop for DiagnosticTestDirectory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn builtin_rule(rule_id: &str) -> RuleDefinition {
        builtin_rule_definitions()
            .into_iter()
            .find(|rule| rule.rule_id == rule_id)
            .expect("the test references an existing built-in rule")
    }

    #[test]
    fn scenario_rule_selection_honors_the_enabled_version_and_edited_definition() {
        let scenario = scenario("cpu-anomaly").unwrap();
        let mut enabled = builtin_rule("tracelens.p11.cpu-high");
        enabled.version = 3;
        enabled.name = "User-edited CPU threshold".to_owned();
        enabled.conditions = tracelens_analysis::rules::RuleCondition::MetricCompare {
            metric_type: "system_cpu_utilization_percent".to_owned(),
            operator: tracelens_analysis::rules::ComparisonOperator::GreaterThanOrEqual,
            threshold: 75.0,
        };
        let mut newer_disabled = enabled.clone();
        newer_disabled.version = 4;
        newer_disabled.enabled = false;
        let unrelated_builtin = builtin_rule("tracelens.p11.memory-growth");

        let selected = select_scenario_rules(
            vec![newer_disabled, unrelated_builtin, enabled.clone()],
            scenario,
        );

        assert_eq!(selected, vec![enabled]);
    }

    #[test]
    fn disabled_or_missing_scenario_rules_do_not_fall_back_to_builtins() {
        let scenario = scenario("cpu-anomaly").unwrap();
        let mut disabled = builtin_rule("tracelens.p11.cpu-high");
        disabled.enabled = false;

        assert!(select_scenario_rules(Vec::new(), scenario).is_empty());
        assert!(select_scenario_rules(vec![disabled], scenario).is_empty());
    }

    #[test]
    fn enabled_custom_rules_remain_available_alongside_scenario_rules() {
        let scenario = scenario("cpu-anomaly").unwrap();
        let cpu = builtin_rule("tracelens.p11.cpu-high");
        let mut custom = builtin_rule("tracelens.p11.memory-growth");
        custom.rule_id = "user.private-memory-growth".to_owned();
        custom.version = 7;
        let mut disabled_custom = custom.clone();
        disabled_custom.rule_id = "user.disabled-memory-growth".to_owned();
        disabled_custom.enabled = false;

        assert_eq!(
            select_scenario_rules(vec![cpu.clone(), disabled_custom, custom.clone()], scenario,),
            vec![cpu, custom]
        );
    }

    #[test]
    fn only_unfinished_task_states_are_replaced_with_failed() {
        for state in [
            DiagnosticTaskState::Pending,
            DiagnosticTaskState::CheckingSources,
            DiagnosticTaskState::AwaitingConsent,
            DiagnosticTaskState::Collecting,
            DiagnosticTaskState::Analyzing,
        ] {
            assert!(should_mark_task_failed(state), "{state:?}");
        }
        for state in [
            DiagnosticTaskState::Completed,
            DiagnosticTaskState::Cancelled,
            DiagnosticTaskState::TimedOut,
            DiagnosticTaskState::Failed,
            DiagnosticTaskState::Interrupted,
        ] {
            assert!(!should_mark_task_failed(state), "{state:?}");
        }
    }

    #[test]
    fn normalized_metric_names_match_builtin_rules() {
        assert_eq!(
            normalized_metric_name(MetricType::SystemCpuUtilizationPercent),
            "system_cpu_utilization_percent"
        );
        assert_eq!(
            normalized_metric_name(MetricType::ProcessPrivateBytes),
            "process_private_bytes"
        );
        assert_eq!(
            normalized_metric_name(MetricType::DiskWriteBytesPerSecond),
            "disk_write_bytes_per_second"
        );
        assert_eq!(
            normalized_metric_name(MetricType::NetworkDownloadBytesPerSecond),
            "network_download_bytes_per_second"
        );
        assert_eq!(
            normalized_metric_name(MetricType::TcpConnectionCount),
            "tcp_connection_count"
        );
    }

    #[test]
    fn network_attempt_rules_use_normalized_event_names() {
        assert_eq!(
            network_event_name(NetworkEventKind::Attempt),
            "network.attempt"
        );
        assert_eq!(
            network_event_name(NetworkEventKind::ConnectFailed),
            "network.connect_failed"
        );
    }

    #[test]
    fn every_network_event_kind_has_a_distinct_normalized_name() {
        let expected = [
            (NetworkEventKind::Attempt, "network.attempt"),
            (NetworkEventKind::Established, "network.established"),
            (NetworkEventKind::Closed, "network.closed"),
            (NetworkEventKind::Reconnect, "network.reconnect"),
            (NetworkEventKind::Transmit, "network.transmit"),
            (NetworkEventKind::Receive, "network.receive"),
            (NetworkEventKind::Retransmit, "network.retransmit"),
            (NetworkEventKind::ConnectFailed, "network.connect_failed"),
            (NetworkEventKind::Timeout, "network.timeout"),
            (NetworkEventKind::Reset, "network.reset"),
            (NetworkEventKind::Other, "network.other"),
        ];
        for (kind, name) in expected {
            assert_eq!(network_event_name(kind), name);
        }
        assert_eq!(
            expected
                .iter()
                .map(|(kind, _)| network_event_name(*kind))
                .collect::<BTreeSet<_>>()
                .len(),
            expected.len()
        );
    }

    #[test]
    fn normalized_network_attempts_match_the_builtin_rule_with_original_evidence() {
        let rules = select_scenario_rules(
            builtin_rule_definitions(),
            scenario("network-anomaly").unwrap(),
        );
        // Synthetic observations exercise the normalization contract only.
        let observations = (1_u64..=50)
            .map(|index| RuleObservation {
                timestamp: UNIX_EPOCH + Duration::from_millis(index * 100),
                source: RuleDataSource::NetworkEvents,
                evidence: EvidenceReference::StoredNetworkEvent {
                    network_event_id: i64::try_from(index).unwrap(),
                    session_id: 23,
                },
                kind: ObservationKind::Event {
                    event_type: network_event_name(NetworkEventKind::Attempt).to_owned(),
                    provider: Some("Microsoft-Windows-TCPIP".to_owned()),
                    process_id: Some(321),
                    process_instance_id: None,
                },
            })
            .collect::<Vec<_>>();
        let executions = evaluate_rules(&rules, &observations, &AtomicBool::new(false)).unwrap();

        assert_eq!(executions.len(), 1);
        assert_eq!(executions[0].state, RuleExecutionState::Matched);
        assert_eq!(executions[0].matches.len(), 1);
        let matched = &executions[0].matches[0];
        assert_eq!(matched.evidence_count, 50);
        assert_eq!(
            matched.evidence_references,
            observations
                .iter()
                .map(|observation| observation.evidence.clone())
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn event_source_coverage_preserves_loss_and_query_limit_independently() {
        for (rows, limited, lost, state) in [
            (0, false, 0, DiagnosticSourceState::Available),
            (8, false, 0, DiagnosticSourceState::Available),
            (8, true, 0, DiagnosticSourceState::Partial),
            (8, false, 3, DiagnosticSourceState::Partial),
            (8, true, 3, DiagnosticSourceState::Partial),
        ] {
            let coverage = source_coverage(RuleDataSource::NetworkEvents, rows, limited, lost);
            assert_eq!(coverage.source, RuleDataSource::NetworkEvents);
            assert_eq!(coverage.observed_records, rows as u64);
            assert_eq!(coverage.query_limit_reached, limited);
            assert_eq!(coverage.losses_reported, lost);
            assert_eq!(coverage.state, state);
            assert!(!coverage.explanation.is_empty());
        }
    }

    #[test]
    fn unavailable_coverage_has_no_fabricated_observations_or_losses() {
        for source in [
            RuleDataSource::ProcessEvents,
            RuleDataSource::FileEvents,
            RuleDataSource::NetworkEvents,
            RuleDataSource::SystemMetrics,
        ] {
            let coverage = unavailable_coverage(source);
            assert_eq!(coverage.source, source);
            assert_eq!(coverage.state, DiagnosticSourceState::Unavailable);
            assert_eq!(coverage.observed_records, 0);
            assert_eq!(coverage.losses_reported, 0);
            assert!(!coverage.query_limit_reached);
            assert!(!coverage.explanation.is_empty());
        }
    }

    #[test]
    fn metric_coverage_distinguishes_unavailable_values_from_ingestion_losses() {
        for (rows, unavailable, limited, dropped, state) in [
            (0, 0, false, 0, DiagnosticSourceState::Unavailable),
            (0, 0, false, 9, DiagnosticSourceState::Unavailable),
            (5, 0, false, 0, DiagnosticSourceState::Available),
            (5, 2, false, 0, DiagnosticSourceState::Partial),
            (5, 0, true, 0, DiagnosticSourceState::Partial),
            (5, 0, false, 3, DiagnosticSourceState::Partial),
        ] {
            let coverage = metric_source_coverage(rows, unavailable, limited, dropped);
            assert_eq!(coverage.source, RuleDataSource::SystemMetrics);
            assert_eq!(coverage.observed_records, rows as u64);
            assert_eq!(coverage.query_limit_reached, limited);
            assert_eq!(coverage.losses_reported, dropped);
            assert_eq!(coverage.state, state);
            assert!(coverage.explanation.contains(&format!(
                "{unavailable} rows reported a non-available collection status"
            )));
        }
    }

    #[test]
    fn network_loss_count_combines_etw_queue_and_storage_drop_counters() {
        let mut status = tracelens_storage::NetworkCollectorLiveStatus::default();
        status.collector.etw_events_lost = 2;
        status.collector.etw_log_buffers_lost = 3;
        status.collector.etw_realtime_buffers_lost = 5;
        status.collector.queue_dropped_events = 7;
        status.storage.dropped_events = 11;
        status.collector.queue_saturated_events = 1_000;
        status.storage.queue_saturated_events = 2_000;
        status.storage.submitted_events = 3_000;
        status.storage.persisted_events = 4_000;

        assert_eq!(network_loss_count(&status), 28);
    }

    #[test]
    fn every_metric_and_scenario_requirement_uses_the_canonical_metric_name() {
        for metric in MetricType::ALL {
            assert_eq!(normalized_metric_name(metric), metric.as_str());
        }
        for scenario in BUILTIN_SCENARIOS {
            for requirement in scenario.required_metrics {
                assert!(
                    MetricType::parse(requirement).is_some(),
                    "{} requests an unknown metric {requirement}",
                    scenario.scenario_id
                );
            }
        }
    }

    #[test]
    fn historical_replay_uses_persisted_window_without_starting_collectors() {
        let directory = DiagnosticTestDirectory::new();
        let service = StorageService::start(StorageServiceOptions::new(
            directory.0.join("P11_TEST_FIXTURE.sqlite3"),
            directory.0.join("etl"),
        ))
        .unwrap();
        let shared: SharedStorage = Arc::new(std::sync::Mutex::new(Some(service)));
        let window_start = SystemTime::now();
        let window_end = window_start + Duration::from_secs(30);
        let source_session = call_storage(&shared, |service| {
            service.create_session("P11 TEST FIXTURE source session")
        })
        .unwrap()
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();
        let event_time = window_start + Duration::from_secs(1);
        for (offset, action) in [
            (0, ProcessAction::Started),
            (5, ProcessAction::Exited),
            (10, ProcessAction::Started),
        ] {
            call_storage(&shared, |service| {
                service.try_submit(
                    source_session.session_id,
                    TraceEvent {
                        timestamp: event_time + Duration::from_secs(offset),
                        kind: TraceEventKind::Process(ProcessEvent {
                            action,
                            process_id: 27182,
                            parent_process_id: None,
                            image_name: Some("P11_TEST_FIXTURE.exe".to_owned()),
                            command_line: None,
                        }),
                    },
                )
            })
            .unwrap()
            .unwrap();
        }
        call_storage(&shared, |service| {
            service.finish_session(
                source_session.session_id,
                SessionState::Completed,
                SessionStatistics::default(),
            )
        })
        .unwrap()
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();
        query(&shared, |service| {
            service.analyze_process_session(
                source_session.session_id,
                Arc::new(AtomicBool::new(false)),
            )
        })
        .unwrap();
        let monitor = call_storage(&shared, |service| {
            service.create_monitor_run("P11 TEST FIXTURE CPU history")
        })
        .unwrap()
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();
        call_storage(&shared, |service| {
            service.try_submit_metrics(
                monitor.run_id,
                vec![
                    tracelens_metrics::MetricSample::available(
                        event_time,
                        MetricType::SystemCpuUtilizationPercent,
                        96.0,
                        "P11 TEST FIXTURE counter",
                        None,
                        None,
                    ),
                    tracelens_metrics::MetricSample::available(
                        event_time + Duration::from_secs(2),
                        MetricType::ProcessCpuUtilizationPercent,
                        96.0,
                        "P11 TEST FIXTURE process counter",
                        Some("test-process".to_owned()),
                        Some(tracelens_metrics::ProcessInstanceId {
                            process_id: 27182,
                            creation_time_100ns: 1,
                        }),
                    ),
                ],
            )
        })
        .unwrap()
        .unwrap();
        call_storage(&shared, |service| {
            service.finish_monitor_run(monitor.run_id, MonitorRunState::Completed, None)
        })
        .unwrap()
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();

        for rule in builtin_rule_definitions() {
            query(&shared, |service| service.upsert_rule_definition(rule)).unwrap();
        }
        let source = call_storage(&shared, |service| {
            service.create_diagnostic_task("cpu-anomaly", Duration::from_secs(600))
        })
        .unwrap()
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();
        update_task(
            &shared,
            source.task_id,
            DiagnosticTaskState::CheckingSources,
            None,
            None,
            None,
        )
        .unwrap();
        update_task(
            &shared,
            source.task_id,
            DiagnosticTaskState::Analyzing,
            Some(source_session.session_id),
            Some(monitor.run_id),
            None,
        )
        .unwrap();
        let source_report = DiagnosticRunReport {
            schema_version: tracelens_analysis::rules::DIAGNOSTIC_RUN_REPORT_SCHEMA_VERSION,
            task_id: source.task_id,
            scenario_id: "cpu-anomaly".to_owned(),
            interval: tracelens_analysis::TimeRange {
                start: window_start,
                end: window_end,
            },
            source_coverage: Vec::new(),
            executions: Vec::new(),
            notes: vec!["P11 TEST FIXTURE".to_owned()],
        };
        query(&shared, |service| {
            service.update_diagnostic_task(DiagnosticTaskUpdate {
                task_id: source.task_id,
                state: DiagnosticTaskState::Completed,
                session_id: Some(source_session.session_id),
                monitor_run_id: Some(monitor.run_id),
                error_message: None,
                report: Some(source_report),
            })
        })
        .unwrap();
        let replay = call_storage(&shared, |service| {
            service.create_diagnostic_task("cpu-anomaly", Duration::from_secs(600))
        })
        .unwrap()
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();
        let result = run_diagnostic_task(
            Arc::clone(&shared),
            replay,
            "cpu-anomaly",
            Arc::new(AtomicBool::new(false)),
            WorkflowMode::Replay {
                source_task_id: source.task_id,
                session_id: Some(source_session.session_id),
                monitor_run_id: Some(monitor.run_id),
                interval: tracelens_analysis::TimeRange {
                    start: window_start,
                    end: window_end,
                },
                rule: None,
            },
        )
        .unwrap();
        assert_eq!(result.state, DiagnosticTaskState::Completed);
        assert_eq!(result.session_id, Some(source_session.session_id));
        assert_eq!(result.monitor_run_id, Some(monitor.run_id));
        let report = result.report.unwrap();
        assert_eq!(report.interval.start, window_start);
        assert_eq!(report.interval.end, window_end);
        assert!(
            report
                .notes
                .iter()
                .any(|note| note.contains("No collection was started"))
        );
        let cpu = report
            .executions
            .iter()
            .find(|item| item.rule_id == "tracelens.p11.cpu-high")
            .unwrap();
        assert_eq!(cpu.state, RuleExecutionState::Matched);
        assert!(matches!(
            cpu.matches[0].evidence_references[0],
            EvidenceReference::MetricSample { .. }
        ));
        let (observations, coverage, _) = load_observations(
            &shared,
            Some(source_session.session_id),
            Some(monitor.run_id),
            &[
                RuleDataSource::ProcessEvents,
                RuleDataSource::SystemMetrics,
                RuleDataSource::FileEvents,
                RuleDataSource::NetworkEvents,
            ],
            &report.interval,
        );
        let process_observation = observations
            .iter()
            .find(|observation| {
                matches!(
                    &observation.kind,
                    ObservationKind::Event {
                        process_id: Some(27182),
                        ..
                    }
                )
            })
            .unwrap();
        assert!(matches!(
            &process_observation.kind,
            ObservationKind::Event {
                process_instance_id: Some(instance_id),
                ..
            } if instance_id.starts_with("process:")
        ));
        let lifecycle_ids: BTreeSet<_> = observations
            .iter()
            .filter_map(|observation| match &observation.kind {
                ObservationKind::Event {
                    event_type,
                    process_id: Some(27182),
                    process_instance_id: Some(instance_id),
                    ..
                } if event_type == "process.start" => Some(instance_id.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(
            lifecycle_ids.len(),
            2,
            "PID reuse must yield distinct lifecycle identities"
        );
        let process_metric = observations
            .iter()
            .find(|observation| {
                matches!(
                    &observation.kind,
                    ObservationKind::Metric {
                        metric_type,
                        process_id: Some(27182),
                        ..
                    } if metric_type == "process_cpu_utilization_percent"
                )
            })
            .unwrap();
        assert!(matches!(
            &process_metric.kind,
            ObservationKind::Metric {
                process_instance_id: Some(instance_id),
                ..
            } if lifecycle_ids.contains(instance_id)
                && matches!(
                    &process_observation.kind,
                    ObservationKind::Event {
                        process_instance_id: Some(start_instance_id),
                        ..
                    } if start_instance_id == instance_id
                )
        ));
        let root_report = tracelens_analysis::root_cause::analyze_rule_report_with_observations(
            &report,
            Some(source_session.session_id),
            Some(monitor.run_id),
            &observations,
            &coverage,
        )
        .unwrap();
        assert!(
            root_report.cases[0]
                .affected_processes
                .iter()
                .any(|process| process.pid == 27182)
        );
        assert!(coverage.iter().any(|source| {
            source.source == RuleDataSource::ProcessEvents
                && source.state == DiagnosticSourceState::Available
        }));
        let service = shared.lock().unwrap().take().unwrap();
        service.shutdown().unwrap();
    }

    #[test]
    fn all_templates_resolve_to_known_scenarios() {
        for item in BUILTIN_SCENARIOS {
            assert_eq!(
                scenario(item.scenario_id).map(|resolved| resolved.name),
                Some(item.name)
            );
        }
    }
}
