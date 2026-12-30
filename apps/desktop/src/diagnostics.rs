//! User-confirmed diagnostic workflows, rule management, and plugin controls.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime};

use eframe::egui::{self, Align, CornerRadius, Label, Layout, Margin, Shadow, Stroke};
use tracelens_analysis::root_cause::{
    CauseEvidenceLevel, DiagnosticCaseType, DiagnosticEvidenceReference as RootEvidenceReference,
    DiagnosticReport as RootCauseReport,
};
use tracelens_analysis::rules::{
    DiagnosticRunReport, DiagnosticSourceCoverage, DiagnosticSourceState, ObservationKind,
    RuleDataSource, RuleDefinition, RuleExecution, RuleExecutionState, RuleObservation,
    evaluate_rules,
};
use tracelens_analysis::scenarios::{
    BUILTIN_SCENARIOS, DiagnosticScenarioTemplate, builtin_rule_definitions,
};
use tracelens_analysis::{ConfidenceLevel, Severity};
use tracelens_metrics::{MetricSource, SamplingSchedule};
use tracelens_model::{ProcessAction, TraceEventKind};
use tracelens_network::NetworkEventKind;
use tracelens_storage::{
    DiagnosticTaskState, DiagnosticTaskUpdate, EventOrder, EventQuery, FileActivityQuery,
    MetricOrder, MetricQuery, NetworkEventQuery, ProcessInstanceQuery, StorageError,
    StorageService, StoredDiagnosticTask,
};

use crate::app::SharedStorage;
use crate::theme::Palette;
use crate::ui_icons::{IconKind, paint_icon};
use crate::ui_kit::{
    Card, Tone, badge, banner, body, body_small, collapsible, divider, empty_state, error_banner,
    error_state, format_count, ghost_button, heading, icon_button, info_banner, loading_state,
    meter_tone, mono, muted, page_header, panel, pill_button, primary_button_icon,
    secondary_button, secondary_button_icon, section, section_label, warning_banner,
};

const HISTORY_LIMIT: usize = 50;
const REPLAY_ROW_LIMIT: usize = 10_000;
const OBSERVATION_WAIT_SLICE: Duration = Duration::from_millis(25);
const ROOT_ANALYSIS_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);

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
    cancellation: Arc<AtomicBool>,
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
    error: Option<String>,
    initialized: bool,
    status: String,
}

impl DiagnosticsCenter {
    pub(crate) fn new(shared_storage: SharedStorage) -> Self {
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
            error: None,
            initialized: false,
            status: "正在等待本地存储".to_owned(),
        }
    }

    pub(crate) fn poll(&mut self) {
        let mut unfinished_workers = Vec::new();
        for handle in self.completed_workers.drain(..) {
            if handle.is_finished() {
                if handle.join().is_err() {
                    self.error = Some("诊断设置工作线程崩溃".to_owned());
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
                    self.preflight = Some(Err("权限预检工作线程已断开。".to_owned()))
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
                Ok(Err(error)) => self.error = Some(error),
                Err(mpsc::TryRecvError::Empty) => self.rules_reply = Some(reply),
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.error = Some("规则列表工作线程已断开".to_owned())
                }
            }
        }
        if let Some(reply) = self.history_reply.take() {
            match reply.try_recv() {
                Ok(Ok(history)) => self.history = history,
                Ok(Err(error)) => self.error = Some(error.to_string()),
                Err(mpsc::TryRecvError::Empty) => self.history_reply = Some(reply),
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.error = Some("诊断历史工作线程已断开".to_owned())
                }
            }
        }
        if let Some((mode, reply)) = self.create_reply.take() {
            match reply.try_recv() {
                Ok(Ok(task)) => self.launch_worker(task, mode),
                Ok(Err(error)) => self.error = Some(error.to_string()),
                Err(mpsc::TryRecvError::Empty) => self.create_reply = Some((mode, reply)),
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.error = Some("诊断任务创建连接已断开".to_owned())
                }
            }
        }
        if let Some(worker) = self.worker.take() {
            match worker.reply.try_recv() {
                Ok(Ok(task)) => {
                    self.completed_workers.push(worker.handle);
                    self.selected_task_id = Some(task.task_id);
                    self.selected_task = Some(task);
                    self.status = "诊断任务已完成".to_owned();
                    self.load_executions();
                    self.refresh_history();
                }
                Ok(Err(error)) => {
                    self.completed_workers.push(worker.handle);
                    self.status = format!("诊断任务失败 · {error}");
                    self.error = Some(error);
                    self.refresh_history();
                }
                Err(mpsc::TryRecvError::Empty) => self.worker = Some(worker),
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.completed_workers.push(worker.handle);
                    self.status = "诊断工作线程已断开".to_owned();
                }
            }
        }
        if let Some((task_id, reply)) = self.executions_reply.take() {
            match reply.try_recv() {
                Ok(Ok(executions)) => self.executions = executions,
                Ok(Err(error)) => self.error = Some(error.to_string()),
                Err(mpsc::TryRecvError::Empty) => self.executions_reply = Some((task_id, reply)),
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.error = Some("规则执行历史连接已断开".to_owned())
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
                        self.root_report =
                            Some((worker.task_id, Err("根因分析工作线程已断开".to_owned())));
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
        let palette = Palette::for_ui(ui);
        let _ = page_header(
            ui,
            "诊断与扩展",
            "本地规则驱动的诊断，采用有界、由用户发起的采集。",
            |ui| {
                if self.worker.is_some() {
                    if secondary_button_icon(ui, IconKind::Stop, "停止诊断任务").clicked() {
                        if let Some(worker) = &self.worker {
                            worker.cancellation.store(true, Ordering::Release);
                        }
                        self.status = "已请求取消，采集器将被停止。".to_owned();
                    }
                } else if self.create_reply.is_some() {
                    let _ = ui.add_enabled_ui(false, |ui| {
                        primary_button_icon(ui, IconKind::Clock, "正在创建任务…")
                    });
                } else {
                    let clicked = ui
                        .add_enabled_ui(self.rules_seeded, |ui| {
                            primary_button_icon(ui, IconKind::Play, "查看采集配置并继续…")
                        })
                        .inner
                        .clicked();
                    if clicked {
                        self.review_collection();
                    }
                }
            },
        );

        if let Some(error) = &self.error {
            let _ = error_banner(ui, error);
            ui.add_space(8.0);
        }

        ui.add(Label::new(section_label("诊断场景")));
        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            for (id, label) in SCENARIO_TABS {
                if pill_button(ui, label, self.selected_scenario == id).clicked() {
                    self.selected_scenario = id.to_owned();
                }
            }
        });
        ui.add_space(12.0);

        if let Some(scenario) = scenario(&self.selected_scenario) {
            self.render_scenario(ui, scenario);
        }

        let _ = panel(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.add(Label::new(section_label("自动化任务")));
                let (label, tone) = if self.worker.is_some() {
                    ("运行中", Tone::Accent)
                } else if self.create_reply.is_some() {
                    ("创建中", Tone::Accent)
                } else if !self.rules_seeded {
                    ("规则未就绪", Tone::Warning)
                } else {
                    ("空闲", Tone::Neutral)
                };
                let _ = badge(ui, label, tone);
                if self.worker.is_none() && self.create_reply.is_none() {
                    ui.add(
                        Label::new(body_small(&self.status).color(palette.text_secondary)).wrap(),
                    );
                }
            });
            if self.worker.is_some() || self.create_reply.is_some() {
                ui.add_space(6.0);
                let _ = loading_state(ui, &self.status);
            }
            if !self.rules_seeded {
                ui.add_space(8.0);
                let _ = warning_banner(ui, "本地规则目录正在加载或不可用，暂无法开始采集。");
            }
        });
        ui.add_space(12.0);

        if self.consent_open {
            self.render_consent_window(ui.ctx());
        }
        let navigation = self.render_task_detail(ui);
        self.render_rule_manager(ui);
        self.render_history(ui);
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
            self.root_report = Some((task.task_id, Err("此任务没有已保存的规则报告。".to_owned())));
            return;
        };
        self.root_report = None;
        let task_id = task.task_id;
        let session_id = task.session_id;
        let monitor_run_id = task.monitor_run_id;
        let shared_storage = Arc::clone(&self.shared_storage);
        let cancellation = Arc::new(AtomicBool::new(false));
        let worker_cancellation = Arc::clone(&cancellation);
        let (sender, reply) = mpsc::sync_channel(1);
        match thread::Builder::new()
            .name(format!("tracelens-root-analysis-{task_id}"))
            .spawn(move || {
                let result = if worker_cancellation.load(Ordering::Acquire) {
                    Err("根因分析已取消".to_owned())
                } else {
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
                        Some(&worker_cancellation),
                    );
                    if worker_cancellation.load(Ordering::Acquire) {
                        Err("根因分析已取消".to_owned())
                    } else {
                        let mut report = report;
                        report.notes.extend(query_notes);
                        let result =
                            tracelens_analysis::root_cause::analyze_rule_report_with_observations(
                                &report,
                                session_id,
                                monitor_run_id,
                                &observations,
                                &observed_coverage,
                            )
                            .map_err(|error| error.to_string());
                        if worker_cancellation.load(Ordering::Acquire) {
                            Err("根因分析已取消".to_owned())
                        } else {
                            result
                        }
                    }
                };
                let _ = sender.send(result);
            }) {
            Ok(handle) => {
                self.root_analysis_worker = Some(RootAnalysisWorker {
                    task_id,
                    cancellation,
                    reply,
                    handle,
                });
            }
            Err(error) => {
                self.root_report =
                    Some((task_id, Err(format!("启动根因分析工作线程失败：{error}"))));
            }
        }
    }

    fn render_scenario(&mut self, ui: &mut egui::Ui, scenario: &DiagnosticScenarioTemplate) {
        let palette = Palette::for_ui(ui);
        let _ = panel(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.add(Label::new(heading(scenario_display_name(scenario))));
                let _ = badge(
                    ui,
                    format!(
                        "建议采集时长 {} 秒",
                        scenario.recommended_duration.as_secs()
                    ),
                    Tone::Neutral,
                );
            });
            ui.add_space(4.0);
            ui.add(
                Label::new(
                    body(scenario_display_description(scenario)).color(palette.text_secondary),
                )
                .wrap(),
            );
            ui.add_space(8.0);
            let _ = divider(ui);
            scenario_meta_row(
                ui,
                &palette,
                "提供程序",
                &scenario.required_providers.join(", "),
            );
            scenario_meta_row(
                ui,
                &palette,
                "指标",
                &if scenario.required_metrics.is_empty() {
                    "无".to_owned()
                } else {
                    scenario.required_metrics.join(", ")
                },
            );
            scenario_meta_row(
                ui,
                &palette,
                "规则",
                &if scenario.rule_ids.is_empty() {
                    "此测量边界无需规则".to_owned()
                } else {
                    scenario.rule_ids.join(", ")
                },
            );
            for limitation in scenario_limitations(scenario) {
                ui.add_space(8.0);
                let _ = warning_banner(ui, format!("边界 · {limitation}"));
            }
        });
        ui.add_space(12.0);
    }

    fn render_consent_window(&mut self, context: &egui::Context) {
        let Some(scenario) = scenario(&self.selected_scenario) else {
            self.consent_open = false;
            return;
        };
        let palette = Palette::for_ctx(context);
        let mut start_collection = false;
        let mut close_window = false;
        let modal = egui::Modal::new(egui::Id::unique("diagnostics_consent"))
            .backdrop_color(palette.overlay)
            .frame(
                egui::Frame::new()
                    .fill(palette.panel)
                    .stroke(Stroke::new(1.0, palette.border))
                    .corner_radius(CornerRadius::same(12))
                    .inner_margin(Margin::same(20))
                    .shadow(Shadow {
                        offset: [0, 10],
                        blur: 28,
                        spread: 0,
                        color: palette.shadow,
                    }),
            )
            .show(context, |ui| {
                ui.set_width(460.0);
                ui.horizontal(|ui| {
                    let _ = paint_icon(ui, IconKind::Shield, 18.0, palette.accent);
                    ui.add(Label::new(heading("确认诊断采集")));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if icon_button(ui, IconKind::Close, "关闭").clicked() {
                            close_window = true;
                        }
                    });
                });
                ui.add_space(8.0);
                ui.add(
                    Label::new(
                        body(format!(
                            "TraceLens 将在本地采集，最长 {} 秒。",
                            scenario.recommended_duration.as_secs()
                        ))
                        .color(palette.text),
                    )
                    .wrap(),
                );
                ui.add_space(6.0);
                for line in [
                    "当前采集会同时启动现有的进程、文件与网络 ETW 会话。此版本不支持按场景选择提供程序。",
                    "系统指标将在独立的本地监控中运行。不会采集或上传数据包负载。",
                    "ETW 提供程序可能需要提升的进程令牌。实际提供程序启动情况会被检查，任何失败都会被记录。",
                ] {
                    ui.add(Label::new(body_small(line).color(palette.text_secondary)).wrap());
                    ui.add_space(4.0);
                }
                ui.add_space(6.0);
                match &self.preflight {
                    Some(Ok(message)) => {
                        let _ = info_banner(ui, message.clone());
                    }
                    Some(Err(message)) => {
                        let _ = error_banner(ui, message.clone());
                    }
                    None => {
                        let _ = loading_state(ui, "正在采集前检查平台与令牌权限…");
                    }
                }
                ui.add_space(12.0);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let can_start = self.preflight.as_ref().is_some_and(Result::is_ok);
                    let start = ui
                        .add_enabled_ui(can_start, |ui| {
                            primary_button_icon(ui, IconKind::Play, "开始此一次性任务")
                        })
                        .inner
                        .clicked();
                    if start {
                        start_collection = true;
                    }
                    if secondary_button(ui, "取消").clicked() {
                        close_window = true;
                    }
                });
            });
        if modal.should_close() {
            close_window = true;
        }
        if start_collection {
            // Create and launch exactly one durable task per consent confirmation.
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
            Err(error) => self.preflight = Some(Err(format!("启动权限预检失败：{error}"))),
        }
    }

    fn begin_task(&mut self, scenario: &DiagnosticScenarioTemplate) {
        let Some(reply) = self.with_service(|service| {
            service.create_diagnostic_task(
                scenario.scenario_id,
                scenario.recommended_duration + Duration::from_secs(120),
            )
        }) else {
            self.error = Some("本地存储尚未就绪".to_owned());
            return;
        };
        match reply {
            Ok(reply) => {
                self.status = format!("正在创建 {} 任务…", scenario_display_name(scenario));
                self.create_reply = Some((WorkflowMode::Collect, reply));
            }
            Err(error) => self.error = Some(error.to_string()),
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
                self.status = "正在运行一次性采集与诊断重放".to_owned();
                self.worker = Some(WorkflowWorker {
                    cancellation,
                    reply,
                    handle,
                });
            }
            Err(error) => {
                let message = format!("启动诊断工作线程失败：{error}");
                self.status = format!("诊断任务失败 · {message}");
                self.error = Some(message.clone());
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
        let Some(task) = self.selected_task.as_ref() else {
            let _ = empty_state(
                ui,
                IconKind::Diagnostics,
                "尚未选择诊断任务",
                "运行一次性诊断任务，或从诊断历史中选择已保存的任务以查看规则报告与根因候选。",
            );
            ui.add_space(16.0);
            return None;
        };
        let task_id = task.task_id;
        let palette = Palette::for_ui(ui);
        let known_scenario = scenario(&task.scenario_id).map(scenario_display_name);
        let scenario_name = known_scenario.unwrap_or(task.scenario_id.as_str());

        let _ = panel(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.add(Label::new(heading("最新报告")));
                let _ = badge(
                    ui,
                    task_state_label(task.state),
                    task_state_tone(task.state),
                );
            });
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                ui.add(Label::new(muted("任务").color(palette.text_secondary)));
                ui.add(Label::new(
                    mono(format!("#{}", task.task_id)).color(palette.text),
                ));
                ui.add(Label::new(body_small(scenario_name).color(palette.text)));
                if known_scenario.is_some() {
                    ui.add(Label::new(
                        mono(task.scenario_id.clone()).color(palette.text_muted),
                    ));
                }
                ui.add(Label::new(muted(format!(
                    "更新于 {}",
                    format_timestamp(task.updated_at)
                ))));
            });
            if let Some(error) = &task.error_message {
                ui.add_space(8.0);
                let _ = error_banner(ui, error);
            }
            if let Some(report) = &task.report {
                ui.add_space(10.0);
                ui.horizontal_wrapped(|ui| {
                    ui.add(Label::new(section_label("时间区间")));
                    ui.add(Label::new(
                        mono(format!(
                            "{} 至 {}",
                            format_timestamp(report.interval.start),
                            format_timestamp(report.interval.end)
                        ))
                        .color(palette.text_secondary),
                    ));
                });
                if !report.source_coverage.is_empty() {
                    ui.add_space(10.0);
                    ui.add(Label::new(section_label("数据源覆盖")));
                    ui.add_space(4.0);
                    for coverage in &report.source_coverage {
                        render_coverage_row(
                            ui,
                            &palette,
                            coverage.source,
                            coverage.state,
                            coverage.observed_records,
                            coverage.losses_reported,
                            coverage.query_limit_reached,
                            &coverage.explanation,
                        );
                        ui.add_space(6.0);
                    }
                }
                if !report.notes.is_empty() {
                    ui.add_space(4.0);
                    for note in &report.notes {
                        ui.add(Label::new(muted(note).color(palette.text_secondary)).wrap());
                        ui.add_space(2.0);
                    }
                }
            } else {
                ui.add_space(8.0);
                ui.add(Label::new(
                    muted("此任务尚未保存规则报告。").color(palette.text_secondary),
                ));
            }
        });

        ui.add_space(12.0);
        let executions_loading = self
            .executions_reply
            .as_ref()
            .is_some_and(|(id, _)| *id == task_id);
        let _ = section(ui, "规则执行", |ui| {
            if executions_loading && self.executions.is_empty() {
                let _ = loading_state(ui, "正在加载规则执行记录…");
            } else if self.executions.is_empty() {
                let _ = empty_state(
                    ui,
                    IconKind::EventExplorer,
                    "暂无规则执行记录",
                    "此任务尚未产生规则执行结果，或规则报告未保存。",
                );
            } else {
                let _ = panel(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    for (index, execution) in self.executions.iter().enumerate() {
                        if index > 0 {
                            ui.add_space(8.0);
                            ui.separator();
                            ui.add_space(8.0);
                        }
                        render_execution_row(ui, &palette, task_id, index, execution);
                    }
                });
            }
        });

        let _ = section(ui, "P15 系统问题分析", |ui| {
            match self.root_report.as_ref() {
                Some((report_task_id, Ok(report))) if *report_task_id == task_id => {
                    render_p15_report(ui, &palette, task_id, report, &mut navigation);
                }
                Some((report_task_id, Err(error))) if *report_task_id == task_id => {
                    let _ = error_state(ui, "根因分析不可用", error.clone());
                }
                _ => {
                    let _ = loading_state(ui, "正在后台构建有界案例与证据排序…");
                }
            }
        });
        navigation
    }

    fn render_rule_manager(&mut self, ui: &mut egui::Ui) {
        let palette = Palette::for_ui(ui);
        let _ = collapsible(ui, "diagnostics_rules", "诊断规则", false, |ui| {
            if !self.rules_seeded {
                if self.rules_reply.is_some() {
                    let _ = loading_state(ui, "正在加载带版本的规则…");
                } else {
                    ui.add(Label::new(
                        muted("正在加载带版本的规则…").color(palette.text_secondary),
                    ));
                }
            }
            let mut toggle_version = None;
            let mut selected_rule = None;
            egui::ScrollArea::vertical()
                .id_salt("diagnostics_rule_list")
                .max_height(280.0)
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    for rule in &self.rules {
                        let selected = self.edited_rule.as_ref().is_some_and(|edited| {
                            edited.rule_id == rule.rule_id && edited.version == rule.version
                        });
                        ui.horizontal_wrapped(|ui| {
                            if pill_button(ui, format!("{} v{}", rule.name, rule.version), selected)
                                .clicked()
                            {
                                selected_rule = Some(rule.clone());
                            }
                            let _ = badge(
                                ui,
                                if rule.enabled {
                                    "已启用"
                                } else {
                                    "已禁用"
                                },
                                if rule.enabled {
                                    Tone::Success
                                } else {
                                    Tone::Neutral
                                },
                            );
                            if secondary_button(ui, if rule.enabled { "禁用" } else { "启用" })
                                .clicked()
                            {
                                toggle_version = Some((rule.rule_id.clone(), rule.version));
                            }
                        });
                        ui.add_space(4.0);
                    }
                });
            if let Some((id, version)) = toggle_version {
                self.toggle_rule(&id, version);
            }
            if let Some(rule) = selected_rule {
                self.edited_rule_json = serde_json::to_string_pretty(&rule).unwrap_or_default();
                self.edited_rule = Some(rule);
            }
            if let Some(original) = self.edited_rule.clone() {
                let _ = divider(ui);
                ui.horizontal_wrapped(|ui| {
                    ui.add(Label::new(
                        body_small(format!(
                            "编辑 {} · 当前版本 {}",
                            original.rule_id, original.version
                        ))
                        .color(palette.text),
                    ));
                    let _ = badge(ui, "编辑中", Tone::Accent);
                });
                ui.add_space(4.0);
                ui.add(
                    Label::new(
                        muted("编辑带版本的 JSON 以更改条件、数据源、优先级、严重级别和描述。")
                            .color(palette.text_secondary),
                    )
                    .wrap(),
                );
                ui.add_space(6.0);
                ui.add(
                    egui::TextEdit::multiline(&mut self.edited_rule_json)
                        .code_editor()
                        .desired_rows(12)
                        .desired_width(f32::INFINITY),
                );
                ui.add_space(8.0);
                if primary_button_icon(ui, IconKind::Check, "校验并保存为新规则版本").clicked()
                {
                    match serde_json::from_str::<RuleDefinition>(&self.edited_rule_json) {
                        Ok(mut next) if next.rule_id == original.rule_id => {
                            let Some(version) = self
                                .rules
                                .iter()
                                .filter(|rule| rule.rule_id == original.rule_id)
                                .map(|rule| rule.version)
                                .max()
                                .unwrap_or(original.version)
                                .checked_add(1)
                            else {
                                self.error = Some("规则版本已达到支持的最大值。".to_owned());
                                return;
                            };
                            next.version = version;
                            next.enabled = true;
                            match tracelens_analysis::rules::validate_rule(&next) {
                                Ok(()) => self.save_rule(next),
                                Err(error) => self.error = Some(error.to_string()),
                            }
                        }
                        Ok(_) => self.error = Some("规则编辑必须保持 rule_id 不变。".to_owned()),
                        Err(error) => self.error = Some(format!("无效的规则 JSON：{error}")),
                    }
                }
            }
        });
    }

    fn render_history(&mut self, ui: &mut egui::Ui) {
        let palette = Palette::for_ui(ui);
        let _ = collapsible(ui, "diagnostics_history", "诊断历史", false, |ui| {
            let history_loading = self.history_reply.is_some();
            let refresh_label = if history_loading {
                "刷新中…"
            } else {
                "刷新任务历史"
            };
            let refresh_clicked = ui
                .add_enabled_ui(!history_loading, |ui| {
                    secondary_button_icon(ui, IconKind::Refresh, refresh_label)
                })
                .inner
                .clicked();
            if refresh_clicked {
                self.refresh_history();
            }
            ui.add_space(8.0);
            let mut selected = None;
            if self.history.is_empty() {
                if history_loading {
                    let _ = loading_state(ui, "正在加载诊断历史…");
                } else {
                    let _ = empty_state(
                        ui,
                        IconKind::Diagnostics,
                        "暂无诊断历史",
                        "完成一次性诊断或历史重放后，任务会保存在本地 SQLite 中。",
                    );
                }
            } else {
                egui::ScrollArea::vertical()
                    .id_salt("diagnostics_history_list")
                    .max_height(300.0)
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        for task in &self.history {
                            let selected_row = self.selected_task_id == Some(task.task_id);
                            let scenario_name = scenario(&task.scenario_id)
                                .map(scenario_display_name)
                                .unwrap_or(task.scenario_id.as_str());
                            ui.horizontal_wrapped(|ui| {
                                if pill_button(
                                    ui,
                                    format!("#{} {}", task.task_id, scenario_name),
                                    selected_row,
                                )
                                .clicked()
                                {
                                    selected = Some(task.clone());
                                }
                                let _ = badge(
                                    ui,
                                    task_state_label(task.state),
                                    task_state_tone(task.state),
                                );
                                ui.add(Label::new(
                                    mono(format_timestamp(task.updated_at))
                                        .color(palette.text_muted),
                                ));
                            });
                            ui.add_space(4.0);
                        }
                    });
            }
            if let Some(task) = selected {
                self.selected_task_id = Some(task.task_id);
                self.selected_task = Some(task);
                self.load_executions();
            }
            ui.add_space(8.0);
            let _ = divider(ui);
            ui.add(
                Label::new(
                    muted("重放读取所选任务已持久化的时间窗口，不会启动任何采集器，并会记录一个新的诊断任务。")
                        .color(palette.text_secondary),
                )
                .wrap(),
            );
            ui.add_space(8.0);
            let can_replay = self.rules_seeded
                && self.worker.is_none()
                && self.create_reply.is_none()
                && self
                    .selected_task
                    .as_ref()
                    .is_some_and(|task| task.report.is_some());
            let replay_all = ui
                .add_enabled_ui(can_replay, |ui| {
                    primary_button_icon(ui, IconKind::Play, "使用已启用规则重放所选历史")
                })
                .inner
                .clicked();
            if replay_all {
                self.begin_replay(None);
            }
            ui.add_space(4.0);
            let replay_edited = ui
                .add_enabled_ui(can_replay && self.edited_rule.is_some(), |ui| {
                    secondary_button_icon(ui, IconKind::Sparkles, "用已编辑规则测试所选历史")
                })
                .inner
                .clicked();
            if replay_edited {
                let parsed = serde_json::from_str::<RuleDefinition>(&self.edited_rule_json);
                match (self.edited_rule.as_ref(), parsed) {
                    (Some(original), Ok(mut rule)) if rule.rule_id == original.rule_id => {
                        rule.enabled = true;
                        match rule.version.checked_add(1) {
                            Some(version) => rule.version = version,
                            None => {
                                self.error = Some("规则版本已达到支持的最大值。".to_owned());
                                return;
                            }
                        }
                        match tracelens_analysis::rules::validate_rule(&rule) {
                            Ok(()) => self.begin_replay(Some(rule)),
                            Err(error) => self.error = Some(error.to_string()),
                        }
                    }
                    (_, Ok(_)) => self.error = Some("规则测试必须保持 rule_id 不变。".to_owned()),
                    (_, Err(error)) => self.error = Some(format!("无效的已编辑规则 JSON：{error}")),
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
                self.status = "正在创建历史重放任务…".to_owned();
            }
            Some(Err(error)) => self.error = Some(error.to_string()),
            None => self.error = Some("本地存储尚未就绪".to_owned()),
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
            self.error = Some("无法请求规则定义".to_owned());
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
            Err(error) => self.error = Some(format!("启动规则种子工作线程失败：{error}")),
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
                    self.error = Some(format!("启动规则保存工作线程失败：{error}"));
                } else {
                    self.rules_reply = Some(rules_reply);
                }
                self.status = "正在保存规则版本…".to_owned();
            }
            Err(error) => self.error = Some(error.to_string()),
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
        if let Some(worker) = &self.root_analysis_worker {
            worker.cancellation.store(true, Ordering::Release);
        }
        if let Some(worker) = self.worker.take() {
            let _ = worker.handle.join();
        }
        if let Some(worker) = self.root_analysis_worker.take() {
            let deadline = std::time::Instant::now() + ROOT_ANALYSIS_SHUTDOWN_TIMEOUT;
            while !worker.handle.is_finished() && std::time::Instant::now() < deadline {
                thread::sleep(Duration::from_millis(10));
            }
            if worker.handle.is_finished() {
                let _ = worker.handle.join();
            }
            // If the worker is still winding down, its cancellation token is
            // set and it is detached rather than blocking UI shutdown.
        }
        for handle in self.completed_workers.drain(..) {
            let _ = handle.join();
        }
    }
}

const SCENARIO_TABS: [(&str, &str); 7] = [
    ("system-stall", "系统卡顿"),
    ("cpu-anomaly", "CPU"),
    ("memory-growth", "内存"),
    ("disk-io-anomaly", "磁盘 I/O"),
    ("slow-application-start", "启动"),
    ("network-anomaly", "网络"),
    ("frequent-file-access", "文件活动"),
];

fn scenario_meta_row(ui: &mut egui::Ui, palette: &Palette, label: &str, value: &str) {
    ui.horizontal_wrapped(|ui| {
        ui.add(Label::new(
            section_label(label).color(palette.text_secondary),
        ));
        ui.add(Label::new(mono(value).color(palette.text_secondary)).wrap());
    });
    ui.add_space(4.0);
}

fn format_timestamp(timestamp: SystemTime) -> String {
    timestamp
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|duration| format!("{}.{:03} UTC", duration.as_secs(), duration.subsec_millis()))
        .unwrap_or_else(|_| "时间不可用".to_owned())
}

fn task_state_label(state: DiagnosticTaskState) -> &'static str {
    match state {
        DiagnosticTaskState::Pending => "待处理",
        DiagnosticTaskState::CheckingSources => "检查数据源",
        DiagnosticTaskState::AwaitingConsent => "等待确认",
        DiagnosticTaskState::Collecting => "采集中",
        DiagnosticTaskState::Analyzing => "分析中",
        DiagnosticTaskState::Completed => "已完成",
        DiagnosticTaskState::Cancelled => "已取消",
        DiagnosticTaskState::TimedOut => "已超时",
        DiagnosticTaskState::Failed => "失败",
        DiagnosticTaskState::Interrupted => "已中断",
    }
}

fn task_state_tone(state: DiagnosticTaskState) -> Tone {
    match state {
        DiagnosticTaskState::Pending => Tone::Neutral,
        DiagnosticTaskState::CheckingSources
        | DiagnosticTaskState::Collecting
        | DiagnosticTaskState::Analyzing
        | DiagnosticTaskState::Completed => Tone::Accent,
        DiagnosticTaskState::AwaitingConsent
        | DiagnosticTaskState::TimedOut
        | DiagnosticTaskState::Interrupted => Tone::Warning,
        DiagnosticTaskState::Cancelled => Tone::Neutral,
        DiagnosticTaskState::Failed => Tone::Danger,
    }
}

fn severity_label(severity: Severity) -> &'static str {
    match severity {
        Severity::Informational => "信息",
        Severity::Warning => "警告",
        Severity::High => "高优先级",
    }
}

fn severity_tone(severity: Severity) -> Tone {
    match severity {
        Severity::Informational => Tone::Neutral,
        Severity::Warning => Tone::Warning,
        Severity::High => Tone::Danger,
    }
}

fn execution_state_label(state: RuleExecutionState) -> &'static str {
    match state {
        RuleExecutionState::Disabled => "已禁用",
        RuleExecutionState::EvaluatedNoMatch => "未匹配",
        RuleExecutionState::Matched => "已匹配",
        RuleExecutionState::InsufficientData => "数据不足",
    }
}

fn execution_state_tone(state: RuleExecutionState) -> Tone {
    match state {
        RuleExecutionState::Matched => Tone::Accent,
        RuleExecutionState::InsufficientData => Tone::Warning,
        RuleExecutionState::Disabled | RuleExecutionState::EvaluatedNoMatch => Tone::Neutral,
    }
}

fn rule_source_label(source: RuleDataSource) -> &'static str {
    match source {
        RuleDataSource::ProcessEvents => "进程事件",
        RuleDataSource::FileEvents => "文件事件",
        RuleDataSource::NetworkEvents => "网络事件",
        RuleDataSource::SystemMetrics => "系统指标",
    }
}

fn source_state_label(state: DiagnosticSourceState) -> &'static str {
    match state {
        DiagnosticSourceState::Available => "可用",
        DiagnosticSourceState::Partial => "部分可用",
        DiagnosticSourceState::Unavailable => "不可用",
        DiagnosticSourceState::NotRequested => "未请求",
    }
}

fn source_state_tone(state: DiagnosticSourceState) -> Tone {
    match state {
        DiagnosticSourceState::Available => Tone::Success,
        DiagnosticSourceState::Partial => Tone::Warning,
        DiagnosticSourceState::Unavailable => Tone::Danger,
        DiagnosticSourceState::NotRequested => Tone::Neutral,
    }
}

fn source_state_meter(state: DiagnosticSourceState) -> f32 {
    match state {
        DiagnosticSourceState::Available => 1.0,
        DiagnosticSourceState::Partial => 0.5,
        DiagnosticSourceState::Unavailable | DiagnosticSourceState::NotRequested => 0.0,
    }
}

fn confidence_label(confidence: ConfidenceLevel) -> &'static str {
    match confidence {
        ConfidenceLevel::Low => "低",
        ConfidenceLevel::Moderate => "中",
        ConfidenceLevel::High => "高",
    }
}

fn confidence_tone(confidence: ConfidenceLevel) -> Tone {
    match confidence {
        ConfidenceLevel::Low => Tone::Warning,
        ConfidenceLevel::Moderate => Tone::Accent,
        ConfidenceLevel::High => Tone::Success,
    }
}

fn evidence_level_label(level: &CauseEvidenceLevel) -> &'static str {
    match level {
        CauseEvidenceLevel::DirectEvidence => "直接证据",
        CauseEvidenceLevel::StrongCorrelation => "强相关",
        CauseEvidenceLevel::TemporalCorrelation => "时间相关",
        CauseEvidenceLevel::Inference => "推断",
        CauseEvidenceLevel::Unknown => "未知",
    }
}

fn evidence_level_tone(level: &CauseEvidenceLevel) -> Tone {
    match level {
        CauseEvidenceLevel::DirectEvidence => Tone::Success,
        CauseEvidenceLevel::StrongCorrelation => Tone::Accent,
        CauseEvidenceLevel::TemporalCorrelation => Tone::Signal,
        CauseEvidenceLevel::Inference => Tone::Warning,
        CauseEvidenceLevel::Unknown => Tone::Neutral,
    }
}

fn case_type_label(case_type: &DiagnosticCaseType) -> &str {
    match case_type {
        DiagnosticCaseType::SystemStall => "系统卡顿",
        DiagnosticCaseType::CpuAnomaly => "CPU 异常",
        DiagnosticCaseType::DiskIoAnomaly => "磁盘 I/O 异常",
        DiagnosticCaseType::MemoryGrowth => "内存增长",
        DiagnosticCaseType::SlowApplicationStart => "启动缓慢",
        DiagnosticCaseType::NetworkAnomaly => "网络异常",
        DiagnosticCaseType::FrequentFileActivity => "频繁文件活动",
        DiagnosticCaseType::Other(value) => value.as_str(),
    }
}

#[allow(clippy::too_many_arguments)]
fn render_coverage_row(
    ui: &mut egui::Ui,
    palette: &Palette,
    source: RuleDataSource,
    state: DiagnosticSourceState,
    observed_records: u64,
    losses_reported: u64,
    query_limit_reached: bool,
    explanation: &str,
) {
    ui.horizontal_wrapped(|ui| {
        ui.add(Label::new(
            body_small(rule_source_label(source)).color(palette.text),
        ));
        let _ = badge(ui, source_state_label(state), source_state_tone(state));
        let _ = badge(
            ui,
            format!("{} 条记录", format_count(observed_records)),
            Tone::Neutral,
        );
        let _ = badge(
            ui,
            format!("丢失 {}", format_count(losses_reported)),
            if losses_reported > 0 {
                Tone::Warning
            } else {
                Tone::Neutral
            },
        );
        let _ = badge(
            ui,
            format!("达到上限 {}", yes_no(query_limit_reached)),
            if query_limit_reached {
                Tone::Warning
            } else {
                Tone::Neutral
            },
        );
    });
    ui.add_space(4.0);
    ui.scope(|ui| {
        ui.set_width(180.0);
        let _ = meter_tone(ui, source_state_meter(state), source_state_tone(state));
    });
    ui.add_space(4.0);
    ui.add(Label::new(muted(explanation).color(palette.text_muted)).wrap());
}

fn render_execution_row(
    ui: &mut egui::Ui,
    palette: &Palette,
    task_id: i64,
    index: usize,
    execution: &RuleExecution,
) {
    ui.horizontal_wrapped(|ui| {
        let _ = badge(
            ui,
            severity_label(execution.severity),
            severity_tone(execution.severity),
        );
        let _ = badge(
            ui,
            execution_state_label(execution.state),
            execution_state_tone(execution.state),
        );
        ui.add(Label::new(
            mono(format!("{} v{}", execution.rule_id, execution.rule_version)).color(palette.text),
        ));
    });
    ui.add_space(4.0);
    ui.add(
        Label::new(body_small(execution.explanation.as_str()).color(palette.text_secondary)).wrap(),
    );
    for (match_index, matched) in execution.matches.iter().enumerate() {
        ui.add_space(6.0);
        ui.add(
            Label::new(body_small(matched.explanation.as_str()).color(palette.text_secondary))
                .wrap(),
        );
        ui.horizontal_wrapped(|ui| {
            let _ = badge(
                ui,
                format!("{} 条证据引用", matched.evidence_count),
                Tone::Neutral,
            );
            ui.add(Label::new(
                mono(format!(
                    "{} 至 {}",
                    format_timestamp(matched.time_range.start),
                    format_timestamp(matched.time_range.end)
                ))
                .color(palette.text_muted),
            ));
        });
        if !matched.evidence_references.is_empty() {
            let _ = collapsible(
                ui,
                ("diagnostics_match_evidence", task_id, index, match_index),
                format!("证据引用（{}）", matched.evidence_references.len()),
                false,
                |ui| {
                    for reference in &matched.evidence_references {
                        ui.add(
                            Label::new(
                                mono(format!("证据 · {reference:?}")).color(palette.text_secondary),
                            )
                            .wrap(),
                        );
                    }
                },
            );
        }
    }
}

fn render_p15_report(
    ui: &mut egui::Ui,
    palette: &Palette,
    task_id: i64,
    report: &RootCauseReport,
    navigation: &mut Option<crate::assistant::AssistantNavigation>,
) {
    let first_case = report.cases.first();
    let finding_count = first_case.map_or(0, |case| case.findings.len());
    let candidate_count = first_case.map_or(0, |case| case.candidate_causes.len());
    let confidence = first_case.map_or(ConfidenceLevel::Low, |case| case.confidence);

    ui.horizontal_wrapped(|ui| {
        let _ = badge(ui, format!("{finding_count} 条发现"), Tone::Neutral);
        let _ = badge(ui, format!("{candidate_count} 个候选原因"), Tone::Neutral);
        let _ = badge(
            ui,
            format!("置信度 {}", confidence_label(confidence)),
            confidence_tone(confidence),
        );
    });
    ui.add_space(8.0);
    if secondary_button_icon(ui, IconKind::KnowledgeBase, "保存到知识库").clicked() {
        *navigation = Some(crate::assistant::AssistantNavigation::SaveDiagnostic {
            task_id,
            report: Box::new(report.clone()),
        });
    }
    ui.add_space(8.0);
    let _ = banner(
        ui,
        Tone::Signal,
        "证据支持度按序数排序。时间重叠属于相关性，并不确立因果关系。",
    );

    let Some(case) = first_case else {
        ui.add_space(12.0);
        let _ = empty_state(
            ui,
            IconKind::Diagnostics,
            "未生成问题案例",
            "规则报告未匹配到足以构建问题案例的证据。",
        );
        return;
    };

    ui.add_space(12.0);
    ui.horizontal_wrapped(|ui| {
        ui.add(Label::new(heading(case_type_label(&case.case_type))));
        let _ = badge(
            ui,
            severity_label(case.severity),
            severity_tone(case.severity),
        );
    });
    ui.add_space(4.0);
    ui.add(Label::new(
        mono(format!(
            "{} 至 {}",
            format_timestamp(case.start_time),
            format_timestamp(case.end_time)
        ))
        .color(palette.text_secondary),
    ));
    ui.add_space(6.0);
    ui.horizontal_wrapped(|ui| {
        let _ = badge(
            ui,
            format!("进程实例 {}", case.affected_processes.len()),
            Tone::Neutral,
        );
        let _ = badge(
            ui,
            format!("相关指标 {}", case.related_metrics.len()),
            Tone::Neutral,
        );
        let _ = badge(
            ui,
            format!("事件 {}", case.related_events.len()),
            Tone::Neutral,
        );
        let _ = badge(
            ui,
            format!("关联关系 {}", case.related_relations.len()),
            Tone::Neutral,
        );
    });

    ui.add_space(12.0);
    let _ = collapsible(
        ui,
        ("p15_timeline", task_id),
        "问题时间线",
        false,
        |ui| {
            if report.timeline.entries.is_empty() {
                ui.add(Label::new(
                    muted("此任务没有可用的规则匹配时间线条目。").color(palette.text_secondary),
                ));
            }
            for entry in report.timeline.entries.iter().take(100) {
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    ui.add(Label::new(
                        mono(format_timestamp(entry.timestamp)).color(palette.text_muted),
                    ));
                    ui.add(Label::new(
                        body_small(entry.title.as_str()).color(palette.text),
                    ));
                    for reference in entry.evidence_references.iter().take(4) {
                        if ghost_button(ui, format!("打开{}", evidence_label(reference))).clicked()
                        {
                            *navigation = root_evidence_navigation(reference);
                        }
                    }
                });
            }
            if report.timeline.entries.len() > 100 {
                ui.add(Label::new(
                    muted(format!(
                        "显示 {} 条时间线条目中的前 100 条。",
                        report.timeline.entries.len()
                    ))
                    .color(palette.text_secondary),
                ));
            }
        },
    );

    ui.add_space(8.0);
    ui.add(Label::new(section_label("候选原因")));
    ui.add_space(6.0);
    if case.candidate_causes.is_empty() {
        let _ = empty_state(
            ui,
            IconKind::Diagnostics,
            "暂无候选原因",
            "当前规则报告未生成候选原因。",
        );
    }
    for candidate in case.candidate_causes.iter().take(20) {
        let _ = Card::new()
            .padding(Margin::symmetric(16, 14))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    ui.add(
                        Label::new(body(candidate.description.clone()).color(palette.text)).wrap(),
                    );
                    let _ = badge(
                        ui,
                        evidence_level_label(&candidate.evidence_level),
                        evidence_level_tone(&candidate.evidence_level),
                    );
                });
                ui.add_space(8.0);
                ui.horizontal_wrapped(|ui| {
                    ui.add(Label::new(
                        section_label("支持度").color(palette.text_secondary),
                    ));
                    ui.add(Label::new(
                        mono(format!("{} / 100", candidate.support_score)).color(palette.text),
                    ));
                });
                ui.add_space(4.0);
                let _ = meter_tone(ui, candidate.support_score as f32 / 100.0, Tone::Accent);
                ui.add_space(8.0);
                ui.add(
                    Label::new(
                        mono(format!(
                            "时间窗口 · {} 至 {}",
                            format_timestamp(candidate.time_range.start),
                            format_timestamp(candidate.time_range.end)
                        ))
                        .color(palette.text_secondary),
                    )
                    .wrap(),
                );
                match &candidate.process {
                    Some(process) => {
                        ui.add(
                            Label::new(
                                mono(format!(
                                    "进程实例 · PID {} · {}",
                                    process.pid, process.process_instance_id
                                ))
                                .color(palette.text_secondary),
                            )
                            .wrap(),
                        );
                    }
                    None => {
                        ui.add(Label::new(
                            muted("此发现未保留进程实例标识。").color(palette.text_muted),
                        ));
                    }
                }
                if !candidate.ranking_reasons.is_empty() {
                    ui.add_space(6.0);
                    ui.add(Label::new(
                        section_label("排序依据").color(palette.text_secondary),
                    ));
                    ui.add_space(2.0);
                    for reason in &candidate.ranking_reasons {
                        ui.add(
                            Label::new(muted(reason.as_str()).color(palette.text_secondary)).wrap(),
                        );
                    }
                }
                for counter in &candidate.counter_evidence {
                    ui.add_space(6.0);
                    let _ = banner(ui, Tone::Warning, format!("反证 · {counter}"));
                }
                if !candidate.evidence_references.is_empty() {
                    ui.add_space(6.0);
                    let _ = collapsible(
                        ui,
                        (
                            "p15_candidate_evidence",
                            task_id,
                            candidate.candidate_id.as_str(),
                        ),
                        format!("证据引用（{}）", candidate.evidence_references.len()),
                        false,
                        |ui| {
                            ui.horizontal_wrapped(|ui| {
                                for reference in candidate.evidence_references.iter().take(12) {
                                    if ghost_button(
                                        ui,
                                        format!("打开{}", evidence_label(reference)),
                                    )
                                    .clicked()
                                    {
                                        *navigation = root_evidence_navigation(reference);
                                    }
                                }
                            });
                            if candidate.evidence_references.len() > 12 {
                                ui.add_space(4.0);
                                ui.add(
                                    Label::new(
                                        muted(format!(
                                            "显示 {} 条证据引用中的前 12 条。",
                                            candidate.evidence_references.len()
                                        ))
                                        .color(palette.text_secondary),
                                    )
                                    .wrap(),
                                );
                            }
                        },
                    );
                }
            });
        ui.add_space(12.0);
    }
    if case.candidate_causes.len() > 20 {
        ui.add(Label::new(
            muted(format!(
                "显示 {} 个排序候选中排名前 20 的候选。",
                case.candidate_causes.len()
            ))
            .color(palette.text_secondary),
        ));
    }

    ui.add_space(4.0);
    let _ = collapsible(
        ui,
        ("p15_limitations", task_id),
        "数据限制与建议",
        false,
        |ui| {
            for coverage in &case.source_coverage {
                render_coverage_row(
                    ui,
                    palette,
                    coverage.source,
                    coverage.state,
                    coverage.observed_records,
                    coverage.losses_reported,
                    coverage.query_limit_reached,
                    &coverage.explanation,
                );
                ui.add_space(6.0);
            }
            for limitation in &case.limitations {
                let _ = warning_banner(ui, format!("限制 · {limitation}"));
                ui.add_space(4.0);
            }
            for recommendation in &case.recommendations {
                ui.horizontal_wrapped(|ui| {
                    let _ = paint_icon(ui, IconKind::ArrowRight, 14.0, palette.accent);
                    ui.add(
                        Label::new(
                            body_small(format!("后续建议 · {recommendation}"))
                                .color(palette.text_secondary),
                        )
                        .wrap(),
                    );
                });
                ui.add_space(2.0);
            }
        },
    );
}

fn scenario_display_name(scenario: &DiagnosticScenarioTemplate) -> &'static str {
    match scenario.scenario_id {
        "system-stall" => "系统卡顿排查",
        "cpu-anomaly" => "CPU 利用率异常",
        "memory-growth" => "进程内存持续增长",
        "disk-io-anomaly" => "磁盘 I/O 异常",
        "slow-application-start" => "应用启动审查",
        "network-anomaly" => "网络连接异常",
        "frequent-file-access" => "频繁文件活动",
        _ => scenario.name,
    }
}

fn scenario_display_description(scenario: &DiagnosticScenarioTemplate) -> &'static str {
    match scenario.scenario_id {
        "system-stall" => {
            "采集一段短时的本地跟踪，涵盖进程、文件、网络与系统资源活动，供用户请求的审查使用。"
        }
        "cpu-anomaly" => "结合进程生命周期证据，审查真实的系统与进程 CPU 样本。",
        "memory-growth" => "在真实指标样本中查找进程专用字节的持续增长。",
        "disk-io-anomaly" => "审查采样的磁盘吞吐量、操作速率与进程 I/O 计数器。",
        "slow-application-start" => "记录所选应用的进程创建与首次观测到的活动。",
        "network-anomaly" => {
            "在不采集数据包负载的情况下，审查提供程序报告的 TCP 连接尝试与接口指标。"
        }
        "frequent-file-access" => "审查真实的内核 FileIo 观测及其受支持的进程归属。",
        _ => scenario.description,
    }
}

fn scenario_limitations(scenario: &DiagnosticScenarioTemplate) -> &'static [&'static str] {
    match scenario.scenario_id {
        "system-stall" => &["同时发生的 CPU 与磁盘活动属于时间证据，并不确立因果关系。"],
        "cpu-anomaly" => &["CPU 观测无法说明进程为何使用 CPU。"],
        "memory-growth" => &["测得的增长并非内存泄漏的证据。"],
        "disk-io-anomaly" => &["进程 I/O 计数器是进程级总量，无法识别具体的物理磁盘请求。"],
        "slow-application-start" => {
            &["TraceLens 不观测应用内部就绪状态，因此无法获得端到端启动时长。"]
        }
        "network-anomaly" => &["接口级吞吐量不会归属到进程。TCP 证据并不确立应用层行为。"],
        "frequent-file-access" => {
            &["内核 FileIo 观测无法确立文件内容变更，且当采集报告丢失时可能不完整。"]
        }
        _ => scenario.measurement_limitations,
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
    let scenario = scenario(scenario_id).ok_or_else(|| format!("未知场景 {scenario_id}"))?;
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
        return Err(
            "已启用规则目录达到了 512 行的重放上限。请在重放前禁用未使用的规则。".to_owned(),
        );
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
        .map(|rule_id| format!("场景规则 {rule_id} 已禁用或不可用。"))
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
        rule_notes.push(format!(
            "基于当前所选规则版本对任务 {source_task_id} 进行历史重放。未启动任何采集。"
        ));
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
    let metric_name = format!("P11 {} {}", scenario_display_name(scenario), task_id);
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
                Ok(Err(error)) => startup_errors.push(format!("指标监控启动失败：{error}")),
                Err(error) => startup_errors.push(format!("指标监控响应失败：{error}")),
            },
            Ok(Err(error)) => startup_errors.push(error.to_string()),
            Err(error) => startup_errors.push(error),
        }
    }
    match call_storage(&shared, |service| {
        service.start_live_session(format!(
            "P11 {} {}",
            scenario_display_name(scenario),
            task_id
        ))
    }) {
        Ok(Ok(reply)) => match reply.recv() {
            Ok(Ok(session)) => session_id = Some(session.session_id),
            Ok(Err(error)) => startup_errors.push(format!("ETW 会话启动失败：{error}")),
            Err(error) => startup_errors.push(format!("ETW 会话响应失败：{error}")),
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
            cleanup_errors.push(format!("ETW 清理失败：{cleanup}"));
        }
        if let Some(id) = monitor_run_id
            && let Err(cleanup) = stop_metrics(&shared, id)
        {
            cleanup_errors.push(format!("指标清理失败：{cleanup}"));
        }
        let cleanup = if cleanup_errors.is_empty() {
            String::new()
        } else {
            format!("; {}", cleanup_errors.join("; "))
        };
        return Err(format!("持久化采集中状态失败：{error}{cleanup}"));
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
        stop_errors.push(format!("停止 ETW 会话 {id} 失败：{error}"));
    }
    if let Some(id) = monitor_run_id
        && let Err(error) = stop_metrics(&shared, id)
    {
        stop_errors.push(format!("停止指标运行 {id} 失败：{error}"));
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
            Some("用户已停止".to_owned()),
        )?;
        return Err("诊断任务已被用户取消".to_owned());
    }
    if timed_out {
        update_task(
            &shared,
            task_id,
            DiagnosticTaskState::TimedOut,
            session_id,
            monitor_run_id,
            Some("诊断任务超过了持久化超时时间".to_owned()),
        )?;
        return Err("诊断任务已超时".to_owned());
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
        (DiagnosticTaskState::Cancelled, "诊断任务已被用户取消")
    } else if SystemTime::now() >= task.timeout_at {
        (
            DiagnosticTaskState::TimedOut,
            "诊断任务超过了持久化超时时间",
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
    cancellation: &Arc<AtomicBool>,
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
        Some(cancellation),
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
    cancellation: Option<&Arc<AtomicBool>>,
) -> (
    Vec<RuleObservation>,
    Vec<DiagnosticSourceCoverage>,
    Vec<String>,
) {
    let mut observations = Vec::new();
    let mut coverage = Vec::new();
    let mut notes = Vec::new();
    if cancellation_requested(cancellation) {
        notes.push("在开始数据源查询前，观测加载已被取消。".to_owned());
        return (observations, coverage, notes);
    }
    if requested_sources.contains(&RuleDataSource::ProcessEvents) {
        let Some(id) = session_id else {
            coverage.push(unavailable_coverage(RuleDataSource::ProcessEvents));
            notes.push("此任务未启动进程事件采集。".to_owned());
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
                cancellation,
                observations,
                coverage,
                notes,
            );
        };
        match query_cancellable(shared, cancellation, |service| {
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
                let loss =
                    query_cancellable(shared, cancellation, |service| service.get_session(id))
                        .ok()
                        .map_or(0, |session| session_loss_total(&session));
                if cancellation_requested(cancellation) {
                    notes.push("在加载进程事件期间，观测加载已被取消。".to_owned());
                    return (observations, coverage, notes);
                }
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
                if cancellation_requested(cancellation) {
                    notes.push("在加载进程事件期间，观测加载已被取消。".to_owned());
                    return (observations, coverage, notes);
                }
                notes.push(format!("进程事件查询失败：{error}"));
                coverage.push(unavailable_coverage(RuleDataSource::ProcessEvents));
            }
        }
        if cancellation_requested(cancellation) {
            notes.push("在加载进程事件之后，观测加载已被取消。".to_owned());
            return (observations, coverage, notes);
        }
        if requested_sources.contains(&RuleDataSource::FileEvents) {
            match query_cancellable(shared, cancellation, |service| {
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
                    if cancellation_requested(cancellation) {
                        notes.push("在加载文件事件期间，观测加载已被取消。".to_owned());
                        return (observations, coverage, notes);
                    }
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
                    let session_loss =
                        query_cancellable(shared, cancellation, |service| service.get_session(id));
                    if cancellation_requested(cancellation) {
                        notes.push("在加载文件事件期间，观测加载已被取消。".to_owned());
                        return (observations, coverage, notes);
                    }
                    coverage.push(source_coverage(
                        RuleDataSource::FileEvents,
                        rows.len(),
                        limit_reached,
                        session_loss.as_ref().map_or(0, session_loss_total),
                    ));
                    if let Some(status) = coverage.last_mut() {
                        if session_loss.is_err() {
                            status
                                .explanation
                                .push_str(" 无法为 FileIo 查询加载会话级丢失计数器。");
                        } else {
                            status.explanation.push_str(
                                " 丢失计数器为 Process/FileIo 会话级合并值；FileIo 专属计数器未单独保留。",
                            );
                        }
                    }
                }
                Err(error) => {
                    if cancellation_requested(cancellation) {
                        notes.push("在加载文件事件期间，观测加载已被取消。".to_owned());
                        return (observations, coverage, notes);
                    }
                    notes.push(format!("文件事件查询失败：{error}"));
                    coverage.push(unavailable_coverage(RuleDataSource::FileEvents));
                }
            }
        }
        if cancellation_requested(cancellation) {
            notes.push("在加载文件事件之后，观测加载已被取消。".to_owned());
            return (observations, coverage, notes);
        }
        if requested_sources.contains(&RuleDataSource::NetworkEvents) {
            // Historical rows remain queryable after the live collector has
            // stopped. Do not use the current in-memory collector status as a
            // gate for persisted session data.
            let network_statistics = query_cancellable(shared, cancellation, |service| {
                service.network_collection_statistics(id)
            });
            let session_loss =
                query_cancellable(shared, cancellation, |service| service.get_session(id));
            if cancellation_requested(cancellation) {
                notes.push("在加载网络事件期间，观测加载已被取消。".to_owned());
                return (observations, coverage, notes);
            }
            match query_cancellable(shared, cancellation, |service| {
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
                    if cancellation_requested(cancellation) {
                        notes.push("在加载网络事件期间，观测加载已被取消。".to_owned());
                        return (observations, coverage, notes);
                    }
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
                    let mut network_error = false;
                    let (loss, explanation) = match &network_statistics {
                        Ok(Some(statistics)) => {
                            let loss = network_statistics_loss(statistics);
                            let mut explanation = format!(
                                " 网络丢失计数器来自持久化的按会话网络统计（总计 {loss}）。"
                            );
                            if let Some(error) = statistics.last_decode_error.as_deref() {
                                network_error = true;
                                explanation.push_str(&format!(
                                    " 网络采集器报告错误：{error}。"
                                ));
                            }
                            if let Some(error) = statistics.last_storage_error.as_deref() {
                                network_error = true;
                                explanation.push_str(&format!(
                                    " 网络存储报告错误：{error}。"
                                ));
                            }
                            (loss, explanation)
                        }
                        Ok(None) => match &session_loss {
                            Ok(session) => (
                                session_loss_total(session),
                                " 此会话未持久化网络专属丢失计数器；作为回退，报告会话级 Process/FileIo 丢失总数。".to_owned(),
                            ),
                            Err(error) => {
                                network_error = true;
                                (
                                    0,
                                    format!(
                                        " 无法加载网络专属和会话级丢失计数器：{error}。"
                                    ),
                                )
                            }
                        },
                        Err(error) => {
                            network_error = true;
                            (
                                session_loss.as_ref().map_or(0, session_loss_total),
                                format!(
                                    " 无法加载持久化的网络丢失计数器（{error}）；作为回退，报告会话级丢失计数器。"
                                ),
                            )
                        }
                    };
                    coverage.push(source_coverage(
                        RuleDataSource::NetworkEvents,
                        rows.len(),
                        limit_reached,
                        loss,
                    ));
                    if let Some(status) = coverage.last_mut() {
                        status.explanation.push_str(&explanation);
                        if network_error && status.state == DiagnosticSourceState::Available {
                            status.state = DiagnosticSourceState::Partial;
                        }
                    }
                }
                Err(error) => {
                    if cancellation_requested(cancellation) {
                        notes.push("在加载网络事件期间，观测加载已被取消。".to_owned());
                        return (observations, coverage, notes);
                    }
                    notes.push(format!("网络事件查询失败：{error}"));
                    coverage.push(unavailable_coverage(RuleDataSource::NetworkEvents));
                }
            }
        }
        if cancellation_requested(cancellation) {
            notes.push("在加载网络事件之后，观测加载已被取消。".to_owned());
            return (observations, coverage, notes);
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
        cancellation,
        observations,
        coverage,
        notes,
    );
    if cancellation_requested(cancellation) {
        if notes.last().is_none_or(|note| !note.contains("取消")) {
            notes.push("在进程实例关联之前，观测加载已被取消。".to_owned());
        }
        return (observations, coverage, notes);
    }
    if let Some(id) = session_id {
        if ensure_process_analysis(shared, id, &mut coverage, &mut notes, cancellation) {
            return (observations, coverage, notes);
        }
        if cancellation_requested(cancellation) {
            notes.push("在解析进程实例之前，观测加载已被取消。".to_owned());
            return (observations, coverage, notes);
        }
        resolve_process_instances(
            shared,
            id,
            interval,
            cancellation,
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

/// Mark process-owning sources as partial whenever P7 attribution is not
/// available. Never upgrades an unavailable source into a more confident state.
fn downgrade_process_attribution_coverage(
    coverage: &mut [DiagnosticSourceCoverage],
    explanation: &str,
) {
    for item in coverage.iter_mut().filter(|item| {
        matches!(
            item.source,
            RuleDataSource::ProcessEvents
                | RuleDataSource::FileEvents
                | RuleDataSource::NetworkEvents
                | RuleDataSource::SystemMetrics
        )
    }) {
        match item.state {
            DiagnosticSourceState::Available => {
                item.state = DiagnosticSourceState::Partial;
                item.explanation.push_str(explanation);
            }
            DiagnosticSourceState::Partial => item.explanation.push_str(explanation),
            DiagnosticSourceState::Unavailable | DiagnosticSourceState::NotRequested => {}
        }
    }
}

/// Host-supplied metric identities are not P7 lifecycle identifiers; clear them
/// so unresolved observations stay unknown instead of leaking collector debug IDs.
fn clear_host_process_instance_ids(observations: &mut [RuleObservation]) {
    for observation in observations {
        match &mut observation.kind {
            ObservationKind::Event {
                process_instance_id: resolved,
                ..
            }
            | ObservationKind::Metric {
                process_instance_id: resolved,
                ..
            } => {
                *resolved = None;
            }
        }
    }
}

/// Derive P7 process-instance lifecycle rows when none have been persisted for
/// this session. Live diagnostic tasks stop their collectors and go straight to
/// P15 analysis; without this step the lifecycle query returns an empty table
/// and every attribution/startup-delay signal stays inert.
///
/// Returns `true` when the task's cancellation token stopped the derivation.
/// The token is shared with the storage analysis worker so cancel/close does
/// not wait for a full uncancellable scan.
fn ensure_process_analysis(
    shared: &SharedStorage,
    session_id: i64,
    coverage: &mut [DiagnosticSourceCoverage],
    notes: &mut Vec<String>,
    cancellation: Option<&Arc<AtomicBool>>,
) -> bool {
    if cancellation_requested(cancellation) {
        note_process_analysis_cancelled(coverage, notes, "开始前");
        return true;
    }
    let probe = query_cancellable(shared, cancellation, |service| {
        service.query_process_instances(ProcessInstanceQuery {
            session_id,
            after: None,
            from: None,
            through: None,
            process_id: None,
            algorithm_version: None,
            limit: 1,
        })
    });
    if cancellation_requested(cancellation) {
        note_process_analysis_cancelled(coverage, notes, "探测已有生命周期行时");
        return true;
    }
    let probe_error = match probe {
        Ok(rows) if !rows.is_empty() => return false,
        Ok(_) => None,
        Err(error) => Some(error),
    };
    let analysis_cancellation = match cancellation {
        Some(token) => Arc::clone(token),
        None => Arc::new(AtomicBool::new(false)),
    };
    let receiver = match call_storage(shared, |service| {
        service.analyze_process_session(session_id, analysis_cancellation)
    }) {
        Ok(Ok(receiver)) => receiver,
        Ok(Err(error)) => {
            let message = error.to_string();
            note_process_analysis_failure(coverage, notes, probe_error, &message);
            return false;
        }
        Err(error) => {
            note_process_analysis_failure(coverage, notes, probe_error, &error);
            return false;
        }
    };
    let analysis_result = await_storage_cancellable(receiver, cancellation);
    if cancellation_requested(cancellation) {
        note_process_analysis_cancelled(coverage, notes, "完成前");
        return true;
    }
    match analysis_result {
        Ok(summary) => {
            if summary.process_instance_count == 0 {
                notes.push(
                    "此会话的进程实例关联未产生任何生命周期行；进程归属仍未解析。".to_owned(),
                );
            } else if let Some(error) = probe_error {
                notes.push(format!(
                    "进程实例生命周期探测失败，但关联仍生成了 {} 行：{error}",
                    summary.process_instance_count
                ));
            }
            false
        }
        Err(error) => {
            note_process_analysis_failure(coverage, notes, probe_error, &error);
            false
        }
    }
}

fn note_process_analysis_cancelled(
    coverage: &mut [DiagnosticSourceCoverage],
    notes: &mut Vec<String>,
    stage: &str,
) {
    notes.push(format!("进程实例关联在{stage}被取消；进程归属仍未解析。"));
    downgrade_process_attribution_coverage(coverage, " 进程实例关联已取消，因此进程归属不完整。");
}

fn note_process_analysis_failure(
    coverage: &mut [DiagnosticSourceCoverage],
    notes: &mut Vec<String>,
    probe_error: Option<String>,
    error: &str,
) {
    let detail = match probe_error {
        Some(probe) => format!("{error}（生命周期探测也失败：{probe}）"),
        None => error.to_owned(),
    };
    notes.push(format!(
        "无法为此会话推导进程实例关联；PID 仍保持未关联：{detail}"
    ));
    downgrade_process_attribution_coverage(coverage, " 无法推导进程实例关联，因此进程归属不完整。");
}

fn resolve_process_instances(
    shared: &SharedStorage,
    session_id: i64,
    interval: &tracelens_analysis::TimeRange,
    cancellation: Option<&Arc<AtomicBool>>,
    observations: &mut [RuleObservation],
    coverage: &mut [DiagnosticSourceCoverage],
    notes: &mut Vec<String>,
) {
    resolve_process_instances_bounded(
        shared,
        session_id,
        interval,
        REPLAY_ROW_LIMIT,
        cancellation,
        observations,
        coverage,
        notes,
    );
}

#[allow(clippy::too_many_arguments)]
fn resolve_process_instances_bounded(
    shared: &SharedStorage,
    session_id: i64,
    interval: &tracelens_analysis::TimeRange,
    row_limit: usize,
    cancellation: Option<&Arc<AtomicBool>>,
    observations: &mut [RuleObservation],
    coverage: &mut [DiagnosticSourceCoverage],
    notes: &mut Vec<String>,
) {
    if cancellation_requested(cancellation) {
        notes.push("在生命周期查询开始前，进程实例解析已被取消。".to_owned());
        downgrade_process_attribution_coverage(
            coverage,
            " 进程实例关联已取消，因此进程归属不完整。",
        );
        clear_host_process_instance_ids(observations);
        return;
    }
    let instances = query_cancellable(shared, cancellation, |service| {
        service.query_process_instances(ProcessInstanceQuery {
            session_id,
            after: None,
            from: Some(interval.start),
            through: Some(interval.end),
            process_id: None,
            algorithm_version: None,
            limit: row_limit,
        })
    });
    if cancellation_requested(cancellation) {
        notes.push("在查询生命周期行期间，进程实例解析已被取消。".to_owned());
        downgrade_process_attribution_coverage(
            coverage,
            " 进程实例关联已取消，因此进程归属不完整。",
        );
        clear_host_process_instance_ids(observations);
        return;
    }
    let instances = match instances {
        Ok(instances) => instances,
        Err(error) => {
            notes.push(format!("进程实例关联查询失败；PID 仍保持未关联：{error}"));
            downgrade_process_attribution_coverage(
                coverage,
                " 无法查询进程实例关联，因此进程归属不完整。",
            );
            clear_host_process_instance_ids(observations);
            return;
        }
    };
    if instances.is_empty() {
        let has_process_observations = observations.iter().any(|observation| {
            matches!(
                &observation.kind,
                ObservationKind::Event {
                    process_id: Some(_),
                    ..
                } | ObservationKind::Metric {
                    process_id: Some(_),
                    ..
                }
            )
        });
        if has_process_observations {
            notes.push("此会话没有可用的进程实例生命周期行；进程归属仍未解析。".to_owned());
            downgrade_process_attribution_coverage(
                coverage,
                " 没有可用的进程实例生命周期行，因此进程归属未解析。",
            );
        }
        clear_host_process_instance_ids(observations);
        return;
    }
    let process_query_limited = instances.len() == row_limit;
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
        if matches.len() > 1 {
            ambiguous = ambiguous.saturating_add(1);
        }
        // When the lifecycle page was truncated we cannot know whether an
        // omitted instance also covers this PID/time, so even a single visible
        // match stays unknown.
        let process_instance_id = if process_query_limited {
            None
        } else if let [instance] = matches.as_slice() {
            Some(instance.id.to_string())
        } else {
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
                // Only a unique P7 lifecycle match may populate this field;
                // ambiguous or unresolved observations stay unknown.
                *resolved = process_instance_id;
            }
        }
    }
    if process_query_limited || ambiguous > 0 {
        if process_query_limited {
            notes.push(format!(
                "进程实例关联达到 {row_limit} 行上限；PID/时间匹配已保持未关联。"
            ));
        }
        if ambiguous > 0 {
            notes.push(format!(
                "{ambiguous} 个观测匹配了多个进程实例，已保持未关联。"
            ));
        }
        if let Some(process_coverage) = coverage
            .iter_mut()
            .find(|item| item.source == RuleDataSource::ProcessEvents)
            && matches!(
                process_coverage.state,
                DiagnosticSourceState::Available | DiagnosticSourceState::Partial
            )
        {
            process_coverage.query_limit_reached |= process_query_limited;
        }
        downgrade_process_attribution_coverage(
            coverage,
            &format!(
                " 进程实例关联检查了 {} 条生命周期行，并将 {ambiguous} 个 PID/时间匹配保持为不明确{}。",
                instances.len(),
                if process_query_limited {
                    "（生命周期查询被截断）"
                } else {
                    ""
                }
            ),
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn load_remaining_sources(
    shared: &SharedStorage,
    monitor_run_id: Option<i64>,
    requested_sources: &[RuleDataSource],
    interval: &tracelens_analysis::TimeRange,
    cancellation: Option<&Arc<AtomicBool>>,
    mut observations: Vec<RuleObservation>,
    mut coverage: Vec<DiagnosticSourceCoverage>,
    mut notes: Vec<String>,
) -> (
    Vec<RuleObservation>,
    Vec<DiagnosticSourceCoverage>,
    Vec<String>,
) {
    if cancellation_requested(cancellation) {
        notes.push("在加载指标之前，观测加载已被取消。".to_owned());
        return (observations, coverage, notes);
    }
    if requested_sources.contains(&RuleDataSource::SystemMetrics) {
        if let Some(run_id) = monitor_run_id {
            match query_cancellable(shared, cancellation, |service| {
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
                    if cancellation_requested(cancellation) {
                        notes.push("在加载指标期间，观测加载已被取消。".to_owned());
                        return (observations, coverage, notes);
                    }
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
                                    // The metric collector identity is not a P7
                                    // lifecycle id. Resolution attaches one only
                                    // for a unique lifecycle match.
                                    process_instance_id: None,
                                },
                            });
                        }
                    }
                    let dropped_samples = query_cancellable(shared, cancellation, |service| {
                        service.get_monitor_run(run_id)
                    })
                    .ok()
                    .map_or(0, |run| run.dropped_samples);
                    if cancellation_requested(cancellation) {
                        notes.push("在加载指标期间，观测加载已被取消。".to_owned());
                        return (observations, coverage, notes);
                    }
                    coverage.push(metric_source_coverage(
                        rows.len(),
                        unavailable,
                        limit_reached,
                        dropped_samples,
                    ));
                }
                Err(error) => {
                    if cancellation_requested(cancellation) {
                        notes.push("在加载指标期间，观测加载已被取消。".to_owned());
                        return (observations, coverage, notes);
                    }
                    notes.push(format!("指标查询失败：{error}"));
                    coverage.push(unavailable_coverage(RuleDataSource::SystemMetrics));
                }
            }
        } else {
            coverage.push(unavailable_coverage(RuleDataSource::SystemMetrics));
            notes.push("此任务未启动指标采集。".to_owned());
        }
    }
    (observations, coverage, notes)
}

fn session_loss_total(session: &tracelens_storage::StoredSession) -> u64 {
    session.etw_events_lost
        + session.etw_log_buffers_lost
        + session.etw_realtime_buffers_lost
        + session.collector_queue_drops
        + session.storage_queue_drops
        + session.decode_errors
        + session.callback_panics
}

fn network_statistics_loss(statistics: &tracelens_storage::NetworkCollectionStatistics) -> u64 {
    statistics.etw_events_lost
        + statistics.etw_log_buffers_lost
        + statistics.etw_realtime_buffers_lost
        + statistics.queue_dropped_events
        + statistics.consumer_disconnected_drops
        + statistics.decode_errors
        + statistics.callback_panics
        + statistics.storage_queue_drops
        + statistics.storage_write_failed_events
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
        RootEvidenceReference::StoredEvent { .. } => "进程事件",
        RootEvidenceReference::StoredMetric { .. } => "指标",
        RootEvidenceReference::StoredFileActivity { .. } => "文件活动",
        RootEvidenceReference::StoredNetworkEvent { .. } => "网络事件",
        RootEvidenceReference::ProcessInstance { .. } => "进程实例",
        RootEvidenceReference::Relation { .. } => "关联关系",
        RootEvidenceReference::RuleExecution { .. } => "规则",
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

fn yes_no(value: bool) -> &'static str {
    if value { "是" } else { "否" }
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
            "已加载 {rows} 条存储记录。报告丢失：{loss}。是否达到查询上限：{}。",
            yes_no(limited)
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
            "已加载 {rows} 条真实 SQLite 指标样本。其中 {unavailable} 行的采集状态为非可用。摄入过程丢弃了 {dropped_samples} 个样本。查询上限为 {REPLAY_ROW_LIMIT}。"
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
        explanation: "此任务无法加载该数据源。".to_owned(),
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
        .ok_or_else(|| "本地存储不可用".to_owned())
}

fn await_storage<T>(receiver: Receiver<Result<T, StorageError>>) -> Result<T, String> {
    receiver
        .recv()
        .map_err(|error| format!("存储工作线程已停止：{error}"))
        .and_then(|result| result.map_err(|error| error.to_string()))
}

fn cancellation_requested(cancellation: Option<&Arc<AtomicBool>>) -> bool {
    cancellation.is_some_and(|token| token.load(Ordering::Acquire))
}

/// Await a storage reply while observing cooperative cancellation. Without a
/// token this behaves exactly like [`await_storage`].
fn await_storage_cancellable<T>(
    receiver: Receiver<Result<T, StorageError>>,
    cancellation: Option<&Arc<AtomicBool>>,
) -> Result<T, String> {
    let Some(token) = cancellation else {
        return await_storage(receiver);
    };
    loop {
        if token.load(Ordering::Acquire) {
            return Err("已取消等待存储".to_owned());
        }
        match receiver.recv_timeout(OBSERVATION_WAIT_SLICE) {
            Ok(result) => return result.map_err(|error| error.to_string()),
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Err("存储工作线程在回复前已停止".to_owned());
            }
        }
    }
}

fn query_cancellable<T>(
    shared: &SharedStorage,
    cancellation: Option<&Arc<AtomicBool>>,
    operation: impl FnOnce(&StorageService) -> Result<Receiver<Result<T, StorageError>>, StorageError>,
) -> Result<T, String> {
    if cancellation_requested(cancellation) {
        return Err("已取消等待存储".to_owned());
    }
    let receiver = call_storage(shared, operation)?.map_err(|error| error.to_string())?;
    await_storage_cancellable(receiver, cancellation)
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
        Err("真实 Windows 系统指标仅在 Windows 上可用".to_owned())
    }
}

fn collection_preflight() -> Result<String, String> {
    #[cfg(windows)]
    {
        let elevated = tracelens_platform_windows::current_process_token_is_elevated()
            .map_err(|error| format!("查询当前 Windows 令牌权限失败：{error}"))?;
        Ok(format!(
            "此版本已安装 Windows 指标与 ETW 适配器。当前令牌提升状态：{}。此令牌检查仅供参考。个别提供程序仍可能不可用或拒绝启动。部分采集会在数据源覆盖中报告。",
            yes_no(elevated)
        ))
    }
    #[cfg(not(windows))]
    {
        Err("实时诊断需要 Windows。历史规则重放仍然可用。".to_owned())
    }
}

#[cfg(test)]
#[allow(clippy::field_reassign_with_default)]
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

    fn start_test_service(directory: &DiagnosticTestDirectory, name: &str) -> SharedStorage {
        let service = StorageService::start(StorageServiceOptions::new(
            directory.0.join(format!("{name}.sqlite3")),
            directory.0.join("etl"),
        ))
        .expect("start diagnostic test storage");
        Arc::new(std::sync::Mutex::new(Some(service)))
    }

    fn stop_test_service(shared: &SharedStorage) {
        if let Some(service) = shared
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            service
                .shutdown()
                .expect("shutdown diagnostic test storage");
        }
    }

    fn create_process_fixture_session(
        shared: &SharedStorage,
        start: SystemTime,
        events: &[(u64, ProcessAction, u32)],
    ) -> i64 {
        let session = call_storage(shared, |service| {
            service.create_session("P15 lifecycle fixture session")
        })
        .unwrap()
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();
        for (offset_seconds, action, process_id) in events {
            call_storage(shared, |service| {
                service.try_submit(
                    session.session_id,
                    TraceEvent {
                        timestamp: start + Duration::from_secs(*offset_seconds),
                        kind: TraceEventKind::Process(ProcessEvent {
                            action: *action,
                            process_id: *process_id,
                            parent_process_id: None,
                            image_name: Some("P15_FIXTURE.exe".to_owned()),
                            command_line: None,
                        }),
                    },
                )
            })
            .unwrap()
            .unwrap();
        }
        call_storage(shared, |service| {
            service.finish_session(
                session.session_id,
                SessionState::Completed,
                SessionStatistics::default(),
            )
        })
        .unwrap()
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();
        session.session_id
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
            assert!(
                coverage
                    .explanation
                    .contains(&format!("{unavailable} 行的采集状态为非可用"))
            );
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
                .any(|note| note.contains("未启动任何采集"))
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
            None,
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
    fn p15_analysis_derives_p7_lifecycle_rows_before_resolving_process_instances() {
        let directory = DiagnosticTestDirectory::new();
        let shared = start_test_service(&directory, "P15_AUTO_LIFECYCLE");
        let window_start = SystemTime::now();
        let session_id = create_process_fixture_session(
            &shared,
            window_start,
            &[
                (1, ProcessAction::Started, 31415),
                (5, ProcessAction::Exited, 31415),
            ],
        );
        let interval = tracelens_analysis::TimeRange {
            start: window_start,
            end: window_start + Duration::from_secs(10),
        };
        // Deliberately do not call analyze_process_session: the P15 load path
        // must derive and persist P7 lifecycle rows for the live session.
        let (observations, coverage, notes) = load_observations(
            &shared,
            Some(session_id),
            None,
            &[RuleDataSource::ProcessEvents],
            &interval,
            None,
        );
        let lifecycle_rows = query(&shared, |service| {
            service.query_process_instances(ProcessInstanceQuery {
                session_id,
                after: None,
                from: None,
                through: None,
                process_id: None,
                algorithm_version: None,
                limit: 10,
            })
        })
        .unwrap();
        assert_eq!(
            lifecycle_rows.len(),
            1,
            "P15 analysis must persist P7 lifecycle rows for the session"
        );
        let resolved = observations
            .iter()
            .filter_map(|observation| match &observation.kind {
                ObservationKind::Event {
                    process_id: Some(31415),
                    process_instance_id,
                    ..
                } => Some(process_instance_id.clone()),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert!(!resolved.is_empty());
        let expected_instance_id = lifecycle_rows[0].id.to_string();
        assert!(
            resolved
                .iter()
                .all(|instance_id| instance_id.as_deref() == Some(expected_instance_id.as_str())),
            "unique PID/time matches must resolve to the persisted lifecycle id: {notes:?}"
        );
        let process_coverage = coverage
            .iter()
            .find(|item| item.source == RuleDataSource::ProcessEvents)
            .unwrap();
        assert_eq!(process_coverage.state, DiagnosticSourceState::Available);
        stop_test_service(&shared);
    }

    #[test]
    fn ambiguous_pid_lifecycle_and_host_metric_identity_stay_unknown() {
        let directory = DiagnosticTestDirectory::new();
        let shared = start_test_service(&directory, "P15_AMBIGUOUS_LIFECYCLE");
        let window_start = SystemTime::now();
        // Two starts for the same PID without an observed exit produce two open
        // overlapping lifecycle intervals.
        let session_id = create_process_fixture_session(
            &shared,
            window_start,
            &[
                (1, ProcessAction::Started, 5150),
                (2, ProcessAction::Started, 5150),
            ],
        );
        let monitor = call_storage(&shared, |service| {
            service.create_monitor_run("P15 ambiguous metric fixture")
        })
        .unwrap()
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();
        call_storage(&shared, |service| {
            service.try_submit_metrics(
                monitor.run_id,
                vec![tracelens_metrics::MetricSample::available(
                    window_start + Duration::from_secs(3),
                    MetricType::ProcessCpuUtilizationPercent,
                    50.0,
                    "P15 ambiguous fixture",
                    Some("fixture-process".to_owned()),
                    Some(tracelens_metrics::ProcessInstanceId {
                        process_id: 5150,
                        creation_time_100ns: 1,
                    }),
                )],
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
        let interval = tracelens_analysis::TimeRange {
            start: window_start,
            end: window_start + Duration::from_secs(10),
        };
        let (observations, coverage, notes) = load_observations(
            &shared,
            Some(session_id),
            Some(monitor.run_id),
            &[RuleDataSource::ProcessEvents, RuleDataSource::SystemMetrics],
            &interval,
            None,
        );
        let second_start = observations
            .iter()
            .find(|observation| {
                observation.timestamp == window_start + Duration::from_secs(2)
                    && matches!(
                        &observation.kind,
                        ObservationKind::Event {
                            process_id: Some(5150),
                            ..
                        }
                    )
            })
            .unwrap();
        assert!(
            matches!(
                &second_start.kind,
                ObservationKind::Event {
                    process_instance_id: None,
                    ..
                }
            ),
            "an ambiguous PID/time observation must remain unknown"
        );
        let metric = observations
            .iter()
            .find(|observation| {
                matches!(
                    &observation.kind,
                    ObservationKind::Metric {
                        metric_type,
                        process_id: Some(5150),
                        ..
                    } if metric_type == "process_cpu_utilization_percent"
                )
            })
            .unwrap();
        assert!(
            matches!(
                &metric.kind,
                ObservationKind::Metric {
                    process_instance_id: None,
                    ..
                }
            ),
            "the metric collector debug identity must not survive no/ambiguous lifecycle resolution"
        );
        assert!(notes.iter().any(|note| note.contains("匹配了多个进程实例")));
        let process_coverage = coverage
            .iter()
            .find(|item| item.source == RuleDataSource::ProcessEvents)
            .unwrap();
        assert_eq!(process_coverage.state, DiagnosticSourceState::Partial);
        stop_test_service(&shared);
    }

    #[test]
    fn truncated_lifecycle_query_leaves_even_unique_matches_unknown() {
        let directory = DiagnosticTestDirectory::new();
        let shared = start_test_service(&directory, "P15_TRUNCATED_LIFECYCLE");
        let window_start = SystemTime::now();
        // Three distinct PID instances with non-overlapping start times.
        let session_id = create_process_fixture_session(
            &shared,
            window_start,
            &[
                (1, ProcessAction::Started, 1001),
                (2, ProcessAction::Started, 1002),
                (3, ProcessAction::Started, 1003),
                (11, ProcessAction::Exited, 1001),
                (12, ProcessAction::Exited, 1002),
                (13, ProcessAction::Exited, 1003),
            ],
        );
        let interval = tracelens_analysis::TimeRange {
            start: window_start,
            end: window_start + Duration::from_secs(20),
        };
        query(&shared, |service| {
            service.analyze_process_session(session_id, Arc::new(AtomicBool::new(false)))
        })
        .unwrap();
        let observations_for = |instance: Option<String>| {
            vec![RuleObservation {
                timestamp: window_start + Duration::from_secs(1),
                source: RuleDataSource::ProcessEvents,
                evidence: EvidenceReference::StoredEvent {
                    session_id,
                    event_id: 1,
                },
                kind: ObservationKind::Event {
                    event_type: "process.start".to_owned(),
                    provider: Some("NT Kernel Process".to_owned()),
                    process_id: Some(1001),
                    process_instance_id: instance,
                },
            }]
        };

        // Without truncation the unique PID/time match resolves.
        let mut complete = observations_for(None);
        let mut coverage = vec![source_coverage(RuleDataSource::ProcessEvents, 1, false, 0)];
        let mut notes = Vec::new();
        resolve_process_instances_bounded(
            &shared,
            session_id,
            &interval,
            4,
            None,
            &mut complete,
            &mut coverage,
            &mut notes,
        );
        assert!(matches!(
            &complete[0].kind,
            ObservationKind::Event {
                process_instance_id: Some(_),
                ..
            }
        ));
        assert!(notes.is_empty());

        // With a two-row lifecycle page the same match must stay unknown.
        let mut truncated = observations_for(None);
        let mut coverage = vec![source_coverage(RuleDataSource::ProcessEvents, 1, false, 0)];
        let mut notes = Vec::new();
        resolve_process_instances_bounded(
            &shared,
            session_id,
            &interval,
            2,
            None,
            &mut truncated,
            &mut coverage,
            &mut notes,
        );
        assert!(
            matches!(
                &truncated[0].kind,
                ObservationKind::Event {
                    process_instance_id: None,
                    ..
                }
            ),
            "a truncated lifecycle page cannot prove a unique process instance"
        );
        assert_eq!(coverage[0].state, DiagnosticSourceState::Partial);
        assert!(coverage[0].query_limit_reached);
        assert!(notes.iter().any(|note| note.contains("达到 2 行上限")));
        stop_test_service(&shared);
    }

    #[test]
    fn network_coverage_reports_persisted_network_losses_and_startup_errors() {
        let directory = DiagnosticTestDirectory::new();
        let shared = start_test_service(&directory, "P15_NETWORK_LOSS");
        let window_start = SystemTime::now();
        let session = call_storage(&shared, |service| {
            service.create_session("P15 network loss fixture")
        })
        .unwrap()
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();
        let mut statistics = tracelens_storage::NetworkCollectionStatistics::default();
        statistics.etw_events_lost = 2;
        statistics.queue_dropped_events = 3;
        statistics.storage_write_failed_events = 5;
        statistics.last_decode_error = Some("network ETW provider failed to start".to_owned());
        query(&shared, |service| {
            service.record_network_collection_statistics(session.session_id, statistics)
        })
        .unwrap();
        call_storage(&shared, |service| {
            service.finish_session(
                session.session_id,
                SessionState::Completed,
                SessionStatistics::default(),
            )
        })
        .unwrap()
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();
        let interval = tracelens_analysis::TimeRange {
            start: window_start,
            end: window_start + Duration::from_secs(10),
        };
        let (_, coverage, _) = load_observations(
            &shared,
            Some(session.session_id),
            None,
            &[RuleDataSource::ProcessEvents, RuleDataSource::NetworkEvents],
            &interval,
            None,
        );
        let network = coverage
            .iter()
            .find(|item| item.source == RuleDataSource::NetworkEvents)
            .unwrap();
        assert_eq!(network.losses_reported, 10);
        assert_eq!(network.state, DiagnosticSourceState::Partial);
        assert!(network.explanation.contains("持久化的按会话网络统计"));
        assert!(network.explanation.contains("failed to start"));
        stop_test_service(&shared);
    }

    #[test]
    fn file_events_coverage_reports_combined_session_losses() {
        let directory = DiagnosticTestDirectory::new();
        let shared = start_test_service(&directory, "P15_FILE_LOSS");
        let window_start = SystemTime::now();
        let session = call_storage(&shared, |service| {
            service.create_session("P15 file loss fixture")
        })
        .unwrap()
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();
        call_storage(&shared, |service| {
            service.finish_session(
                session.session_id,
                SessionState::Completed,
                SessionStatistics {
                    etw_events_lost: 4,
                    ..SessionStatistics::default()
                },
            )
        })
        .unwrap()
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();
        let interval = tracelens_analysis::TimeRange {
            start: window_start,
            end: window_start + Duration::from_secs(10),
        };
        let (_, coverage, _) = load_observations(
            &shared,
            Some(session.session_id),
            None,
            &[RuleDataSource::ProcessEvents, RuleDataSource::FileEvents],
            &interval,
            None,
        );
        let file = coverage
            .iter()
            .find(|item| item.source == RuleDataSource::FileEvents)
            .unwrap();
        assert_eq!(file.losses_reported, 4);
        assert_eq!(file.state, DiagnosticSourceState::Partial);
        assert!(file.explanation.contains("Process/FileIo 会话级合并"));
        stop_test_service(&shared);
    }

    #[test]
    fn one_consent_confirmation_creates_exactly_one_durable_task() {
        let directory = DiagnosticTestDirectory::new();
        let shared = start_test_service(&directory, "P15_CONSENT_TASK");
        let mut center = DiagnosticsCenter::new(Arc::clone(&shared));
        let scenario = scenario("cpu-anomaly").unwrap();
        center.begin_task(scenario);
        let tasks = query(&shared, |service| service.list_diagnostic_tasks(None, 10)).unwrap();
        assert_eq!(
            tasks.len(),
            1,
            "a single consent confirmation must create one pending task"
        );
        assert_eq!(tasks[0].state, DiagnosticTaskState::Pending);
        assert_eq!(tasks[0].scenario_id, "cpu-anomaly");
        drop(center);
        stop_test_service(&shared);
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

    #[test]
    fn scenario_tabs_cover_every_builtin_scenario_once() {
        let mut tab_ids: Vec<&str> = SCENARIO_TABS.iter().map(|(id, _)| *id).collect();
        let mut builtin_ids: Vec<&str> = BUILTIN_SCENARIOS
            .iter()
            .map(|item| item.scenario_id)
            .collect();
        tab_ids.sort_unstable();
        builtin_ids.sort_unstable();
        assert_eq!(tab_ids, builtin_ids);
        for (id, label) in SCENARIO_TABS {
            assert!(!label.is_empty(), "场景 {id} 应有中文标签");
            assert!(scenario(id).is_some(), "场景 {id} 应可解析");
        }
    }

    #[test]
    fn await_storage_cancellable_stops_waiting_when_token_is_set() {
        let token = Arc::new(AtomicBool::new(false));
        let setter = Arc::clone(&token);
        let canceller = thread::spawn(move || {
            thread::sleep(Duration::from_millis(30));
            setter.store(true, Ordering::Release);
        });
        let (_sender, receiver) = mpsc::sync_channel::<Result<u8, StorageError>>(1);
        let started = std::time::Instant::now();
        let error = await_storage_cancellable(receiver, Some(&token)).unwrap_err();
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "a cancelled wait must not block on an unresolved storage reply"
        );
        assert!(error.contains("取消"), "unexpected error: {error}");
        canceller.join().unwrap();
    }

    #[test]
    fn cancelled_p15_load_and_lifecycle_derivation_do_not_start_storage_analysis() {
        let directory = DiagnosticTestDirectory::new();
        let shared = start_test_service(&directory, "P15_CANCELLED_LIFECYCLE");
        let window_start = SystemTime::now();
        let session_id = create_process_fixture_session(
            &shared,
            window_start,
            &[
                (1, ProcessAction::Started, 27182),
                (5, ProcessAction::Exited, 27182),
            ],
        );
        let interval = tracelens_analysis::TimeRange {
            start: window_start,
            end: window_start + Duration::from_secs(10),
        };
        let cancellation = Arc::new(AtomicBool::new(true));

        let (observations, coverage, notes) = load_observations(
            &shared,
            Some(session_id),
            None,
            &[RuleDataSource::ProcessEvents, RuleDataSource::FileEvents],
            &interval,
            Some(&cancellation),
        );
        assert!(observations.is_empty());
        assert!(coverage.is_empty());
        assert!(notes.iter().any(|note| note.contains("取消")));

        let lifecycle_rows = |shared: &SharedStorage| {
            query(shared, |service| {
                service.query_process_instances(ProcessInstanceQuery {
                    session_id,
                    after: None,
                    from: None,
                    through: None,
                    process_id: None,
                    algorithm_version: None,
                    limit: 10,
                })
            })
            .unwrap()
        };
        assert!(
            lifecycle_rows(&shared).is_empty(),
            "cancelled task loading must not run and persist P7 lifecycle derivation"
        );

        let mut coverage = vec![source_coverage(RuleDataSource::ProcessEvents, 2, false, 0)];
        let mut notes = Vec::new();
        let cancelled = ensure_process_analysis(
            &shared,
            session_id,
            &mut coverage,
            &mut notes,
            Some(&cancellation),
        );
        assert!(cancelled);
        assert_eq!(coverage[0].state, DiagnosticSourceState::Partial);
        assert!(notes.iter().any(|note| note.contains("取消")));
        assert!(
            lifecycle_rows(&shared).is_empty(),
            "ensure_process_analysis must honor the task cancellation token instead of starting a fresh uncancellable scan"
        );
        stop_test_service(&shared);
    }

    #[test]
    fn diagnostics_drop_signals_and_joins_cancelled_root_analysis_worker() {
        let directory = DiagnosticTestDirectory::new();
        let shared = start_test_service(&directory, "P15_ROOT_CANCEL");
        let cancellation = Arc::new(AtomicBool::new(false));
        let observed_cancellation = Arc::clone(&cancellation);
        let finished = Arc::new(AtomicBool::new(false));
        let observed_finished = Arc::clone(&finished);
        let (sender, reply) = mpsc::sync_channel(1);
        let handle = thread::spawn(move || {
            while !observed_cancellation.load(Ordering::Acquire) {
                thread::sleep(Duration::from_millis(5));
            }
            observed_finished.store(true, Ordering::Release);
            let _ = sender.send(Err("根因分析已取消".to_owned()));
        });
        let mut center = DiagnosticsCenter::new(Arc::clone(&shared));
        center.root_analysis_worker = Some(RootAnalysisWorker {
            task_id: 7,
            cancellation,
            reply,
            handle,
        });
        let started = std::time::Instant::now();
        drop(center);
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "drop must not block on a cancelled root-analysis worker"
        );
        assert!(finished.load(Ordering::Acquire));
        stop_test_service(&shared);
    }
}
