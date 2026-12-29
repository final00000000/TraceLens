use std::sync::mpsc::{self, Receiver, SyncSender, TryRecvError, TrySendError};
use std::thread;
use std::time::{Duration, Instant};

use eframe::egui;
use tracelens_analysis::profiler::{CpuProfileSample, StackStatus};
use tracelens_etw::{CpuProfileDepth, CpuProfilerConfig, CpuProfilerStats, EtwCpuProfiler};
use tracelens_storage::{
    ProfileSampleQuery, ProfilerRunState, StorageService, StoredProfileSample, StoredProfilerRun,
};

use crate::app::SharedStorage;

const SAMPLE_BATCH_SIZE: usize = 256;
type ProfilerRunsReply = Receiver<Result<Vec<StoredProfilerRun>, tracelens_storage::StorageError>>;
type ProfilerSamplesReply =
    Receiver<Result<Vec<StoredProfileSample>, tracelens_storage::StorageError>>;
const SAMPLE_QUERY_LIMIT: usize = 500;
const RUN_QUERY_LIMIT: usize = 100;
const UI_STATUS_INTERVAL: Duration = Duration::from_millis(500);
/// Storage rejects larger single profiler sample inserts. A stop can return up
/// to the collector output queue capacity (16,384 in deep mode), so every
/// flush is split into bounded transactions.
const SAMPLE_INSERT_BATCH_LIMIT: usize = tracelens_storage::MAX_QUERY_PAGE_SIZE;

#[derive(Debug, Clone, PartialEq, Eq)]
struct SampleQueryKey {
    run_id: i64,
    process_id: Option<u32>,
}

#[derive(Debug)]
enum WorkerMessage {
    Started(i64),
    Status {
        stats: CpuProfilerStats,
        stored: u64,
        storage_drops: u64,
    },
    Finished {
        run_id: i64,
        state: ProfilerRunState,
        persisted: bool,
        stats: CpuProfilerStats,
        stored: u64,
        storage_drops: u64,
        dropped_samples: u64,
        last_error: Option<String>,
        finalize_error: Option<String>,
    },
    Failed(String),
}

#[derive(Debug)]
pub struct ProfilerCenter {
    depth: CpuProfileDepth,
    running: bool,
    status: String,
    run_id: Option<i64>,
    stored_samples: u64,
    storage_drops: u64,
    latest_stats: CpuProfilerStats,
    worker_control: Option<SyncSender<()>>,
    worker_messages: Option<Receiver<WorkerMessage>>,
    runs_reply: Option<ProfilerRunsReply>,
    runs_refresh_pending: bool,
    runs: Vec<StoredProfilerRun>,
    selected_run_id: Option<i64>,
    samples_reply: Option<(u64, ProfilerSamplesReply)>,
    samples_generation: u64,
    desired_samples: Option<(u64, SampleQueryKey)>,
    samples: Vec<StoredProfileSample>,
    process_filter: String,
    pid_filter_error: Option<String>,
    message: Option<String>,
}

impl Default for ProfilerCenter {
    fn default() -> Self {
        Self {
            depth: CpuProfileDepth::Light,
            running: false,
            status: "空闲".to_owned(),
            run_id: None,
            stored_samples: 0,
            storage_drops: 0,
            latest_stats: CpuProfilerStats::default(),
            worker_control: None,
            worker_messages: None,
            runs_reply: None,
            runs_refresh_pending: false,
            runs: Vec::new(),
            selected_run_id: None,
            samples_reply: None,
            samples_generation: 0,
            desired_samples: None,
            samples: Vec::new(),
            process_filter: String::new(),
            pid_filter_error: None,
            message: None,
        }
    }
}

impl ProfilerCenter {
    pub fn poll(&mut self, storage: &SharedStorage) {
        if let Some(messages) = self.worker_messages.take() {
            loop {
                match messages.try_recv() {
                    Ok(WorkerMessage::Started(run_id)) => {
                        self.run_id = Some(run_id);
                        self.selected_run_id = Some(run_id);
                        self.status = "正在采集真实的 Windows ETW 样本".to_owned();
                        self.message = None;
                        self.invalidate_samples();
                    }
                    Ok(WorkerMessage::Status {
                        stats,
                        stored,
                        storage_drops,
                    }) => {
                        self.latest_stats = stats;
                        self.stored_samples = stored;
                        self.storage_drops = storage_drops;
                    }
                    Ok(WorkerMessage::Finished {
                        run_id,
                        state,
                        persisted,
                        stats,
                        stored,
                        storage_drops,
                        dropped_samples,
                        last_error,
                        finalize_error,
                    }) => {
                        self.latest_stats = stats;
                        self.stored_samples = stored;
                        self.storage_drops = storage_drops;
                        self.running = false;
                        self.worker_control = None;
                        self.selected_run_id = Some(run_id);
                        self.invalidate_samples();
                        let failed = !persisted
                            || state == ProfilerRunState::Failed
                            || last_error.is_some()
                            || storage_drops > 0;
                        if failed {
                            self.status = if persisted {
                                "失败 · 已停止并完成记录，但存在错误".to_owned()
                            } else {
                                "失败 · 运行记录未能完成写入".to_owned()
                            };
                            let mut details = Vec::new();
                            if let Some(error) = last_error {
                                details.push(error);
                            }
                            if let Some(error) = finalize_error {
                                details.push(error);
                            }
                            if storage_drops > 0 {
                                details.push(format!("{storage_drops} 个已接受的样本被存储丢弃"));
                            }
                            if dropped_samples > 0 {
                                details.push(format!(
                                    "{dropped_samples} 个样本在采集队列和存储中丢失"
                                ));
                            }
                            if details.is_empty() {
                                details.push("剖析运行未正常完成。".to_owned());
                            }
                            self.message = Some(details.join("；"));
                        } else {
                            self.status = "已停止并保存".to_owned();
                            self.message = None;
                        }
                        self.request_runs(storage);
                    }
                    Ok(WorkerMessage::Failed(error)) => {
                        self.running = false;
                        self.worker_control = None;
                        self.status = "失败".to_owned();
                        self.message = Some(error);
                        self.request_runs(storage);
                    }
                    Err(TryRecvError::Empty) => {
                        self.worker_messages = Some(messages);
                        break;
                    }
                    Err(TryRecvError::Disconnected) => {
                        if self.running {
                            self.running = false;
                            self.worker_control = None;
                            self.status = "剖析器工作线程意外停止".to_owned();
                            self.message = Some(
                                "在收到最终状态之前工作线程通道已关闭。请在已保存的运行记录中检查中断状态。".to_owned(),
                            );
                        }
                        break;
                    }
                }
            }
        }
        if let Some(reply) = self.runs_reply.take() {
            match reply.try_recv() {
                Ok(Ok(runs)) => {
                    self.runs = runs;
                    if self.selected_run_id.is_none() {
                        self.selected_run_id = self.runs.first().map(|run| run.run_id);
                    }
                    // The run list just populated or was refreshed. Explicitly
                    // (re)load samples for the selection instead of depending on
                    // a ComboBox change event, which cannot fire for a same-id
                    // selection.
                    self.apply_sample_selection(storage);
                }
                Ok(Err(error)) => self.message = Some(error.to_string()),
                Err(TryRecvError::Empty) => self.runs_reply = Some(reply),
                Err(TryRecvError::Disconnected) => {
                    self.message = Some("剖析运行记录查询线程已停止".to_owned())
                }
            }
        }
        if let Some((generation, reply)) = self.samples_reply.take() {
            match reply.try_recv() {
                Ok(Ok(samples)) => {
                    if generation == self.samples_generation {
                        self.samples = samples;
                    }
                    self.pump_sample_query(storage);
                }
                Ok(Err(error)) => {
                    if generation == self.samples_generation {
                        self.message = Some(error.to_string());
                    }
                    self.pump_sample_query(storage);
                }
                Err(TryRecvError::Empty) => self.samples_reply = Some((generation, reply)),
                Err(TryRecvError::Disconnected) => {
                    if generation == self.samples_generation {
                        self.message = Some("剖析样本查询线程已停止".to_owned());
                    }
                    self.pump_sample_query(storage);
                }
            }
        }
        self.pump_runs(storage);
        self.pump_sample_query(storage);
    }

    pub fn request_runs(&mut self, storage: &SharedStorage) {
        self.runs_refresh_pending = true;
        self.pump_runs(storage);
    }

    fn pump_runs(&mut self, storage: &SharedStorage) {
        if !self.runs_refresh_pending || self.runs_reply.is_some() {
            return;
        }
        let Some(result) = with_service(storage, |service| {
            service.list_profiler_runs(RUN_QUERY_LIMIT)
        }) else {
            return;
        };
        self.runs_refresh_pending = false;
        match result {
            Ok(reply) => self.runs_reply = Some(reply),
            Err(error) => self.message = Some(error.to_string()),
        }
    }

    fn parse_process_filter(&self) -> Result<Option<u32>, String> {
        match self.process_filter.trim() {
            "" => Ok(None),
            text => text
                .parse::<u32>()
                .map(Some)
                .map_err(|error| format!("PID 筛选条件必须是无符号 32 位整数：{error}")),
        }
    }

    fn invalidate_samples(&mut self) {
        self.samples_generation = self.samples_generation.wrapping_add(1);
        self.desired_samples = None;
        self.samples.clear();
    }

    /// Re-read the current run/PID selection, invalidate any in-flight reply,
    /// and queue the matching bounded sample query.
    fn apply_sample_selection(&mut self, storage: &SharedStorage) {
        self.samples_generation = self.samples_generation.wrapping_add(1);
        self.samples.clear();
        match self.parse_process_filter() {
            Ok(process_id) => {
                self.pid_filter_error = None;
                self.desired_samples = self.selected_run_id.map(|run_id| {
                    (
                        self.samples_generation,
                        SampleQueryKey { run_id, process_id },
                    )
                });
            }
            Err(error) => {
                self.desired_samples = None;
                self.pid_filter_error = Some(error);
            }
        }
        self.pump_sample_query(storage);
    }

    fn pump_sample_query(&mut self, storage: &SharedStorage) {
        if self.samples_reply.is_some() {
            return;
        }
        let Some((generation, key)) = self.desired_samples.take() else {
            return;
        };
        if generation != self.samples_generation {
            return;
        }
        let query = ProfileSampleQuery {
            run_id: key.run_id,
            after: None,
            process_id: key.process_id,
            thread_id: None,
            from_qpc_ticks: None,
            through_qpc_ticks: None,
            limit: SAMPLE_QUERY_LIMIT,
        };
        let Some(result) = with_service(storage, |service| service.query_profiler_samples(query))
        else {
            // Storage is not ready yet. Keep the selection queued so the next
            // poll issues it once the service is available.
            self.desired_samples = Some((generation, key));
            return;
        };
        match result {
            Ok(reply) => self.samples_reply = Some((generation, reply)),
            Err(error) => self.message = Some(error.to_string()),
        }
    }

    fn start(&mut self, storage: SharedStorage) {
        if self.running {
            return;
        }
        let (control_sender, control_receiver) = mpsc::sync_channel(1);
        let (messages_sender, messages_receiver) = mpsc::sync_channel(16);
        let depth = self.depth;
        self.running = true;
        self.status = "正在启动 ETW 剖析器".to_owned();
        self.message = None;
        self.stored_samples = 0;
        self.storage_drops = 0;
        self.latest_stats = CpuProfilerStats::default();
        self.worker_control = Some(control_sender);
        self.worker_messages = Some(messages_receiver);
        let spawn = thread::Builder::new()
            .name("tracelens-profiler-control".to_owned())
            .spawn(move || profiler_worker(storage, depth, control_receiver, messages_sender));
        if let Err(error) = spawn {
            self.running = false;
            self.worker_control = None;
            self.worker_messages = None;
            self.status = "失败".to_owned();
            self.message = Some(format!("无法创建剖析器工作线程：{error}"));
        }
    }

    fn stop(&mut self) {
        if let Some(control) = &self.worker_control {
            let _ = control.try_send(());
            self.status = "正在停止 ETW 会话并写入已接受的样本".to_owned();
        }
    }

    pub fn render(&mut self, ui: &mut egui::Ui, storage: &SharedStorage) {
        self.poll(storage);
        ui.heading("高级剖析器");
        ui.label("样本来自 Windows 内核 SampledProfile 提供程序。深度模式会在同一会话中请求 ETW StackWalk 记录。");
        ui.horizontal_wrapped(|ui| {
            ui.label("采集模式");
            ui.add_enabled_ui(!self.running, |ui| {
                ui.selectable_value(&mut self.depth, CpuProfileDepth::Light, "轻量 · 指令指针");
                ui.selectable_value(&mut self.depth, CpuProfileDepth::Deep, "深度 · 请求调用栈");
            });
            if self.running {
                if ui.button("停止剖析").clicked() {
                    self.stop();
                }
            } else if ui.button("开始剖析").clicked() {
                self.start(storage.clone());
            }
            if ui.button("刷新历史").clicked() {
                self.request_runs(storage);
            }
        });
        if self.status.starts_with("失败") {
            ui.colored_label(egui::Color32::LIGHT_RED, format!("状态 · {}", self.status));
        } else {
            ui.label(format!("状态 · {}", self.status));
        }
        ui.small("采样频率由 Windows 性能配置源决定。TraceLens 不会更改全机范围的性能配置间隔。");
        if let Some(message) = &self.message {
            ui.colored_label(egui::Color32::LIGHT_RED, message);
        }
        if let Some(error) = &self.pid_filter_error {
            ui.colored_label(egui::Color32::LIGHT_RED, error);
        }

        ui.group(|ui| {
            ui.strong("采样质量");
            ui.label(format!(
                "{} 个样本已被接受存储 · 存储丢弃 {} · 回调丢弃 {} · 输出丢弃 {} · ETW 丢失事件 {} · 待定键冲突 {}",
                self.stored_samples,
                self.storage_drops,
                self.latest_stats.callback_queue_drops + self.latest_stats.callback_disconnected_drops,
                self.latest_stats.output_queue_drops,
                self.latest_stats.etw_loss.map_or_else(|| if self.latest_stats.etw_query_error.is_some() { "不可用".to_owned() } else { "会话停止前不可用".to_owned() }, |loss| loss.events_lost.to_string()),
                self.latest_stats.pending_key_collisions,
            ));
            ui.small(format!(
                "SampledProfile 事件 {} · StackWalk 事件 {} · 未匹配样本 {} · 未匹配栈 {} · 格式错误的样本事件 {} · 格式错误的栈 {}",
                self.latest_stats.sampled_profile_events,
                self.latest_stats.stack_walk_events,
                self.latest_stats.unmatched_samples,
                self.latest_stats.unmatched_stack_walks,
                self.latest_stats.malformed_sample_events,
                self.latest_stats.malformed_stack_events,
            ));
            if let Some(error) = &self.latest_stats.etw_query_error {
                ui.small(format!("ETW 最终计数器查询不可用 · {error}"));
            }
        });

        ui.horizontal(|ui| {
            ui.label("已存储运行");
            let selected_run = self
                .selected_run_id
                .and_then(|id| self.runs.iter().find(|run| run.run_id == id));
            let selected = match selected_run {
                Some(run) => format!(
                    "{} · {:?} · 深度 {} · {} 个样本",
                    run.name,
                    run.state,
                    depth_display(&run.depth),
                    run.sample_count
                ),
                None => match self.selected_run_id {
                    Some(id) if self.running && self.run_id == Some(id) => {
                        format!("运行 #{id} · 录制中")
                    }
                    Some(id) => format!("运行 #{id} · 不在已加载历史中"),
                    None => "暂无剖析运行".to_owned(),
                },
            };
            let mut changed = false;
            egui::ComboBox::from_id_salt("profiler_run_selector")
                .selected_text(selected)
                .show_ui(ui, |ui| {
                    for run in &self.runs {
                        changed |= ui
                            .selectable_value(
                                &mut self.selected_run_id,
                                Some(run.run_id),
                                format!(
                                    "{} · {:?} · 深度 {} · {} 个样本",
                                    run.name,
                                    run.state,
                                    depth_display(&run.depth),
                                    run.sample_count
                                ),
                            )
                            .changed();
                    }
                });
            ui.label("PID");
            changed |= ui
                .add(
                    egui::TextEdit::singleline(&mut self.process_filter)
                        .hint_text("全部")
                        .desired_width(100.0),
                )
                .changed();
            if changed {
                self.apply_sample_selection(storage);
            }
            if self.runs_reply.is_some() || self.samples_reply.is_some() {
                ui.spinner();
            }
        });
        if let Some(run) = self
            .selected_run_id
            .and_then(|id| self.runs.iter().find(|run| run.run_id == id))
        {
            ui.small(format!(
                "运行 #{} · 深度 {} · {} 个已存储样本 · {} 个丢弃样本",
                run.run_id,
                depth_display(&run.depth),
                run.sample_count,
                run.dropped_samples
            ));
            if let Some(error) = &run.last_error {
                ui.colored_label(egui::Color32::LIGHT_RED, format!("运行错误 · {error}"));
            }
        }

        let complete_stacks = self
            .samples
            .iter()
            .filter(|stored| stored.sample.stack_status == StackStatus::Complete)
            .count();
        let incomplete_stacks = self.samples.len().saturating_sub(complete_stacks);
        ui.label(format!("显示 {} 个查询样本（最多 {SAMPLE_QUERY_LIMIT} 个）· 完整栈 {complete_stacks} · 缺失/截断/失败栈 {incomplete_stacks}", self.samples.len()));
        if self.samples.len() == SAMPLE_QUERY_LIMIT {
            ui.colored_label(
                egui::Color32::from_rgb(235, 166, 73),
                "此受限查询已达到上限。得出结论前请缩小运行或 PID 范围。",
            );
        }
        ui.separator();
        ui.strong("样本详情");
        ui.small("即使没有符号，地址记录仍然有用。只有当真实的本地 PDB 解析与观测到的模块映射建立关联后，才会显示函数名。");
        egui::ScrollArea::vertical()
            .id_salt("advanced_profiler_samples")
            .max_height(360.0)
            .show_rows(ui, 62.0, self.samples.len(), |ui, rows| {
                for index in rows {
                    let sample = &self.samples[index].sample;
                    ui.group(|ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.strong(&sample.sample_id);
                            ui.label(format!(
                                "QPC {} · PID {} · TID {}",
                                sample.qpc_timestamp,
                                sample
                                    .pid
                                    .map_or_else(|| "未知".to_owned(), |pid| pid.to_string()),
                                sample.tid
                            ));
                            ui.label(format!(
                                "栈 {:?} · 符号 {:?}",
                                sample.stack_status, sample.symbol_status
                            ));
                        });
                        ui.label(format!("指令指针 0x{:X}", sample.instruction_pointer));
                        if sample.frames.is_empty() {
                            ui.small("未收到此样本的栈地址。");
                        } else {
                            ui.small(format!(
                                "{} 个栈地址 · {}",
                                sample.frames.len(),
                                sample
                                    .frames
                                    .iter()
                                    .map(|frame| format!(
                                        "{}0x{:X}",
                                        frame
                                            .module
                                            .as_deref()
                                            .map_or(String::new(), |module| format!("{module}!")),
                                        frame.address
                                    ))
                                    .collect::<Vec<_>>()
                                    .join(" → ")
                            ));
                        }
                    });
                }
            });
        ui.separator();
        ui.strong("调用树与火焰图");
        ui.label("在特权 Windows 主机上使用真实事件验证 StackWalk 帧顺序之前，暂不渲染。当前主机拒绝了 ETW 会话创建，因此顺序敏感的图表会误导用户。");
        ui.small("本地 DbgHelp 解析器作为平台 API 可用。自动采样模块映射和端到端符号解析尚未接通。未解析的帧仍以地址显示。");
    }
}

fn depth_display(depth: &str) -> &str {
    match depth {
        "light" => "轻量",
        "deep" => "深度",
        other => other,
    }
}

fn with_service<T>(
    storage: &SharedStorage,
    action: impl FnOnce(
        &StorageService,
    ) -> Result<
        Receiver<Result<T, tracelens_storage::StorageError>>,
        tracelens_storage::StorageError,
    >,
) -> Option<
    Result<Receiver<Result<T, tracelens_storage::StorageError>>, tracelens_storage::StorageError>,
> {
    let service = storage
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    service.as_ref().map(action)
}

fn wait_service<T>(
    storage: &SharedStorage,
    action: impl FnOnce(
        &StorageService,
    ) -> Result<
        Receiver<Result<T, tracelens_storage::StorageError>>,
        tracelens_storage::StorageError,
    >,
) -> Result<T, String> {
    let receiver = with_service(storage, action)
        .ok_or_else(|| "存储服务不可用".to_owned())?
        .map_err(|error| error.to_string())?;
    receiver
        .recv()
        .map_err(|_| "存储工作线程在回复前已停止".to_owned())?
        .map_err(|error| error.to_string())
}

fn emit(sender: &SyncSender<WorkerMessage>, message: WorkerMessage) {
    let status_snapshot = matches!(&message, WorkerMessage::Status { .. });
    match sender.try_send(message) {
        Ok(()) | Err(TrySendError::Disconnected(_)) => {}
        Err(TrySendError::Full(_message)) if status_snapshot => {}
        Err(TrySendError::Full(message)) => {
            // Coalesce-able status snapshots may be skipped when the UI is
            // behind. Start and terminal messages must remain observable.
            let _ = sender.send(message);
        }
    }
}

/// Persist every accepted sample using bounded transactions. Storage rejects
/// single insert batches above `MAX_QUERY_PAGE_SIZE`; this helper charges drops
/// only to the chunk whose insert failed and keeps persisting later chunks.
fn persist_sample_chunks(
    storage: &SharedStorage,
    run_id: i64,
    mut samples: Vec<CpuProfileSample>,
    context: &str,
    stored: &mut u64,
    storage_drops: &mut u64,
    terminal_error: &mut Option<String>,
) {
    while !samples.is_empty() {
        let take = samples.len().min(SAMPLE_INSERT_BATCH_LIMIT);
        let chunk: Vec<CpuProfileSample> = samples.drain(..take).collect();
        let attempted = chunk.len() as u64;
        match wait_service(storage, |service| {
            service.insert_profiler_samples(run_id, chunk)
        }) {
            Ok(inserted) => *stored = stored.saturating_add(inserted),
            Err(error) => {
                *storage_drops = storage_drops.saturating_add(attempted);
                let message = format!("{context}：{error}");
                if terminal_error.is_none() {
                    *terminal_error = Some(message);
                }
            }
        }
    }
}

fn profiler_stats_json(
    stats: &CpuProfilerStats,
    storage_drops: u64,
    stop_error: Option<&str>,
) -> String {
    let mut value = serde_json::json!({
        "sampled_profile_events": stats.sampled_profile_events,
        "stack_walk_events": stats.stack_walk_events,
        "callback_queue_drops": stats.callback_queue_drops,
        "callback_disconnected_drops": stats.callback_disconnected_drops,
        "output_queue_drops": stats.output_queue_drops,
        "storage_dropped_samples": storage_drops,
        "malformed_sample_events": stats.malformed_sample_events,
        "malformed_stack_events": stats.malformed_stack_events,
        "unmatched_samples": stats.unmatched_samples,
        "unmatched_stack_walks": stats.unmatched_stack_walks,
        "pending_key_collisions": stats.pending_key_collisions,
        "etw_loss": stats.etw_loss.map(|loss| serde_json::json!({
            "events_lost": loss.events_lost,
            "log_buffers_lost": loss.log_buffers_lost,
            "realtime_buffers_lost": loss.realtime_buffers_lost,
        })),
        "etw_query_error": stats.etw_query_error,
    });
    if let Some(error) = stop_error {
        value["stop_error"] = serde_json::Value::String(error.to_owned());
    }
    value.to_string()
}

fn profiler_worker(
    storage: SharedStorage,
    depth: CpuProfileDepth,
    stop: Receiver<()>,
    messages: SyncSender<WorkerMessage>,
) {
    let config = match depth {
        CpuProfileDepth::Light => CpuProfilerConfig::light(),
        CpuProfileDepth::Deep => CpuProfilerConfig::deep(),
    };
    let profiler = match EtwCpuProfiler::start(config.clone()) {
        Ok(profiler) => profiler,
        Err(error) => {
            emit(&messages, WorkerMessage::Failed(error.to_string()));
            return;
        }
    };
    let config_json = serde_json::json!({
        "queue_capacity": config.queue_capacity,
        "max_stack_depth": config.max_stack_depth,
        "process_id": config.process_id,
        "frequency": "Windows 性能配置源默认值，不由 TraceLens 配置",
    })
    .to_string();
    let run = match wait_service(&storage, |service| {
        service.create_profiler_run(
            "CPU 剖析",
            match depth {
                CpuProfileDepth::Light => "light",
                CpuProfileDepth::Deep => "deep",
            },
            config_json,
        )
    }) {
        Ok(run) => run,
        Err(error) => {
            drop(profiler);
            emit(
                &messages,
                WorkerMessage::Failed(format!("创建剖析运行记录：{error}")),
            );
            return;
        }
    };
    let run_id = run.run_id;
    emit(&messages, WorkerMessage::Started(run_id));
    let mut profiler = Some(profiler);
    let mut batch = Vec::<CpuProfileSample>::with_capacity(SAMPLE_BATCH_SIZE);
    let mut stored = 0_u64;
    let mut storage_drops = 0_u64;
    let mut last_flush = Instant::now();
    let mut last_status = Instant::now();
    let mut stop_requested = false;
    let mut terminal_error = None;
    loop {
        match stop.try_recv() {
            Ok(()) | Err(TryRecvError::Disconnected) => stop_requested = true,
            Err(TryRecvError::Empty) => {}
        }
        if let Some(active) = profiler.as_ref() {
            for _ in 0..SAMPLE_BATCH_SIZE {
                match active.try_recv() {
                    Ok(sample) => batch.push(sample),
                    Err(TryRecvError::Empty | TryRecvError::Disconnected) => break,
                }
            }
        }
        let should_flush = batch.len() >= SAMPLE_BATCH_SIZE
            || (!batch.is_empty() && last_flush.elapsed() >= Duration::from_millis(250));
        if should_flush {
            let payload = std::mem::take(&mut batch);
            persist_sample_chunks(
                &storage,
                run_id,
                payload,
                "保存剖析样本批次",
                &mut stored,
                &mut storage_drops,
                &mut terminal_error,
            );
            batch = Vec::with_capacity(SAMPLE_BATCH_SIZE);
            last_flush = Instant::now();
        }
        if last_status.elapsed() >= UI_STATUS_INTERVAL {
            if let Some(active) = profiler.as_ref() {
                emit(
                    &messages,
                    WorkerMessage::Status {
                        stats: active.stats(),
                        stored,
                        storage_drops,
                    },
                );
            }
            last_status = Instant::now();
        }
        if terminal_error.is_some() || stop_requested {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }

    // Capture live counters and drain accepted samples already visible in the
    // output queue before stopping. If stop_with_samples fails, those samples
    // and counters are still persisted/reported instead of being discarded.
    let mut live_stats = None;
    if let Some(active) = profiler.as_ref() {
        live_stats = Some(active.stats());
        for _ in 0..config.queue_capacity {
            match active.try_recv() {
                Ok(sample) => batch.push(sample),
                Err(TryRecvError::Empty | TryRecvError::Disconnected) => break,
            }
        }
    }
    let stop_result = profiler
        .take()
        .expect("profiler is present until stop")
        .stop_with_samples();
    match stop_result {
        Ok(result) => {
            batch.extend(result.queued_samples);
            if !batch.is_empty() {
                persist_sample_chunks(
                    &storage,
                    run_id,
                    std::mem::take(&mut batch),
                    "保存最终剖析样本",
                    &mut stored,
                    &mut storage_drops,
                    &mut terminal_error,
                );
            }
            let total_drops = result.stats.callback_queue_drops
                + result.stats.callback_disconnected_drops
                + result.stats.output_queue_drops
                + storage_drops;
            let stats_json = profiler_stats_json(&result.stats, storage_drops, None);
            let state = if terminal_error.is_some() {
                ProfilerRunState::Failed
            } else {
                ProfilerRunState::Completed
            };
            let last_error = terminal_error.clone();
            let finish_result = wait_service(&storage, |service| {
                service.finish_profiler_run(
                    run_id,
                    state,
                    total_drops,
                    stats_json,
                    last_error.clone(),
                )
            });
            match finish_result {
                Ok(run) => emit(
                    &messages,
                    WorkerMessage::Finished {
                        run_id,
                        state,
                        persisted: true,
                        stats: result.stats,
                        stored,
                        storage_drops,
                        dropped_samples: run.dropped_samples,
                        last_error,
                        finalize_error: None,
                    },
                ),
                Err(error) => emit(
                    &messages,
                    WorkerMessage::Finished {
                        run_id,
                        state: ProfilerRunState::Failed,
                        persisted: false,
                        stats: result.stats,
                        stored,
                        storage_drops,
                        dropped_samples: total_drops,
                        last_error,
                        finalize_error: Some(format!("完成剖析运行记录：{error}")),
                    },
                ),
            }
        }
        Err(error) => {
            let (stop_error, preserved) = match error {
                tracelens_etw::CpuProfilerError::ShutdownWithResult { message, result } => {
                    (format!("停止剖析器：{message}"), Some(*result))
                }
                other => (format!("停止剖析器：{other}"), None),
            };
            if let Some(result) = &preserved {
                batch.extend(result.queued_samples.iter().cloned());
                live_stats = Some(result.stats.clone());
            }
            if !batch.is_empty() {
                persist_sample_chunks(
                    &storage,
                    run_id,
                    std::mem::take(&mut batch),
                    "保存保留的剖析样本",
                    &mut stored,
                    &mut storage_drops,
                    &mut terminal_error,
                );
            }
            let mut stats = live_stats.unwrap_or_default();
            if stats.etw_query_error.is_none() {
                stats.etw_query_error = Some("ETW 会话未正常停止；最终丢失计数器不可用".to_owned());
            }
            let total_drops = stats.callback_queue_drops
                + stats.callback_disconnected_drops
                + stats.output_queue_drops
                + storage_drops;
            let stats_json = profiler_stats_json(&stats, storage_drops, Some(&stop_error));
            let last_error = Some(match &terminal_error {
                Some(persist_error) => format!("{stop_error}；{persist_error}"),
                None => stop_error.clone(),
            });
            let finish_result = wait_service(&storage, |service| {
                service.finish_profiler_run(
                    run_id,
                    ProfilerRunState::Failed,
                    total_drops,
                    stats_json,
                    last_error.clone(),
                )
            });
            let (persisted, finalize_error) = match finish_result {
                Ok(_) => (true, None),
                Err(finish_error) => (false, Some(format!("完成剖析运行记录：{finish_error}"))),
            };
            emit(
                &messages,
                WorkerMessage::Finished {
                    run_id,
                    state: ProfilerRunState::Failed,
                    persisted,
                    stats,
                    stored,
                    storage_drops,
                    dropped_samples: total_drops,
                    last_error,
                    finalize_error,
                },
            );
        }
    }
}

#[cfg(test)]
#[allow(clippy::field_reassign_with_default)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use tracelens_analysis::profiler::SymbolStatus;
    use tracelens_storage::StorageServiceOptions;

    static NEXT_TEST_DIRECTORY: AtomicU64 = AtomicU64::new(0);

    struct ProfilerTestDirectory(PathBuf);

    impl ProfilerTestDirectory {
        fn new() -> Self {
            let sequence = NEXT_TEST_DIRECTORY.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "tracelens-profiler-desktop-test-{}-{sequence}",
                std::process::id()
            ));
            std::fs::create_dir_all(&path).expect("create profiler test directory");
            Self(path)
        }
    }

    impl Drop for ProfilerTestDirectory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn start_service(directory: &ProfilerTestDirectory) -> StorageService {
        StorageService::start(StorageServiceOptions::new(
            directory.0.join("profiler.sqlite3"),
            directory.0.join("etl"),
        ))
        .expect("start profiler test storage")
    }

    fn profile_sample(id: &str, qpc: i64, pid: Option<u32>) -> CpuProfileSample {
        CpuProfileSample {
            sample_id: id.to_owned(),
            qpc_timestamp: qpc,
            pid,
            tid: 1,
            process_instance_id: None,
            instruction_pointer: 0x1000,
            stack_id: None,
            stack_status: StackStatus::Missing,
            frames: Vec::new(),
            symbol_status: SymbolStatus::Unavailable,
            source: "profiler desktop test".to_owned(),
        }
    }

    fn stored_sample(row_id: i64, id: &str, pid: Option<u32>) -> StoredProfileSample {
        StoredProfileSample {
            sample_row_id: row_id,
            sample: profile_sample(id, row_id, pid),
        }
    }

    fn poll_until(
        center: &mut ProfilerCenter,
        storage: &SharedStorage,
        description: &str,
        mut condition: impl FnMut(&ProfilerCenter) -> bool,
    ) {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            center.poll(storage);
            if condition(center) {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for {description}"
            );
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn shutdown(shared: &SharedStorage) {
        let service = shared
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
            .expect("storage service is present");
        service.shutdown().expect("shutdown profiler test storage");
    }

    #[test]
    fn run_refresh_auto_selects_and_loads_samples_then_same_id_refresh_reloads() {
        let directory = ProfilerTestDirectory::new();
        let service = start_service(&directory);
        let run = service
            .create_profiler_run("CPU profile", "light", "{}")
            .unwrap()
            .recv()
            .unwrap()
            .unwrap();
        service
            .insert_profiler_samples(
                run.run_id,
                vec![
                    profile_sample("s1", 100, Some(11)),
                    profile_sample("s2", 200, Some(11)),
                ],
            )
            .unwrap()
            .recv()
            .unwrap()
            .unwrap();
        service
            .finish_profiler_run(run.run_id, ProfilerRunState::Completed, 0, "{}", None)
            .unwrap()
            .recv()
            .unwrap()
            .unwrap();
        let shared: SharedStorage = Arc::new(Mutex::new(Some(service)));
        let mut center = ProfilerCenter::default();

        center.request_runs(&shared);
        poll_until(
            &mut center,
            &shared,
            "auto-selected run samples",
            |center| center.selected_run_id == Some(run.run_id) && center.samples.len() == 2,
        );
        assert_eq!(center.samples[0].sample.sample_id, "s1");

        // A same-id refresh must reload samples instead of relying on the
        // ComboBox change event.
        center.samples.clear();
        center.request_runs(&shared);
        poll_until(
            &mut center,
            &shared,
            "same-id refreshed samples",
            |center| center.samples.len() == 2,
        );
        assert_eq!(center.selected_run_id, Some(run.run_id));
        assert_eq!(center.samples[1].sample.sample_id, "s2");
        shutdown(&shared);
    }

    #[test]
    fn run_refresh_waits_for_storage_and_issues_when_ready() {
        let directory = ProfilerTestDirectory::new();
        let shared: SharedStorage = Arc::new(Mutex::new(None));
        let mut center = ProfilerCenter::default();

        center.request_runs(&shared);
        center.poll(&shared);
        assert!(center.runs_refresh_pending);
        assert!(center.runs_reply.is_none());

        let service = start_service(&directory);
        let run = service
            .create_profiler_run("CPU profile", "light", "{}")
            .unwrap()
            .recv()
            .unwrap()
            .unwrap();
        service
            .finish_profiler_run(run.run_id, ProfilerRunState::Completed, 0, "{}", None)
            .unwrap()
            .recv()
            .unwrap()
            .unwrap();
        *shared
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(service);

        poll_until(
            &mut center,
            &shared,
            "run refresh after storage became ready",
            |center| center.selected_run_id == Some(run.run_id),
        );
        shutdown(&shared);
    }

    #[test]
    fn stale_sample_reply_cannot_overwrite_a_newer_selection() {
        let empty: SharedStorage = Arc::new(Mutex::new(None));
        let mut center = ProfilerCenter::default();
        center.selected_run_id = Some(2);
        center.process_filter = "42".to_owned();
        center.samples_generation = 2;
        center.desired_samples = Some((
            2,
            SampleQueryKey {
                run_id: 2,
                process_id: Some(42),
            },
        ));

        let (stale_sender, stale_reply) = mpsc::sync_channel(1);
        stale_sender
            .send(Ok(vec![stored_sample(1, "stale", Some(1))]))
            .unwrap();
        center.samples_reply = Some((1, stale_reply));
        center.poll(&empty);
        assert!(
            center.samples.is_empty(),
            "a reply from an older generation must be discarded"
        );
        assert!(
            center.desired_samples.is_some(),
            "the newer selection stays queued after the stale reply"
        );

        // Model the newer query having been issued for generation 2.
        center.desired_samples = None;
        let (fresh_sender, fresh_reply) = mpsc::sync_channel(1);
        fresh_sender
            .send(Ok(vec![stored_sample(2, "fresh", Some(42))]))
            .unwrap();
        center.samples_reply = Some((2, fresh_reply));
        center.poll(&empty);
        assert_eq!(center.samples.len(), 1);
        assert_eq!(center.samples[0].sample.sample_id, "fresh");
    }

    #[test]
    fn invalid_pid_filter_clears_samples_and_fixing_it_queues_the_parsed_query() {
        let empty: SharedStorage = Arc::new(Mutex::new(None));
        let mut center = ProfilerCenter::default();
        center.selected_run_id = Some(3);
        center.samples = vec![stored_sample(1, "old", Some(1))];
        center.process_filter = "12x".to_owned();

        center.apply_sample_selection(&empty);
        assert!(center.samples.is_empty());
        assert!(center.desired_samples.is_none());
        assert!(
            center
                .pid_filter_error
                .as_deref()
                .is_some_and(|error| error.contains("PID 筛选"))
        );

        center.process_filter = "1234".to_owned();
        center.apply_sample_selection(&empty);
        assert!(center.pid_filter_error.is_none());
        assert_eq!(
            center.desired_samples.as_ref().map(|(_, key)| key.clone()),
            Some(SampleQueryKey {
                run_id: 3,
                process_id: Some(1234),
            })
        );
    }

    #[test]
    fn terminal_failure_message_reports_state_error_and_drop_counts() {
        let empty: SharedStorage = Arc::new(Mutex::new(None));
        let mut center = ProfilerCenter::default();
        center.running = true;
        let (sender, receiver) = mpsc::sync_channel(4);
        center.worker_messages = Some(receiver);
        sender
            .send(WorkerMessage::Finished {
                run_id: 9,
                state: ProfilerRunState::Failed,
                persisted: true,
                stats: CpuProfilerStats::default(),
                stored: 120,
                storage_drops: 30,
                dropped_samples: 45,
                last_error: Some("保存剖析样本批次：disk full".to_owned()),
                finalize_error: None,
            })
            .unwrap();

        center.poll(&empty);
        assert!(!center.running);
        assert!(center.status.starts_with("失败"));
        let message = center.message.as_deref().unwrap_or_default();
        assert!(message.contains("disk full"));
        assert!(message.contains("30 个已接受的样本"));
        assert!(message.contains("45 个样本"));
        assert_eq!(center.storage_drops, 30);
        assert_eq!(center.stored_samples, 120);
    }

    #[test]
    fn finalize_error_is_distinguished_from_sample_persistence_failure() {
        let empty: SharedStorage = Arc::new(Mutex::new(None));
        let mut center = ProfilerCenter::default();
        center.running = true;
        let (sender, receiver) = mpsc::sync_channel(4);
        center.worker_messages = Some(receiver);
        sender
            .send(WorkerMessage::Finished {
                run_id: 10,
                state: ProfilerRunState::Failed,
                persisted: false,
                stats: CpuProfilerStats::default(),
                stored: 0,
                storage_drops: 7,
                dropped_samples: 7,
                last_error: Some("保存最终剖析样本：disk full".to_owned()),
                finalize_error: Some("完成剖析运行记录：database is locked".to_owned()),
            })
            .unwrap();

        center.poll(&empty);
        assert!(center.status.contains("未能完成写入"));
        let message = center.message.as_deref().unwrap_or_default();
        assert!(message.contains("database is locked"));
        assert!(message.contains("disk full"));
    }

    #[test]
    fn clean_terminal_message_reports_stopped_and_persisted() {
        let empty: SharedStorage = Arc::new(Mutex::new(None));
        let mut center = ProfilerCenter::default();
        center.running = true;
        let (sender, receiver) = mpsc::sync_channel(4);
        center.worker_messages = Some(receiver);
        sender
            .send(WorkerMessage::Finished {
                run_id: 11,
                state: ProfilerRunState::Completed,
                persisted: true,
                stats: CpuProfilerStats::default(),
                stored: 50,
                storage_drops: 0,
                dropped_samples: 0,
                last_error: None,
                finalize_error: None,
            })
            .unwrap();

        center.poll(&empty);
        assert!(!center.running);
        assert_eq!(center.status, "已停止并保存");
        assert!(center.message.is_none());
        assert_eq!(center.selected_run_id, Some(11));
    }

    #[test]
    fn final_queued_batch_over_storage_cap_is_persisted_in_chunks() {
        let directory = ProfilerTestDirectory::new();
        let service = start_service(&directory);
        let run = service
            .create_profiler_run("CPU profile", "deep", "{}")
            .unwrap()
            .recv()
            .unwrap()
            .unwrap();
        let total = SAMPLE_INSERT_BATCH_LIMIT + 1;
        let samples = (0..total)
            .map(|index| profile_sample(&format!("sample-{index}"), index as i64, Some(7)))
            .collect::<Vec<_>>();
        let shared: SharedStorage = Arc::new(Mutex::new(Some(service)));
        let mut stored = 0_u64;
        let mut storage_drops = 0_u64;
        let mut terminal_error = None;

        persist_sample_chunks(
            &shared,
            run.run_id,
            samples,
            "保存最终剖析样本",
            &mut stored,
            &mut storage_drops,
            &mut terminal_error,
        );

        assert_eq!(stored, total as u64);
        assert_eq!(storage_drops, 0);
        assert!(terminal_error.is_none());
        let persisted = {
            let guard = shared
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let service = guard.as_ref().expect("service is present");
            service
                .get_profiler_run(run.run_id)
                .unwrap()
                .recv()
                .unwrap()
                .unwrap()
        };
        assert_eq!(persisted.sample_count, total as u64);
        shutdown(&shared);
    }

    #[test]
    fn sample_persist_failure_charges_exact_dropped_count() {
        let unavailable: SharedStorage = Arc::new(Mutex::new(None));
        let samples = vec![
            profile_sample("a", 1, None),
            profile_sample("b", 2, None),
            profile_sample("c", 3, None),
        ];
        let mut stored = 0_u64;
        let mut storage_drops = 0_u64;
        let mut terminal_error = None;

        persist_sample_chunks(
            &unavailable,
            1,
            samples,
            "保存最终剖析样本",
            &mut stored,
            &mut storage_drops,
            &mut terminal_error,
        );

        assert_eq!(stored, 0);
        assert_eq!(storage_drops, 3);
        assert!(
            terminal_error
                .as_deref()
                .is_some_and(|error| error.contains("存储服务不可用"))
        );
    }

    #[test]
    fn stats_json_preserves_counters_storage_drops_and_stop_error() {
        let mut stats = CpuProfilerStats::default();
        stats.sampled_profile_events = 10;
        stats.callback_queue_drops = 2;
        stats.output_queue_drops = 3;
        stats.etw_query_error = Some("query failed".to_owned());

        let value: serde_json::Value = serde_json::from_str(&profiler_stats_json(
            &stats,
            5,
            Some("停止剖析器：shutdown failed"),
        ))
        .unwrap();

        assert_eq!(value["sampled_profile_events"].as_u64(), Some(10));
        assert_eq!(value["callback_queue_drops"].as_u64(), Some(2));
        assert_eq!(value["output_queue_drops"].as_u64(), Some(3));
        assert_eq!(value["storage_dropped_samples"].as_u64(), Some(5));
        assert_eq!(
            value["stop_error"].as_str(),
            Some("停止剖析器：shutdown failed")
        );
        assert_eq!(value["etw_query_error"].as_str(), Some("query failed"));
    }
}
