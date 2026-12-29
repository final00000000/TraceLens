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
const SAMPLE_QUERY_LIMIT: usize = 500;
const RUN_QUERY_LIMIT: usize = 100;
const UI_STATUS_INTERVAL: Duration = Duration::from_millis(500);

#[derive(Debug)]
enum WorkerMessage {
    Started(i64),
    Status {
        stats: CpuProfilerStats,
        stored: u64,
    },
    Finished {
        run_id: i64,
        stats: CpuProfilerStats,
        stored: u64,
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
    latest_stats: CpuProfilerStats,
    worker_control: Option<SyncSender<()>>,
    worker_messages: Option<Receiver<WorkerMessage>>,
    runs_reply: Option<Receiver<Result<Vec<StoredProfilerRun>, tracelens_storage::StorageError>>>,
    runs: Vec<StoredProfilerRun>,
    selected_run_id: Option<i64>,
    samples_reply:
        Option<Receiver<Result<Vec<StoredProfileSample>, tracelens_storage::StorageError>>>,
    samples: Vec<StoredProfileSample>,
    process_filter: String,
    message: Option<String>,
}

impl Default for ProfilerCenter {
    fn default() -> Self {
        Self {
            depth: CpuProfileDepth::Light,
            running: false,
            status: "Idle".to_owned(),
            run_id: None,
            stored_samples: 0,
            latest_stats: CpuProfilerStats::default(),
            worker_control: None,
            worker_messages: None,
            runs_reply: None,
            runs: Vec::new(),
            selected_run_id: None,
            samples_reply: None,
            samples: Vec::new(),
            process_filter: String::new(),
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
                        self.status = "Collecting real Windows ETW samples".to_owned();
                    }
                    Ok(WorkerMessage::Status { stats, stored }) => {
                        self.latest_stats = stats;
                        self.stored_samples = stored;
                    }
                    Ok(WorkerMessage::Finished {
                        run_id,
                        stats,
                        stored,
                    }) => {
                        self.latest_stats = stats;
                        self.stored_samples = stored;
                        self.running = false;
                        self.worker_control = None;
                        self.status = "Stopped and persisted".to_owned();
                        self.selected_run_id = Some(run_id);
                        self.request_runs(storage);
                        self.request_samples(storage, run_id);
                    }
                    Ok(WorkerMessage::Failed(error)) => {
                        self.running = false;
                        self.worker_control = None;
                        self.status = "Failed".to_owned();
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
                            self.status = "Profiler worker stopped unexpectedly".to_owned();
                            self.message = Some(
                                "The worker channel closed before a terminal status was received. Check the persisted run for an interrupted state.".to_owned(),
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
                }
                Ok(Err(error)) => self.message = Some(error.to_string()),
                Err(TryRecvError::Empty) => self.runs_reply = Some(reply),
                Err(TryRecvError::Disconnected) => {
                    self.message = Some("Profiler run query worker stopped".to_owned())
                }
            }
        }
        if let Some(reply) = self.samples_reply.take() {
            match reply.try_recv() {
                Ok(Ok(samples)) => self.samples = samples,
                Ok(Err(error)) => self.message = Some(error.to_string()),
                Err(TryRecvError::Empty) => self.samples_reply = Some(reply),
                Err(TryRecvError::Disconnected) => {
                    self.message = Some("Profiler sample query worker stopped".to_owned())
                }
            }
        }
    }

    pub fn request_runs(&mut self, storage: &SharedStorage) {
        if self.runs_reply.is_some() {
            return;
        }
        let Some(result) = with_service(storage, |service| {
            service.list_profiler_runs(RUN_QUERY_LIMIT)
        }) else {
            return;
        };
        match result {
            Ok(reply) => self.runs_reply = Some(reply),
            Err(error) => self.message = Some(error.to_string()),
        }
    }

    fn request_samples(&mut self, storage: &SharedStorage, run_id: i64) {
        if self.samples_reply.is_some() {
            return;
        }
        let process_id = match self.process_filter.trim() {
            "" => None,
            text => match text.parse::<u32>() {
                Ok(pid) => Some(pid),
                Err(error) => {
                    self.message = Some(format!(
                        "PID filter must be an unsigned 32-bit integer: {error}"
                    ));
                    return;
                }
            },
        };
        let query = ProfileSampleQuery {
            run_id,
            after: None,
            process_id,
            thread_id: None,
            from_qpc_ticks: None,
            through_qpc_ticks: None,
            limit: SAMPLE_QUERY_LIMIT,
        };
        let Some(result) = with_service(storage, |service| service.query_profiler_samples(query))
        else {
            return;
        };
        match result {
            Ok(reply) => self.samples_reply = Some(reply),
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
        self.status = "Starting ETW profiler".to_owned();
        self.message = None;
        self.stored_samples = 0;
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
            self.status = "Failed".to_owned();
            self.message = Some(format!("Could not create profiler worker: {error}"));
        }
    }

    fn stop(&mut self) {
        if let Some(control) = &self.worker_control {
            let _ = control.try_send(());
            self.status = "Stopping ETW session and flushing accepted samples".to_owned();
        }
    }

    pub fn render(&mut self, ui: &mut egui::Ui, storage: &SharedStorage) {
        self.poll(storage);
        ui.heading("Advanced Profiler");
        ui.label("Samples originate from the Windows kernel SampledProfile provider. Deep mode requests ETW StackWalk records in the same session.");
        ui.horizontal_wrapped(|ui| {
            ui.label("Capture mode");
            ui.selectable_value(
                &mut self.depth,
                CpuProfileDepth::Light,
                "Light · instruction pointers",
            );
            ui.selectable_value(
                &mut self.depth,
                CpuProfileDepth::Deep,
                "Deep · request stacks",
            );
            if self.running {
                if ui.button("Stop profiling").clicked() {
                    self.stop();
                }
            } else if ui.button("Start profiling").clicked() {
                self.start(storage.clone());
            }
            if ui.button("Refresh history").clicked() {
                self.request_runs(storage);
            }
        });
        ui.label(format!("Status · {}", self.status));
        ui.small("Sampling frequency is selected by the Windows profile source. TraceLens does not change the machine-wide profile interval.");
        if let Some(message) = &self.message {
            ui.colored_label(egui::Color32::LIGHT_RED, message);
        }

        ui.group(|ui| {
            ui.strong("Sampling quality");
            ui.label(format!(
                "{} samples accepted for storage · callback drops {} · output drops {} · ETW lost events {} · pending-key collisions {}",
                self.stored_samples,
                self.latest_stats.callback_queue_drops + self.latest_stats.callback_disconnected_drops,
                self.latest_stats.output_queue_drops,
                self.latest_stats.etw_loss.map_or_else(|| "unavailable until session stop".to_owned(), |loss| loss.events_lost.to_string()),
                self.latest_stats.pending_key_collisions,
            ));
            ui.small(format!(
                "SampledProfile events {} · StackWalk events {} · unmatched samples {} · unmatched stacks {} · malformed sample events {} · malformed stacks {}",
                self.latest_stats.sampled_profile_events,
                self.latest_stats.stack_walk_events,
                self.latest_stats.unmatched_samples,
                self.latest_stats.unmatched_stack_walks,
                self.latest_stats.malformed_sample_events,
                self.latest_stats.malformed_stack_events,
            ));
            if let Some(error) = &self.latest_stats.etw_query_error {
                ui.small(format!("ETW final counter query unavailable · {error}"));
            }
        });

        ui.horizontal(|ui| {
            ui.label("Stored run");
            let selected = self
                .selected_run_id
                .and_then(|id| self.runs.iter().find(|run| run.run_id == id))
                .map_or_else(
                    || "No profile run".to_owned(),
                    |run| {
                        format!(
                            "{} · {:?} · {} samples",
                            run.name, run.state, run.sample_count
                        )
                    },
                );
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
                                    "{} · {:?} · {} samples",
                                    run.name, run.state, run.sample_count
                                ),
                            )
                            .changed();
                    }
                });
            ui.label("PID");
            changed |= ui
                .add(
                    egui::TextEdit::singleline(&mut self.process_filter)
                        .hint_text("All")
                        .desired_width(100.0),
                )
                .changed();
            if changed {
                self.samples.clear();
                if let Some(run_id) = self.selected_run_id {
                    self.request_samples(storage, run_id);
                }
            }
            if self.runs_reply.is_some() || self.samples_reply.is_some() {
                ui.spinner();
            }
        });

        let complete_stacks = self
            .samples
            .iter()
            .filter(|stored| stored.sample.stack_status == StackStatus::Complete)
            .count();
        let incomplete_stacks = self.samples.len().saturating_sub(complete_stacks);
        ui.label(format!("Showing {} of at most {SAMPLE_QUERY_LIMIT} queried samples · complete stacks {complete_stacks} · missing/truncated/failed stacks {incomplete_stacks}", self.samples.len()));
        if self.samples.len() == SAMPLE_QUERY_LIMIT {
            ui.colored_label(egui::Color32::from_rgb(235, 166, 73), "This bounded query reached its cap. Narrow the run or PID before drawing conclusions.");
        }
        ui.separator();
        ui.strong("Sample detail");
        ui.small("Address records remain useful without symbols. Function names are shown only when a real local PDB resolution is connected to an observed module map.");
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
                                    .map_or_else(|| "unknown".to_owned(), |pid| pid.to_string()),
                                sample.tid
                            ));
                            ui.label(format!(
                                "stack {:?} · symbols {:?}",
                                sample.stack_status, sample.symbol_status
                            ));
                        });
                        ui.label(format!(
                            "Instruction pointer 0x{:X}",
                            sample.instruction_pointer
                        ));
                        if sample.frames.is_empty() {
                            ui.small("No stack addresses were delivered for this sample.");
                        } else {
                            ui.small(format!(
                                "{} stack addresses · {}",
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
        ui.strong("Call tree and Flame Graph");
        ui.label("Rendering is withheld until StackWalk frame ordering is validated against real events on a privileged Windows host. The current host denied ETW session creation, so an order-sensitive graph would be misleading.");
        ui.small("The local DbgHelp resolver is available as a platform API. Automatic sampled-module mapping and end-to-end symbol resolution are not connected yet. Unresolved frames stay as addresses.");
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
        .ok_or_else(|| "storage service is unavailable".to_owned())?
        .map_err(|error| error.to_string())?;
    receiver
        .recv()
        .map_err(|_| "storage worker stopped before replying".to_owned())?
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
        "frequency": "Windows profile-source default, not configured by TraceLens",
    })
    .to_string();
    let run = match wait_service(&storage, |service| {
        service.create_profiler_run(
            "CPU profile",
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
                WorkerMessage::Failed(format!("create profiler run record: {error}")),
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
            let attempted = payload.len() as u64;
            match wait_service(&storage, |service| {
                service.insert_profiler_samples(run_id, payload)
            }) {
                Ok(inserted) => stored = stored.saturating_add(inserted),
                Err(error) => {
                    storage_drops = storage_drops.saturating_add(attempted);
                    terminal_error = Some(format!("persist profile sample batch: {error}"))
                }
            }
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

    let stop_result = profiler
        .take()
        .expect("profiler is present until stop")
        .stop_with_samples();
    match stop_result {
        Ok(result) => {
            batch.extend(result.queued_samples);
            if !batch.is_empty() {
                let attempted = batch.len() as u64;
                match wait_service(&storage, |service| {
                    service.insert_profiler_samples(run_id, batch)
                }) {
                    Ok(inserted) => stored = stored.saturating_add(inserted),
                    Err(error) => {
                        storage_drops = storage_drops.saturating_add(attempted);
                        terminal_error = Some(format!("persist final profile samples: {error}"))
                    }
                }
            }
            let total_drops = result.stats.callback_queue_drops
                + result.stats.callback_disconnected_drops
                + result.stats.output_queue_drops
                + storage_drops;
            let stats_json = serde_json::json!({
                "sampled_profile_events": result.stats.sampled_profile_events,
                "stack_walk_events": result.stats.stack_walk_events,
                "callback_queue_drops": result.stats.callback_queue_drops,
                "callback_disconnected_drops": result.stats.callback_disconnected_drops,
                "output_queue_drops": result.stats.output_queue_drops,
                "storage_dropped_samples": storage_drops,
                "malformed_sample_events": result.stats.malformed_sample_events,
                "malformed_stack_events": result.stats.malformed_stack_events,
                "unmatched_samples": result.stats.unmatched_samples,
                "unmatched_stack_walks": result.stats.unmatched_stack_walks,
                "pending_key_collisions": result.stats.pending_key_collisions,
                "etw_loss": result.stats.etw_loss.map(|loss| serde_json::json!({
                    "events_lost": loss.events_lost,
                    "log_buffers_lost": loss.log_buffers_lost,
                    "realtime_buffers_lost": loss.realtime_buffers_lost,
                })),
                "etw_query_error": result.stats.etw_query_error,
            })
            .to_string();
            let state = if terminal_error.is_some() {
                ProfilerRunState::Failed
            } else {
                ProfilerRunState::Completed
            };
            let finish_result = wait_service(&storage, |service| {
                service.finish_profiler_run(
                    run_id,
                    state,
                    total_drops,
                    stats_json,
                    terminal_error.clone(),
                )
            });
            match finish_result {
                Ok(_) => emit(
                    &messages,
                    WorkerMessage::Finished {
                        run_id,
                        stats: result.stats,
                        stored,
                    },
                ),
                Err(error) => emit(
                    &messages,
                    WorkerMessage::Failed(format!("finalize profiler run: {error}")),
                ),
            }
        }
        Err(error) => {
            let stop_error = format!("stop profiler: {error}");
            let stats_json = serde_json::json!({ "stop_error": stop_error }).to_string();
            let finish_result = wait_service(&storage, |service| {
                service.finish_profiler_run(
                    run_id,
                    ProfilerRunState::Failed,
                    storage_drops,
                    stats_json,
                    Some(stop_error.clone()),
                )
            });
            let message = match finish_result {
                Ok(_) => stop_error,
                Err(finish_error) => {
                    format!("{stop_error}; could not finalize run: {finish_error}")
                }
            };
            emit(&messages, WorkerMessage::Failed(message));
        }
    }
}
