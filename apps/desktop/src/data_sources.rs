use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use eframe::egui;
use tracelens_collector::{
    BoundedRateWindow, CapabilityState, CollectionPreset, CollectorCapability, CollectorConfig,
    CollectorId, CollectorManager, CollectorMetrics, CollectorStatus, source_catalog,
};
#[cfg(windows)]
use tracelens_metrics::{CollectionStatus, MetricGroup, MetricSource};
#[cfg(windows)]
use tracelens_platform_windows::WindowsMetricSource;
use tracelens_storage::{
    MetricStorageStats, NetworkCollectorLiveStatus, StorageStats, StoredSession,
};

pub enum DataSourcesAction {
    StartPreset,
    StopPreset,
    OpenSystemMonitor,
    OpenFileSystem,
}

struct CapabilityProbeReport {
    capabilities: Vec<CollectorCapability>,
    environment: String,
}

pub struct DataSourcesCenter {
    manager: CollectorManager,
    probe_reply: Option<Receiver<CapabilityProbeReport>>,
    probe_error: Option<String>,
    last_probe_at: Option<SystemTime>,
    environment: Option<String>,
    selected_preset: CollectionPreset,
    deadline: Option<Instant>,
    deadline_stop_etw: bool,
    deadline_stop_metrics: bool,
    last_action: Option<String>,
    next_task_id: u64,
    network_rate_window: Option<BoundedRateWindow>,
    last_network_callback_count: Option<u64>,
}

impl DataSourcesCenter {
    pub fn new() -> Self {
        Self::with_probe(true)
    }

    #[cfg(test)]
    pub fn new_without_probe() -> Self {
        Self::with_probe(false)
    }

    fn with_probe(start_probe: bool) -> Self {
        let mut manager = CollectorManager::default();
        for descriptor in source_catalog() {
            let capability = CollectorCapability {
                collector_id: descriptor.id,
                state: if descriptor.id == CollectorId::ThreadEtw {
                    CapabilityState::Unsupported
                } else {
                    CapabilityState::Degraded
                },
                checked_at: None,
                detail: if descriptor.id == CollectorId::ThreadEtw {
                    "No Thread ETW collector is implemented in the current workspace.".to_owned()
                } else {
                    "Capability probe has not completed.".to_owned()
                },
                administrator_required: None,
            };
            let _ = manager.register(descriptor, capability);
        }
        let mut center = Self {
            manager,
            probe_reply: None,
            probe_error: None,
            last_probe_at: None,
            environment: None,
            selected_preset: CollectionPreset::Standard,
            deadline: None,
            deadline_stop_etw: false,
            deadline_stop_metrics: false,
            last_action: None,
            next_task_id: 1,
            network_rate_window: BoundedRateWindow::new(60).ok(),
            last_network_callback_count: None,
        };
        if start_probe {
            center.request_capability_probe();
        }
        center
    }

    pub fn selected_config(&self) -> CollectorConfig {
        self.selected_preset.config()
    }

    pub fn arm_duration(&mut self, duration: Option<Duration>, stop_etw: bool, stop_metrics: bool) {
        self.deadline = duration.and_then(|value| Instant::now().checked_add(value));
        self.deadline_stop_etw = stop_etw;
        self.deadline_stop_metrics = stop_metrics;
    }

    pub fn take_duration_expired(&mut self) -> Option<(bool, bool)> {
        if self
            .deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            self.deadline = None;
            let stop_sources = (self.deadline_stop_etw, self.deadline_stop_metrics);
            self.deadline_stop_etw = false;
            self.deadline_stop_metrics = false;
            return Some(stop_sources);
        }
        None
    }

    pub fn set_action_message(&mut self, message: impl Into<String>) {
        self.last_action = Some(message.into());
    }

    pub fn begin_sources_start(&mut self, ids: &[CollectorId]) -> Result<(), String> {
        let task_id = self.next_task_id;
        self.next_task_id = self.next_task_id.saturating_add(1);
        let config = self.selected_config();
        let mut started = Vec::new();
        for id in ids {
            if let Err(error) = self.manager.begin_start(*id, task_id, config.clone()) {
                for started_id in started {
                    let _ = self.manager.mark_stopped(started_id);
                }
                return Err(error.to_string());
            }
            started.push(*id);
        }
        Ok(())
    }

    pub fn begin_source_stop(&mut self, id: CollectorId) {
        let _ = self.manager.begin_stop(id);
    }

    pub fn mark_running(&mut self, id: CollectorId) {
        let _ = self
            .manager
            .observe_status(id, CollectorStatus::Running, None);
    }

    pub fn mark_stopped(&mut self, id: CollectorId) {
        let _ = self.manager.mark_stopped(id);
    }

    pub fn update_runtime(
        &mut self,
        active_session: Option<&StoredSession>,
        network: &NetworkCollectorLiveStatus,
        metrics_active: bool,
    ) {
        let live_active = active_session.is_some();
        for id in [CollectorId::ProcessEtw, CollectorId::FileIoEtw] {
            let error = active_session.and_then(|session| session.last_error.clone());
            let current_status = self
                .manager
                .health(id)
                .map(|health| health.status)
                .unwrap_or(CollectorStatus::NotChecked);
            let status = if live_active {
                if error.is_some() {
                    CollectorStatus::Degraded
                } else {
                    CollectorStatus::Running
                }
            } else if matches!(
                current_status,
                CollectorStatus::Starting
                    | CollectorStatus::Stopping
                    | CollectorStatus::PermissionDenied
                    | CollectorStatus::Failed
            ) {
                current_status
            } else {
                CollectorStatus::Stopped
            };
            let _ = self.manager.observe_status(id, status, error);
        }
        let current_network_status = self
            .manager
            .health(CollectorId::NetworkEtw)
            .map(|health| health.status)
            .unwrap_or(CollectorStatus::NotChecked);
        let network_status = if network.running {
            CollectorStatus::Running
        } else if live_active && !network.available {
            CollectorStatus::Degraded
        } else if matches!(
            current_network_status,
            CollectorStatus::Starting
                | CollectorStatus::Stopping
                | CollectorStatus::PermissionDenied
                | CollectorStatus::Failed
        ) {
            current_network_status
        } else {
            CollectorStatus::Stopped
        };
        let _ = self.manager.observe_status(
            CollectorId::NetworkEtw,
            network_status,
            network.last_error.clone(),
        );
        let network_callback_count = network
            .collector
            .kernel_network_callbacks_seen
            .saturating_add(network.collector.tcpip_callbacks_seen);
        if let Some(previous) = self.last_network_callback_count {
            if network_callback_count >= previous {
                if let Some(window) = &mut self.network_rate_window {
                    window.record(SystemTime::now(), network_callback_count - previous);
                }
            } else if let Some(window) = &mut self.network_rate_window {
                window.clear();
            }
        }
        self.last_network_callback_count = Some(network_callback_count);
        let _ = self.manager.record_metrics(
            CollectorId::NetworkEtw,
            CollectorMetrics {
                events_seen: Some(network_callback_count),
                etw_lost_events: Some(u64::from(network.collector.etw_events_lost)),
                queue_dropped_events: Some(network.collector.queue_dropped_events),
                parse_failures: Some(network.collector.decode_errors),
                storage_failures: Some(network.storage.write_errors),
                duplicate_events: None,
                association_failures: None,
                event_rate_per_second: self
                    .network_rate_window
                    .as_ref()
                    .and_then(BoundedRateWindow::rate_per_second),
                last_success_at: if network.running {
                    network.updated_at
                } else {
                    None
                },
            },
        );
        for id in [
            CollectorId::CpuMetrics,
            CollectorId::MemoryMetrics,
            CollectorId::DiskMetrics,
            CollectorId::NetworkInterfaceMetrics,
            CollectorId::GpuMetrics,
        ] {
            let current_status = self
                .manager
                .health(id)
                .map(|health| health.status)
                .unwrap_or(CollectorStatus::NotChecked);
            let _ = self.manager.observe_status(
                id,
                if metrics_active {
                    CollectorStatus::Running
                } else if matches!(
                    current_status,
                    CollectorStatus::Starting
                        | CollectorStatus::Stopping
                        | CollectorStatus::PermissionDenied
                        | CollectorStatus::Failed
                ) {
                    current_status
                } else {
                    CollectorStatus::Stopped
                },
                None,
            );
        }
        let _ =
            self.manager
                .observe_status(CollectorId::UsnJournal, CollectorStatus::Stopped, None);
    }

    pub fn mark_start_error(&mut self, id: CollectorId, message: &str) {
        let upper = message.to_ascii_uppercase();
        let capability = if upper.contains("ACCESS_DENIED")
            || upper.contains("ACCESS DENIED")
            || upper.contains("WIN32 ERROR 5")
        {
            CapabilityState::PermissionDenied
        } else {
            CapabilityState::Error
        };
        let _ = self
            .manager
            .mark_start_failed(id, capability, message.to_owned());
    }

    pub fn poll(&mut self) {
        let Some(reply) = self.probe_reply.take() else {
            return;
        };
        match reply.try_recv() {
            Ok(report) => {
                self.last_probe_at = report
                    .capabilities
                    .iter()
                    .find_map(|entry| entry.checked_at);
                self.environment = Some(report.environment);
                for capability in report.capabilities {
                    let _ = self.manager.set_capability(capability);
                }
                self.probe_error = None;
            }
            Err(TryRecvError::Empty) => self.probe_reply = Some(reply),
            Err(TryRecvError::Disconnected) => {
                self.probe_error =
                    Some("Capability probe worker stopped without a result.".to_owned());
            }
        }
    }

    pub fn request_capability_probe(&mut self) {
        if self.probe_reply.is_some() {
            return;
        }
        let (sender, receiver) = mpsc::sync_channel(1);
        let worker = thread::Builder::new()
            .name("tracelens-capability-probe".to_owned())
            .spawn(move || {
                let _ = sender.send(probe_capabilities());
            });
        match worker {
            Ok(_) => self.probe_reply = Some(receiver),
            Err(error) => self.probe_error = Some(format!("start capability probe: {error}")),
        }
    }

    pub fn render(
        &mut self,
        ui: &mut egui::Ui,
        storage: Option<&StorageStats>,
        metric_storage: Option<&MetricStorageStats>,
        network: Option<&NetworkCollectorLiveStatus>,
        active_session: Option<&StoredSession>,
        metrics_active: bool,
    ) -> Option<DataSourcesAction> {
        let default_network = NetworkCollectorLiveStatus::default();
        self.update_runtime(
            active_session,
            network.unwrap_or(&default_network),
            metrics_active,
        );
        let mut action = None;
        ui.heading("Data Sources");
        ui.label("Collector health and measured data-quality counters. Capability state and lifecycle state are separate.");
        if let Some(environment) = &self.environment {
            ui.label(format!("Host environment · {environment}"));
        }
        ui.add_space(8.0);

        ui.horizontal(|ui| {
            ui.label("Collection preset");
            egui::ComboBox::from_id_salt("data_source_preset")
                .selected_text(self.selected_preset.label())
                .show_ui(ui, |ui| {
                    for preset in CollectionPreset::ALL {
                        ui.selectable_value(&mut self.selected_preset, preset, preset.label());
                    }
                });
            if ui
                .add_enabled(
                    self.probe_reply.is_none(),
                    egui::Button::new("Probe capabilities"),
                )
                .clicked()
            {
                self.request_capability_probe();
            }
            if self.probe_reply.is_some() {
                ui.spinner();
            }
        });

        let config = self.selected_config();
        let provider_count = config
            .enabled_sources
            .iter()
            .filter(|id| {
                matches!(
                    id,
                    CollectorId::ProcessEtw | CollectorId::FileIoEtw | CollectorId::NetworkEtw
                )
            })
            .count();
        ui.label(format!(
            "Preset includes {} data sources · queue capacity {} · metric intervals CPU {}s / memory {}s / disk {}s / network {}s / GPU {}s · duration {} (starts from this page) · metric retention {}",
            config.enabled_sources.len(),
            config.queue_capacity,
            config.sampling.cpu.as_secs(),
            config.sampling.memory.as_secs(),
            config.sampling.disk.as_secs(),
            config.sampling.network.as_secs(),
            config.sampling.gpu.as_secs(),
            config.duration.map_or_else(|| "unlimited".to_owned(), |value| format!("{} min", value.as_secs() / 60)),
            config.history_retention.map_or_else(|| "unchanged".to_owned(), |value| format!("{} days", value.as_secs() / 86_400)),
        ));
        ui.label(format!(
            "Configured sources: {}",
            config
                .enabled_sources
                .iter()
                .map(|id| id.label())
                .collect::<Vec<_>>()
                .join(" · ")
        ));
        if config.enabled_sources.contains(&CollectorId::UsnJournal) {
            ui.label("USN Journal is read-only and on-demand. Selecting or starting a preset does not read, continuously poll, create, or modify the journal.");
        }
        ui.horizontal(|ui| {
            if ui.button("Start selected preset").clicked() {
                action = Some(DataSourcesAction::StartPreset);
            }
            if ui.button("Stop active collectors").clicked() {
                action = Some(DataSourcesAction::StopPreset);
            }
        });
        if provider_count > 0 {
            ui.label("Current runtime starts Process, Kernel FileIo, and Network ETW as one live capture. Individual ETW providers cannot yet be enabled from a preset. The selected bounded collector queue capacity is used for this session.");
        }
        if config.enabled_sources.iter().any(|id| {
            matches!(
                id,
                CollectorId::CpuMetrics
                    | CollectorId::MemoryMetrics
                    | CollectorId::DiskMetrics
                    | CollectorId::NetworkInterfaceMetrics
                    | CollectorId::GpuMetrics
            )
        }) {
            ui.label("Current metric runtime starts the shared CPU, memory, disk, network-interface, and GPU sampling schedule together. Specialized presets change sampling intervals, but cannot yet enable only one metric group.");
        }
        if metrics_active || active_session.is_some() {
            ui.colored_label(
                egui::Color32::from_rgb(84, 204, 137),
                "Collection remains active while navigating between pages.",
            );
        }
        if let Some(message) = &self.last_action {
            ui.label(message);
        }
        if let Some(error) = &self.probe_error {
            ui.colored_label(egui::Color32::from_rgb(230, 95, 95), error);
        }
        if let Some(checked) = self.last_probe_at {
            ui.label(format!(
                "Capability probe completed at {}",
                format_time(checked)
            ));
        }
        ui.add_space(10.0);

        ui.group(|ui| {
            ui.heading("Collector status");
            egui::Grid::new("data_source_rows")
                .num_columns(4)
                .striped(true)
                .show(ui, |ui| {
                    ui.strong("Source");
                    ui.strong("Capability");
                    ui.strong("Status");
                    ui.strong("Source and detail");
                    ui.end_row();
                    for id in CollectorId::ALL {
                        let Some(descriptor) = self.manager.descriptor(id) else {
                            continue;
                        };
                        let capability = self.manager.capability(id);
                        let health = self.manager.health(id);
                        ui.label(id.label());
                        if let Some(capability) = capability {
                            ui.colored_label(
                                capability_color(capability.state),
                                capability.state.as_str(),
                            );
                        } else {
                            ui.label("NOT_CHECKED");
                        }
                        ui.label(health.map_or("Not checked", |value| value.status.as_str()));
                        let details = capability
                            .map(|value| value.detail.as_str())
                            .unwrap_or("Capability information is unavailable.");
                        ui.vertical(|ui| {
                            ui.label(&descriptor.source_description);
                            ui.label(egui::RichText::new(details).small());
                            if let Some(error) =
                                health.and_then(|value| value.last_error.as_deref())
                            {
                                ui.colored_label(egui::Color32::from_rgb(230, 95, 95), error);
                            }
                            if let Some(health) = health {
                                ui.label(format!(
                                    "Automatic recovery · {}",
                                    health.automatic_recovery.as_str()
                                ));
                            }
                        });
                        ui.end_row();
                    }
                });
        });

        ui.add_space(10.0);
        ui.group(|ui| {
            ui.heading("Data quality");
            if let Some(storage) = storage {
                ui.label(format!(
                    "Event storage · submitted {} · persisted {} · dropped {} · write failures {} · write errors {}",
                    storage.submitted_events,
                    storage.persisted_events,
                    storage.dropped_events,
                    storage.write_failed_events,
                    storage.write_errors,
                ));
                if let Some(error) = &storage.last_error {
                    ui.colored_label(egui::Color32::from_rgb(230, 95, 95), format!("Latest storage error · {error}"));
                }
            }
            if let Some(metrics) = metric_storage {
                ui.label(format!(
                    "Metric storage · submitted {} · persisted {} · dropped {} · write failures {} · write errors {}",
                    metrics.submitted_samples,
                    metrics.persisted_samples,
                    metrics.dropped_samples,
                    metrics.write_failed_samples,
                    metrics.write_errors,
                ));
                if let Some(error) = &metrics.last_error {
                    ui.colored_label(egui::Color32::from_rgb(230, 95, 95), format!("Latest metric storage error · {error}"));
                }
            }
            if let Some(network) = network {
                ui.label(format!(
                    "Network ETW · available {} · running {} · ETW lost {} · callback queue dropped {} · decode failures {}",
                    network.available,
                    network.running,
                    network.collector.etw_events_lost,
                    network.collector.queue_dropped_events,
                    network.collector.decode_errors,
                ));
            }
            if let Some(rate) = self
                .manager
                .health(CollectorId::NetworkEtw)
                .and_then(|health| health.metrics.event_rate_per_second)
            {
                ui.label(format!(
                    "Network ETW callback rate · {rate:.1} events/s (observed while this page is rendered)"
                ));
            }
            if let Some(session) = active_session {
                ui.label(format!(
                    "Active Process/FileIo ETW session {} · process events persisted {} · ETW lost {} · ETW log buffers lost {} · real-time buffers lost {} · collector queue drops {} · storage queue drops {} · parse failures {} · callback panics {}",
                    session.session_id,
                    session.event_count,
                    session.etw_events_lost,
                    session.etw_log_buffers_lost,
                    session.etw_realtime_buffers_lost,
                    session.collector_queue_drops,
                    session.storage_queue_drops,
                    session.decode_errors,
                    session.callback_panics,
                ));
                if let Some(error) = &session.last_error {
                    ui.colored_label(
                        egui::Color32::from_rgb(230, 95, 95),
                        format!("Process/FileIo ETW session error · {error}"),
                    );
                }
            }
            ui.label("No composite quality score is calculated.");
            ui.label("Process/FileIo session loss and failure counters are aggregate values and cannot be separated by provider. Per-metric freshness/failure, last successful metric collection time, and current queue depth, end-to-end latency, timestamp anomalies, duplicates, association failures, and complete coverage gaps are not instrumented. They are not inferred from other counters.");
        });

        ui.add_space(8.0);
        ui.horizontal(|ui| {
            if ui.button("Open System Monitor").clicked() {
                action = Some(DataSourcesAction::OpenSystemMonitor);
            }
            if ui.button("Open File System").clicked() {
                action = Some(DataSourcesAction::OpenFileSystem);
            }
        ui.label("Thread ETW remains unsupported. Metric rows indicate the shared sampler task state, not per-group freshness or successful values. GPU and device-specific counters are verified only by actual metric samples.");
        });
        action
    }
}

fn capability_color(state: CapabilityState) -> egui::Color32 {
    match state {
        CapabilityState::Available => egui::Color32::from_rgb(84, 204, 137),
        CapabilityState::Degraded => egui::Color32::from_rgb(232, 180, 65),
        CapabilityState::PermissionDenied => egui::Color32::from_rgb(230, 95, 95),
        CapabilityState::Unavailable | CapabilityState::Unsupported => {
            egui::Color32::from_rgb(156, 163, 175)
        }
        CapabilityState::Error => egui::Color32::from_rgb(230, 95, 95),
    }
}

fn format_time(timestamp: SystemTime) -> String {
    timestamp
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|duration| format!("{}.{:03} UTC", duration.as_secs(), duration.subsec_millis()))
        .unwrap_or_else(|_| "time unavailable".to_owned())
}

fn probe_capabilities() -> CapabilityProbeReport {
    let checked_at = SystemTime::now();
    let mut result = Vec::with_capacity(CollectorId::ALL.len());
    #[cfg(windows)]
    let elevated = tracelens_platform_windows::current_process_token_is_elevated().ok();
    #[cfg(windows)]
    let process_provider = tracelens_platform_windows::etw_provider_registered(
        0x22fb_2cd6_0e7b_422b_a0c7_2fad_1fd0_e716,
    );
    #[cfg(windows)]
    let kernel_network_provider = tracelens_platform_windows::etw_provider_registered(
        0x7dd4_2a49_5329_4832_8dfd_43d9_7915_3a88,
    );
    #[cfg(windows)]
    let tcpip_provider = tracelens_platform_windows::etw_provider_registered(
        0x2f07_e2ee_15db_40f1_90ef_9d7b_a282_188a,
    );
    #[cfg(windows)]
    let metric_capabilities = probe_metric_capabilities();
    #[cfg(windows)]
    let environment = tracelens_platform_windows::windows_environment_info()
        .map(|info| {
            format!(
                "Windows {}.{}.{} · native {} · application {}",
                info.major_version,
                info.minor_version,
                info.build_number,
                info.native_architecture,
                std::env::consts::ARCH
            )
        })
        .unwrap_or_else(|error| {
            format!(
                "Windows · application {} · version probe failed: {error}",
                std::env::consts::ARCH
            )
        });
    #[cfg(not(windows))]
    let environment = format!(
        "{} · application {} · Windows host details unavailable",
        std::env::consts::OS,
        std::env::consts::ARCH
    );

    for id in CollectorId::ALL {
        let (state, detail, administrator_required) = match id {
            CollectorId::ThreadEtw => (
                CapabilityState::Unsupported,
                "No Thread ETW collector is implemented in the current workspace.".to_owned(),
                None,
            ),
            CollectorId::UsnJournal => probe_usn_capability(),
            CollectorId::ProcessEtw => {
                #[cfg(windows)]
                {
                    provider_capability(
                        "Microsoft-Windows-Kernel-Process",
                        process_provider.as_ref().map(|available| *available),
                        elevated,
                    )
                }
                #[cfg(not(windows))]
                {
                    (
                        CapabilityState::Unsupported,
                        "ETW collection is Windows-only.".to_owned(),
                        None,
                    )
                }
            }
            CollectorId::NetworkEtw => {
                #[cfg(windows)]
                {
                    let registration = match (&kernel_network_provider, &tcpip_provider) {
                        (Ok(kernel_network), Ok(tcpip)) => Ok(*kernel_network && *tcpip),
                        (Err(error), _) => Err(error.to_string()),
                        (_, Err(error)) => Err(error.to_string()),
                    };
                    provider_capability(
                        "Microsoft-Windows-Kernel-Network + Microsoft-Windows-TCPIP",
                        registration,
                        elevated,
                    )
                }
                #[cfg(not(windows))]
                {
                    (
                        CapabilityState::Unsupported,
                        "ETW collection is Windows-only.".to_owned(),
                        None,
                    )
                }
            }
            CollectorId::FileIoEtw => {
                #[cfg(windows)]
                {
                    let token_detail = match elevated {
                        Some(true) => "The current process token is elevated.",
                        Some(false) => "The current process token is not elevated.",
                        None => "The current process elevation state could not be read.",
                    };
                    (
                        CapabilityState::Degraded,
                        format!(
                            "{token_detail} FileIo uses a classic Windows kernel logger, so provider catalog registration is not a sufficient availability test. A user-started session is required. P13 recorded access denied for a kernel trace in a non-elevated run."
                        ),
                        None,
                    )
                }
                #[cfg(not(windows))]
                {
                    (
                        CapabilityState::Unsupported,
                        "ETW collection is Windows-only.".to_owned(),
                        None,
                    )
                }
            }
            CollectorId::CpuMetrics
            | CollectorId::MemoryMetrics
            | CollectorId::DiskMetrics
            | CollectorId::NetworkInterfaceMetrics
            | CollectorId::GpuMetrics => {
                #[cfg(windows)]
                {
                    metric_capabilities.get(&id).cloned().unwrap_or_else(|| {
                        (
                            CapabilityState::Error,
                            "Metric source capability probe returned no result.".to_owned(),
                            None,
                        )
                    })
                }
                #[cfg(not(windows))]
                {
                    (
                        CapabilityState::Unsupported,
                        "Windows system metrics are unavailable on this platform.".to_owned(),
                        None,
                    )
                }
            }
        };
        result.push(CollectorCapability {
            collector_id: id,
            state,
            checked_at: Some(checked_at),
            detail,
            administrator_required,
        });
    }
    CapabilityProbeReport {
        capabilities: result,
        environment,
    }
}

#[cfg(windows)]
fn provider_capability(
    label: &str,
    registered: Result<bool, impl std::fmt::Display>,
    elevated: Option<bool>,
) -> (CapabilityState, String, Option<bool>) {
    match registered {
        Ok(true) => {
            let rights = match elevated {
                Some(true) => "current token is elevated",
                Some(false) => "current token is not elevated",
                None => "current token elevation could not be read",
            };
            (
                CapabilityState::Degraded,
                format!(
                    "Provider is registered in the Windows ETW catalog and the {rights}. Registration does not establish session-start or enablement rights. A real session startup was not attempted."
                ),
                None,
            )
        }
        Ok(false) => (
            CapabilityState::Unavailable,
            format!("Provider {label} is not registered in the Windows ETW catalog."),
            None,
        ),
        Err(error) => (
            CapabilityState::Error,
            format!("Could not query the Windows ETW provider catalog for {label}: {error}"),
            None,
        ),
    }
}

#[cfg(windows)]
fn probe_metric_capabilities()
-> std::collections::BTreeMap<CollectorId, (CapabilityState, String, Option<bool>)> {
    let mut source = WindowsMetricSource::new();
    [
        (CollectorId::CpuMetrics, MetricGroup::Cpu),
        (CollectorId::MemoryMetrics, MetricGroup::Memory),
        (CollectorId::DiskMetrics, MetricGroup::Disk),
        (CollectorId::NetworkInterfaceMetrics, MetricGroup::Network),
        (CollectorId::GpuMetrics, MetricGroup::Gpu),
    ]
    .into_iter()
    .map(|(id, group)| {
        let samples = source.sample(group, SystemTime::now());
        let available = samples
            .iter()
            .filter(|sample| {
                matches!(
                    sample.collection_status,
                    CollectionStatus::Available | CollectionStatus::Partial
                )
            })
            .count();
        let unsupported = samples
            .iter()
            .filter(|sample| sample.collection_status == CollectionStatus::Unsupported)
            .count();
        let failed = samples
            .iter()
            .filter(|sample| sample.collection_status == CollectionStatus::Failed)
            .count();
        let unconfirmed = samples
            .iter()
            .filter(|sample| {
                matches!(
                    sample.collection_status,
                    CollectionStatus::FirstSample
                        | CollectionStatus::CounterReset
                        | CollectionStatus::NoData
                )
            })
            .count();
        let state = if available > 0 && failed == 0 && unsupported == 0 {
            CapabilityState::Available
        } else if available > 0 {
            CapabilityState::Degraded
        } else if !samples.is_empty() && unsupported == samples.len() {
            CapabilityState::Unsupported
        } else if failed > 0 {
            CapabilityState::Error
        } else if unconfirmed > 0 {
            CapabilityState::Degraded
        } else {
            CapabilityState::Unavailable
        };
        let detail = format!(
            "One local Windows API/PDH capability sample returned {} records, with {available} available/partial, {unsupported} unsupported, {failed} failed, and {unconfirmed} first-sample/reset/no-data. Values were discarded. This one-shot probe does not verify sustained collection.",
            samples.len(),
        );
        (id, (state, detail, None))
    })
    .collect()
}

#[cfg(windows)]
fn probe_usn_capability() -> (CapabilityState, String, Option<bool>) {
    use tracelens_platform_windows::{UsnJournalErrorKind, list_usn_volumes, query_usn_journal};

    let volumes = match list_usn_volumes() {
        Ok(volumes) => volumes,
        Err(error) => {
            let state = if error.kind == UsnJournalErrorKind::AccessDenied {
                CapabilityState::PermissionDenied
            } else {
                CapabilityState::Error
            };
            return (state, error.to_string(), None);
        }
    };
    let ntfs_roots = volumes
        .iter()
        .filter(|volume| volume.filesystem.eq_ignore_ascii_case("NTFS"))
        .map(|volume| volume.root.clone())
        .collect::<Vec<_>>();
    if ntfs_roots.is_empty() {
        return (
            CapabilityState::Unsupported,
            "No mounted NTFS drive-letter volume was found. The probe did not modify any journal."
                .to_owned(),
            None,
        );
    }
    let mut accessible = Vec::new();
    let mut denied = Vec::new();
    let mut absent = Vec::new();
    let mut other = Vec::new();
    for root in ntfs_roots {
        match query_usn_journal(&root) {
            Ok(info) => accessible.push(format!(
                "{} (journal ID {})",
                info.volume.root, info.journal_id
            )),
            Err(error) => match error.kind {
                UsnJournalErrorKind::AccessDenied => denied.push(root),
                UsnJournalErrorKind::JournalNotPresent => absent.push(root),
                UsnJournalErrorKind::UnsupportedFileSystem => {}
                _ => other.push(format!("{root}: {error}")),
            },
        }
    }
    if !accessible.is_empty() && denied.is_empty() && other.is_empty() {
        return (
            CapabilityState::Available,
            format!(
                "Read-only query succeeded for {} NTFS volume(s): {}. Journal creation/reset is never performed.",
                accessible.len(),
                accessible.join(", ")
            ),
            Some(false),
        );
    }
    if !accessible.is_empty() {
        return (
            CapabilityState::Degraded,
            format!(
                "Some NTFS journals are readable: {}. Permission denied on [{}]. Other failures [{}].",
                accessible.join(", "),
                denied.join(", "),
                other.join("; ")
            ),
            None,
        );
    }
    if !denied.is_empty() {
        return (
            CapabilityState::PermissionDenied,
            format!(
                "Access denied querying the NTFS USN Journal on {}. No journal was changed.",
                denied.join(", ")
            ),
            None,
        );
    }
    if !absent.is_empty() && other.is_empty() {
        return (
            CapabilityState::Unavailable,
            format!(
                "NTFS is present but no active USN Journal was found on {}. TraceLens will not create one.",
                absent.join(", ")
            ),
            None,
        );
    }
    (
        CapabilityState::Error,
        format!("NTFS journal probe failed: {}", other.join("; ")),
        None,
    )
}

#[cfg(test)]
mod tests {
    use super::DataSourcesCenter;
    use std::time::{Duration, Instant};

    #[test]
    fn elapsed_preset_reports_only_the_sources_owned_by_that_start() {
        let mut center = DataSourcesCenter::new_without_probe();
        center.deadline = Some(Instant::now() - Duration::from_millis(1));
        center.deadline_stop_etw = true;
        center.deadline_stop_metrics = false;
        assert_eq!(center.take_duration_expired(), Some((true, false)));
        assert_eq!(center.take_duration_expired(), None);
    }
}

#[cfg(not(windows))]
fn probe_usn_capability() -> (CapabilityState, String, Option<bool>) {
    (
        CapabilityState::Unsupported,
        "NTFS USN Journal access is Windows-only.".to_owned(),
        None,
    )
}
