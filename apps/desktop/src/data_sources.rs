use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use eframe::egui::{self, Label};
use tracelens_collector::{
    BoundedRateWindow, CapabilityState, CollectionPreset, CollectorCapability, CollectorConfig,
    CollectorId, CollectorManager, CollectorMetrics, CollectorStatus, RecoveryStatus,
    source_catalog,
};
use tracelens_metrics::{CollectionStatus, MetricType};
#[cfg(windows)]
use tracelens_metrics::{MetricGroup, MetricSource};
#[cfg(windows)]
use tracelens_platform_windows::WindowsMetricSource;
use tracelens_storage::{
    MetricStorageStats, NetworkCollectorLiveStatus, StorageStats, StoredMetricSample, StoredSession,
};

use crate::theme::Palette;
use crate::ui_icons::{IconKind, paint_icon};
use crate::ui_kit::{
    Tone, animated_count, badge, banner, body_small, collapsible, divider, empty_state,
    error_banner, format_count, info_banner, live_dot, loading_state, mono, muted, page_header,
    panel, pill_button, primary_button_icon, secondary_button_icon, section, section_label,
    stat_tile, success_banner,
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

/// Concrete collector ownership recorded when a preset starts a source group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PresetTarget {
    /// The start request was issued this frame; the concrete ID arrives in its reply.
    PendingStart,
    Session(i64),
    MonitorRun(i64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PresetExpiry {
    pub etw: Option<PresetTarget>,
    pub metrics: Option<PresetTarget>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PresetOwnership {
    target: PresetTarget,
    deadline: Option<Instant>,
}

#[derive(Default)]
struct MetricObservation {
    available: usize,
    partial: usize,
    unsupported: usize,
    failed: usize,
    no_data: usize,
    last_error: Option<String>,
}

fn metric_collector_id(metric_type: MetricType) -> Option<CollectorId> {
    match metric_type {
        MetricType::SystemCpuUtilizationPercent
        | MetricType::CpuCoreUtilizationPercent
        | MetricType::ProcessCpuUtilizationPercent
        | MetricType::ProcessCpuTimeNanoseconds
        | MetricType::CpuFrequencyMegahertz
        | MetricType::ContextSwitchesPerSecond => Some(CollectorId::CpuMetrics),
        MetricType::PhysicalMemoryTotalBytes
        | MetricType::PhysicalMemoryUsedBytes
        | MetricType::PhysicalMemoryAvailableBytes
        | MetricType::CommitMemoryUsedBytes
        | MetricType::CommitMemoryLimitBytes
        | MetricType::ProcessWorkingSetBytes
        | MetricType::ProcessPrivateBytes
        | MetricType::ProcessMemoryDeltaBytes => Some(CollectorId::MemoryMetrics),
        MetricType::DiskReadBytesPerSecond
        | MetricType::DiskWriteBytesPerSecond
        | MetricType::DiskReadOperationsPerSecond
        | MetricType::DiskWriteOperationsPerSecond
        | MetricType::DiskAverageReadResponseMilliseconds
        | MetricType::DiskAverageWriteResponseMilliseconds
        | MetricType::DiskQueueLength
        | MetricType::DiskActivePercent
        | MetricType::ProcessIoReadBytesPerSecond
        | MetricType::ProcessIoWriteBytesPerSecond => Some(CollectorId::DiskMetrics),
        MetricType::NetworkDownloadBytesPerSecond
        | MetricType::NetworkUploadBytesPerSecond
        | MetricType::NetworkTotalDownloadBytesPerSecond
        | MetricType::NetworkTotalUploadBytesPerSecond
        | MetricType::TcpConnectionCount
        | MetricType::ProcessTcpConnectionCount => Some(CollectorId::NetworkInterfaceMetrics),
        MetricType::GpuEngineUtilizationPercent
        | MetricType::GpuDedicatedMemoryBytes
        | MetricType::GpuSharedMemoryBytes => Some(CollectorId::GpuMetrics),
        MetricType::TemperatureCelsius | MetricType::PowerWatts => None,
    }
}

pub struct DataSourcesCenter {
    manager: CollectorManager,
    probe_reply: Option<Receiver<CapabilityProbeReport>>,
    probe_error: Option<String>,
    last_probe_at: Option<SystemTime>,
    environment: Option<String>,
    selected_preset: CollectionPreset,
    etw_ownership: Option<PresetOwnership>,
    metrics_ownership: Option<PresetOwnership>,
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
                    "当前工作区尚未实现线程 ETW 采集器。".to_owned()
                } else {
                    "能力探测尚未完成。".to_owned()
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
            etw_ownership: None,
            metrics_ownership: None,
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

    #[cfg(test)]
    pub fn set_selected_preset(&mut self, preset: CollectionPreset) {
        self.selected_preset = preset;
    }

    /// Record that a preset-issued ETW start is pending and owns the optional duration.
    pub fn arm_preset_etw(&mut self, duration: Option<Duration>) {
        self.etw_ownership = Some(PresetOwnership {
            target: PresetTarget::PendingStart,
            deadline: duration.and_then(|value| Instant::now().checked_add(value)),
        });
    }

    /// Record that a preset-issued metric start is pending and owns the optional duration.
    pub fn arm_preset_metrics(&mut self, duration: Option<Duration>) {
        self.metrics_ownership = Some(PresetOwnership {
            target: PresetTarget::PendingStart,
            deadline: duration.and_then(|value| Instant::now().checked_add(value)),
        });
    }

    /// Bind a successful preset ETW start reply to its concrete session ID.
    pub fn bind_preset_etw_session(&mut self, session_id: i64) -> bool {
        let Some(owner) = self.etw_ownership.as_mut() else {
            return false;
        };
        if owner.target != PresetTarget::PendingStart {
            return false;
        }
        owner.target = PresetTarget::Session(session_id);
        true
    }

    /// Bind a successful preset metric start reply to its concrete monitor run ID.
    pub fn bind_preset_metrics_run(&mut self, run_id: i64) -> bool {
        let Some(owner) = self.metrics_ownership.as_mut() else {
            return false;
        };
        if owner.target != PresetTarget::PendingStart {
            return false;
        }
        owner.target = PresetTarget::MonitorRun(run_id);
        true
    }

    pub fn cancel_pending_preset_etw(&mut self) {
        if matches!(
            self.etw_ownership,
            Some(PresetOwnership {
                target: PresetTarget::PendingStart,
                ..
            })
        ) {
            self.etw_ownership = None;
        }
    }

    pub fn cancel_pending_preset_metrics(&mut self) {
        if matches!(
            self.metrics_ownership,
            Some(PresetOwnership {
                target: PresetTarget::PendingStart,
                ..
            })
        ) {
            self.metrics_ownership = None;
        }
    }

    pub fn owned_preset_etw_session_id(&self) -> Option<i64> {
        match self.etw_ownership {
            Some(PresetOwnership {
                target: PresetTarget::Session(session_id),
                ..
            }) => Some(session_id),
            _ => None,
        }
    }

    pub fn owned_preset_metrics_run_id(&self) -> Option<i64> {
        match self.metrics_ownership {
            Some(PresetOwnership {
                target: PresetTarget::MonitorRun(run_id),
                ..
            }) => Some(run_id),
            _ => None,
        }
    }

    /// Clear ETW ownership once its owned session stops, or a pending start is cancelled.
    pub fn clear_preset_etw_if_owned(&mut self, session_id: i64) -> bool {
        let matches = matches!(
            self.etw_ownership,
            Some(PresetOwnership {
                target: PresetTarget::Session(owned),
                ..
            }) if owned == session_id
        ) || matches!(
            self.etw_ownership,
            Some(PresetOwnership {
                target: PresetTarget::PendingStart,
                ..
            })
        );
        if matches {
            self.etw_ownership = None;
        }
        matches
    }

    /// Clear metric ownership once its owned run stops, or a pending start is cancelled.
    pub fn clear_preset_metrics_if_owned(&mut self, run_id: i64) -> bool {
        let matches = matches!(
            self.metrics_ownership,
            Some(PresetOwnership {
                target: PresetTarget::MonitorRun(owned),
                ..
            }) if owned == run_id
        ) || matches!(
            self.metrics_ownership,
            Some(PresetOwnership {
                target: PresetTarget::PendingStart,
                ..
            })
        );
        if matches {
            self.metrics_ownership = None;
        }
        matches
    }

    /// Take expired owned groups so the app can stop only the collector IDs the preset owns.
    pub fn take_expired_preset_sources(&mut self) -> Option<PresetExpiry> {
        let now = Instant::now();
        let etw = if self
            .etw_ownership
            .is_some_and(|owner| owner.deadline.is_some_and(|deadline| now >= deadline))
        {
            self.etw_ownership.take().map(|owner| owner.target)
        } else {
            None
        };
        let metrics = if self
            .metrics_ownership
            .is_some_and(|owner| owner.deadline.is_some_and(|deadline| now >= deadline))
        {
            self.metrics_ownership.take().map(|owner| owner.target)
        } else {
            None
        };
        (etw.is_some() || metrics.is_some()).then_some(PresetExpiry { etw, metrics })
    }

    pub fn action_message(&self) -> Option<&str> {
        self.last_action.as_deref()
    }

    #[cfg(test)]
    pub fn preset_etw_deadline(&self) -> Option<Instant> {
        self.etw_ownership.and_then(|owner| owner.deadline)
    }

    #[cfg(test)]
    pub fn preset_metrics_deadline(&self) -> Option<Instant> {
        self.metrics_ownership.and_then(|owner| owner.deadline)
    }

    #[cfg(test)]
    pub fn expire_preset_etw_for_test(&mut self) {
        if let Some(owner) = self.etw_ownership.as_mut() {
            owner.deadline = Some(Instant::now() - Duration::from_millis(1));
        }
    }

    #[cfg(test)]
    pub fn expire_preset_metrics_for_test(&mut self) {
        if let Some(owner) = self.metrics_ownership.as_mut() {
            owner.deadline = Some(Instant::now() - Duration::from_millis(1));
        }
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

    /// Update metric-source health from persisted samples. Starting a worker
    /// only proves that its thread was created, so groups remain Starting until
    /// their first real observations arrive.
    pub fn update_metric_sample_status(&mut self, samples: &[StoredMetricSample]) {
        let mut observations = std::collections::BTreeMap::<CollectorId, MetricObservation>::new();
        for stored in samples {
            let Some(id) = metric_collector_id(stored.sample.metric_type) else {
                continue;
            };
            let observation = observations.entry(id).or_default();
            match stored.sample.collection_status {
                CollectionStatus::Available => observation.available += 1,
                CollectionStatus::Partial => {
                    observation.available += 1;
                    observation.partial += 1;
                }
                CollectionStatus::Unsupported => observation.unsupported += 1,
                CollectionStatus::Failed => observation.failed += 1,
                CollectionStatus::FirstSample
                | CollectionStatus::CounterReset
                | CollectionStatus::NoData => observation.no_data += 1,
            }
            if observation.last_error.is_none() {
                observation.last_error = stored.sample.error_message.clone();
            }
        }

        for (id, observation) in observations {
            let (status, capability, detail, error) = if observation.available > 0 {
                let degraded = observation.partial > 0
                    || observation.unsupported > 0
                    || observation.failed > 0;
                (
                    if degraded {
                        CollectorStatus::Degraded
                    } else {
                        CollectorStatus::Running
                    },
                    if degraded {
                        CapabilityState::Degraded
                    } else {
                        CapabilityState::Available
                    },
                    format!(
                        "已收到 {} 个真实指标样本{}。",
                        observation.available,
                        if degraded {
                            "，部分指标不可用"
                        } else {
                            ""
                        }
                    ),
                    observation.last_error,
                )
            } else if observation.failed > 0 {
                (
                    CollectorStatus::Failed,
                    CapabilityState::Error,
                    "采样已执行，但没有获得有效指标值。".to_owned(),
                    observation.last_error,
                )
            } else if observation.unsupported > 0 {
                (
                    CollectorStatus::Degraded,
                    CapabilityState::Unsupported,
                    "此设备或 Windows 数据源不提供该类指标。".to_owned(),
                    observation.last_error,
                )
            } else {
                (
                    CollectorStatus::Degraded,
                    CapabilityState::Degraded,
                    format!(
                        "采样已执行 {} 次，等待计数器产生有效数据。",
                        observation.no_data
                    ),
                    observation.last_error,
                )
            };
            let administrator_required = self
                .manager
                .capability(id)
                .and_then(|capability| capability.administrator_required);
            let _ = self.manager.set_capability(CollectorCapability {
                collector_id: id,
                state: capability,
                checked_at: Some(SystemTime::now()),
                detail,
                administrator_required,
            });
            let _ = self.manager.observe_status(id, status, error);
        }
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
                    match current_status {
                        CollectorStatus::NotChecked | CollectorStatus::Stopped => {
                            CollectorStatus::Starting
                        }
                        status => status,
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
                self.probe_error = Some("能力探测工作线程已停止且未返回结果。".to_owned());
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
            Err(error) => self.probe_error = Some(format!("启动能力探测失败：{error}")),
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
        let palette = Palette::for_ui(ui);
        let mut action = None;
        let network_running = network.is_some_and(|status| status.running);
        let live_active = metrics_active || active_session.is_some() || network_running;

        let _ = page_header(
            ui,
            "数据源",
            "采集器健康状态与实测数据质量计数器。能力状态与生命周期状态相互独立。",
            |ui| {
                if primary_button_icon(ui, IconKind::Play, "开始所选预设").clicked() {
                    action = Some(DataSourcesAction::StartPreset);
                }
            },
        );

        if let Some(environment) = &self.environment {
            ui.horizontal_wrapped(|ui| {
                let _ = paint_icon(ui, IconKind::SystemMonitor, 14.0, palette.text_muted);
                ui.add(Label::new(muted(format!("主机环境 · {environment}"))).wrap());
            });
            ui.add_space(8.0);
        }

        let _ = panel(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.add(Label::new(section_label("采集预设")));
                if live_active {
                    let _ = live_dot(ui, true, false);
                    let _ = badge(ui, "采集进行中", Tone::Success);
                } else {
                    let _ = badge(ui, "空闲", Tone::Neutral);
                }
            });
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                for preset in CollectionPreset::ALL {
                    if pill_button(ui, preset_label(preset), self.selected_preset == preset)
                        .clicked()
                    {
                        self.selected_preset = preset;
                    }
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
            let has_metric_sources = config.enabled_sources.iter().any(|id| {
                matches!(
                    id,
                    CollectorId::CpuMetrics
                        | CollectorId::MemoryMetrics
                        | CollectorId::DiskMetrics
                        | CollectorId::NetworkInterfaceMetrics
                        | CollectorId::GpuMetrics
                )
            });

            ui.add_space(10.0);
            ui.add(
                Label::new(
                    body_small(format!(
                        "预设包含 {} 个数据源 · 队列容量 {} · 指标间隔 CPU {}s / 内存 {}s / 磁盘 {}s / 网络 {}s / GPU {}s · 时长 {}（从此页面开始） · 指标保留 {}",
                        config.enabled_sources.len(),
                        config.queue_capacity,
                        config.sampling.cpu.as_secs(),
                        config.sampling.memory.as_secs(),
                        config.sampling.disk.as_secs(),
                        config.sampling.network.as_secs(),
                        config.sampling.gpu.as_secs(),
                        config.duration.map_or_else(|| "不限".to_owned(), |value| format!("{} 分钟", value.as_secs() / 60)),
                        config.history_retention.map_or_else(|| "保持不变".to_owned(), |value| format!("{} 天", value.as_secs() / 86_400)),
                    ))
                    .color(palette.text_secondary),
                )
                .wrap(),
            );
            ui.add_space(4.0);
            ui.add(
                Label::new(
                    muted(format!(
                        "已配置的数据源：{}",
                        config
                            .enabled_sources
                            .iter()
                            .map(|id| collector_label(*id))
                            .collect::<Vec<_>>()
                            .join(" · ")
                    ))
                    .color(palette.text_secondary),
                )
                .wrap(),
            );
            if config.enabled_sources.contains(&CollectorId::UsnJournal) {
                ui.add_space(8.0);
                let _ = info_banner(
                    ui,
                    "USN 日志为只读且按需访问。选择或启动预设不会读取、持续轮询、创建或修改该日志。",
                );
            }

            ui.add_space(12.0);
            ui.horizontal_wrapped(|ui| {
                if secondary_button_icon(ui, IconKind::Stop, "停止活动采集器").clicked() {
                    action = Some(DataSourcesAction::StopPreset);
                }
                let probing = self.probe_reply.is_some();
                let probe_label = if probing {
                    "探测中…"
                } else {
                    "探测能力"
                };
                let probe_clicked = ui
                    .add_enabled_ui(!probing, |ui| {
                        secondary_button_icon(ui, IconKind::Refresh, probe_label)
                    })
                    .inner
                    .clicked();
                if probe_clicked {
                    self.request_capability_probe();
                }
                if let Some(checked) = self.last_probe_at {
                    ui.add(Label::new(muted(format!(
                        "能力探测完成于 {}",
                        format_time(checked)
                    ))));
                }
            });
            if live_active {
                ui.add_space(10.0);
                let _ = success_banner(ui, "在页面间导航时采集仍保持活动。");
            }
            if provider_count > 0 || has_metric_sources {
                ui.add_space(8.0);
                let _ = collapsible(
                    ui,
                    "data_sources_runtime_notes",
                    "运行时边界说明",
                    false,
                    |ui| {
                        if provider_count > 0 {
                            ui.add(
                                Label::new(
                                    body_small("当前运行时将进程、内核 FileIo 与网络 ETW 作为一个实时采集整体启动。目前尚无法从预设中单独启用各个 ETW 提供程序。本次会话使用所选的有界采集器队列容量。")
                                        .color(palette.text_secondary),
                                )
                                .wrap(),
                            );
                        }
                        if provider_count > 0 && has_metric_sources {
                            ui.add_space(6.0);
                        }
                        if has_metric_sources {
                            ui.add(
                                Label::new(
                                    body_small("当前指标运行时统一启动共享的 CPU、内存、磁盘、网络接口与 GPU 采样计划。专用预设可调整采样间隔，但目前尚无法只启用单个指标组。")
                                        .color(palette.text_secondary),
                                )
                                .wrap(),
                            );
                        }
                    },
                );
            }
        });

        if let Some(error) = &self.probe_error {
            let _ = error_banner(ui, error);
            ui.add_space(8.0);
        }
        if let Some(message) = &self.last_action {
            let _ = banner(ui, action_message_tone(message), message);
            ui.add_space(8.0);
        }

        let _ = section(ui, "采集器状态", |ui| {
            if self.probe_reply.is_some() && self.last_probe_at.is_none() {
                let _ = loading_state(ui, "正在探测采集能力…");
                ui.add_space(8.0);
            }
            let _ = panel(ui, |ui| {
                ui.set_min_width(ui.available_width());
                render_collector_group(
                    ui,
                    &self.manager,
                    "ETW 采集器",
                    &[
                        CollectorId::ProcessEtw,
                        CollectorId::ThreadEtw,
                        CollectorId::FileIoEtw,
                        CollectorId::NetworkEtw,
                    ],
                );
                render_collector_group(
                    ui,
                    &self.manager,
                    "系统指标",
                    &[
                        CollectorId::CpuMetrics,
                        CollectorId::MemoryMetrics,
                        CollectorId::DiskMetrics,
                        CollectorId::NetworkInterfaceMetrics,
                        CollectorId::GpuMetrics,
                    ],
                );
                render_collector_group(ui, &self.manager, "按需来源", &[CollectorId::UsnJournal]);
            });
        });

        let _ = section(ui, "数据质量", |ui| {
            if storage.is_none()
                && metric_storage.is_none()
                && network.is_none()
                && active_session.is_none()
            {
                let _ = empty_state(
                    ui,
                    IconKind::Database,
                    "暂无质量数据",
                    "尚未加载存储统计、网络 ETW 或活动会话。",
                );
            }

            if let Some(storage) = storage {
                let persisted = quality_count(ui, "event_persisted", storage.persisted_events);
                let dropped = quality_count(ui, "event_dropped", storage.dropped_events);
                let write_failed =
                    quality_count(ui, "event_write_failed", storage.write_failed_events);
                ui.horizontal_wrapped(|ui| {
                    ui.add(Label::new(section_label("事件存储")));
                    ui.add(Label::new(
                        muted(format!(
                            "已提交 {} · 写入错误 {}",
                            format_count(storage.submitted_events),
                            format_count(storage.write_errors)
                        ))
                        .color(palette.text_secondary),
                    ));
                });
                ui.add_space(8.0);
                ui.columns(3, |columns| {
                    let _ = stat_tile(
                        &mut columns[0],
                        "已持久化",
                        persisted,
                        "事件已写入本地存储",
                        Tone::Accent,
                    );
                    let _ = stat_tile(
                        &mut columns[1],
                        "已丢弃",
                        dropped,
                        "未能持久化的事件",
                        if storage.dropped_events > 0 {
                            Tone::Warning
                        } else {
                            Tone::Neutral
                        },
                    );
                    let _ = stat_tile(
                        &mut columns[2],
                        "写入失败",
                        write_failed,
                        "写入存储失败的事件",
                        if storage.write_failed_events > 0 {
                            Tone::Danger
                        } else {
                            Tone::Neutral
                        },
                    );
                });
                if let Some(error) = &storage.last_error {
                    ui.add_space(8.0);
                    let _ = error_banner(ui, format!("最新存储错误 · {error}"));
                }
                ui.add_space(12.0);
            }

            if let Some(metrics) = metric_storage {
                let persisted = quality_count(ui, "metric_persisted", metrics.persisted_samples);
                let dropped = quality_count(ui, "metric_dropped", metrics.dropped_samples);
                let write_failed =
                    quality_count(ui, "metric_write_failed", metrics.write_failed_samples);
                ui.horizontal_wrapped(|ui| {
                    ui.add(Label::new(section_label("指标存储")));
                    ui.add(Label::new(
                        muted(format!(
                            "已提交 {} · 写入错误 {}",
                            format_count(metrics.submitted_samples),
                            format_count(metrics.write_errors)
                        ))
                        .color(palette.text_secondary),
                    ));
                });
                ui.add_space(8.0);
                ui.columns(3, |columns| {
                    let _ = stat_tile(
                        &mut columns[0],
                        "已持久化",
                        persisted,
                        "指标样本已写入本地存储",
                        Tone::Accent,
                    );
                    let _ = stat_tile(
                        &mut columns[1],
                        "已丢弃",
                        dropped,
                        "未能持久化的指标样本",
                        if metrics.dropped_samples > 0 {
                            Tone::Warning
                        } else {
                            Tone::Neutral
                        },
                    );
                    let _ = stat_tile(
                        &mut columns[2],
                        "写入失败",
                        write_failed,
                        "写入存储失败的指标样本",
                        if metrics.write_failed_samples > 0 {
                            Tone::Danger
                        } else {
                            Tone::Neutral
                        },
                    );
                });
                if let Some(error) = &metrics.last_error {
                    ui.add_space(8.0);
                    let _ = error_banner(ui, format!("最新指标存储错误 · {error}"));
                }
                ui.add_space(12.0);
            }

            if let Some(network) = network {
                let etw_lost = quality_count(
                    ui,
                    "network_etw_lost",
                    u64::from(network.collector.etw_events_lost),
                );
                let queue_dropped = quality_count(
                    ui,
                    "network_queue_dropped",
                    network.collector.queue_dropped_events,
                );
                let decode_errors =
                    quality_count(ui, "network_decode_errors", network.collector.decode_errors);
                ui.horizontal_wrapped(|ui| {
                    ui.add(Label::new(section_label("网络 ETW")));
                    let _ = badge(
                        ui,
                        if network.available {
                            "可用"
                        } else {
                            "不可用"
                        },
                        if network.available {
                            Tone::Success
                        } else {
                            Tone::Warning
                        },
                    );
                    let _ = badge(
                        ui,
                        if network.running {
                            "运行中"
                        } else {
                            "未运行"
                        },
                        if network.running {
                            Tone::Success
                        } else {
                            Tone::Neutral
                        },
                    );
                });
                ui.add_space(8.0);
                ui.columns(3, |columns| {
                    let _ = stat_tile(
                        &mut columns[0],
                        "ETW 丢失",
                        etw_lost,
                        "ETW 提供程序报告的丢失事件",
                        if u64::from(network.collector.etw_events_lost) > 0 {
                            Tone::Warning
                        } else {
                            Tone::Neutral
                        },
                    );
                    let _ = stat_tile(
                        &mut columns[1],
                        "回调队列丢弃",
                        queue_dropped,
                        "回调队列丢弃的事件",
                        if network.collector.queue_dropped_events > 0 {
                            Tone::Warning
                        } else {
                            Tone::Neutral
                        },
                    );
                    let _ = stat_tile(
                        &mut columns[2],
                        "解码失败",
                        decode_errors,
                        "网络事件解码失败",
                        if network.collector.decode_errors > 0 {
                            Tone::Warning
                        } else {
                            Tone::Neutral
                        },
                    );
                });
                if let Some(rate) = self
                    .manager
                    .health(CollectorId::NetworkEtw)
                    .and_then(|health| health.metrics.event_rate_per_second)
                {
                    ui.add_space(8.0);
                    ui.add(Label::new(
                        muted(format!(
                            "网络 ETW 回调速率 · {rate:.1} 事件/s（仅在此页面渲染时观测）"
                        ))
                        .color(palette.text_secondary),
                    ));
                }
                ui.add_space(12.0);
            }

            if let Some(session) = active_session {
                let persisted = quality_count(ui, "session_persisted", session.event_count);
                let etw_lost = quality_count(ui, "session_etw_lost", session.etw_events_lost);
                let collector_drops =
                    quality_count(ui, "session_collector_drops", session.collector_queue_drops);
                ui.horizontal_wrapped(|ui| {
                    ui.add(Label::new(section_label("活动 Process/FileIo ETW 会话")));
                    ui.add(Label::new(
                        mono(format!("#{}", session.session_id)).color(palette.text),
                    ));
                    let _ = badge(ui, "录制中", Tone::Success);
                });
                ui.add_space(8.0);
                ui.columns(3, |columns| {
                    let _ = stat_tile(
                        &mut columns[0],
                        "已持久化进程事件",
                        persisted,
                        "活动会话已持久化的进程事件",
                        Tone::Accent,
                    );
                    let _ = stat_tile(
                        &mut columns[1],
                        "ETW 丢失",
                        etw_lost,
                        "活动会话的 ETW 丢失事件",
                        if session.etw_events_lost > 0 {
                            Tone::Warning
                        } else {
                            Tone::Neutral
                        },
                    );
                    let _ = stat_tile(
                        &mut columns[2],
                        "采集器队列丢弃",
                        collector_drops,
                        "活动会话采集器队列丢弃",
                        if session.collector_queue_drops > 0 {
                            Tone::Warning
                        } else {
                            Tone::Neutral
                        },
                    );
                });
                ui.add_space(8.0);
                ui.add(
                    Label::new(
                        muted(format!(
                            "ETW 日志缓冲区丢失 {} · 实时缓冲区丢失 {} · 存储队列丢弃 {} · 解析失败 {} · 回调 panic {}",
                            format_count(session.etw_log_buffers_lost),
                            format_count(session.etw_realtime_buffers_lost),
                            format_count(session.storage_queue_drops),
                            format_count(session.decode_errors),
                            format_count(session.callback_panics),
                        ))
                        .color(palette.text_secondary),
                    )
                    .wrap(),
                );
                if let Some(error) = &session.last_error {
                    ui.add_space(8.0);
                    let _ = error_banner(ui, format!("Process/FileIo ETW 会话错误 · {error}"));
                }
                ui.add_space(12.0);
            }

            let _ = divider(ui);
            ui.add(
                Label::new(body_small("不计算综合质量分数。").color(palette.text_secondary)).wrap(),
            );
            ui.add_space(4.0);
            ui.add(
                Label::new(
                    muted("Process/FileIo 会话的丢失与失败计数器为汇总值，无法按提供程序拆分。按指标的新鲜度/失败情况、最近一次成功指标采集时间，以及当前队列深度、端到端延迟、时间戳异常、重复、关联失败和完整覆盖缺口均未插桩，也不会从其他计数器推断。")
                        .color(palette.text_muted),
                )
                .wrap(),
            );
        });

        ui.horizontal_wrapped(|ui| {
            if secondary_button_icon(ui, IconKind::SystemMonitor, "打开系统监控").clicked() {
                action = Some(DataSourcesAction::OpenSystemMonitor);
            }
            if secondary_button_icon(ui, IconKind::FileSystem, "打开文件系统").clicked() {
                action = Some(DataSourcesAction::OpenFileSystem);
            }
        });
        ui.add_space(8.0);
        ui.add(
            Label::new(
                muted("线程 ETW 仍不受支持。指标行表示共享采样任务的状态，而非各组的新鲜度或成功值。GPU 与设备专属计数器仅通过实际指标样本验证。")
                    .color(palette.text_muted),
            )
            .wrap(),
        );
        action
    }
}

fn collector_label(id: CollectorId) -> &'static str {
    match id {
        CollectorId::ProcessEtw => "进程 ETW",
        CollectorId::ThreadEtw => "线程 ETW",
        CollectorId::FileIoEtw => "内核 FileIo",
        CollectorId::NetworkEtw => "网络 ETW（Kernel Network + TCPIP）",
        CollectorId::CpuMetrics => "CPU 指标",
        CollectorId::MemoryMetrics => "内存指标",
        CollectorId::DiskMetrics => "磁盘指标",
        CollectorId::NetworkInterfaceMetrics => "网络接口指标",
        CollectorId::GpuMetrics => "GPU 指标",
        CollectorId::UsnJournal => "NTFS USN 日志",
    }
}

fn source_description_label(id: CollectorId) -> &'static str {
    match id {
        CollectorId::ProcessEtw => "内核进程提供程序",
        CollectorId::ThreadEtw => "线程提供程序尚无已实现的采集器",
        CollectorId::FileIoEtw => "内核 FileIo 与 DiskIo 提供程序",
        CollectorId::NetworkEtw => "Microsoft-Windows-Kernel-Network 与 Microsoft-Windows-TCPIP",
        CollectorId::CpuMetrics => "GetSystemTimes 与 PDH 处理器计数器",
        CollectorId::MemoryMetrics => "GetPerformanceInfo 与进程内存 API",
        CollectorId::DiskMetrics => "PDH PhysicalDisk 与 LogicalDisk 计数器",
        CollectorId::NetworkInterfaceMetrics => "IP Helper 接口计数器",
        CollectorId::GpuMetrics => "驱动程序公开时的 PDH GPU 计数器",
        CollectorId::UsnJournal => "有界只读 NTFS USN 查询",
    }
}

fn preset_label(preset: CollectionPreset) -> &'static str {
    match preset {
        CollectionPreset::Lightweight => "轻量监控",
        CollectionPreset::Standard => "标准监控",
        CollectionPreset::DeepDiagnostics => "深度诊断",
        CollectionPreset::CpuAnalysis => "CPU 分析",
        CollectionPreset::DiskAnalysis => "磁盘分析",
        CollectionPreset::NetworkAnalysis => "网络分析",
        CollectionPreset::FileSystemAnalysis => "文件系统分析",
    }
}

fn capability_state_label(state: CapabilityState) -> &'static str {
    match state {
        CapabilityState::Available => "可用",
        CapabilityState::Unavailable => "不可用",
        CapabilityState::Unsupported => "不支持",
        CapabilityState::PermissionDenied => "权限被拒绝",
        CapabilityState::Degraded => "降级",
        CapabilityState::Error => "错误",
    }
}

fn collector_status_label(status: CollectorStatus) -> &'static str {
    match status {
        CollectorStatus::NotChecked => "未检查",
        CollectorStatus::Stopped => "已停止",
        CollectorStatus::Starting => "启动中",
        CollectorStatus::Running => "运行中",
        CollectorStatus::Stopping => "停止中",
        CollectorStatus::Degraded => "降级",
        CollectorStatus::PermissionDenied => "权限被拒绝",
        CollectorStatus::Failed => "失败",
    }
}

fn recovery_label(status: RecoveryStatus) -> &'static str {
    match status {
        RecoveryStatus::NotConfigured => "未配置",
        RecoveryStatus::Idle => "空闲",
        RecoveryStatus::Recovering => "恢复中",
        RecoveryStatus::Recovered => "已恢复",
        RecoveryStatus::Failed => "失败",
    }
}

fn capability_tone(state: CapabilityState) -> Tone {
    match state {
        CapabilityState::Available => Tone::Success,
        CapabilityState::Degraded => Tone::Warning,
        CapabilityState::PermissionDenied | CapabilityState::Error => Tone::Danger,
        CapabilityState::Unavailable | CapabilityState::Unsupported => Tone::Neutral,
    }
}

fn collector_status_tone(status: CollectorStatus) -> Tone {
    match status {
        CollectorStatus::Running => Tone::Success,
        CollectorStatus::Starting | CollectorStatus::Stopping => Tone::Accent,
        CollectorStatus::Degraded => Tone::Warning,
        CollectorStatus::PermissionDenied | CollectorStatus::Failed => Tone::Danger,
        CollectorStatus::NotChecked | CollectorStatus::Stopped => Tone::Neutral,
    }
}

fn action_message_tone(message: &str) -> Tone {
    if message.contains("无法")
        || message.contains("失败")
        || message.contains("错误")
        || message.contains("未")
    {
        Tone::Warning
    } else {
        Tone::Accent
    }
}

fn quality_count(ui: &egui::Ui, key: &'static str, value: u64) -> String {
    animated_count(
        ui,
        ui.make_persistent_id(("data_sources.quality", key)),
        value,
    )
}

fn render_collector_group(
    ui: &mut egui::Ui,
    manager: &CollectorManager,
    title: &str,
    ids: &[CollectorId],
) {
    let present: Vec<CollectorId> = ids
        .iter()
        .copied()
        .filter(|id| manager.descriptor(*id).is_some())
        .collect();
    if present.is_empty() {
        return;
    }
    ui.add(Label::new(section_label(title)));
    ui.add_space(6.0);
    for (index, id) in present.into_iter().enumerate() {
        if index > 0 {
            ui.add_space(6.0);
            ui.separator();
            ui.add_space(6.0);
        }
        render_collector_row(ui, manager, id);
    }
    ui.add_space(12.0);
}

fn render_collector_row(ui: &mut egui::Ui, manager: &CollectorManager, id: CollectorId) {
    let palette = Palette::for_ui(ui);
    let capability = manager.capability(id);
    let health = manager.health(id);
    ui.horizontal_wrapped(|ui| {
        ui.add(Label::new(
            body_small(collector_label(id)).color(palette.text),
        ));
        match capability {
            Some(capability) => {
                let _ = badge(
                    ui,
                    capability_state_label(capability.state),
                    capability_tone(capability.state),
                );
            }
            None => {
                let _ = badge(ui, "未检查", Tone::Neutral);
            }
        }
        let status = health.map_or(CollectorStatus::NotChecked, |value| value.status);
        let _ = badge(
            ui,
            collector_status_label(status),
            collector_status_tone(status),
        );
        if let Some(health) = health {
            ui.add(Label::new(
                muted(format!(
                    "自动恢复 · {}",
                    recovery_label(health.automatic_recovery)
                ))
                .color(palette.text_muted),
            ));
        }
    });
    ui.add_space(2.0);
    ui.add(Label::new(muted(source_description_label(id)).color(palette.text_secondary)).wrap());
    let details = capability
        .map(|value| value.detail.as_str())
        .unwrap_or("能力信息不可用。");
    ui.add(Label::new(muted(details).color(palette.text_muted)).wrap());
    if let Some(error) = health.and_then(|value| value.last_error.as_deref()) {
        ui.add_space(2.0);
        ui.horizontal_wrapped(|ui| {
            let _ = paint_icon(ui, IconKind::Warning, 14.0, palette.danger);
            ui.add(Label::new(body_small(error).color(palette.danger)).wrap());
        });
    }
}

fn format_time(timestamp: SystemTime) -> String {
    timestamp
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|duration| format!("{}.{:03} UTC", duration.as_secs(), duration.subsec_millis()))
        .unwrap_or_else(|_| "时间不可用".to_owned())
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
                "Windows {}.{}.{} · 原生架构 {} · 应用 {}",
                info.major_version,
                info.minor_version,
                info.build_number,
                info.native_architecture,
                std::env::consts::ARCH
            )
        })
        .unwrap_or_else(|error| {
            format!(
                "Windows · 应用 {} · 版本探测失败：{error}",
                std::env::consts::ARCH
            )
        });
    #[cfg(not(windows))]
    let environment = format!(
        "{} · 应用 {} · Windows 主机详情不可用",
        std::env::consts::OS,
        std::env::consts::ARCH
    );

    for id in CollectorId::ALL {
        let (state, detail, administrator_required) = match id {
            CollectorId::ThreadEtw => (
                CapabilityState::Unsupported,
                "当前工作区尚未实现线程 ETW 采集器。".to_owned(),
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
                        "ETW 采集仅支持 Windows。".to_owned(),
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
                        "ETW 采集仅支持 Windows。".to_owned(),
                        None,
                    )
                }
            }
            CollectorId::FileIoEtw => {
                #[cfg(windows)]
                {
                    let token_detail = match elevated {
                        Some(true) => "当前进程令牌已提升。",
                        Some(false) => "当前进程令牌未提升。",
                        None => "无法读取当前进程的提升状态。",
                    };
                    (
                        CapabilityState::Degraded,
                        format!(
                            "{token_detail} FileIo 使用传统的 Windows 内核记录器，因此提供程序目录注册不足以作为可用性测试。需要由用户启动会话。P13 记录了非提升运行中内核跟踪的访问被拒绝。"
                        ),
                        None,
                    )
                }
                #[cfg(not(windows))]
                {
                    (
                        CapabilityState::Unsupported,
                        "ETW 采集仅支持 Windows。".to_owned(),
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
                            "指标源能力探测未返回结果。".to_owned(),
                            None,
                        )
                    })
                }
                #[cfg(not(windows))]
                {
                    (
                        CapabilityState::Unsupported,
                        "此平台无法使用 Windows 系统指标。".to_owned(),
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
                Some(true) => "当前令牌已提升",
                Some(false) => "当前令牌未提升",
                None => "当前令牌提升状态未知",
            };
            (
                CapabilityState::Degraded,
                format!(
                    "提供程序已在 Windows ETW 目录中注册，且{rights}。注册并不代表具备会话启动或启用权限。尚未尝试真实会话启动。"
                ),
                None,
            )
        }
        Ok(false) => (
            CapabilityState::Unavailable,
            format!("提供程序 {label} 未在 Windows ETW 目录中注册。"),
            None,
        ),
        Err(error) => (
            CapabilityState::Error,
            format!("无法查询 Windows ETW 提供程序目录（{label}）：{error}"),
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
            "一次本地 Windows API/PDH 能力采样返回了 {} 条记录，其中 {available} 条可用/部分可用、{unsupported} 条不支持、{failed} 条失败、{unconfirmed} 条为首样本/重置/无数据。采样值已丢弃。此次一次性探测不验证持续采集。",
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
            "未找到已挂载的 NTFS 盘符卷。探测未修改任何日志。".to_owned(),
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
                "{}（日志 ID {}）",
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
                "已对 {} 个 NTFS 卷成功执行只读查询：{}。始终不会创建或重置日志。",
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
                "部分 NTFS 日志可读：{}。以下卷权限被拒绝 [{}]。其他失败 [{}]。",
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
                "查询 {} 上的 NTFS USN 日志时访问被拒绝。未更改任何日志。",
                denied.join(", ")
            ),
            None,
        );
    }
    if !absent.is_empty() && other.is_empty() {
        return (
            CapabilityState::Unavailable,
            format!(
                "存在 NTFS，但未在 {} 上找到活动的 USN 日志。TraceLens 不会创建日志。",
                absent.join(", ")
            ),
            None,
        );
    }
    (
        CapabilityState::Error,
        format!("NTFS 日志探测失败：{}", other.join("; ")),
        None,
    )
}

#[cfg(test)]
mod tests {
    use super::DataSourcesCenter;
    use std::time::{Duration, SystemTime};

    #[test]
    fn metric_groups_wait_for_real_samples_and_keep_unsupported_hardware_visible() {
        use super::{CapabilityState, CollectorId, CollectorStatus};
        use tracelens_metrics::{CollectionStatus, MetricSample, MetricType};
        use tracelens_storage::StoredMetricSample;

        let mut center = DataSourcesCenter::new_without_probe();
        let network = super::NetworkCollectorLiveStatus::default();
        center.update_runtime(None, &network, true);
        assert_eq!(
            center
                .manager
                .health(CollectorId::CpuMetrics)
                .unwrap()
                .status,
            CollectorStatus::Starting
        );

        let cpu = StoredMetricSample {
            metric_id: 1,
            run_id: 5,
            sample: MetricSample::available(
                SystemTime::now(),
                MetricType::SystemCpuUtilizationPercent,
                12.0,
                "test source",
                None,
                None,
            ),
        };
        let gpu = StoredMetricSample {
            metric_id: 2,
            run_id: 5,
            sample: MetricSample::unavailable(
                SystemTime::now(),
                MetricType::GpuEngineUtilizationPercent,
                CollectionStatus::Unsupported,
                "test source",
                None,
                None,
                Some("GPU counter is unavailable".to_owned()),
            ),
        };
        center.update_metric_sample_status(&[cpu, gpu]);

        assert_eq!(
            center
                .manager
                .health(CollectorId::CpuMetrics)
                .unwrap()
                .status,
            CollectorStatus::Running
        );
        assert_eq!(
            center
                .manager
                .health(CollectorId::GpuMetrics)
                .unwrap()
                .status,
            CollectorStatus::Degraded
        );
        assert_eq!(
            center
                .manager
                .capability(CollectorId::GpuMetrics)
                .unwrap()
                .state,
            CapabilityState::Unsupported
        );
    }

    #[test]
    fn elapsed_preset_reports_only_the_sources_owned_by_that_start() {
        use super::{PresetExpiry, PresetTarget};
        let mut center = DataSourcesCenter::new_without_probe();
        center.arm_preset_etw(Some(Duration::from_secs(60)));
        assert!(center.bind_preset_etw_session(11));
        center.expire_preset_etw_for_test();
        assert_eq!(
            center.take_expired_preset_sources(),
            Some(PresetExpiry {
                etw: Some(PresetTarget::Session(11)),
                metrics: None,
            })
        );
        // The ownership was consumed once; a later manual collector is not stopped.
        assert_eq!(center.take_expired_preset_sources(), None);
        assert_eq!(center.owned_preset_etw_session_id(), None);
    }

    #[test]
    fn preset_ownership_tracks_groups_independently_and_only_stops_owned_ids() {
        use super::{PresetExpiry, PresetTarget};
        let mut center = DataSourcesCenter::new_without_probe();
        center.arm_preset_etw(Some(Duration::from_secs(60)));
        center.arm_preset_metrics(Some(Duration::from_secs(120)));
        assert!(center.bind_preset_etw_session(5));
        assert!(center.bind_preset_metrics_run(9));
        assert_eq!(center.owned_preset_etw_session_id(), Some(5));
        assert_eq!(center.owned_preset_metrics_run_id(), Some(9));

        center.expire_preset_metrics_for_test();
        assert_eq!(
            center.take_expired_preset_sources(),
            Some(PresetExpiry {
                etw: None,
                metrics: Some(PresetTarget::MonitorRun(9)),
            })
        );
        // ETW ownership survived and still points at its own session.
        assert_eq!(center.owned_preset_etw_session_id(), Some(5));

        // A stop for a different session must not clear the owned session.
        assert!(!center.clear_preset_etw_if_owned(6));
        assert_eq!(center.owned_preset_etw_session_id(), Some(5));
        assert!(center.clear_preset_etw_if_owned(5));
        assert_eq!(center.owned_preset_etw_session_id(), None);
    }

    #[test]
    fn pending_preset_start_can_be_bound_or_cancelled() {
        let mut center = DataSourcesCenter::new_without_probe();
        center.arm_preset_etw(Some(Duration::from_secs(60)));
        center.arm_preset_metrics(None);
        assert!(center.bind_preset_metrics_run(4));
        assert_eq!(center.owned_preset_metrics_run_id(), Some(4));
        // Pending ETW ownership is cleared when the start reply fails.
        center.cancel_pending_preset_etw();
        assert_eq!(center.owned_preset_etw_session_id(), None);
        assert!(!center.bind_preset_etw_session(8));
        assert_eq!(center.preset_etw_deadline(), None);
        // No-duration ownership never expires but remains bindable/clearable.
        assert_eq!(center.preset_metrics_deadline(), None);
        assert_eq!(center.take_expired_preset_sources(), None);
        assert!(center.clear_preset_metrics_if_owned(4));
        assert_eq!(center.owned_preset_metrics_run_id(), None);
    }
}

#[cfg(not(windows))]
fn probe_usn_capability() -> (CapabilityState, String, Option<bool>) {
    (
        CapabilityState::Unsupported,
        "NTFS USN 日志访问仅支持 Windows。".to_owned(),
        None,
    )
}
