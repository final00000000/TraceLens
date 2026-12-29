//! Shared control-plane types for collectors with different native lifecycles.
//!
//! This module tracks capabilities, requested configuration, lifecycle transitions,
//! conflicts, and measured health. It does not own event payloads or replace the
//! typed ETW, metric-sampler, or USN implementations.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::{Duration, SystemTime};

use tracelens_metrics::SamplingSchedule;

const MAX_QUEUE_CAPACITY: usize = 262_144;
const MIN_SAMPLING_INTERVAL: Duration = Duration::from_millis(50);

/// Stable identifiers for currently known data sources.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CollectorId {
    ProcessEtw,
    ThreadEtw,
    FileIoEtw,
    NetworkEtw,
    CpuMetrics,
    MemoryMetrics,
    DiskMetrics,
    NetworkInterfaceMetrics,
    GpuMetrics,
    UsnJournal,
}

impl CollectorId {
    pub const ALL: [Self; 10] = [
        Self::ProcessEtw,
        Self::ThreadEtw,
        Self::FileIoEtw,
        Self::NetworkEtw,
        Self::CpuMetrics,
        Self::MemoryMetrics,
        Self::DiskMetrics,
        Self::NetworkInterfaceMetrics,
        Self::GpuMetrics,
        Self::UsnJournal,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ProcessEtw => "process_etw",
            Self::ThreadEtw => "thread_etw",
            Self::FileIoEtw => "file_io_etw",
            Self::NetworkEtw => "network_etw",
            Self::CpuMetrics => "cpu_metrics",
            Self::MemoryMetrics => "memory_metrics",
            Self::DiskMetrics => "disk_metrics",
            Self::NetworkInterfaceMetrics => "network_interface_metrics",
            Self::GpuMetrics => "gpu_metrics",
            Self::UsnJournal => "usn_journal",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::ProcessEtw => "Process ETW",
            Self::ThreadEtw => "Thread ETW",
            Self::FileIoEtw => "Kernel FileIo",
            Self::NetworkEtw => "Network ETW (Kernel Network + TCPIP)",
            Self::CpuMetrics => "CPU metrics",
            Self::MemoryMetrics => "Memory metrics",
            Self::DiskMetrics => "Disk metrics",
            Self::NetworkInterfaceMetrics => "Network interface metrics",
            Self::GpuMetrics => "GPU metrics",
            Self::UsnJournal => "NTFS USN Journal",
        }
    }
}

/// Source availability. Permission failure is kept distinct from absence and
/// unsupported systems. `Degraded` includes a known limitation or incomplete probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapabilityState {
    Available,
    Unavailable,
    Unsupported,
    PermissionDenied,
    Degraded,
    Error,
}

impl CapabilityState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Available => "AVAILABLE",
            Self::Unavailable => "UNAVAILABLE",
            Self::Unsupported => "UNSUPPORTED",
            Self::PermissionDenied => "PERMISSION_DENIED",
            Self::Degraded => "DEGRADED",
            Self::Error => "ERROR",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectorCapability {
    pub collector_id: CollectorId,
    pub state: CapabilityState,
    pub checked_at: Option<SystemTime>,
    pub detail: String,
    /// `None` means the source's permission requirements have not been established.
    pub administrator_required: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CollectorStatus {
    #[default]
    NotChecked,
    Stopped,
    Starting,
    Running,
    Stopping,
    Degraded,
    PermissionDenied,
    Failed,
}

impl CollectorStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotChecked => "Not checked",
            Self::Stopped => "Stopped",
            Self::Starting => "Starting",
            Self::Running => "Running",
            Self::Stopping => "Stopping",
            Self::Degraded => "Degraded",
            Self::PermissionDenied => "Permission denied",
            Self::Failed => "Failed",
        }
    }
}

/// Collector conflict domains model real ownership constraints without forcing
/// different event streams into one session implementation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ConflictDomain {
    ProcessProviderSession,
    KernelFileIoLogger,
    NetworkProviderSession,
    MetricGroupSampling,
    UsnVolumeRead,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectorDescriptor {
    pub id: CollectorId,
    pub conflict_domain: Option<ConflictDomain>,
    pub source_description: String,
    pub lifecycle_description: String,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct CollectorMetrics {
    /// `None` means this counter is not instrumented for the source.
    pub events_seen: Option<u64>,
    pub etw_lost_events: Option<u64>,
    pub queue_dropped_events: Option<u64>,
    pub parse_failures: Option<u64>,
    pub storage_failures: Option<u64>,
    pub duplicate_events: Option<u64>,
    pub association_failures: Option<u64>,
    pub event_rate_per_second: Option<f64>,
    pub last_success_at: Option<SystemTime>,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct CollectorHealth {
    pub status: CollectorStatus,
    pub metrics: CollectorMetrics,
    pub last_error: Option<String>,
    pub task_id: Option<u64>,
    pub automatic_recovery: RecoveryStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RecoveryStatus {
    #[default]
    NotConfigured,
    Idle,
    Recovering,
    Recovered,
    Failed,
}

impl RecoveryStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotConfigured => "not configured",
            Self::Idle => "idle",
            Self::Recovering => "recovering",
            Self::Recovered => "recovered",
            Self::Failed => "failed",
        }
    }
}

/// A bounded activity window for rate telemetry. Old observations are evicted.
#[derive(Debug, Clone)]
pub struct BoundedRateWindow {
    capacity: usize,
    observations: VecDeque<(SystemTime, u64)>,
}

impl BoundedRateWindow {
    pub fn new(capacity: usize) -> Result<Self, ManagementError> {
        if capacity == 0 {
            return Err(ManagementError::ZeroRateWindowCapacity);
        }
        Ok(Self {
            capacity,
            observations: VecDeque::with_capacity(capacity),
        })
    }

    pub fn record(&mut self, timestamp: SystemTime, count: u64) {
        if self
            .observations
            .back()
            .is_some_and(|(latest, _)| timestamp <= *latest)
        {
            return;
        }
        if self.observations.len() == self.capacity {
            self.observations.pop_front();
        }
        self.observations.push_back((timestamp, count));
    }

    pub fn observations(&self) -> usize {
        self.observations.len()
    }

    pub fn clear(&mut self) {
        self.observations.clear();
    }

    /// Returns `None` until at least two ordered observations exist.
    pub fn rate_per_second(&self) -> Option<f64> {
        let (first_time, _) = self.observations.front().copied()?;
        let (last_time, _) = self.observations.back().copied()?;
        let elapsed = last_time.duration_since(first_time).ok()?;
        if elapsed.is_zero() {
            return None;
        }
        // Each count is a delta ending at its timestamp. The first retained
        // delta began before this window, so it must not be included.
        let total = self
            .observations
            .iter()
            .skip(1)
            .fold(0_u64, |sum, (_, count)| sum.saturating_add(*count));
        Some(total as f64 / elapsed.as_secs_f64())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CollectionPreset {
    Lightweight,
    Standard,
    DeepDiagnostics,
    CpuAnalysis,
    DiskAnalysis,
    NetworkAnalysis,
    FileSystemAnalysis,
}

impl CollectionPreset {
    pub const ALL: [Self; 7] = [
        Self::Lightweight,
        Self::Standard,
        Self::DeepDiagnostics,
        Self::CpuAnalysis,
        Self::DiskAnalysis,
        Self::NetworkAnalysis,
        Self::FileSystemAnalysis,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Lightweight => "Lightweight monitoring",
            Self::Standard => "Standard monitoring",
            Self::DeepDiagnostics => "Deep diagnostics",
            Self::CpuAnalysis => "CPU analysis",
            Self::DiskAnalysis => "Disk analysis",
            Self::NetworkAnalysis => "Network analysis",
            Self::FileSystemAnalysis => "File-system analysis",
        }
    }

    pub fn config(self) -> CollectorConfig {
        use CollectorId as Id;
        let (enabled_sources, duration, queue_capacity, retention_days, sampling) = match self {
            Self::Lightweight => (
                vec![
                    Id::CpuMetrics,
                    Id::MemoryMetrics,
                    Id::DiskMetrics,
                    Id::NetworkInterfaceMetrics,
                    Id::GpuMetrics,
                ],
                None,
                2_048,
                Some(7),
                SamplingSchedule {
                    cpu: Duration::from_secs(2),
                    memory: Duration::from_secs(4),
                    disk: Duration::from_secs(4),
                    network: Duration::from_secs(2),
                    gpu: Duration::from_secs(10),
                },
            ),
            Self::Standard => (
                vec![
                    Id::ProcessEtw,
                    Id::FileIoEtw,
                    Id::NetworkEtw,
                    Id::CpuMetrics,
                    Id::MemoryMetrics,
                    Id::DiskMetrics,
                    Id::NetworkInterfaceMetrics,
                    Id::GpuMetrics,
                ],
                None,
                8_192,
                Some(30),
                SamplingSchedule::default(),
            ),
            Self::DeepDiagnostics => (
                vec![
                    Id::ProcessEtw,
                    Id::FileIoEtw,
                    Id::NetworkEtw,
                    Id::CpuMetrics,
                    Id::MemoryMetrics,
                    Id::DiskMetrics,
                    Id::NetworkInterfaceMetrics,
                    Id::GpuMetrics,
                    Id::UsnJournal,
                ],
                Some(Duration::from_secs(30 * 60)),
                32_768,
                Some(7),
                SamplingSchedule::default(),
            ),
            Self::CpuAnalysis => (
                vec![
                    Id::ProcessEtw,
                    Id::FileIoEtw,
                    Id::NetworkEtw,
                    Id::CpuMetrics,
                    Id::MemoryMetrics,
                    Id::DiskMetrics,
                    Id::NetworkInterfaceMetrics,
                    Id::GpuMetrics,
                ],
                Some(Duration::from_secs(15 * 60)),
                8_192,
                Some(30),
                SamplingSchedule {
                    cpu: Duration::from_secs(1),
                    memory: Duration::from_secs(10),
                    disk: Duration::from_secs(10),
                    network: Duration::from_secs(10),
                    gpu: Duration::from_secs(30),
                },
            ),
            Self::DiskAnalysis => (
                vec![
                    Id::ProcessEtw,
                    Id::FileIoEtw,
                    Id::NetworkEtw,
                    Id::CpuMetrics,
                    Id::MemoryMetrics,
                    Id::DiskMetrics,
                    Id::NetworkInterfaceMetrics,
                    Id::GpuMetrics,
                ],
                Some(Duration::from_secs(15 * 60)),
                8_192,
                Some(30),
                SamplingSchedule {
                    cpu: Duration::from_secs(10),
                    memory: Duration::from_secs(10),
                    disk: Duration::from_secs(1),
                    network: Duration::from_secs(10),
                    gpu: Duration::from_secs(30),
                },
            ),
            Self::NetworkAnalysis => (
                vec![
                    Id::ProcessEtw,
                    Id::FileIoEtw,
                    Id::NetworkInterfaceMetrics,
                    Id::NetworkEtw,
                    Id::CpuMetrics,
                    Id::MemoryMetrics,
                    Id::DiskMetrics,
                    Id::GpuMetrics,
                ],
                Some(Duration::from_secs(15 * 60)),
                8_192,
                Some(30),
                SamplingSchedule {
                    cpu: Duration::from_secs(10),
                    memory: Duration::from_secs(10),
                    disk: Duration::from_secs(10),
                    network: Duration::from_secs(1),
                    gpu: Duration::from_secs(30),
                },
            ),
            Self::FileSystemAnalysis => (
                vec![
                    Id::ProcessEtw,
                    Id::FileIoEtw,
                    Id::NetworkEtw,
                    Id::CpuMetrics,
                    Id::MemoryMetrics,
                    Id::DiskMetrics,
                    Id::NetworkInterfaceMetrics,
                    Id::GpuMetrics,
                    Id::UsnJournal,
                ],
                Some(Duration::from_secs(15 * 60)),
                8_192,
                Some(30),
                SamplingSchedule::default(),
            ),
        };
        CollectorConfig {
            preset: self,
            enabled_sources: enabled_sources.into_iter().collect(),
            sampling,
            duration,
            queue_capacity,
            history_retention: duration_to_retention(retention_days),
        }
    }
}

fn duration_to_retention(days: Option<u64>) -> Option<Duration> {
    days.and_then(|value| value.checked_mul(24 * 60 * 60))
        .map(Duration::from_secs)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectorConfig {
    pub preset: CollectionPreset,
    pub enabled_sources: BTreeSet<CollectorId>,
    pub sampling: SamplingSchedule,
    pub duration: Option<Duration>,
    pub queue_capacity: usize,
    pub history_retention: Option<Duration>,
}

impl CollectorConfig {
    pub fn validate(&self) -> Result<(), ManagementError> {
        if self.enabled_sources.is_empty() {
            return Err(ManagementError::EmptySourceSet);
        }
        if self.queue_capacity == 0 {
            return Err(ManagementError::ZeroQueueCapacity);
        }
        if self.queue_capacity > MAX_QUEUE_CAPACITY {
            return Err(ManagementError::QueueCapacityTooLarge {
                requested: self.queue_capacity,
                maximum: MAX_QUEUE_CAPACITY,
            });
        }
        if [
            self.sampling.cpu,
            self.sampling.memory,
            self.sampling.disk,
            self.sampling.network,
            self.sampling.gpu,
        ]
        .into_iter()
        .any(|interval| interval < MIN_SAMPLING_INTERVAL)
        {
            return Err(ManagementError::SamplingIntervalTooShort {
                minimum: MIN_SAMPLING_INTERVAL,
            });
        }
        if self.duration.is_some_and(|duration| duration.is_zero())
            || self
                .history_retention
                .is_some_and(|retention| retention.is_zero())
        {
            return Err(ManagementError::ZeroDuration);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManagementError {
    DuplicateCollector(CollectorId),
    DescriptorCapabilityMismatch {
        descriptor: CollectorId,
        capability: CollectorId,
    },
    UnknownCollector(CollectorId),
    AlreadyRunning(CollectorId),
    NotRunning(CollectorId),
    Conflict {
        requested: CollectorId,
        active: CollectorId,
        domain: ConflictDomain,
    },
    EmptySourceSet,
    ZeroQueueCapacity,
    QueueCapacityTooLarge {
        requested: usize,
        maximum: usize,
    },
    SamplingIntervalTooShort {
        minimum: Duration,
    },
    ZeroDuration,
    ZeroRateWindowCapacity,
}

impl std::fmt::Display for ManagementError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DuplicateCollector(id) => {
                write!(formatter, "collector {} is already registered", id.as_str())
            }
            Self::DescriptorCapabilityMismatch {
                descriptor,
                capability,
            } => write!(
                formatter,
                "collector descriptor {} does not match capability {}",
                descriptor.as_str(),
                capability.as_str()
            ),
            Self::UnknownCollector(id) => {
                write!(formatter, "collector {} is not registered", id.as_str())
            }
            Self::AlreadyRunning(id) => {
                write!(formatter, "collector {} is already active", id.as_str())
            }
            Self::NotRunning(id) => write!(formatter, "collector {} is not active", id.as_str()),
            Self::Conflict {
                requested,
                active,
                domain,
            } => write!(
                formatter,
                "collector {} conflicts with active collector {} in domain {domain:?}",
                requested.as_str(),
                active.as_str()
            ),
            Self::EmptySourceSet => formatter.write_str("at least one source must be enabled"),
            Self::ZeroQueueCapacity => {
                formatter.write_str("collector queue capacity must be positive")
            }
            Self::QueueCapacityTooLarge { requested, maximum } => write!(
                formatter,
                "collector queue capacity {requested} exceeds configured maximum {maximum}"
            ),
            Self::SamplingIntervalTooShort { minimum } => write!(
                formatter,
                "sampling intervals must be at least {} ms",
                minimum.as_millis()
            ),
            Self::ZeroDuration => formatter.write_str("configured durations must be positive"),
            Self::ZeroRateWindowCapacity => {
                formatter.write_str("rate window capacity must be positive")
            }
        }
    }
}

impl std::error::Error for ManagementError {}

#[derive(Debug, Clone)]
struct RegisteredCollector {
    descriptor: CollectorDescriptor,
    capability: CollectorCapability,
    health: CollectorHealth,
    configuration: Option<CollectorConfig>,
}

/// Central registry and lifecycle coordinator. Concrete collectors remain owned
/// by their existing ETW, metrics, and storage workers. Callers begin a transition,
/// execute the typed operation on a worker, then report its actual result here.
#[derive(Debug, Clone, Default)]
pub struct CollectorManager {
    collectors: BTreeMap<CollectorId, RegisteredCollector>,
}

impl CollectorManager {
    pub fn register(
        &mut self,
        descriptor: CollectorDescriptor,
        capability: CollectorCapability,
    ) -> Result<(), ManagementError> {
        let id = descriptor.id;
        if capability.collector_id != id {
            return Err(ManagementError::DescriptorCapabilityMismatch {
                descriptor: id,
                capability: capability.collector_id,
            });
        }
        if self.collectors.contains_key(&id) {
            return Err(ManagementError::DuplicateCollector(id));
        }
        self.collectors.insert(
            id,
            RegisteredCollector {
                descriptor,
                capability,
                health: CollectorHealth::default(),
                configuration: None,
            },
        );
        Ok(())
    }

    pub fn set_capability(
        &mut self,
        capability: CollectorCapability,
    ) -> Result<(), ManagementError> {
        let collector = self
            .collectors
            .get_mut(&capability.collector_id)
            .ok_or(ManagementError::UnknownCollector(capability.collector_id))?;
        collector.capability = capability;
        Ok(())
    }

    pub fn begin_start(
        &mut self,
        id: CollectorId,
        task_id: u64,
        config: CollectorConfig,
    ) -> Result<(), ManagementError> {
        config.validate()?;
        if !config.enabled_sources.contains(&id) {
            return Err(ManagementError::EmptySourceSet);
        }
        let requested = self
            .collectors
            .get(&id)
            .ok_or(ManagementError::UnknownCollector(id))?;
        if requested.health.status == CollectorStatus::Running
            || requested.health.status == CollectorStatus::Starting
        {
            return Err(ManagementError::AlreadyRunning(id));
        }
        if let Some(domain) = requested.descriptor.conflict_domain
            && let Some(active) = self.collectors.values().find(|candidate| {
                candidate.descriptor.id != id
                    && candidate.descriptor.conflict_domain == Some(domain)
                    && matches!(
                        candidate.health.status,
                        CollectorStatus::Starting
                            | CollectorStatus::Running
                            | CollectorStatus::Stopping
                    )
            })
        {
            return Err(ManagementError::Conflict {
                requested: id,
                active: active.descriptor.id,
                domain,
            });
        }
        let requested = self
            .collectors
            .get_mut(&id)
            .expect("collector was checked above");
        requested.health.status = CollectorStatus::Starting;
        requested.health.task_id = Some(task_id);
        requested.health.last_error = None;
        requested.configuration = Some(config);
        Ok(())
    }

    pub fn mark_running(&mut self, id: CollectorId) -> Result<(), ManagementError> {
        let collector = self
            .collectors
            .get_mut(&id)
            .ok_or(ManagementError::UnknownCollector(id))?;
        if collector.health.status != CollectorStatus::Starting {
            return Err(ManagementError::NotRunning(id));
        }
        collector.health.status = CollectorStatus::Running;
        Ok(())
    }

    pub fn mark_start_failed(
        &mut self,
        id: CollectorId,
        capability_state: CapabilityState,
        error: impl Into<String>,
    ) -> Result<(), ManagementError> {
        let collector = self
            .collectors
            .get_mut(&id)
            .ok_or(ManagementError::UnknownCollector(id))?;
        collector.health.status = if capability_state == CapabilityState::PermissionDenied {
            CollectorStatus::PermissionDenied
        } else {
            CollectorStatus::Failed
        };
        collector.health.last_error = Some(error.into());
        collector.capability.state = capability_state;
        collector.capability.checked_at = Some(SystemTime::now());
        collector.health.task_id = None;
        Ok(())
    }

    pub fn begin_stop(&mut self, id: CollectorId) -> Result<(), ManagementError> {
        let collector = self
            .collectors
            .get_mut(&id)
            .ok_or(ManagementError::UnknownCollector(id))?;
        if !matches!(
            collector.health.status,
            CollectorStatus::Running | CollectorStatus::Degraded | CollectorStatus::Failed
        ) {
            return Err(ManagementError::NotRunning(id));
        }
        collector.health.status = CollectorStatus::Stopping;
        Ok(())
    }

    pub fn mark_stopped(&mut self, id: CollectorId) -> Result<(), ManagementError> {
        let collector = self
            .collectors
            .get_mut(&id)
            .ok_or(ManagementError::UnknownCollector(id))?;
        collector.health.status = CollectorStatus::Stopped;
        collector.health.task_id = None;
        Ok(())
    }

    pub fn report_error(
        &mut self,
        id: CollectorId,
        error: impl Into<String>,
        independent_degradation: bool,
    ) -> Result<(), ManagementError> {
        let collector = self
            .collectors
            .get_mut(&id)
            .ok_or(ManagementError::UnknownCollector(id))?;
        collector.health.status = if independent_degradation {
            CollectorStatus::Degraded
        } else {
            CollectorStatus::Failed
        };
        collector.health.last_error = Some(error.into());
        Ok(())
    }

    pub fn record_metrics(
        &mut self,
        id: CollectorId,
        metrics: CollectorMetrics,
    ) -> Result<(), ManagementError> {
        let collector = self
            .collectors
            .get_mut(&id)
            .ok_or(ManagementError::UnknownCollector(id))?;
        collector.health.metrics = metrics;
        Ok(())
    }

    /// Synchronize lifecycle information after a concrete typed runtime reports
    /// its actual state. This is used by the desktop/storage host, not by UI-side
    /// guesses about whether a worker started.
    pub fn observe_status(
        &mut self,
        id: CollectorId,
        status: CollectorStatus,
        last_error: Option<String>,
    ) -> Result<(), ManagementError> {
        let collector = self
            .collectors
            .get_mut(&id)
            .ok_or(ManagementError::UnknownCollector(id))?;
        collector.health.status = status;
        if last_error.is_some() {
            collector.health.last_error = last_error;
        }
        if matches!(
            status,
            CollectorStatus::Stopped | CollectorStatus::NotChecked
        ) {
            collector.health.task_id = None;
        }
        Ok(())
    }

    pub fn capability(&self, id: CollectorId) -> Option<&CollectorCapability> {
        self.collectors
            .get(&id)
            .map(|collector| &collector.capability)
    }

    pub fn health(&self, id: CollectorId) -> Option<&CollectorHealth> {
        self.collectors.get(&id).map(|collector| &collector.health)
    }

    pub fn descriptor(&self, id: CollectorId) -> Option<&CollectorDescriptor> {
        self.collectors
            .get(&id)
            .map(|collector| &collector.descriptor)
    }

    pub fn configuration(&self, id: CollectorId) -> Option<&CollectorConfig> {
        self.collectors
            .get(&id)
            .and_then(|collector| collector.configuration.as_ref())
    }

    pub fn ids(&self) -> impl Iterator<Item = CollectorId> + '_ {
        self.collectors.keys().copied()
    }
}

/// Standard source descriptors. The Kernel FileIo logger has an explicit
/// conflict domain because it uses a kernel logger that cannot be duplicated.
pub fn source_catalog() -> Vec<CollectorDescriptor> {
    use CollectorId as Id;
    [
        (
            Id::ProcessEtw,
            None,
            "Kernel Process provider",
            "User ETW session",
        ),
        (
            Id::ThreadEtw,
            None,
            "Thread provider has no implemented collector",
            "Not implemented",
        ),
        (
            Id::FileIoEtw,
            Some(ConflictDomain::KernelFileIoLogger),
            "Kernel FileIo and DiskIo provider",
            "Kernel logger session",
        ),
        (
            Id::NetworkEtw,
            Some(ConflictDomain::NetworkProviderSession),
            "Microsoft-Windows-Kernel-Network and Microsoft-Windows-TCPIP",
            "One shared NetworkCollector ETW session",
        ),
        (
            Id::CpuMetrics,
            None,
            "GetSystemTimes and PDH processor counters",
            "Independently scheduled metric group",
        ),
        (
            Id::MemoryMetrics,
            None,
            "GetPerformanceInfo and process memory APIs",
            "Independently scheduled metric group",
        ),
        (
            Id::DiskMetrics,
            None,
            "PDH PhysicalDisk and LogicalDisk counters",
            "Independently scheduled metric group",
        ),
        (
            Id::NetworkInterfaceMetrics,
            None,
            "IP Helper interface counters",
            "Independently scheduled metric group",
        ),
        (
            Id::GpuMetrics,
            None,
            "PDH GPU counters when exposed by the driver",
            "Independently scheduled metric group",
        ),
        (
            Id::UsnJournal,
            Some(ConflictDomain::UsnVolumeRead),
            "Read-only bounded NTFS USN queries",
            "On-demand batch operation",
        ),
    ]
    .into_iter()
    .map(
        |(id, conflict_domain, source_description, lifecycle_description)| CollectorDescriptor {
            id,
            conflict_domain,
            source_description: source_description.to_owned(),
            lifecycle_description: lifecycle_description.to_owned(),
        },
    )
    .collect()
}

#[cfg(test)]
mod tests {
    use super::{
        BoundedRateWindow, CapabilityState, CollectionPreset, CollectorCapability, CollectorId,
        CollectorManager, CollectorStatus, ConflictDomain, MAX_QUEUE_CAPACITY, ManagementError,
        source_catalog,
    };
    use std::time::{Duration, SystemTime};

    fn manager() -> CollectorManager {
        let mut manager = CollectorManager::default();
        for descriptor in source_catalog() {
            let id = descriptor.id;
            manager
                .register(
                    descriptor,
                    CollectorCapability {
                        collector_id: id,
                        state: CapabilityState::Available,
                        checked_at: Some(SystemTime::now()),
                        detail: "unit-test capability record".to_owned(),
                        administrator_required: None,
                    },
                )
                .unwrap();
        }
        manager
    }

    #[test]
    fn registers_sources_and_rejects_duplicate_ids() {
        let mut registry = manager();
        let descriptor = source_catalog().remove(0);
        let id = descriptor.id;
        assert!(matches!(
            registry.register(
                descriptor,
                CollectorCapability {
                    collector_id: id,
                    state: CapabilityState::Available,
                    checked_at: None,
                    detail: "duplicate".to_owned(),
                    administrator_required: None,
                }
            ),
            Err(ManagementError::DuplicateCollector(CollectorId::ProcessEtw))
        ));
    }

    #[test]
    fn lifecycle_is_reported_only_after_actual_start_completion() {
        let mut registry = manager();
        let config = CollectionPreset::Standard.config();
        registry
            .begin_start(CollectorId::ProcessEtw, 7, config)
            .unwrap();
        assert_eq!(
            registry.health(CollectorId::ProcessEtw).unwrap().status,
            CollectorStatus::Starting
        );
        registry.mark_running(CollectorId::ProcessEtw).unwrap();
        registry.begin_stop(CollectorId::ProcessEtw).unwrap();
        registry.mark_stopped(CollectorId::ProcessEtw).unwrap();
        assert_eq!(
            registry.health(CollectorId::ProcessEtw).unwrap().status,
            CollectorStatus::Stopped
        );
    }

    #[test]
    fn kernel_fileio_conflict_is_rejected_between_distinct_registered_sources() {
        let mut registry = CollectorManager::default();
        for mut descriptor in source_catalog() {
            if descriptor.id == CollectorId::ThreadEtw {
                descriptor.conflict_domain = Some(ConflictDomain::KernelFileIoLogger);
            }
            let id = descriptor.id;
            registry
                .register(
                    descriptor,
                    CollectorCapability {
                        collector_id: id,
                        state: CapabilityState::Available,
                        checked_at: None,
                        detail: "unit-test capability record".to_owned(),
                        administrator_required: None,
                    },
                )
                .unwrap();
        }
        let config = CollectionPreset::Standard.config();
        registry
            .begin_start(CollectorId::FileIoEtw, 1, config.clone())
            .unwrap();
        registry.mark_running(CollectorId::FileIoEtw).unwrap();
        let mut second_config = config;
        second_config.enabled_sources.insert(CollectorId::ThreadEtw);
        assert!(matches!(
            registry.begin_start(CollectorId::ThreadEtw, 2, second_config),
            Err(ManagementError::Conflict {
                requested: CollectorId::ThreadEtw,
                active: CollectorId::FileIoEtw,
                domain: ConflictDomain::KernelFileIoLogger,
            })
        ));
        assert_eq!(
            source_catalog()
                .into_iter()
                .find(|entry| entry.id == CollectorId::FileIoEtw)
                .unwrap()
                .conflict_domain,
            Some(ConflictDomain::KernelFileIoLogger)
        );
    }

    #[test]
    fn a_failed_source_does_not_change_an_independent_running_source() {
        let mut registry = manager();
        let config = CollectionPreset::Standard.config();
        registry
            .begin_start(CollectorId::ProcessEtw, 1, config.clone())
            .unwrap();
        registry.mark_running(CollectorId::ProcessEtw).unwrap();
        registry
            .begin_start(CollectorId::NetworkEtw, 1, config)
            .unwrap();
        registry
            .mark_start_failed(
                CollectorId::NetworkEtw,
                CapabilityState::PermissionDenied,
                "access denied",
            )
            .unwrap();
        assert_eq!(
            registry.health(CollectorId::ProcessEtw).unwrap().status,
            CollectorStatus::Running
        );
        assert_eq!(
            registry.health(CollectorId::NetworkEtw).unwrap().status,
            CollectorStatus::PermissionDenied
        );
    }

    #[test]
    fn preset_configuration_is_bounded_and_explicit() {
        for preset in CollectionPreset::ALL {
            let config = preset.config();
            config.validate().unwrap();
            assert!(!config.enabled_sources.is_empty());
            assert!(config.queue_capacity <= 32_768);
        }
        assert!(
            CollectionPreset::FileSystemAnalysis
                .config()
                .enabled_sources
                .contains(&CollectorId::UsnJournal)
        );
    }

    #[test]
    fn rate_window_is_bounded_and_requires_a_valid_interval() {
        let start = SystemTime::UNIX_EPOCH + Duration::from_secs(5);
        let mut window = BoundedRateWindow::new(2).unwrap();
        window.record(start, 100);
        assert_eq!(window.rate_per_second(), None);
        window.record(start + Duration::from_secs(1), 20);
        assert_eq!(window.rate_per_second(), Some(20.0));
        window.record(start + Duration::from_secs(2), 30);
        assert_eq!(window.observations(), 2);
        assert_eq!(window.rate_per_second(), Some(30.0));
        window.record(start + Duration::from_secs(1), 500);
        assert_eq!(window.observations(), 2, "out-of-order points are ignored");
    }

    #[test]
    fn rejects_mismatched_capability_and_descriptor_ids() {
        let mut registry = CollectorManager::default();
        let descriptor = source_catalog().remove(0);
        assert!(matches!(
            registry.register(
                descriptor,
                CollectorCapability {
                    collector_id: CollectorId::ThreadEtw,
                    state: CapabilityState::Available,
                    checked_at: None,
                    detail: "mismatched fixture".to_owned(),
                    administrator_required: None,
                }
            ),
            Err(ManagementError::DescriptorCapabilityMismatch {
                descriptor: CollectorId::ProcessEtw,
                capability: CollectorId::ThreadEtw,
            })
        ));
    }

    #[test]
    fn config_rejects_unbounded_queues_and_too_fast_sampling() {
        let mut config = CollectionPreset::Standard.config();
        config.queue_capacity = MAX_QUEUE_CAPACITY + 1;
        assert!(matches!(
            config.validate(),
            Err(ManagementError::QueueCapacityTooLarge { .. })
        ));
        config = CollectionPreset::Standard.config();
        config.sampling.cpu = Duration::from_millis(1);
        assert!(matches!(
            config.validate(),
            Err(ManagementError::SamplingIntervalTooShort { .. })
        ));
    }

    #[test]
    fn analysis_presets_have_distinct_sampling_focus() {
        let cpu = CollectionPreset::CpuAnalysis.config().sampling;
        let disk = CollectionPreset::DiskAnalysis.config().sampling;
        let network = CollectionPreset::NetworkAnalysis.config().sampling;
        assert!(cpu.cpu < cpu.disk);
        assert!(disk.disk < disk.cpu);
        assert!(network.network < network.disk);
    }
}
