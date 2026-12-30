//! Normalized system metrics, counter-delta helpers, and a bounded-rate sampler.
//!
//! Windows collection lives behind `tracelens-platform-windows`. This crate
//! keeps metric semantics and scheduling platform-independent and testable.

use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime};

const METRIC_BACKPRESSURE_RETRY_LIMIT: usize = 10;
const METRIC_BACKPRESSURE_RETRY_DELAY: Duration = Duration::from_millis(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MetricGroup {
    Cpu,
    Memory,
    Disk,
    Network,
    Gpu,
}

impl MetricGroup {
    pub const ALL: [Self; 5] = [
        Self::Cpu,
        Self::Memory,
        Self::Disk,
        Self::Network,
        Self::Gpu,
    ];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MetricType {
    SystemCpuUtilizationPercent,
    CpuCoreUtilizationPercent,
    ProcessCpuUtilizationPercent,
    ProcessCpuTimeNanoseconds,
    CpuFrequencyMegahertz,
    ContextSwitchesPerSecond,
    PhysicalMemoryTotalBytes,
    PhysicalMemoryUsedBytes,
    PhysicalMemoryAvailableBytes,
    CommitMemoryUsedBytes,
    CommitMemoryLimitBytes,
    ProcessWorkingSetBytes,
    ProcessPrivateBytes,
    ProcessMemoryDeltaBytes,
    DiskReadBytesPerSecond,
    DiskWriteBytesPerSecond,
    DiskReadOperationsPerSecond,
    DiskWriteOperationsPerSecond,
    DiskAverageReadResponseMilliseconds,
    DiskAverageWriteResponseMilliseconds,
    DiskQueueLength,
    DiskActivePercent,
    ProcessIoReadBytesPerSecond,
    ProcessIoWriteBytesPerSecond,
    NetworkDownloadBytesPerSecond,
    NetworkUploadBytesPerSecond,
    NetworkTotalDownloadBytesPerSecond,
    NetworkTotalUploadBytesPerSecond,
    TcpConnectionCount,
    ProcessTcpConnectionCount,
    GpuEngineUtilizationPercent,
    GpuDedicatedMemoryBytes,
    GpuSharedMemoryBytes,
    TemperatureCelsius,
    PowerWatts,
}

impl MetricType {
    pub const ALL: [Self; 35] = [
        Self::SystemCpuUtilizationPercent,
        Self::CpuCoreUtilizationPercent,
        Self::ProcessCpuUtilizationPercent,
        Self::ProcessCpuTimeNanoseconds,
        Self::CpuFrequencyMegahertz,
        Self::ContextSwitchesPerSecond,
        Self::PhysicalMemoryTotalBytes,
        Self::PhysicalMemoryUsedBytes,
        Self::PhysicalMemoryAvailableBytes,
        Self::CommitMemoryUsedBytes,
        Self::CommitMemoryLimitBytes,
        Self::ProcessWorkingSetBytes,
        Self::ProcessPrivateBytes,
        Self::ProcessMemoryDeltaBytes,
        Self::DiskReadBytesPerSecond,
        Self::DiskWriteBytesPerSecond,
        Self::DiskReadOperationsPerSecond,
        Self::DiskWriteOperationsPerSecond,
        Self::DiskAverageReadResponseMilliseconds,
        Self::DiskAverageWriteResponseMilliseconds,
        Self::DiskQueueLength,
        Self::DiskActivePercent,
        Self::ProcessIoReadBytesPerSecond,
        Self::ProcessIoWriteBytesPerSecond,
        Self::NetworkDownloadBytesPerSecond,
        Self::NetworkUploadBytesPerSecond,
        Self::NetworkTotalDownloadBytesPerSecond,
        Self::NetworkTotalUploadBytesPerSecond,
        Self::TcpConnectionCount,
        Self::ProcessTcpConnectionCount,
        Self::GpuEngineUtilizationPercent,
        Self::GpuDedicatedMemoryBytes,
        Self::GpuSharedMemoryBytes,
        Self::TemperatureCelsius,
        Self::PowerWatts,
    ];

    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|metric_type| metric_type.as_str() == value)
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SystemCpuUtilizationPercent => "system_cpu_utilization_percent",
            Self::CpuCoreUtilizationPercent => "cpu_core_utilization_percent",
            Self::ProcessCpuUtilizationPercent => "process_cpu_utilization_percent",
            Self::ProcessCpuTimeNanoseconds => "process_cpu_time_nanoseconds",
            Self::CpuFrequencyMegahertz => "cpu_frequency_megahertz",
            Self::ContextSwitchesPerSecond => "context_switches_per_second",
            Self::PhysicalMemoryTotalBytes => "physical_memory_total_bytes",
            Self::PhysicalMemoryUsedBytes => "physical_memory_used_bytes",
            Self::PhysicalMemoryAvailableBytes => "physical_memory_available_bytes",
            Self::CommitMemoryUsedBytes => "commit_memory_used_bytes",
            Self::CommitMemoryLimitBytes => "commit_memory_limit_bytes",
            Self::ProcessWorkingSetBytes => "process_working_set_bytes",
            Self::ProcessPrivateBytes => "process_private_bytes",
            Self::ProcessMemoryDeltaBytes => "process_memory_delta_bytes",
            Self::DiskReadBytesPerSecond => "disk_read_bytes_per_second",
            Self::DiskWriteBytesPerSecond => "disk_write_bytes_per_second",
            Self::DiskReadOperationsPerSecond => "disk_read_operations_per_second",
            Self::DiskWriteOperationsPerSecond => "disk_write_operations_per_second",
            Self::DiskAverageReadResponseMilliseconds => "disk_average_read_response_milliseconds",
            Self::DiskAverageWriteResponseMilliseconds => {
                "disk_average_write_response_milliseconds"
            }
            Self::DiskQueueLength => "disk_queue_length",
            Self::DiskActivePercent => "disk_active_percent",
            Self::ProcessIoReadBytesPerSecond => "process_io_read_bytes_per_second",
            Self::ProcessIoWriteBytesPerSecond => "process_io_write_bytes_per_second",
            Self::NetworkDownloadBytesPerSecond => "network_download_bytes_per_second",
            Self::NetworkUploadBytesPerSecond => "network_upload_bytes_per_second",
            Self::NetworkTotalDownloadBytesPerSecond => "network_total_download_bytes_per_second",
            Self::NetworkTotalUploadBytesPerSecond => "network_total_upload_bytes_per_second",
            Self::TcpConnectionCount => "tcp_connection_count",
            Self::ProcessTcpConnectionCount => "process_tcp_connection_count",
            Self::GpuEngineUtilizationPercent => "gpu_engine_utilization_percent",
            Self::GpuDedicatedMemoryBytes => "gpu_dedicated_memory_bytes",
            Self::GpuSharedMemoryBytes => "gpu_shared_memory_bytes",
            Self::TemperatureCelsius => "temperature_celsius",
            Self::PowerWatts => "power_watts",
        }
    }

    pub const fn unit(self) -> &'static str {
        match self {
            Self::SystemCpuUtilizationPercent
            | Self::CpuCoreUtilizationPercent
            | Self::ProcessCpuUtilizationPercent
            | Self::DiskActivePercent
            | Self::GpuEngineUtilizationPercent => "%",
            Self::ProcessCpuTimeNanoseconds => "ns",
            Self::CpuFrequencyMegahertz => "MHz",
            Self::ContextSwitchesPerSecond
            | Self::DiskReadOperationsPerSecond
            | Self::DiskWriteOperationsPerSecond => "operations/s",
            Self::PhysicalMemoryTotalBytes
            | Self::PhysicalMemoryUsedBytes
            | Self::PhysicalMemoryAvailableBytes
            | Self::CommitMemoryUsedBytes
            | Self::CommitMemoryLimitBytes
            | Self::ProcessWorkingSetBytes
            | Self::ProcessPrivateBytes
            | Self::ProcessMemoryDeltaBytes
            | Self::GpuDedicatedMemoryBytes
            | Self::GpuSharedMemoryBytes => "bytes",
            Self::DiskReadBytesPerSecond
            | Self::DiskWriteBytesPerSecond
            | Self::ProcessIoReadBytesPerSecond
            | Self::ProcessIoWriteBytesPerSecond
            | Self::NetworkDownloadBytesPerSecond
            | Self::NetworkUploadBytesPerSecond
            | Self::NetworkTotalDownloadBytesPerSecond
            | Self::NetworkTotalUploadBytesPerSecond => "bytes/s",
            Self::DiskAverageReadResponseMilliseconds
            | Self::DiskAverageWriteResponseMilliseconds => "ms",
            Self::DiskQueueLength | Self::TcpConnectionCount | Self::ProcessTcpConnectionCount => {
                "count"
            }
            Self::TemperatureCelsius => "°C",
            Self::PowerWatts => "W",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProcessInstanceId {
    pub process_id: u32,
    /// The raw Windows process creation FILETIME, in 100 ns units since 1601.
    pub creation_time_100ns: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CollectionStatus {
    Available,
    Partial,
    FirstSample,
    CounterReset,
    NoData,
    Unsupported,
    Failed,
}

impl CollectionStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Available => "available",
            Self::Partial => "partial",
            Self::FirstSample => "first_sample",
            Self::CounterReset => "counter_reset",
            Self::NoData => "no_data",
            Self::Unsupported => "unsupported",
            Self::Failed => "failed",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "available" => Some(Self::Available),
            "partial" => Some(Self::Partial),
            "first_sample" => Some(Self::FirstSample),
            "counter_reset" => Some(Self::CounterReset),
            "no_data" => Some(Self::NoData),
            "unsupported" => Some(Self::Unsupported),
            "failed" => Some(Self::Failed),
            _ => None,
        }
    }
}

/// One normalized metric observation. Failed and unavailable observations have
/// no numeric value, so callers cannot confuse missing data with zero.
#[derive(Debug, Clone, PartialEq)]
pub struct MetricSample {
    pub timestamp: SystemTime,
    pub metric_type: MetricType,
    pub metric_value: Option<f64>,
    pub unit: String,
    pub source: String,
    pub scope: Option<String>,
    pub process_instance_id: Option<ProcessInstanceId>,
    pub collection_status: CollectionStatus,
    pub error_message: Option<String>,
}

impl MetricSample {
    pub fn available(
        timestamp: SystemTime,
        metric_type: MetricType,
        value: f64,
        source: impl Into<String>,
        scope: Option<String>,
        process_instance_id: Option<ProcessInstanceId>,
    ) -> Self {
        Self {
            timestamp,
            metric_type,
            metric_value: Some(value),
            unit: metric_type.unit().to_owned(),
            source: source.into(),
            scope,
            process_instance_id,
            collection_status: CollectionStatus::Available,
            error_message: None,
        }
    }

    pub fn unavailable(
        timestamp: SystemTime,
        metric_type: MetricType,
        status: CollectionStatus,
        source: impl Into<String>,
        scope: Option<String>,
        process_instance_id: Option<ProcessInstanceId>,
        error_message: Option<String>,
    ) -> Self {
        Self {
            timestamp,
            metric_type,
            metric_value: None,
            unit: metric_type.unit().to_owned(),
            source: source.into(),
            scope,
            process_instance_id,
            collection_status: status,
            error_message,
        }
    }

    pub fn validate(&self) -> Result<(), MetricsError> {
        if self.source.trim().is_empty() {
            return Err(MetricsError::InvalidSample(
                "metric source must not be empty".to_owned(),
            ));
        }
        if self.unit.trim().is_empty() {
            return Err(MetricsError::InvalidSample(
                "metric unit must not be empty".to_owned(),
            ));
        }
        if self.metric_value.is_some_and(|value| {
            !value.is_finite()
                || (value < 0.0 && self.metric_type != MetricType::ProcessMemoryDeltaBytes)
        }) {
            return Err(MetricsError::InvalidSample(
                "metric value must be finite and nonnegative when present, except a signed memory delta".to_owned(),
            ));
        }
        let expects_value = matches!(
            self.collection_status,
            CollectionStatus::Available | CollectionStatus::Partial
        );
        if expects_value != self.metric_value.is_some() {
            return Err(MetricsError::InvalidSample(format!(
                "status {} and metric value presence disagree",
                self.collection_status.as_str()
            )));
        }
        if matches!(self.collection_status, CollectionStatus::Failed)
            && self
                .error_message
                .as_deref()
                .is_none_or(|message| message.trim().is_empty())
        {
            return Err(MetricsError::InvalidSample(
                "failed metric sample requires an error message".to_owned(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum CounterRate {
    Available(f64),
    FirstSample,
    CounterReset,
    InvalidInterval,
}

/// Convert one cumulative counter delta to units per second.
pub fn counter_rate(previous: Option<u64>, current: u64, elapsed: Duration) -> CounterRate {
    let Some(previous) = previous else {
        return CounterRate::FirstSample;
    };
    if elapsed.is_zero() {
        return CounterRate::InvalidInterval;
    }
    let Some(delta) = current.checked_sub(previous) else {
        return CounterRate::CounterReset;
    };
    let seconds = elapsed.as_secs_f64();
    let rate = delta as f64 / seconds;
    if rate.is_finite() {
        CounterRate::Available(rate)
    } else {
        CounterRate::InvalidInterval
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum CpuUtilization {
    Available(f64),
    FirstSample,
    CounterReset,
    InvalidInterval,
}

/// Calculate aggregate busy CPU percentage from Windows cumulative times.
/// Windows kernel time includes idle time, so idle is subtracted once.
pub fn cpu_utilization_percent(
    previous: Option<(u64, u64, u64)>,
    current: (u64, u64, u64),
) -> CpuUtilization {
    let Some((old_idle, old_kernel, old_user)) = previous else {
        return CpuUtilization::FirstSample;
    };
    let Some(idle) = current.0.checked_sub(old_idle) else {
        return CpuUtilization::CounterReset;
    };
    let Some(kernel) = current.1.checked_sub(old_kernel) else {
        return CpuUtilization::CounterReset;
    };
    let Some(user) = current.2.checked_sub(old_user) else {
        return CpuUtilization::CounterReset;
    };
    let Some(total) = kernel.checked_add(user) else {
        return CpuUtilization::CounterReset;
    };
    if total == 0 || idle > total {
        return CpuUtilization::InvalidInterval;
    }
    let busy = total - idle;
    CpuUtilization::Available((busy as f64 / total as f64 * 100.0).clamp(0.0, 100.0))
}

/// Normalize process CPU time against total logical machine capacity.
pub fn process_cpu_percent(
    previous_cpu_100ns: Option<u64>,
    current_cpu_100ns: u64,
    elapsed: Duration,
    logical_processors: usize,
) -> CpuUtilization {
    let Some(previous) = previous_cpu_100ns else {
        return CpuUtilization::FirstSample;
    };
    let Some(delta) = current_cpu_100ns.checked_sub(previous) else {
        return CpuUtilization::CounterReset;
    };
    if elapsed.is_zero() || logical_processors == 0 {
        return CpuUtilization::InvalidInterval;
    }
    let elapsed_100ns = elapsed.as_secs_f64() * 10_000_000.0;
    let percent = delta as f64 / (elapsed_100ns * logical_processors as f64) * 100.0;
    if percent.is_finite() {
        CpuUtilization::Available(percent.clamp(0.0, 100.0))
    } else {
        CpuUtilization::InvalidInterval
    }
}

pub fn pages_to_bytes(page_count: u64, page_size: u64) -> Option<u64> {
    page_count.checked_mul(page_size)
}

pub trait MetricSource: 'static {
    /// Return observations for the requested metric family. Unsupported and
    /// failed sources should emit records with explicit statuses.
    fn sample(&mut self, group: MetricGroup, timestamp: SystemTime) -> Vec<MetricSample>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SamplingSchedule {
    pub cpu: Duration,
    pub memory: Duration,
    pub disk: Duration,
    pub network: Duration,
    pub gpu: Duration,
}

impl Default for SamplingSchedule {
    fn default() -> Self {
        Self {
            // Process and GPU counters fan out into many rows per sample on
            // busy machines. Keep the standard profile responsive while
            // leaving enough time for bounded SQLite batches to drain.
            cpu: Duration::from_secs(2),
            memory: Duration::from_secs(5),
            disk: Duration::from_secs(2),
            network: Duration::from_secs(2),
            gpu: Duration::from_secs(10),
        }
    }
}

impl SamplingSchedule {
    pub fn interval(self, group: MetricGroup) -> Duration {
        match group {
            MetricGroup::Cpu => self.cpu,
            MetricGroup::Memory => self.memory,
            MetricGroup::Disk => self.disk,
            MetricGroup::Network => self.network,
            MetricGroup::Gpu => self.gpu,
        }
    }

    fn validate(self) -> Result<(), MetricsError> {
        if MetricGroup::ALL
            .into_iter()
            .any(|group| self.interval(group).is_zero())
        {
            return Err(MetricsError::InvalidSchedule(
                "all metric sampling intervals must be greater than zero".to_owned(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MetricCollectorStats {
    pub sample_batches_submitted: u64,
    pub samples_submitted: u64,
    pub samples_dropped: u64,
    pub backpressure_retries: u64,
    pub source_records_rejected: u64,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MetricSubmitError {
    Backpressure(String),
    Fatal(String),
}

impl std::fmt::Display for MetricSubmitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Backpressure(message) | Self::Fatal(message) => f.write_str(message),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MetricsError {
    InvalidSample(String),
    InvalidSchedule(String),
    InvalidRunId(i64),
    Spawn(String),
    SourceInitialization(String),
    WorkerPanicked(String),
    WorkerAlreadyJoined,
}

impl std::fmt::Display for MetricsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidSample(message) => write!(f, "invalid metric sample: {message}"),
            Self::InvalidSchedule(message) => write!(f, "invalid metric schedule: {message}"),
            Self::InvalidRunId(id) => write!(f, "metric run ID must be positive, got {id}"),
            Self::Spawn(message) => write!(f, "start metric collector: {message}"),
            Self::SourceInitialization(message) => {
                write!(f, "initialize metric source on sampler thread: {message}")
            }
            Self::WorkerPanicked(message) => write!(f, "metric collector panicked: {message}"),
            Self::WorkerAlreadyJoined => f.write_str("metric collector was already joined"),
        }
    }
}

impl std::error::Error for MetricsError {}

type SubmitMetrics =
    dyn FnMut(i64, &[MetricSample]) -> Result<(), MetricSubmitError> + Send + 'static;

/// A single sampler worker with independent fixed-rate schedules and explicit
/// stop/join control. The submit callback runs on the sampler thread.
pub struct MetricCollector {
    run_id: i64,
    stop: Sender<()>,
    worker: Option<JoinHandle<MetricCollectorStats>>,
}

impl MetricCollector {
    pub fn start<S>(
        run_id: i64,
        source: S,
        schedule: SamplingSchedule,
        submit: impl FnMut(i64, &[MetricSample]) -> Result<(), MetricSubmitError> + Send + 'static,
    ) -> Result<Self, MetricsError>
    where
        S: MetricSource + Send,
    {
        Self::start_with_factory(
            run_id,
            move || Ok(Box::new(source) as Box<dyn MetricSource>),
            schedule,
            submit,
        )
    }

    /// Construct a platform source on the sampler thread, then start sampling.
    /// This is useful for APIs whose handles must remain on the thread where
    /// they were created, such as PDH query handles.
    pub fn start_with_factory(
        run_id: i64,
        factory: impl FnOnce() -> Result<Box<dyn MetricSource>, String> + Send + 'static,
        schedule: SamplingSchedule,
        submit: impl FnMut(i64, &[MetricSample]) -> Result<(), MetricSubmitError> + Send + 'static,
    ) -> Result<Self, MetricsError> {
        if run_id <= 0 {
            return Err(MetricsError::InvalidRunId(run_id));
        }
        schedule.validate()?;
        let (stop, stop_receiver) = mpsc::channel();
        let (startup_sender, startup_receiver) = mpsc::sync_channel(1);
        let worker = thread::Builder::new()
            .name(format!("tracelens-metrics-{run_id}"))
            .spawn(move || match factory() {
                Ok(source) => {
                    let _ = startup_sender.send(Ok(()));
                    run_sampling_loop(run_id, source, schedule, Box::new(submit), stop_receiver)
                }
                Err(error) => {
                    let _ = startup_sender.send(Err(error));
                    MetricCollectorStats::default()
                }
            })
            .map_err(|error| MetricsError::Spawn(error.to_string()))?;

        match startup_receiver.recv() {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                let _ = worker.join();
                return Err(MetricsError::SourceInitialization(error));
            }
            Err(_) => {
                return Err(match worker.join() {
                    Ok(_) => MetricsError::SourceInitialization(
                        "sampler exited before source initialization completed".to_owned(),
                    ),
                    Err(payload) => MetricsError::WorkerPanicked(panic_message(payload)),
                });
            }
        }

        Ok(Self {
            run_id,
            stop,
            worker: Some(worker),
        })
    }

    pub fn run_id(&self) -> i64 {
        self.run_id
    }

    /// Signal the worker without waiting. Join from a non-UI shutdown thread.
    pub fn request_stop(&self) {
        let _ = self.stop.send(());
    }

    pub fn join(&mut self) -> Result<MetricCollectorStats, MetricsError> {
        let Some(worker) = self.worker.take() else {
            return Err(MetricsError::WorkerAlreadyJoined);
        };
        worker
            .join()
            .map_err(|payload| MetricsError::WorkerPanicked(panic_message(payload)))
    }
}

impl Drop for MetricCollector {
    fn drop(&mut self) {
        self.request_stop();
    }
}

fn run_sampling_loop(
    run_id: i64,
    mut source: Box<dyn MetricSource>,
    schedule: SamplingSchedule,
    mut submit: Box<SubmitMetrics>,
    stop: Receiver<()>,
) -> MetricCollectorStats {
    let now = Instant::now();
    let mut due = MetricGroup::ALL.map(|group| (group, now));
    let mut stats = MetricCollectorStats::default();
    'sampling: loop {
        let current = Instant::now();
        for group in MetricGroup::ALL {
            let next_due = due
                .iter()
                .find(|(scheduled_group, _)| *scheduled_group == group)
                .map(|(_, instant)| *instant)
                .unwrap_or(current);
            if current < next_due {
                continue;
            }

            let timestamp = SystemTime::now();
            let mut samples = source.sample(group, timestamp);
            for sample in &samples {
                if sample.validate().is_err() {
                    stats.source_records_rejected = stats.source_records_rejected.saturating_add(1);
                }
            }
            samples.retain(|sample| sample.validate().is_ok());
            if !samples.is_empty() {
                let count = samples.len() as u64;
                let mut retry_count = 0;
                loop {
                    match submit(run_id, &samples) {
                        Ok(()) => {
                            stats.sample_batches_submitted =
                                stats.sample_batches_submitted.saturating_add(1);
                            stats.samples_submitted = stats.samples_submitted.saturating_add(count);
                            break;
                        }
                        Err(MetricSubmitError::Backpressure(error)) => {
                            if retry_count >= METRIC_BACKPRESSURE_RETRY_LIMIT {
                                stats.last_error = Some(error);
                                stats.samples_dropped = stats.samples_dropped.saturating_add(count);
                                break;
                            }
                            retry_count += 1;
                            stats.backpressure_retries =
                                stats.backpressure_retries.saturating_add(1);
                            match stop.recv_timeout(METRIC_BACKPRESSURE_RETRY_DELAY) {
                                Ok(()) | Err(RecvTimeoutError::Disconnected) => {
                                    stats.samples_dropped =
                                        stats.samples_dropped.saturating_add(count);
                                    break 'sampling;
                                }
                                Err(RecvTimeoutError::Timeout) => {}
                            }
                        }
                        Err(error) => {
                            stats.last_error = Some(error.to_string());
                            stats.samples_dropped = stats.samples_dropped.saturating_add(count);
                            break;
                        }
                    }
                }
            }
            if let Some((_, next)) = due
                .iter_mut()
                .find(|(scheduled_group, _)| *scheduled_group == group)
            {
                *next = current + schedule.interval(group);
            }
        }

        let current = Instant::now();
        let wait = due
            .iter()
            .map(|(_, instant)| instant.saturating_duration_since(current))
            .min()
            .unwrap_or(Duration::from_millis(250));
        match stop.recv_timeout(wait.min(Duration::from_millis(250))) {
            Ok(()) | Err(RecvTimeoutError::Disconnected) => break,
            Err(RecvTimeoutError::Timeout) => {}
        }
    }
    stats
}

fn panic_message(payload: Box<dyn std::any::Any + Send>) -> String {
    payload
        .downcast_ref::<&str>()
        .map(|text| (*text).to_owned())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "non-string panic payload".to_owned())
}

#[cfg(test)]
mod tests {
    use super::{
        CollectionStatus, CounterRate, CpuUtilization, MetricCollector, MetricGroup, MetricSample,
        MetricSource, MetricSubmitError, MetricType, SamplingSchedule, counter_rate,
        cpu_utilization_percent, pages_to_bytes, process_cpu_percent,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::{Duration, Instant, SystemTime};

    #[test]
    fn counter_rate_handles_first_reset_invalid_and_valid_samples() {
        assert_eq!(
            counter_rate(None, 100, Duration::from_secs(1)),
            CounterRate::FirstSample
        );
        assert_eq!(
            counter_rate(Some(100), 99, Duration::from_secs(1)),
            CounterRate::CounterReset
        );
        assert_eq!(
            counter_rate(Some(100), 200, Duration::ZERO),
            CounterRate::InvalidInterval
        );
        assert_eq!(
            counter_rate(Some(100), 300, Duration::from_secs(2)),
            CounterRate::Available(100.0)
        );
    }

    #[test]
    fn default_schedule_limits_high_cardinality_write_pressure() {
        let schedule = SamplingSchedule::default();
        assert_eq!(schedule.cpu, Duration::from_secs(2));
        assert_eq!(schedule.memory, Duration::from_secs(5));
        assert_eq!(schedule.disk, Duration::from_secs(2));
        assert_eq!(schedule.network, Duration::from_secs(2));
        assert_eq!(schedule.gpu, Duration::from_secs(10));
    }

    #[test]
    fn system_cpu_percent_uses_kernel_including_idle_correctly() {
        assert_eq!(
            cpu_utilization_percent(None, (20, 100, 80)),
            CpuUtilization::FirstSample
        );
        assert_eq!(
            cpu_utilization_percent(Some((10, 100, 50)), (40, 140, 70)),
            CpuUtilization::Available(50.0)
        );
        assert_eq!(
            cpu_utilization_percent(Some((20, 100, 80)), (19, 120, 90)),
            CpuUtilization::CounterReset
        );
    }

    #[test]
    fn process_cpu_is_normalized_by_logical_processor_capacity() {
        assert_eq!(
            process_cpu_percent(None, 10_000_000, Duration::from_secs(1), 4),
            CpuUtilization::FirstSample
        );
        assert_eq!(
            process_cpu_percent(Some(0), 10_000_000, Duration::from_secs(1), 2),
            CpuUtilization::Available(50.0)
        );
        assert_eq!(
            process_cpu_percent(Some(2), 1, Duration::from_secs(1), 1),
            CpuUtilization::CounterReset
        );
    }

    #[test]
    fn memory_page_conversion_checks_overflow() {
        assert_eq!(pages_to_bytes(512, 4096), Some(2_097_152));
        assert_eq!(pages_to_bytes(u64::MAX, 4096), None);
    }

    #[test]
    fn missing_metric_data_cannot_be_encoded_as_zero() {
        let failed = MetricSample::unavailable(
            SystemTime::now(),
            MetricType::GpuEngineUtilizationPercent,
            CollectionStatus::Unsupported,
            "test-source",
            None,
            None,
            Some("counter is not exposed".to_owned()),
        );
        assert!(failed.validate().is_ok());
        let mut invalid = failed;
        invalid.metric_value = Some(0.0);
        assert!(invalid.validate().is_err());
    }

    struct CountingSource(Arc<Mutex<Vec<MetricGroup>>>);

    impl MetricSource for CountingSource {
        fn sample(&mut self, group: MetricGroup, timestamp: SystemTime) -> Vec<MetricSample> {
            self.0.lock().unwrap().push(group);
            vec![MetricSample::available(
                timestamp,
                MetricType::SystemCpuUtilizationPercent,
                1.0,
                "test-source",
                None,
                None,
            )]
        }
    }

    #[test]
    fn sampling_groups_run_on_independent_intervals_and_stop_joins() {
        let samples = Arc::new(Mutex::new(Vec::new()));
        let submissions = Arc::new(AtomicUsize::new(0));
        let observed_samples = Arc::clone(&samples);
        let observed_submissions = Arc::clone(&submissions);
        let submit_counter = Arc::clone(&observed_submissions);
        let schedule = SamplingSchedule {
            cpu: Duration::from_millis(10),
            memory: Duration::from_millis(20),
            disk: Duration::from_millis(20),
            network: Duration::from_millis(20),
            gpu: Duration::from_millis(40),
        };
        let mut collector = MetricCollector::start(
            9,
            CountingSource(Arc::clone(&samples)),
            schedule,
            move |run_id, records| {
                assert_eq!(run_id, 9);
                assert_eq!(records.len(), 1);
                submit_counter.fetch_add(1, Ordering::Relaxed);
                Ok(())
            },
        )
        .unwrap();
        thread::sleep(Duration::from_millis(95));
        collector.request_stop();
        let stats = collector.join().unwrap();
        let groups = observed_samples.lock().unwrap();
        let cpu_calls = groups
            .iter()
            .filter(|group| **group == MetricGroup::Cpu)
            .count();
        let gpu_calls = groups
            .iter()
            .filter(|group| **group == MetricGroup::Gpu)
            .count();
        assert!(cpu_calls > gpu_calls, "CPU {cpu_calls}, GPU {gpu_calls}");
        assert!(stats.samples_submitted > 0);
        assert_eq!(stats.samples_dropped, 0);
        assert!(observed_submissions.load(Ordering::Relaxed) > 0);
    }

    #[test]
    fn transient_queue_backpressure_retries_without_dropping_the_batch() {
        let attempts = Arc::new(AtomicUsize::new(0));
        let callback_attempts = Arc::clone(&attempts);
        let schedule = SamplingSchedule {
            cpu: Duration::from_secs(1),
            memory: Duration::from_secs(1),
            disk: Duration::from_secs(1),
            network: Duration::from_secs(1),
            gpu: Duration::from_secs(1),
        };
        let mut collector = MetricCollector::start(
            12,
            CountingSource(Arc::new(Mutex::new(Vec::new()))),
            schedule,
            move |_, _| {
                if callback_attempts.fetch_add(1, Ordering::Relaxed) == 0 {
                    Err(MetricSubmitError::Backpressure("queue full".to_owned()))
                } else {
                    Ok(())
                }
            },
        )
        .unwrap();
        thread::sleep(Duration::from_millis(25));
        collector.request_stop();
        let stats = collector.join().unwrap();
        assert!(stats.backpressure_retries > 0);
        assert!(stats.samples_submitted > 0);
        assert_eq!(stats.samples_dropped, 0);
        assert_eq!(stats.last_error, None);
    }

    #[test]
    fn sustained_backpressure_is_bounded_and_stop_remains_responsive() {
        let schedule = SamplingSchedule {
            cpu: Duration::from_millis(5),
            memory: Duration::from_millis(5),
            disk: Duration::from_millis(5),
            network: Duration::from_millis(5),
            gpu: Duration::from_millis(5),
        };
        let mut collector = MetricCollector::start(
            13,
            CountingSource(Arc::new(Mutex::new(Vec::new()))),
            schedule,
            |_, _| Err(MetricSubmitError::Backpressure("queue full".to_owned())),
        )
        .unwrap();
        thread::sleep(Duration::from_millis(20));
        let stopped_at = Instant::now();
        collector.request_stop();
        let stats = collector.join().unwrap();
        assert!(stopped_at.elapsed() < Duration::from_millis(100));
        assert!(stats.backpressure_retries > 0);
        assert!(stats.samples_dropped > 0);
    }

    #[test]
    fn source_factory_runs_on_sampler_thread_and_stops_cleanly() {
        let caller_thread = thread::current().id();
        let (factory_thread_sender, factory_thread_receiver) = std::sync::mpsc::channel();
        let samples = Arc::new(Mutex::new(Vec::new()));
        let submissions = Arc::new(AtomicUsize::new(0));
        let factory_samples = Arc::clone(&samples);
        let submit_counter = Arc::clone(&submissions);
        let schedule = SamplingSchedule {
            cpu: Duration::from_millis(5),
            memory: Duration::from_millis(5),
            disk: Duration::from_millis(5),
            network: Duration::from_millis(5),
            gpu: Duration::from_millis(5),
        };

        let mut collector = MetricCollector::start_with_factory(
            10,
            move || {
                factory_thread_sender.send(thread::current().id()).unwrap();
                Ok(Box::new(CountingSource(factory_samples)) as Box<dyn MetricSource>)
            },
            schedule,
            move |_, records| {
                submit_counter.fetch_add(records.len(), Ordering::Relaxed);
                Ok(())
            },
        )
        .unwrap();

        let factory_thread = factory_thread_receiver.recv().unwrap();
        assert_ne!(factory_thread, caller_thread);
        thread::sleep(Duration::from_millis(25));
        collector.request_stop();
        let stats = collector.join().unwrap();
        assert!(stats.samples_submitted > 0);
        assert!(submissions.load(Ordering::Relaxed) > 0);
        assert!(!samples.lock().unwrap().is_empty());
    }

    #[test]
    fn source_factory_initialization_errors_are_reported_to_caller() {
        let result = MetricCollector::start_with_factory(
            11,
            || Err("PDH initialization failed".to_owned()),
            SamplingSchedule::default(),
            |_, _| Ok(()),
        );

        assert!(matches!(
            result,
            Err(super::MetricsError::SourceInitialization(message))
                if message == "PDH initialization failed"
        ));
    }
}
