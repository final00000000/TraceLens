//! Real Windows performance-counter and system-information adapters.
//!
//! This module is the only place where TraceLens reaches into Win32 for
//! metrics. It intentionally emits unavailable samples when a source does not
//! expose a counter. In particular, process I/O is labelled as process I/O
//! because Windows' process I/O totals do not identify a physical disk.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;
use std::mem::size_of;
use std::slice;
use std::time::{Instant, SystemTime};

use tracelens_metrics::{
    CollectionStatus, CounterRate, CpuUtilization, MetricGroup, MetricSample, MetricSource,
    MetricType, ProcessInstanceId, counter_rate, cpu_utilization_percent, pages_to_bytes,
    process_cpu_percent,
};
use windows::Win32::Foundation::{CloseHandle, FILETIME, HANDLE};
use windows::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetExtendedTcpTable, GetIfTable2, IF_TYPE_SOFTWARE_LOOPBACK, MIB_IF_ROW2,
    MIB_IF_TABLE2, MIB_TCP_STATE_ESTAB, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID,
    TCP_TABLE_OWNER_PID_ALL,
};
use windows::Win32::System::Performance::{
    PDH_CSTATUS_NEW_DATA, PDH_CSTATUS_VALID_DATA, PDH_FMT_COUNTERVALUE,
    PDH_FMT_COUNTERVALUE_ITEM_W, PDH_FMT_DOUBLE, PDH_HCOUNTER, PDH_HQUERY, PDH_MORE_DATA,
    PDH_NO_DATA, PdhAddEnglishCounterW, PdhCloseQuery, PdhCollectQueryData,
    PdhGetFormattedCounterArrayW, PdhGetFormattedCounterValue, PdhOpenQueryW,
};
use windows::Win32::System::ProcessStatus::{
    EnumProcesses, GetPerformanceInfo, GetProcessMemoryInfo, PERFORMANCE_INFORMATION,
    PROCESS_MEMORY_COUNTERS, PROCESS_MEMORY_COUNTERS_EX,
};
use windows::Win32::System::Threading::{
    ALL_PROCESSOR_GROUPS, GetActiveProcessorCount, GetProcessIoCounters, GetProcessTimes,
    GetSystemTimes, IO_COUNTERS, OpenProcess, PROCESS_QUERY_INFORMATION,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ,
};
use windows::core::{PCWSTR, PWSTR};

const CPU_COUNTERS: [&str; 3] = [
    r"\Processor Information(*)\% Processor Utility",
    r"\Processor Information(*)\Processor Frequency",
    r"\System\Context Switches/sec",
];

const DISK_COUNTERS: [&str; 16] = [
    r"\PhysicalDisk(*)\Disk Read Bytes/sec",
    r"\PhysicalDisk(*)\Disk Write Bytes/sec",
    r"\PhysicalDisk(*)\Disk Reads/sec",
    r"\PhysicalDisk(*)\Disk Writes/sec",
    r"\PhysicalDisk(*)\Avg. Disk sec/Read",
    r"\PhysicalDisk(*)\Avg. Disk sec/Write",
    r"\PhysicalDisk(*)\Avg. Disk Queue Length",
    r"\PhysicalDisk(*)\% Disk Time",
    r"\LogicalDisk(*)\Disk Read Bytes/sec",
    r"\LogicalDisk(*)\Disk Write Bytes/sec",
    r"\LogicalDisk(*)\Disk Reads/sec",
    r"\LogicalDisk(*)\Disk Writes/sec",
    r"\PhysicalDisk(*)\Avg. Disk sec/Read",
    r"\PhysicalDisk(*)\Avg. Disk sec/Write",
    r"\PhysicalDisk(*)\Avg. Disk Queue Length",
    r"\PhysicalDisk(*)\% Disk Time",
];

const GPU_COUNTERS: [&str; 5] = [
    r"\GPU Engine(*)\Utilization Percentage",
    r"\GPU Adapter Memory(*)\Dedicated Usage",
    r"\GPU Adapter Memory(*)\Shared Usage",
    r"\GPU Process Memory(*)\Dedicated Usage",
    r"\GPU Process Memory(*)\Shared Usage",
];

#[derive(Debug, Clone, Copy)]
struct CounterBinding {
    handle: PDH_HCOUNTER,
    add_status: u32,
}

/// A persistent PDH query. Keeping handles alive lets Windows compute rates
/// from successive real samples instead of treating a first reading as zero.
struct PdhQuery {
    handle: PDH_HQUERY,
    counters: BTreeMap<String, CounterBinding>,
    first_sample: bool,
}

impl PdhQuery {
    fn open(paths: &[&str]) -> Result<Self, String> {
        let mut handle = PDH_HQUERY::default();
        // SAFETY: PDH writes one query handle into a valid output pointer.
        let status = unsafe { PdhOpenQueryW(PCWSTR::null(), 0, &mut handle) };
        if status != 0 {
            return Err(format!("PdhOpenQueryW failed with status 0x{status:08X}"));
        }

        let mut counters = BTreeMap::new();
        for path in paths {
            let wide_path = encode_wide(path);
            let mut counter = PDH_HCOUNTER::default();
            // SAFETY: The UTF-16 counter path remains alive for the call and
            // PDH writes one counter handle into a valid output pointer.
            let add_status = unsafe {
                PdhAddEnglishCounterW(handle, PCWSTR(wide_path.as_ptr()), 0, &mut counter)
            };
            counters.insert(
                (*path).to_owned(),
                CounterBinding {
                    handle: counter,
                    add_status,
                },
            );
        }

        Ok(Self {
            handle,
            counters,
            first_sample: true,
        })
    }

    fn collect(&mut self) -> Result<bool, String> {
        // SAFETY: The query handle is owned by this object and remains open.
        let status = unsafe { PdhCollectQueryData(self.handle) };
        // PDH_NO_DATA means no registered counter produced data for this interval
        // (for example when every counter in the query failed to register). It is
        // not a runtime failure: per-counter registration status is reported by
        // read_single/read_array so unsupported capabilities remain distinguishable.
        if status != 0 && status != PDH_NO_DATA {
            return Err(format!(
                "PdhCollectQueryData failed with status 0x{status:08X}"
            ));
        }
        let first = self.first_sample;
        self.first_sample = false;
        Ok(first)
    }

    fn registration_error(&self, path: &str) -> Result<(), PdhReadError> {
        let binding = self
            .counters
            .get(path)
            .ok_or(PdhReadError::MissingCounter)?;
        if binding.add_status != 0 {
            return Err(PdhReadError::CounterRegistration(binding.add_status));
        }
        Ok(())
    }

    fn read_single(&self, path: &str) -> Result<f64, PdhReadError> {
        let binding = self
            .counters
            .get(path)
            .ok_or(PdhReadError::MissingCounter)?;
        if binding.add_status != 0 {
            return Err(PdhReadError::CounterRegistration(binding.add_status));
        }
        let mut formatted = PDH_FMT_COUNTERVALUE::default();
        // SAFETY: PDH writes one formatted counter value to the initialized
        // output structure. The counter handle belongs to this query.
        let status = unsafe {
            PdhGetFormattedCounterValue(binding.handle, PDH_FMT_DOUBLE, None, &mut formatted)
        };
        if status != 0 {
            return Err(read_status_error(status));
        }
        formatted_value(formatted)
    }

    fn read_array(&self, path: &str) -> Result<PdhArrayValues, PdhReadError> {
        let binding = self
            .counters
            .get(path)
            .ok_or(PdhReadError::MissingCounter)?;
        if binding.add_status != 0 {
            return Err(PdhReadError::CounterRegistration(binding.add_status));
        }
        let format = PDH_FMT_DOUBLE;
        let mut buffer_size = 0_u32;
        let mut item_count = 0_u32;
        // SAFETY: A null item buffer is the documented sizing query. PDH writes
        // only the byte size and item count to these valid output pointers.
        let sizing_status = unsafe {
            PdhGetFormattedCounterArrayW(
                binding.handle,
                format,
                &mut buffer_size,
                &mut item_count,
                None,
            )
        };
        if sizing_status != PDH_MORE_DATA && sizing_status != 0 {
            return Err(read_status_error(sizing_status));
        }
        if item_count == 0 || buffer_size == 0 {
            return Ok(Vec::new());
        }

        let word_count = (buffer_size as usize).div_ceil(size_of::<u64>());
        let mut storage = vec![0_u64; word_count];
        let mut actual_size = buffer_size;
        let mut actual_count = item_count;
        // SAFETY: `storage` is u64-aligned and large enough according to the
        // preceding PDH sizing call. PDH initializes `actual_count` items.
        let read_status = unsafe {
            PdhGetFormattedCounterArrayW(
                binding.handle,
                format,
                &mut actual_size,
                &mut actual_count,
                Some(storage.as_mut_ptr().cast::<PDH_FMT_COUNTERVALUE_ITEM_W>()),
            )
        };
        if read_status != 0 {
            return Err(read_status_error(read_status));
        }
        let items = unsafe {
            slice::from_raw_parts(
                storage.as_ptr().cast::<PDH_FMT_COUNTERVALUE_ITEM_W>(),
                actual_count as usize,
            )
        };
        Ok(items
            .iter()
            .map(|item| {
                let name = wide_string(item.szName);
                (name, formatted_value(item.FmtValue))
            })
            .collect())
    }
}

impl Drop for PdhQuery {
    fn drop(&mut self) {
        if !self.handle.is_invalid() {
            // SAFETY: This object exclusively owns the live PDH query handle.
            let status = unsafe { PdhCloseQuery(self.handle) };
            if status != 0 {
                eprintln!("TraceLens could not close a PDH query: 0x{status:08X}");
            }
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum PdhReadError {
    MissingCounter,
    /// PdhAddEnglishCounterW rejected this counter path (usually a missing object).
    CounterRegistration(u32),
    /// A PDH read/format call failed after the counter was registered.
    CounterRead(u32),
    /// The formatted value carried a non-valid CStatus (for example no instance).
    ValueStatus(u32),
    BadValue,
}

type PdhArrayValues = Vec<(String, Result<f64, PdhReadError>)>;

impl std::fmt::Display for PdhReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingCounter => f.write_str("counter was not registered"),
            Self::CounterRegistration(status) => {
                write!(f, "PDH counter could not be registered (0x{status:08X})")
            }
            Self::CounterRead(status) => {
                write!(f, "PDH counter read failed (0x{status:08X})")
            }
            Self::ValueStatus(status) => {
                write!(f, "PDH counter returned status 0x{status:08X}")
            }
            Self::BadValue => f.write_str("PDH returned a non-finite or negative value"),
        }
    }
}

fn read_status_error(status: u32) -> PdhReadError {
    if status == PDH_NO_DATA {
        PdhReadError::ValueStatus(status)
    } else {
        PdhReadError::CounterRead(status)
    }
}

/// Only registration failures mean the counter object/counter is unsupported.
/// Runtime read failures remain Failed and transient value failures remain NoData,
/// matching the capability semantics used by `append_pdh_single`.
fn pdh_error_status(error: &PdhReadError) -> CollectionStatus {
    match error {
        PdhReadError::MissingCounter | PdhReadError::CounterRegistration(_) => {
            CollectionStatus::Unsupported
        }
        PdhReadError::CounterRead(_) => CollectionStatus::Failed,
        PdhReadError::ValueStatus(_) | PdhReadError::BadValue => CollectionStatus::NoData,
    }
}

fn formatted_value(value: PDH_FMT_COUNTERVALUE) -> Result<f64, PdhReadError> {
    if value.CStatus != PDH_CSTATUS_VALID_DATA && value.CStatus != PDH_CSTATUS_NEW_DATA {
        return Err(PdhReadError::ValueStatus(value.CStatus));
    }
    // SAFETY: PDH_FMT_DOUBLE was requested for this value, so the active union
    // member is `doubleValue`.
    let number = unsafe { value.Anonymous.doubleValue };
    if number.is_finite() && number >= 0.0 {
        Ok(number)
    } else {
        Err(PdhReadError::BadValue)
    }
}

#[derive(Debug, Clone, Copy)]
struct ProcessCpuBaseline {
    cpu_100ns: u64,
    at: Instant,
}

#[derive(Debug, Clone, Copy)]
struct ProcessIoBaseline {
    read_bytes: u64,
    write_bytes: u64,
    at: Instant,
}

#[derive(Debug, Clone, Copy)]
struct ProcessMemoryBaseline {
    private_bytes: u64,
    at: Instant,
}

#[derive(Debug, Clone, Copy)]
struct InterfaceBaseline {
    received_bytes: u64,
    sent_bytes: u64,
    at: Instant,
}

#[derive(Debug, Clone, Copy)]
struct ProcessSnapshot {
    identity: ProcessInstanceId,
    cpu_100ns: u64,
}

/// Real Windows metric source. Use one instance for the lifetime of a metric
/// collection run so cumulative-counter baselines and PDH handles stay stable.
pub struct WindowsMetricSource {
    cpu_query: Result<PdhQuery, String>,
    disk_query: Result<PdhQuery, String>,
    gpu_query: Result<PdhQuery, String>,
    previous_system_times: Option<(u64, u64, u64)>,
    previous_process_cpu: HashMap<ProcessInstanceId, ProcessCpuBaseline>,
    previous_process_private_bytes: HashMap<ProcessInstanceId, ProcessMemoryBaseline>,
    previous_process_io: HashMap<ProcessInstanceId, ProcessIoBaseline>,
    previous_interfaces: HashMap<String, InterfaceBaseline>,
    logical_processor_count: usize,
}

impl WindowsMetricSource {
    pub fn new() -> Self {
        Self {
            cpu_query: PdhQuery::open(&CPU_COUNTERS),
            disk_query: PdhQuery::open(&DISK_COUNTERS),
            gpu_query: PdhQuery::open(&GPU_COUNTERS),
            previous_system_times: None,
            previous_process_cpu: HashMap::new(),
            previous_process_private_bytes: HashMap::new(),
            previous_process_io: HashMap::new(),
            previous_interfaces: HashMap::new(),
            logical_processor_count: 0,
        }
    }
}

impl Default for WindowsMetricSource {
    fn default() -> Self {
        Self::new()
    }
}

impl MetricSource for WindowsMetricSource {
    fn sample(&mut self, group: MetricGroup, timestamp: SystemTime) -> Vec<MetricSample> {
        match group {
            MetricGroup::Cpu => self.sample_cpu(timestamp),
            MetricGroup::Memory => self.sample_memory(timestamp),
            MetricGroup::Disk => self.sample_disk(timestamp),
            MetricGroup::Network => self.sample_network(timestamp),
            MetricGroup::Gpu => self.sample_gpu(timestamp),
        }
    }
}

impl WindowsMetricSource {
    fn sample_cpu(&mut self, timestamp: SystemTime) -> Vec<MetricSample> {
        let mut samples = Vec::new();
        match system_times() {
            Ok(current) => {
                match cpu_utilization_percent(self.previous_system_times, current) {
                    CpuUtilization::Available(value) => samples.push(available(
                        timestamp,
                        MetricType::SystemCpuUtilizationPercent,
                        value,
                        "GetSystemTimes cumulative idle/kernel/user delta",
                        None,
                        None,
                    )),
                    CpuUtilization::FirstSample => samples.push(unavailable(
                        timestamp,
                        MetricType::SystemCpuUtilizationPercent,
                        CollectionStatus::FirstSample,
                        "GetSystemTimes",
                        None,
                        None,
                        Some("a second cumulative-time sample is required".to_owned()),
                    )),
                    CpuUtilization::CounterReset => samples.push(unavailable(
                        timestamp,
                        MetricType::SystemCpuUtilizationPercent,
                        CollectionStatus::CounterReset,
                        "GetSystemTimes",
                        None,
                        None,
                        Some("system time counter decreased between samples".to_owned()),
                    )),
                    CpuUtilization::InvalidInterval => samples.push(unavailable(
                        timestamp,
                        MetricType::SystemCpuUtilizationPercent,
                        CollectionStatus::NoData,
                        "GetSystemTimes",
                        None,
                        None,
                        Some("system CPU counters did not advance".to_owned()),
                    )),
                }
                self.previous_system_times = Some(current);
            }
            Err(error) => samples.push(failed(
                timestamp,
                MetricType::SystemCpuUtilizationPercent,
                "GetSystemTimes",
                None,
                None,
                error.to_string(),
            )),
        }

        // SAFETY: GetActiveProcessorCount has no pointer arguments. ALL_PROCESSOR_GROUPS
        // includes every active Windows processor group on high-core systems.
        let processor_count = unsafe { GetActiveProcessorCount(ALL_PROCESSOR_GROUPS) as usize };
        if processor_count != self.logical_processor_count {
            self.logical_processor_count = processor_count;
            self.previous_process_cpu.clear();
        }

        let now = Instant::now();
        match enumerate_processes() {
            Ok((processes, process_count, unavailable_count)) => {
                let mut current_ids = HashSet::with_capacity(processes.len());
                for process in processes {
                    current_ids.insert(process.identity);
                    let previous =
                        cpu_baseline_for_identity(&self.previous_process_cpu, process.identity);
                    let utilization = process_cpu_percent(
                        previous.map(|baseline| baseline.cpu_100ns),
                        process.cpu_100ns,
                        previous.map_or(std::time::Duration::ZERO, |baseline| {
                            now.saturating_duration_since(baseline.at)
                        }),
                        self.logical_processor_count,
                    );
                    match utilization {
                        CpuUtilization::Available(value) => samples.push(available(
                            timestamp,
                            MetricType::ProcessCpuUtilizationPercent,
                            value,
                            "GetProcessTimes; normalized to logical machine capacity",
                            Some(process_scope(process.identity)),
                            Some(process.identity),
                        )),
                        CpuUtilization::FirstSample => samples.push(unavailable(
                            timestamp,
                            MetricType::ProcessCpuUtilizationPercent,
                            CollectionStatus::FirstSample,
                            "GetProcessTimes",
                            Some(process_scope(process.identity)),
                            Some(process.identity),
                            Some("a process CPU baseline is not available yet".to_owned()),
                        )),
                        CpuUtilization::CounterReset => samples.push(unavailable(
                            timestamp,
                            MetricType::ProcessCpuUtilizationPercent,
                            CollectionStatus::CounterReset,
                            "GetProcessTimes",
                            Some(process_scope(process.identity)),
                            Some(process.identity),
                            Some(
                                "process CPU time decreased or the process instance changed"
                                    .to_owned(),
                            ),
                        )),
                        CpuUtilization::InvalidInterval => samples.push(unavailable(
                            timestamp,
                            MetricType::ProcessCpuUtilizationPercent,
                            CollectionStatus::NoData,
                            "GetProcessTimes",
                            Some(process_scope(process.identity)),
                            Some(process.identity),
                            Some(
                                "sampling interval or logical processor count is invalid"
                                    .to_owned(),
                            ),
                        )),
                    }
                    let nanos = process.cpu_100ns.saturating_mul(100) as f64;
                    samples.push(available(
                        timestamp,
                        MetricType::ProcessCpuTimeNanoseconds,
                        nanos,
                        "GetProcessTimes cumulative kernel plus user time",
                        Some(process_scope(process.identity)),
                        Some(process.identity),
                    ));
                    self.previous_process_cpu.insert(
                        process.identity,
                        ProcessCpuBaseline {
                            cpu_100ns: process.cpu_100ns,
                            at: now,
                        },
                    );
                }
                self.previous_process_cpu
                    .retain(|identity, _| current_ids.contains(identity));
                if unavailable_count > 0 {
                    let scope = Some(format!(
                        "process-enumeration;candidate_count={process_count};unavailable_count={unavailable_count}"
                    ));
                    let error = Some(format!(
                        "{unavailable_count} of {process_count} process snapshots were unavailable because a process exited or Windows denied access"
                    ));
                    for metric_type in [
                        MetricType::ProcessCpuUtilizationPercent,
                        MetricType::ProcessCpuTimeNanoseconds,
                    ] {
                        samples.push(unavailable(
                            timestamp,
                            metric_type,
                            CollectionStatus::NoData,
                            "EnumProcesses/GetProcessTimes coverage",
                            scope.clone(),
                            None,
                            error.clone(),
                        ));
                    }
                }
            }
            Err(error) => {
                for metric_type in [
                    MetricType::ProcessCpuUtilizationPercent,
                    MetricType::ProcessCpuTimeNanoseconds,
                ] {
                    samples.push(failed(
                        timestamp,
                        metric_type,
                        "EnumProcesses/GetProcessTimes",
                        None,
                        None,
                        error.clone(),
                    ));
                }
            }
        }

        match &mut self.cpu_query {
            Ok(query) => match query.collect() {
                Ok(first) => {
                    for (path, metric_type, source) in [
                        (
                            CPU_COUNTERS[0],
                            MetricType::CpuCoreUtilizationPercent,
                            "PDH Processor Information % Processor Utility",
                        ),
                        (
                            CPU_COUNTERS[1],
                            MetricType::CpuFrequencyMegahertz,
                            "PDH Processor Information Processor Frequency",
                        ),
                    ] {
                        append_pdh_array(
                            &mut samples,
                            query,
                            PdhArrayMapping {
                                path,
                                metric_type,
                                source,
                                scope_prefix: "core",
                                multiplier: 1.0,
                            },
                            timestamp,
                            first,
                        );
                    }
                    append_pdh_single(
                        &mut samples,
                        query,
                        CPU_COUNTERS[2],
                        MetricType::ContextSwitchesPerSecond,
                        "PDH System Context Switches/sec",
                        timestamp,
                        first,
                        1.0,
                    );
                }
                Err(error) => {
                    for metric_type in [
                        MetricType::CpuCoreUtilizationPercent,
                        MetricType::CpuFrequencyMegahertz,
                        MetricType::ContextSwitchesPerSecond,
                    ] {
                        samples.push(failed(
                            timestamp,
                            metric_type,
                            "PDH Processor Information/System",
                            None,
                            None,
                            error.clone(),
                        ));
                    }
                }
            },
            Err(error) => {
                for metric_type in [
                    MetricType::CpuCoreUtilizationPercent,
                    MetricType::CpuFrequencyMegahertz,
                    MetricType::ContextSwitchesPerSecond,
                ] {
                    samples.push(failed(
                        timestamp,
                        metric_type,
                        "PDH Processor Information/System",
                        None,
                        None,
                        error.clone(),
                    ));
                }
            }
        }
        samples
    }

    fn sample_memory(&mut self, timestamp: SystemTime) -> Vec<MetricSample> {
        let mut samples = Vec::new();
        let mut info = PERFORMANCE_INFORMATION {
            cb: size_of::<PERFORMANCE_INFORMATION>() as u32,
            ..Default::default()
        };
        // SAFETY: `info` is a writable, correctly sized PERFORMANCE_INFORMATION.
        match unsafe { GetPerformanceInfo(&mut info, info.cb) } {
            Ok(()) => {
                let page_size = info.PageSize as u64;
                let values = [
                    (
                        MetricType::PhysicalMemoryTotalBytes,
                        info.PhysicalTotal as u64,
                        "GetPerformanceInfo.PhysicalTotal × PageSize",
                    ),
                    (
                        MetricType::PhysicalMemoryAvailableBytes,
                        info.PhysicalAvailable as u64,
                        "GetPerformanceInfo.PhysicalAvailable × PageSize",
                    ),
                    (
                        MetricType::CommitMemoryUsedBytes,
                        info.CommitTotal as u64,
                        "GetPerformanceInfo.CommitTotal × PageSize",
                    ),
                    (
                        MetricType::CommitMemoryLimitBytes,
                        info.CommitLimit as u64,
                        "GetPerformanceInfo.CommitLimit × PageSize",
                    ),
                ];
                for (metric_type, pages, source) in values {
                    match pages_to_bytes(pages, page_size) {
                        Some(bytes) => samples.push(available(
                            timestamp,
                            metric_type,
                            bytes as f64,
                            source,
                            None,
                            None,
                        )),
                        None => samples.push(failed(
                            timestamp,
                            metric_type,
                            source,
                            None,
                            None,
                            "page count to byte conversion overflowed".to_owned(),
                        )),
                    }
                }
                if let (Some(total), Some(available_bytes)) = (
                    pages_to_bytes(info.PhysicalTotal as u64, page_size),
                    pages_to_bytes(info.PhysicalAvailable as u64, page_size),
                ) {
                    if available_bytes <= total {
                        samples.push(available(
                            timestamp,
                            MetricType::PhysicalMemoryUsedBytes,
                            (total - available_bytes) as f64,
                            "GetPerformanceInfo.PhysicalTotal minus PhysicalAvailable",
                            None,
                            None,
                        ));
                    } else {
                        samples.push(failed(
                            timestamp,
                            MetricType::PhysicalMemoryUsedBytes,
                            "GetPerformanceInfo",
                            None,
                            None,
                            "available physical memory exceeded total memory".to_owned(),
                        ));
                    }
                }
            }
            Err(error) => {
                for metric_type in [
                    MetricType::PhysicalMemoryTotalBytes,
                    MetricType::PhysicalMemoryUsedBytes,
                    MetricType::PhysicalMemoryAvailableBytes,
                    MetricType::CommitMemoryUsedBytes,
                    MetricType::CommitMemoryLimitBytes,
                ] {
                    samples.push(failed(
                        timestamp,
                        metric_type,
                        "GetPerformanceInfo",
                        None,
                        None,
                        error.to_string(),
                    ));
                }
            }
        }

        let now = Instant::now();
        match enumerate_process_ids() {
            Ok(process_ids) => {
                let mut current_ids = HashSet::with_capacity(process_ids.len());
                for process_id in process_ids {
                    if process_id == 0 {
                        continue;
                    }
                    match process_memory(process_id) {
                        Ok((identity, working_set, private_bytes)) => {
                            current_ids.insert(identity);
                            samples.push(available(
                                timestamp,
                                MetricType::ProcessWorkingSetBytes,
                                working_set as f64,
                                "GetProcessMemoryInfo.PROCESS_MEMORY_COUNTERS_EX.WorkingSetSize",
                                Some(process_scope(identity)),
                                Some(identity),
                            ));
                            samples.push(available(
                                timestamp,
                                MetricType::ProcessPrivateBytes,
                                private_bytes as f64,
                                "GetProcessMemoryInfo.PROCESS_MEMORY_COUNTERS_EX.PrivateUsage",
                                Some(process_scope(identity)),
                                Some(identity),
                            ));
                            if let Some(previous) =
                                self.previous_process_private_bytes.get(&identity).copied()
                            {
                                let delta = private_bytes as i128 - previous.private_bytes as i128;
                                samples.push(available_signed(
                                    timestamp,
                                    MetricType::ProcessMemoryDeltaBytes,
                                    delta as f64,
                                    "GetProcessMemoryInfo PrivateUsage delta since prior memory sample",
                                    Some(format!(
                                        "{}; interval_ns={}",
                                        process_scope(identity),
                                        now.saturating_duration_since(previous.at).as_nanos()
                                    )),
                                    Some(identity),
                                ));
                            } else {
                                samples.push(unavailable(
                                    timestamp,
                                    MetricType::ProcessMemoryDeltaBytes,
                                    CollectionStatus::FirstSample,
                                    "GetProcessMemoryInfo PrivateUsage delta",
                                    Some(process_scope(identity)),
                                    Some(identity),
                                    Some(
                                        "a prior process private-memory sample is required"
                                            .to_owned(),
                                    ),
                                ));
                            }
                            self.previous_process_private_bytes.insert(
                                identity,
                                ProcessMemoryBaseline {
                                    private_bytes,
                                    at: now,
                                },
                            );
                        }
                        Err(error) => {
                            for metric_type in [
                                MetricType::ProcessWorkingSetBytes,
                                MetricType::ProcessPrivateBytes,
                                MetricType::ProcessMemoryDeltaBytes,
                            ] {
                                samples.push(failed(
                                    timestamp,
                                    metric_type,
                                    "GetProcessMemoryInfo",
                                    Some(format!("pid:{process_id}")),
                                    None,
                                    error.clone(),
                                ));
                            }
                        }
                    }
                }
                self.previous_process_private_bytes
                    .retain(|identity, _| current_ids.contains(identity));
            }
            Err(error) => samples.push(failed(
                timestamp,
                MetricType::ProcessWorkingSetBytes,
                "EnumProcesses/GetProcessMemoryInfo",
                None,
                None,
                error,
            )),
        }
        samples
    }

    fn sample_disk(&mut self, timestamp: SystemTime) -> Vec<MetricSample> {
        let mut samples = Vec::new();
        match &mut self.disk_query {
            Ok(query) => match query.collect() {
                Ok(first) => {
                    for mapping in DISK_MAPPING {
                        append_pdh_array(&mut samples, query, mapping, timestamp, first);
                    }
                }
                Err(error) => {
                    for metric_type in DISK_METRIC_TYPES {
                        samples.push(failed(
                            timestamp,
                            metric_type,
                            "PDH PhysicalDisk/LogicalDisk",
                            None,
                            None,
                            error.clone(),
                        ));
                    }
                }
            },
            Err(error) => {
                for metric_type in DISK_METRIC_TYPES {
                    samples.push(failed(
                        timestamp,
                        metric_type,
                        "PDH PhysicalDisk/LogicalDisk",
                        None,
                        None,
                        error.clone(),
                    ));
                }
            }
        }

        let now = Instant::now();
        match enumerate_process_ids() {
            Ok(process_ids) => {
                let mut current_ids = HashSet::with_capacity(process_ids.len());
                for process_id in process_ids {
                    if process_id == 0 {
                        continue;
                    }
                    match process_io(process_id) {
                        Ok((identity, read_bytes, write_bytes)) => {
                            current_ids.insert(identity);
                            let previous = self.previous_process_io.get(&identity).copied();
                            for (metric_type, current, previous_value) in [
                                (
                                    MetricType::ProcessIoReadBytesPerSecond,
                                    read_bytes,
                                    previous.map(|baseline| baseline.read_bytes),
                                ),
                                (
                                    MetricType::ProcessIoWriteBytesPerSecond,
                                    write_bytes,
                                    previous.map(|baseline| baseline.write_bytes),
                                ),
                            ] {
                                let rate = counter_rate(
                                    previous_value,
                                    current,
                                    previous.map_or(std::time::Duration::ZERO, |baseline| {
                                        now.saturating_duration_since(baseline.at)
                                    }),
                                );
                                append_counter_rate(
                                    &mut samples,
                                    timestamp,
                                    metric_type,
                                    "GetProcessIoCounters cumulative transfer count; includes all process I/O, not physical-disk-specific",
                                    Some(process_scope(identity)),
                                    Some(identity),
                                    rate,
                                );
                            }
                            self.previous_process_io.insert(
                                identity,
                                ProcessIoBaseline {
                                    read_bytes,
                                    write_bytes,
                                    at: now,
                                },
                            );
                        }
                        Err(error) => {
                            for metric_type in [
                                MetricType::ProcessIoReadBytesPerSecond,
                                MetricType::ProcessIoWriteBytesPerSecond,
                            ] {
                                samples.push(failed(
                                    timestamp,
                                    metric_type,
                                    "GetProcessIoCounters",
                                    Some(format!("pid:{process_id}")),
                                    None,
                                    error.clone(),
                                ));
                            }
                        }
                    }
                }
                self.previous_process_io
                    .retain(|identity, _| current_ids.contains(identity));
            }
            Err(error) => {
                for metric_type in [
                    MetricType::ProcessIoReadBytesPerSecond,
                    MetricType::ProcessIoWriteBytesPerSecond,
                ] {
                    samples.push(failed(
                        timestamp,
                        metric_type,
                        "EnumProcesses/GetProcessIoCounters",
                        None,
                        None,
                        error.clone(),
                    ));
                }
            }
        }
        samples
    }

    fn sample_network(&mut self, timestamp: SystemTime) -> Vec<MetricSample> {
        let mut samples = Vec::new();
        match interfaces() {
            Ok(rows) => {
                let now = Instant::now();
                let mut current_keys = HashSet::with_capacity(rows.len());
                let mut sum_received = 0.0;
                let mut sum_sent = 0.0;
                let mut available_interfaces = 0_usize;
                let mut incomplete_interfaces = 0_usize;
                for row in rows {
                    if row.Type == IF_TYPE_SOFTWARE_LOOPBACK {
                        continue;
                    }
                    let alias = fixed_wide_string(&row.Alias);
                    let key = format!("ifindex:{}:{}", row.InterfaceIndex, alias);
                    current_keys.insert(key.clone());
                    let scope = format!(
                        "ifindex:{};alias:{};oper_status:{};media_connect_state:{}",
                        row.InterfaceIndex, alias, row.OperStatus.0, row.MediaConnectState.0
                    );
                    if row.OperStatus.0 != 1 {
                        self.previous_interfaces.remove(&key);
                        for metric_type in [
                            MetricType::NetworkDownloadBytesPerSecond,
                            MetricType::NetworkUploadBytesPerSecond,
                        ] {
                            samples.push(unavailable(
                                timestamp,
                                metric_type,
                                CollectionStatus::NoData,
                                "GetIfTable2 MIB_IF_ROW2 cumulative octets",
                                Some(scope.clone()),
                                None,
                                Some("network interface is not operational".to_owned()),
                            ));
                        }
                        continue;
                    }
                    let previous = self.previous_interfaces.get(&key).copied();
                    let rates = [
                        (
                            MetricType::NetworkDownloadBytesPerSecond,
                            row.InOctets,
                            previous.map(|value| value.received_bytes),
                        ),
                        (
                            MetricType::NetworkUploadBytesPerSecond,
                            row.OutOctets,
                            previous.map(|value| value.sent_bytes),
                        ),
                    ];
                    let mut values = [None, None];
                    for (index, (metric_type, current, old)) in rates.into_iter().enumerate() {
                        match counter_rate(
                            old,
                            current,
                            previous.map_or(std::time::Duration::ZERO, |baseline| {
                                now.saturating_duration_since(baseline.at)
                            }),
                        ) {
                            CounterRate::Available(value) => {
                                values[index] = Some(value);
                                samples.push(available(
                                    timestamp,
                                    metric_type,
                                    value,
                                    "GetIfTable2 MIB_IF_ROW2 InOctets/OutOctets delta",
                                    Some(scope.clone()),
                                    None,
                                ));
                            }
                            CounterRate::FirstSample => {
                                incomplete_interfaces += 1;
                                samples.push(unavailable(
                                    timestamp,
                                    metric_type,
                                    CollectionStatus::FirstSample,
                                    "GetIfTable2 MIB_IF_ROW2 InOctets/OutOctets",
                                    Some(scope.clone()),
                                    None,
                                    Some(
                                        "a second interface-counter sample is required".to_owned(),
                                    ),
                                ));
                            }
                            CounterRate::CounterReset => {
                                incomplete_interfaces += 1;
                                samples.push(unavailable(
                                    timestamp,
                                    metric_type,
                                    CollectionStatus::CounterReset,
                                    "GetIfTable2 MIB_IF_ROW2 InOctets/OutOctets",
                                    Some(scope.clone()),
                                    None,
                                    Some("interface cumulative byte counter decreased".to_owned()),
                                ));
                            }
                            CounterRate::InvalidInterval => {
                                incomplete_interfaces += 1;
                                samples.push(unavailable(
                                    timestamp,
                                    metric_type,
                                    CollectionStatus::NoData,
                                    "GetIfTable2 MIB_IF_ROW2 InOctets/OutOctets",
                                    Some(scope.clone()),
                                    None,
                                    Some("interface sampling interval is invalid".to_owned()),
                                ));
                            }
                        }
                    }
                    if let (Some(received), Some(sent)) = (values[0], values[1]) {
                        sum_received += received;
                        sum_sent += sent;
                        available_interfaces += 1;
                    }
                    self.previous_interfaces.insert(
                        key,
                        InterfaceBaseline {
                            received_bytes: row.InOctets,
                            sent_bytes: row.OutOctets,
                            at: now,
                        },
                    );
                }
                self.previous_interfaces
                    .retain(|key, _| current_keys.contains(key));

                let total_scope = Some(
                    "sum of operational non-loopback MIB_IF_ROW2 interface counters; virtual/bridged adapters can overlap".to_owned(),
                );
                if available_interfaces > 0 {
                    let status = if incomplete_interfaces == 0 {
                        CollectionStatus::Available
                    } else {
                        CollectionStatus::Partial
                    };
                    samples.push(metric_with_status(
                        timestamp,
                        MetricType::NetworkTotalDownloadBytesPerSecond,
                        sum_received,
                        status,
                        "GetIfTable2 aggregate of operational interfaces",
                        total_scope.clone(),
                    ));
                    samples.push(metric_with_status(
                        timestamp,
                        MetricType::NetworkTotalUploadBytesPerSecond,
                        sum_sent,
                        status,
                        "GetIfTable2 aggregate of operational interfaces",
                        total_scope,
                    ));
                } else {
                    let status = CollectionStatus::NoData;
                    for metric_type in [
                        MetricType::NetworkTotalDownloadBytesPerSecond,
                        MetricType::NetworkTotalUploadBytesPerSecond,
                    ] {
                        samples.push(unavailable(
                            timestamp,
                            metric_type,
                            status,
                            "GetIfTable2 aggregate of operational interfaces",
                            total_scope.clone(),
                            None,
                            Some(
                                "no interface has two valid cumulative-counter samples".to_owned(),
                            ),
                        ));
                    }
                }
            }
            Err(error) => {
                for metric_type in [
                    MetricType::NetworkDownloadBytesPerSecond,
                    MetricType::NetworkUploadBytesPerSecond,
                    MetricType::NetworkTotalDownloadBytesPerSecond,
                    MetricType::NetworkTotalUploadBytesPerSecond,
                ] {
                    samples.push(failed(
                        timestamp,
                        metric_type,
                        "GetIfTable2",
                        None,
                        None,
                        error.clone(),
                    ));
                }
            }
        }

        match tcp_owner_rows() {
            Ok(rows) => {
                let mut process_counts = BTreeMap::<u32, u64>::new();
                let mut established = 0_u64;
                for row in rows {
                    if row.1 == MIB_TCP_STATE_ESTAB.0 as u32 {
                        established += 1;
                    }
                    *process_counts.entry(row.0).or_default() += 1;
                }
                samples.push(available(
                    timestamp,
                    MetricType::TcpConnectionCount,
                    process_counts.values().sum::<u64>() as f64,
                    "GetExtendedTcpTable TCP_TABLE_OWNER_PID_ALL IPv4+IPv6",
                    Some(format!("all_states; established={established}")),
                    None,
                ));
                for (process_id, count) in process_counts {
                    // PID 0 rows are kernel/unowned TIME_WAIT and listener sockets;
                    // they are included in the all-process total but are not a process.
                    if process_id == 0 {
                        continue;
                    }
                    let identity = process_identity(process_id).ok();
                    samples.push(available(
                        timestamp,
                        MetricType::ProcessTcpConnectionCount,
                        count as f64,
                        "GetExtendedTcpTable owner-PID rows; connection count, no byte-rate attribution",
                        Some(format!("pid:{process_id};tcp_connections")),
                        identity,
                    ));
                }
            }
            Err(error) => {
                for metric_type in [
                    MetricType::TcpConnectionCount,
                    MetricType::ProcessTcpConnectionCount,
                ] {
                    samples.push(failed(
                        timestamp,
                        metric_type,
                        "GetExtendedTcpTable TCP_TABLE_OWNER_PID_ALL",
                        None,
                        None,
                        error.clone(),
                    ));
                }
            }
        }
        samples
    }

    fn sample_gpu(&mut self, timestamp: SystemTime) -> Vec<MetricSample> {
        let mut samples = Vec::new();
        match &mut self.gpu_query {
            Ok(query) => match query.collect() {
                Ok(first) => {
                    for mapping in GPU_MAPPING {
                        append_pdh_array(&mut samples, query, mapping, timestamp, first);
                    }
                }
                Err(error) => {
                    for metric_type in GPU_METRIC_TYPES {
                        samples.push(failed(
                            timestamp,
                            metric_type,
                            "PDH GPU Engine/GPU Adapter Memory/GPU Process Memory",
                            None,
                            None,
                            error.clone(),
                        ));
                    }
                }
            },
            Err(error) => {
                for metric_type in GPU_METRIC_TYPES {
                    samples.push(failed(
                        timestamp,
                        metric_type,
                        "PDH GPU Engine/GPU Adapter Memory/GPU Process Memory",
                        None,
                        None,
                        error.clone(),
                    ));
                }
            }
        }
        for (metric_type, source) in [
            (
                MetricType::TemperatureCelsius,
                "no vendor-neutral Windows CPU/GPU temperature source is available",
            ),
            (
                MetricType::PowerWatts,
                "no vendor-neutral Windows CPU/GPU power source is available",
            ),
        ] {
            samples.push(unavailable(
                timestamp,
                metric_type,
                CollectionStatus::Unsupported,
                "Windows hardware telemetry capability check",
                None,
                None,
                Some(source.to_owned()),
            ));
        }
        samples
    }
}

#[derive(Clone, Copy)]
struct PdhArrayMapping {
    path: &'static str,
    metric_type: MetricType,
    source: &'static str,
    scope_prefix: &'static str,
    multiplier: f64,
}

const DISK_MAPPING: [PdhArrayMapping; 12] = [
    PdhArrayMapping {
        path: DISK_COUNTERS[0],
        metric_type: MetricType::DiskReadBytesPerSecond,
        source: "PDH PhysicalDisk Disk Read Bytes/sec",
        scope_prefix: "physical",
        multiplier: 1.0,
    },
    PdhArrayMapping {
        path: DISK_COUNTERS[1],
        metric_type: MetricType::DiskWriteBytesPerSecond,
        source: "PDH PhysicalDisk Disk Write Bytes/sec",
        scope_prefix: "physical",
        multiplier: 1.0,
    },
    PdhArrayMapping {
        path: DISK_COUNTERS[2],
        metric_type: MetricType::DiskReadOperationsPerSecond,
        source: "PDH PhysicalDisk Disk Reads/sec",
        scope_prefix: "physical",
        multiplier: 1.0,
    },
    PdhArrayMapping {
        path: DISK_COUNTERS[3],
        metric_type: MetricType::DiskWriteOperationsPerSecond,
        source: "PDH PhysicalDisk Disk Writes/sec",
        scope_prefix: "physical",
        multiplier: 1.0,
    },
    PdhArrayMapping {
        path: DISK_COUNTERS[8],
        metric_type: MetricType::DiskReadBytesPerSecond,
        source: "PDH LogicalDisk Disk Read Bytes/sec",
        scope_prefix: "logical",
        multiplier: 1.0,
    },
    PdhArrayMapping {
        path: DISK_COUNTERS[9],
        metric_type: MetricType::DiskWriteBytesPerSecond,
        source: "PDH LogicalDisk Disk Write Bytes/sec",
        scope_prefix: "logical",
        multiplier: 1.0,
    },
    PdhArrayMapping {
        path: DISK_COUNTERS[10],
        metric_type: MetricType::DiskReadOperationsPerSecond,
        source: "PDH LogicalDisk Disk Reads/sec",
        scope_prefix: "logical",
        multiplier: 1.0,
    },
    PdhArrayMapping {
        path: DISK_COUNTERS[11],
        metric_type: MetricType::DiskWriteOperationsPerSecond,
        source: "PDH LogicalDisk Disk Writes/sec",
        scope_prefix: "logical",
        multiplier: 1.0,
    },
    PdhArrayMapping {
        path: DISK_COUNTERS[12],
        metric_type: MetricType::DiskAverageReadResponseMilliseconds,
        source: "PDH PhysicalDisk Avg. Disk sec/Read converted to milliseconds",
        scope_prefix: "physical",
        multiplier: 1000.0,
    },
    PdhArrayMapping {
        path: DISK_COUNTERS[13],
        metric_type: MetricType::DiskAverageWriteResponseMilliseconds,
        source: "PDH PhysicalDisk Avg. Disk sec/Write converted to milliseconds",
        scope_prefix: "physical",
        multiplier: 1000.0,
    },
    PdhArrayMapping {
        path: DISK_COUNTERS[14],
        metric_type: MetricType::DiskQueueLength,
        source: "PDH PhysicalDisk Avg. Disk Queue Length",
        scope_prefix: "physical",
        multiplier: 1.0,
    },
    PdhArrayMapping {
        path: DISK_COUNTERS[15],
        metric_type: MetricType::DiskActivePercent,
        source: "PDH PhysicalDisk % Disk Time",
        scope_prefix: "physical",
        multiplier: 1.0,
    },
];

const DISK_METRIC_TYPES: [MetricType; 8] = [
    MetricType::DiskReadBytesPerSecond,
    MetricType::DiskWriteBytesPerSecond,
    MetricType::DiskReadOperationsPerSecond,
    MetricType::DiskWriteOperationsPerSecond,
    MetricType::DiskAverageReadResponseMilliseconds,
    MetricType::DiskAverageWriteResponseMilliseconds,
    MetricType::DiskQueueLength,
    MetricType::DiskActivePercent,
];

const GPU_MAPPING: [PdhArrayMapping; 5] = [
    PdhArrayMapping {
        path: GPU_COUNTERS[0],
        metric_type: MetricType::GpuEngineUtilizationPercent,
        source: "PDH GPU Engine Utilization Percentage",
        scope_prefix: "engine",
        multiplier: 1.0,
    },
    PdhArrayMapping {
        path: GPU_COUNTERS[1],
        metric_type: MetricType::GpuDedicatedMemoryBytes,
        source: "PDH GPU Adapter Memory Dedicated Usage",
        scope_prefix: "adapter",
        multiplier: 1.0,
    },
    PdhArrayMapping {
        path: GPU_COUNTERS[2],
        metric_type: MetricType::GpuSharedMemoryBytes,
        source: "PDH GPU Adapter Memory Shared Usage",
        scope_prefix: "adapter",
        multiplier: 1.0,
    },
    PdhArrayMapping {
        path: GPU_COUNTERS[3],
        metric_type: MetricType::GpuDedicatedMemoryBytes,
        source: "PDH GPU Process Memory Dedicated Usage",
        scope_prefix: "process",
        multiplier: 1.0,
    },
    PdhArrayMapping {
        path: GPU_COUNTERS[4],
        metric_type: MetricType::GpuSharedMemoryBytes,
        source: "PDH GPU Process Memory Shared Usage",
        scope_prefix: "process",
        multiplier: 1.0,
    },
];

const GPU_METRIC_TYPES: [MetricType; 3] = [
    MetricType::GpuEngineUtilizationPercent,
    MetricType::GpuDedicatedMemoryBytes,
    MetricType::GpuSharedMemoryBytes,
];

fn append_pdh_array(
    samples: &mut Vec<MetricSample>,
    query: &PdhQuery,
    mapping: PdhArrayMapping,
    timestamp: SystemTime,
    first: bool,
) {
    let PdhArrayMapping {
        path,
        metric_type,
        source,
        scope_prefix,
        multiplier,
    } = mapping;
    if let Err(error) = query.registration_error(path) {
        samples.push(unavailable(
            timestamp,
            metric_type,
            pdh_error_status(&error),
            source,
            Some(scope_prefix.to_owned()),
            None,
            Some(error.to_string()),
        ));
        return;
    }
    if first {
        samples.push(unavailable(
            timestamp,
            metric_type,
            CollectionStatus::FirstSample,
            source,
            Some(scope_prefix.to_owned()),
            None,
            Some("PDH needs another collection before producing a formatted value".to_owned()),
        ));
        return;
    }
    match query.read_array(path) {
        Ok(values) if values.is_empty() => samples.push(unavailable(
            timestamp,
            metric_type,
            CollectionStatus::NoData,
            source,
            Some(scope_prefix.to_owned()),
            None,
            Some("PDH counter is registered but currently has no instances".to_owned()),
        )),
        Ok(values) => {
            for (instance, value) in values {
                if metric_type == MetricType::CpuCoreUtilizationPercent
                    && instance.eq_ignore_ascii_case("_Total")
                {
                    continue;
                }
                let scope = format!("{scope_prefix}:{instance}");
                let process_instance_id = if scope_prefix == "process" {
                    process_id_from_gpu_instance(&instance)
                        .and_then(|process_id| process_identity(process_id).ok())
                } else {
                    None
                };
                match value {
                    Ok(value) => samples.push(available(
                        timestamp,
                        metric_type,
                        value * multiplier,
                        source,
                        Some(scope),
                        process_instance_id,
                    )),
                    Err(error) => samples.push(unavailable(
                        timestamp,
                        metric_type,
                        pdh_error_status(&error),
                        source,
                        Some(scope),
                        process_instance_id,
                        Some(error.to_string()),
                    )),
                }
            }
        }
        Err(error) => samples.push(unavailable(
            timestamp,
            metric_type,
            pdh_error_status(&error),
            source,
            Some(scope_prefix.to_owned()),
            None,
            Some(error.to_string()),
        )),
    }
}

#[allow(clippy::too_many_arguments)]
fn append_pdh_single(
    samples: &mut Vec<MetricSample>,
    query: &PdhQuery,
    path: &str,
    metric_type: MetricType,
    source: &str,
    timestamp: SystemTime,
    first: bool,
    multiplier: f64,
) {
    if let Err(error) = query.registration_error(path) {
        samples.push(unavailable(
            timestamp,
            metric_type,
            pdh_error_status(&error),
            source,
            None,
            None,
            Some(error.to_string()),
        ));
        return;
    }
    if first {
        samples.push(unavailable(
            timestamp,
            metric_type,
            CollectionStatus::FirstSample,
            source,
            None,
            None,
            Some("PDH requires a second sample for rate counters".to_owned()),
        ));
        return;
    }
    match query.read_single(path) {
        Ok(value) => samples.push(available(
            timestamp,
            metric_type,
            value * multiplier,
            source,
            None,
            None,
        )),
        Err(error) => samples.push(unavailable(
            timestamp,
            metric_type,
            pdh_error_status(&error),
            source,
            None,
            None,
            Some(error.to_string()),
        )),
    }
}

fn append_counter_rate(
    samples: &mut Vec<MetricSample>,
    timestamp: SystemTime,
    metric_type: MetricType,
    source: &str,
    scope: Option<String>,
    identity: Option<ProcessInstanceId>,
    rate: CounterRate,
) {
    match rate {
        CounterRate::Available(value) => samples.push(available(
            timestamp,
            metric_type,
            value,
            source,
            scope,
            identity,
        )),
        CounterRate::FirstSample => samples.push(unavailable(
            timestamp,
            metric_type,
            CollectionStatus::FirstSample,
            source,
            scope,
            identity,
            Some("a second cumulative-counter sample is required".to_owned()),
        )),
        CounterRate::CounterReset => samples.push(unavailable(
            timestamp,
            metric_type,
            CollectionStatus::CounterReset,
            source,
            scope,
            identity,
            Some("cumulative process I/O counter decreased".to_owned()),
        )),
        CounterRate::InvalidInterval => samples.push(unavailable(
            timestamp,
            metric_type,
            CollectionStatus::NoData,
            source,
            scope,
            identity,
            Some("sampling interval is zero or invalid".to_owned()),
        )),
    }
}

fn available(
    timestamp: SystemTime,
    metric_type: MetricType,
    value: f64,
    source: impl Into<String>,
    scope: Option<String>,
    identity: Option<ProcessInstanceId>,
) -> MetricSample {
    MetricSample::available(timestamp, metric_type, value, source, scope, identity)
}

fn available_signed(
    timestamp: SystemTime,
    metric_type: MetricType,
    value: f64,
    source: impl Into<String>,
    scope: Option<String>,
    identity: Option<ProcessInstanceId>,
) -> MetricSample {
    let mut sample =
        MetricSample::available(timestamp, metric_type, value.abs(), source, scope, identity);
    sample.metric_value = Some(value);
    sample
}

fn metric_with_status(
    timestamp: SystemTime,
    metric_type: MetricType,
    value: f64,
    status: CollectionStatus,
    source: impl Into<String>,
    scope: Option<String>,
) -> MetricSample {
    let mut sample = MetricSample::available(timestamp, metric_type, value, source, scope, None);
    sample.collection_status = status;
    sample.metric_value = Some(value);
    sample
}

fn unavailable(
    timestamp: SystemTime,
    metric_type: MetricType,
    status: CollectionStatus,
    source: impl Into<String>,
    scope: Option<String>,
    identity: Option<ProcessInstanceId>,
    error: Option<String>,
) -> MetricSample {
    MetricSample::unavailable(
        timestamp,
        metric_type,
        status,
        source,
        scope,
        identity,
        error,
    )
}

fn failed(
    timestamp: SystemTime,
    metric_type: MetricType,
    source: impl Into<String>,
    scope: Option<String>,
    identity: Option<ProcessInstanceId>,
    error: String,
) -> MetricSample {
    unavailable(
        timestamp,
        metric_type,
        CollectionStatus::Failed,
        source,
        scope,
        identity,
        Some(error),
    )
}

fn system_times() -> io::Result<(u64, u64, u64)> {
    let mut idle = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    // SAFETY: Each output pointer refers to a writable FILETIME value.
    unsafe {
        GetSystemTimes(Some(&mut idle), Some(&mut kernel), Some(&mut user))
            .map_err(windows_error)?;
    }
    Ok((
        filetime_value(idle),
        filetime_value(kernel),
        filetime_value(user),
    ))
}

fn enumerate_processes() -> Result<(Vec<ProcessSnapshot>, usize, usize), String> {
    let process_ids =
        enumerate_process_ids().map_err(|error| format!("enumerate processes: {error}"))?;
    let mut snapshots = Vec::with_capacity(process_ids.len());
    let mut unavailable_count = 0_usize;
    let process_count = process_ids
        .iter()
        .filter(|process_id| **process_id != 0)
        .count();
    for process_id in process_ids {
        if process_id == 0 {
            continue;
        }
        let process = match open_process(process_id, PROCESS_QUERY_LIMITED_INFORMATION) {
            Ok(process) => process,
            Err(_) => {
                unavailable_count += 1;
                continue;
            }
        };
        match process_times(process.0, process_id) {
            Ok((identity, cpu_100ns)) => snapshots.push(ProcessSnapshot {
                identity,
                cpu_100ns,
            }),
            Err(_) => unavailable_count += 1,
        }
    }
    Ok((snapshots, process_count, unavailable_count))
}

fn enumerate_process_ids() -> Result<Vec<u32>, String> {
    let mut process_ids = vec![0_u32; 4096];
    loop {
        let bytes = (process_ids.len() * size_of::<u32>()) as u32;
        let mut needed = 0_u32;
        // SAFETY: The slice is writable and the byte size matches its capacity.
        unsafe { EnumProcesses(process_ids.as_mut_ptr(), bytes, &mut needed) }
            .map_err(|error| error.to_string())?;
        if needed < bytes {
            process_ids.truncate((needed as usize).div_ceil(size_of::<u32>()));
            return Ok(process_ids);
        }
        process_ids.resize(process_ids.len().saturating_mul(2), 0);
        if process_ids.len() > 1_048_576 {
            return Err("process list exceeded one million entries".to_owned());
        }
    }
}

fn process_memory(process_id: u32) -> Result<(ProcessInstanceId, u64, u64), String> {
    let process = open_process(process_id, PROCESS_QUERY_INFORMATION | PROCESS_VM_READ)
        .map_err(|error| format!("open process {process_id} for memory query: {error}"))?;
    let (identity, _) = process_times(process.0, process_id)
        .map_err(|error| format!("read process {process_id} creation time: {error}"))?;
    let mut counters = PROCESS_MEMORY_COUNTERS_EX {
        cb: size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32,
        ..Default::default()
    };
    // SAFETY: The extended counter structure begins with the documented base
    // structure and `cb` reports the actual extended structure size.
    unsafe {
        GetProcessMemoryInfo(
            process.0,
            (&mut counters as *mut PROCESS_MEMORY_COUNTERS_EX).cast::<PROCESS_MEMORY_COUNTERS>(),
            counters.cb,
        )
        .map_err(|error| format!("read process {process_id} memory counters: {error}"))?;
    }
    Ok((
        identity,
        counters.WorkingSetSize as u64,
        counters.PrivateUsage as u64,
    ))
}

fn process_io(process_id: u32) -> Result<(ProcessInstanceId, u64, u64), String> {
    let process = open_process(process_id, PROCESS_QUERY_LIMITED_INFORMATION)
        .map_err(|error| format!("open process {process_id} for I/O query: {error}"))?;
    let (identity, _) = process_times(process.0, process_id)
        .map_err(|error| format!("read process {process_id} creation time: {error}"))?;
    let mut counters = IO_COUNTERS::default();
    // SAFETY: `counters` is a writable IO_COUNTERS output structure.
    unsafe { GetProcessIoCounters(process.0, &mut counters) }
        .map_err(|error| format!("read process {process_id} I/O counters: {error}"))?;
    Ok((
        identity,
        counters.ReadTransferCount,
        counters.WriteTransferCount,
    ))
}

fn process_identity(process_id: u32) -> Result<ProcessInstanceId, String> {
    let process = open_process(process_id, PROCESS_QUERY_LIMITED_INFORMATION)
        .map_err(|error| format!("open process {process_id}: {error}"))?;
    process_times(process.0, process_id).map(|(identity, _)| identity)
}

fn process_times(process: HANDLE, process_id: u32) -> Result<(ProcessInstanceId, u64), String> {
    let mut created = FILETIME::default();
    let mut exited = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    // SAFETY: All arguments are writable FILETIME outputs and process is a live
    // handle returned by OpenProcess.
    unsafe {
        GetProcessTimes(process, &mut created, &mut exited, &mut kernel, &mut user)
            .map_err(|error| error.to_string())?;
    }
    let cpu = filetime_value(kernel)
        .checked_add(filetime_value(user))
        .ok_or_else(|| "process CPU time overflowed".to_owned())?;
    Ok((
        ProcessInstanceId {
            process_id,
            creation_time_100ns: filetime_value(created),
        },
        cpu,
    ))
}

struct OwnedProcess(HANDLE);

impl Drop for OwnedProcess {
    fn drop(&mut self) {
        // SAFETY: The handle was returned by OpenProcess and is owned here.
        if let Err(error) = unsafe { CloseHandle(self.0) } {
            eprintln!("TraceLens could not close a process handle: {error}");
        }
    }
}

fn open_process(
    process_id: u32,
    access: windows::Win32::System::Threading::PROCESS_ACCESS_RIGHTS,
) -> windows::core::Result<OwnedProcess> {
    // SAFETY: OpenProcess validates the requested access and returns an owned
    // handle that is wrapped immediately for deterministic release.
    unsafe { OpenProcess(access, false, process_id) }.map(OwnedProcess)
}

fn interfaces() -> Result<Vec<MIB_IF_ROW2>, String> {
    let mut table = std::ptr::null_mut::<MIB_IF_TABLE2>();
    // SAFETY: The API writes an allocated table pointer to a valid output slot.
    let status = unsafe { GetIfTable2(&mut table) };
    if status.0 != 0 {
        return Err(format!("GetIfTable2 failed with Win32 error {}", status.0));
    }
    if table.is_null() {
        return Err("GetIfTable2 returned a null table".to_owned());
    }
    // SAFETY: GetIfTable2 returns a table with NumEntries elements in its
    // flexible Table tail. The pointer remains valid until FreeMibTable.
    let rows = unsafe {
        let count = (*table).NumEntries as usize;
        slice::from_raw_parts((*table).Table.as_ptr(), count).to_vec()
    };
    // SAFETY: The allocation was returned by GetIfTable2 and is released once.
    unsafe { FreeMibTable(table.cast()) };
    Ok(rows)
}

fn tcp_owner_rows() -> Result<Vec<(u32, u32)>, String> {
    let mut rows = Vec::new();
    for address_family in [2_u32, 23_u32] {
        let bytes = query_tcp_table_size(address_family)?;
        if bytes == 0 {
            continue;
        }
        let mut storage = vec![0_u64; (bytes as usize).div_ceil(size_of::<u64>())];
        let mut actual_bytes = bytes;
        // SAFETY: `storage` is aligned and large enough for the size reported
        // by the preceding GetExtendedTcpTable sizing call.
        let status = unsafe {
            GetExtendedTcpTable(
                Some(storage.as_mut_ptr().cast()),
                &mut actual_bytes,
                false,
                address_family,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if status != 0 {
            return Err(format!(
                "GetExtendedTcpTable family {address_family} failed with Win32 error {status}"
            ));
        }
        if address_family == 2 {
            let table = storage
                .as_ptr()
                .cast::<windows::Win32::NetworkManagement::IpHelper::MIB_TCPTABLE_OWNER_PID>(
            );
            // SAFETY: The successful call initialized the header and all rows.
            let count = unsafe { (*table).dwNumEntries as usize };
            let entries = unsafe {
                slice::from_raw_parts(
                    std::ptr::addr_of!((*table).table).cast::<MIB_TCPROW_OWNER_PID>(),
                    count,
                )
            };
            rows.extend(
                entries
                    .iter()
                    .map(|entry| (entry.dwOwningPid, entry.dwState)),
            );
        } else {
            let table = storage
                .as_ptr()
                .cast::<windows::Win32::NetworkManagement::IpHelper::MIB_TCP6TABLE_OWNER_PID>(
            );
            // SAFETY: The successful call initialized the header and all rows.
            let count = unsafe { (*table).dwNumEntries as usize };
            let entries = unsafe {
                slice::from_raw_parts(
                    std::ptr::addr_of!((*table).table).cast::<MIB_TCP6ROW_OWNER_PID>(),
                    count,
                )
            };
            rows.extend(
                entries
                    .iter()
                    .map(|entry| (entry.dwOwningPid, entry.dwState)),
            );
        }
    }
    Ok(rows)
}

fn query_tcp_table_size(address_family: u32) -> Result<u32, String> {
    let mut bytes = 0_u32;
    // SAFETY: Null table plus a valid size pointer requests the required buffer
    // size. No output table is written in this sizing call.
    let status = unsafe {
        GetExtendedTcpTable(
            None,
            &mut bytes,
            false,
            address_family,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if status == 0 || status == 122 {
        Ok(bytes)
    } else {
        Err(format!(
            "GetExtendedTcpTable sizing family {address_family} failed with Win32 error {status}"
        ))
    }
}

fn process_scope(identity: ProcessInstanceId) -> String {
    format!(
        "pid:{};created_filetime_100ns:{}",
        identity.process_id, identity.creation_time_100ns
    )
}

fn cpu_baseline_for_identity(
    baselines: &HashMap<ProcessInstanceId, ProcessCpuBaseline>,
    identity: ProcessInstanceId,
) -> Option<ProcessCpuBaseline> {
    baselines.get(&identity).copied()
}

fn process_id_from_gpu_instance(instance: &str) -> Option<u32> {
    let marker = "pid_";
    let start = instance.find(marker)? + marker.len();
    let digits = instance[start..]
        .chars()
        .take_while(char::is_ascii_digit)
        .collect::<String>();
    digits.parse().ok()
}

fn fixed_wide_string(value: &[u16]) -> String {
    let length = value
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(value.len());
    String::from_utf16_lossy(&value[..length])
}

fn wide_string(value: PWSTR) -> String {
    if value.is_null() {
        return String::new();
    }
    // SAFETY: PDH returns a NUL-terminated instance-name pointer valid for the
    // lifetime of the formatted-counter array buffer.
    unsafe { PCWSTR(value.0.cast_const()).to_string().unwrap_or_default() }
}

fn encode_wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(Some(0)).collect()
}

fn filetime_value(value: FILETIME) -> u64 {
    ((value.dwHighDateTime as u64) << 32) | value.dwLowDateTime as u64
}

fn windows_error(error: windows::core::Error) -> io::Error {
    io::Error::from_raw_os_error(error.code().0)
}

#[cfg(test)]
mod tests {
    use super::{
        DISK_METRIC_TYPES, PdhArrayMapping, PdhQuery, PdhReadError, ProcessCpuBaseline,
        append_pdh_array, append_pdh_single, cpu_baseline_for_identity, pdh_error_status,
        process_id_from_gpu_instance, read_status_error,
    };
    use std::collections::HashMap;
    use std::time::{Instant, SystemTime};
    use tracelens_metrics::{CollectionStatus, MetricType, ProcessInstanceId};

    #[test]
    fn process_cpu_baseline_is_not_reused_after_pid_reuse() {
        let original = ProcessInstanceId {
            process_id: 42,
            creation_time_100ns: 100,
        };
        let reused_pid = ProcessInstanceId {
            process_id: 42,
            creation_time_100ns: 200,
        };
        let baseline = ProcessCpuBaseline {
            cpu_100ns: 10_000,
            at: Instant::now(),
        };
        let mut baselines = HashMap::new();
        baselines.insert(original, baseline);

        assert_eq!(
            cpu_baseline_for_identity(&baselines, original)
                .unwrap()
                .cpu_100ns,
            10_000
        );
        assert!(cpu_baseline_for_identity(&baselines, reused_pid).is_none());
    }

    #[test]
    fn gpu_instance_pid_parser_requires_a_numeric_pid_component() {
        assert_eq!(
            process_id_from_gpu_instance("pid_1234_luid_0x1"),
            Some(1234)
        );
        assert_eq!(process_id_from_gpu_instance("engtype_3"), None);
        assert_eq!(process_id_from_gpu_instance("pid_x_luid_0x1"), None);
    }

    #[test]
    fn pdh_errors_map_registration_to_unsupported_and_runtime_failures_to_failure_or_nodata() {
        assert_eq!(
            pdh_error_status(&PdhReadError::MissingCounter),
            CollectionStatus::Unsupported
        );
        assert_eq!(
            pdh_error_status(&PdhReadError::CounterRegistration(0xC000_0BB8)),
            CollectionStatus::Unsupported
        );
        assert_eq!(
            pdh_error_status(&PdhReadError::CounterRead(0xC000_0BBC)),
            CollectionStatus::Failed
        );
        assert_eq!(
            pdh_error_status(&PdhReadError::ValueStatus(0xC000_0BFA)),
            CollectionStatus::NoData
        );
        assert_eq!(
            pdh_error_status(&PdhReadError::BadValue),
            CollectionStatus::NoData
        );
        assert_eq!(
            pdh_error_status(&read_status_error(0x8000_07D5)),
            CollectionStatus::NoData
        );
        assert_eq!(
            pdh_error_status(&read_status_error(0xC000_0BBC)),
            CollectionStatus::Failed
        );
    }

    #[test]
    fn query_with_missing_counter_collects_without_fatal_error_and_reports_unsupported_first() {
        const MISSING_COUNTER: &str = r"\TraceLens Missing Object(*)\Missing Counter";
        let mut query = PdhQuery::open(&[MISSING_COUNTER])
            .expect("PdhOpenQueryW should succeed even when a counter object is missing");
        let first = query
            .collect()
            .expect("PDH_NO_DATA must not turn collection into a hard failure");
        assert!(first, "the first collect call should be a first sample");

        let array_error = query
            .read_array(MISSING_COUNTER)
            .expect_err("missing counter must not return values");
        assert!(matches!(array_error, PdhReadError::CounterRegistration(_)));
        assert_eq!(
            pdh_error_status(&array_error),
            CollectionStatus::Unsupported
        );

        let mut samples = Vec::new();
        append_pdh_array(
            &mut samples,
            &query,
            PdhArrayMapping {
                path: MISSING_COUNTER,
                metric_type: MetricType::GpuEngineUtilizationPercent,
                source: "test missing counter",
                scope_prefix: "engine",
                multiplier: 1.0,
            },
            SystemTime::UNIX_EPOCH,
            true,
        );
        assert_eq!(samples.len(), 1);
        assert_eq!(samples[0].collection_status, CollectionStatus::Unsupported);

        let mut single_samples = Vec::new();
        append_pdh_single(
            &mut single_samples,
            &query,
            MISSING_COUNTER,
            MetricType::GpuEngineUtilizationPercent,
            "test missing counter",
            SystemTime::UNIX_EPOCH,
            true,
            1.0,
        );
        assert_eq!(single_samples.len(), 1);
        assert_eq!(
            single_samples[0].collection_status,
            CollectionStatus::Unsupported
        );
    }

    #[test]
    fn disk_pdh_failure_fanout_excludes_process_io_metrics() {
        assert!(!DISK_METRIC_TYPES.contains(&MetricType::ProcessIoReadBytesPerSecond));
        assert!(!DISK_METRIC_TYPES.contains(&MetricType::ProcessIoWriteBytesPerSecond));
        assert_eq!(DISK_METRIC_TYPES.len(), 8);
    }
}
