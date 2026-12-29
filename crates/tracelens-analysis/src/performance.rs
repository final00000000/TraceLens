//! Pure performance statistics over caller-supplied observations.
//!
//! This module performs no collection or persistence. Every result carries the
//! sample count, interval, and source needed to explain its calculation.
//! Function-level analysis is deliberately unavailable unless a caller can
//! provide real sampled call stacks. The current collector does not do so.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PerformanceError {
    InvalidInput(String),
    InvalidCounter {
        sample_id: String,
        counter: &'static str,
    },
    CounterReset {
        sample_id: String,
        counter: &'static str,
    },
    Incomparable(Vec<ComparisonIssue>),
    Cancelled,
}

impl std::fmt::Display for PerformanceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidInput(message) => write!(f, "invalid performance input: {message}"),
            Self::InvalidCounter { sample_id, counter } => {
                write!(f, "sample {sample_id} has no valid {counter} counter")
            }
            Self::CounterReset { sample_id, counter } => {
                write!(f, "{counter} counter reset at sample {sample_id}")
            }
            Self::Incomparable(issues) => {
                write!(f, "recordings are not comparable ({})", issues.len())
            }
            Self::Cancelled => f.write_str("performance analysis was cancelled"),
        }
    }
}

impl std::error::Error for PerformanceError {}

/// A reproducible summary of a non-empty scalar sample set.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DistributionSummary {
    pub sample_count: usize,
    pub minimum: f64,
    pub maximum: f64,
    pub mean: f64,
    pub p50: f64,
    pub p95: f64,
    pub p99: f64,
}

/// Calculate linear-interpolated percentiles over raw observations.
///
/// Empty input returns `Ok(None)`. Non-finite values are rejected so they
/// cannot silently contaminate the result.
pub fn summarize_values(values: &[f64]) -> Result<Option<DistributionSummary>, PerformanceError> {
    summarize_values_with_cancel(values, &CancellationToken::new())
}

pub fn summarize_values_with_cancel(
    values: &[f64],
    cancellation: &CancellationToken,
) -> Result<Option<DistributionSummary>, PerformanceError> {
    cancellation.check()?;
    if values.is_empty() {
        return Ok(None);
    }

    let mut sorted = Vec::with_capacity(values.len());
    let mut sum = 0.0;
    for value in values {
        cancellation.check()?;
        if !value.is_finite() {
            return Err(PerformanceError::InvalidInput(
                "sample values must be finite".to_owned(),
            ));
        }
        sorted.push(*value);
        sum += *value;
    }
    sorted.sort_by(f64::total_cmp);

    Ok(Some(DistributionSummary {
        sample_count: sorted.len(),
        minimum: sorted[0],
        maximum: sorted[sorted.len() - 1],
        mean: sum / sorted.len() as f64,
        p50: percentile(&sorted, 0.50),
        p95: percentile(&sorted, 0.95),
        p99: percentile(&sorted, 0.99),
    }))
}

fn percentile(sorted_values: &[f64], quantile: f64) -> f64 {
    let rank = quantile * (sorted_values.len() - 1) as f64;
    let lower = rank.floor() as usize;
    let upper = rank.ceil() as usize;
    if lower == upper {
        sorted_values[lower]
    } else {
        let fraction = rank - lower as f64;
        sorted_values[lower] + (sorted_values[upper] - sorted_values[lower]) * fraction
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum CpuScope {
    System,
    Core {
        core_id: u32,
    },
    Process {
        process_instance_id: String,
    },
    Thread {
        process_instance_id: String,
        thread_id: u32,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CpuUsageSample {
    pub sample_id: String,
    pub timestamp: SystemTime,
    pub scope: CpuScope,
    /// Utilization percentage normalized to 0 through 100.
    pub utilization_percent: f64,
    pub source: String,
    /// Original event or metric IDs that support this observation.
    pub source_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CpuScopeSummary {
    pub scope: CpuScope,
    pub interval: TimeInterval,
    pub distribution: DistributionSummary,
    pub sources: Vec<String>,
    pub source_ids: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeInterval {
    pub start: SystemTime,
    pub end: SystemTime,
}

pub fn summarize_cpu(samples: &[CpuUsageSample]) -> Result<Vec<CpuScopeSummary>, PerformanceError> {
    summarize_cpu_with_cancel(samples, &CancellationToken::new())
}

pub fn summarize_cpu_with_cancel(
    samples: &[CpuUsageSample],
    cancellation: &CancellationToken,
) -> Result<Vec<CpuScopeSummary>, PerformanceError> {
    cancellation.check()?;
    let mut groups: BTreeMap<CpuScope, Vec<&CpuUsageSample>> = BTreeMap::new();
    for sample in samples {
        cancellation.check()?;
        if sample.sample_id.trim().is_empty() || sample.source.trim().is_empty() {
            return invalid("CPU sample ID and source must be non-empty");
        }
        if !sample.utilization_percent.is_finite()
            || !(0.0..=100.0).contains(&sample.utilization_percent)
        {
            return invalid(format!(
                "CPU sample {} must be between 0 and 100 percent",
                sample.sample_id
            ));
        }
        groups.entry(sample.scope.clone()).or_default().push(sample);
    }

    let mut summaries = Vec::with_capacity(groups.len());
    for (scope, mut group) in groups {
        cancellation.check()?;
        group.sort_by_key(|sample| sample.timestamp);
        let values = group
            .iter()
            .map(|sample| sample.utilization_percent)
            .collect::<Vec<_>>();
        let distribution =
            summarize_values_with_cancel(&values, cancellation)?.expect("non-empty CPU group");
        let sources = group
            .iter()
            .map(|sample| sample.source.clone())
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        let source_ids = group
            .iter()
            .flat_map(|sample| sample.source_ids.iter().cloned())
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        summaries.push(CpuScopeSummary {
            scope,
            interval: TimeInterval {
                start: group[0].timestamp,
                end: group[group.len() - 1].timestamp,
            },
            distribution,
            sources,
            source_ids,
        });
    }
    Ok(summaries)
}

/// Compute a process/thread CPU-time delta from two cumulative counters.
pub fn cpu_time_delta_nanoseconds(
    previous: u64,
    current: u64,
    previous_sample_id: &str,
    current_sample_id: &str,
) -> Result<u64, PerformanceError> {
    current
        .checked_sub(previous)
        .ok_or_else(|| PerformanceError::CounterReset {
            sample_id: format!("{previous_sample_id}->{current_sample_id}"),
            counter: "CPU time",
        })
}

/// A process-scoped cumulative CPU-time observation from the Windows process
/// accounting source. `None` retains a failed or unavailable observation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessCpuTimeSample {
    pub sample_id: String,
    pub timestamp: SystemTime,
    pub process_instance_id: String,
    pub cumulative_nanoseconds: Option<u64>,
    pub source: String,
}

/// CPU time consumed by one process instance over the covered sample window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessCpuTimeSummary {
    pub process_instance_id: String,
    pub interval: TimeInterval,
    pub sample_count: usize,
    pub unavailable_sample_count: usize,
    pub cpu_time_delta_nanoseconds: u64,
    pub sources: Vec<String>,
    pub source_ids: Vec<String>,
}

pub fn summarize_process_cpu_time(
    samples: &[ProcessCpuTimeSample],
) -> Result<Option<ProcessCpuTimeSummary>, PerformanceError> {
    summarize_process_cpu_time_with_cancel(samples, &CancellationToken::new())
}

pub fn summarize_process_cpu_time_with_cancel(
    samples: &[ProcessCpuTimeSample],
    cancellation: &CancellationToken,
) -> Result<Option<ProcessCpuTimeSummary>, PerformanceError> {
    cancellation.check()?;
    if samples.is_empty() {
        return Ok(None);
    }
    let process_instance_id = &samples[0].process_instance_id;
    if process_instance_id.trim().is_empty() {
        return invalid("process CPU-time samples require a process instance identity");
    }
    for sample in samples {
        cancellation.check()?;
        if sample.process_instance_id != *process_instance_id {
            return invalid("process CPU-time samples must use one process instance");
        }
        if sample.sample_id.trim().is_empty() || sample.source.trim().is_empty() {
            return invalid("process CPU-time sample ID and source must be non-empty");
        }
    }
    let mut ordered = samples.iter().collect::<Vec<_>>();
    ordered.sort_by_key(|sample| sample.timestamp);
    let valid = ordered
        .iter()
        .copied()
        .filter(|sample| sample.cumulative_nanoseconds.is_some())
        .collect::<Vec<_>>();
    if valid.len() < 2 {
        return Ok(None);
    }
    for pair in valid.windows(2) {
        cancellation.check()?;
        if pair[0].timestamp >= pair[1].timestamp {
            return invalid("process CPU-time timestamps must increase");
        }
        cpu_time_delta_nanoseconds(
            pair[0]
                .cumulative_nanoseconds
                .expect("valid CPU-time sample"),
            pair[1]
                .cumulative_nanoseconds
                .expect("valid CPU-time sample"),
            &pair[0].sample_id,
            &pair[1].sample_id,
        )?;
    }
    let first = valid[0];
    let last = valid[valid.len() - 1];
    let cpu_time_delta_nanoseconds = cpu_time_delta_nanoseconds(
        first.cumulative_nanoseconds.expect("valid CPU-time sample"),
        last.cumulative_nanoseconds.expect("valid CPU-time sample"),
        &first.sample_id,
        &last.sample_id,
    )?;
    let sources = valid
        .iter()
        .map(|sample| sample.source.clone())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    let source_ids = valid
        .iter()
        .map(|sample| sample.sample_id.clone())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    Ok(Some(ProcessCpuTimeSummary {
        process_instance_id: process_instance_id.clone(),
        interval: TimeInterval {
            start: first.timestamp,
            end: last.timestamp,
        },
        sample_count: valid.len(),
        unavailable_sample_count: ordered.len() - valid.len(),
        cpu_time_delta_nanoseconds,
        sources,
        source_ids,
    }))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum MemoryKind {
    WorkingSet,
    PrivateBytes,
    CommitBytes,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemorySample {
    pub sample_id: String,
    pub timestamp: SystemTime,
    pub process_instance_id: String,
    pub kind: MemoryKind,
    /// Unavailable values are `None`, never zero-filled.
    pub value_bytes: Option<u64>,
    pub source: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MemoryTrend {
    pub process_instance_id: String,
    pub kind: MemoryKind,
    pub interval: TimeInterval,
    pub sample_count: usize,
    pub unavailable_sample_count: usize,
    pub initial_bytes: u64,
    pub final_bytes: u64,
    pub peak_bytes: u64,
    /// Endpoint change divided by elapsed wall-clock seconds.
    pub growth_bytes_per_second: Option<f64>,
    pub sources: Vec<String>,
    pub source_ids: Vec<String>,
}

pub fn analyze_memory_trend(
    samples: &[MemorySample],
) -> Result<Option<MemoryTrend>, PerformanceError> {
    analyze_memory_trend_with_cancel(samples, &CancellationToken::new())
}

pub fn analyze_memory_trend_with_cancel(
    samples: &[MemorySample],
    cancellation: &CancellationToken,
) -> Result<Option<MemoryTrend>, PerformanceError> {
    cancellation.check()?;
    if samples.is_empty() {
        return Ok(None);
    }
    let process_instance_id = &samples[0].process_instance_id;
    let kind = samples[0].kind;
    let mut ordered = samples.iter().collect::<Vec<_>>();
    for sample in samples {
        cancellation.check()?;
        if sample.process_instance_id != *process_instance_id || sample.kind != kind {
            return invalid("memory trend input must use one process instance and metric kind");
        }
        if sample.sample_id.trim().is_empty() || sample.source.trim().is_empty() {
            return invalid("memory sample ID and source must be non-empty");
        }
    }
    ordered.sort_by_key(|sample| sample.timestamp);
    let mut valid = Vec::with_capacity(ordered.len());
    for sample in &ordered {
        cancellation.check()?;
        if sample.value_bytes.is_some() {
            valid.push(*sample);
        }
    }
    let Some(first) = valid.first() else {
        return Ok(None);
    };
    let last = valid[valid.len() - 1];
    let initial_bytes = first.value_bytes.expect("filtered memory sample");
    let final_bytes = last.value_bytes.expect("filtered memory sample");
    let elapsed = last.timestamp.duration_since(first.timestamp).ok();
    let growth_bytes_per_second = elapsed
        .filter(|duration| !duration.is_zero())
        .map(|duration| (final_bytes as f64 - initial_bytes as f64) / duration.as_secs_f64());
    let peak_bytes = valid
        .iter()
        .filter_map(|sample| sample.value_bytes)
        .max()
        .expect("valid memory samples are non-empty");
    let sources = valid
        .iter()
        .map(|sample| sample.source.clone())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    let source_ids = valid
        .iter()
        .map(|sample| sample.sample_id.clone())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    Ok(Some(MemoryTrend {
        process_instance_id: process_instance_id.clone(),
        kind,
        interval: TimeInterval {
            start: first.timestamp,
            end: last.timestamp,
        },
        sample_count: valid.len(),
        unavailable_sample_count: ordered.len() - valid.len(),
        initial_bytes,
        final_bytes,
        peak_bytes,
        growth_bytes_per_second,
        sources,
        source_ids,
    }))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskCounterSample {
    pub sample_id: String,
    pub timestamp: SystemTime,
    pub source: String,
    pub device_id: String,
    pub bytes_read: Option<u64>,
    pub bytes_written: Option<u64>,
    pub read_operations: Option<u64>,
    pub write_operations: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiskRateSummary {
    pub source: String,
    pub device_id: String,
    pub interval: TimeInterval,
    pub sample_count: usize,
    pub read_bytes_per_second: f64,
    pub write_bytes_per_second: f64,
    pub read_iops: f64,
    pub write_iops: f64,
    pub calculation: String,
    pub source_ids: Vec<String>,
}

pub fn summarize_disk_counters(
    samples: &[DiskCounterSample],
) -> Result<Option<DiskRateSummary>, PerformanceError> {
    summarize_disk_counters_with_cancel(samples, &CancellationToken::new())
}

/// Summarize cumulative counters. This accepts only cumulative byte/operation
/// counters and does not consume P6 persisted per-interval rate samples.
pub fn summarize_disk_counters_with_cancel(
    samples: &[DiskCounterSample],
    cancellation: &CancellationToken,
) -> Result<Option<DiskRateSummary>, PerformanceError> {
    cancellation.check()?;
    if samples.is_empty() {
        return Ok(None);
    }
    if samples.len() < 2 {
        return Ok(None);
    }
    let source = &samples[0].source;
    let device_id = &samples[0].device_id;
    let mut ordered = samples.iter().collect::<Vec<_>>();
    for sample in samples {
        cancellation.check()?;
        if sample.source != *source || sample.device_id != *device_id {
            return invalid("disk counter series must use one source and device");
        }
        if sample.sample_id.trim().is_empty() || sample.source.trim().is_empty() {
            return invalid("disk sample ID and source must be non-empty");
        }
    }
    ordered.sort_by_key(|sample| sample.timestamp);
    for sample in &ordered {
        cancellation.check()?;
        for (counter_name, value) in [
            ("bytes read", sample.bytes_read),
            ("bytes written", sample.bytes_written),
            ("read operations", sample.read_operations),
            ("write operations", sample.write_operations),
        ] {
            if value.is_none() {
                return Err(PerformanceError::InvalidCounter {
                    sample_id: sample.sample_id.clone(),
                    counter: counter_name,
                });
            }
        }
    }
    for pair in ordered.windows(2) {
        cancellation.check()?;
        let previous = pair[0];
        let current = pair[1];
        for (counter_name, before, after) in [
            ("bytes read", previous.bytes_read, current.bytes_read),
            (
                "bytes written",
                previous.bytes_written,
                current.bytes_written,
            ),
            (
                "read operations",
                previous.read_operations,
                current.read_operations,
            ),
            (
                "write operations",
                previous.write_operations,
                current.write_operations,
            ),
        ] {
            if after.expect("validated counter") < before.expect("validated counter") {
                return Err(PerformanceError::CounterReset {
                    sample_id: current.sample_id.clone(),
                    counter: counter_name,
                });
            }
        }
    }
    let first = ordered[0];
    let last = ordered[ordered.len() - 1];
    let elapsed = last
        .timestamp
        .duration_since(first.timestamp)
        .map_err(|_| PerformanceError::InvalidInput("disk timestamps are unordered".to_owned()))?;
    if elapsed.is_zero() {
        return invalid("disk rate interval must be greater than zero");
    }
    let seconds = elapsed.as_secs_f64();
    let read_delta =
        last.bytes_read.expect("validated counter") - first.bytes_read.expect("validated counter");
    let write_delta = last.bytes_written.expect("validated counter")
        - first.bytes_written.expect("validated counter");
    let read_ops_delta = last.read_operations.expect("validated counter")
        - first.read_operations.expect("validated counter");
    let write_ops_delta = last.write_operations.expect("validated counter")
        - first.write_operations.expect("validated counter");
    Ok(Some(DiskRateSummary {
        source: source.clone(),
        device_id: device_id.clone(),
        interval: TimeInterval {
            start: first.timestamp,
            end: last.timestamp,
        },
        sample_count: ordered.len(),
        read_bytes_per_second: read_delta as f64 / seconds,
        write_bytes_per_second: write_delta as f64 / seconds,
        read_iops: read_ops_delta as f64 / seconds,
        write_iops: write_ops_delta as f64 / seconds,
        calculation: "last-minus-first cumulative counter delta divided by elapsed wall time"
            .to_owned(),
        source_ids: ordered
            .iter()
            .map(|sample| sample.sample_id.clone())
            .collect(),
    }))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DiskOperation {
    Read,
    Write,
}

/// One latency observation from an individual request. Average latency
/// counters intentionally have no input path to this percentile function.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiskRequestLatencySample {
    pub sample_id: String,
    pub timestamp: SystemTime,
    pub source: String,
    pub device_id: String,
    pub operation: DiskOperation,
    pub latency_milliseconds: f64,
    pub process_instance_id: Option<String>,
    pub source_event_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiskLatencySummary {
    pub source: String,
    pub device_id: String,
    pub operation: DiskOperation,
    pub interval: TimeInterval,
    pub distribution: DistributionSummary,
    pub source_event_ids: Vec<String>,
    pub source_sample_ids: Vec<String>,
}

/// One persisted P6-style observation where values are already rates or
/// interval averages. These observations are summarized as observed. Their
/// average-response samples cannot be used to manufacture request percentiles.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiskObservedRateSample {
    pub sample_id: String,
    pub timestamp: SystemTime,
    pub source: String,
    pub device_id: String,
    pub read_bytes_per_second: Option<f64>,
    pub write_bytes_per_second: Option<f64>,
    pub read_iops: Option<f64>,
    pub write_iops: Option<f64>,
    pub average_read_response_milliseconds: Option<f64>,
    pub average_write_response_milliseconds: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiskObservedRateSummary {
    pub source: String,
    pub device_id: String,
    pub interval: TimeInterval,
    pub observation_count: usize,
    pub unavailable_observation_count: usize,
    pub read_bytes_per_second: Option<DistributionSummary>,
    pub write_bytes_per_second: Option<DistributionSummary>,
    pub read_iops: Option<DistributionSummary>,
    pub write_iops: Option<DistributionSummary>,
    pub average_read_response: Option<AverageResponseObservationSummary>,
    pub average_write_response: Option<AverageResponseObservationSummary>,
    pub source_sample_ids: Vec<String>,
    pub latency_percentile_note: String,
}

/// Distribution of PDH-style interval-average response observations. This
/// intentionally has no percentiles because each input is already an average
/// across requests in that sample interval.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AverageResponseObservationSummary {
    pub observation_count: usize,
    pub minimum_interval_average_milliseconds: f64,
    pub mean_interval_average_milliseconds: f64,
    pub maximum_interval_average_milliseconds: f64,
}

fn summarize_interval_average_responses(
    samples: &[Option<f64>],
    cancellation: &CancellationToken,
) -> Result<Option<AverageResponseObservationSummary>, PerformanceError> {
    let mut values = Vec::new();
    for value in samples.iter().flatten() {
        cancellation.check()?;
        if !value.is_finite() || *value < 0.0 {
            return invalid("interval-average response values must be finite and nonnegative");
        }
        values.push(*value);
    }
    let Some(distribution) = summarize_values_with_cancel(&values, cancellation)? else {
        return Ok(None);
    };
    Ok(Some(AverageResponseObservationSummary {
        observation_count: distribution.sample_count,
        minimum_interval_average_milliseconds: distribution.minimum,
        mean_interval_average_milliseconds: distribution.mean,
        maximum_interval_average_milliseconds: distribution.maximum,
    }))
}

pub fn summarize_disk_observed_rates(
    samples: &[DiskObservedRateSample],
) -> Result<Option<DiskObservedRateSummary>, PerformanceError> {
    summarize_disk_observed_rates_with_cancel(samples, &CancellationToken::new())
}

pub fn summarize_disk_observed_rates_with_cancel(
    samples: &[DiskObservedRateSample],
    cancellation: &CancellationToken,
) -> Result<Option<DiskObservedRateSummary>, PerformanceError> {
    cancellation.check()?;
    let Some(first) = samples.first() else {
        return Ok(None);
    };
    let mut ordered = samples.iter().collect::<Vec<_>>();
    for sample in samples {
        cancellation.check()?;
        if sample.source != first.source || sample.device_id != first.device_id {
            return invalid("observed disk samples must use one source and device");
        }
        if sample.sample_id.trim().is_empty() || sample.source.trim().is_empty() {
            return invalid("observed disk sample ID and source must be non-empty");
        }
    }
    ordered.sort_by_key(|sample| sample.timestamp);
    let summarize_field = |field: fn(&DiskObservedRateSample) -> Option<f64>| {
        let mut values = Vec::new();
        for sample in &ordered {
            cancellation.check()?;
            if let Some(value) = field(sample) {
                if !value.is_finite() || value < 0.0 {
                    return invalid("observed disk rate values must be finite and nonnegative");
                }
                values.push(value);
            }
        }
        summarize_values_with_cancel(&values, cancellation)
    };
    let read_bytes_per_second = summarize_field(|sample| sample.read_bytes_per_second)?;
    let write_bytes_per_second = summarize_field(|sample| sample.write_bytes_per_second)?;
    let read_iops = summarize_field(|sample| sample.read_iops)?;
    let write_iops = summarize_field(|sample| sample.write_iops)?;
    let average_read_response = summarize_interval_average_responses(
        &ordered
            .iter()
            .map(|sample| sample.average_read_response_milliseconds)
            .collect::<Vec<_>>(),
        cancellation,
    )?;
    let average_write_response = summarize_interval_average_responses(
        &ordered
            .iter()
            .map(|sample| sample.average_write_response_milliseconds)
            .collect::<Vec<_>>(),
        cancellation,
    )?;
    let unavailable_observation_count = ordered
        .iter()
        .filter(|sample| {
            sample.read_bytes_per_second.is_none()
                && sample.write_bytes_per_second.is_none()
                && sample.read_iops.is_none()
                && sample.write_iops.is_none()
                && sample.average_read_response_milliseconds.is_none()
                && sample.average_write_response_milliseconds.is_none()
        })
        .count();
    Ok(Some(DiskObservedRateSummary {
        source: first.source.clone(),
        device_id: first.device_id.clone(),
        interval: TimeInterval {
            start: ordered[0].timestamp,
            end: ordered[ordered.len() - 1].timestamp,
        },
        observation_count: ordered.len(),
        unavailable_observation_count,
        read_bytes_per_second,
        write_bytes_per_second,
        read_iops,
        write_iops,
        average_read_response,
        average_write_response,
        source_sample_ids: ordered
            .iter()
            .map(|sample| sample.sample_id.clone())
            .collect(),
        latency_percentile_note: "P50/P95/P99 require per-request latency samples; interval-average response samples cannot provide them".to_owned(),
    }))
}

pub fn summarize_disk_request_latencies(
    samples: &[DiskRequestLatencySample],
) -> Result<Option<DiskLatencySummary>, PerformanceError> {
    summarize_disk_request_latencies_with_cancel(samples, &CancellationToken::new())
}

pub fn summarize_disk_request_latencies_with_cancel(
    samples: &[DiskRequestLatencySample],
    cancellation: &CancellationToken,
) -> Result<Option<DiskLatencySummary>, PerformanceError> {
    cancellation.check()?;
    let Some(first) = samples.first() else {
        return Ok(None);
    };
    let mut ordered = samples.iter().collect::<Vec<_>>();
    for sample in samples {
        cancellation.check()?;
        if sample.source != first.source
            || sample.device_id != first.device_id
            || sample.operation != first.operation
        {
            return invalid("disk latency samples must use one source, device, and operation");
        }
        if sample.sample_id.trim().is_empty() || sample.source.trim().is_empty() {
            return invalid("disk latency sample ID and source must be non-empty");
        }
        if !sample.latency_milliseconds.is_finite() || sample.latency_milliseconds < 0.0 {
            return invalid("raw request latency must be finite and nonnegative");
        }
    }
    ordered.sort_by_key(|sample| sample.timestamp);
    let values = ordered
        .iter()
        .map(|sample| {
            cancellation.check()?;
            Ok(sample.latency_milliseconds)
        })
        .collect::<Result<Vec<_>, PerformanceError>>()?;
    let distribution =
        summarize_values_with_cancel(&values, cancellation)?.expect("non-empty latency samples");
    Ok(Some(DiskLatencySummary {
        source: first.source.clone(),
        device_id: first.device_id.clone(),
        operation: first.operation,
        interval: TimeInterval {
            start: ordered[0].timestamp,
            end: ordered[ordered.len() - 1].timestamp,
        },
        distribution,
        source_event_ids: ordered
            .iter()
            .filter_map(|sample| sample.source_event_id.clone())
            .collect(),
        source_sample_ids: ordered
            .iter()
            .map(|sample| sample.sample_id.clone())
            .collect(),
    }))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordingIntegrity {
    pub complete: Option<bool>,
    pub lost_events: Option<u64>,
    pub missing_sample_intervals: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordingMetadata {
    pub recording_id: String,
    /// Opaque local identifier for a source machine, never a hardware serial.
    pub machine_identity: Option<String>,
    pub machine_model: Option<String>,
    pub sample_interval: Option<Duration>,
    pub aligned_window: Option<Duration>,
    pub windows_build: Option<String>,
    pub logical_processor_count: Option<u32>,
    pub process_version: Option<String>,
    pub integrity: Option<RecordingIntegrity>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ComparisonIssue {
    MissingRecordingId,
    SameRecording,
    MissingMachineIdentity,
    MachineIdentityMismatch,
    MissingMachineModel,
    MachineModelMismatch,
    MissingSampleInterval,
    SamplingFrequencyMismatch,
    MissingAlignedWindow,
    TimeWindowMismatch,
    MissingWindowsBuild,
    WindowsBuildMismatch,
    MissingLogicalProcessorCount,
    LogicalProcessorCountMismatch,
    MissingProcessVersion,
    ProcessVersionMismatch,
    MissingIntegrityReport,
    IncompleteRecording,
    UnknownLostEventCount,
    LostEventsPresent,
    UnknownMissingIntervalCount,
    MissingIntervalsPresent,
    AlignedSampleCountMismatch,
    AlignedOffsetsMismatch,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComparisonAssessment {
    pub comparable: bool,
    pub issues: Vec<ComparisonIssue>,
}

pub fn assess_recording_comparability(
    baseline: &RecordingMetadata,
    current: &RecordingMetadata,
) -> ComparisonAssessment {
    let mut issues = Vec::new();
    if baseline.recording_id.trim().is_empty() || current.recording_id.trim().is_empty() {
        issues.push(ComparisonIssue::MissingRecordingId);
    } else if baseline.recording_id == current.recording_id {
        issues.push(ComparisonIssue::SameRecording);
    }
    compare_required(
        &baseline.machine_identity,
        &current.machine_identity,
        ComparisonIssue::MissingMachineIdentity,
        ComparisonIssue::MachineIdentityMismatch,
        &mut issues,
    );
    compare_required(
        &baseline.machine_model,
        &current.machine_model,
        ComparisonIssue::MissingMachineModel,
        ComparisonIssue::MachineModelMismatch,
        &mut issues,
    );
    compare_required(
        &baseline.sample_interval,
        &current.sample_interval,
        ComparisonIssue::MissingSampleInterval,
        ComparisonIssue::SamplingFrequencyMismatch,
        &mut issues,
    );
    compare_required(
        &baseline.aligned_window,
        &current.aligned_window,
        ComparisonIssue::MissingAlignedWindow,
        ComparisonIssue::TimeWindowMismatch,
        &mut issues,
    );
    compare_required(
        &baseline.windows_build,
        &current.windows_build,
        ComparisonIssue::MissingWindowsBuild,
        ComparisonIssue::WindowsBuildMismatch,
        &mut issues,
    );
    compare_required(
        &baseline.logical_processor_count,
        &current.logical_processor_count,
        ComparisonIssue::MissingLogicalProcessorCount,
        ComparisonIssue::LogicalProcessorCountMismatch,
        &mut issues,
    );
    compare_required(
        &baseline.process_version,
        &current.process_version,
        ComparisonIssue::MissingProcessVersion,
        ComparisonIssue::ProcessVersionMismatch,
        &mut issues,
    );
    compare_integrity(&baseline.integrity, &mut issues);
    compare_integrity(&current.integrity, &mut issues);
    ComparisonAssessment {
        comparable: issues.is_empty(),
        issues,
    }
}

fn compare_required<T: PartialEq>(
    baseline: &Option<T>,
    current: &Option<T>,
    missing: ComparisonIssue,
    mismatch: ComparisonIssue,
    issues: &mut Vec<ComparisonIssue>,
) {
    match (baseline, current) {
        (Some(left), Some(right)) if left == right => {}
        (Some(_), Some(_)) => issues.push(mismatch),
        _ => issues.push(missing),
    }
}

fn compare_integrity(integrity: &Option<RecordingIntegrity>, issues: &mut Vec<ComparisonIssue>) {
    let Some(integrity) = integrity else {
        issues.push(ComparisonIssue::MissingIntegrityReport);
        return;
    };
    match integrity.complete {
        Some(true) => {}
        Some(false) => issues.push(ComparisonIssue::IncompleteRecording),
        None => issues.push(ComparisonIssue::MissingIntegrityReport),
    }
    match integrity.lost_events {
        Some(0) => {}
        Some(_) => issues.push(ComparisonIssue::LostEventsPresent),
        None => issues.push(ComparisonIssue::UnknownLostEventCount),
    }
    match integrity.missing_sample_intervals {
        Some(0) => {}
        Some(_) => issues.push(ComparisonIssue::MissingIntervalsPresent),
        None => issues.push(ComparisonIssue::UnknownMissingIntervalCount),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct AlignedValue {
    /// Offset from the start of the aligned time window.
    pub offset: Duration,
    pub value: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AlignedValueDelta {
    pub offset: Duration,
    pub baseline_value: f64,
    pub current_value: f64,
    pub absolute_delta: f64,
    pub relative_delta_percent: Option<f64>,
}

pub fn compare_aligned_values(
    assessment: &ComparisonAssessment,
    baseline: &[AlignedValue],
    current: &[AlignedValue],
) -> Result<Vec<AlignedValueDelta>, PerformanceError> {
    if !assessment.comparable {
        return Err(PerformanceError::Incomparable(assessment.issues.clone()));
    }
    if baseline.len() != current.len() {
        return Err(PerformanceError::Incomparable(vec![
            ComparisonIssue::AlignedSampleCountMismatch,
        ]));
    }
    let mut result = Vec::with_capacity(baseline.len());
    for (before, after) in baseline.iter().zip(current) {
        if before.offset != after.offset {
            return Err(PerformanceError::Incomparable(vec![
                ComparisonIssue::AlignedOffsetsMismatch,
            ]));
        }
        if !before.value.is_finite() || !after.value.is_finite() {
            return invalid("aligned comparison values must be finite");
        }
        let absolute_delta = after.value - before.value;
        result.push(AlignedValueDelta {
            offset: before.offset,
            baseline_value: before.value,
            current_value: after.value,
            absolute_delta,
            relative_delta_percent: (before.value != 0.0)
                .then_some(absolute_delta / before.value * 100.0),
        });
    }
    Ok(result)
}

/// Current collector data has no sampled call-stack records. This explicit
/// status prevents callers from presenting unsupported function-level results.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CallStackStatus {
    Unavailable {
        reason: String,
    },
    RawStacksAvailable {
        sample_count: usize,
        frame_count: usize,
        symbol_resolved_frame_count: usize,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawCallStackFrame {
    pub instruction_address: u64,
    pub module_name: Option<String>,
    pub symbol_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawCallStackSample {
    pub sample_id: String,
    pub source_event_id: String,
    pub timestamp: SystemTime,
    pub frames: Vec<RawCallStackFrame>,
}

pub fn call_stack_status(samples: &[RawCallStackSample]) -> CallStackStatus {
    let supported = samples
        .iter()
        .filter(|sample| {
            !sample.sample_id.trim().is_empty()
                && !sample.source_event_id.trim().is_empty()
                && !sample.frames.is_empty()
        })
        .collect::<Vec<_>>();
    let frame_count = supported
        .iter()
        .map(|sample| sample.frames.len())
        .sum::<usize>();
    if supported.is_empty() {
        CallStackStatus::Unavailable {
            reason: "no call-stack sample with a source event and frames was supplied".to_owned(),
        }
    } else {
        CallStackStatus::RawStacksAvailable {
            sample_count: supported.len(),
            frame_count,
            symbol_resolved_frame_count: supported
                .iter()
                .flat_map(|sample| sample.frames.iter())
                .filter(|frame| {
                    frame
                        .symbol_name
                        .as_ref()
                        .is_some_and(|name| !name.is_empty())
                })
                .count(),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct CancellationToken(Arc<AtomicBool>);

impl CancellationToken {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.0.store(true, Ordering::Release);
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }

    fn check(&self) -> Result<(), PerformanceError> {
        if self.is_cancelled() {
            Err(PerformanceError::Cancelled)
        } else {
            Ok(())
        }
    }
}

fn invalid<T>(message: impl Into<String>) -> Result<T, PerformanceError> {
    Err(PerformanceError::InvalidInput(message.into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(seconds: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(seconds)
    }

    fn metadata(sample_interval: Duration) -> RecordingMetadata {
        RecordingMetadata {
            recording_id: "recording".to_owned(),
            machine_identity: Some("local-machine-a".to_owned()),
            machine_model: Some("Model A".to_owned()),
            sample_interval: Some(sample_interval),
            aligned_window: Some(Duration::from_secs(10)),
            windows_build: Some("Windows 11 build A".to_owned()),
            logical_processor_count: Some(8),
            process_version: Some("1.0.0".to_owned()),
            integrity: Some(RecordingIntegrity {
                complete: Some(true),
                lost_events: Some(0),
                missing_sample_intervals: Some(0),
            }),
        }
    }

    #[test]
    fn percentiles_use_interpolation_and_empty_input_stays_empty() {
        assert_eq!(summarize_values(&[]).unwrap(), None);
        let summary = summarize_values(&[1.0, 2.0, 3.0, 4.0, 5.0])
            .unwrap()
            .unwrap();
        assert_eq!(summary.sample_count, 5);
        assert_eq!(summary.p50, 3.0);
        assert_eq!(summary.p95, 4.8);
        assert_eq!(summary.p99, 4.96);
    }

    #[test]
    fn cpu_summaries_keep_scopes_and_source_references() {
        let samples = vec![
            CpuUsageSample {
                sample_id: "cpu-1".to_owned(),
                timestamp: at(1),
                scope: CpuScope::Core { core_id: 0 },
                utilization_percent: 25.0,
                source: "Windows processor counters".to_owned(),
                source_ids: vec!["metric-1".to_owned()],
            },
            CpuUsageSample {
                sample_id: "cpu-2".to_owned(),
                timestamp: at(2),
                scope: CpuScope::Core { core_id: 0 },
                utilization_percent: 75.0,
                source: "Windows processor counters".to_owned(),
                source_ids: vec!["metric-2".to_owned()],
            },
        ];
        let result = summarize_cpu(&samples).unwrap();
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].distribution.mean, 50.0);
        assert_eq!(result[0].source_ids, vec!["metric-1", "metric-2"]);
    }

    #[test]
    fn invalid_cpu_values_and_cpu_counter_reset_are_reported() {
        let invalid_sample = CpuUsageSample {
            sample_id: "bad".to_owned(),
            timestamp: at(1),
            scope: CpuScope::System,
            utilization_percent: 101.0,
            source: "counter".to_owned(),
            source_ids: Vec::new(),
        };
        assert!(summarize_cpu(&[invalid_sample]).is_err());
        assert!(matches!(
            cpu_time_delta_nanoseconds(20, 10, "a", "b"),
            Err(PerformanceError::CounterReset { .. })
        ));
    }

    #[test]
    fn process_cpu_time_uses_instance_scoped_cumulative_deltas() {
        let samples = vec![
            ProcessCpuTimeSample {
                sample_id: "cpu-time-1".to_owned(),
                timestamp: at(3),
                process_instance_id: "pid-42@creation-7".to_owned(),
                cumulative_nanoseconds: Some(8_000_000_000),
                source: "GetProcessTimes".to_owned(),
            },
            ProcessCpuTimeSample {
                sample_id: "cpu-time-missing".to_owned(),
                timestamp: at(2),
                process_instance_id: "pid-42@creation-7".to_owned(),
                cumulative_nanoseconds: None,
                source: "GetProcessTimes".to_owned(),
            },
            ProcessCpuTimeSample {
                sample_id: "cpu-time-0".to_owned(),
                timestamp: at(1),
                process_instance_id: "pid-42@creation-7".to_owned(),
                cumulative_nanoseconds: Some(5_000_000_000),
                source: "GetProcessTimes".to_owned(),
            },
        ];
        let summary = summarize_process_cpu_time(&samples).unwrap().unwrap();
        assert_eq!(summary.cpu_time_delta_nanoseconds, 3_000_000_000);
        assert_eq!(summary.sample_count, 2);
        assert_eq!(summary.unavailable_sample_count, 1);
        assert_eq!(
            summary.interval,
            TimeInterval {
                start: at(1),
                end: at(3)
            }
        );
        assert_eq!(summary.source_ids, vec!["cpu-time-0", "cpu-time-1"]);

        let mut reset = samples;
        reset[0].cumulative_nanoseconds = Some(4_000_000_000);
        assert!(matches!(
            summarize_process_cpu_time(&reset),
            Err(PerformanceError::CounterReset {
                counter: "CPU time",
                ..
            })
        ));
        assert_eq!(
            summarize_process_cpu_time(&reset[..1]).unwrap(),
            None,
            "a single cumulative observation cannot be interpreted as consumed time"
        );
    }

    #[test]
    fn memory_trend_distinguishes_unavailable_from_zero_and_tracks_peak() {
        let samples = vec![
            MemorySample {
                sample_id: "m1".to_owned(),
                timestamp: at(1),
                process_instance_id: "pid-42@creation-7".to_owned(),
                kind: MemoryKind::WorkingSet,
                value_bytes: Some(100),
                source: "Windows process counters".to_owned(),
            },
            MemorySample {
                sample_id: "m2".to_owned(),
                timestamp: at(2),
                process_instance_id: "pid-42@creation-7".to_owned(),
                kind: MemoryKind::WorkingSet,
                value_bytes: None,
                source: "Windows process counters".to_owned(),
            },
            MemorySample {
                sample_id: "m3".to_owned(),
                timestamp: at(3),
                process_instance_id: "pid-42@creation-7".to_owned(),
                kind: MemoryKind::WorkingSet,
                value_bytes: Some(300),
                source: "Windows process counters".to_owned(),
            },
        ];
        let trend = analyze_memory_trend(&samples).unwrap().unwrap();
        assert_eq!(trend.sample_count, 2);
        assert_eq!(trend.unavailable_sample_count, 1);
        assert_eq!(trend.peak_bytes, 300);
        assert_eq!(trend.growth_bytes_per_second, Some(100.0));
    }

    #[test]
    fn disk_rates_use_counter_deltas_and_reject_resets_or_missing_counters() {
        let samples = vec![
            DiskCounterSample {
                sample_id: "d1".to_owned(),
                timestamp: at(1),
                source: "Windows disk counters".to_owned(),
                device_id: "physical-0".to_owned(),
                bytes_read: Some(100),
                bytes_written: Some(50),
                read_operations: Some(2),
                write_operations: Some(1),
            },
            DiskCounterSample {
                sample_id: "d2".to_owned(),
                timestamp: at(3),
                source: "Windows disk counters".to_owned(),
                device_id: "physical-0".to_owned(),
                bytes_read: Some(500),
                bytes_written: Some(150),
                read_operations: Some(10),
                write_operations: Some(3),
            },
        ];
        let summary = summarize_disk_counters(&samples).unwrap().unwrap();
        assert_eq!(summary.read_bytes_per_second, 200.0);
        assert_eq!(summary.write_iops, 1.0);

        let mut reset = samples.clone();
        reset[1].bytes_read = Some(10);
        assert!(matches!(
            summarize_disk_counters(&reset),
            Err(PerformanceError::CounterReset { .. })
        ));
        let mut missing = samples;
        missing[1].write_operations = None;
        assert!(matches!(
            summarize_disk_counters(&missing),
            Err(PerformanceError::InvalidCounter { .. })
        ));
    }

    #[test]
    fn disk_percentiles_require_raw_request_latency_samples() {
        let summary = summarize_disk_request_latencies(&[]).unwrap();
        assert_eq!(summary, None);
        let raw = [
            DiskRequestLatencySample {
                sample_id: "latency-1".to_owned(),
                timestamp: at(1),
                source: "ETW disk request events".to_owned(),
                device_id: "physical-0".to_owned(),
                operation: DiskOperation::Read,
                latency_milliseconds: 1.0,
                process_instance_id: Some("p1".to_owned()),
                source_event_id: Some("event-1".to_owned()),
            },
            DiskRequestLatencySample {
                sample_id: "latency-2".to_owned(),
                timestamp: at(2),
                source: "ETW disk request events".to_owned(),
                device_id: "physical-0".to_owned(),
                operation: DiskOperation::Read,
                latency_milliseconds: 9.0,
                process_instance_id: Some("p1".to_owned()),
                source_event_id: Some("event-2".to_owned()),
            },
        ];
        let summary = summarize_disk_request_latencies(&raw).unwrap().unwrap();
        assert_eq!(summary.distribution.p50, 5.0);
        assert_eq!(summary.distribution.p95, 8.6);
        assert_eq!(summary.source_event_ids, vec!["event-1", "event-2"]);
    }

    #[test]
    fn persisted_average_response_samples_do_not_create_request_percentiles() {
        let summary = summarize_disk_observed_rates(&[
            DiskObservedRateSample {
                sample_id: "metric-1".to_owned(),
                timestamp: at(1),
                source: "PDH".to_owned(),
                device_id: "physical-0".to_owned(),
                read_bytes_per_second: Some(100.0),
                write_bytes_per_second: None,
                read_iops: Some(2.0),
                write_iops: None,
                average_read_response_milliseconds: Some(4.0),
                average_write_response_milliseconds: None,
            },
            DiskObservedRateSample {
                sample_id: "metric-2".to_owned(),
                timestamp: at(2),
                source: "PDH".to_owned(),
                device_id: "physical-0".to_owned(),
                read_bytes_per_second: Some(200.0),
                write_bytes_per_second: None,
                read_iops: Some(4.0),
                write_iops: None,
                average_read_response_milliseconds: Some(8.0),
                average_write_response_milliseconds: None,
            },
        ])
        .unwrap()
        .unwrap();
        assert_eq!(summary.read_bytes_per_second.unwrap().mean, 150.0);
        assert_eq!(
            summary
                .average_read_response
                .unwrap()
                .mean_interval_average_milliseconds,
            6.0
        );
        assert!(summary.latency_percentile_note.contains("per-request"));
    }

    #[test]
    fn recordings_with_different_sampling_intervals_are_not_comparable() {
        let baseline = metadata(Duration::from_secs(1));
        let current = metadata(Duration::from_millis(500));
        let assessment = assess_recording_comparability(&baseline, &current);
        assert!(!assessment.comparable);
        assert!(
            assessment
                .issues
                .contains(&ComparisonIssue::SamplingFrequencyMismatch)
        );
        assert!(matches!(
            compare_aligned_values(&assessment, &[], &[]),
            Err(PerformanceError::Incomparable(_))
        ));
    }

    #[test]
    fn recording_comparison_rejects_same_recording_and_unknown_machine() {
        let recording = metadata(Duration::from_secs(1));
        let assessment = assess_recording_comparability(&recording, &recording);
        assert!(assessment.issues.contains(&ComparisonIssue::SameRecording));

        let mut other = recording.clone();
        other.recording_id = "recording-2".to_owned();
        other.machine_identity = None;
        other.machine_model = None;
        let assessment = assess_recording_comparability(&recording, &other);
        assert!(
            assessment
                .issues
                .contains(&ComparisonIssue::MissingMachineIdentity)
        );
        assert!(
            assessment
                .issues
                .contains(&ComparisonIssue::MissingMachineModel)
        );
    }

    #[test]
    fn aligned_comparison_requires_matching_offsets_and_known_integrity() {
        let metadata = metadata(Duration::from_secs(1));
        let mut current_metadata = metadata.clone();
        current_metadata.recording_id = "recording-2".to_owned();
        let assessment = assess_recording_comparability(&metadata, &current_metadata);
        let baseline = [AlignedValue {
            offset: Duration::from_secs(1),
            value: 10.0,
        }];
        let current = [AlignedValue {
            offset: Duration::from_secs(1),
            value: 12.0,
        }];
        let delta = compare_aligned_values(&assessment, &baseline, &current).unwrap();
        assert_eq!(delta[0].relative_delta_percent, Some(20.0));

        let mut unknown = current_metadata;
        unknown.integrity = None;
        let assessment = assess_recording_comparability(&unknown, &metadata);
        assert!(!assessment.comparable);
        assert!(
            assessment
                .issues
                .contains(&ComparisonIssue::MissingIntegrityReport)
        );
    }

    #[test]
    fn missing_call_stacks_are_reported_as_unavailable() {
        assert!(matches!(
            call_stack_status(&[]),
            CallStackStatus::Unavailable { .. }
        ));
        assert_eq!(
            call_stack_status(&[RawCallStackSample {
                sample_id: "stack-1".to_owned(),
                source_event_id: "event-1".to_owned(),
                timestamp: at(1),
                frames: vec![RawCallStackFrame {
                    instruction_address: 0x1234,
                    module_name: Some("app.exe".to_owned()),
                    symbol_name: None,
                }],
            }]),
            CallStackStatus::RawStacksAvailable {
                sample_count: 1,
                frame_count: 1,
                symbol_resolved_frame_count: 0,
            }
        );
    }

    #[test]
    fn large_distribution_input_keeps_exact_count_and_completes() {
        let values = (0..100_000)
            .map(|index| ((index * 7_919) % 100_000) as f64)
            .collect::<Vec<_>>();
        let started = std::time::Instant::now();
        let distribution = summarize_values(&values).unwrap().unwrap();
        let elapsed = started.elapsed();

        assert_eq!(distribution.sample_count, 100_000);
        assert!(distribution.minimum.is_finite());
        assert!(distribution.maximum.is_finite());
        assert!(distribution.p99 >= distribution.p95);
        eprintln!(
            "large performance analysis input: {} samples in {:.3} ms",
            distribution.sample_count,
            elapsed.as_secs_f64() * 1_000.0
        );
    }

    #[test]
    fn cancellation_is_observed_during_large_analysis() {
        let token = CancellationToken::new();
        token.cancel();
        assert!(matches!(
            summarize_values_with_cancel(&vec![1.0; 100], &token),
            Err(PerformanceError::Cancelled)
        ));
        assert!(matches!(
            summarize_cpu_with_cancel(&[], &token),
            Err(PerformanceError::Cancelled)
        ));
        assert!(matches!(
            summarize_process_cpu_time_with_cancel(&[], &token),
            Err(PerformanceError::Cancelled)
        ));
        assert!(matches!(
            analyze_memory_trend_with_cancel(&[], &token),
            Err(PerformanceError::Cancelled)
        ));
        assert!(matches!(
            summarize_disk_counters_with_cancel(&[], &token),
            Err(PerformanceError::Cancelled)
        ));
        assert!(matches!(
            summarize_disk_request_latencies_with_cancel(&[], &token),
            Err(PerformanceError::Cancelled)
        ));
    }
}
