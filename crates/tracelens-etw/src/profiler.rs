//! Real kernel sampled-profile and optional StackWalk ETW collection.
//!
//! Callbacks copy compact records into a bounded queue. Stack matching and frame
//! decoding happen on a worker outside the ETW callback. QPC timestamps are kept
//! in their raw, same-session clock domain.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TryRecvError, TrySendError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use ferrisetw::provider::kernel_providers;
use ferrisetw::trace::{KernelStackEvent, KernelTrace};
use tracelens_analysis::profiler::{
    CpuProfileSample, StackFrame, StackStatus, SymbolStatus, parse_stack_walk_payload,
};
use tracelens_platform_windows::{EtwLossCounters, query_etw_loss_counters};

const STACK_WALK_PROVIDER: u128 = 0xdef2_fe46_7bd6_4b80_bd94_f57f_e20d_0ce3;
const SAMPLED_PROFILE_OPCODE: u8 = 46;
const STACK_WALK_OPCODE: u8 = 32;
const SAMPLE_STACK_WAIT: Duration = Duration::from_millis(100);
const MAX_PENDING_RECORDS: usize = 16_384;
static NEXT_PROFILE_SESSION_ID: AtomicU64 = AtomicU64::new(1);

/// Capture depth controls whether StackWalk events are requested. Both modes use
/// the Windows profile-source interval. This API does not change system-wide
/// profile frequency.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpuProfileDepth {
    /// Collect sampled instruction pointers without requesting stacks.
    Light,
    /// Request a kernel StackWalk for each sampled-profile event.
    Deep,
}

/// Configuration for a bounded, owned kernel profiler session.
#[derive(Debug, Clone)]
pub struct CpuProfilerConfig {
    pub depth: CpuProfileDepth,
    pub queue_capacity: usize,
    pub max_stack_depth: usize,
    /// Optional PID filter applied in callbacks. ETW still produces the system
    /// events and stack walks, so this limits TraceLens processing and storage.
    pub process_id: Option<u32>,
}

impl CpuProfilerConfig {
    pub fn light() -> Self {
        Self {
            depth: CpuProfileDepth::Light,
            queue_capacity: 4096,
            max_stack_depth: 128,
            process_id: None,
        }
    }

    pub fn deep() -> Self {
        Self {
            depth: CpuProfileDepth::Deep,
            queue_capacity: 16_384,
            max_stack_depth: 128,
            process_id: None,
        }
    }

    fn validate(&self) -> Result<(), CpuProfilerError> {
        if self.queue_capacity == 0 || self.queue_capacity > 1_048_576 {
            return Err(CpuProfilerError::InvalidConfiguration(
                "queue capacity must be between 1 and 1,048,576".to_owned(),
            ));
        }
        if self.max_stack_depth == 0 || self.max_stack_depth > 4096 {
            return Err(CpuProfilerError::InvalidConfiguration(
                "maximum stack depth must be between 1 and 4,096".to_owned(),
            ));
        }
        Ok(())
    }
}

/// ETW session and bounded-processing counters. ETW counters are unavailable
/// until `stop` queries the owned session.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CpuProfilerStats {
    pub sampled_profile_events: u64,
    pub stack_walk_events: u64,
    pub callback_queue_drops: u64,
    pub output_queue_drops: u64,
    pub malformed_sample_events: u64,
    pub malformed_stack_events: u64,
    pub unmatched_samples: u64,
    pub unmatched_stack_walks: u64,
    pub pending_key_collisions: u64,
    pub callback_disconnected_drops: u64,
    pub emitted_samples: u64,
    /// Event callback invocations that panicked and were isolated locally.
    pub callback_failures: u64,
    pub etw_loss: Option<EtwLossCounters>,
    pub etw_query_error: Option<String>,
}

/// Final profiler counters and samples still queued when the ETW session stops.
/// The returned vector is bounded by `CpuProfilerConfig::queue_capacity`.
#[derive(Debug)]
pub struct CpuProfilerStopResult {
    pub stats: CpuProfilerStats,
    pub queued_samples: Vec<CpuProfileSample>,
}

#[derive(Debug)]
pub enum CpuProfilerError {
    InvalidConfiguration(String),
    Start(ferrisetw::trace::TraceError),
    WorkerSpawn {
        source: io::Error,
        cleanup_error: Option<String>,
    },
    Shutdown(String),
    /// Shutdown reported a worker or ETW stop error, but the drained samples and
    /// loss/counter metadata from the stopped session are still available.
    ShutdownWithResult {
        message: String,
        result: Box<CpuProfilerStopResult>,
    },
}

impl CpuProfilerError {
    /// Final stats and drained samples preserved on a shutdown error, when available.
    pub fn stop_result(&self) -> Option<&CpuProfilerStopResult> {
        match self {
            Self::ShutdownWithResult { result, .. } => Some(result),
            _ => None,
        }
    }

    /// Consume this error and return its preserved stop result, when available.
    pub fn into_stop_result(self) -> Option<CpuProfilerStopResult> {
        match self {
            Self::ShutdownWithResult { result, .. } => Some(*result),
            _ => None,
        }
    }
}

impl std::fmt::Display for CpuProfilerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidConfiguration(message) => {
                write!(f, "invalid CPU profiler configuration: {message}")
            }
            Self::Start(error) => write!(f, "start kernel CPU profile ETW session: {error}"),
            Self::WorkerSpawn {
                source,
                cleanup_error,
            } => {
                write!(f, "spawn CPU profile worker: {source}")?;
                if let Some(cleanup_error) = cleanup_error {
                    write!(f, "; ETW session cleanup also failed: {cleanup_error}")?;
                }
                Ok(())
            }
            Self::Shutdown(message) | Self::ShutdownWithResult { message, .. } => {
                write!(f, "stop CPU profile ETW session: {message}")
            }
        }
    }
}

impl std::error::Error for CpuProfilerError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Start(error) => Some(error),
            Self::WorkerSpawn { source, .. } => Some(source),
            Self::InvalidConfiguration(_) | Self::Shutdown(_) | Self::ShutdownWithResult { .. } => {
                None
            }
        }
    }
}

#[derive(Default)]
struct SharedStats {
    sampled_profile_events: AtomicU64,
    stack_walk_events: AtomicU64,
    callback_queue_drops: AtomicU64,
    output_queue_drops: AtomicU64,
    malformed_sample_events: AtomicU64,
    malformed_stack_events: AtomicU64,
    unmatched_samples: AtomicU64,
    unmatched_stack_walks: AtomicU64,
    pending_key_collisions: AtomicU64,
    callback_disconnected_drops: AtomicU64,
    emitted_samples: AtomicU64,
    callback_panics: AtomicU64,
}

impl SharedStats {
    fn snapshot(&self) -> CpuProfilerStats {
        CpuProfilerStats {
            sampled_profile_events: self.sampled_profile_events.load(Ordering::Relaxed),
            stack_walk_events: self.stack_walk_events.load(Ordering::Relaxed),
            callback_queue_drops: self.callback_queue_drops.load(Ordering::Relaxed),
            output_queue_drops: self.output_queue_drops.load(Ordering::Relaxed),
            malformed_sample_events: self.malformed_sample_events.load(Ordering::Relaxed),
            malformed_stack_events: self.malformed_stack_events.load(Ordering::Relaxed),
            unmatched_samples: self.unmatched_samples.load(Ordering::Relaxed),
            unmatched_stack_walks: self.unmatched_stack_walks.load(Ordering::Relaxed),
            pending_key_collisions: self.pending_key_collisions.load(Ordering::Relaxed),
            callback_disconnected_drops: self.callback_disconnected_drops.load(Ordering::Relaxed),
            emitted_samples: self.emitted_samples.load(Ordering::Relaxed),
            callback_failures: self.callback_panics.load(Ordering::Relaxed),
            ..CpuProfilerStats::default()
        }
    }
}

#[derive(Debug)]
enum RawProfileRecord {
    Sample {
        timestamp: i64,
        pid: Option<u32>,
        tid: u32,
        instruction_pointer: u64,
    },
    Stack {
        timestamp: i64,
        pid: u32,
        tid: u32,
        addresses: Vec<u64>,
        status: StackStatus,
    },
}

type SampleKey = (i64, u32, u32);

/// Owns one real-time kernel ETW session and a bounded sample output queue.
pub struct EtwCpuProfiler {
    session_name: String,
    trace: Option<KernelTrace>,
    output: Receiver<CpuProfileSample>,
    stats: Arc<SharedStats>,
    assembler: Option<JoinHandle<()>>,
    depth: CpuProfileDepth,
    stopped: bool,
}

impl EtwCpuProfiler {
    /// Start a new owned system logger. The start fails if another kernel
    /// session owns the logger or the token lacks the required tracing rights.
    pub fn start(config: CpuProfilerConfig) -> Result<Self, CpuProfilerError> {
        config.validate()?;
        let session_name = format!(
            "TraceLens-Profiler-{}-{}",
            std::process::id(),
            NEXT_PROFILE_SESSION_ID.fetch_add(1, Ordering::Relaxed)
        );
        let stats = Arc::new(SharedStats::default());
        let callback_stats = Arc::clone(&stats);
        let (raw_sender, raw_receiver) = mpsc::sync_channel(config.queue_capacity);
        let (output_sender, output) = mpsc::sync_channel(config.queue_capacity);
        let mode = config.depth;
        let max_depth = config.max_stack_depth;
        let pid_filter = config.process_id;

        let sample_sender = raw_sender.clone();
        // `RawKernelTraceBuilder` only exposes `start_and_process`, so callbacks
        // isolate their own panics (the raw builder has no panic-isolation option).
        let mut builder = KernelTrace::new_raw()
            .named(session_name.clone())
            .stop_if_exist(false)
            .enable_kernel(&kernel_providers::PROFILE_PROVIDER, move |event| {
                let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    if event.opcode() != SAMPLED_PROFILE_OPCODE {
                        return;
                    }
                    callback_stats
                        .sampled_profile_events
                        .fetch_add(1, Ordering::Relaxed);
                    let Some((instruction_pointer, tid)) =
                        decode_sampled_profile_payload(event.user_data(), event.pointer_size())
                    else {
                        callback_stats
                            .malformed_sample_events
                            .fetch_add(1, Ordering::Relaxed);
                        return;
                    };
                    let pid = (event.process_id() != u32::MAX).then_some(event.process_id());
                    if pid_filter.is_some_and(|wanted| pid != Some(wanted)) {
                        return;
                    }
                    let raw = RawProfileRecord::Sample {
                        timestamp: event.timestamp().ticks(),
                        pid,
                        tid,
                        instruction_pointer,
                    };
                    if let Err(error) = sample_sender.try_send(raw) {
                        match error {
                            TrySendError::Full(_) => {
                                callback_stats
                                    .callback_queue_drops
                                    .fetch_add(1, Ordering::Relaxed);
                            }
                            TrySendError::Disconnected(_) => {
                                callback_stats
                                    .callback_disconnected_drops
                                    .fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                }));
                if outcome.is_err() {
                    callback_stats
                        .callback_panics
                        .fetch_add(1, Ordering::Relaxed);
                }
            });

        if mode == CpuProfileDepth::Deep {
            let stack_stats = Arc::clone(&stats);
            let stack_sender = raw_sender.clone();
            builder = builder
                .enable_guid(STACK_WALK_PROVIDER, move |event| {
                    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        if event.opcode() != STACK_WALK_OPCODE {
                            return;
                        }
                        stack_stats
                            .stack_walk_events
                            .fetch_add(1, Ordering::Relaxed);
                        match parse_stack_walk_payload(
                            event.user_data(),
                            event.pointer_size(),
                            max_depth,
                        ) {
                            Ok(stack) => {
                                if pid_filter.is_some_and(|wanted| stack.pid != wanted) {
                                    return;
                                }
                                let raw = RawProfileRecord::Stack {
                                    timestamp: stack.timestamp_ticks,
                                    pid: stack.pid,
                                    tid: stack.tid,
                                    addresses: stack.addresses,
                                    status: stack.status,
                                };
                                if let Err(error) = stack_sender.try_send(raw) {
                                    match error {
                                        TrySendError::Full(_) => {
                                            stack_stats
                                                .callback_queue_drops
                                                .fetch_add(1, Ordering::Relaxed);
                                        }
                                        TrySendError::Disconnected(_) => {
                                            stack_stats
                                                .callback_disconnected_drops
                                                .fetch_add(1, Ordering::Relaxed);
                                        }
                                    }
                                }
                            }
                            Err(_) => {
                                stack_stats
                                    .malformed_stack_events
                                    .fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }));
                    if outcome.is_err() {
                        stack_stats.callback_panics.fetch_add(1, Ordering::Relaxed);
                    }
                })
                .stack_tracing(vec![KernelStackEvent::new(
                    kernel_providers::PROFILE_PROVIDER.guid,
                    SAMPLED_PROFILE_OPCODE,
                )]);
        }

        // The pinned ferrisetw raw kernel builder exposes only `start_and_process`
        // (no `start`/`process_from_handle`), so ProcessTrace runs on an internal
        // background thread. Callback panics are isolated above.
        let trace = builder
            .start_and_process()
            .map_err(CpuProfilerError::Start)?;
        let assembler_stats = Arc::clone(&stats);
        let assembler = match thread::Builder::new()
            .name("tracelens-profile-assembler".to_owned())
            .spawn(move || assemble_records(raw_receiver, output_sender, assembler_stats, mode))
        {
            Ok(assembler) => assembler,
            Err(source) => {
                let cleanup_error = trace.stop().err().map(|error| error.to_string());
                return Err(CpuProfilerError::WorkerSpawn {
                    source,
                    cleanup_error,
                });
            }
        };

        Ok(Self {
            session_name,
            trace: Some(trace),
            output,
            stats,
            assembler: Some(assembler),
            depth: mode,
            stopped: false,
        })
    }

    pub fn depth(&self) -> CpuProfileDepth {
        self.depth
    }

    /// Receive one processed sample without blocking the caller.
    pub fn try_recv(&self) -> Result<CpuProfileSample, TryRecvError> {
        self.output.try_recv()
    }

    pub fn stats(&self) -> CpuProfilerStats {
        self.stats.snapshot()
    }

    /// Stop only the session created by this instance and join the assembler.
    pub fn stop(self) -> Result<CpuProfilerStats, CpuProfilerError> {
        self.stop_with_samples().map(|result| result.stats)
    }

    /// Stop collection and return all samples already accepted by the bounded
    /// output queue so a consumer can persist them before finalizing the run.
    pub fn stop_with_samples(mut self) -> Result<CpuProfilerStopResult, CpuProfilerError> {
        let (loss, loss_error) = match query_etw_loss_counters(&self.session_name) {
            Ok(loss) => (Some(loss), None),
            Err(error) => (None, Some(error.to_string())),
        };
        let trace_result = self.trace.take().map(KernelTrace::stop);
        let mut errors = Vec::new();
        if let Some(Err(error)) = trace_result {
            errors.push(error.to_string());
        }
        if let Some(worker) = self.assembler.take() {
            match worker.join() {
                Ok(()) => {}
                Err(payload) => errors.push(format!(
                    "sample assembler thread panicked: {}",
                    panic_payload(payload)
                )),
            }
        }
        self.stopped = true;

        let mut result = self.stats.snapshot();
        result.etw_loss = loss;
        result.etw_query_error = loss_error;
        // Always drain accepted output so a shutdown error does not discard samples.
        let mut queued_samples = Vec::new();
        while let Ok(sample) = self.output.try_recv() {
            queued_samples.push(sample);
        }
        let stop_result = CpuProfilerStopResult {
            stats: result,
            queued_samples,
        };
        if errors.is_empty() {
            Ok(stop_result)
        } else {
            Err(CpuProfilerError::ShutdownWithResult {
                message: errors.join("; "),
                result: Box::new(stop_result),
            })
        }
    }
}

impl Drop for EtwCpuProfiler {
    fn drop(&mut self) {
        if self.stopped {
            return;
        }
        if let Some(trace) = self.trace.take() {
            let _ = trace.stop();
        }
        if let Some(worker) = self.assembler.take() {
            let _ = worker.join();
        }
    }
}

fn panic_payload(payload: Box<dyn std::any::Any + Send>) -> String {
    if let Some(message) = payload.downcast_ref::<&str>() {
        (*message).to_owned()
    } else if let Some(message) = payload.downcast_ref::<String>() {
        message.clone()
    } else {
        "non-string panic payload".to_owned()
    }
}

struct PendingSample {
    pid: Option<u32>,
    tid: u32,
    instruction_pointer: u64,
    queued_at: Instant,
}

struct PendingStack {
    addresses: Vec<u64>,
    status: StackStatus,
    queued_at: Instant,
}

fn assemble_records(
    receiver: Receiver<RawProfileRecord>,
    output: SyncSender<CpuProfileSample>,
    stats: Arc<SharedStats>,
    mode: CpuProfileDepth,
) {
    let mut pending_samples = HashMap::<SampleKey, VecDeque<PendingSample>>::new();
    let mut pending_stacks = HashMap::<SampleKey, VecDeque<PendingStack>>::new();
    let mut pending_sample_count = 0_usize;
    let mut pending_stack_count = 0_usize;
    let mut next_sample_id = 1_u64;
    loop {
        match receiver.recv_timeout(Duration::from_millis(25)) {
            Ok(RawProfileRecord::Sample {
                timestamp,
                pid,
                tid,
                instruction_pointer,
            }) => {
                if mode == CpuProfileDepth::Light {
                    emit_sample(
                        &output,
                        &stats,
                        make_sample(
                            next_sample_id,
                            timestamp,
                            pid,
                            tid,
                            instruction_pointer,
                            Vec::new(),
                            StackStatus::Missing,
                        ),
                    );
                    next_sample_id = next_sample_id.saturating_add(1);
                    continue;
                }
                let key = (timestamp, pid.unwrap_or(u32::MAX), tid);
                let stack = pending_stacks.get_mut(&key).and_then(VecDeque::pop_front);
                if stack.is_some() {
                    pending_stack_count = pending_stack_count.saturating_sub(1);
                    if pending_stacks.get(&key).is_some_and(VecDeque::is_empty) {
                        pending_stacks.remove(&key);
                    }
                }
                if let Some(stack) = stack {
                    emit_sample(
                        &output,
                        &stats,
                        make_sample(
                            next_sample_id,
                            timestamp,
                            pid,
                            tid,
                            instruction_pointer,
                            stack.addresses,
                            stack.status,
                        ),
                    );
                    next_sample_id = next_sample_id.saturating_add(1);
                } else if pending_sample_count < MAX_PENDING_RECORDS {
                    let entries = pending_samples.entry(key).or_default();
                    if !entries.is_empty() {
                        stats.pending_key_collisions.fetch_add(1, Ordering::Relaxed);
                    }
                    entries.push_back(PendingSample {
                        pid,
                        tid,
                        instruction_pointer,
                        queued_at: Instant::now(),
                    });
                    pending_sample_count += 1;
                } else {
                    stats.unmatched_samples.fetch_add(1, Ordering::Relaxed);
                }
            }
            Ok(RawProfileRecord::Stack {
                timestamp,
                pid,
                tid,
                addresses,
                status,
            }) => {
                let key = (timestamp, pid, tid);
                let sample = pending_samples.get_mut(&key).and_then(VecDeque::pop_front);
                if sample.is_some() {
                    pending_sample_count = pending_sample_count.saturating_sub(1);
                    if pending_samples.get(&key).is_some_and(VecDeque::is_empty) {
                        pending_samples.remove(&key);
                    }
                }
                if let Some(sample) = sample {
                    emit_sample(
                        &output,
                        &stats,
                        make_sample(
                            next_sample_id,
                            timestamp,
                            sample.pid,
                            sample.tid,
                            sample.instruction_pointer,
                            addresses,
                            status,
                        ),
                    );
                    next_sample_id = next_sample_id.saturating_add(1);
                } else if pending_stack_count < MAX_PENDING_RECORDS {
                    let entries = pending_stacks.entry(key).or_default();
                    if !entries.is_empty() {
                        stats.pending_key_collisions.fetch_add(1, Ordering::Relaxed);
                    }
                    entries.push_back(PendingStack {
                        addresses,
                        status,
                        queued_at: Instant::now(),
                    });
                    pending_stack_count += 1;
                } else {
                    stats.unmatched_stack_walks.fetch_add(1, Ordering::Relaxed);
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }

        let now = Instant::now();
        let mut expired_samples = Vec::new();
        for (key, entries) in &mut pending_samples {
            while entries
                .front()
                .is_some_and(|sample| now.duration_since(sample.queued_at) >= SAMPLE_STACK_WAIT)
            {
                if let Some(sample) = entries.pop_front() {
                    expired_samples.push((*key, sample));
                }
            }
        }
        pending_samples.retain(|_, entries| !entries.is_empty());
        for (key, sample) in expired_samples {
            pending_sample_count = pending_sample_count.saturating_sub(1);
            stats.unmatched_samples.fetch_add(1, Ordering::Relaxed);
            emit_sample(
                &output,
                &stats,
                make_sample(
                    next_sample_id,
                    key.0,
                    sample.pid,
                    sample.tid,
                    sample.instruction_pointer,
                    Vec::new(),
                    StackStatus::Missing,
                ),
            );
            next_sample_id = next_sample_id.saturating_add(1);
        }
        let mut expired_stack_count = 0_usize;
        for entries in pending_stacks.values_mut() {
            while entries
                .front()
                .is_some_and(|stack| now.duration_since(stack.queued_at) >= SAMPLE_STACK_WAIT)
            {
                entries.pop_front();
                expired_stack_count += 1;
            }
        }
        pending_stacks.retain(|_, entries| !entries.is_empty());
        pending_stack_count = pending_stack_count.saturating_sub(expired_stack_count);
        stats
            .unmatched_stack_walks
            .fetch_add(expired_stack_count as u64, Ordering::Relaxed);
    }
    for (key, samples) in pending_samples {
        for sample in samples {
            stats.unmatched_samples.fetch_add(1, Ordering::Relaxed);
            emit_sample(
                &output,
                &stats,
                make_sample(
                    next_sample_id,
                    key.0,
                    sample.pid,
                    sample.tid,
                    sample.instruction_pointer,
                    Vec::new(),
                    StackStatus::Missing,
                ),
            );
            next_sample_id = next_sample_id.saturating_add(1);
        }
    }
    stats
        .unmatched_stack_walks
        .fetch_add(pending_stack_count as u64, Ordering::Relaxed);
}

fn make_sample(
    id: u64,
    timestamp: i64,
    pid: Option<u32>,
    tid: u32,
    instruction_pointer: u64,
    addresses: Vec<u64>,
    stack_status: StackStatus,
) -> CpuProfileSample {
    let stack_id = (!addresses.is_empty()).then(|| format!("profile-stack-{id}"));
    CpuProfileSample {
        sample_id: format!("profile-{id}"),
        qpc_timestamp: timestamp,
        pid,
        tid,
        process_instance_id: None,
        instruction_pointer,
        stack_id,
        stack_status,
        frames: addresses
            .into_iter()
            .map(|address| StackFrame {
                address,
                module: None,
                symbol: None,
            })
            .collect(),
        symbol_status: SymbolStatus::Unavailable,
        source: "Windows kernel SampledProfile ETW and StackWalk".to_owned(),
    }
}

fn emit_sample(
    output: &SyncSender<CpuProfileSample>,
    stats: &SharedStats,
    sample: CpuProfileSample,
) {
    match output.try_send(sample) {
        Ok(()) => {
            stats.emitted_samples.fetch_add(1, Ordering::Relaxed);
        }
        Err(TrySendError::Full(_)) => {
            stats.output_queue_drops.fetch_add(1, Ordering::Relaxed);
        }
        Err(TrySendError::Disconnected(_)) => {
            stats.output_queue_drops.fetch_add(1, Ordering::Relaxed);
        }
    }
}

fn decode_sampled_profile_payload(bytes: &[u8], pointer_size: usize) -> Option<(u64, u32)> {
    let required = pointer_size.checked_add(8)?;
    if !matches!(pointer_size, 4 | 8) || bytes.len() < required {
        return None;
    }
    let instruction_pointer = match pointer_size {
        4 => u64::from(u32::from_le_bytes(bytes[0..4].try_into().ok()?)),
        8 => u64::from_le_bytes(bytes[0..8].try_into().ok()?),
        _ => return None,
    };
    let tid = u32::from_le_bytes(bytes[pointer_size..pointer_size + 4].try_into().ok()?);
    Some((instruction_pointer, tid))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_bounded_configuration() {
        let mut config = CpuProfilerConfig::light();
        assert!(config.validate().is_ok());
        config.queue_capacity = 0;
        assert!(matches!(
            config.validate(),
            Err(CpuProfilerError::InvalidConfiguration(_))
        ));
        config = CpuProfilerConfig::deep();
        config.max_stack_depth = 4097;
        assert!(matches!(
            config.validate(),
            Err(CpuProfilerError::InvalidConfiguration(_))
        ));
    }

    #[test]
    fn sampled_profile_decoder_accepts_32_and_64_bit_payloads() {
        let mut bytes32 = Vec::new();
        bytes32.extend_from_slice(&0x1234_u32.to_le_bytes());
        bytes32.extend_from_slice(&42_u32.to_le_bytes());
        bytes32.extend_from_slice(&1_u32.to_le_bytes());
        assert_eq!(
            decode_sampled_profile_payload(&bytes32, 4),
            Some((0x1234, 42))
        );

        let mut bytes64 = Vec::new();
        bytes64.extend_from_slice(&0x1234_5678_u64.to_le_bytes());
        bytes64.extend_from_slice(&42_u32.to_le_bytes());
        bytes64.extend_from_slice(&1_u32.to_le_bytes());
        assert_eq!(
            decode_sampled_profile_payload(&bytes64, 8),
            Some((0x1234_5678, 42))
        );
        assert_eq!(decode_sampled_profile_payload(&bytes64[..8], 8), None);
    }

    #[test]
    fn duplicate_qpc_pid_tid_keys_are_fifo_matched_and_counted() {
        let (sender, receiver) = mpsc::sync_channel(8);
        let (output_sender, output) = mpsc::sync_channel(8);
        let stats = Arc::new(SharedStats::default());
        let worker_stats = Arc::clone(&stats);
        let worker = thread::spawn(move || {
            assemble_records(receiver, output_sender, worker_stats, CpuProfileDepth::Deep)
        });
        for instruction_pointer in [0x1000, 0x2000] {
            sender
                .send(RawProfileRecord::Sample {
                    timestamp: 77,
                    pid: Some(12),
                    tid: 34,
                    instruction_pointer,
                })
                .unwrap();
        }
        for frame in [0xaaaa, 0xbbbb] {
            sender
                .send(RawProfileRecord::Stack {
                    timestamp: 77,
                    pid: 12,
                    tid: 34,
                    addresses: vec![frame],
                    status: StackStatus::Complete,
                })
                .unwrap();
        }
        drop(sender);
        worker.join().unwrap();

        let first = output.try_recv().unwrap();
        let second = output.try_recv().unwrap();
        assert_eq!(first.instruction_pointer, 0x1000);
        assert_eq!(first.frames[0].address, 0xaaaa);
        assert_eq!(second.instruction_pointer, 0x2000);
        assert_eq!(second.frames[0].address, 0xbbbb);
        assert_eq!(stats.snapshot().pending_key_collisions, 1);
        assert_ne!(first.stack_id, second.stack_id);
    }

    #[test]
    fn assemble_records_flushes_unmatched_samples_on_disconnect() {
        let (sender, receiver) = mpsc::sync_channel(4);
        let (output_sender, output) = mpsc::sync_channel(4);
        let stats = Arc::new(SharedStats::default());
        let worker_stats = Arc::clone(&stats);
        let worker = thread::spawn(move || {
            assemble_records(receiver, output_sender, worker_stats, CpuProfileDepth::Deep)
        });
        sender
            .send(RawProfileRecord::Sample {
                timestamp: 99,
                pid: Some(5),
                tid: 6,
                instruction_pointer: 0x4000,
            })
            .unwrap();
        drop(sender);
        worker.join().unwrap();

        let sample = output.try_recv().unwrap();
        assert_eq!(sample.instruction_pointer, 0x4000);
        assert_eq!(sample.stack_status, StackStatus::Missing);
        assert!(sample.frames.is_empty());
        assert_eq!(stats.snapshot().unmatched_samples, 1);
        assert_eq!(stats.snapshot().emitted_samples, 1);
    }

    #[test]
    fn stop_error_preserves_queued_samples_and_assembler_error() {
        let (sample_sender, output) = mpsc::sync_channel(4);
        sample_sender
            .send(make_sample(
                1,
                42,
                Some(7),
                8,
                0x1234,
                vec![0xabcd],
                StackStatus::Complete,
            ))
            .unwrap();
        drop(sample_sender);
        let stats = Arc::new(SharedStats::default());
        let assembler = thread::spawn(|| panic!("simulated assembler failure"));
        let profiler = EtwCpuProfiler {
            session_name: format!("TraceLens-unit-test-missing-{}", std::process::id()),
            trace: None,
            output,
            stats,
            assembler: Some(assembler),
            depth: CpuProfileDepth::Light,
            stopped: false,
        };
        let error = profiler
            .stop_with_samples()
            .expect_err("assembler panic must surface");
        assert!(
            error.to_string().contains("simulated assembler failure"),
            "unexpected error: {error}"
        );
        let result = error
            .stop_result()
            .expect("shutdown error must preserve samples and stats");
        assert_eq!(result.queued_samples.len(), 1);
        assert_eq!(result.queued_samples[0].sample_id, "profile-1");
        assert_eq!(result.queued_samples[0].frames[0].address, 0xabcd);
        assert!(
            result.stats.etw_query_error.is_some(),
            "missing test session query error must be retained"
        );
    }

    #[test]
    #[ignore = "requires enabled SeSystemProfilePrivilege, an available kernel logger, and supported Windows profiling source"]
    fn real_kernel_sampled_profile_and_stackwalk_are_received_and_stopped() {
        let profiler = EtwCpuProfiler::start(CpuProfilerConfig::deep()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut value = 1_u64;
        while Instant::now() < deadline {
            value = std::hint::black_box(value.wrapping_mul(1664525).wrapping_add(1013904223));
        }
        std::hint::black_box(value);
        thread::sleep(Duration::from_millis(200));
        let result = profiler.stop_with_samples().unwrap();
        assert!(
            result.stats.sampled_profile_events > 0,
            "no real sampled-profile events were received"
        );
        assert!(
            result.stats.stack_walk_events > 0,
            "no real StackWalk events were received"
        );
        assert!(
            result.stats.emitted_samples > 0,
            "no samples were emitted by the assembler"
        );
        assert!(
            result
                .queued_samples
                .iter()
                .any(|sample| sample.stack_status == StackStatus::Complete
                    && !sample.frames.is_empty()),
            "no emitted sample had a complete non-empty stack"
        );
        assert!(
            result.stats.etw_loss.is_some(),
            "ETW session counters were unavailable"
        );
    }
}
