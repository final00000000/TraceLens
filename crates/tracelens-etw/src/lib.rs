//! Real-time ETW session ownership and process lifecycle callbacks.

mod file_io;
pub use file_io::{EtwFileIoSession, FileIoSessionError, FileIoSessionStats};
mod network;
pub use network::{EtwNetworkSession, NetworkEtwSessionError, NetworkEtwSessionStats};
mod profiler;
pub use profiler::{
    CpuProfileDepth, CpuProfilerConfig, CpuProfilerError, CpuProfilerStats, EtwCpuProfiler,
};

use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use ferrisetw::provider::{EventFilter, Provider};
use ferrisetw::trace::{ClockType, DumpFileParams, TraceTrait, UserTrace};
use ferrisetw::{EventRecord, GUID, SchemaLocator};
use tracelens_model::TraceEvent;
use tracelens_parser::parse_process_event;
use tracelens_platform_windows::query_etw_loss_counters;

/// A stable classification for an ETW session-start failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EtwStartFailureKind {
    AccessDenied,
    SessionNameConflict,
    InvalidConfiguration,
    ProviderUnavailable,
    Other,
}

/// Diagnostics attached to a failed ETW session start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EtwStartDiagnostic {
    pub kind: EtwStartFailureKind,
    pub raw_os_error: Option<i32>,
    pub elevation_or_session_rights_likely: bool,
    pub likely_session_conflict: bool,
    pub recommendation: &'static str,
}

impl EtwStartDiagnostic {
    pub fn summary(&self) -> &'static str {
        match self.kind {
            EtwStartFailureKind::AccessDenied => {
                "Windows denied ETW session creation or provider enablement"
            }
            EtwStartFailureKind::SessionNameConflict => {
                "an ETW session with the requested name already exists"
            }
            EtwStartFailureKind::InvalidConfiguration => {
                "Windows rejected the ETW session configuration"
            }
            EtwStartFailureKind::ProviderUnavailable => {
                "the requested ETW provider or schema is unavailable"
            }
            EtwStartFailureKind::Other => "ETW session startup failed for an unclassified reason",
        }
    }

    /// A concise, user-facing explanation for the desktop shell.
    ///
    /// ETW startup errors are often shown after the storage layer has wrapped
    /// the original Windows error. Keeping this text on the diagnostic makes
    /// the failure actionable without requiring the UI to infer permissions
    /// from a localized OS string or an error number.
    pub fn user_message(&self) -> &'static str {
        match self.kind {
            EtwStartFailureKind::AccessDenied => {
                "权限不足：当前 Windows 身份无法创建 ETW 会话或启用内核 Provider。系统监控中的 CPU、内存、磁盘和网卡指标仍可独立采集。若要录制进程、文件和网络 ETW 事件，请以管理员身份重新启动 TraceLens，或授予相应的 Windows tracing 权限。"
            }
            EtwStartFailureKind::SessionNameConflict => {
                "ETW 会话名称冲突：同名会话已存在。请确认该会话属于 TraceLens 后停止它，再重试。"
            }
            EtwStartFailureKind::InvalidConfiguration => {
                "ETW 配置无效：Windows 拒绝了当前 Provider、过滤器或会话配置。"
            }
            EtwStartFailureKind::ProviderUnavailable => {
                "ETW Provider 不可用：当前 Windows 版本未提供所需 Provider 或事件架构。"
            }
            EtwStartFailureKind::Other => {
                "ETW 会话启动失败：请查看原始 Windows 错误和数据源诊断后再重试。"
            }
        }
    }
}

/// Classify a ferrisetw or Windows error without assuming that elevation is
/// always required. The first raw Windows error in the source chain is used
/// when available, with a conservative message fallback for wrapped errors.
pub fn diagnose_etw_start_error(error: &(dyn std::error::Error + 'static)) -> EtwStartDiagnostic {
    let mut current = Some(error);
    let mut raw_os_error = None;
    while let Some(source) = current {
        if let Some(io_error) = source.downcast_ref::<io::Error>() {
            raw_os_error = io_error.raw_os_error();
            if raw_os_error.is_some() {
                break;
            }
        }
        current = source.source();
    }

    let lower = error.to_string().to_ascii_lowercase();
    let kind = match raw_os_error {
        Some(5) => EtwStartFailureKind::AccessDenied,
        Some(183) => EtwStartFailureKind::SessionNameConflict,
        Some(87) => EtwStartFailureKind::InvalidConfiguration,
        Some(1168 | 4317) => EtwStartFailureKind::ProviderUnavailable,
        _ if lower.contains("access denied") || lower.contains("拒绝访问") => {
            EtwStartFailureKind::AccessDenied
        }
        _ if lower.contains("already exists") || lower.contains("alreadyexist") => {
            EtwStartFailureKind::SessionNameConflict
        }
        _ => EtwStartFailureKind::Other,
    };

    let elevation_or_session_rights_likely = kind == EtwStartFailureKind::AccessDenied;
    let likely_session_conflict = kind == EtwStartFailureKind::SessionNameConflict;
    let recommendation = match kind {
        EtwStartFailureKind::AccessDenied => {
            "Check the current token and provider-specific tracing rights. Do not retry by stopping an unrelated session."
        }
        EtwStartFailureKind::SessionNameConflict => {
            "Verify ownership of the named session and let the owner stop it before retrying."
        }
        EtwStartFailureKind::InvalidConfiguration => {
            "Check provider GUIDs, event filters, ETL path and session settings."
        }
        EtwStartFailureKind::ProviderUnavailable => {
            "Verify that the provider is registered on this Windows build and that its schema is supported."
        }
        EtwStartFailureKind::Other => {
            "Inspect the original Windows error and provider-specific diagnostics before retrying."
        }
    };

    EtwStartDiagnostic {
        kind,
        raw_os_error,
        elevation_or_session_rights_likely,
        likely_session_conflict,
        recommendation,
    }
}

/// A point-in-time view of losses and callback processing for an owned ETW session.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EtwSessionStats {
    pub events_lost: u32,
    pub log_buffers_lost: u32,
    pub realtime_buffers_lost: u32,
    pub lifecycle_callbacks_seen: u64,
    pub queue_dropped_events: u64,
    pub queue_saturated_events: u64,
    pub consumer_disconnected_drops: u64,
    pub decode_errors: u64,
    pub callback_panics: u64,
    pub last_decode_error: Option<String>,
}

/// Failures while starting, querying, stopping, or joining an ETW session.
#[derive(Debug)]
pub enum EtwSessionError {
    Start(ferrisetw::trace::TraceError),
    WorkerSpawn {
        source: io::Error,
        cleanup_error: Option<String>,
    },
    Query(io::Error),
    Shutdown(Vec<String>),
}

impl EtwSessionError {
    pub fn start_diagnostic(&self) -> Option<EtwStartDiagnostic> {
        match self {
            Self::Start(error) => Some(diagnose_etw_start_error(error)),
            _ => None,
        }
    }
}

impl std::fmt::Display for EtwSessionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Start(error) => {
                let diagnostic = diagnose_etw_start_error(error);
                write!(
                    f,
                    "start ETW process provider session: {error} ({}) {} {}",
                    diagnostic.summary(),
                    diagnostic.user_message(),
                    diagnostic.recommendation
                )
            }
            Self::WorkerSpawn {
                source,
                cleanup_error,
            } => {
                write!(f, "start ETW processing worker: {source}")?;
                if let Some(cleanup_error) = cleanup_error {
                    write!(f, "; session cleanup also failed: {cleanup_error}")?;
                }
                Ok(())
            }
            Self::Query(error) => write!(f, "query ETW session loss counters: {error}"),
            Self::Shutdown(errors) => {
                write!(f, "ETW session shutdown errors: {}", errors.join("; "))
            }
        }
    }
}

impl std::error::Error for EtwSessionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Start(error) => Some(error),
            Self::WorkerSpawn { source, .. } => Some(source),
            Self::Query(error) => Some(error),
            Self::Shutdown(_) => None,
        }
    }
}

#[derive(Default)]
struct CallbackCounters {
    lifecycle_callbacks_seen: AtomicU64,
    queue_dropped_events: AtomicU64,
    queue_saturated_events: AtomicU64,
    consumer_disconnected_drops: AtomicU64,
    decode_errors: AtomicU64,
    last_decode_error: Mutex<Option<String>>,
}

/// Owns the real-time process trace, ETW controller handle, and callback thread.
pub struct EtwProcessSession {
    name: String,
    trace: Option<UserTrace>,
    worker: Option<JoinHandle<Result<(), String>>>,
    counters: Arc<CallbackCounters>,
    callback_panics: AtomicU64,
    stopped: bool,
    final_stats: Option<EtwSessionStats>,
}

impl EtwProcessSession {
    /// Start a named ETW session with Microsoft-Windows-Kernel-Process enabled.
    pub fn start(
        event_sender: std::sync::mpsc::SyncSender<TraceEvent>,
    ) -> Result<Self, EtwSessionError> {
        Self::start_with_etl(event_sender, None)
    }

    /// Start collection and optionally ask ETW to write its native events to an ETL file.
    pub fn start_with_etl(
        event_sender: std::sync::mpsc::SyncSender<TraceEvent>,
        etl_path: Option<std::path::PathBuf>,
    ) -> Result<Self, EtwSessionError> {
        let name = format!(
            "TraceLens-{}-{}",
            std::process::id(),
            unique_session_suffix()
        );
        let counters = Arc::new(CallbackCounters::default());
        let callback_counters = Arc::clone(&counters);
        let provider =
            Provider::by_guid(GUID::from_u128(tracelens_parser::KERNEL_PROCESS_PROVIDER))
                .add_filter(EventFilter::ByEventIds(vec![1, 2]))
                .add_callback(
                    move |record: &EventRecord, schema_locator: &SchemaLocator| {
                        process_callback(record, schema_locator, &event_sender, &callback_counters);
                    },
                )
                .build();

        let mut builder = UserTrace::new()
            .named(name.clone())
            .set_clock_type(ClockType::SystemTime)
            .enable(provider);
        if let Some(file_path) = etl_path {
            builder = builder.set_etl_dump_file(DumpFileParams {
                file_path,
                ..DumpFileParams::default()
            });
        }
        let (trace, trace_handle) = builder
            .isolate_callback_panics()
            .start()
            .map_err(EtwSessionError::Start)?;

        let worker = match thread::Builder::new()
            .name("tracelens-etw-process".to_owned())
            .spawn(move || {
                UserTrace::process_from_handle(trace_handle)
                    .map_err(|error| format!("ETW ProcessTrace returned an error: {error}"))
            }) {
            Ok(worker) => worker,
            Err(source) => {
                let cleanup_error = trace.close().err().map(|error| error.to_string());
                return Err(EtwSessionError::WorkerSpawn {
                    source,
                    cleanup_error,
                });
            }
        };

        Ok(Self {
            name,
            trace: Some(trace),
            worker: Some(worker),
            counters,
            callback_panics: AtomicU64::new(0),
            stopped: false,
            final_stats: None,
        })
    }

    /// The exact session name used for native loss-statistic queries.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Query ETW and callback counters while the session is running.
    pub fn stats(&self) -> Result<EtwSessionStats, EtwSessionError> {
        let native = query_etw_loss_counters(&self.name).map_err(EtwSessionError::Query)?;
        self.collect_callback_failures();
        Ok(self.combine_stats(
            native.events_lost,
            native.log_buffers_lost,
            native.realtime_buffers_lost,
        ))
    }

    /// Stop the provider/session, close the processing handle, and join its worker.
    ///
    /// The native counters are sampled immediately before the ETW session is stopped.
    pub fn stop(&mut self) -> Result<EtwSessionStats, EtwSessionError> {
        if self.stopped {
            return self.final_stats.clone().ok_or_else(|| {
                EtwSessionError::Shutdown(vec![
                    "session already stopped without a final statistics snapshot".to_owned(),
                ])
            });
        }

        let native = query_etw_loss_counters(&self.name);
        let mut errors = Vec::new();
        let mut native_counters = None;
        match native {
            Ok(counters) => native_counters = Some(counters),
            Err(error) => errors.push(format!("query ETW loss counters before stop: {error}")),
        }

        self.collect_callback_failures();
        if let Some(trace) = self.trace.take() {
            match trace.close() {
                Ok(_callbacks_pending) => {}
                Err(error) => errors.push(format!("close and stop ETW trace: {error}")),
            }
        }
        if let Some(worker) = self.worker.take() {
            match worker.join() {
                Ok(Ok(())) => {}
                Ok(Err(error)) => errors.push(error),
                Err(payload) => errors.push(format!(
                    "ETW processing worker panicked: {}",
                    panic_payload(payload)
                )),
            }
        }
        self.stopped = true;

        if !errors.is_empty() {
            return Err(EtwSessionError::Shutdown(errors));
        }
        let native = native_counters.ok_or_else(|| {
            EtwSessionError::Shutdown(vec![
                "ETW loss counters were unavailable after a successful shutdown".to_owned(),
            ])
        })?;
        let stats = self.combine_stats(
            native.events_lost,
            native.log_buffers_lost,
            native.realtime_buffers_lost,
        );
        self.final_stats = Some(stats.clone());
        Ok(stats)
    }

    fn combine_stats(
        &self,
        events_lost: u32,
        log_buffers_lost: u32,
        realtime_buffers_lost: u32,
    ) -> EtwSessionStats {
        EtwSessionStats {
            events_lost,
            log_buffers_lost,
            realtime_buffers_lost,
            lifecycle_callbacks_seen: self
                .counters
                .lifecycle_callbacks_seen
                .load(Ordering::Relaxed),
            queue_dropped_events: self.counters.queue_dropped_events.load(Ordering::Relaxed),
            queue_saturated_events: self.counters.queue_saturated_events.load(Ordering::Relaxed),
            consumer_disconnected_drops: self
                .counters
                .consumer_disconnected_drops
                .load(Ordering::Relaxed),
            decode_errors: self.counters.decode_errors.load(Ordering::Relaxed),
            callback_panics: self.callback_panics.load(Ordering::Relaxed),
            last_decode_error: self
                .counters
                .last_decode_error
                .lock()
                .ok()
                .and_then(|error| error.clone()),
        }
    }

    fn collect_callback_failures(&self) {
        if let Some(trace) = self.trace.as_ref() {
            let count = trace.take_callback_failures().len() as u64;
            self.callback_panics.fetch_add(count, Ordering::Relaxed);
        }
    }
}

impl Drop for EtwProcessSession {
    fn drop(&mut self) {
        if !self.stopped
            && let Err(error) = self.stop()
        {
            eprintln!("TraceLens ETW cleanup failed during drop: {error}");
        }
    }
}

fn process_callback(
    record: &EventRecord,
    schema_locator: &SchemaLocator,
    event_sender: &std::sync::mpsc::SyncSender<TraceEvent>,
    counters: &CallbackCounters,
) {
    match parse_process_event(record, schema_locator) {
        Ok(Some(event)) => {
            counters
                .lifecycle_callbacks_seen
                .fetch_add(1, Ordering::Relaxed);
            match event_sender.try_send(event) {
                Ok(()) => {}
                Err(std::sync::mpsc::TrySendError::Full(_event)) => {
                    counters
                        .queue_dropped_events
                        .fetch_add(1, Ordering::Relaxed);
                    counters
                        .queue_saturated_events
                        .fetch_add(1, Ordering::Relaxed);
                }
                Err(std::sync::mpsc::TrySendError::Disconnected(_event)) => {
                    counters
                        .queue_dropped_events
                        .fetch_add(1, Ordering::Relaxed);
                    counters
                        .consumer_disconnected_drops
                        .fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        Ok(None) => {}
        Err(error) => {
            counters.decode_errors.fetch_add(1, Ordering::Relaxed);
            if let Ok(mut last_error) = counters.last_decode_error.lock() {
                *last_error = Some(error.to_string());
            }
        }
    }
}

fn unique_session_suffix() -> u128 {
    use std::time::{SystemTime, UNIX_EPOCH};

    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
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

#[cfg(test)]
mod start_diagnostic_tests {
    use super::{EtwStartFailureKind, diagnose_etw_start_error};
    use ferrisetw::native::EvntraceNativeError;
    use ferrisetw::trace::TraceError;
    use std::io;

    #[test]
    fn classifies_access_denied_without_implying_that_all_starts_need_elevation() {
        let error = TraceError::EtwNativeError(EvntraceNativeError::IoError(
            io::Error::from_raw_os_error(5),
        ));
        let diagnostic = diagnose_etw_start_error(&error);
        assert_eq!(diagnostic.kind, EtwStartFailureKind::AccessDenied);
        assert_eq!(diagnostic.raw_os_error, Some(5));
        assert!(diagnostic.elevation_or_session_rights_likely);
        assert!(!diagnostic.likely_session_conflict);
        assert!(diagnostic.user_message().starts_with("权限不足"));
    }

    #[test]
    fn distinguishes_session_conflict_from_access_denied() {
        let error = TraceError::EtwNativeError(EvntraceNativeError::AlreadyExist);
        let diagnostic = diagnose_etw_start_error(&error);
        assert_eq!(diagnostic.kind, EtwStartFailureKind::SessionNameConflict);
        assert_eq!(diagnostic.raw_os_error, None);
        assert!(!diagnostic.elevation_or_session_rights_likely);
        assert!(diagnostic.likely_session_conflict);
    }

    #[test]
    fn keeps_unknown_errors_conservative() {
        let error = io::Error::other("provider returned an unexpected status");
        let diagnostic = diagnose_etw_start_error(&error);
        assert_eq!(diagnostic.kind, EtwStartFailureKind::Other);
        assert!(!diagnostic.elevation_or_session_rights_likely);
        assert!(!diagnostic.likely_session_conflict);
    }
}
