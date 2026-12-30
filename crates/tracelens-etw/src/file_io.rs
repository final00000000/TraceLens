//! Real kernel FileIo ETW capture. The kernel session may require an elevated
//! token and can conflict with another owner of the same kernel logger.

use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use ferrisetw::provider::Provider;
use ferrisetw::provider::kernel_providers::{
    DISK_FILE_IO_PROVIDER, DISK_IO_PROVIDER, FILE_INIT_IO_PROVIDER, FILE_IO_PROVIDER,
    KernelProvider,
};
use ferrisetw::trace::{ClockType, KernelTrace, TraceTrait};
use ferrisetw::{EventRecord, SchemaLocator};
use tracelens_filesystem::FileActivityEvent;
use tracelens_parser::{KERNEL_FILE_IO_PROVIDER, parse_file_activity_event};
use tracelens_platform_windows::query_etw_loss_counters;

use super::{EtwStartDiagnostic, diagnose_etw_start_error};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FileIoSessionStats {
    pub etw_events_lost: u32,
    pub log_buffers_lost: u32,
    pub realtime_buffers_lost: u32,
    pub callbacks_seen: u64,
    pub queue_drops: u64,
    pub decode_errors: u64,
    pub callback_panics: u64,
    pub last_error: Option<String>,
}

#[derive(Debug)]
pub enum FileIoSessionError {
    Start(ferrisetw::trace::TraceError),
    WorkerSpawn {
        source: io::Error,
        cleanup_error: Option<String>,
    },
    Query(io::Error),
    Shutdown(Vec<String>),
}

impl FileIoSessionError {
    pub fn start_diagnostic(&self) -> Option<EtwStartDiagnostic> {
        match self {
            Self::Start(error) => Some(diagnose_etw_start_error(error)),
            _ => None,
        }
    }
}

impl std::fmt::Display for FileIoSessionError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Start(error) => {
                let diagnostic = diagnose_etw_start_error(error);
                write!(
                    formatter,
                    "start kernel FileIo ETW session: {error} ({}) {} {}",
                    diagnostic.summary(),
                    diagnostic.user_message(),
                    diagnostic.recommendation
                )
            }
            Self::WorkerSpawn {
                source,
                cleanup_error,
            } => {
                write!(formatter, "spawn FileIo ETW processing worker: {source}")?;
                if let Some(cleanup_error) = cleanup_error {
                    write!(formatter, "; session cleanup also failed: {cleanup_error}")?;
                }
                Ok(())
            }
            Self::Query(error) => write!(formatter, "query FileIo ETW loss counters: {error}"),
            Self::Shutdown(errors) => {
                write!(
                    formatter,
                    "FileIo ETW shutdown errors: {}",
                    errors.join("; ")
                )
            }
        }
    }
}

impl std::error::Error for FileIoSessionError {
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
struct Counters {
    callbacks_seen: AtomicU64,
    queue_drops: AtomicU64,
    decode_errors: AtomicU64,
    callback_panics: AtomicU64,
    last_error: Mutex<Option<String>>,
}

/// Owns the kernel FileIo trace controller and its consumer thread.
pub struct EtwFileIoSession {
    name: String,
    trace: Option<KernelTrace>,
    worker: Option<JoinHandle<Result<(), String>>>,
    counters: Arc<Counters>,
    stopped: bool,
    final_stats: Option<FileIoSessionStats>,
}

impl EtwFileIoSession {
    pub fn start(
        sender: std::sync::mpsc::SyncSender<FileActivityEvent>,
    ) -> Result<Self, FileIoSessionError> {
        let name = format!(
            "TraceLens-FileIo-{}-{}",
            std::process::id(),
            unique_session_suffix()
        );
        let counters = Arc::new(Counters::default());
        let callback_counters = Arc::clone(&counters);
        let callback_session_id = name.clone();

        let file_provider = KernelProvider::new(
            FILE_IO_PROVIDER.guid,
            FILE_IO_PROVIDER.flags | FILE_INIT_IO_PROVIDER.flags | DISK_FILE_IO_PROVIDER.flags,
        );
        let disk_provider = KernelProvider::new(DISK_IO_PROVIDER.guid, DISK_IO_PROVIDER.flags);
        let file_io = Provider::kernel(&file_provider)
            .add_callback(move |record: &EventRecord, schema: &SchemaLocator| {
                file_io_callback(
                    record,
                    schema,
                    &callback_session_id,
                    &sender,
                    &callback_counters,
                );
            })
            .build();
        let disk_io = Provider::kernel(&disk_provider)
            .add_callback(|_: &EventRecord, _: &SchemaLocator| {})
            .build();
        let (trace, trace_handle) = KernelTrace::new()
            .named(name.clone())
            .set_clock_type(ClockType::SystemTime)
            .enable(file_io)
            .enable(disk_io)
            .stop_if_exist(false)
            .isolate_callback_panics()
            .start()
            .map_err(FileIoSessionError::Start)?;

        let worker = match thread::Builder::new()
            .name("tracelens-etw-file-io".to_owned())
            .spawn(move || {
                KernelTrace::process_from_handle(trace_handle).map_err(|error| {
                    format!("kernel FileIo ProcessTrace returned an error: {error}")
                })
            }) {
            Ok(worker) => worker,
            Err(source) => {
                let cleanup_error = trace.close().err().map(|error| error.to_string());
                return Err(FileIoSessionError::WorkerSpawn {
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
            stopped: false,
            final_stats: None,
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn stats(&self) -> Result<FileIoSessionStats, FileIoSessionError> {
        let native = query_etw_loss_counters(&self.name).map_err(FileIoSessionError::Query)?;
        self.collect_callback_failures();
        Ok(self.combine_stats(
            native.events_lost,
            native.log_buffers_lost,
            native.realtime_buffers_lost,
        ))
    }

    pub fn stop(&mut self) -> Result<FileIoSessionStats, FileIoSessionError> {
        if self.stopped {
            return self.final_stats.clone().ok_or_else(|| {
                FileIoSessionError::Shutdown(vec![
                    "FileIo ETW session was stopped without final statistics".to_owned(),
                ])
            });
        }
        let native = query_etw_loss_counters(&self.name);
        let mut errors = Vec::new();
        let mut native_stats = None;
        match native {
            Ok(value) => native_stats = Some(value),
            Err(error) => errors.push(format!("query native losses before stop: {error}")),
        }
        self.collect_callback_failures();
        if let Some(trace) = self.trace.take()
            && let Err(error) = trace.close()
        {
            errors.push(format!("stop kernel FileIo ETW session: {error}"));
        }
        if let Some(worker) = self.worker.take() {
            match worker.join() {
                Ok(Ok(())) => {}
                Ok(Err(error)) => errors.push(error),
                Err(payload) => errors.push(format!(
                    "FileIo ETW processing worker panicked: {}",
                    panic_message(payload)
                )),
            }
        }
        self.stopped = true;
        if !errors.is_empty() {
            return Err(FileIoSessionError::Shutdown(errors));
        }
        let native = native_stats.ok_or_else(|| {
            FileIoSessionError::Shutdown(vec!["native FileIo loss counters unavailable".to_owned()])
        })?;
        let stats = self.combine_stats(
            native.events_lost,
            native.log_buffers_lost,
            native.realtime_buffers_lost,
        );
        self.final_stats = Some(stats.clone());
        Ok(stats)
    }

    fn collect_callback_failures(&self) {
        if let Some(trace) = &self.trace {
            self.counters.callback_panics.fetch_add(
                trace.take_callback_failures().len() as u64,
                Ordering::Relaxed,
            );
        }
    }

    fn combine_stats(
        &self,
        events_lost: u32,
        log_buffers_lost: u32,
        realtime_buffers_lost: u32,
    ) -> FileIoSessionStats {
        FileIoSessionStats {
            etw_events_lost: events_lost,
            log_buffers_lost,
            realtime_buffers_lost,
            callbacks_seen: self.counters.callbacks_seen.load(Ordering::Relaxed),
            queue_drops: self.counters.queue_drops.load(Ordering::Relaxed),
            decode_errors: self.counters.decode_errors.load(Ordering::Relaxed),
            callback_panics: self.counters.callback_panics.load(Ordering::Relaxed),
            last_error: self
                .counters
                .last_error
                .lock()
                .ok()
                .and_then(|value| value.clone()),
        }
    }
}

impl Drop for EtwFileIoSession {
    fn drop(&mut self) {
        if !self.stopped
            && let Err(error) = self.stop()
        {
            eprintln!("TraceLens FileIo ETW cleanup failed: {error}");
        }
    }
}

fn file_io_callback(
    record: &EventRecord,
    schema: &SchemaLocator,
    session_id: &str,
    sender: &std::sync::mpsc::SyncSender<FileActivityEvent>,
    counters: &Counters,
) {
    if record.provider_id().to_u128() != KERNEL_FILE_IO_PROVIDER {
        return;
    }
    match parse_file_activity_event(record, schema, session_id) {
        Ok(Some(event)) => {
            counters.callbacks_seen.fetch_add(1, Ordering::Relaxed);
            if sender.try_send(event).is_err() {
                counters.queue_drops.fetch_add(1, Ordering::Relaxed);
            }
        }
        Ok(None) => {}
        Err(error) => {
            counters.decode_errors.fetch_add(1, Ordering::Relaxed);
            if let Ok(mut last_error) = counters.last_error.lock() {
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

fn panic_message(payload: Box<dyn std::any::Any + Send>) -> String {
    if let Some(message) = payload.downcast_ref::<&str>() {
        (*message).to_owned()
    } else if let Some(message) = payload.downcast_ref::<String>() {
        message.clone()
    } else {
        "non-string panic payload".to_owned()
    }
}
