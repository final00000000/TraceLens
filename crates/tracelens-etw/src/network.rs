//! Real-time Kernel-Network and TCPIP ETW provider sessions.

use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use ferrisetw::provider::{EventFilter, Provider};
use ferrisetw::trace::{ClockType, TraceTrait, UserTrace};
use ferrisetw::{EventRecord, GUID, SchemaLocator};
use tracelens_network::NetworkEvent;
use tracelens_parser::{KERNEL_NETWORK_PROVIDER, TCPIP_PROVIDER, parse_network_event};
use tracelens_platform_windows::query_etw_loss_counters;

use super::{EtwStartDiagnostic, diagnose_etw_start_error};

const KERNEL_NETWORK_EVENT_IDS: &[u16] = &[
    10, 11, 12, 13, 14, 15, 16, 17, 18, 26, 27, 28, 29, 30, 31, 32, 34, 42, 43, 49, 58, 59,
];
const TCPIP_EVENT_IDS: &[u16] = &[
    1033, 1034, 1043, 1045, 1046, 1047, 1048, 1183, 1184, 1186, 1187,
];

/// A point-in-time view of network ETW and bounded-queue processing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NetworkEtwSessionStats {
    pub events_lost: u32,
    pub log_buffers_lost: u32,
    pub realtime_buffers_lost: u32,
    pub kernel_network_callbacks_seen: u64,
    pub tcpip_callbacks_seen: u64,
    pub queue_dropped_events: u64,
    pub queue_saturated_events: u64,
    pub consumer_disconnected_drops: u64,
    pub decode_errors: u64,
    pub callback_panics: u64,
    pub last_decode_error: Option<String>,
}

/// Failures while starting, querying, stopping, or joining the network ETW session.
#[derive(Debug)]
pub enum NetworkEtwSessionError {
    Start(ferrisetw::trace::TraceError),
    WorkerSpawn {
        source: io::Error,
        cleanup_error: Option<String>,
    },
    Query(io::Error),
    Shutdown(Vec<String>),
}

impl NetworkEtwSessionError {
    pub fn start_diagnostic(&self) -> Option<EtwStartDiagnostic> {
        match self {
            Self::Start(error) => Some(diagnose_etw_start_error(error)),
            _ => None,
        }
    }
}

impl std::fmt::Display for NetworkEtwSessionError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Start(error) => {
                let diagnostic = diagnose_etw_start_error(error);
                write!(
                    formatter,
                    "start network ETW provider session: {error} ({}) {} {}",
                    diagnostic.summary(),
                    diagnostic.user_message(),
                    diagnostic.recommendation
                )
            }
            Self::WorkerSpawn {
                source,
                cleanup_error,
            } => {
                write!(formatter, "start network ETW processing worker: {source}")?;
                if let Some(cleanup_error) = cleanup_error {
                    write!(formatter, "; session cleanup also failed: {cleanup_error}")?;
                }
                Ok(())
            }
            Self::Query(error) => write!(formatter, "query network ETW loss counters: {error}"),
            Self::Shutdown(errors) => write!(
                formatter,
                "network ETW session shutdown errors: {}",
                errors.join("; ")
            ),
        }
    }
}

impl std::error::Error for NetworkEtwSessionError {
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
    kernel_network_callbacks_seen: AtomicU64,
    tcpip_callbacks_seen: AtomicU64,
    queue_dropped_events: AtomicU64,
    queue_saturated_events: AtomicU64,
    consumer_disconnected_drops: AtomicU64,
    decode_errors: AtomicU64,
    last_decode_error: Mutex<Option<String>>,
}

/// Owns both network providers, the ETW controller handle, and the ProcessTrace worker.
pub struct EtwNetworkSession {
    name: String,
    trace: Option<UserTrace>,
    worker: Option<JoinHandle<Result<(), String>>>,
    counters: Arc<CallbackCounters>,
    callback_panics: AtomicU64,
    stopped: bool,
    final_stats: Option<NetworkEtwSessionStats>,
}

impl EtwNetworkSession {
    /// Start one real-time user trace with both supported Microsoft network providers.
    pub fn start(
        event_sender: std::sync::mpsc::SyncSender<NetworkEvent>,
    ) -> Result<Self, NetworkEtwSessionError> {
        let name = format!(
            "TraceLens-Network-{}-{}",
            std::process::id(),
            unique_session_suffix()
        );
        let counters = Arc::new(CallbackCounters::default());

        let kernel_sender = event_sender.clone();
        let kernel_counters = Arc::clone(&counters);
        let kernel_network_provider = Provider::by_guid(GUID::from_u128(KERNEL_NETWORK_PROVIDER))
            .add_filter(EventFilter::ByEventIds(KERNEL_NETWORK_EVENT_IDS.to_vec()))
            .add_callback(
                move |record: &EventRecord, schema_locator: &SchemaLocator| {
                    network_callback(
                        record,
                        schema_locator,
                        &kernel_sender,
                        &kernel_counters,
                        KERNEL_NETWORK_PROVIDER,
                    );
                },
            )
            .build();

        let tcpip_counters = Arc::clone(&counters);
        let tcpip_provider = Provider::by_guid(GUID::from_u128(TCPIP_PROVIDER))
            .add_filter(EventFilter::ByEventIds(TCPIP_EVENT_IDS.to_vec()))
            .add_callback(
                move |record: &EventRecord, schema_locator: &SchemaLocator| {
                    network_callback(
                        record,
                        schema_locator,
                        &event_sender,
                        &tcpip_counters,
                        TCPIP_PROVIDER,
                    );
                },
            )
            .build();

        let (trace, trace_handle) = UserTrace::new()
            .named(name.clone())
            .set_clock_type(ClockType::SystemTime)
            .enable(kernel_network_provider)
            .enable(tcpip_provider)
            .isolate_callback_panics()
            .start()
            .map_err(NetworkEtwSessionError::Start)?;

        let worker = match thread::Builder::new()
            .name("tracelens-etw-network".to_owned())
            .spawn(move || {
                UserTrace::process_from_handle(trace_handle)
                    .map_err(|error| format!("network ETW ProcessTrace returned an error: {error}"))
            }) {
            Ok(worker) => worker,
            Err(source) => {
                let cleanup_error = trace.close().err().map(|error| error.to_string());
                return Err(NetworkEtwSessionError::WorkerSpawn {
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

    pub fn name(&self) -> &str {
        &self.name
    }

    /// Query native ETW loss and callback counters while the session is active.
    pub fn stats(&self) -> Result<NetworkEtwSessionStats, NetworkEtwSessionError> {
        let native = query_etw_loss_counters(&self.name).map_err(NetworkEtwSessionError::Query)?;
        self.collect_callback_failures();
        Ok(self.combine_stats(
            native.events_lost,
            native.log_buffers_lost,
            native.realtime_buffers_lost,
        ))
    }

    /// Stop both providers, close the trace, and join ProcessTrace before returning.
    pub fn stop(&mut self) -> Result<NetworkEtwSessionStats, NetworkEtwSessionError> {
        if self.stopped {
            return self.final_stats.clone().ok_or_else(|| {
                NetworkEtwSessionError::Shutdown(vec![
                    "network ETW session was stopped without final statistics".to_owned(),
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
        if let Some(trace) = self.trace.take()
            && let Err(error) = trace.close()
        {
            errors.push(format!("close and stop network ETW trace: {error}"));
        }
        if let Some(worker) = self.worker.take() {
            match worker.join() {
                Ok(Ok(())) => {}
                Ok(Err(error)) => errors.push(error),
                Err(payload) => errors.push(format!(
                    "network ETW processing worker panicked: {}",
                    panic_payload(payload)
                )),
            }
        }
        self.stopped = true;

        if !errors.is_empty() {
            return Err(NetworkEtwSessionError::Shutdown(errors));
        }
        let native = native_counters.ok_or_else(|| {
            NetworkEtwSessionError::Shutdown(vec![
                "native network ETW loss counters unavailable after shutdown".to_owned(),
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

    fn collect_callback_failures(&self) {
        if let Some(trace) = self.trace.as_ref() {
            self.callback_panics.fetch_add(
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
    ) -> NetworkEtwSessionStats {
        NetworkEtwSessionStats {
            events_lost,
            log_buffers_lost,
            realtime_buffers_lost,
            kernel_network_callbacks_seen: self
                .counters
                .kernel_network_callbacks_seen
                .load(Ordering::Relaxed),
            tcpip_callbacks_seen: self.counters.tcpip_callbacks_seen.load(Ordering::Relaxed),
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
}

impl Drop for EtwNetworkSession {
    fn drop(&mut self) {
        if !self.stopped
            && let Err(error) = self.stop()
        {
            eprintln!("TraceLens network ETW cleanup failed during drop: {error}");
        }
    }
}

fn network_callback(
    record: &EventRecord,
    schema_locator: &SchemaLocator,
    event_sender: &std::sync::mpsc::SyncSender<NetworkEvent>,
    counters: &CallbackCounters,
    provider_id: u128,
) {
    match parse_network_event(record, schema_locator) {
        Ok(Some(event)) => {
            if provider_id == KERNEL_NETWORK_PROVIDER {
                counters
                    .kernel_network_callbacks_seen
                    .fetch_add(1, Ordering::Relaxed);
            } else {
                counters
                    .tcpip_callbacks_seen
                    .fetch_add(1, Ordering::Relaxed);
            }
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
