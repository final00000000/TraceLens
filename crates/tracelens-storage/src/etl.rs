use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::Duration;

use ferrisetw::trace::{FileTrace, TraceTrait};
use tracelens_model::TraceEvent;
use tracelens_parser::parse_process_event;

use crate::{EventStore, StorageError};

/// Results and backpressure counters from reading a native ETL file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EtlReplayStats {
    pub process_events_read: u64,
    pub ignored_events: u64,
    pub decode_errors: u64,
    pub queue_backpressure_waits: u64,
    pub batches_committed: u64,
    pub last_decode_error: Option<String>,
}

#[derive(Default)]
struct CallbackStats {
    process_events: AtomicU64,
    ignored_events: AtomicU64,
    decode_errors: AtomicU64,
    backpressure_waits: AtomicU64,
    last_decode_error: Mutex<Option<String>>,
}

/// Reload process events from a native ETL file into an existing recording session.
///
/// ETL decoding occurs on a dedicated worker. Decoded events pass through a
/// bounded channel and are committed in batches by the calling storage thread.
pub fn import_etl_file(
    store: &mut EventStore,
    session_id: i64,
    path: impl AsRef<Path>,
    queue_capacity: usize,
    batch_size: usize,
) -> Result<EtlReplayStats, StorageError> {
    if queue_capacity == 0 || batch_size == 0 {
        return Err(StorageError::InvalidInput(
            "ETL replay queue capacity and batch size must be greater than zero".to_owned(),
        ));
    }
    let path = path.as_ref().to_path_buf();
    if !path.is_file() {
        return Err(StorageError::Io(format!(
            "ETL file does not exist: {}",
            path.display()
        )));
    }

    let (sender, receiver) = mpsc::sync_channel::<TraceEvent>(queue_capacity);
    let display_path = path.clone();
    let callback_stats = Arc::new(CallbackStats::default());
    let worker_stats = Arc::clone(&callback_stats);
    let cancelled = Arc::new(AtomicBool::new(false));
    let worker_cancelled = Arc::clone(&cancelled);
    let worker = thread::Builder::new()
        .name("tracelens-etl-replay".to_owned())
        .spawn(move || {
            let (trace, trace_handle) = FileTrace::new(path, move |record, locator| {
                if worker_cancelled.load(Ordering::Relaxed) {
                    return;
                }
                match parse_process_event(record, locator) {
                    Ok(Some(event)) => {
                        worker_stats.process_events.fetch_add(1, Ordering::Relaxed);
                        match sender.try_send(event) {
                            Ok(()) => {}
                            Err(mpsc::TrySendError::Full(event)) => {
                                worker_stats
                                    .backpressure_waits
                                    .fetch_add(1, Ordering::Relaxed);
                                if sender.send(event).is_err() {
                                    worker_cancelled.store(true, Ordering::Relaxed);
                                }
                            }
                            Err(mpsc::TrySendError::Disconnected(_)) => {
                                worker_cancelled.store(true, Ordering::Relaxed);
                            }
                        }
                    }
                    Ok(None) => {
                        worker_stats.ignored_events.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(error) => {
                        worker_stats.decode_errors.fetch_add(1, Ordering::Relaxed);
                        if let Ok(mut last_error) = worker_stats.last_decode_error.lock() {
                            *last_error = Some(error.to_string());
                        }
                    }
                }
            })
            .isolate_callback_panics()
            .start()
            .map_err(|error| format!("open ETL file {}: {error}", display_path.display()))?;
            let result = FileTrace::process_from_handle(trace_handle)
                .map_err(|error| format!("read ETL file {}: {error}", display_path.display()));
            let close_result = trace
                .close()
                .map_err(|error| format!("close ETL file {}: {error}", display_path.display()));
            result.and(close_result)
        })
        .map_err(|error| StorageError::Io(format!("start ETL replay worker: {error}")))?;

    let mut events = Vec::with_capacity(batch_size);
    let mut batches_committed = 0_u64;
    let mut store_error = None;
    loop {
        match receiver.recv_timeout(Duration::from_millis(20)) {
            Ok(event) => {
                if store_error.is_none() {
                    events.push(event);
                    if events.len() >= batch_size {
                        match store.insert_events(session_id, &events) {
                            Ok(_) => {
                                batches_committed += 1;
                                events.clear();
                            }
                            Err(error) => {
                                store_error = Some(error);
                                cancelled.store(true, Ordering::Relaxed);
                                events.clear();
                            }
                        }
                    }
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                break;
            }
        }
    }

    let worker_result = worker
        .join()
        .map_err(|payload| StorageError::Etl(format!("ETL replay worker panicked: {payload:?}")))?;
    if let Some(error) = store_error {
        return Err(error);
    }
    worker_result.map_err(StorageError::Etl)?;

    if !events.is_empty() {
        store.insert_events(session_id, &events)?;
        batches_committed += 1;
    }
    Ok(EtlReplayStats {
        process_events_read: callback_stats.process_events.load(Ordering::Relaxed),
        ignored_events: callback_stats.ignored_events.load(Ordering::Relaxed),
        decode_errors: callback_stats.decode_errors.load(Ordering::Relaxed),
        queue_backpressure_waits: callback_stats.backpressure_waits.load(Ordering::Relaxed),
        batches_committed,
        last_decode_error: callback_stats
            .last_decode_error
            .lock()
            .ok()
            .and_then(|error| error.clone()),
    })
}
