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
    pub persisted_events: u64,
    pub ignored_events: u64,
    pub decode_errors: u64,
    pub callback_panics: u64,
    pub write_failed_events: u64,
    pub discarded_queued_events: u64,
    pub queue_backpressure_waits: u64,
    pub batches_committed: u64,
    pub last_decode_error: Option<String>,
}

#[derive(Default)]
struct CallbackStats {
    process_events: AtomicU64,
    ignored_events: AtomicU64,
    decode_errors: AtomicU64,
    callback_panics: AtomicU64,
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
    let (stats, result) =
        import_etl_file_recording_stats(store, session_id, path, queue_capacity, batch_size)?;
    result.map_err(|error| {
        StorageError::Etl(format!(
            "{error}; ETL replay read {} event(s), persisted {}, write-failed {}, discarded {} queued event(s)",
            stats.process_events_read,
            stats.persisted_events,
            stats.write_failed_events,
            stats.discarded_queued_events,
        ))
    })?;
    Ok(stats)
}

/// Internal replay entry point that returns replay statistics even when a
/// database write fails so callers can persist an explicit loss breakdown.
pub(crate) fn import_etl_file_recording_stats(
    store: &mut EventStore,
    session_id: i64,
    path: impl AsRef<Path>,
    queue_capacity: usize,
    batch_size: usize,
) -> Result<(EtlReplayStats, Result<(), StorageError>), StorageError> {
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
            let panic_stats = Arc::clone(&worker_stats);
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
            panic_stats.callback_panics.store(
                trace.take_callback_failures().len() as u64,
                Ordering::Relaxed,
            );
            let close_result = trace
                .close()
                .map_err(|error| format!("close ETL file {}: {error}", display_path.display()));
            result.and(close_result)
        })
        .map_err(|error| StorageError::Io(format!("start ETL replay worker: {error}")))?;

    let mut events = Vec::with_capacity(batch_size);
    let mut batches_committed = 0_u64;
    let mut persisted_events = 0_u64;
    let mut write_failed_events = 0_u64;
    let mut discarded_queued_events = 0_u64;
    let mut store_error = None;
    loop {
        match receiver.recv_timeout(Duration::from_millis(20)) {
            Ok(event) => {
                if store_error.is_none() {
                    events.push(event);
                    if events.len() >= batch_size {
                        let batch_len = events.len() as u64;
                        match store.insert_events(session_id, &events) {
                            Ok(inserted) => {
                                persisted_events = persisted_events.saturating_add(inserted);
                                batches_committed += 1;
                                events.clear();
                            }
                            Err(error) => {
                                write_failed_events = write_failed_events.saturating_add(batch_len);
                                events.clear();
                                store_error = Some(error);
                                cancelled.store(true, Ordering::Relaxed);
                            }
                        }
                    }
                } else {
                    discarded_queued_events = discarded_queued_events.saturating_add(1);
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                break;
            }
        }
    }

    let join_error = match worker.join() {
        Ok(Ok(_)) => None,
        Ok(Err(error)) => Some(StorageError::Etl(error)),
        Err(payload) => Some(StorageError::Etl(format!(
            "ETL replay worker panicked: {payload:?}"
        ))),
    };
    if join_error.is_none() && store_error.is_none() && !events.is_empty() {
        let count = events.len() as u64;
        match store.insert_events(session_id, &events) {
            Ok(inserted) => {
                persisted_events = persisted_events.saturating_add(inserted);
                batches_committed += 1;
            }
            Err(error) => {
                write_failed_events = write_failed_events.saturating_add(count);
                store_error = Some(error);
            }
        }
    } else if join_error.is_some() && store_error.is_none() && !events.is_empty() {
        // Decoded events buffered for the final batch were never persisted
        // because the decoder worker failed before shutdown completed.
        discarded_queued_events = discarded_queued_events.saturating_add(events.len() as u64);
        events.clear();
    }
    let result = match (join_error, store_error) {
        (Some(error), _) => Err(error),
        (None, Some(error)) => Err(error),
        (None, None) => Ok(()),
    };
    let stats = EtlReplayStats {
        process_events_read: callback_stats.process_events.load(Ordering::Relaxed),
        persisted_events,
        ignored_events: callback_stats.ignored_events.load(Ordering::Relaxed),
        decode_errors: callback_stats.decode_errors.load(Ordering::Relaxed),
        callback_panics: callback_stats.callback_panics.load(Ordering::Relaxed),
        write_failed_events,
        discarded_queued_events,
        queue_backpressure_waits: callback_stats.backpressure_waits.load(Ordering::Relaxed),
        batches_committed,
        last_decode_error: callback_stats
            .last_decode_error
            .lock()
            .ok()
            .and_then(|error| error.clone()),
    };
    Ok((stats, result))
}
