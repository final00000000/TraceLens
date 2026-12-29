//! Bounded event ingestion and orchestration above the Windows ETW session.

mod file_activity;
pub use file_activity::{FileActivityCollector, FileActivityCollectorError};
mod management;
pub use management::{
    BoundedRateWindow, CapabilityState, CollectionPreset, CollectorCapability, CollectorConfig,
    CollectorDescriptor, CollectorHealth, CollectorId, CollectorManager, CollectorMetrics,
    CollectorStatus, ConflictDomain, ManagementError, RecoveryStatus, source_catalog,
};
mod network;
pub use network::{NetworkCollector, NetworkCollectorError, NetworkCollectorStats};

use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TryRecvError};
use std::time::Duration;

use tracelens_etw::{EtwProcessSession, EtwSessionError, EtwSessionStats};
use tracelens_model::TraceEvent;

/// Collector-facing counters from ETW and the bounded callback queue.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CollectorStats {
    pub etw_events_lost: u32,
    pub etw_log_buffers_lost: u32,
    pub etw_realtime_buffers_lost: u32,
    pub process_callbacks_seen: u64,
    pub queue_dropped_events: u64,
    pub queue_saturated_events: u64,
    pub consumer_disconnected_drops: u64,
    pub decode_errors: u64,
    pub callback_panics: u64,
    pub last_decode_error: Option<String>,
}

/// Collector startup and shutdown failures.
#[derive(Debug)]
pub enum CollectorError {
    ZeroQueueCapacity,
    Etw(EtwSessionError),
}

impl std::fmt::Display for CollectorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ZeroQueueCapacity => {
                f.write_str("collector queue capacity must be greater than zero")
            }
            Self::Etw(error) => write!(f, "process collector ETW failure: {error}"),
        }
    }
}

impl std::error::Error for CollectorError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::ZeroQueueCapacity => None,
            Self::Etw(error) => Some(error),
        }
    }
}

impl From<EtwSessionError> for CollectorError {
    fn from(error: EtwSessionError) -> Self {
        Self::Etw(error)
    }
}

/// Owns an ETW process session and exposes normalized events through a bounded queue.
pub struct ProcessCollector {
    receiver: Receiver<TraceEvent>,
    session: EtwProcessSession,
}

impl ProcessCollector {
    /// Start real Windows ETW process lifecycle collection.
    pub fn start(queue_capacity: usize) -> Result<Self, CollectorError> {
        Self::start_with_etl(queue_capacity, None)
    }

    /// Start collection with an optional native ETL capture file.
    pub fn start_with_etl(
        queue_capacity: usize,
        etl_path: Option<std::path::PathBuf>,
    ) -> Result<Self, CollectorError> {
        if queue_capacity == 0 {
            return Err(CollectorError::ZeroQueueCapacity);
        }
        let (sender, receiver): (SyncSender<TraceEvent>, Receiver<TraceEvent>) =
            mpsc::sync_channel(queue_capacity);
        let session = EtwProcessSession::start_with_etl(sender, etl_path)?;
        Ok(Self { receiver, session })
    }

    /// Receive the next available event without blocking.
    pub fn try_recv(&self) -> Result<TraceEvent, TryRecvError> {
        self.receiver.try_recv()
    }

    /// Wait for the next event for at most `timeout`.
    pub fn recv_timeout(&self, timeout: Duration) -> Result<TraceEvent, RecvTimeoutError> {
        self.receiver.recv_timeout(timeout)
    }

    /// Return a live point-in-time loss snapshot.
    pub fn stats(&self) -> Result<CollectorStats, CollectorError> {
        self.session.stats().map(map_stats).map_err(Into::into)
    }

    /// Stop ETW and its worker while retaining the queue for draining already-delivered events.
    pub fn stop(&mut self) -> Result<CollectorStats, CollectorError> {
        self.session.stop().map(map_stats).map_err(Into::into)
    }
}

fn map_stats(stats: EtwSessionStats) -> CollectorStats {
    CollectorStats {
        etw_events_lost: stats.events_lost,
        etw_log_buffers_lost: stats.log_buffers_lost,
        etw_realtime_buffers_lost: stats.realtime_buffers_lost,
        process_callbacks_seen: stats.lifecycle_callbacks_seen,
        queue_dropped_events: stats.queue_dropped_events,
        queue_saturated_events: stats.queue_saturated_events,
        consumer_disconnected_drops: stats.consumer_disconnected_drops,
        decode_errors: stats.decode_errors,
        callback_panics: stats.callback_panics,
        last_decode_error: stats.last_decode_error,
    }
}

#[cfg(test)]
mod tests {
    use super::{CollectorError, ProcessCollector};

    #[test]
    fn rejects_unusable_zero_capacity_before_starting_etw() {
        assert!(matches!(
            ProcessCollector::start(0),
            Err(CollectorError::ZeroQueueCapacity)
        ));
    }
}
