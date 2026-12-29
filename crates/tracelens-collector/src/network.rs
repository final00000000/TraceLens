//! Bounded ingestion for normalized network ETW observations.

use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TryRecvError};
use std::time::Duration;

use tracelens_etw::{EtwNetworkSession, NetworkEtwSessionError, NetworkEtwSessionStats};
use tracelens_network::NetworkEvent;

/// Collector-facing counters for both network ETW providers and the event queue.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NetworkCollectorStats {
    pub etw_events_lost: u32,
    pub etw_log_buffers_lost: u32,
    pub etw_realtime_buffers_lost: u32,
    pub kernel_network_callbacks_seen: u64,
    pub tcpip_callbacks_seen: u64,
    pub queue_dropped_events: u64,
    pub queue_saturated_events: u64,
    pub consumer_disconnected_drops: u64,
    pub decode_errors: u64,
    pub callback_panics: u64,
    pub last_decode_error: Option<String>,
}

/// Network collector startup and shutdown failures.
#[derive(Debug)]
pub enum NetworkCollectorError {
    ZeroQueueCapacity,
    Etw(NetworkEtwSessionError),
}

impl std::fmt::Display for NetworkCollectorError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ZeroQueueCapacity => {
                formatter.write_str("network collector queue capacity must be greater than zero")
            }
            Self::Etw(error) => write!(formatter, "network collector ETW failure: {error}"),
        }
    }
}

impl std::error::Error for NetworkCollectorError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::ZeroQueueCapacity => None,
            Self::Etw(error) => Some(error),
        }
    }
}

impl From<NetworkEtwSessionError> for NetworkCollectorError {
    fn from(error: NetworkEtwSessionError) -> Self {
        Self::Etw(error)
    }
}

/// Owns a real Kernel-Network/TCPIP session and exposes its events through a bounded queue.
pub struct NetworkCollector {
    receiver: Receiver<NetworkEvent>,
    session: EtwNetworkSession,
}

impl NetworkCollector {
    /// Start a real Windows network ETW session.
    pub fn start(queue_capacity: usize) -> Result<Self, NetworkCollectorError> {
        if queue_capacity == 0 {
            return Err(NetworkCollectorError::ZeroQueueCapacity);
        }
        let (sender, receiver): (SyncSender<NetworkEvent>, Receiver<NetworkEvent>) =
            mpsc::sync_channel(queue_capacity);
        let session = EtwNetworkSession::start(sender)?;
        Ok(Self { receiver, session })
    }

    /// Receive one normalized event without blocking.
    pub fn try_recv(&self) -> Result<NetworkEvent, TryRecvError> {
        self.receiver.try_recv()
    }

    /// Wait for one normalized event for at most `timeout`.
    pub fn recv_timeout(&self, timeout: Duration) -> Result<NetworkEvent, RecvTimeoutError> {
        self.receiver.recv_timeout(timeout)
    }

    /// Return the current native ETW and callback-loss snapshot.
    pub fn stats(&self) -> Result<NetworkCollectorStats, NetworkCollectorError> {
        self.session.stats().map(map_stats).map_err(Into::into)
    }

    /// Stop providers and worker, then return the final counters. Queued observations remain
    /// available through `try_recv` and `recv_timeout` after this method returns.
    pub fn stop(&mut self) -> Result<NetworkCollectorStats, NetworkCollectorError> {
        self.session.stop().map(map_stats).map_err(Into::into)
    }
}

fn map_stats(stats: NetworkEtwSessionStats) -> NetworkCollectorStats {
    NetworkCollectorStats {
        etw_events_lost: stats.events_lost,
        etw_log_buffers_lost: stats.log_buffers_lost,
        etw_realtime_buffers_lost: stats.realtime_buffers_lost,
        kernel_network_callbacks_seen: stats.kernel_network_callbacks_seen,
        tcpip_callbacks_seen: stats.tcpip_callbacks_seen,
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
    use super::{NetworkCollector, NetworkCollectorError};

    #[test]
    fn rejects_zero_capacity_before_starting_a_provider_session() {
        assert!(matches!(
            NetworkCollector::start(0),
            Err(NetworkCollectorError::ZeroQueueCapacity)
        ));
    }
}
