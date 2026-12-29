//! Bounded queue and lifecycle wrapper for real kernel FileIo events.

use std::sync::mpsc::{self, Receiver, SyncSender, TryRecvError};

use tracelens_etw::{EtwFileIoSession, FileIoSessionError, FileIoSessionStats};
use tracelens_filesystem::FileActivityEvent;

#[derive(Debug)]
pub enum FileActivityCollectorError {
    ZeroQueueCapacity,
    Etw(FileIoSessionError),
}

impl std::fmt::Display for FileActivityCollectorError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ZeroQueueCapacity => {
                formatter.write_str("FileIo queue capacity must be positive")
            }
            Self::Etw(error) => write!(formatter, "kernel FileIo collector error: {error}"),
        }
    }
}

impl std::error::Error for FileActivityCollectorError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Etw(error) => Some(error),
            Self::ZeroQueueCapacity => None,
        }
    }
}

impl From<FileIoSessionError> for FileActivityCollectorError {
    fn from(error: FileIoSessionError) -> Self {
        Self::Etw(error)
    }
}

pub struct FileActivityCollector {
    receiver: Receiver<FileActivityEvent>,
    session: EtwFileIoSession,
}

impl FileActivityCollector {
    pub fn start(queue_capacity: usize) -> Result<Self, FileActivityCollectorError> {
        if queue_capacity == 0 {
            return Err(FileActivityCollectorError::ZeroQueueCapacity);
        }
        let (sender, receiver): (SyncSender<FileActivityEvent>, Receiver<FileActivityEvent>) =
            mpsc::sync_channel(queue_capacity);
        let session = EtwFileIoSession::start(sender)?;
        Ok(Self { receiver, session })
    }

    pub fn try_recv(&self) -> Result<FileActivityEvent, TryRecvError> {
        self.receiver.try_recv()
    }

    pub fn stats(&self) -> Result<FileIoSessionStats, FileActivityCollectorError> {
        self.session.stats().map_err(Into::into)
    }

    pub fn stop(&mut self) -> Result<FileIoSessionStats, FileActivityCollectorError> {
        self.session.stop().map_err(Into::into)
    }
}

#[cfg(test)]
mod tests {
    use super::{FileActivityCollector, FileActivityCollectorError};

    #[test]
    fn rejects_zero_capacity_before_starting_kernel_etw() {
        assert!(matches!(
            FileActivityCollector::start(0),
            Err(FileActivityCollectorError::ZeroQueueCapacity)
        ));
    }
}
