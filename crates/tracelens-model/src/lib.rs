//! Typed domain events shared by ETW collection and downstream consumers.

use std::time::SystemTime;

/// A normalized event produced by a live TraceLens collector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceEvent {
    /// Wall-clock timestamp captured by the ETW session.
    pub timestamp: SystemTime,
    /// Event-specific process information.
    pub kind: TraceEventKind,
}

/// Supported event families.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TraceEventKind {
    Process(ProcessEvent),
}

/// A process creation or termination observed through ETW.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessEvent {
    pub action: ProcessAction,
    /// The process described by the provider payload.
    pub process_id: u32,
    /// Parent process ID, present on start events when supplied by the provider.
    pub parent_process_id: Option<u32>,
    /// Provider-supplied executable image name.
    pub image_name: Option<String>,
    /// Provider-supplied command line. Windows may omit it for privacy or schema reasons.
    pub command_line: Option<String>,
}

/// Process lifecycle transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProcessAction {
    Started,
    Exited,
}
