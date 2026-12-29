//! Encapsulated Windows APIs used by the ETW engine.

#[cfg(windows)]
mod credentials;
#[cfg(windows)]
mod metrics;
#[cfg(windows)]
mod provider_probe;
#[cfg(windows)]
mod symbols;
#[cfg(windows)]
mod system_info;
#[cfg(windows)]
mod usn;

#[cfg(windows)]
pub use credentials::{delete_ai_api_key, load_ai_api_key, store_ai_api_key};
#[cfg(windows)]
pub use metrics::WindowsMetricSource;
#[cfg(windows)]
pub use provider_probe::etw_provider_registered;
pub use symbols::{ResolvedAddress, SymbolModule, SymbolResolutionStatus, SymbolResolver};
#[cfg(windows)]
pub use system_info::{WindowsEnvironmentInfo, windows_environment_info};
#[cfg(windows)]
pub use usn::{
    UsnJournalBatch, UsnJournalError, UsnJournalErrorKind, UsnJournalInfo, UsnVolumeInfo,
    list_usn_volumes, query_usn_journal, read_usn_journal,
};

#[cfg(not(windows))]
mod symbols_unsupported;
#[cfg(not(windows))]
pub use symbols_unsupported::{
    ResolvedAddress, SymbolModule, SymbolResolutionStatus, SymbolResolver,
};

/// Returns whether the current process token is elevated. This is an advisory
/// preflight only. Individual ETW providers may still reject collection.
#[cfg(windows)]
pub fn current_process_token_is_elevated() -> io::Result<bool> {
    use std::mem::size_of;

    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Security::{
        GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut token = HANDLE::default();
    // SAFETY: `token` is a valid output location and the pseudo process handle
    // is valid for the duration of this call.
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }
        .map_err(|error| io::Error::from_raw_os_error(error.code().0))?;

    let mut elevation = TOKEN_ELEVATION::default();
    let mut returned = 0u32;
    // SAFETY: `elevation` is writable and the supplied byte length matches its
    // initialized structure. The token remains open through the query.
    let query_result = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            Some((&mut elevation as *mut TOKEN_ELEVATION).cast()),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned,
        )
    };
    // SAFETY: this function owns the token returned by OpenProcessToken.
    let close_result = unsafe { CloseHandle(token) };
    query_result.map_err(|error| io::Error::from_raw_os_error(error.code().0))?;
    close_result.map_err(|error| io::Error::from_raw_os_error(error.code().0))?;
    if returned < size_of::<TOKEN_ELEVATION>() as u32 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Windows returned a truncated token elevation record",
        ));
    }
    Ok(elevation.TokenIsElevated != 0)
}

/// Store an AI provider credential in the current user's Windows Credential Manager.
/// The provider key is never written to TraceLens configuration or SQLite.
#[cfg(not(windows))]
pub fn store_ai_api_key(_provider_id: &str, _api_key: &str) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "AI API key storage requires Windows Credential Manager",
    ))
}

/// Read an AI provider credential from the current user's Windows Credential Manager.
#[cfg(not(windows))]
pub fn load_ai_api_key(_provider_id: &str) -> io::Result<Option<String>> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "AI API key storage requires Windows Credential Manager",
    ))
}

/// Remove an AI provider credential from the current user's Windows Credential Manager.
#[cfg(not(windows))]
pub fn delete_ai_api_key(_provider_id: &str) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "AI API key storage requires Windows Credential Manager",
    ))
}

use std::io;

/// ETW loss counters reported by the session controller.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EtwLossCounters {
    /// Events lost by ETW before the consumer callback.
    pub events_lost: u32,
    /// ETL/logging buffers lost. Zero for a real-time-only session in normal operation.
    pub log_buffers_lost: u32,
    /// Real-time delivery buffers lost before the consumer.
    pub realtime_buffers_lost: u32,
}

/// Query a named ETW session using `ControlTraceW(EVENT_TRACE_CONTROL_QUERY)`.
#[cfg(windows)]
pub fn query_etw_loss_counters(session_name: &str) -> io::Result<EtwLossCounters> {
    use std::mem::size_of;
    use std::ptr;

    use windows::Win32::System::Diagnostics::Etw::{
        CONTROLTRACE_HANDLE, ControlTraceW, EVENT_TRACE_CONTROL_QUERY, EVENT_TRACE_PROPERTIES,
    };
    use windows::core::PCWSTR;

    if session_name.is_empty() || session_name.contains('\0') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ETW session name must be non-empty and contain no NUL",
        ));
    }
    let name_units = session_name.encode_utf16().count();
    if name_units >= 1024 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ETW session name exceeds the 1024-unit Windows limit",
        ));
    }
    let wide_name = session_name
        .encode_utf16()
        .chain(Some(0))
        .collect::<Vec<_>>();
    let header_bytes = size_of::<EVENT_TRACE_PROPERTIES>();
    let name_bytes = wide_name.len() * size_of::<u16>();
    let log_file_offset = header_bytes + name_bytes;
    let allocation_bytes = log_file_offset + size_of::<u16>();
    let word_count = allocation_bytes.div_ceil(size_of::<u64>());
    let mut storage = vec![0u64; word_count];

    // Safety: storage is u64-aligned and sized for EVENT_TRACE_PROPERTIES plus the UTF-16 name.
    let properties = storage.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>();
    // Safety: properties points at initialized, suitably aligned storage for the full structure.
    unsafe {
        ptr::write(properties, EVENT_TRACE_PROPERTIES::default());
        (*properties).Wnode.BufferSize = (storage.len() * size_of::<u64>()) as u32;
        (*properties).LoggerNameOffset = header_bytes as u32;
        (*properties).LogFileNameOffset = log_file_offset as u32;
        ptr::copy_nonoverlapping(
            wide_name.as_ptr(),
            storage
                .as_mut_ptr()
                .cast::<u8>()
                .add(header_bytes)
                .cast::<u16>(),
            wide_name.len(),
        );
        storage
            .as_mut_ptr()
            .cast::<u8>()
            .add(log_file_offset)
            .cast::<u16>()
            .write(0);
    }

    // Safety: `properties` and the name buffer remain alive and writable for this synchronous call.
    let status = unsafe {
        ControlTraceW(
            CONTROLTRACE_HANDLE { Value: 0 },
            PCWSTR(wide_name.as_ptr()),
            properties,
            EVENT_TRACE_CONTROL_QUERY,
        )
    };
    if status.0 != 0 {
        return Err(io::Error::from_raw_os_error(status.0 as i32));
    }

    // Safety: ControlTraceW filled the initialized EVENT_TRACE_PROPERTIES in this allocation.
    let header = unsafe { &*properties };
    Ok(EtwLossCounters {
        events_lost: header.EventsLost,
        log_buffers_lost: header.LogBuffersLost,
        realtime_buffers_lost: header.RealTimeBuffersLost,
    })
}

/// Non-Windows builds can compile the workspace, but cannot query ETW session counters.
#[cfg(not(windows))]
pub fn query_etw_loss_counters(_session_name: &str) -> io::Result<EtwLossCounters> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "ETW is available only on Windows",
    ))
}
