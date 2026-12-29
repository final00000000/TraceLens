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
#[cfg(windows)]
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
        .map_err(|error| io::Error::from_raw_os_error(win32_error_code(&error)))?;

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
    query_result.map_err(|error| io::Error::from_raw_os_error(win32_error_code(&error)))?;
    close_result.map_err(|error| io::Error::from_raw_os_error(win32_error_code(&error)))?;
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

/// Convert a Windows `HRESULT_FROM_WIN32` value back to its Win32 error code.
/// `windows-rs` BOOL APIs wrap `GetLastError()` in an HRESULT, whereas
/// `io::Error::from_raw_os_error` expects the raw Win32 code.
#[cfg(windows)]
pub(crate) fn hresult_to_win32(code: i32) -> i32 {
    let raw = code as u32;
    if raw & 0xFFFF_0000 == 0x8007_0000 {
        (raw & 0xFFFF) as i32
    } else {
        code
    }
}

#[cfg(windows)]
pub(crate) fn win32_error_code(error: &windows::core::Error) -> i32 {
    hresult_to_win32(error.code().0)
}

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

/// Maximum UTF-16 units reserved for each session and ETL path name.
/// `ControlTraceW(EVENT_TRACE_CONTROL_QUERY)` writes both the logger name and the
/// log file name into the caller's `EVENT_TRACE_PROPERTIES` allocation.
#[cfg(windows)]
const MAX_ETW_NAME_UNITS: usize = 1025;
#[cfg(windows)]
const ERROR_MORE_DATA: u32 = 234;
#[cfg(windows)]
const MAX_ETW_QUERY_BUFFER_BYTES: usize = 1024 * 1024;

/// Build an aligned `EVENT_TRACE_PROPERTIES` buffer with the logger name at
/// `LoggerNameOffset` and a zeroed log-file name area at `LogFileNameOffset`.
#[cfg(windows)]
fn build_etw_query_storage(
    wide_name: &[u16],
    logger_name_capacity: usize,
    log_file_name_capacity: usize,
) -> io::Result<Vec<u64>> {
    use std::mem::size_of;
    use std::ptr;

    use windows::Win32::System::Diagnostics::Etw::EVENT_TRACE_PROPERTIES;

    if logger_name_capacity == 0
        || log_file_name_capacity == 0
        || wide_name.len() > logger_name_capacity
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ETW query name buffer capacities are invalid",
        ));
    }
    let header_bytes = size_of::<EVENT_TRACE_PROPERTIES>();
    let name_offset = header_bytes;
    let log_file_offset = name_offset
        .checked_add(
            logger_name_capacity
                .checked_mul(size_of::<u16>())
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "ETW logger name capacity overflowed",
                    )
                })?,
        )
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "ETW logger name offset overflowed",
            )
        })?;
    let allocation_bytes = log_file_offset
        .checked_add(
            log_file_name_capacity
                .checked_mul(size_of::<u16>())
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "ETW log file name capacity overflowed",
                    )
                })?,
        )
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "ETW query buffer size overflowed",
            )
        })?;
    if allocation_bytes > MAX_ETW_QUERY_BUFFER_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ETW query buffer exceeds the supported maximum size",
        ));
    }
    let word_count = allocation_bytes.div_ceil(size_of::<u64>());
    let mut storage = vec![0_u64; word_count];
    // Safety: storage is u64-aligned and sized for EVENT_TRACE_PROPERTIES plus
    // both bounded UTF-16 name areas. All trailing units remain NUL.
    let properties = storage.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>();
    unsafe {
        ptr::write(properties, EVENT_TRACE_PROPERTIES::default());
        (*properties).Wnode.BufferSize = (storage.len() * size_of::<u64>()) as u32;
        (*properties).LoggerNameOffset = name_offset as u32;
        (*properties).LogFileNameOffset = log_file_offset as u32;
        let base = storage.as_mut_ptr().cast::<u8>();
        ptr::copy_nonoverlapping(
            wide_name.as_ptr(),
            base.add(name_offset).cast::<u16>(),
            wide_name.len(),
        );
    }
    Ok(storage)
}

/// Query a named ETW session using `ControlTraceW(EVENT_TRACE_CONTROL_QUERY)`.
#[cfg(windows)]
pub fn query_etw_loss_counters(session_name: &str) -> io::Result<EtwLossCounters> {
    use std::mem::size_of;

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
    let logger_name_capacity = MAX_ETW_NAME_UNITS.max(wide_name.len());
    let mut log_file_name_capacity = MAX_ETW_NAME_UNITS;

    for attempt in 0..3 {
        let mut storage =
            build_etw_query_storage(&wide_name, logger_name_capacity, log_file_name_capacity)?;
        let properties = storage.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>();

        // Safety: `properties` points at the initialized, aligned allocation above
        // and stays alive and writable for this synchronous call.
        let status = unsafe {
            ControlTraceW(
                CONTROLTRACE_HANDLE { Value: 0 },
                PCWSTR(wide_name.as_ptr()),
                properties,
                EVENT_TRACE_CONTROL_QUERY,
            )
        };
        if status.0 == 0 {
            // Safety: ControlTraceW filled the initialized EVENT_TRACE_PROPERTIES
            // in this allocation.
            let header = unsafe { &*properties };
            return Ok(EtwLossCounters {
                events_lost: header.EventsLost,
                log_buffers_lost: header.LogBuffersLost,
                realtime_buffers_lost: header.RealTimeBuffersLost,
            });
        }
        if status.0 == ERROR_MORE_DATA && attempt < 2 {
            let required_bytes = unsafe { (*properties).Wnode.BufferSize as usize };
            let current_bytes = storage.len() * size_of::<u64>();
            let needed_bytes = required_bytes.max(current_bytes.saturating_mul(2));
            if needed_bytes <= current_bytes || needed_bytes > MAX_ETW_QUERY_BUFFER_BYTES {
                return Err(io::Error::from_raw_os_error(status.0 as i32));
            }
            let header_and_names = size_of::<EVENT_TRACE_PROPERTIES>()
                .saturating_add((logger_name_capacity + log_file_name_capacity) * size_of::<u16>());
            let extra_units = needed_bytes
                .saturating_sub(header_and_names)
                .div_ceil(size_of::<u16>())
                .max(1);
            log_file_name_capacity = log_file_name_capacity.saturating_add(extra_units);
            continue;
        }
        return Err(io::Error::from_raw_os_error(status.0 as i32));
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "ETW query buffer sizing did not converge",
    ))
}

/// Non-Windows builds can compile the workspace, but cannot query ETW session counters.
#[cfg(not(windows))]
pub fn query_etw_loss_counters(_session_name: &str) -> io::Result<EtwLossCounters> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "ETW is available only on Windows",
    ))
}

#[cfg(all(test, windows))]
mod tests {
    use super::{MAX_ETW_NAME_UNITS, build_etw_query_storage, hresult_to_win32};
    use std::mem::size_of;
    use windows::Win32::System::Diagnostics::Etw::EVENT_TRACE_PROPERTIES;

    #[test]
    fn etw_query_buffer_reserves_logger_and_log_file_name_space() {
        let wide_name = "TraceLens-query-test"
            .encode_utf16()
            .chain(Some(0))
            .collect::<Vec<_>>();
        let storage = build_etw_query_storage(&wide_name, MAX_ETW_NAME_UNITS, MAX_ETW_NAME_UNITS)
            .expect("build ETW query properties");
        let properties = storage.as_ptr().cast::<EVENT_TRACE_PROPERTIES>();
        // Safety: build_etw_query_storage initializes the header at storage start.
        let header = unsafe { &*properties };
        let total_bytes = storage.len() * size_of::<u64>();
        assert_eq!(header.Wnode.BufferSize as usize, total_bytes);
        assert_eq!(
            header.LoggerNameOffset as usize,
            size_of::<EVENT_TRACE_PROPERTIES>()
        );
        assert_eq!(header.LoggerNameOffset % 2, 0);
        assert_eq!(header.LogFileNameOffset % 2, 0);
        let name_end = header.LoggerNameOffset as usize + MAX_ETW_NAME_UNITS * size_of::<u16>();
        assert!(header.LogFileNameOffset as usize >= name_end);
        let log_file_end =
            header.LogFileNameOffset as usize + MAX_ETW_NAME_UNITS * size_of::<u16>();
        assert!(
            log_file_end <= header.Wnode.BufferSize as usize,
            "log file name area must fit in the reported buffer size"
        );

        // Safety: the header offsets describe UTF-16 name areas inside `storage`.
        let bytes =
            unsafe { std::slice::from_raw_parts(storage.as_ptr().cast::<u8>(), total_bytes) };
        let name_units = bytes[header.LoggerNameOffset as usize..name_end]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|chunk| u16::from_le_bytes(*chunk))
            .collect::<Vec<_>>();
        assert_eq!(
            &name_units[..wide_name.len()],
            wide_name.as_slice(),
            "logger name is stored at LoggerNameOffset"
        );
        assert!(
            bytes[header.LogFileNameOffset as usize..log_file_end]
                .iter()
                .all(|byte| *byte == 0),
            "log file name area starts zeroed and NUL-terminated"
        );
    }

    #[test]
    fn converts_hresult_from_win32_to_win32_error_code() {
        assert_eq!(hresult_to_win32(0x8007_0005_u32 as i32), 5);
        assert_eq!(hresult_to_win32(5), 5);
        assert_eq!(
            hresult_to_win32(0x8000_4005_u32 as i32),
            0x8000_4005_u32 as i32
        );
    }
}
