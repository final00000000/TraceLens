//! Decoding of provider-specific ETW payloads into TraceLens domain events.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ferrisetw::{EventRecord, parser::Parser, schema_locator::SchemaLocator};
use tracelens_filesystem::{
    FileActivityEvent, FileActivitySource, FileIdentity, FileOperation, KernelFileObject,
    ObservationSemantic, OperationOutcome,
};
use tracelens_model::{ProcessAction, ProcessEvent, TraceEvent, TraceEventKind};

/// Classic kernel process event class enabled by `EVENT_TRACE_FLAG_PROCESS`.
pub const PROCESS_EVENT_CLASS: u128 = 0x3d6f_a8d0_fe05_11d0_9dda_00c0_4fd7_ba7c;
/// Provider ID used by some Windows versions for classic system trace records.
pub const SYSTEM_TRACE_CONTROL_PROVIDER: u128 = 0x9e81_4aad_3204_11d2_9a82_0060_08a8_6939;
/// Manifest-based Microsoft-Windows-Kernel-Process provider.
pub const KERNEL_PROCESS_PROVIDER: u128 = 0x22fb_2cd6_0e7b_422b_a0c7_2fad_1fd0_e716;
/// Classic kernel FileIo provider enabled by FILE_IO, FILE_IO_INIT, and DISK_FILE_IO.
pub const KERNEL_FILE_IO_PROVIDER: u128 = 0x90cb_dc39_4a3e_11d1_84f4_0000_f804_64e3;
/// Microsoft-Windows-Kernel-Network manifest provider.
pub const KERNEL_NETWORK_PROVIDER: u128 = 0x7dd4_2a49_5329_4832_8dfd_43d9_7915_3a88;
/// Microsoft-Windows-TCPIP manifest provider.
pub const TCPIP_PROVIDER: u128 = 0x2f07_e2ee_15db_40f1_90ef_9d7b_a282_188a;

mod network;
pub use network::{NetworkEventParseError, parse_network_event};

/// Decode real-time classic kernel FileIo operations.
///
/// FileObject/FileKey are represented as a session-scoped kernel object key.
/// The callback does not infer an NTFS file ID, operation success, or content
/// differences from a read/write request event.
pub fn parse_file_activity_event(
    record: &EventRecord,
    schema_locator: &SchemaLocator,
    etw_session_id: &str,
) -> Result<Option<FileActivityEvent>, FileActivityParseError> {
    if record.provider_id().to_u128() != KERNEL_FILE_IO_PROVIDER {
        return Ok(None);
    }
    let Some(operation) = file_operation_for_opcode(record.opcode()) else {
        return Ok(None);
    };
    let schema = schema_locator.event_schema(record).map_err(|error| {
        FileActivityParseError::new(format!(
            "could not resolve FileIo opcode {} schema: {error}",
            record.opcode()
        ))
    })?;
    let fields = schema
        .property_metadata()
        .map_err(|error| {
            FileActivityParseError::new(format!(
                "could not inspect FileIo opcode {} fields: {error}",
                record.opcode()
            ))
        })?
        .map(|property| property.name().to_owned())
        .collect::<Vec<_>>();
    let parser = Parser::create(record, &schema);
    let object_key = parse_optional_u64(&parser, &fields, &["FileObject", "FileKey"])
        .map_err(|error| FileActivityParseError::new(format!("FileIo object key: {error}")))?;
    let path = parse_optional_string(&parser, &fields, &["FileName", "FilePath"])
        .map_err(|error| FileActivityParseError::new(format!("FileIo filename: {error}")))?;
    let size_bytes = parse_optional_u64(&parser, &fields, &["IoSize", "TransferSize"])
        .map_err(|error| FileActivityParseError::new(format!("FileIo size: {error}")))?;
    let timestamp = filetime_to_system_time(record.raw_timestamp()).ok_or_else(|| {
        FileActivityParseError::new(format!(
            "FileIo opcode {} has invalid system-time timestamp {}",
            record.opcode(),
            record.raw_timestamp()
        ))
    })?;

    Ok(Some(FileActivityEvent {
        timestamp: Some(timestamp),
        operation,
        semantic: ObservationSemantic::OperationObserved,
        outcome: OperationOutcome::Unknown,
        process_id: Some(record.process_id()),
        thread_id: Some(record.thread_id()),
        file_identity: object_key.map(|object_key| {
            FileIdentity::KernelFileObject(KernelFileObject {
                session_id: etw_session_id.to_owned(),
                object_key,
            })
        }),
        path,
        size_bytes,
        source: FileActivitySource::RealtimeEtw,
        usn_change: None,
    }))
}

/// Classic FileIo operation type-to-domain mapping verified against the ETW schema.
pub fn file_operation_for_opcode(opcode: u8) -> Option<FileOperation> {
    match opcode {
        64 => Some(FileOperation::Created),
        67 => Some(FileOperation::Read),
        68 => Some(FileOperation::Written),
        69 => Some(FileOperation::AttributesChanged),
        70 => Some(FileOperation::Deleted),
        71 => Some(FileOperation::Renamed),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileActivityParseError {
    message: String,
}

impl FileActivityParseError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl std::fmt::Display for FileActivityParseError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for FileActivityParseError {}

/// Errors while normalizing a supported process lifecycle event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessEventParseError {
    message: String,
}

impl ProcessEventParseError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl std::fmt::Display for ProcessEventParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ProcessEventParseError {}

/// Decode live process-start and process-stop events from supported kernel process providers.
///
/// Other event IDs and providers are intentionally ignored. A returned error means the event
/// matched a lifecycle event but its schema, required process ID, or timestamp could not be
/// decoded. Optional string fields such as the process image name are decoded using their schema
/// type so ANSI `ProcessStop` names in non-UTF-8 code pages are preserved instead of dropping
/// the lifecycle event.
pub fn parse_process_event(
    record: &EventRecord,
    schema_locator: &SchemaLocator,
) -> Result<Option<TraceEvent>, ProcessEventParseError> {
    let provider_id = record.provider_id().to_u128();
    let is_classic =
        provider_id == PROCESS_EVENT_CLASS || provider_id == SYSTEM_TRACE_CONTROL_PROVIDER;
    if !is_classic && provider_id != KERNEL_PROCESS_PROVIDER {
        return Ok(None);
    }

    let event_type = if is_classic {
        u16::from(record.opcode())
    } else {
        record.event_id()
    };
    let action = match event_type {
        1 => ProcessAction::Started,
        2 => ProcessAction::Exited,
        _ => return Ok(None),
    };

    let schema = schema_locator.event_schema(record).map_err(|error| {
        ProcessEventParseError::new(format!(
            "could not resolve process event type {event_type} schema: {error}"
        ))
    })?;
    let schema_properties = schema
        .property_metadata()
        .map_err(|error| {
            ProcessEventParseError::new(format!(
                "could not inspect process event type {event_type} fields: {error}"
            ))
        })?
        .map(|property| (property.name().to_owned(), property.input_type()))
        .collect::<Vec<_>>();
    let schema_fields = schema_properties
        .iter()
        .map(|(name, _)| name.clone())
        .collect::<Vec<_>>();
    let parser = Parser::create(record, &schema);
    let process_id = parse_required_u32(&parser, &schema_fields, &["ProcessID", "ProcessId"])
        .map_err(|error| {
            ProcessEventParseError::new(format!(
                "process event type {event_type} process ID: {error}"
            ))
        })?;
    let parent_process_id = parse_optional_u32(
        &parser,
        &schema_fields,
        &["ParentProcessID", "ParentId", "ParentID"],
    )
    .map_err(|error| {
        ProcessEventParseError::new(format!(
            "process event type {event_type} parent process ID: {error}"
        ))
    })?;
    let image_name = parse_optional_process_string(
        &parser,
        &schema_fields,
        &schema_properties,
        &["ImageName", "ImageFileName"],
    )
    .map_err(|error| {
        ProcessEventParseError::new(format!(
            "process event type {event_type} image name: {error}"
        ))
    })?;
    let command_line = parse_optional_process_string(
        &parser,
        &schema_fields,
        &schema_properties,
        &["CommandLine"],
    )
    .map_err(|error| {
        ProcessEventParseError::new(format!(
            "process event type {event_type} command line: {error}"
        ))
    })?;

    Ok(Some(TraceEvent {
        timestamp: filetime_to_system_time(record.raw_timestamp()).ok_or_else(|| {
            ProcessEventParseError::new(format!(
                "process event {} has invalid FILETIME timestamp {}",
                event_type,
                record.raw_timestamp()
            ))
        })?,
        kind: TraceEventKind::Process(ProcessEvent {
            action,
            process_id,
            parent_process_id,
            image_name,
            command_line,
        }),
    }))
}

fn parse_required_u32(
    parser: &Parser<'_, '_>,
    schema_fields: &[String],
    names: &[&str],
) -> Result<u32, String> {
    for name in names {
        if schema_fields.iter().any(|field| field == name) {
            return parser
                .try_parse::<u32>(name)
                .map_err(|error| format!("field {name} could not be parsed as u32: {error}"));
        }
    }
    Err(format!(
        "required field missing; schema fields: [{}]",
        schema_fields.join(", ")
    ))
}

fn parse_optional_u32(
    parser: &Parser<'_, '_>,
    schema_fields: &[String],
    names: &[&str],
) -> Result<Option<u32>, String> {
    for name in names {
        if schema_fields.iter().any(|field| field == name) {
            return parser
                .try_parse::<u32>(name)
                .map(Some)
                .map_err(|error| format!("field {name} could not be parsed as u32: {error}"));
        }
    }
    Ok(None)
}

fn parse_optional_string(
    parser: &Parser<'_, '_>,
    schema_fields: &[String],
    names: &[&str],
) -> Result<Option<String>, String> {
    for name in names {
        if schema_fields.iter().any(|field| field == name) {
            return parser
                .try_parse::<String>(name)
                .map(Some)
                .map_err(|error| format!("field {name} could not be parsed as String: {error}"));
        }
    }
    Ok(None)
}

/// TDH `win:AnsiString` input type value (`TDH_INTYPE_ANSISTRING`).
const TDH_INTYPE_ANSISTRING: u16 = 2;

fn parse_optional_process_string(
    parser: &Parser<'_, '_>,
    schema_fields: &[String],
    schema_properties: &[(String, u16)],
    names: &[&str],
) -> Result<Option<String>, String> {
    for name in names {
        if schema_fields.iter().any(|field| field == name) {
            let input_type = schema_properties
                .iter()
                .find(|(field, _)| field == name)
                .map(|(_, input_type)| *input_type);
            return parse_process_string_field(parser, name, input_type).map(Some);
        }
    }
    Ok(None)
}

fn parse_process_string_field(
    parser: &Parser<'_, '_>,
    name: &str,
    input_type: Option<u16>,
) -> Result<String, String> {
    if input_type == Some(TDH_INTYPE_ANSISTRING) {
        let bytes = parser
            .try_parse::<Vec<u8>>(name)
            .map_err(|error| format!("field {name} could not be read as ANSI bytes: {error}"))?;
        return Ok(decode_ansi_bytes(&bytes));
    }
    match parser.try_parse::<String>(name) {
        Ok(value) => Ok(value),
        Err(string_error) => match parser.try_parse::<Vec<u8>>(name) {
            Ok(bytes) => Ok(decode_ansi_bytes(&bytes)),
            Err(_) => Err(format!(
                "field {name} could not be parsed as String: {string_error}"
            )),
        },
    }
}

/// Decode an ETW ANSI byte string into Unicode. Trailing NUL terminators are
/// removed. On Windows the active ANSI code page (`CP_ACP`) is used so localized
/// system paths round-trip; other targets fall back to lossy UTF-8.
fn decode_ansi_bytes(bytes: &[u8]) -> String {
    let end = bytes
        .iter()
        .rposition(|byte| *byte != 0)
        .map_or(0, |index| index + 1);
    let bytes = &bytes[..end];
    if bytes.is_empty() {
        return String::new();
    }
    decode_ansi_bytes_nonempty(bytes)
}

#[cfg(windows)]
fn decode_ansi_bytes_nonempty(bytes: &[u8]) -> String {
    const CP_ACP: u32 = 0;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn MultiByteToWideChar(
            code_page: u32,
            flags: u32,
            multi_byte_str: *const u8,
            multi_byte_str_len: i32,
            wide_char_str: *mut u16,
            wide_char_len: i32,
        ) -> i32;
    }

    let Ok(input_len) = i32::try_from(bytes.len()) else {
        return String::from_utf8_lossy(bytes).into_owned();
    };
    // SAFETY: `bytes` is a valid non-empty slice and the first call only queries
    // the required UTF-16 length. CP_ACP with flags 0 replaces invalid sequences.
    let required = unsafe {
        MultiByteToWideChar(
            CP_ACP,
            0,
            bytes.as_ptr(),
            input_len,
            std::ptr::null_mut(),
            0,
        )
    };
    if required <= 0 {
        return String::from_utf8_lossy(bytes).into_owned();
    }
    let mut wide = vec![0_u16; required as usize];
    // SAFETY: `wide` has the capacity returned by the preceding length query and
    // both input and output slices remain valid for the duration of the call.
    let written = unsafe {
        MultiByteToWideChar(
            CP_ACP,
            0,
            bytes.as_ptr(),
            input_len,
            wide.as_mut_ptr(),
            required,
        )
    };
    if written <= 0 {
        return String::from_utf8_lossy(bytes).into_owned();
    }
    wide.truncate(written as usize);
    String::from_utf16_lossy(&wide)
}

#[cfg(not(windows))]
fn decode_ansi_bytes_nonempty(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn parse_optional_u64(
    parser: &Parser<'_, '_>,
    schema_fields: &[String],
    names: &[&str],
) -> Result<Option<u64>, String> {
    for name in names {
        if schema_fields.iter().any(|field| field == name) {
            return parser
                .try_parse::<u64>(name)
                .map(Some)
                .or_else(|_| {
                    parser
                        .try_parse::<u32>(name)
                        .map(|value| Some(u64::from(value)))
                })
                .map_err(|error| {
                    format!("field {name} could not be parsed as an integer: {error}")
                });
        }
    }
    Ok(None)
}

const FILETIME_UNIX_EPOCH_TICKS: u64 = 116_444_736_000_000_000;

fn filetime_to_system_time(raw: i64) -> Option<SystemTime> {
    let ticks = u64::try_from(raw).ok()?;
    let unix_ticks = ticks.checked_sub(FILETIME_UNIX_EPOCH_TICKS)?;
    let nanos = unix_ticks.checked_mul(100)?;
    UNIX_EPOCH.checked_add(Duration::from_nanos(nanos))
}

#[cfg(test)]
mod tests {
    use super::{decode_ansi_bytes, file_operation_for_opcode, filetime_to_system_time};
    use std::time::{Duration, UNIX_EPOCH};
    use tracelens_filesystem::FileOperation;

    #[test]
    fn converts_filetime_ticks_to_unix_time() {
        let at_unix_epoch = filetime_to_system_time(116_444_736_000_000_000).unwrap();
        assert_eq!(at_unix_epoch, UNIX_EPOCH);

        let ten_milliseconds_later = filetime_to_system_time(116_444_736_000_100_000).unwrap();
        assert_eq!(
            ten_milliseconds_later.duration_since(UNIX_EPOCH).unwrap(),
            Duration::from_millis(10)
        );
    }

    #[test]
    fn rejects_filetime_before_unix_epoch_and_overflow() {
        assert!(filetime_to_system_time(0).is_none());
        assert!(filetime_to_system_time(i64::MAX).is_none());
    }

    #[test]
    fn ansi_process_image_name_decodes_invalid_utf8_without_dropping_the_event() {
        // GBK/CP936 bytes for "张三" are not valid UTF-8.
        let mut bytes = b"C:\\Users\\".to_vec();
        bytes.extend_from_slice(&[0xD5, 0xC5, 0xC8, 0xFD]);
        bytes.extend_from_slice(b"\\app.exe\0");
        assert!(std::str::from_utf8(&bytes[..bytes.len() - 1]).is_err());

        let decoded = decode_ansi_bytes(&bytes);
        assert!(decoded.starts_with("C:\\Users\\"), "{decoded:?}");
        assert!(decoded.ends_with("\\app.exe"), "{decoded:?}");
        assert!(!decoded.contains('\0'));
    }

    #[test]
    fn ansi_decode_preserves_ascii_and_trims_nul_terminators() {
        assert_eq!(decode_ansi_bytes(b"svchost.exe\0\0"), "svchost.exe");
        assert_eq!(decode_ansi_bytes(&[0, 0]), "");
        assert_eq!(decode_ansi_bytes(&[]), "");
    }

    #[cfg(not(windows))]
    #[test]
    fn non_windows_ansi_decode_replaces_invalid_utf8() {
        assert_eq!(decode_ansi_bytes(&[b'a', 0xFF, b'b', 0]), "a\u{FFFD}b");
    }

    #[test]
    fn maps_only_file_io_operations_with_known_classic_opcodes() {
        assert_eq!(file_operation_for_opcode(67), Some(FileOperation::Read));
        assert_eq!(file_operation_for_opcode(68), Some(FileOperation::Written));
        assert_eq!(
            file_operation_for_opcode(69),
            Some(FileOperation::AttributesChanged)
        );
        assert_eq!(file_operation_for_opcode(71), Some(FileOperation::Renamed));
        assert_eq!(file_operation_for_opcode(0), None);
        assert_eq!(file_operation_for_opcode(76), None);
    }
}
