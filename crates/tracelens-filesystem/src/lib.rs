//! Platform-independent file activity contracts and USN journal record parsing.
//!
//! A USN journal record describes a recorded file-system change. It does not
//! establish which process caused the change, and its data-change reason bits
//! do not provide a read/write audit stream. Real-time ETW file-object keys
//! also have a different identity scope from volume file IDs.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

const USN_READ_HEADER_LEN: usize = std::mem::size_of::<i64>();
const USN_RECORD_V2_FIXED_LEN: usize = 60;
const USN_RECORD_V3_FIXED_LEN: usize = 76;
const FILETIME_TICKS_PER_SECOND: u64 = 10_000_000;
const WINDOWS_TO_UNIX_EPOCH_SECONDS: u64 = 11_644_473_600;

pub const USN_REASON_DATA_OVERWRITE: u32 = 0x0000_0001;
pub const USN_REASON_DATA_EXTEND: u32 = 0x0000_0002;
pub const USN_REASON_DATA_TRUNCATION: u32 = 0x0000_0004;
pub const USN_REASON_NAMED_DATA_OVERWRITE: u32 = 0x0000_0010;
pub const USN_REASON_NAMED_DATA_EXTEND: u32 = 0x0000_0020;
pub const USN_REASON_NAMED_DATA_TRUNCATION: u32 = 0x0000_0040;
pub const USN_REASON_FILE_CREATE: u32 = 0x0000_0100;
pub const USN_REASON_FILE_DELETE: u32 = 0x0000_0200;
pub const USN_REASON_EA_CHANGE: u32 = 0x0000_0400;
pub const USN_REASON_SECURITY_CHANGE: u32 = 0x0000_0800;
pub const USN_REASON_RENAME_OLD_NAME: u32 = 0x0000_1000;
pub const USN_REASON_RENAME_NEW_NAME: u32 = 0x0000_2000;
pub const USN_REASON_INDEXABLE_CHANGE: u32 = 0x0000_4000;
pub const USN_REASON_BASIC_INFO_CHANGE: u32 = 0x0000_8000;
pub const USN_REASON_HARD_LINK_CHANGE: u32 = 0x0001_0000;
pub const USN_REASON_COMPRESSION_CHANGE: u32 = 0x0002_0000;
pub const USN_REASON_ENCRYPTION_CHANGE: u32 = 0x0004_0000;
pub const USN_REASON_OBJECT_ID_CHANGE: u32 = 0x0008_0000;
pub const USN_REASON_REPARSE_POINT_CHANGE: u32 = 0x0010_0000;
pub const USN_REASON_STREAM_CHANGE: u32 = 0x0020_0000;
pub const USN_REASON_TRANSACTED_CHANGE: u32 = 0x0040_0000;
pub const USN_REASON_INTEGRITY_CHANGE: u32 = 0x0080_0000;
pub const USN_REASON_DESIRED_STORAGE_CLASS_CHANGE: u32 = 0x0100_0000;
pub const USN_REASON_CLOSE: u32 = 0x8000_0000;

const KNOWN_USN_REASON_MASK: u32 = USN_REASON_DATA_OVERWRITE
    | USN_REASON_DATA_EXTEND
    | USN_REASON_DATA_TRUNCATION
    | USN_REASON_NAMED_DATA_OVERWRITE
    | USN_REASON_NAMED_DATA_EXTEND
    | USN_REASON_NAMED_DATA_TRUNCATION
    | USN_REASON_FILE_CREATE
    | USN_REASON_FILE_DELETE
    | USN_REASON_EA_CHANGE
    | USN_REASON_SECURITY_CHANGE
    | USN_REASON_RENAME_OLD_NAME
    | USN_REASON_RENAME_NEW_NAME
    | USN_REASON_INDEXABLE_CHANGE
    | USN_REASON_BASIC_INFO_CHANGE
    | USN_REASON_HARD_LINK_CHANGE
    | USN_REASON_COMPRESSION_CHANGE
    | USN_REASON_ENCRYPTION_CHANGE
    | USN_REASON_OBJECT_ID_CHANGE
    | USN_REASON_REPARSE_POINT_CHANGE
    | USN_REASON_STREAM_CHANGE
    | USN_REASON_TRANSACTED_CHANGE
    | USN_REASON_INTEGRITY_CHANGE
    | USN_REASON_DESIRED_STORAGE_CLASS_CHANGE
    | USN_REASON_CLOSE;

/// Stable volume namespace used to scope an NTFS file reference number.
///
/// Callers should use a canonical volume identity such as a volume GUID path.
/// Drive letters can be reassigned and should not be treated as durable IDs.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct VolumeIdentity(String);

impl VolumeIdentity {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Raw NTFS file ID bytes with their USN record format preserved.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum VolumeFileIdValue {
    V2([u8; 8]),
    V3([u8; 16]),
}

/// NTFS file identity, scoped to a specific volume.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct VolumeFileId {
    pub volume: VolumeIdentity,
    pub value: VolumeFileIdValue,
}

/// File-object identity observed in a particular ETW session.
///
/// This is a kernel object key and must not be equated with an NTFS file ID.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct KernelFileObject {
    pub session_id: String,
    pub object_key: u64,
}

/// File identity with its provenance scope explicit.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum FileIdentity {
    VolumeFileId(VolumeFileId),
    KernelFileObject(KernelFileObject),
}

/// File operation or file-system change category.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FileOperation {
    Created,
    Deleted,
    Read,
    Written,
    Renamed,
    Moved,
    AttributesChanged,
    ContentDataChanged,
    NamedStreamDataChanged,
    HardLinkChanged,
    SecurityChanged,
    ReparsePointChanged,
    StreamChanged,
    OtherMetadataChanged,
    MultipleChangeReasons,
    Unknown,
}

/// Indicates what the source actually established.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ObservationSemantic {
    /// A real-time event reported an operation. This does not itself imply success.
    OperationObserved,
    /// A USN record reported a change reason. It does not identify the actor.
    JournalChangeObserved,
    Unknown,
}

/// Optional result information when the event source can report it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OperationOutcome {
    Completed,
    Failed,
    Unknown,
}

/// Origin of a file activity observation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FileActivitySource {
    RealtimeEtw,
    UsnJournal,
}

/// Unified file activity event. Unknown values remain `None` instead of being
/// presented as zero or attributed to a guessed process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileActivityEvent {
    pub timestamp: Option<SystemTime>,
    pub operation: FileOperation,
    pub semantic: ObservationSemantic,
    pub outcome: OperationOutcome,
    pub process_id: Option<u32>,
    pub thread_id: Option<u32>,
    pub file_identity: Option<FileIdentity>,
    pub path: Option<String>,
    pub size_bytes: Option<u64>,
    pub source: FileActivitySource,
    pub usn_change: Option<UsnChange>,
}

/// One parsed USN journal record. The raw reason mask is retained unchanged.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsnChange {
    pub journal_id: u64,
    pub usn: i64,
    pub timestamp_filetime_100ns: i64,
    pub reason_bits: u32,
    pub file_id: VolumeFileId,
    pub parent_file_id: VolumeFileId,
    /// Raw UTF-16 units preserve names that Rust `String` cannot represent.
    pub name_utf16: Vec<u16>,
}

impl UsnChange {
    pub fn name_lossy(&self) -> String {
        String::from_utf16_lossy(&self.name_utf16)
    }

    pub fn unknown_reason_bits(&self) -> u32 {
        self.reason_bits & !KNOWN_USN_REASON_MASK
    }

    /// Convert a journal change into zero or more normalized events.
    ///
    /// USN data-change flags are represented as change observations. They are
    /// never translated into `Read` or `Written` audit operations.
    pub fn to_activity_events(&self) -> Vec<FileActivityEvent> {
        let operations = operations_for_usn_reasons(self.reason_bits);
        let timestamp = filetime_to_system_time(self.timestamp_filetime_100ns);
        let operation = match operations.as_slice() {
            [] => FileOperation::Unknown,
            [operation] => *operation,
            _ => FileOperation::MultipleChangeReasons,
        };
        vec![FileActivityEvent {
            timestamp,
            operation,
            semantic: ObservationSemantic::JournalChangeObserved,
            outcome: OperationOutcome::Unknown,
            process_id: None,
            thread_id: None,
            file_identity: Some(FileIdentity::VolumeFileId(self.file_id.clone())),
            path: None,
            size_bytes: None,
            source: FileActivitySource::UsnJournal,
            usn_change: Some(self.clone()),
        }]
    }
}

/// Cursor and records returned by `FSCTL_READ_USN_JOURNAL`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedUsnBatch {
    pub next_usn: i64,
    pub changes: Vec<UsnChange>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UsnParseError {
    MissingNextUsnHeader {
        actual_bytes: usize,
    },
    TruncatedRecordHeader {
        offset: usize,
        remaining_bytes: usize,
    },
    InvalidRecordLength {
        offset: usize,
        record_length: usize,
    },
    UnsupportedRecordVersion {
        offset: usize,
        major: u16,
        minor: u16,
    },
    InvalidFileNameRange {
        offset: usize,
        record_length: usize,
        name_offset: usize,
        name_length: usize,
    },
}

impl std::fmt::Display for UsnParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingNextUsnHeader { actual_bytes } => write!(
                f,
                "USN read buffer has {actual_bytes} bytes, fewer than the 8-byte cursor"
            ),
            Self::TruncatedRecordHeader {
                offset,
                remaining_bytes,
            } => write!(
                f,
                "truncated USN record header at byte {offset} with {remaining_bytes} bytes remaining"
            ),
            Self::InvalidRecordLength {
                offset,
                record_length,
            } => write!(
                f,
                "invalid USN record length {record_length} at byte {offset}"
            ),
            Self::UnsupportedRecordVersion {
                offset,
                major,
                minor,
            } => write!(
                f,
                "unsupported USN record version {major}.{minor} at byte {offset}"
            ),
            Self::InvalidFileNameRange {
                offset,
                record_length,
                name_offset,
                name_length,
            } => write!(
                f,
                "USN filename range offset {name_offset} length {name_length} exceeds record length {record_length} at byte {offset}"
            ),
        }
    }
}

impl std::error::Error for UsnParseError {}

/// Parse the output buffer of `FSCTL_READ_USN_JOURNAL` without unsafe casts.
///
/// The first eight bytes contain `NextUsn`, followed by variable-length V2/V3
/// records. Duplicate records are preserved so deduplication can use the
/// journal ID and USN at the storage boundary.
pub fn parse_usn_read_buffer(
    volume: &VolumeIdentity,
    journal_id: u64,
    buffer: &[u8],
) -> Result<ParsedUsnBatch, UsnParseError> {
    if buffer.len() < USN_READ_HEADER_LEN {
        return Err(UsnParseError::MissingNextUsnHeader {
            actual_bytes: buffer.len(),
        });
    }

    let next_usn = read_i64(buffer, 0);
    let mut offset = USN_READ_HEADER_LEN;
    let mut changes = Vec::new();

    while offset < buffer.len() {
        let remaining = buffer.len() - offset;
        if remaining < 8 {
            return Err(UsnParseError::TruncatedRecordHeader {
                offset,
                remaining_bytes: remaining,
            });
        }

        let record_length = read_u32(buffer, offset) as usize;
        if record_length < 8 || record_length > remaining {
            return Err(UsnParseError::InvalidRecordLength {
                offset,
                record_length,
            });
        }

        let major = read_u16(buffer, offset + 4);
        let minor = read_u16(buffer, offset + 6);
        let fixed_len = match major {
            2 => USN_RECORD_V2_FIXED_LEN,
            3 => USN_RECORD_V3_FIXED_LEN,
            _ => {
                return Err(UsnParseError::UnsupportedRecordVersion {
                    offset,
                    major,
                    minor,
                });
            }
        };
        if record_length < fixed_len {
            return Err(UsnParseError::InvalidRecordLength {
                offset,
                record_length,
            });
        }

        let record = &buffer[offset..offset + record_length];
        let (file_id, parent_file_id, usn, timestamp, reason, name_length, name_offset) =
            if major == 2 {
                (
                    VolumeFileIdValue::V2(record[8..16].try_into().expect("validated range")),
                    VolumeFileIdValue::V2(record[16..24].try_into().expect("validated range")),
                    read_i64(record, 24),
                    read_i64(record, 32),
                    read_u32(record, 40),
                    read_u16(record, 56) as usize,
                    read_u16(record, 58) as usize,
                )
            } else {
                (
                    VolumeFileIdValue::V3(record[8..24].try_into().expect("validated range")),
                    VolumeFileIdValue::V3(record[24..40].try_into().expect("validated range")),
                    read_i64(record, 40),
                    read_i64(record, 48),
                    read_u32(record, 56),
                    read_u16(record, 72) as usize,
                    read_u16(record, 74) as usize,
                )
            };

        let name_end = name_offset.checked_add(name_length);
        if name_offset < fixed_len
            || name_length % 2 != 0
            || name_offset % 2 != 0
            || name_end.is_none_or(|end| end > record_length)
        {
            return Err(UsnParseError::InvalidFileNameRange {
                offset,
                record_length,
                name_offset,
                name_length,
            });
        }

        let name_bytes = &record[name_offset..name_end.expect("checked above")];
        let name_utf16 = name_bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .collect();
        changes.push(UsnChange {
            journal_id,
            usn,
            timestamp_filetime_100ns: timestamp,
            reason_bits: reason,
            file_id: VolumeFileId {
                volume: volume.clone(),
                value: file_id,
            },
            parent_file_id: VolumeFileId {
                volume: volume.clone(),
                value: parent_file_id,
            },
            name_utf16,
        });
        offset += record_length;
    }

    Ok(ParsedUsnBatch { next_usn, changes })
}

fn operations_for_usn_reasons(reason_bits: u32) -> Vec<FileOperation> {
    let mut operations = Vec::new();
    let mut push = |condition: bool, operation| {
        if condition {
            operations.push(operation);
        }
    };

    push(
        reason_bits & USN_REASON_FILE_CREATE != 0,
        FileOperation::Created,
    );
    push(
        reason_bits & USN_REASON_FILE_DELETE != 0,
        FileOperation::Deleted,
    );
    push(
        reason_bits & (USN_REASON_RENAME_OLD_NAME | USN_REASON_RENAME_NEW_NAME) != 0,
        FileOperation::Renamed,
    );
    push(
        reason_bits
            & (USN_REASON_DATA_OVERWRITE | USN_REASON_DATA_EXTEND | USN_REASON_DATA_TRUNCATION)
            != 0,
        FileOperation::ContentDataChanged,
    );
    push(
        reason_bits
            & (USN_REASON_NAMED_DATA_OVERWRITE
                | USN_REASON_NAMED_DATA_EXTEND
                | USN_REASON_NAMED_DATA_TRUNCATION)
            != 0,
        FileOperation::NamedStreamDataChanged,
    );
    push(
        reason_bits & USN_REASON_BASIC_INFO_CHANGE != 0,
        FileOperation::AttributesChanged,
    );
    push(
        reason_bits & USN_REASON_HARD_LINK_CHANGE != 0,
        FileOperation::HardLinkChanged,
    );
    push(
        reason_bits & USN_REASON_SECURITY_CHANGE != 0,
        FileOperation::SecurityChanged,
    );
    push(
        reason_bits & USN_REASON_REPARSE_POINT_CHANGE != 0,
        FileOperation::ReparsePointChanged,
    );
    push(
        reason_bits & USN_REASON_STREAM_CHANGE != 0,
        FileOperation::StreamChanged,
    );
    let other_metadata_mask = USN_REASON_EA_CHANGE
        | USN_REASON_INDEXABLE_CHANGE
        | USN_REASON_COMPRESSION_CHANGE
        | USN_REASON_ENCRYPTION_CHANGE
        | USN_REASON_OBJECT_ID_CHANGE
        | USN_REASON_TRANSACTED_CHANGE
        | USN_REASON_INTEGRITY_CHANGE
        | USN_REASON_DESIRED_STORAGE_CLASS_CHANGE;
    push(
        reason_bits & other_metadata_mask != 0,
        FileOperation::OtherMetadataChanged,
    );

    if operations.is_empty() {
        operations.push(FileOperation::Unknown);
    }
    operations
}

fn filetime_to_system_time(filetime: i64) -> Option<SystemTime> {
    let ticks = u64::try_from(filetime).ok()?;
    let filetime_seconds = ticks / FILETIME_TICKS_PER_SECOND;
    let subsecond_ticks = ticks % FILETIME_TICKS_PER_SECOND;
    let filetime_duration = Duration::new(filetime_seconds, (subsecond_ticks * 100) as u32);
    let unix_epoch_offset = Duration::from_secs(WINDOWS_TO_UNIX_EPOCH_SECONDS);
    if filetime_duration >= unix_epoch_offset {
        UNIX_EPOCH.checked_add(filetime_duration - unix_epoch_offset)
    } else {
        UNIX_EPOCH.checked_sub(unix_epoch_offset - filetime_duration)
    }
}

fn read_u16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(
        bytes[offset..offset + 2]
            .try_into()
            .expect("validated range"),
    )
}

fn read_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(
        bytes[offset..offset + 4]
            .try_into()
            .expect("validated range"),
    )
}

fn read_i64(bytes: &[u8], offset: usize) -> i64 {
    i64::from_le_bytes(
        bytes[offset..offset + 8]
            .try_into()
            .expect("validated range"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn volume() -> VolumeIdentity {
        VolumeIdentity::new("\\\\?\\Volume{test}\\")
    }

    fn read_buffer(records: &[Vec<u8>]) -> Vec<u8> {
        let mut buffer = 123_i64.to_le_bytes().to_vec();
        for record in records {
            buffer.extend_from_slice(record);
        }
        buffer
    }

    fn v2_record(file_id: u64, parent_id: u64, usn: i64, reason: u32, name: &str) -> Vec<u8> {
        let name_utf16: Vec<u16> = name.encode_utf16().collect();
        let name_bytes_len = name_utf16.len() * 2;
        let record_len = USN_RECORD_V2_FIXED_LEN + name_bytes_len;
        let mut record = vec![0; record_len];
        record[0..4].copy_from_slice(&(record_len as u32).to_le_bytes());
        record[4..6].copy_from_slice(&2_u16.to_le_bytes());
        record[6..8].copy_from_slice(&0_u16.to_le_bytes());
        record[8..16].copy_from_slice(&file_id.to_le_bytes());
        record[16..24].copy_from_slice(&parent_id.to_le_bytes());
        record[24..32].copy_from_slice(&usn.to_le_bytes());
        record[32..40].copy_from_slice(&132_537_600_000_000_000_i64.to_le_bytes());
        record[40..44].copy_from_slice(&reason.to_le_bytes());
        record[56..58].copy_from_slice(&(name_bytes_len as u16).to_le_bytes());
        record[58..60].copy_from_slice(&(USN_RECORD_V2_FIXED_LEN as u16).to_le_bytes());
        for (index, unit) in name_utf16.iter().enumerate() {
            let offset = USN_RECORD_V2_FIXED_LEN + index * 2;
            record[offset..offset + 2].copy_from_slice(&unit.to_le_bytes());
        }
        record
    }

    fn v3_record(file_id: [u8; 16], parent_id: [u8; 16], reason: u32, name: &str) -> Vec<u8> {
        let name_utf16: Vec<u16> = name.encode_utf16().collect();
        let name_bytes_len = name_utf16.len() * 2;
        let record_len = USN_RECORD_V3_FIXED_LEN + name_bytes_len;
        let mut record = vec![0; record_len];
        record[0..4].copy_from_slice(&(record_len as u32).to_le_bytes());
        record[4..6].copy_from_slice(&3_u16.to_le_bytes());
        record[6..8].copy_from_slice(&0_u16.to_le_bytes());
        record[8..24].copy_from_slice(&file_id);
        record[24..40].copy_from_slice(&parent_id);
        record[40..48].copy_from_slice(&99_i64.to_le_bytes());
        record[48..56].copy_from_slice(&132_537_600_000_000_000_i64.to_le_bytes());
        record[56..60].copy_from_slice(&reason.to_le_bytes());
        record[72..74].copy_from_slice(&(name_bytes_len as u16).to_le_bytes());
        record[74..76].copy_from_slice(&(USN_RECORD_V3_FIXED_LEN as u16).to_le_bytes());
        for (index, unit) in name_utf16.iter().enumerate() {
            let offset = USN_RECORD_V3_FIXED_LEN + index * 2;
            record[offset..offset + 2].copy_from_slice(&unit.to_le_bytes());
        }
        record
    }

    #[test]
    fn parses_create_with_volume_scoped_file_ids_and_cursor() {
        let batch = parse_usn_read_buffer(
            &volume(),
            77,
            &read_buffer(&[v2_record(11, 3, 20, USN_REASON_FILE_CREATE, "new.txt")]),
        )
        .unwrap();
        assert_eq!(batch.next_usn, 123);
        assert_eq!(batch.changes.len(), 1);
        let change = &batch.changes[0];
        assert_eq!(change.journal_id, 77);
        assert_eq!(change.usn, 20);
        assert_eq!(change.name_lossy(), "new.txt");
        assert_eq!(
            change.file_id.value,
            VolumeFileIdValue::V2(11_u64.to_le_bytes())
        );
        let events = change.to_activity_events();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].operation, FileOperation::Created);
        assert_eq!(events[0].source, FileActivitySource::UsnJournal);
        assert_eq!(events[0].process_id, None);
    }

    #[test]
    fn parses_rename_old_and_new_records_without_pairing_them() {
        let old = v2_record(11, 3, 20, USN_REASON_RENAME_OLD_NAME, "before.txt");
        let new = v2_record(11, 9, 21, USN_REASON_RENAME_NEW_NAME, "after.txt");
        let batch = parse_usn_read_buffer(&volume(), 77, &read_buffer(&[old, new])).unwrap();
        assert_eq!(batch.changes.len(), 2);
        assert_eq!(batch.changes[0].name_lossy(), "before.txt");
        assert_eq!(batch.changes[1].name_lossy(), "after.txt");
        assert_ne!(
            batch.changes[0].parent_file_id,
            batch.changes[1].parent_file_id
        );
        assert!(
            batch
                .changes
                .iter()
                .all(|change| change.to_activity_events()[0].operation == FileOperation::Renamed)
        );
    }

    #[test]
    fn delete_maps_to_delete_and_data_reasons_never_become_read_audit() {
        let delete = v2_record(11, 3, 20, USN_REASON_FILE_DELETE, "gone.txt");
        let content = v2_record(12, 3, 21, USN_REASON_DATA_OVERWRITE, "edited.txt");
        let batch = parse_usn_read_buffer(&volume(), 77, &read_buffer(&[delete, content])).unwrap();
        assert_eq!(
            batch.changes[0].to_activity_events()[0].operation,
            FileOperation::Deleted
        );
        assert_eq!(
            batch.changes[1].to_activity_events()[0].operation,
            FileOperation::ContentDataChanged
        );
        assert!(
            !batch.changes[1]
                .to_activity_events()
                .iter()
                .any(|event| matches!(
                    event.operation,
                    FileOperation::Read | FileOperation::Written
                ))
        );
    }

    #[test]
    fn multiple_usn_reason_categories_are_not_collapsed_to_one_operation() {
        let reason_bits =
            USN_REASON_FILE_CREATE | USN_REASON_DATA_EXTEND | USN_REASON_BASIC_INFO_CHANGE;
        let combined = v2_record(11, 3, 20, reason_bits, "new-and-updated.txt");
        let batch = parse_usn_read_buffer(&volume(), 77, &read_buffer(&[combined])).unwrap();
        let event = &batch.changes[0].to_activity_events()[0];
        assert_eq!(event.operation, FileOperation::MultipleChangeReasons);
        assert_eq!(event.usn_change.as_ref().unwrap().reason_bits, reason_bits);
    }

    #[test]
    fn parses_v3_ids_and_preserves_unknown_reason_bits() {
        let batch = parse_usn_read_buffer(
            &volume(),
            88,
            &read_buffer(&[v3_record([1; 16], [2; 16], 0x4000_0000, "x")]),
        )
        .unwrap();
        let change = &batch.changes[0];
        assert_eq!(change.file_id.value, VolumeFileIdValue::V3([1; 16]));
        assert_eq!(change.unknown_reason_bits(), 0x4000_0000);
        assert_eq!(
            change.to_activity_events()[0].operation,
            FileOperation::Unknown
        );
    }

    #[test]
    fn malformed_or_truncated_records_are_reported() {
        assert!(matches!(
            parse_usn_read_buffer(&volume(), 1, &[0; 7]),
            Err(UsnParseError::MissingNextUsnHeader { .. })
        ));
        let mut truncated = 0_i64.to_le_bytes().to_vec();
        truncated.extend_from_slice(&[1, 2, 3, 4]);
        assert!(matches!(
            parse_usn_read_buffer(&volume(), 1, &truncated),
            Err(UsnParseError::TruncatedRecordHeader { .. })
        ));
        let mut invalid_length = 0_i64.to_le_bytes().to_vec();
        invalid_length.extend_from_slice(&7_u32.to_le_bytes());
        invalid_length.extend_from_slice(&2_u16.to_le_bytes());
        invalid_length.extend_from_slice(&0_u16.to_le_bytes());
        assert!(matches!(
            parse_usn_read_buffer(&volume(), 1, &invalid_length),
            Err(UsnParseError::InvalidRecordLength { .. })
        ));
    }

    #[test]
    fn unsupported_record_version_is_reported() {
        let mut record = vec![0; 8];
        record[0..4].copy_from_slice(&8_u32.to_le_bytes());
        record[4..6].copy_from_slice(&4_u16.to_le_bytes());
        let error = parse_usn_read_buffer(&volume(), 1, &read_buffer(&[record])).unwrap_err();
        assert!(matches!(
            error,
            UsnParseError::UnsupportedRecordVersion { major: 4, .. }
        ));
    }

    #[test]
    fn duplicate_semantic_records_are_not_deduplicated() {
        let record = v2_record(11, 3, 20, USN_REASON_FILE_CREATE, "same.txt");
        let batch =
            parse_usn_read_buffer(&volume(), 77, &read_buffer(&[record.clone(), record])).unwrap();
        assert_eq!(batch.changes.len(), 2);
        assert_eq!(
            batch
                .changes
                .iter()
                .map(|change| change.to_activity_events().len())
                .sum::<usize>(),
            2
        );
    }

    #[test]
    fn kernel_object_and_volume_file_id_are_distinct_identities() {
        let kernel = FileIdentity::KernelFileObject(KernelFileObject {
            session_id: "trace-a".to_owned(),
            object_key: 11,
        });
        let volume_id = FileIdentity::VolumeFileId(VolumeFileId {
            volume: volume(),
            value: VolumeFileIdValue::V2(11_u64.to_le_bytes()),
        });
        assert_ne!(kernel, volume_id);
    }
}
