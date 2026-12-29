//! Read-only NTFS change-journal access. This module never creates, deletes, or
//! resets a system journal.

use std::ffi::c_void;
use std::io;
use std::mem::size_of;

use tracelens_filesystem::{ParsedUsnBatch, UsnChange, VolumeIdentity, parse_usn_read_buffer};
use windows::Win32::Foundation::{CloseHandle, GENERIC_READ, HANDLE, INVALID_HANDLE_VALUE};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, GetLogicalDriveStringsW,
    GetVolumeInformationW, GetVolumeNameForVolumeMountPointW, OPEN_EXISTING,
};
use windows::Win32::System::IO::DeviceIoControl;
use windows::Win32::System::Ioctl::{
    FSCTL_QUERY_USN_JOURNAL, FSCTL_READ_USN_JOURNAL, READ_USN_JOURNAL_DATA_V0, USN_JOURNAL_DATA_V0,
};
use windows::core::PCWSTR;

const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_INVALID_FUNCTION: u32 = 1;
const ERROR_NOT_SUPPORTED: u32 = 50;
const ERROR_JOURNAL_NOT_ACTIVE: u32 = 1179;
const ERROR_JOURNAL_ENTRY_DELETED: u32 = 1181;
const MIN_READ_BUFFER_BYTES: usize = 4096;
const MAX_READ_BUFFER_BYTES: usize = 8 * 1024 * 1024;

/// Filesystem state for one locally mounted drive-letter volume.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsnVolumeInfo {
    pub root: String,
    pub label: String,
    pub filesystem: String,
    pub volume_identity: Option<VolumeIdentity>,
}

/// Current read-only snapshot returned by `FSCTL_QUERY_USN_JOURNAL`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsnJournalInfo {
    pub volume: UsnVolumeInfo,
    pub journal_id: u64,
    pub first_usn: i64,
    pub next_usn: i64,
    pub lowest_valid_usn: i64,
    pub max_usn: i64,
    pub maximum_size: u64,
    pub allocation_delta: u64,
}

/// One bounded response from `FSCTL_READ_USN_JOURNAL`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsnJournalBatch {
    pub journal_id: u64,
    pub next_usn: i64,
    pub changes: Vec<UsnChange>,
}

/// Journal state/continuity failures have explicit categories for UI and recovery.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UsnJournalErrorKind {
    InvalidVolume,
    UnsupportedFileSystem,
    JournalNotPresent,
    JournalRecreated,
    CursorExpired,
    AccessDenied,
    UnsupportedOperation,
    Io,
    Parse,
}

#[derive(Debug)]
pub struct UsnJournalError {
    pub kind: UsnJournalErrorKind,
    pub message: String,
    source: Option<io::Error>,
}

impl UsnJournalError {
    fn new(kind: UsnJournalErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            source: None,
        }
    }

    fn from_windows(context: &str, error: windows::core::Error) -> Self {
        let code = error.code().0 as u32;
        let win32 = if code & 0xffff_0000 == 0x8007_0000 {
            code & 0xffff
        } else {
            code
        };
        let kind = match win32 {
            ERROR_ACCESS_DENIED => UsnJournalErrorKind::AccessDenied,
            ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED => {
                UsnJournalErrorKind::UnsupportedOperation
            }
            ERROR_JOURNAL_NOT_ACTIVE => UsnJournalErrorKind::JournalNotPresent,
            ERROR_JOURNAL_ENTRY_DELETED => UsnJournalErrorKind::CursorExpired,
            _ => UsnJournalErrorKind::Io,
        };
        Self {
            kind,
            message: format!("{context}: {error}"),
            source: Some(io::Error::from_raw_os_error(win32 as i32)),
        }
    }
}

impl std::fmt::Display for UsnJournalError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for UsnJournalError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_ref()
            .map(|error| error as &(dyn std::error::Error + 'static))
    }
}

/// Enumerate mounted drive-letter volumes and report their detected filesystem.
/// Unsupported and non-NTFS volumes remain visible to callers.
pub fn list_usn_volumes() -> Result<Vec<UsnVolumeInfo>, UsnJournalError> {
    let mut buffer = vec![0_u16; 32 * 1024];
    // SAFETY: the slice is writable for the duration of the Windows API call.
    let length = unsafe { GetLogicalDriveStringsW(Some(&mut buffer)) } as usize;
    if length == 0 || length >= buffer.len() {
        return Err(UsnJournalError::from_windows(
            "enumerate logical drive roots",
            windows::core::Error::from_win32(),
        ));
    }

    let mut volumes = Vec::new();
    let mut start = 0;
    while start < length {
        let Some(relative_end) = buffer[start..length].iter().position(|unit| *unit == 0) else {
            break;
        };
        if relative_end == 0 {
            break;
        }
        let root = String::from_utf16_lossy(&buffer[start..start + relative_end]);
        start += relative_end + 1;
        let mut label = vec![0_u16; 256];
        let mut filesystem = vec![0_u16; 64];
        let mut serial = 0_u32;
        // SAFETY: all input/output buffers are valid UTF-16 and outlive the call.
        let detected = unsafe {
            GetVolumeInformationW(
                PCWSTR(wide_null(&root).as_ptr()),
                Some(&mut label),
                Some(&mut serial),
                None,
                None,
                Some(&mut filesystem),
            )
        };
        let (label, filesystem) = match detected {
            Ok(()) => (from_wide(&label), from_wide(&filesystem)),
            Err(_) => (String::new(), String::from("unavailable")),
        };
        let volume_identity = volume_identity_for_root(&root).ok();
        volumes.push(UsnVolumeInfo {
            root,
            label,
            filesystem,
            volume_identity,
        });
    }
    Ok(volumes)
}

/// Query journal identity and bounds. Only NTFS volumes support this API.
pub fn query_usn_journal(root: &str) -> Result<UsnJournalInfo, UsnJournalError> {
    let volume = inspect_volume(root)?;
    if !volume.filesystem.eq_ignore_ascii_case("NTFS") {
        return Err(UsnJournalError::new(
            UsnJournalErrorKind::UnsupportedFileSystem,
            format!("{} uses {}, not NTFS", volume.root, volume.filesystem),
        ));
    }
    let identity = volume.volume_identity.as_ref().ok_or_else(|| {
        UsnJournalError::new(
            UsnJournalErrorKind::InvalidVolume,
            format!(
                "could not obtain a stable volume identity for {}",
                volume.root
            ),
        )
    })?;
    let handle = open_volume(&volume.root)?;
    let mut journal = USN_JOURNAL_DATA_V0::default();
    let mut returned = 0_u32;
    // SAFETY: `journal` is writable for the reported output size and the handle is live.
    unsafe {
        DeviceIoControl(
            handle.0,
            FSCTL_QUERY_USN_JOURNAL,
            None,
            0,
            Some((&mut journal as *mut USN_JOURNAL_DATA_V0).cast::<c_void>()),
            size_of::<USN_JOURNAL_DATA_V0>() as u32,
            Some(&mut returned),
            None,
        )
    }
    .map_err(|error| UsnJournalError::from_windows("query NTFS USN journal", error))?;
    if returned < size_of::<USN_JOURNAL_DATA_V0>() as u32 {
        return Err(UsnJournalError::new(
            UsnJournalErrorKind::Io,
            format!("FSCTL_QUERY_USN_JOURNAL returned only {returned} bytes"),
        ));
    }
    let _ = identity;
    Ok(UsnJournalInfo {
        volume,
        journal_id: journal.UsnJournalID,
        first_usn: journal.FirstUsn,
        next_usn: journal.NextUsn,
        lowest_valid_usn: journal.LowestValidUsn,
        max_usn: journal.MaxUsn,
        maximum_size: journal.MaximumSize,
        allocation_delta: journal.AllocationDelta,
    })
}

/// Read one bounded, non-blocking incremental journal batch.
pub fn read_usn_journal(
    root: &str,
    expected_journal_id: u64,
    start_usn: i64,
    max_buffer_bytes: usize,
) -> Result<UsnJournalBatch, UsnJournalError> {
    let info = query_usn_journal(root)?;
    if info.journal_id != expected_journal_id {
        return Err(UsnJournalError::new(
            UsnJournalErrorKind::JournalRecreated,
            format!(
                "USN journal ID changed for {} from {expected_journal_id} to {}",
                info.volume.root, info.journal_id
            ),
        ));
    }
    if start_usn < info.first_usn {
        return Err(UsnJournalError::new(
            UsnJournalErrorKind::CursorExpired,
            format!(
                "saved USN {start_usn} precedes the oldest retained USN {} on {}",
                info.first_usn, info.volume.root
            ),
        ));
    }
    let volume_identity = info.volume.volume_identity.clone().ok_or_else(|| {
        UsnJournalError::new(
            UsnJournalErrorKind::InvalidVolume,
            format!("{} has no stable volume identity", info.volume.root),
        )
    })?;
    let handle = open_volume(&info.volume.root)?;
    let input = READ_USN_JOURNAL_DATA_V0 {
        StartUsn: start_usn,
        ReasonMask: u32::MAX,
        ReturnOnlyOnClose: 0,
        Timeout: 0,
        BytesToWaitFor: 0,
        UsnJournalID: expected_journal_id,
    };
    let capacity = max_buffer_bytes.clamp(MIN_READ_BUFFER_BYTES, MAX_READ_BUFFER_BYTES);
    let mut output = vec![0_u8; capacity];
    let mut returned = 0_u32;
    // SAFETY: input and output slices remain valid and non-overlapping for this synchronous call.
    unsafe {
        DeviceIoControl(
            handle.0,
            FSCTL_READ_USN_JOURNAL,
            Some((&input as *const READ_USN_JOURNAL_DATA_V0).cast::<c_void>()),
            size_of::<READ_USN_JOURNAL_DATA_V0>() as u32,
            Some(output.as_mut_ptr().cast::<c_void>()),
            output.len() as u32,
            Some(&mut returned),
            None,
        )
    }
    .map_err(|error| UsnJournalError::from_windows("read NTFS USN journal", error))?;
    output.truncate(returned as usize);
    let ParsedUsnBatch { next_usn, changes } =
        parse_usn_read_buffer(&volume_identity, expected_journal_id, &output).map_err(|error| {
            UsnJournalError::new(
                UsnJournalErrorKind::Parse,
                format!("parse USN journal response: {error}"),
            )
        })?;
    if next_usn < start_usn {
        return Err(UsnJournalError::new(
            UsnJournalErrorKind::Io,
            format!("USN cursor moved backwards from {start_usn} to {next_usn}"),
        ));
    }
    Ok(UsnJournalBatch {
        journal_id: expected_journal_id,
        next_usn,
        changes,
    })
}

fn inspect_volume(root: &str) -> Result<UsnVolumeInfo, UsnJournalError> {
    let normalized = normalize_drive_root(root)?;
    let mut label = vec![0_u16; 256];
    let mut filesystem = vec![0_u16; 64];
    // SAFETY: path and output buffers remain valid for the call.
    unsafe {
        GetVolumeInformationW(
            PCWSTR(wide_null(&normalized).as_ptr()),
            Some(&mut label),
            None,
            None,
            None,
            Some(&mut filesystem),
        )
    }
    .map_err(|error| UsnJournalError::from_windows("inspect volume filesystem", error))?;
    let volume_identity = volume_identity_for_root(&normalized)?;
    Ok(UsnVolumeInfo {
        root: normalized,
        label: from_wide(&label),
        filesystem: from_wide(&filesystem),
        volume_identity: Some(volume_identity),
    })
}

fn volume_identity_for_root(root: &str) -> Result<VolumeIdentity, UsnJournalError> {
    let normalized = normalize_drive_root(root)?;
    let mut name = vec![0_u16; 128];
    // SAFETY: input is a NUL-terminated root and output has sufficient capacity.
    unsafe {
        GetVolumeNameForVolumeMountPointW(PCWSTR(wide_null(&normalized).as_ptr()), &mut name)
    }
    .map_err(|error| UsnJournalError::from_windows("resolve volume GUID path", error))?;
    Ok(VolumeIdentity::new(from_wide(&name)))
}

fn open_volume(root: &str) -> Result<OwnedVolumeHandle, UsnJournalError> {
    let normalized = normalize_drive_root(root)?;
    let device = format!("\\\\.\\{}", normalized.trim_end_matches(['\\', '/']));
    let wide = wide_null(&device);
    // SAFETY: `wide` is NUL-terminated and remains alive through CreateFileW.
    let handle = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            GENERIC_READ.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            Default::default(),
            None,
        )
    }
    .map_err(|error| UsnJournalError::from_windows("open volume for read-only USN query", error))?;
    if handle == INVALID_HANDLE_VALUE || handle.is_invalid() {
        return Err(UsnJournalError::new(
            UsnJournalErrorKind::Io,
            format!("CreateFileW returned an invalid volume handle for {normalized}"),
        ));
    }
    Ok(OwnedVolumeHandle(handle))
}

fn normalize_drive_root(root: &str) -> Result<String, UsnJournalError> {
    let root = root.trim();
    let bytes = root.as_bytes();
    if bytes.len() < 2 || bytes[1] != b':' || !bytes[0].is_ascii_alphabetic() {
        return Err(UsnJournalError::new(
            UsnJournalErrorKind::InvalidVolume,
            "USN APIs currently accept a local drive root such as C:\\",
        ));
    }
    if root.len() > 3 || (root.len() == 3 && !root.ends_with(['\\', '/'])) {
        return Err(UsnJournalError::new(
            UsnJournalErrorKind::InvalidVolume,
            "USN APIs require a drive root, not a directory path",
        ));
    }
    Ok(format!("{}:\\", (bytes[0] as char).to_ascii_uppercase()))
}

fn wide_null(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(Some(0)).collect()
}

fn from_wide(value: &[u16]) -> String {
    let end = value
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(value.len());
    String::from_utf16_lossy(&value[..end])
}

struct OwnedVolumeHandle(HANDLE);

impl Drop for OwnedVolumeHandle {
    fn drop(&mut self) {
        // SAFETY: this RAII wrapper owns a valid handle returned by CreateFileW.
        let _ = unsafe { CloseHandle(self.0) };
    }
}

/// Non-Windows callers receive a useful, typed unsupported-source error.
#[cfg(not(windows))]
pub fn list_usn_volumes() -> Result<Vec<UsnVolumeInfo>, UsnJournalError> {
    Err(UsnJournalError::new(
        UsnJournalErrorKind::UnsupportedOperation,
        "NTFS USN journal access is available only on Windows",
    ))
}

#[cfg(not(windows))]
pub fn query_usn_journal(_root: &str) -> Result<UsnJournalInfo, UsnJournalError> {
    Err(UsnJournalError::new(
        UsnJournalErrorKind::UnsupportedOperation,
        "NTFS USN journal access is available only on Windows",
    ))
}

#[cfg(not(windows))]
pub fn read_usn_journal(
    _root: &str,
    _expected_journal_id: u64,
    _start_usn: i64,
    _max_buffer_bytes: usize,
) -> Result<UsnJournalBatch, UsnJournalError> {
    Err(UsnJournalError::new(
        UsnJournalErrorKind::UnsupportedOperation,
        "NTFS USN journal access is available only on Windows",
    ))
}

#[cfg(test)]
mod tests {
    use super::normalize_drive_root;

    #[test]
    fn validates_and_normalizes_drive_roots() {
        assert_eq!(normalize_drive_root("c:").unwrap(), "C:\\");
        assert_eq!(normalize_drive_root("C:\\").unwrap(), "C:\\");
        assert!(normalize_drive_root("C:\\Windows").is_err());
        assert!(normalize_drive_root("\\\\server\\share").is_err());
    }
}
