use std::io;
use std::mem::size_of;

use windows::Wdk::System::SystemServices::RtlGetVersion;
use windows::Win32::System::SystemInformation::{GetNativeSystemInfo, OSVERSIONINFOW, SYSTEM_INFO};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsEnvironmentInfo {
    pub major_version: u32,
    pub minor_version: u32,
    pub build_number: u32,
    pub native_architecture: String,
}

/// Read the host Windows version and native processor architecture. The API
/// call is isolated here so callers can run it on a background worker.
pub fn windows_environment_info() -> io::Result<WindowsEnvironmentInfo> {
    let mut version = OSVERSIONINFOW {
        dwOSVersionInfoSize: size_of::<OSVERSIONINFOW>() as u32,
        ..OSVERSIONINFOW::default()
    };
    // SAFETY: `version` is initialized and writable for the documented structure size.
    let status = unsafe { RtlGetVersion(&mut version) };
    if status.0 != 0 {
        return Err(io::Error::from_raw_os_error(status.0));
    }

    let mut system = SYSTEM_INFO::default();
    // SAFETY: `system` is a valid output structure for the synchronous API call.
    unsafe { GetNativeSystemInfo(&mut system) };
    // SAFETY: GetNativeSystemInfo initialized the SYSTEM_INFO union before this read.
    let architecture_code = unsafe { system.Anonymous.Anonymous.wProcessorArchitecture.0 };
    let native_architecture = match architecture_code {
        0 => "x86",
        9 => "x64",
        12 => "ARM64",
        5 => "ARM",
        6 => "Itanium",
        other => {
            return Err(io::Error::other(format!(
                "unknown native processor architecture code {other}"
            )));
        }
    };
    Ok(WindowsEnvironmentInfo {
        major_version: version.dwMajorVersion,
        minor_version: version.dwMinorVersion,
        build_number: version.dwBuildNumber,
        native_architecture: native_architecture.to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::windows_environment_info;

    #[test]
    fn reads_the_real_windows_environment() {
        let info = windows_environment_info().expect("Windows version query should succeed");
        assert!(info.major_version >= 10);
        assert!(info.build_number > 0);
        assert!(matches!(
            info.native_architecture.as_str(),
            "x64" | "ARM64" | "x86" | "ARM" | "Itanium"
        ));
    }
}
