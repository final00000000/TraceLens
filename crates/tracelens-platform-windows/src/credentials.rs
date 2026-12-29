use std::io;
use std::ptr;
use std::slice;

use windows::Win32::Security::Credentials::{
    CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC, CREDENTIALW, CredDeleteW, CredFree, CredReadW,
    CredWriteW,
};
use windows::core::{PCWSTR, PWSTR};

const MAX_CREDENTIAL_BLOB_BYTES: usize = 2_560;
const ERROR_NOT_FOUND_CODE: u32 = 1_168;

/// Store a provider API key as a generic credential for the current Windows user.
pub fn store_ai_api_key(provider_id: &str, api_key: &str) -> io::Result<()> {
    validate_provider_id(provider_id)?;
    if api_key.is_empty()
        || api_key.len() > MAX_CREDENTIAL_BLOB_BYTES
        || api_key.chars().any(char::is_control)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "API key is empty, contains control characters, or exceeds the credential size limit",
        ));
    }
    let target = credential_target(provider_id);
    let target_wide = wide_null_terminated(&target);
    let api_key_bytes = api_key.as_bytes();
    let credential = CREDENTIALW {
        Type: CRED_TYPE_GENERIC,
        TargetName: PWSTR(target_wide.as_ptr() as *mut u16),
        CredentialBlobSize: api_key_bytes.len() as u32,
        CredentialBlob: api_key_bytes.as_ptr() as *mut u8,
        Persist: CRED_PERSIST_LOCAL_MACHINE,
        ..CREDENTIALW::default()
    };
    // SAFETY: `credential` and both backing buffers remain valid for the call.
    // Credential Manager copies the value before returning.
    unsafe { CredWriteW(&credential, 0) }.map_err(to_io_error)
}

/// Read a provider API key and release the Credential Manager allocation on all paths.
pub fn load_ai_api_key(provider_id: &str) -> io::Result<Option<String>> {
    validate_provider_id(provider_id)?;
    let target = credential_target(provider_id);
    let target_wide = wide_null_terminated(&target);
    let mut credential = ptr::null_mut();
    // SAFETY: `target_wide` is NUL terminated and `credential` is a valid output location.
    if let Err(error) = unsafe {
        CredReadW(
            PCWSTR(target_wide.as_ptr()),
            CRED_TYPE_GENERIC,
            None,
            &mut credential,
        )
    } {
        if windows_error_code(&error) == Some(ERROR_NOT_FOUND_CODE) {
            return Ok(None);
        }
        return Err(to_io_error(error));
    }
    if credential.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Credential Manager returned a null credential",
        ));
    }
    let allocation = CredentialAllocation(credential);
    // SAFETY: `CredReadW` initialized the returned CREDENTIALW allocation.
    let stored = unsafe { &*allocation.0 };
    let size = stored.CredentialBlobSize as usize;
    if size == 0 || size > MAX_CREDENTIAL_BLOB_BYTES || stored.CredentialBlob.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "stored provider credential has an invalid size",
        ));
    }
    // SAFETY: the blob is owned by the Credential Manager allocation and has the validated length.
    let bytes = unsafe { slice::from_raw_parts(stored.CredentialBlob, size) };
    let api_key = std::str::from_utf8(bytes).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "stored provider credential is not UTF-8",
        )
    })?;
    Ok(Some(api_key.to_owned()))
}

/// Delete a provider API key. Missing credentials are treated as already deleted.
pub fn delete_ai_api_key(provider_id: &str) -> io::Result<()> {
    validate_provider_id(provider_id)?;
    let target = credential_target(provider_id);
    let target_wide = wide_null_terminated(&target);
    // SAFETY: `target_wide` is NUL terminated for the duration of the call.
    match unsafe { CredDeleteW(PCWSTR(target_wide.as_ptr()), CRED_TYPE_GENERIC, None) } {
        Ok(()) => Ok(()),
        Err(error) if windows_error_code(&error) == Some(ERROR_NOT_FOUND_CODE) => Ok(()),
        Err(error) => Err(to_io_error(error)),
    }
}

struct CredentialAllocation(*mut CREDENTIALW);

impl Drop for CredentialAllocation {
    fn drop(&mut self) {
        // SAFETY: this allocation came from a successful CredReadW call and is freed once.
        unsafe { CredFree(self.0.cast()) };
    }
}

fn validate_provider_id(provider_id: &str) -> io::Result<()> {
    if provider_id.is_empty()
        || provider_id.len() > 64
        || !provider_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "provider ID must be 1-64 ASCII letters, digits, dots, underscores, or hyphens",
        ));
    }
    Ok(())
}

fn credential_target(provider_id: &str) -> String {
    format!("TraceLens:AI:{provider_id}")
}

fn wide_null_terminated(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(Some(0)).collect()
}

fn windows_error_code(error: &windows::core::Error) -> Option<u32> {
    let code = error.code().0 as u32;
    (code & 0xffff_0000 == 0x8007_0000).then_some(code & 0x0000_ffff)
}

fn to_io_error(error: windows::core::Error) -> io::Error {
    let code = error.code().0 as u32;
    match windows_error_code(&error) {
        Some(code) => io::Error::from_raw_os_error(code as i32),
        None => io::Error::other(format!(
            "Windows Credential Manager failed with HRESULT 0x{code:08X}"
        )),
    }
}

#[cfg(test)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::{delete_ai_api_key, load_ai_api_key, store_ai_api_key};

    struct CredentialCleanup(String);

    impl Drop for CredentialCleanup {
        fn drop(&mut self) {
            let _ = delete_ai_api_key(&self.0);
        }
    }

    #[test]
    fn credential_manager_round_trip_uses_a_temporary_test_target() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let provider_id = format!("test-{}-{unique}", std::process::id());
        let _cleanup = CredentialCleanup(provider_id.clone());
        let test_secret = "tracelens-test-credential-not-an-api-key";
        store_ai_api_key(&provider_id, test_secret).unwrap();
        assert_eq!(
            load_ai_api_key(&provider_id).unwrap().as_deref(),
            Some(test_secret)
        );
        delete_ai_api_key(&provider_id).unwrap();
        assert_eq!(load_ai_api_key(&provider_id).unwrap(), None);
    }

    #[test]
    fn rejects_oversized_and_invalid_credentials_before_windows_calls() {
        assert!(store_ai_api_key("fixture", &"x".repeat(2_561)).is_err());
        assert!(store_ai_api_key("bad/provider", "test").is_err());
    }
}
