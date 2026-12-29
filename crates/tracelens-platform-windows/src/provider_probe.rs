use std::io;
use std::mem::{offset_of, size_of};
use std::slice;

use windows::Win32::System::Diagnostics::Etw::{
    PROVIDER_ENUMERATION_INFO, TRACE_PROVIDER_INFO, TdhEnumerateProviders,
};
use windows::core::GUID;

const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

/// Check the registered ETW provider catalog without starting a trace session.
/// Registration does not establish that the current token may enable a provider.
pub fn etw_provider_registered(provider_id: u128) -> io::Result<bool> {
    let mut buffer_size = 0_u32;
    // SAFETY: A null buffer is the documented sizing query. `buffer_size` is a valid output.
    let sizing_status = unsafe { TdhEnumerateProviders(None, &mut buffer_size) };
    if sizing_status != ERROR_INSUFFICIENT_BUFFER || buffer_size == 0 {
        return Err(io::Error::from_raw_os_error(sizing_status as i32));
    }

    for _ in 0..3 {
        let words = (buffer_size as usize).div_ceil(size_of::<u64>());
        let mut storage = vec![0_u64; words];
        let buffer = storage.as_mut_ptr().cast::<PROVIDER_ENUMERATION_INFO>();
        let mut returned_size = buffer_size;
        // SAFETY: `storage` is aligned and allocated to the byte count returned by TDH.
        let status = unsafe { TdhEnumerateProviders(Some(buffer), &mut returned_size) };
        if status == ERROR_INSUFFICIENT_BUFFER {
            buffer_size = returned_size;
            continue;
        }
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }

        // SAFETY: TDH initialized the header and reports how many provider records follow.
        let provider_count = unsafe { (*buffer).NumberOfProviders } as usize;
        let entries_offset = offset_of!(PROVIDER_ENUMERATION_INFO, TraceProviderInfoArray);
        let entries_bytes = provider_count
            .checked_mul(size_of::<TRACE_PROVIDER_INFO>())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "provider count overflow"))?;
        if entries_offset.saturating_add(entries_bytes) > returned_size as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "TDH provider enumeration returned a truncated provider list",
            ));
        }
        // SAFETY: The validated buffer range contains exactly `provider_count` provider records.
        let entries = unsafe {
            slice::from_raw_parts(
                storage
                    .as_ptr()
                    .cast::<u8>()
                    .add(entries_offset)
                    .cast::<TRACE_PROVIDER_INFO>(),
                provider_count,
            )
        };
        let requested = GUID::from_u128(provider_id);
        return Ok(entries.iter().any(|entry| entry.ProviderGuid == requested));
    }

    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "ETW provider catalog changed repeatedly while being enumerated",
    ))
}

#[cfg(test)]
mod tests {
    use super::etw_provider_registered;

    #[test]
    fn provider_catalog_query_is_read_only_and_returns_a_boolean() {
        let registered = etw_provider_registered(0x22fb_2cd6_0e7b_422b_a0c7_2fad_1fd0_e716)
            .expect("query registered Kernel Process provider");
        assert!(registered);
    }
}
