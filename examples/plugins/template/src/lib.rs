#![no_std]

use core::panic::PanicInfo;

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

#[no_mangle]
pub extern "C" fn tracelens_abi_version() -> i32 {
    65_536
}

#[no_mangle]
pub extern "C" fn tracelens_run_rule(
    _input_ptr: i32,
    _input_len: i32,
    output_ptr: i32,
    output_capacity: i32,
) -> i32 {
    // Replace this empty result with a parser over host-authorized JSON.
    // Keep evidence references tied to IDs present in that input.
    const OUTPUT: &[u8] = br#"{"findings":[]}"#;
    if output_capacity < OUTPUT.len() as i32 {
        return -1;
    }
    unsafe {
        core::ptr::copy_nonoverlapping(OUTPUT.as_ptr(), output_ptr as *mut u8, OUTPUT.len());
    }
    OUTPUT.len() as i32
}
