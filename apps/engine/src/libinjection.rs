use std::{ffi::c_char, os::raw::c_int};

unsafe extern "C" {
    fn waf_libinjection_is_sqli(input: *const c_char, length: usize) -> c_int;
}

pub fn is_sqli(input: &[u8]) -> Result<bool, ()> {
    let result = unsafe { waf_libinjection_is_sqli(input.as_ptr().cast(), input.len()) };
    match result {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(()),
    }
}
