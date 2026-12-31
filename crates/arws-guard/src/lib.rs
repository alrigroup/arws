use std::ffi::{c_char, c_int};

mod validator;

pub use validator::{parse_content_length, validate_path_query};

/// C FFI: Validate HTTP request path and optional query string.
///
/// Returns `1` if valid, `0` if rejected.
///
/// # Safety
/// - `path` must be valid for reads of `path_len` bytes when non-null.
/// - `query` must be valid for reads of `query_len` bytes when non-null.
#[no_mangle]
pub unsafe extern "C" fn arws_guard_validate_path_query(
    path: *const c_char,
    path_len: usize,
    query: *const c_char,
    query_len: usize,
) -> c_int {
    if path.is_null() || path_len == 0 {
        return 0;
    }
    if query.is_null() && query_len > 0 {
        return 0;
    }

    // SAFETY: Caller guarantees valid pointers for the given lengths; null checks performed above.
    let path_bytes = unsafe { std::slice::from_raw_parts(path.cast::<u8>(), path_len) };
    let query_bytes = if query.is_null() || query_len == 0 {
        None
    } else {
        Some(unsafe { std::slice::from_raw_parts(query.cast::<u8>(), query_len) })
    };

    c_int::from(validator::validate_path_query(path_bytes, query_bytes))
}

/// C FFI: Strictly parse base-10 `Content-Length` with overflow protection.
///
/// Returns `0` on success (storing the parsed value into `*out`), or `-1` on error.
///
/// # Safety
/// - `val` must be valid for reads of `val_len` bytes when non-null.
/// - `out` must be a valid writable pointer to `u64` when non-null.
#[no_mangle]
pub unsafe extern "C" fn arws_guard_parse_content_length(
    val: *const c_char,
    val_len: usize,
    out: *mut u64,
) -> c_int {
    if val.is_null() || val_len == 0 || out.is_null() {
        return -1;
    }

    // SAFETY: Caller guarantees valid pointers; null and non-empty checks performed above.
    let bytes = unsafe { std::slice::from_raw_parts(val.cast::<u8>(), val_len) };
    match validator::parse_content_length(bytes) {
        Some(n) => {
            unsafe {
                *out = n;
            }
            0
        }
        None => -1,
    }
}
