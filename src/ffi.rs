use crate::node::{decrypt_message, encrypt_message};
use libc::{c_char, c_int, c_uchar, size_t};
use std::ffi::{CStr, CString};
use std::ptr;
use std::slice;

#[repr(C)]
pub struct IdreBuffer {
    pub data: *mut c_uchar,
    pub len: size_t,
}

#[repr(C)]
pub struct IdreDecryptResult {
    pub message: *mut c_char,
    pub tag: *mut c_uchar,
    pub tag_len: size_t,
    pub success: c_int,
}

/// Helper to free allocated IdreBuffer memory from C
#[no_mangle]
pub extern "C" fn idre_free_buffer(buf: IdreBuffer) {
    if !buf.data.is_null() {
        unsafe {
            let _ = Vec::from_raw_parts(buf.data, buf.len, buf.len);
        }
    }
}

/// Helper to free allocated IdreDecryptResult memory from C
#[no_mangle]
pub extern "C" fn idre_free_decrypt_result(res: IdreDecryptResult) {
    if !res.message.is_null() {
        unsafe {
            let _ = CString::from_raw(res.message);
        }
    }
    if !res.tag.is_null() {
        unsafe {
            let _ = Vec::from_raw_parts(res.tag, res.tag_len, res.tag_len);
        }
    }
}

/// Encrypts a message using the IDRE stream cipher and constant-size framing.
/// Returns an `IdreBuffer` containing the framed payload bytes. A length of 0 indicates failure.
/// The caller is responsible for calling `idre_free_buffer` on the returned struct.
#[no_mangle]
pub extern "C" fn idre_encrypt_message(
    message: *const c_char,
    bits_data: *const c_uchar,
    bits_len: size_t,
    session_id: *const c_char,
    nonce: u64,
    ephemeral_salt: u32,
    pad_bytes: size_t,
    aad_data: *const c_uchar,
    aad_len: size_t,
) -> IdreBuffer {
    if message.is_null() || bits_data.is_null() || session_id.is_null() {
        return IdreBuffer {
            data: ptr::null_mut(),
            len: 0,
        };
    }

    let msg_c_str = unsafe { CStr::from_ptr(message) };
    let msg_str = match msg_c_str.to_str() {
        Ok(s) => s,
        Err(_) => {
            return IdreBuffer {
                data: ptr::null_mut(),
                len: 0,
            };
        }
    };

    let session_c_str = unsafe { CStr::from_ptr(session_id) };
    let session_str = match session_c_str.to_str() {
        Ok(s) => s,
        Err(_) => {
            return IdreBuffer {
                data: ptr::null_mut(),
                len: 0,
            };
        }
    };

    let bits = unsafe { slice::from_raw_parts(bits_data, bits_len) };

    let aad = if !aad_data.is_null() && aad_len > 0 {
        unsafe { slice::from_raw_parts(aad_data, aad_len) }
    } else {
        &[]
    };

    match encrypt_message(
        msg_str,
        bits,
        session_str,
        nonce,
        ephemeral_salt,
        pad_bytes,
        aad,
    ) {
        Ok((mut framed, _tag)) => {
            framed.shrink_to_fit();
            let ptr = framed.as_mut_ptr();
            let len = framed.len();
            std::mem::forget(framed);

            IdreBuffer { data: ptr, len }
        }
        Err(_) => IdreBuffer {
            data: ptr::null_mut(),
            len: 0,
        },
    }
}

/// Decrypts a constant-size framed IDRE payload.
/// Returns an `IdreDecryptResult`. If `success` is non-zero, `message` will be a null-terminated UTF-8 string pointer.
/// The caller is responsible for calling `idre_free_decrypt_result` on the returned struct.
#[no_mangle]
pub extern "C" fn idre_decrypt_message(
    framed_data: *const c_uchar,
    framed_len: size_t,
    bits_data: *const c_uchar,
    bits_len: size_t,
    session_id: *const c_char,
    nonce: u64,
    ephemeral_salt: u32,
    aad_data: *const c_uchar,
    aad_len: size_t,
    max_ct_len: size_t,
) -> IdreDecryptResult {
    let fail = IdreDecryptResult {
        message: ptr::null_mut(),
        tag: ptr::null_mut(),
        tag_len: 0,
        success: 0,
    };

    if framed_data.is_null() || bits_data.is_null() || session_id.is_null() {
        return fail;
    }

    let framed = unsafe { slice::from_raw_parts(framed_data, framed_len) };
    let bits = unsafe { slice::from_raw_parts(bits_data, bits_len) };

    let session_c_str = unsafe { CStr::from_ptr(session_id) };
    let session_str = match session_c_str.to_str() {
        Ok(s) => s,
        Err(_) => return fail,
    };

    let aad = if !aad_data.is_null() && aad_len > 0 {
        unsafe { slice::from_raw_parts(aad_data, aad_len) }
    } else {
        &[]
    };

    match decrypt_message(
        framed,
        bits,
        session_str,
        nonce,
        ephemeral_salt,
        aad,
        max_ct_len,
    ) {
        Ok((msg_string, mut tag)) => {
            let msg_c_string = match CString::new(msg_string) {
                Ok(c) => c,
                Err(_) => return fail,
            };

            tag.shrink_to_fit();
            let tag_ptr = tag.as_mut_ptr();
            let tag_len = tag.len();
            std::mem::forget(tag);

            IdreDecryptResult {
                message: msg_c_string.into_raw(),
                tag: tag_ptr,
                tag_len,
                success: 1,
            }
        }
        Err(_) => fail,
    }
}
