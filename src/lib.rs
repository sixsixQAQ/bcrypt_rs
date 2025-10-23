use std::ffi::{CStr, CString, c_char, c_int};

use bcrypt::DEFAULT_COST;
pub enum HashErrorCode {
    Success = 0,
    PointerIsNull = 1,
    BufferNotEnough = 2,
    InvalidEncode = 3,
    HashFailed = 4,
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn bcrypt_rs_hash(
    passwd: *const c_char,
    passwd_hash: *mut c_char,
    passwd_hash_len: c_int,
) -> c_int {
    if passwd.is_null() {
        return HashErrorCode::PointerIsNull as c_int;
    }
    let passwd = unsafe {
        match CStr::from_ptr(passwd).to_str() {
            Ok(s) => s,
            Err(_) => return HashErrorCode::InvalidEncode as c_int,
        }
    };

    let result = bcrypt::hash(passwd, DEFAULT_COST);
    match result {
        Ok(hashed) => {
            let c_str = match CString::new(hashed) {
                Ok(s) => s,
                Err(_) => return -3,
            };
            let len = c_str.as_bytes().len() as c_int + 1;
            if passwd_hash_len < len {
                return HashErrorCode::BufferNotEnough as c_int;
            }
            unsafe {
                std::ptr::copy_nonoverlapping(
                    c_str.as_ptr(),
                    passwd_hash as *mut c_char,
                    len as usize,
                )
            };
            HashErrorCode::Success as c_int
        }
        Err(_) => return HashErrorCode::HashFailed as c_int,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn bcrypt_rs_verify(passwd: *const c_char, passwd_hash: *const c_char) -> bool {
    let passwd = unsafe {
        match CStr::from_ptr(passwd).to_str() {
            Ok(s) => s,
            Err(_) => return false,
        }
    };
    let passwd_hash = unsafe {
        match CStr::from_ptr(passwd_hash).to_str() {
            Ok(s) => s,
            Err(_) => return false,
        }
    };
    match bcrypt::verify(passwd, passwd_hash) {
        Ok(success) => return success,
        Err(_) => return false,
    }
}
