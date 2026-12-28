//! Match the existing Apple audit directory's extended-ACL policy.
use super::Error;
use std::{
    ffi::{c_char, c_void, CString},
    io,
    os::unix::ffi::OsStrExt,
    path::Path,
    ptr,
};

extern "C" {
    fn acl_get_link_np(path: *const c_char, kind: i32) -> *mut c_void;
    fn acl_get_fd_np(fd: i32, kind: i32) -> *mut c_void;
    fn acl_valid(acl: *mut c_void) -> i32;
    fn acl_get_entry(acl: *mut c_void, entry_id: i32, entry: *mut *mut c_void) -> i32;
    fn acl_free(acl: *mut c_void) -> i32;
}
pub(super) fn check_acl(path: &Path) -> Result<(), Error> {
    let path = CString::new(path.as_os_str().as_bytes()).map_err(|_| Error::UnsafeLocation)?;
    // Inspect the link itself. Opening then closing a separate descriptor to a
    // live SQLite file can drop this process's POSIX advisory locks.
    unsafe { check_empty_acl(acl_get_link_np(path.as_ptr(), 0x100)) }
}

/// Check the open file, including any extended permissions inherited at creation.
pub fn check_file_acl(file: &std::fs::File) -> Result<(), Error> {
    use std::os::fd::AsRawFd;
    // SAFETY: the descriptor is borrowed for this call. The ACL is owned.
    unsafe { check_empty_acl(acl_get_fd_np(file.as_raw_fd(), 0x100)) }
}

// Darwin sys/acl.h: ACL_TYPE_EXTENDED = 0x100; ACL_FIRST_ENTRY = 0.
// Call immediately with the result of acl_get_* so errno is still available.
unsafe fn check_empty_acl(acl: *mut c_void) -> Result<(), Error> {
    unsafe {
        if acl.is_null() {
            return if io::Error::last_os_error().raw_os_error() == Some(libc::ENOENT) {
                Ok(())
            } else {
                Err(Error::UnsafeLocation)
            };
        }
        let mut entry = ptr::null_mut();
        let empty = acl_valid(acl) == 0
            && acl_get_entry(acl, 0, &mut entry) == -1
            && io::Error::last_os_error().raw_os_error() == Some(libc::EINVAL);
        acl_free(acl);
        if empty {
            Ok(())
        } else {
            Err(Error::UnsafeLocation)
        }
    }
}

pub(super) fn exclude_from_backup(directory: &Path) -> Result<(), Error> {
    use core_foundation::base::TCFType;
    use core_foundation::boolean::CFBoolean;
    use core_foundation::url::{
        kCFURLIsExcludedFromBackupKey, CFURLSetResourcePropertyForKey, CFURL,
    };
    let url = CFURL::from_path(directory, true).ok_or(Error::UnsafeLocation)?;
    // Core Foundation borrows the URL, constant key and boolean for this call.
    let ok = unsafe {
        CFURLSetResourcePropertyForKey(
            url.as_concrete_TypeRef(),
            kCFURLIsExcludedFromBackupKey,
            CFBoolean::true_value().as_CFTypeRef(),
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        Err(Error::Unavailable)
    } else {
        Ok(())
    }
}
