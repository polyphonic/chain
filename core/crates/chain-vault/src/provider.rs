//! File-level observations from a storage provider. A successful local save
//! and delivery to another device are separate events.
use std::path::Path;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Unconfirmed,
    Pending,
    Uploading,
    Uploaded,
    Conflict,
    UploadFailed,
}

impl Status {
    pub fn description(self) -> &'static str {
        match self {
            Self::Unconfirmed => "Cloud upload unconfirmed for this location.",
            Self::Pending => "iCloud Drive reports this file is awaiting upload.",
            Self::Uploading => "iCloud Drive is uploading this file.",
            Self::Uploaded => "iCloud Drive reports this file uploaded. Delivery to other devices is unverified.",
            Self::Conflict => "iCloud Drive reports conflicting versions. Preserve each version and compare them before saving.",
            Self::UploadFailed => "iCloud Drive reports an upload error. Check the file in Finder and retry.",
        }
    }
}

#[cfg(target_os = "macos")]
pub fn status(path: &Path) -> Status {
    use std::{
        ffi::{c_char, CString},
        os::unix::ffi::OsStrExt,
    };
    extern "C" {
        fn chain_icloud_file_status(path: *const c_char) -> i32;
    }
    let Ok(path) = CString::new(path.as_os_str().as_bytes()) else {
        return Status::Unconfirmed;
    };
    // Foundation borrows the NUL-terminated path until this synchronous call returns.
    match unsafe { chain_icloud_file_status(path.as_ptr()) } {
        1 => Status::Pending,
        2 => Status::Uploading,
        3 => Status::Uploaded,
        4 => Status::Conflict,
        5 => Status::UploadFailed,
        _ => Status::Unconfirmed,
    }
}

#[cfg(not(target_os = "macos"))]
pub fn status(_: &Path) -> Status {
    Status::Unconfirmed
}
