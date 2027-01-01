//! Pin the peer's process while a one-use owner helper is active.
use super::*;
use interprocess::local_socket::prelude::*;
use std::os::windows::{
    ffi::OsStringExt,
    io::{FromRawHandle, OwnedHandle},
};
use windows_sys::Win32::{
    Foundation::WAIT_TIMEOUT,
    System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, WaitForSingleObject,
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
    },
};

pub(super) fn live(process: &OwnedHandle) -> bool {
    // SAFETY: the process handle has SYNCHRONIZE access and stays open.
    unsafe { WaitForSingleObject(process.as_raw_handle(), 0) == WAIT_TIMEOUT }
}

pub(super) fn process(pid: u32, expected: &Path) -> io::Result<OwnedHandle> {
    let mut path = [0u16; 32768];
    let mut n = path.len() as u32;
    // SAFETY: on success the new handle transfers to OwnedHandle. The buffer
    // length is in UTF-16 units. Keep the handle through the console wait.
    unsafe {
        let raw = OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            0,
            pid,
        );
        if raw.is_null() {
            return Err(denied());
        }
        let process = OwnedHandle::from_raw_handle(raw);
        chain_windows::same_user_pid(pid)?;
        if QueryFullProcessImageNameW(raw, 0, path.as_mut_ptr(), &mut n) == 0
            || Path::new(&OsString::from_wide(&path[..n as usize])) != expected
            || !live(&process)
        {
            return Err(denied());
        }
        Ok(process)
    }
}

pub(super) fn companion(stream: &LocalSocketStream) -> io::Result<OwnedHandle> {
    process(
        stream.peer_creds()?.pid().ok_or_else(denied)?,
        &std::env::current_exe()?,
    )
}
