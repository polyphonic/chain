//! Nonblocking stdio writes let the broker recheck a disclosure while a host
//! is backpressured. The transport stops if this cannot be set on its pipe.
use super::denied;
use std::io;

#[cfg(unix)]
pub(super) struct Output(i32);
#[cfg(unix)]
impl Output {
    pub(super) fn open() -> io::Result<Self> {
        // SAFETY: these calls inspect or set flags on the inherited stdout.
        unsafe {
            let mut info = std::mem::MaybeUninit::uninit();
            if libc::fstat(1, info.as_mut_ptr()) != 0 {
                return Err(io::Error::last_os_error());
            }
            let mode = info.assume_init().st_mode & libc::S_IFMT;
            if mode != libc::S_IFIFO && mode != libc::S_IFSOCK {
                return Err(denied());
            }
            let flags = libc::fcntl(1, libc::F_GETFL);
            if flags < 0 || libc::fcntl(1, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Self(flags))
        }
    }
    pub(super) fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        // SAFETY: the borrowed byte slice is valid for this single write.
        let n = unsafe { libc::write(1, bytes.as_ptr().cast(), bytes.len()) };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(n as usize)
        }
    }
}
#[cfg(unix)]
impl Drop for Output {
    fn drop(&mut self) {
        unsafe {
            libc::fcntl(1, libc::F_SETFL, self.0);
        }
    }
}

#[cfg(windows)]
mod win {
    use super::*;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::{
        Foundation::{GetLastError, ERROR_NO_DATA, HANDLE},
        Storage::FileSystem::{GetFileType, WriteFile, FILE_TYPE_PIPE},
        System::Pipes::{GetNamedPipeHandleStateW, SetNamedPipeHandleState, PIPE_NOWAIT},
    };
    pub(crate) struct Output {
        handle: HANDLE,
        previous: u32,
    }
    impl Output {
        pub(in crate::vaults) fn open() -> io::Result<Self> {
            let handle = io::stdout().as_raw_handle();
            let mut previous = 0;
            unsafe {
                if GetFileType(handle) != FILE_TYPE_PIPE
                    || GetNamedPipeHandleStateW(
                        handle,
                        &mut previous,
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        0,
                    ) == 0
                {
                    return Err(denied());
                }
                let mode = previous | PIPE_NOWAIT;
                if SetNamedPipeHandleState(handle, &mode, std::ptr::null(), std::ptr::null()) == 0 {
                    return Err(denied());
                }
            }
            Ok(Self { handle, previous })
        }
        pub(in crate::vaults) fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            let mut written = 0;
            if unsafe {
                WriteFile(
                    self.handle,
                    bytes.as_ptr(),
                    bytes.len() as u32,
                    &mut written,
                    std::ptr::null_mut(),
                )
            } == 0
            {
                if unsafe { GetLastError() } == ERROR_NO_DATA {
                    return Err(io::ErrorKind::WouldBlock.into());
                }
                return Err(io::Error::last_os_error());
            }
            if written == 0 {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            Ok(written as usize)
        }
    }
    impl Drop for Output {
        fn drop(&mut self) {
            unsafe {
                SetNamedPipeHandleState(
                    self.handle,
                    &self.previous,
                    std::ptr::null(),
                    std::ptr::null(),
                );
            }
        }
    }
}
#[cfg(windows)]
pub(in crate::vaults) use win::Output;
