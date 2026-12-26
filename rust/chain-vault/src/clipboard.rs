//! A local, time-limited Windows clipboard lease. Never inspect another app's text.
use std::{
    io, ptr, thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::GlobalFree,
    System::{Console::GetConsoleWindow, DataExchange::*, Memory::*},
};
use zeroize::Zeroizing;

const UNICODE_TEXT: u32 = 13;
struct Open;
impl Open {
    fn acquire(window: isize) -> io::Result<Self> {
        for _ in 0..10 {
            // SAFETY: an invalid HWND just fails to acquire the clipboard.
            if unsafe { OpenClipboard(window as _) } != 0 {
                return Ok(Self);
            }
            thread::sleep(Duration::from_millis(10));
        }
        Err(io::Error::other("Clipboard busy"))
    }
}
impl Drop for Open {
    fn drop(&mut self) {
        unsafe {
            CloseClipboard();
        }
    }
}
fn put(format: u32, words: &[u16]) -> io::Result<()> {
    // SAFETY: movable allocation, locked for the exact copy, ownership transfers
    // to Windows only when SetClipboardData succeeds.
    unsafe {
        let mem = GlobalAlloc(GMEM_MOVEABLE, std::mem::size_of_val(words));
        if mem.is_null() {
            return Err(io::Error::last_os_error());
        }
        let address = GlobalLock(mem);
        if !address.is_null() {
            ptr::copy_nonoverlapping(words.as_ptr(), address.cast(), words.len());
            GlobalUnlock(mem);
            if !SetClipboardData(format, mem).is_null() {
                return Ok(());
            }
        }
        GlobalFree(mem);
        Err(io::Error::other("Clipboard write failed"))
    }
}

#[must_use]
pub struct Lease {
    sequence: u32,
}
impl Lease {
    pub fn terminal(text: &str) -> io::Result<Self> {
        Self::copy(unsafe { GetConsoleWindow() } as isize, text)
    }
    pub fn copy(window: isize, text: &str) -> io::Result<Self> {
        if window == 0 || text.is_empty() || text.contains('\0') {
            return Err(io::Error::other("Cannot copy this value"));
        }
        let data = Zeroizing::new(text.encode_utf16().chain([0]).collect::<Vec<_>>());
        let _open = Open::acquire(window)?;
        // SAFETY: the clipboard remains locked through the sequence check.
        unsafe {
            let exclude = RegisterClipboardFormatW(windows_sys::w!(
                "ExcludeClipboardContentFromMonitorProcessing"
            ));
            if exclude == 0 || EmptyClipboard() == 0 {
                return Err(io::Error::last_os_error());
            }
            put(exclude, &[1, 0])?;
            put(UNICODE_TEXT, &data)?;
            let sequence = GetClipboardSequenceNumber();
            if sequence == 0 {
                EmptyClipboard();
                return Err(io::Error::other("Clipboard tracking unavailable"));
            }
            Ok(Self { sequence })
        }
    }
    pub fn wait(self, duration: Duration) {
        let end = Instant::now() + duration.min(Duration::from_secs(30));
        while Instant::now() < end && unsafe { GetClipboardSequenceNumber() } == self.sequence {
            thread::sleep(
                Duration::from_millis(100).min(end.saturating_duration_since(Instant::now())),
            );
        }
    }
    /// True once this lease is gone or a newer clipboard owner has taken over.
    /// A desktop timer can retry contention without clearing a later copy.
    pub fn clear(&mut self) -> bool {
        if self.sequence == 0 {
            return true;
        }
        // A null window is valid for clearing and avoids using a closed HWND.
        let Ok(_open) = Open::acquire(0) else {
            return false;
        };
        // SAFETY: compare and clear while holding exclusive clipboard access.
        unsafe {
            let current = GetClipboardSequenceNumber();
            if current == 0 || (current == self.sequence && EmptyClipboard() == 0) {
                return false;
            }
        }
        self.sequence = 0;
        true
    }
}
impl Drop for Lease {
    fn drop(&mut self) {
        self.clear();
    }
}
