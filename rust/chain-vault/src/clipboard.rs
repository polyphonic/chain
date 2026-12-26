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
    owner: isize,
    format: u32,
    marker: [u16; 8],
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
        let id = uuid::Uuid::new_v4().into_bytes();
        let marker = std::array::from_fn(|i| u16::from_le_bytes([id[2 * i], id[2 * i + 1]]));
        let _open = Open::acquire(window)?;
        // CloseClipboard can synthesize more text formats and advance the
        // sequence. Publish a per-copy marker before the text, under one lock.
        unsafe {
            let format = RegisterClipboardFormatW(windows_sys::w!("Chain.ClipboardLease.v1"));
            let exclude = RegisterClipboardFormatW(windows_sys::w!(
                "ExcludeClipboardContentFromMonitorProcessing"
            ));
            if format == 0 || exclude == 0 || EmptyClipboard() == 0 {
                return Err(io::Error::last_os_error());
            }
            put(exclude, &[1, 0])?;
            put(format, &marker)?;
            put(UNICODE_TEXT, &data)?;
            Ok(Self {
                owner: window,
                format,
                marker,
            })
        }
    }
    pub fn wait(self, duration: Duration) {
        let end = Instant::now() + duration.min(Duration::from_secs(30));
        // Only use the post-close sequence as a hint to wake the terminal.
        let sequence = unsafe { GetClipboardSequenceNumber() };
        while Instant::now() < end && unsafe { GetClipboardSequenceNumber() } == sequence {
            thread::sleep(
                Duration::from_millis(100).min(end.saturating_duration_since(Instant::now())),
            );
        }
    }
    /// True once this lease is gone or a newer clipboard owner has taken over.
    /// A desktop timer can retry contention without clearing a later copy.
    pub fn clear(&mut self) -> bool {
        if self.owner == 0 {
            return true;
        }
        // A null window is valid for clearing and avoids using a closed HWND.
        let Ok(_open) = Open::acquire(0) else {
            return false;
        };
        // SAFETY: check ownership, compare only our bounded marker, and clear
        // under the same clipboard lock. Never read the clipboard text.
        unsafe {
            if GetClipboardOwner() as isize == self.owner
                && IsClipboardFormatAvailable(self.format) != 0
            {
                let mem = GetClipboardData(self.format);
                if mem.is_null() || GlobalSize(mem) < std::mem::size_of_val(&self.marker) {
                    return false;
                }
                let data = GlobalLock(mem);
                if data.is_null() {
                    return false;
                }
                let matches = data.cast::<[u16; 8]>().read_unaligned() == self.marker;
                GlobalUnlock(mem);
                if matches && EmptyClipboard() == 0 {
                    return false;
                }
            }
        }
        self.owner = 0;
        true
    }
}
impl Drop for Lease {
    fn drop(&mut self) {
        self.clear();
    }
}

#[test]
#[ignore = "replaces the clipboard; use an isolated Windows desktop"]
fn clear_only_the_current_copy_after_close() {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DestroyWindow, HWND_MESSAGE,
    };

    // A real HWND is required even when the runner has no console.
    let window = unsafe {
        CreateWindowExW(
            0,
            windows_sys::w!("STATIC"),
            ptr::null(),
            0,
            0,
            0,
            0,
            0,
            HWND_MESSAGE,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null(),
        )
    };
    assert!(!window.is_null());
    let text_present = || unsafe { IsClipboardFormatAvailable(UNICODE_TEXT) != 0 };
    let mut first = Lease::copy(window as isize, "fixture A").unwrap();
    let second = Lease::copy(window as isize, "fixture B").unwrap();
    assert!(first.clear());
    assert!(text_present());
    drop(second);
    assert!(!text_present());
    Lease::copy(window as isize, "fixture C")
        .unwrap()
        .wait(Duration::ZERO);
    assert!(!text_present());
    unsafe { DestroyWindow(window) };
}
