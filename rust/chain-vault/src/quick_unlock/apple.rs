use super::*;
use std::{ffi::c_void, ptr::NonNull};
extern "C" {
    fn chain_quick_create() -> *mut c_void;
    fn chain_quick_key(handle: *mut c_void, bytes: *mut u8) -> i32;
    fn chain_quick_release(handle: *mut c_void);
}
pub struct Handle(NonNull<c_void>);
impl Handle {
    pub fn new(_: Uuid, _: Option<&std::path::Path>) -> io::Result<Self> {
        // SAFETY: the adapter returns a retained handle or null.
        NonNull::new(unsafe { chain_quick_create() })
            .map(Self)
            .ok_or_else(unavailable)
    }
    pub fn key(&self) -> io::Result<Zeroizing<[u8; 32]>> {
        let mut key = Zeroizing::new([0u8; 32]);
        // SAFETY: the handle lives until Drop; the adapter writes exactly 32 bytes on success.
        match unsafe { chain_quick_key(self.0.as_ptr(), key.as_mut_ptr()) } {
            0 => Ok(key),
            1 => Err(cancelled()),
            _ => Err(unavailable()),
        }
    }
}
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe { chain_quick_release(self.0.as_ptr()) };
    }
}
