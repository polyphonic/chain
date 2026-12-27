//! User protection inside a machine envelope also binds roaming accounts to this PC.
use std::{io, ptr};
use windows_sys::Win32::{
    Foundation::LocalFree,
    Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_LOCAL_MACHINE,
        CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    },
};
use zeroize::{Zeroize, Zeroizing};

pub(crate) fn seal(data: &[u8], scope: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
    let user = transform(data, scope, Some(0))?;
    transform(&user, scope, Some(CRYPTPROTECT_LOCAL_MACHINE))
}

pub(crate) fn open(data: &[u8], scope: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
    let user = transform(data, scope, None)?;
    transform(&user, scope, None)
}

fn transform(data: &[u8], scope: &[u8], protect: Option<u32>) -> io::Result<Zeroizing<Vec<u8>>> {
    let failed = || io::Error::other("Windows data protection unavailable");
    let blob = |bytes: &[u8]| -> io::Result<_> {
        Ok(CRYPT_INTEGER_BLOB {
            cbData: bytes.len().try_into().map_err(|_| failed())?,
            pbData: bytes.as_ptr().cast_mut(),
        })
    };
    let input = blob(data)?;
    let entropy = blob(scope)?;
    let mut out = CRYPT_INTEGER_BLOB::default();
    // SAFETY: both input slices remain live and are read-only to DPAPI. A
    // successful call allocates the output with LocalAlloc; wipe before free.
    unsafe {
        let ok = match protect {
            Some(flags) => CryptProtectData(
                &input,
                ptr::null(),
                &entropy,
                ptr::null(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN | flags,
                &mut out,
            ),
            None => CryptUnprotectData(
                &input,
                ptr::null_mut(),
                &entropy,
                ptr::null(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            ),
        };
        if ok == 0 || out.pbData.is_null() {
            return Err(failed());
        }
        let bytes = std::slice::from_raw_parts_mut(out.pbData, out.cbData as usize);
        let result = Zeroizing::new(bytes.to_vec());
        bytes.zeroize();
        LocalFree(out.pbData.cast());
        Ok(result)
    }
}
