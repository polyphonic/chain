use super::{bad, invalid, io, Uuid, Zeroize, Zeroizing};
use std::ptr;
use windows_sys::Win32::{Foundation::ERROR_NOT_FOUND, Security::Credentials::*};

fn target(vault: Uuid, item: Uuid) -> Vec<u16> {
    format!("Chain/Logins/v1/{vault}/{item}\0")
        .encode_utf16()
        .collect()
}
pub(super) fn check_size(size: usize) -> io::Result<()> {
    if size == 0 || size > CRED_MAX_CREDENTIAL_BLOB_SIZE as usize {
        return Err(invalid("Credential Manager allows 2560 bytes per encoded login. Use a KeePass file for larger records."));
    }
    Ok(())
}
pub(super) fn read(vault: Uuid, id: Uuid) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let name = target(vault, id);
    let mut cred = ptr::null_mut();
    // SAFETY: WinCred initializes this allocation on success. The blob is valid
    // until CredFree; copy only bounded data and wipe the original before freeing.
    unsafe {
        if CredReadW(name.as_ptr(), CRED_TYPE_GENERIC, 0, &mut cred) == 0 {
            let err = io::Error::last_os_error();
            return if err.raw_os_error() == Some(ERROR_NOT_FOUND as i32) {
                Ok(None)
            } else {
                Err(err)
            };
        }
        let size = (*cred).CredentialBlobSize as usize;
        let result = if (*cred).CredentialBlob.is_null()
            || check_size(size).is_err()
            || (*cred).Persist != CRED_PERSIST_LOCAL_MACHINE
        {
            Err(bad())
        } else {
            let bytes = std::slice::from_raw_parts_mut((*cred).CredentialBlob, size);
            let copy = Zeroizing::new(bytes.to_vec());
            bytes.zeroize();
            Ok(Some(copy))
        };
        CredFree(cred.cast());
        result
    }
}
pub(super) fn write(vault: Uuid, id: Uuid, bytes: &mut [u8]) -> io::Result<()> {
    check_size(bytes.len())?;
    let mut name = target(vault, id);
    let cred = CREDENTIALW {
        Type: CRED_TYPE_GENERIC,
        TargetName: name.as_mut_ptr(),
        CredentialBlobSize: bytes.len() as u32,
        CredentialBlob: bytes.as_mut_ptr(),
        Persist: CRED_PERSIST_LOCAL_MACHINE,
        ..Default::default()
    };
    // SAFETY: the nul-terminated name and bounded blob outlive this call.
    if unsafe { CredWriteW(&cred, 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
pub(super) fn delete(vault: Uuid, id: Uuid) -> io::Result<()> {
    let name = target(vault, id);
    // SAFETY: the generated UTF-16 name remains valid for the call.
    if unsafe { CredDeleteW(name.as_ptr(), CRED_TYPE_GENERIC, 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
