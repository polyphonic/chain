use chain_audit::{AuditStore, Error};
use std::{
    ffi::{c_char, CStr, CString},
    io,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};
use uuid::Uuid;

pub(crate) type History = Arc<Mutex<AuditStore>>;
const GROUP: &str = "492532F47M.chain.gui";
const NAMESPACE: &str = "chain.v1";
unsafe extern "C" {
    fn chain_kdbx_history_root(
        catalog_directory: *const c_char,
        scope: *const c_char,
        output: *mut c_char,
        capacity: usize,
    ) -> i32;
    fn chain_kdbx_catalog_key(account: *const c_char, state: *mut u8, write: bool) -> i32;
}
pub(super) fn open(catalog: &Path, vault: Uuid) -> io::Result<Option<History>> {
    let directory = catalog.parent().ok_or_else(unavailable)?;
    let dir = CString::new(directory.as_os_str().as_encoded_bytes())?;
    let scope = chain_audit::apple_receipt_scope(GROUP, NAMESPACE);
    let c_scope = CString::new(scope.as_bytes())?;
    let mut output = [0i8; 4096];
    match unsafe {
        chain_kdbx_history_root(
            dir.as_ptr(),
            c_scope.as_ptr(),
            output.as_mut_ptr(),
            output.len(),
        )
    } {
        0 => (),
        3 => return Ok(None), // A separate portable CLI catalog or an explicit synthetic fixture.
        _ => return Err(unavailable()),
    }
    let root = PathBuf::from(
        unsafe { CStr::from_ptr(output.as_ptr()) }
            .to_str()
            .map_err(|_| unavailable())?,
    );
    let db = chain_audit::open_document_history(
        &root,
        &scope,
        vault,
        |name, state| {
            let account = CString::new(name).map_err(|_| Error::Invalid)?;
            match unsafe { chain_kdbx_catalog_key(account.as_ptr(), state.as_mut_ptr(), false) } {
                0 => Ok(true),
                3 => Ok(false),
                _ => Err(Error::Unavailable),
            }
        },
        |name, state| {
            let account = CString::new(name).map_err(|_| Error::Invalid)?;
            let mut key = zeroize::Zeroizing::new(*state);
            if unsafe { chain_kdbx_catalog_key(account.as_ptr(), key.as_mut_ptr(), true) } == 0 {
                Ok(())
            } else {
                Err(Error::Unavailable)
            }
        },
    )
    .map_err(|_| unavailable())?;
    Ok(Some(Arc::new(Mutex::new(db))))
}

pub(super) fn unavailable() -> io::Error {
    io::Error::other("Vault access history unavailable")
}
