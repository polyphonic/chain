use chain_audit::{AuditStore, Details, Error};
use chain_engine::authz::{AuditEvent, AuditQuery};
use std::{
    ffi::{c_char, CStr, CString},
    io,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};
use uuid::Uuid;

#[cfg(target_os = "macos")]
mod companion;

// All XCFramework slices export the same header. Only macOS hosts a CLI.
#[cfg(not(target_os = "macos"))]
#[no_mangle]
extern "C" fn chain_document_serve_history(_: *const c_char) -> bool {
    false
}

pub(crate) type History = Arc<Backend>;
pub(crate) enum Backend {
    Local(Mutex<AuditStore>),
    #[cfg(target_os = "macos")]
    Terminal(Mutex<companion::Client>),
}

impl Backend {
    pub(super) fn local(&self) -> io::Result<std::sync::MutexGuard<'_, AuditStore>> {
        match self {
            Self::Local(db) => db.lock().map_err(|_| unavailable()),
            #[cfg(target_os = "macos")]
            Self::Terminal(_) => Err(unavailable()),
        }
    }

    pub(super) fn append(&self, event: &AuditEvent, details: &Details) -> io::Result<()> {
        #[cfg(target_os = "macos")]
        if let Self::Terminal(client) = self {
            return client
                .lock()
                .map_err(|_| unavailable())?
                .append(event, details);
        }
        self.local()?
            .append(event, details)
            .map_err(|_| unavailable())
    }

    pub(super) fn capacity_percent(&self) -> io::Result<u8> {
        #[cfg(target_os = "macos")]
        if let Self::Terminal(client) = self {
            return client.lock().map_err(|_| unavailable())?.capacity_percent();
        }
        self.local()?.capacity_percent().map_err(|_| unavailable())
    }

    pub(super) fn events(&self, actor: Option<&str>) -> io::Result<Vec<AuditEvent>> {
        let agent = actor
            .map(|a| a.strip_prefix("agent:").ok_or_else(unavailable))
            .transpose()?;
        #[cfg(target_os = "macos")]
        if let Self::Terminal(client) = self {
            return client.lock().map_err(|_| unavailable())?.events(agent);
        }
        query(&*self.local()?, agent)
    }
}

fn query(db: &AuditStore, agent: Option<&str>) -> io::Result<Vec<AuditEvent>> {
    let page = match agent {
        Some(name) => db.agent_page(name, 100, None),
        None => db.query(
            &AuditQuery {
                limit: 100,
                ..Default::default()
            },
            None,
        ),
    }
    .map_err(|_| unavailable())?;
    Ok(page.rows.into_iter().map(|row| row.event).collect())
}

// Registrations own grants, defaults and write consent. Only the local log is
// shared. Bind it to both the authenticated root and the original document
// location: a copy has the same root, and a replacement can reuse the path.
#[cfg(target_os = "macos")]
pub(super) fn identity(source: &Path, root: Uuid, _registration: Uuid) -> io::Result<Uuid> {
    use sha2::{Digest, Sha256};
    let path = source.canonicalize()?;
    let digest = Sha256::new()
        .chain_update(b"chain.v1/keepass-history\0")
        .chain_update(root.as_bytes())
        .chain_update(path.as_os_str().as_encoded_bytes())
        .finalize();
    let mut bytes = [0; 16];
    bytes.copy_from_slice(&digest[..16]);
    Ok(uuid::Builder::from_custom_bytes(bytes).into_uuid())
}

#[cfg(not(target_os = "macos"))]
pub(super) fn identity(_: &Path, _: Uuid, registration: Uuid) -> io::Result<Uuid> {
    Ok(registration)
}
const GROUP: &str = "492532F47M.chain.key";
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
    #[cfg(target_os = "macos")]
    {
        unsafe extern "C" {
            fn chain_terminal_identity() -> i32;
        }
        match unsafe { chain_terminal_identity() } {
            1 => {
                let helper = crate::catalog::bundled_apple_helper(&std::env::current_exe()?)?
                    .ok_or_else(unavailable)?;
                let client = companion::Client::open(&helper, vault)?;
                return Ok(Some(Arc::new(Backend::Terminal(Mutex::new(client)))));
            }
            0 => (),
            _ => return Err(unavailable()),
        }
    }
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
    let db = database(&root, vault)?;
    Ok(Some(Arc::new(Backend::Local(Mutex::new(db)))))
}

fn database(root: &Path, vault: Uuid) -> io::Result<AuditStore> {
    let scope = chain_audit::apple_receipt_scope(GROUP, NAMESPACE);
    if root.file_name().and_then(|s| s.to_str()) != Some(&scope) {
        return Err(unavailable());
    }
    chain_audit::open_document_history(
        root,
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
    .map_err(|_| unavailable())
}

pub(super) fn unavailable() -> io::Error {
    io::Error::other("Vault access history unavailable")
}
