use crate::access::PortableReceipt;
use chain_audit::{AuditStore, DocumentSource, Error, Row};
use std::{
    ffi::{c_char, CStr, CString},
    fs, io,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};
use uuid::Uuid;

pub(crate) type History = Arc<Mutex<AuditStore>>;
const GROUP: &str = "492532F47M.io.polyphonic.chain";
const NAMESPACE: &str = "io.polyphonic.chain.v1";
unsafe extern "C" {
    fn chain_kdbx_history_root(
        catalog_directory: *const c_char,
        scope: *const c_char,
        output: *mut c_char,
        capacity: usize,
    ) -> i32;
    fn chain_kdbx_catalog_key(account: *const c_char, state: *mut u8, write: bool) -> i32;
}
pub(super) fn open(catalog: &Path, vault: Uuid, old: &Path) -> io::Result<Option<History>> {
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
    let marker = chain_audit::apple_key_account(&format!("group/{scope}/keepass"), vault);
    import_native(&db, old, &marker).map_err(|_| unavailable())?;
    Ok(Some(Arc::new(Mutex::new(db))))
}

fn import_native(db: &AuditStore, old: &Path, marker: &str) -> Result<(), Error> {
    match import_receipts(db, DocumentSource::Native, old) {
        // An owner can acknowledge missing or malformed native evidence.
        // Conflicts, lock failures and database errors must still block access.
        Err(Error::Missing | Error::Invalid) => db.legacy_gap(marker, false),
        result => result,
    }
}

fn import_receipts(db: &AuditStore, source: DocumentSource, old: &Path) -> Result<(), Error> {
    // Hold the portable writer's lock through the encrypted commit. Completed
    // sources no longer depend on the old directory or its lock being present.
    let mut _writer = None;
    db.import_document_events(source, || {
        _writer = Some(
            crate::files::lock(&old.with_extension("receipts.lock"))
                .map_err(|_| Error::Unavailable)?,
        );
        let entries = match crate::files::check_private_dir(old) {
            Ok(()) => Some(fs::read_dir(old).map_err(|_| Error::Missing)?),
            Err(e) if source == DocumentSource::Native && e.kind() == io::ErrorKind::NotFound => {
                None
            }
            Err(e) if e.kind() == io::ErrorKind::InvalidData => return Err(Error::UnsafeLocation),
            Err(_) => return Err(Error::Missing),
        };
        Ok(entries
            .into_iter()
            .flatten()
            .enumerate()
            .filter_map(read_receipt))
    })
}

fn read_receipt((n, file): (usize, io::Result<fs::DirEntry>)) -> Option<Result<Row, Error>> {
    if n >= 100_000 {
        return Some(Err(Error::Invalid));
    }
    let file = match file {
        Ok(entry) => entry.path(),
        Err(_) => return Some(Err(Error::Missing)),
    };
    if file.extension().is_none_or(|ext| ext != "json") {
        return None;
    }
    Some(
        crate::files::read(&file, 4096)
            .map_err(|_| Error::Missing)
            .and_then(|bytes| {
                PortableReceipt::decode(&file, &bytes)
                    .and_then(PortableReceipt::into_row)
                    .map_err(|_| Error::Invalid)
            }),
    )
}

#[test]
fn native_repair_cannot_skip_a_conflict_or_authorize_a_second_source() {
    use crate::access::ReceiptContext;
    use chain_engine::authz::{AuditEvent, AuditQuery};
    let root = tempfile::tempdir().unwrap();
    let native = root.path().join("native");
    let terminal = root.path().join("terminal");
    let encrypted = root.path().join("encrypted");
    crate::files::private_dir(&encrypted).unwrap();
    let db = AuditStore::create(&encrypted, Uuid::new_v4(), &[7; 32]).unwrap();
    let marker = "01".repeat(32);
    db.legacy_gap(&marker, true).unwrap();
    let event = AuditEvent {
        id: Uuid::new_v4().to_string(),
        time: 10.,
        actor: "human".into(),
        operation: "read".into(),
        item_id: Some(Uuid::new_v4().to_string()),
        outcome: "succeeded".into(),
        request_id: Uuid::new_v4().to_string(),
    };
    let source = DocumentSource::Terminal(Uuid::new_v4());
    assert_eq!(import_receipts(&db, source, &terminal), Err(Error::Missing));
    PortableReceipt::write(&terminal, &event, ReceiptContext::Ordinary).unwrap();
    let path = terminal.join(format!("10-{}.json", event.id));
    let bytes = fs::read(&path).unwrap();
    let lock = crate::files::lock(&terminal.with_extension("receipts.lock")).unwrap();
    assert_eq!(
        import_receipts(&db, source, &terminal),
        Err(Error::Unavailable)
    );
    drop(lock);
    let bad = terminal.join("incomplete.json");
    fs::write(&bad, b"{").unwrap();
    assert_eq!(import_receipts(&db, source, &terminal), Err(Error::Invalid));
    assert_eq!(fs::read(&bad).unwrap(), b"{");
    fs::remove_file(bad).unwrap();
    import_receipts(&db, source, &terminal).unwrap();
    assert_eq!(fs::read(&path).unwrap(), bytes);
    PortableReceipt::write(
        &native,
        &event,
        ReceiptContext::Attachment { sharing: true },
    )
    .unwrap();
    assert_eq!(import_native(&db, &native, &marker), Err(Error::WrongStore));
    let query = AuditQuery {
        limit: 10,
        ..Default::default()
    };
    assert_eq!(db.query(&query, None).unwrap().rows.len(), 2);
    let path = native.join(format!("10-{}.attachmentShare.json", event.id));
    fs::write(&path, b"{").unwrap();
    import_native(&db, &native, &marker).unwrap();
    fs::write(&path, bytes).unwrap();
    assert_eq!(import_native(&db, &native, &marker), Err(Error::WrongStore));
    assert_eq!(db.query(&query, None).unwrap().rows.len(), 2);
}

#[test]
fn legacy_and_attachment_receipts_import_once_without_rewriting_evidence() {
    use crate::access::ReceiptContext;
    use chain_audit::Action;
    use chain_engine::{
        authz::{AuditEvent, AuditQuery},
        record::json,
    };
    let root = tempfile::tempdir().unwrap();
    let old = root.path().join("audit");
    let encrypted = root.path().join("encrypted");
    crate::files::private_dir(&encrypted).unwrap();
    let db = AuditStore::create(&encrypted, Uuid::new_v4(), &[41; 32]).unwrap();
    for (index, context) in [
        ReceiptContext::Ordinary,
        ReceiptContext::Attachment { sharing: false },
        ReceiptContext::Attachment { sharing: true },
    ]
    .into_iter()
    .enumerate()
    {
        let event = AuditEvent {
            id: Uuid::new_v4().to_string(),
            time: 100.0 + index as f64,
            actor: "human".into(),
            operation: "read".into(),
            item_id: Some(Uuid::new_v4().to_string()),
            outcome: "succeeded".into(),
            request_id: Uuid::new_v4().to_string(),
        };
        PortableReceipt::write(&old, &event, context).unwrap();
    }
    let bad = old.join("bad.attachmentShare.json");
    let original = fs::read_dir(&old).unwrap().next().unwrap().unwrap().path();
    fs::copy(original, &bad).unwrap();
    assert!(import_receipts(&db, DocumentSource::Native, &old).is_err());
    fs::remove_file(bad).unwrap();
    import_receipts(&db, DocumentSource::Native, &old).unwrap();
    import_receipts(&db, DocumentSource::Native, &old).unwrap();
    let rows = db
        .query(
            &AuditQuery {
                limit: 10,
                ..Default::default()
            },
            None,
        )
        .unwrap()
        .rows;
    assert_eq!(
        rows.iter().map(|r| r.details.action).collect::<Vec<_>>(),
        [
            Action::ShareAttachment,
            Action::PreviewAttachment,
            Action::Operation
        ]
    );
    assert!(rows[..2].iter().all(|r| r.details.fields == ["attachment"]));
    assert_eq!(fs::read_dir(&old).unwrap().count(), 3);
    for file in fs::read_dir(&old).unwrap() {
        let bytes = fs::read(file.unwrap().path()).unwrap();
        AuditEvent::from_json(&json::parse(&bytes).unwrap()).unwrap();
    }
}
pub(super) fn unavailable() -> io::Error {
    io::Error::other("Vault access history unavailable")
}
