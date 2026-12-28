use super::*;
use crate::owner::{Disclosure, OwnerSource, Purpose, ReadError};
use chain_engine::{
    authz::AuditQuery,
    policy::{Category, FieldType},
    record::{Code, Item, Map, NewItem, StoragePolicy},
};
use std::{fs, path::Path, process::Command, time::Instant};

const KEY: [u8; 32] = [37; 32];
const ID: Uuid = Uuid::from_u128(11);
const VAULT: Uuid = Uuid::from_u128(19);
const REV: &str = "00000000-0000-0000-0000-000000000021";

#[test]
fn apple_receipt_scope_preserves_existing_names() {
    assert_eq!(
        apple_receipt_scope("example.group", "example.namespace"),
        "c4786de77151002781b13a897eca43561ea274ecfa68e8a516ac554e87a829c7"
    );
}

fn root() -> tempfile::TempDir {
    #[cfg(unix)]
    let mut b = tempfile::Builder::new();
    #[cfg(not(unix))]
    let b = tempfile::Builder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        b.permissions(fs::Permissions::from_mode(0o700));
    }
    b.tempdir().unwrap()
}
fn open(root: &Path) -> AuditStore {
    AuditStore::open(root, VAULT, &KEY).unwrap()
}
fn create(root: &Path) -> AuditStore {
    AuditStore::create(root, VAULT, &KEY).unwrap()
}
fn event(actor: &str, time: f64) -> AuditEvent {
    AuditEvent {
        id: Uuid::new_v4().to_string(),
        actor: actor.into(),
        time,
        operation: "read".into(),
        outcome: "succeeded".into(),
        request_id: Uuid::new_v4().to_string(),
        item_id: Some(ID.to_string()),
    }
}
fn query(limit: i64) -> AuditQuery {
    AuditQuery {
        limit,
        ..Default::default()
    }
}

#[test]
fn concurrent_checkpoints_keep_the_original_receipt() {
    let dir = root();
    let a = create(dir.path());
    let b = open(dir.path());
    let reader = open(dir.path());
    reader
        .db
        .execute_batch("BEGIN; SELECT * FROM scope;")
        .unwrap();
    let row = event("human", 1.0);
    a.append(&row, &Details::default()).unwrap();
    let start = std::sync::Barrier::new(3);
    std::thread::scope(|scope| {
        for writer in [a, b] {
            let start = &start;
            scope.spawn(move || {
                start.wait();
                writer.checkpoint().unwrap();
            });
        }
        start.wait();
        std::thread::sleep(std::time::Duration::from_millis(100));
        reader.db.execute_batch("COMMIT").unwrap();
    });
    let rows = reader.query(&query(10), None).unwrap().rows;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].event.id, row.id.to_ascii_uppercase());
    assert_eq!(
        rows[0].event.request_id,
        row.request_id.to_ascii_uppercase()
    );
}

#[test]
fn capacity_failure_keeps_committed_history_readable() {
    let dir = root();
    let db = create(dir.path());
    let pages: i64 = db
        .db
        .query_row("PRAGMA page_count", [], |r| r.get(0))
        .unwrap();
    let page: i64 = db
        .db
        .query_row("PRAGMA cipher_page_size", [], |r| r.get::<_, String>(0))
        .unwrap()
        .parse()
        .unwrap();
    crate::store::limit_growth(&db.db, pages * page).unwrap();
    assert_eq!(db.capacity_percent().unwrap(), 100);
    let mut committed = 0;
    for n in 1..=1000 {
        if db
            .append(&event("human", n as f64), &Details::default())
            .is_err()
        {
            break;
        }
        committed += 1;
    }
    assert!((1..1000).contains(&committed));
    drop(db);
    let reopened = open(dir.path());
    assert!(reopened.capacity_percent().unwrap() < 90);
    reopened.verify().unwrap();
    let rows = reopened.query(&query(100), None).unwrap().rows;
    assert_eq!(rows.len(), committed.min(100));
    assert_eq!(rows[0].event.time, committed as f64);
    reopened
        .append(&event("human", 1001.), &Details::default())
        .unwrap();
}

#[test]
fn concurrent_capacity_increase_records_one_decision() {
    let dir = root();
    let writers = [create(dir.path()), open(dir.path())];
    let start = std::sync::Barrier::new(2);
    std::thread::scope(|scope| {
        let jobs = writers.map(|writer| {
            let start = &start;
            scope.spawn(move || {
                start.wait();
                writer.increase_capacity(1024).is_ok()
            })
        });
        let results = jobs.map(|job| job.join().unwrap());
        assert_ne!(results[0], results[1]);
    });
    let reopened = open(dir.path());
    assert_eq!(reopened.capacity().unwrap().1, 1024);
    let rows = reopened.query(&query(10), None).unwrap().rows;
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].event.request_id, rows[1].event.request_id);
    assert_eq!(rows[0].details.fields, ["capacityMiB:512:1024"]);
}

#[test]
fn capacity_expansion_is_local_durable_and_never_drops_receipts() {
    let dir = root();
    let db = create(dir.path());
    let old = event("human", 10.);
    db.append(&old, &Details::default()).unwrap();
    let (allocated, limit) = db.capacity().unwrap();
    assert_eq!(limit, 512);
    crate::store::limit_growth(&db.db, allocated).unwrap();
    assert_eq!(db.capacity_percent().unwrap(), 100);
    for invalid in [0, 512, 513, 8193, i64::MAX] {
        assert!(db.increase_capacity(invalid).is_err());
    }
    db.increase_capacity(2048).unwrap();
    drop(db);
    let db = open(dir.path());
    assert_eq!(db.capacity().unwrap().1, 2048);
    assert!(db.increase_capacity(1024).is_err());
    assert!(db.increase_capacity(2048).is_err());
    let rows = db.query(&query(10), None).unwrap().rows;
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[2].event.id, old.id.to_ascii_uppercase());
    assert_eq!(rows[0].event.request_id, rows[1].event.request_id);
    assert_eq!(rows[0].details.fields, ["capacityMiB:512:2048"]);
    assert_eq!(rows[0].event.actor, "human");
    assert_eq!(rows[1].event.outcome, "started");
    db.db.execute_batch("CREATE TEMP TRIGGER stop BEFORE INSERT ON receipts BEGIN SELECT RAISE(ABORT,'full'); END;").unwrap();
    assert!(db.increase_capacity(4096).is_err());
    assert_eq!(db.capacity().unwrap().1, 2048);
    assert_eq!(db.query(&query(10), None).unwrap().rows.len(), 3);
    db.verify().unwrap();
}

#[test]
fn replication_preserves_details_precision_and_rolls_back_conflicting_pages() {
    let src = root();
    let dst = root();
    let source = create(src.path());
    let destination = create(dst.path());
    let details = Details {
        action: Action::AgentRead,
        fields: vec!["username".into()],
        grant: Some(Uuid::new_v4()),
        approval: Some(Approval::OnUse),
    };
    let last = event("agent:fixture", 1_777_123_456.1234567);
    source
        .append(&event("human", 1.), &Details::default())
        .unwrap();
    source.append(&last, &details).unwrap();
    let (through, bytes) = source.export_batch(0, i64::MAX).unwrap();
    assert_eq!(through, 2);
    // Simulate losing the network acknowledgement while another writer appends.
    source
        .append(&event("human", 3.), &Details::default())
        .unwrap();
    assert_eq!(source.export_batch(0, through).unwrap().1, bytes);
    destination.merge_batch(&bytes).unwrap();
    destination.merge_batch(&bytes).unwrap();
    let rows = destination.query(&query(10), None).unwrap().rows;
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].details, details);
    assert_eq!(rows[0].event.time.to_bits(), last.time.to_bits());
    let mut forged: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    forged["rows"][0]["id"] = Uuid::new_v4().to_string().into();
    forged["rows"][1]["fields"] = serde_json::json!(["password"]);
    assert!(destination
        .merge_batch(&serde_json::to_vec(&forged).unwrap())
        .is_err());
    assert_eq!(destination.export_batch(0, i64::MAX).unwrap().0, 2);
}

#[test]
fn gap_authorization_is_local_even_after_replicating_the_repair_receipt() {
    let src = root();
    let dst = root();
    let key = "01".repeat(32);
    let source = create(src.path());
    assert!(matches!(
        source.repair_marker(&key, false),
        Err(Error::Missing)
    ));
    source.repair_marker(&key, true).unwrap();
    drop(source);
    let reopened = open(src.path());
    reopened.repair_marker(&key, true).unwrap();
    reopened.repair_marker(&key, false).unwrap();
    let (through, bytes) = reopened.export_batch(0, i64::MAX).unwrap();
    assert_eq!(through, 1);
    let destination = create(dst.path());
    destination.merge_batch(&bytes).unwrap();
    let rows = destination.query(&query(10), None).unwrap().rows;
    assert_eq!(rows[0].event.operation, "historyRepair");
    assert!(matches!(
        destination.repair_marker(&key, false),
        Err(Error::Missing)
    ));
}

#[cfg(target_vendor = "apple")]
#[test]
fn keepass_reopens_the_owner_repair_and_never_enrolls_from_a_pointer_alone() {
    use crate::enrollment::{ensure_directory, AppleEnrollment};
    use std::{cell::RefCell, collections::HashMap, os::unix::fs::PermissionsExt};
    let root = root();
    let scope = "ab".repeat(32);
    let base = format!("group/{scope}");
    let keys = RefCell::new(HashMap::<String, [u8; 33]>::new());
    let read = |name: &str, out: &mut [u8; 33]| match keys.borrow().get(name) {
        Some(value) => {
            *out = *value;
            Ok(true)
        }
        None => Ok(false),
    };
    let write = |name: &str, value: &[u8; 33]| {
        keys.borrow_mut().insert(name.to_owned(), *value);
        Ok(())
    };
    let open_file = || open_document_history(root.path(), &scope, VAULT, read, write);
    let old = open_file().unwrap();
    old.append(&event("human", 1.), &Details::default())
        .unwrap();
    drop(old);
    let recovery = root.path().join(format!("history-recovery-{scope}"));
    let pool = Uuid::new_v4();
    let log = Uuid::new_v4().to_string().to_uppercase();
    let directory = recovery.join(pool.to_string());
    let branch = directory.join(&log);
    for path in [&recovery, &directory, &branch] {
        ensure_directory(path).unwrap();
    }
    let pointer = recovery.join(format!("file-{}", VAULT.to_string().to_uppercase()));
    fs::write(
        &pointer,
        serde_json::to_vec(&serde_json::json!({"version":1,"pool":pool,"log":log})).unwrap(),
    )
    .unwrap();
    fs::set_permissions(&pointer, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(open_file().is_err());
    assert_eq!(keys.borrow().len(), 1);
    let address = format!("{base}/recovery/{}", pool.to_string().to_uppercase());
    let account = apple_key_account(&format!("{address}/{log}"), VAULT);
    let catalog = apple_key_account(&address, Uuid::from_u128(2));
    let load = |out: &mut [u8; 33]| read(&catalog, out);
    let save = |value: &[u8; 33]| write(&catalog, value);
    let enrollment = AppleEnrollment::in_root(branch, &scope, VAULT).unwrap();
    let db = enrollment
        .enroll(
            |state| key_catalog::access(&directory, &scope, &account, false, state, load, save),
            |value| {
                key_catalog::access(
                    &directory,
                    &scope,
                    &account,
                    true,
                    &mut zeroize::Zeroizing::new(*value),
                    load,
                    save,
                )
                .map(|_| ())
            },
        )
        .unwrap();
    // Even an enrolled database cannot stand in for an authorized repair.
    assert!(open_file().is_err());
    db.repair_marker(&apple_key_account(&format!("{base}/keepass"), VAULT), true)
        .unwrap();
    drop(db);
    let reopened = open_file().unwrap();
    let rows = reopened.query(&query(10), None).unwrap().rows;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].event.operation, "historyRepair");
    drop(reopened);
    fs::remove_file(pointer).unwrap();
    assert_eq!(
        open_file().unwrap().query(&query(10), None).unwrap().rows[0]
            .event
            .operation,
        "read"
    );
}

#[test]
fn ciphertext_scope_reopen_and_filters() {
    let dir = root();
    let root = dir.path();
    assert!(matches!(
        AuditStore::open(root, VAULT, &KEY),
        Err(Error::Missing)
    ));
    let db = create(root);
    let name = "agent:synthetic-audit-marker";
    let detail = Details {
        action: Action::AgentRead,
        fields: vec!["password".into(), "username".into()],
        grant: Some(Uuid::new_v4()),
        approval: Some(Approval::OnUse),
    };
    let first = event(name, 1.);
    db.append(&first, &detail).unwrap();
    db.append(&event("human", 2.), &Details::default()).unwrap();
    db.append(&event(name, 2.), &detail).unwrap();
    let page = db.query(&query(1), None).unwrap();
    assert_eq!(page.rows[0].event.actor, name);
    db.append(&event("agent:other", 3.), &Details::default())
        .unwrap();
    let page = db.query(&query(2), page.next).unwrap();
    assert!(page.next.is_none());
    assert_eq!(page.rows[0].event.actor, "human");
    assert_eq!(page.rows[1].details, detail);
    let q = AuditQuery {
        item_id: Some(ID.to_string()),
        outcome: Some("succeeded".into()),
        since: Some(2.),
        until: Some(2.),
        ..query(10)
    };
    assert_eq!(db.query(&q, None).unwrap().rows.len(), 2);
    assert!(db.append(&first, &detail).is_err());
    let mut files = 0;
    for file in fs::read_dir(root).unwrap() {
        let bytes = fs::read(file.unwrap().path()).unwrap();
        assert!(!bytes.starts_with(b"SQLite format 3"));
        assert!(!bytes.windows(name.len()).any(|x| x == name.as_bytes()));
        files += 1;
    }
    assert!(files >= 2);
    drop(db);
    let path = root.join(format!("audit-{VAULT}.db"));
    let original = fs::read(&path).unwrap();
    assert!(AuditStore::open(root, VAULT, &[0; 32]).is_err());
    assert!(matches!(
        AuditStore::create(root, VAULT, &KEY),
        Err(Error::Exists)
    ));
    assert_eq!(fs::read(&path).unwrap(), original);
    let other = Uuid::new_v4();
    fs::copy(&path, root.join(format!("audit-{other}.db"))).unwrap();
    assert!(matches!(
        AuditStore::open(root, other, &KEY),
        Err(Error::WrongStore)
    ));
    let db = open(root);
    let own = db.agent_page("synthetic-audit-marker", 20, None).unwrap();
    assert_eq!(own.rows.len(), 2);
    assert!(own.rows.iter().all(|r| r.event.actor == name));
    assert!(db.agent_page("agent:other", 1, None).is_err());
    db.verify().unwrap();
}

#[test]
fn missing_replaced_damaged_and_unsafe_locations_fail_closed() {
    let dir = root();
    let root = dir.path();
    drop(create(root));
    let path = root.join(format!("audit-{VAULT}.db"));
    let moved = root.join("moved");
    fs::rename(&path, &moved).unwrap();
    assert!(matches!(
        AuditStore::open(root, VAULT, &KEY),
        Err(Error::Missing)
    ));
    assert!(!path.exists());
    #[cfg(windows)]
    {
        fs::hard_link(&moved, &path).unwrap();
        assert!(matches!(
            AuditStore::open(root, VAULT, &KEY),
            Err(Error::UnsafeLocation)
        ));
        fs::remove_file(&path).unwrap();
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{symlink, PermissionsExt};
        symlink(&moved, &path).unwrap();
        assert!(matches!(
            AuditStore::open(root, VAULT, &KEY),
            Err(Error::UnsafeLocation)
        ));
        fs::remove_file(&path).unwrap();
        fs::hard_link(&moved, &path).unwrap();
        assert!(matches!(
            AuditStore::open(root, VAULT, &KEY),
            Err(Error::UnsafeLocation)
        ));
        fs::remove_file(&path).unwrap();
        fs::set_permissions(&moved, fs::Permissions::from_mode(0o644)).unwrap();
        fs::rename(&moved, &path).unwrap();
        assert!(matches!(
            AuditStore::open(root, VAULT, &KEY),
            Err(Error::UnsafeLocation)
        ));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    #[cfg(not(unix))]
    fs::rename(&moved, &path).unwrap();
    let mut bytes = fs::read(&path).unwrap();
    bytes[80] ^= 1;
    fs::write(&path, &bytes).unwrap();
    assert!(AuditStore::open(root, VAULT, &KEY).is_err());
    assert_eq!(fs::read(&path).unwrap(), bytes);
}

#[cfg(target_vendor = "apple")]
#[test]
fn only_pending_enrollment_holds_the_directory_lock_during_open() {
    use crate::enrollment::{enroll_database, locked_directory};
    let root = root();
    let directory = root.path().join("enrollment");
    for phase in [0, 1] {
        let lock = locked_directory(&directory).unwrap();
        let observer = fs::File::open(&directory).unwrap();
        enroll_database(
            lock,
            &directory.join("test.db"),
            |state| {
                assert!(matches!(
                    observer.try_lock(),
                    Err(fs::TryLockError::WouldBlock)
                ));
                state[0] = phase;
                Ok(true)
            },
            |state| {
                assert_eq!((phase, state[0]), (0, 1));
                assert!(matches!(
                    observer.try_lock(),
                    Err(fs::TryLockError::WouldBlock)
                ));
                Ok(())
            },
            |_, create| {
                assert_eq!(create, phase == 0);
                if create {
                    assert!(matches!(
                        observer.try_lock(),
                        Err(fs::TryLockError::WouldBlock)
                    ));
                } else {
                    observer.try_lock().unwrap();
                    observer.unlock().unwrap();
                }
                Ok(())
            },
        )
        .unwrap();
        observer.try_lock().unwrap();
    }
}

// Run this same test in two separate OS processes against one encrypted store.
#[test]
fn concurrent_processes_read_and_append() {
    const CHILD: &str = "CHAIN_SYNTHETIC_AUDIT_CHILD_PATH";
    if let Some(path) = std::env::var_os(CHILD) {
        let db = open(Path::new(&path));
        for _ in 0..16 {
            db.append(&event("human", 4.), &Details::default()).unwrap();
            assert!(!db.query(&query(5), None).unwrap().rows.is_empty());
        }
        return;
    }
    let dir = root();
    let db = create(dir.path());
    let mut children: Vec<_> = (0..2)
        .map(|_| {
            Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "tests::concurrent_processes_read_and_append"])
                .env(CHILD, dir.path())
                .spawn()
                .unwrap()
        })
        .collect();
    for child in &mut children {
        assert!(child.wait().unwrap().success());
    }
    assert_eq!(db.query(&query(100), None).unwrap().rows.len(), 32);
}

struct Source {
    item: Item,
    vault: Uuid,
    checks: usize,
    lock_at: usize,
    stale: bool,
    reads: usize,
}
impl Source {
    fn new() -> Self {
        let item = Item::new(NewItem {
            id: &ID.to_string(),
            revision: REV,
            label: "Synthetic",
            category: Category::Password,
            fields: Map(vec![
                ("password".into(), "fixture-only".into()),
                ("otp".into(), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into()),
                (
                    "file".into(),
                    r#"{"name":"CON.txt","data":"AAEC/w=="}"#.into(),
                ),
            ]),
            field_types: Map(vec![
                ("otp".into(), FieldType::Mfa),
                ("file".into(), FieldType::Attachment),
            ]),
            tags: vec![],
            now: 0.,
            metadata: Map::default(),
            storage_policy: StoragePolicy::ICloud,
        })
        .unwrap();
        Self {
            item,
            vault: VAULT,
            checks: 0,
            lock_at: usize::MAX,
            stale: false,
            reads: 0,
        }
    }
}
impl OwnerSource for Source {
    fn vault(&self) -> Uuid {
        self.vault
    }
    fn check_session(&mut self) -> Result<(), Code> {
        self.checks += 1;
        if self.checks >= self.lock_at {
            Err(Code::Denied)
        } else {
            Ok(())
        }
    }
    fn read(&mut self, _: Uuid) -> Result<Item, Code> {
        self.reads += 1;
        Ok(self.item.clone())
    }
    fn revision(&mut self, _: Uuid) -> Result<String, Code> {
        Ok(if self.stale {
            String::from("changed")
        } else {
            self.item.summary.revision_token()
        })
    }
}

#[test]
fn owner_results_are_scoped_redacted_and_durable() {
    let dir = root();
    let db = create(dir.path());
    let mut src = Source::new();
    let get = |s: &mut Source, k, p| db.disclose_at(s, ID, REV, k, p, || Ok(59.));
    match get(&mut src, "otp", Purpose::LiveCode).unwrap() {
        Disclosure::LiveCode { code, expires_at } => {
            assert_eq!(code.as_str(), "287082");
            assert_eq!(expires_at, 60.);
        }
        _ => panic!("expected OTP"),
    }
    for purpose in [Purpose::PreviewAttachment, Purpose::ShareAttachment] {
        match get(&mut src, "file", purpose).unwrap() {
            Disclosure::Attachment { filename, bytes } => {
                assert_eq!(filename, "_CON.txt");
                assert_eq!(bytes.as_slice(), [0, 1, 2, 255]);
            }
            _ => panic!("expected file"),
        }
    }
    let rows = open(dir.path()).query(&query(10), None).unwrap().rows;
    assert_eq!(rows.len(), 6);
    for pair in rows.chunks_exact(2) {
        assert_eq!(pair[0].event.request_id, pair[1].event.request_id);
        assert_eq!(
            (&*pair[0].event.outcome, &*pair[1].event.outcome),
            ("succeeded", "started")
        );
        assert_eq!(pair[0].details, pair[1].details);
    }
    assert_eq!(rows[0].details.action, Action::ShareAttachment);
    let metadata = format!("{rows:?}");
    for secret in ["GEZDGNBV", "287082", "AAEC/w==", "CON.txt", "fixture-only"] {
        assert!(!metadata.contains(secret));
    }
    assert_eq!(
        get(&mut src, "password", Purpose::LiveCode).err(),
        Some(ReadError::Record(Code::Unsupported))
    );
    src.stale = true;
    assert_eq!(
        get(&mut src, "file", Purpose::ShareAttachment).err(),
        Some(ReadError::Record(Code::Conflict))
    );
    src.stale = false;
    src.item
        .fields
        .insert("file", r#"{"name":"..","data":"AA=="}"#.into());
    assert_eq!(
        get(&mut src, "file", Purpose::ShareAttachment).err(),
        Some(ReadError::Record(Code::InvalidInput))
    );
    src.vault = Uuid::new_v4();
    let reads = src.reads;
    assert_eq!(
        get(&mut src, "otp", Purpose::LiveCode).err(),
        Some(ReadError::Record(Code::Denied))
    );
    assert_eq!(src.reads, reads);
}

#[test]
fn expiry_lock_and_failed_commits_never_return_values() {
    let dir = root();
    let db = create(dir.path());
    let mut src = Source::new();
    let mut times = [59., 59., 60.].into_iter();
    assert_eq!(
        db.disclose_at(&mut src, ID, REV, "otp", Purpose::LiveCode, || Ok(times
            .next()
            .unwrap()))
            .err(),
        Some(ReadError::Record(Code::Expired))
    );
    src.checks = 0;
    src.lock_at = 3;
    assert_eq!(
        db.disclose_at(&mut src, ID, REV, "file", Purpose::ShareAttachment, || Ok(
            59.
        ))
        .err(),
        Some(ReadError::Record(Code::Denied))
    );
    src.lock_at = usize::MAX;
    let fault = open(dir.path());
    fault.db.execute_batch("CREATE TRIGGER refuse BEFORE INSERT ON receipts WHEN new.outcome='succeeded' BEGIN SELECT RAISE(ABORT,'fixture failure'); END").unwrap();
    let reads = src.reads;
    assert_eq!(
        db.disclose_at(&mut src, ID, REV, "otp", Purpose::LiveCode, || Ok(59.))
            .err(),
        Some(ReadError::Audit(Error::Unavailable))
    );
    assert_eq!(src.reads, reads + 1);
    fault.db.execute_batch("DROP TRIGGER refuse; CREATE TRIGGER refuse BEFORE INSERT ON receipts BEGIN SELECT RAISE(ABORT,'fixture failure'); END").unwrap();
    assert_eq!(
        db.disclose_at(&mut src, ID, REV, "file", Purpose::ShareAttachment, || Ok(
            59.
        ))
        .err(),
        Some(ReadError::Audit(Error::Unavailable))
    );
    assert_eq!(src.reads, reads + 1);
}

#[test]
#[ignore = "synthetic capacity measurement"]
fn million_receipts() {
    let dir = root();
    let db = create(dir.path());
    let measure_append = |at| {
        let t = Instant::now();
        for _ in 0..25 {
            db.append(&event("human", at), &Details::default()).unwrap();
        }
        t.elapsed() / 25
    };
    let initial = measure_append(0.);
    // Fixture load in one transaction; the timed appends above/below each use
    // the real public API and a separate FULL synchronous commit.
    db.db
        .execute(
            "WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<999975)
        INSERT INTO receipts(id,at,actor,operation,item,outcome,request,action,fields)
        SELECT randomblob(16),i,CASE WHEN i%4=0 THEN 'agent:fixture' ELSE 'human' END,'read',?,
        CASE WHEN i%3=0 THEN 'denied' ELSE 'succeeded' END,randomblob(16),'operation','' FROM n",
            [ID.as_bytes()],
        )
        .unwrap();
    assert_eq!(
        db.db
            .query_row("SELECT count(*) FROM receipts", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        1_000_000
    );
    let full = measure_append(1_000_001.);
    eprintln!("mean durable append, before / after 1M: {initial:?} / {full:?}");
    for (name, q) in [
        (
            "time",
            AuditQuery {
                since: Some(20_000.),
                until: Some(21_000.),
                ..query(100)
            },
        ),
        (
            "actor",
            AuditQuery {
                actor: Some("agent:fixture".into()),
                ..query(100)
            },
        ),
        (
            "item",
            AuditQuery {
                item_id: Some(ID.to_string()),
                ..query(100)
            },
        ),
        (
            "outcome",
            AuditQuery {
                outcome: Some("denied".into()),
                ..query(100)
            },
        ),
    ] {
        let start = Instant::now();
        let page = db.query(&q, None).unwrap();
        assert_eq!(page.rows.len(), 100);
        assert!(page.next.is_some());
        eprintln!("100 receipts by {name}: {:?}", start.elapsed());
    }
}

#[test]
#[ignore = "synthetic Chainpass history measurement"]
fn chainpass_million_receipts() {
    let dir = root();
    let db = create(dir.path());
    let tool = "chainpass_vercel_project";
    let actor = "agent:fixture";
    // Bulk-load 500,000 requests with two receipts each. Measure only the
    // public API below, including the first actor query after reopening.
    let inserted = db
        .db
        .execute(
            "WITH RECURSIVE requests(i,r) AS (
                VALUES(1,randomblob(16)) UNION ALL
                SELECT i+1,randomblob(16) FROM requests WHERE i<500000
             ), stages(s) AS (VALUES(0),(1))
             INSERT INTO receipts(id,at,actor,operation,item,outcome,request,action,fields)
             SELECT randomblob(16),i*2+s,CASE WHEN i%4=0 THEN ? ELSE 'agent:other' END,
                    'authentication',?,CASE WHEN s=0 THEN 'started' WHEN i%3=0 THEN 'denied'
                    ELSE 'succeeded' END,r,'operation',?
             FROM requests CROSS JOIN stages",
            rusqlite::params![actor, ID.as_bytes(), tool],
        )
        .unwrap();
    assert_eq!(inserted, 1_000_000);
    drop(db);
    let start = Instant::now();
    let db = open(dir.path());
    let reopen = start.elapsed();
    let q = AuditQuery {
        actor: Some(actor.into()),
        ..query(100)
    };
    let start = Instant::now();
    let page = db.query(&q, None).unwrap();
    let first = start.elapsed();
    let start = Instant::now();
    let next = db.query(&q, Some(page.next.unwrap())).unwrap();
    let second = start.elapsed();
    assert!(page.rows.last().unwrap().event.time > next.rows[0].event.time);
    for batch in [page, next] {
        assert_eq!(batch.rows.len(), 100);
        for pair in batch.rows.chunks_exact(2) {
            assert_eq!(pair[0].event.request_id, pair[1].event.request_id);
            assert_eq!(pair[1].event.outcome, "started");
            assert!(matches!(
                pair[0].event.outcome.as_str(),
                "denied" | "succeeded"
            ));
            for row in pair {
                assert_eq!(row.event.actor, actor);
                assert_eq!(row.details.fields, [tool]);
            }
        }
    }
    let details = Details {
        fields: vec![tool.into()],
        ..Details::default()
    };
    let start = Instant::now();
    for i in 0..25 {
        let mut row = event(actor, f64::from(1_000_002 + i * 2));
        row.operation = "authentication".into();
        row.outcome = "started".into();
        db.append(&row, &details).unwrap();
        row.id = Uuid::new_v4().to_string();
        row.time += 1.;
        row.outcome = "succeeded".into();
        db.append(&row, &details).unwrap();
    }
    let pair = start.elapsed() / 25;
    let capacity = db.capacity_percent().unwrap();
    eprintln!("Chainpass 1M: {capacity}% allocated; reopen {reopen:?}; 100 by actor {first:?}, next {second:?}; mean durable pair {pair:?}");
}

#[cfg(unix)]
#[test]
fn open_handle_refuses_permission_change_or_file_substitution() {
    use std::os::unix::fs::PermissionsExt;
    let dir = root();
    let db = create(dir.path());
    let path = dir.path().join(format!("audit-{VAULT}.db"));
    let moved = dir.path().join("original");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(
        db.append(&event("human", 1.), &Details::default()),
        Err(Error::UnsafeLocation)
    ));
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    fs::rename(&path, &moved).unwrap();
    assert!(matches!(db.query(&query(1), None), Err(Error::Missing)));
    let replacement = tempfile::NamedTempFile::new_in(dir.path()).unwrap();
    replacement.persist_noclobber(&path).unwrap();
    assert!(matches!(
        db.append(&event("human", 1.), &Details::default()),
        Err(Error::WrongStore)
    ));
    fs::rename(&moved, &path).unwrap();
    assert!(db.query(&query(1), None).unwrap().rows.is_empty());
}
