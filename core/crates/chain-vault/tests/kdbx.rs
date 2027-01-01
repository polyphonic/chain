mod common;

use chain_vault::{
    digest,
    kdbx::{key, Session},
};
use common::password;
use std::fs;

#[test]
fn existing_key_file_only_vault_keeps_its_original_factors() {
    use chain_vault::kdbx::{unlock_key, DatabaseKey};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("Existing.kdbx");
    let file = dir.path().join("Fixture.key");
    let no_password = String::new();
    let mut raw = [0u8; 32];
    getrandom::fill(&mut raw).unwrap();
    assert!(unlock_key(&no_password, None).is_err());
    assert!(unlock_key(&no_password, Some(&file)).is_err());
    fs::write(&file, []).unwrap();
    assert!(unlock_key(&no_password, Some(&file)).is_err());
    fs::write(&file, raw).unwrap();
    assert!(key(&no_password, Some(&file)).is_err());
    assert!(unlock_key(&"x".repeat(4097), Some(&file)).is_err());
    let original = DatabaseKey::new()
        .with_keyfile(&mut raw.as_slice())
        .unwrap();
    Session::create(&path, "Fixture", original.clone()).unwrap();
    let image = fs::read(&path).unwrap();
    let open = |input: &str| Session::open(&path, unlock_key(input, Some(&file)).unwrap(), None);
    assert!(open(&password()).is_err());
    let mut db = open(&no_password).unwrap();
    assert!(fs::read(&path).unwrap() == image);
    let id = db
        .add_record(&Session::login_record("Mail", "demo", &password()).unwrap())
        .unwrap();
    db.save_in(dir.path(), None).unwrap();
    drop(db);
    raw[0] ^= 1;
    fs::write(&file, raw).unwrap();
    assert!(open(&no_password).is_err());
    let saved = Session::open(&path, original, None).unwrap();
    assert_eq!(saved.record(id).unwrap().summary.label, "Mail");
}

#[test]
fn protected_account_fields_override_an_older_plaintext_mapping() {
    use chain_engine::{policy::FieldType, record::Interchange};
    use keepass::db::EntryId;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("sites.kdbx");
    let master = password();
    let factors = || key(&master, None).unwrap();
    let mut session = Session::create(&path, "Fixture", factors()).unwrap();
    let mut login = Session::login_record("Mail", "fixture", &password()).unwrap();
    login.fields.insert("url", "https://mail.example.org/".into());
    let mail = session.add_record(&login).unwrap();
    let bank = Interchange::decode(br#"{
        "version":2,"category":"bank-account","label":"Bank",
        "fields":{"accountNumber":"0000","url":"https://bank.example.org/"},
        "fieldTypes":{"url":"plaintext"}
    }"#).unwrap().normalized().unwrap();
    let bank = session.add_record(&bank).unwrap();
    session.save_in(dir.path(), None).unwrap();
    let mut db = keepass::Database::open(&mut fs::File::open(&path).unwrap(), factors()).unwrap();
    assert_eq!(session.record(mail).unwrap().field_type("username"), FieldType::Plaintext);
    db.entry_mut(EntryId::from_uuid(mail)).unwrap().set_protected("UserName", "fixture");
    for id in [mail, bank] {
        assert_eq!(session.record(id).unwrap().field_type("url"), FieldType::Plaintext);
        let mut entry = db.entry_mut(EntryId::from_uuid(id)).unwrap();
        let value = entry.get("URL").unwrap().to_owned();
        entry.set_protected("URL", value);
    }
    let mut bytes = Vec::new();
    db.save(&mut bytes, factors()).unwrap();
    fs::write(&path, &bytes).unwrap();
    let session = Session::open(&path, factors(), None).unwrap();
    let login = session.record(mail).unwrap();
    assert_eq!(login.field_type("username"), FieldType::Password);
    assert_eq!(login.field("username"), Some("fixture"));
    for id in [mail, bank] {
        let item = session.record(id).unwrap();
        assert_eq!(item.field_type("url"), FieldType::Password);
        assert!(item.field("url").is_some());
    }
    assert_eq!(fs::read(path).unwrap(), bytes);
}

#[test]
fn wallet_attributes_and_entry_expiry_round_trip_independently() {
    use chain_engine::record::{edit::Mutation, Interchange, Value};
    use keepass::db::EntryId;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("wallet.kdbx");
    let master = password();
    let factors = || key(&master, None).unwrap();
    let mut session = Session::create(&path, "Fixture", factors()).unwrap();
    let mut draft = Interchange::decode(br#"{
        "version":3,"category":"wallet-recovery","label":"Synthetic wallet",
        "fields":{"network":"Ethereum","recoveryPhrase":"fixture words","mnemonicPassphrase":"fixture only",
                  "privateKey":"test only","notes":"first\nsecond"},
        "metadata":{"entryExpiryV1":1893456000}
    }"#).unwrap().normalized().unwrap();
    let id = session.add_record(&draft).unwrap();
    session.save_in(dir.path(), None).unwrap();
    let read = || keepass::Database::open(&mut fs::File::open(&path).unwrap(), factors()).unwrap();
    let db = read();
    let native = db.entry(EntryId::from_uuid(id)).unwrap();
    assert_eq!(native.get("Blockchain"), Some("Ethereum"));
    assert_eq!(native.get("Notes"), Some("first\nsecond"));
    for key in ["Private key", "Recovery phrase", "Mnemonic passphrase", "Notes"] {
        assert!(native.fields[key].is_protected());
    }
    assert!(!native.fields["Blockchain"].is_protected());
    assert_eq!(native.times.expires, Some(true));
    assert_eq!(native.times.expiry.and_utc().timestamp(), 1893456000);
    assert!(!native.get("chain.v1.keepass.record").unwrap().contains("entryExpiryV1"));
    let mut session = Session::open(&path, factors(), None).unwrap();
    draft.metadata.insert("entryExpiryV1", Value::Integer(1893456111));
    let revision = session.password_revision(id).unwrap();
    session.edit(id, &revision, Mutation::Replace(&draft)).unwrap();
    assert_eq!(session.record(id).unwrap().metadata.get("entryExpiryV1"), Some(&Value::Integer(1893456111)));
    draft.metadata.remove("entryExpiryV1");
    let revision = session.password_revision(id).unwrap();
    session.edit(id, &revision, Mutation::Replace(&draft)).unwrap();
    session.save_in(dir.path(), None).unwrap();
    let db = read();
    let native = db.entry(EntryId::from_uuid(id)).unwrap();
    assert_eq!(native.times.expires, Some(false));
    assert_eq!(native.history.as_ref().unwrap().get_entries().len(), 2);
}

#[test]
fn external_moves_cannot_purge_a_restored_entry_or_activate_an_archive() {
    use chain_engine::record::lifecycle::Action;
    use keepass::db::EntryId;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("moves.kdbx");
    let master = password();
    let factors = || key(&master, None).unwrap();
    let mut session = Session::create(&path, "Fixture", factors()).unwrap();
    let login = session.add_login("Archived", "user", &password()).unwrap();
    let archived = session.transition(login, &session.password_revision(login).unwrap(), Action::Archive).unwrap();
    let trash = session.add_login("Deleted", "user", &password()).unwrap();
    let deleted = session.transition(trash, &session.password_revision(trash).unwrap(), Action::Trash).unwrap();
    session.save_in(dir.path(), None).unwrap();
    let mut db = keepass::Database::open(&mut fs::File::open(&path).unwrap(), factors()).unwrap();
    let group = db.entry(EntryId::from_uuid(login)).unwrap().parent().id();
    let root = db.root().id();
    for id in [login, trash] { db.entry_mut(EntryId::from_uuid(id)).unwrap().move_to(root).unwrap(); }
    let ordinary = db.group_mut(group).unwrap().add_entry().id().uuid();
    db.group_mut(group).unwrap().add_entry().set_protected("chain.v1.keepass.record", "invalid");
    let future = {
        let mut root = db.root_mut();
        let mut e = root.add_entry();
        e.set_protected("chain.v2.keepass.record", "unrecognized");
        e.set_protected("Password", "fixture");
        e.id().uuid()
    };
    let mut bytes = Vec::new();
    db.save(&mut bytes, factors()).unwrap();
    fs::write(&path, bytes).unwrap();
    let mut session = Session::open(&path, factors(), None).unwrap();
    assert!(session.record(future).is_err());
    for id in [ordinary, login, trash] { assert!(session.library_record(id).unwrap().is_none()); }
    assert_eq!(session.archived_entries().unwrap().len(), 1);
    assert!(session.purge(trash, &deleted).is_err());
    session.transition(login, &archived, Action::Unarchive).unwrap();
    assert_eq!(session.entry_group(login), Some(root.uuid()));
}

#[test]
fn external_groups_icons_and_protected_strings_survive_chain_changes() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use chain_engine::record::lifecycle::Action;
    use keepass::db::{EntryId, Value};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("external.kdbx");
    let master = password();
    let factors = || key(&master, None).unwrap();
    let read = || keepass::Database::open(&mut fs::File::open(&path).unwrap(), factors()).unwrap();
    let write = |db: &keepass::Database| {
        let mut bytes = Vec::new();
        db.save(&mut bytes, factors()).unwrap();
        fs::write(&path, bytes).unwrap();
    };
    let mut initial = Session::create(&path, "Fixture", factors()).unwrap();
    let login = initial.add_login("Fixture", "user", &password()).unwrap();
    let id = EntryId::from_uuid(login);
    initial.save_in(dir.path(), None).unwrap();
    drop(initial);
    let mut db = read();
    // Treat the original Archive group as an ordinary, pre-existing user group.
    db.meta.custom_data.remove("chain.v1.archive-group");
    let ordinary_archive = db.iter_all_groups().find(|g| g.name == "Archive").unwrap().id();
    db.recycle_bin_mut().unwrap().name = "Local bin".into();
    let bin = db.recycle_bin().unwrap().id();
    let ordinary_deleted = {
        let mut root = db.root_mut();
        let mut folder = root.add_group();
        folder.name = "Recycle Bin".into();
        folder.id()
    };
    let icon = STANDARD.decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=").unwrap();
    let mut entry = db.entry_mut(id).unwrap();
    entry.move_to(ordinary_archive).unwrap();
    entry.set("External reference", Value::protected("fixture field".to_owned()));
    let icon_id = entry.set_icon_custom_new(icon.clone()).id();
    db.meta.recyclebin_enabled = Some(false);
    write(&db);
    let open = || Session::open(&path, factors(), None).unwrap();
    let mut disabled = open();
    let rev = disabled.password_revision(login).unwrap();
    assert!(disabled.transition(login, &rev, Action::Trash).is_err());
    assert_eq!(disabled.password_revision(login).unwrap(), rev);
    db.meta.recyclebin_enabled = Some(true);
    db.entry_mut(id).unwrap().move_to(bin).unwrap();
    write(&db);
    // An external delete has no verified Chain expiry and cannot be purged.
    let mut deleted = open();
    assert!(deleted.library_record(login).unwrap().is_none());
    assert!(deleted.purge(login, &rev).is_err());
    db.entry_mut(id).unwrap().move_to(ordinary_archive).unwrap();
    write(&db);
    let mut session = open();
    let token = session.set_password(login, &rev, &password()).unwrap();
    let token = session.transition(login, &token, Action::Archive).unwrap();
    assert_ne!(session.entry_group(login), Some(ordinary_archive.uuid()));
    for group in [ordinary_archive, ordinary_deleted] {
        assert!(session.groups().iter().any(|g| g.id == group.uuid()));
    }
    let token = session.transition(login, &token, Action::Unarchive).unwrap();
    assert_eq!(session.entry_group(login), Some(ordinary_archive.uuid()));
    let token = session.transition(login, &token, Action::Trash).unwrap();
    assert_eq!(session.entry_group(login), Some(bin.uuid()));
    session.transition(login, &token, Action::Restore).unwrap();
    session.save_in(dir.path(), None).unwrap();
    let db = read();
    assert_eq!(db.recycle_bin().unwrap().name, "Local bin");
    let entry = db.entry(id).unwrap();
    assert_eq!(entry.parent().id(), ordinary_archive);
    let saved = entry.custom_icon().unwrap();
    assert_eq!(saved.id(), icon_id);
    assert_eq!(saved.data, icon);
    assert!(entry.fields["External reference"].is_protected());
    assert_eq!(entry.get("External reference"), Some("fixture field"));
}

#[test]
fn chainlock_guards_create_and_save_and_respects_existing_legacy_locks() {
    use fs2::FileExt;
    use std::io::ErrorKind;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("Sample.v1.kdbx");
    let current = dir.path().join("Sample.v1.kdbx.chainlock");
    let old = dir.path().join("Sample.v1.kdbx.chain-lock");
    let hold = |name: &std::path::Path| {
        let mut options = fs::OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let file = options.open(name).unwrap();
        file.try_lock_exclusive().unwrap();
        file
    };
    let master = uuid::Uuid::new_v4().to_string();
    let create = || Session::create(&path, "Fixture", key(&master, None).unwrap());
    let guard = hold(&current);
    assert!(matches!(create(), Err(e) if e.kind() == ErrorKind::WouldBlock));
    assert!(!path.exists());
    drop(guard);
    fs::remove_file(&current).unwrap();
    let mut session = create().unwrap();
    assert_eq!(fs::metadata(&current).unwrap().len(), 0);
    assert!(!old.exists());
    let before = fs::read(&path).unwrap();
    let value = uuid::Uuid::new_v4().to_string();
    session.add_login("Fixture", "user", &value).unwrap();
    for name in [&current, &old] {
        let guard = hold(name);
        assert_eq!(
            session.save_in(dir.path(), None).unwrap_err().kind(),
            ErrorKind::WouldBlock
        );
        assert_eq!(fs::read(&path).unwrap(), before);
        drop(guard);
    }
    session.save_in(dir.path(), None).unwrap();
    for name in [&current, &old] {
        assert_eq!(fs::metadata(name).unwrap().len(), 0);
        drop(hold(name));
    }
}

#[test]
fn key_backup_keeps_native_provenance_and_original_bytes_across_reopen() {
    use chain_engine::record::{presentation, validate};
    use std::io::Write;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("synthetic.kdbx");
    let mut source = tempfile::NamedTempFile::new_in(dir.path()).unwrap();
    let bytes = b"\xc5\x06\x04\0\0\0\0\x01";
    source.write_all(bytes).unwrap();
    let input = source.into_temp_path();
    let location = input.to_str().unwrap();
    let draft = chain_vault::kdbx::key_record(location, "Fixture").unwrap();
    let master = uuid::Uuid::new_v4().to_string();
    let mut db = Session::create(&path, "Synthetic", key(&master, None).unwrap()).unwrap();
    let id = draft.insert(&mut db, uuid::Uuid::new_v4()).unwrap();
    db.save_in(dir.path(), None).unwrap();
    drop(db);
    let db = Session::open(&path, key(&master, None).unwrap(), None).unwrap();
    let item = db.record(id).unwrap();
    let reviewed = format!("{}@{}", item.summary.revision_token(), db.fingerprint());
    assert_eq!(db.key_backups().unwrap(), vec![(id, "Fixture".into(), reviewed)]);
    assert_eq!(presentation::note_kind(&item), presentation::NoteKind::KeyFile);
    let row: serde_json::Value = serde_json::from_str(&item.encode()).unwrap();
    assert_eq!(
        row["metadata"]["chain"]["keySourceV1"],
        serde_json::json!({"kind":"openPGP","provider":"OpenPGP","path":location})
    );
    let (_, data) = validate::attachment(item.field("attachment").unwrap()).unwrap();
    assert_eq!(data.as_slice(), bytes);
}

#[test]
fn create_edit_reopen_and_change_factors_with_encrypted_backup() {
    let master = uuid::Uuid::new_v4().to_string();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("synthetic.kdbx");
    let mut s = Session::create(&path, "Synthetic", key(&master, None).unwrap()).unwrap();
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("../../../../Tests/Fixtures/password-edit.json")).unwrap();
    let field = |name: &str| fixture[name].as_str().unwrap();
    let id = s
        .add_login(field("label"), field("username"), field("original"))
        .unwrap();
    let first = s.save_in(dir.path(), None).unwrap();
    drop(s);
    let mut s = Session::open(&path, key(&master, None).unwrap(), Some(&first)).unwrap();
    assert_eq!(s.entries(), vec![(id, "Synthetic login".into())]);
    let reviewed = s.password_revision(id).unwrap();
    for invalid in fixture["invalid"].as_array().unwrap() {
        assert!(s
            .set_password(id, &reviewed, invalid.as_str().unwrap())
            .is_err());
        assert_eq!(s.password_revision(id).unwrap(), reviewed);
    }
    let revision = s.set_password(id, &reviewed, field("replacement")).unwrap();
    assert_ne!(revision, reviewed);
    assert!(s.set_password(id, &reviewed, &password()).is_err());
    let second = s.save_in(dir.path(), None).unwrap();
    let reopened = Session::open(&path, key(&master, None).unwrap(), Some(&second)).unwrap();
    assert_eq!(reopened.password_revision(id).unwrap(), revision);
    let db = keepass::Database::open(
        &mut fs::File::open(&path).unwrap(),
        key(&master, None).unwrap(),
    )
    .unwrap();
    let e = db.iter_all_entries().next().unwrap();
    assert_eq!(e.id().uuid(), id);
    assert_eq!(e.get_password(), Some(field("replacement")));
    assert_eq!(e.get_username(), Some(field("username")));
    assert_eq!(e.get_title(), Some(field("label")));
    assert!(e.fields["Password"].is_protected());
    assert!(!e.history.as_ref().unwrap().get_entries().is_empty());
    assert!(Session::open(&path, key(&password(), None).unwrap(), Some(&second)).is_err());
    let next_master = password();
    let keyfile = dir.path().join("synthetic.key");
    let mut key_bytes = [0; 32];
    getrandom::fill(&mut key_bytes).unwrap();
    fs::write(&keyfile, key_bytes).unwrap();
    let third = s
        .save_in(dir.path(), Some(key(&next_master, Some(&keyfile)).unwrap()))
        .unwrap();
    drop(s);
    assert!(Session::open(&path, key(&master, None).unwrap(), Some(&third)).is_err());
    assert!(Session::open(&path, key(&next_master, None).unwrap(), Some(&third)).is_err());
    assert!(Session::open(
        &path,
        key(&next_master, Some(&keyfile)).unwrap(),
        Some(&third)
    )
    .is_ok());
    assert!(chain_vault::kdbx::versions(&path).unwrap().is_empty());
    let backups: Vec<_> = fs::read_dir(dir.path().join("Backups/KeePass"))
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with("backup.kdbx"))
        .collect();
    assert_eq!(backups.len(), 3);
    let mut restored_entries = 0;
    for file in backups {
        let restored = keepass::Database::open(
            &mut fs::File::open(file.path()).unwrap(),
            key(&master, None).unwrap(),
        )
        .unwrap();
        restored_entries += restored.num_entries();
        assert!(!fs::read(file.path())
            .unwrap()
            .windows(master.len())
            .any(|v| v == master.as_bytes()));
    }
    assert_eq!(
        restored_entries, 2,
        "Encrypted predecessors must remain readable with original factors"
    );
}
#[test]
fn competing_writers_reject_stale_save_and_preserve_current_bytes() {
    let master = uuid::Uuid::new_v4().to_string();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("synthetic.kdbx");
    let mut a = Session::create(&path, "Synthetic", key(&master, None).unwrap()).unwrap();
    let mut b = Session::open(&path, key(&master, None).unwrap(), Some(&a.fingerprint())).unwrap();
    a.add_login("A", "user", &password()).unwrap();
    a.save_in(dir.path(), None).unwrap();
    let latest = fs::read(&path).unwrap();
    b.add_login("B", "user", &password()).unwrap();
    assert!(b.save_in(dir.path(), None).is_err());
    assert_eq!(fs::read(&path).unwrap(), latest);
}
#[test]
fn missing_external_corrupted_and_existing_targets_are_never_replaced() {
    let master = uuid::Uuid::new_v4().to_string();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("synthetic.kdbx");
    assert!(Session::open(&path, key(&master, None).unwrap(), None).is_err());
    assert!(!path.exists());
    fs::write(&path, b"external-or-corrupted").unwrap();
    assert!(Session::open(&path, key(&master, None).unwrap(), None).is_err());
    assert!(Session::create(&path, "Synthetic", key(&master, None).unwrap()).is_err());
    assert_eq!(fs::read(&path).unwrap(), b"external-or-corrupted");
}
#[test]
fn moved_known_file_can_reopen_without_recreating_old_path() {
    let master = uuid::Uuid::new_v4().to_string();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("synthetic.kdbx");
    let s = Session::create(&path, "Synthetic", key(&master, None).unwrap()).unwrap();
    let receipt = s.fingerprint();
    drop(s);
    let moved = dir.path().join("moved.kdbx");
    fs::rename(&path, &moved).unwrap();
    assert!(Session::open(&path, key(&master, None).unwrap(), Some(&receipt)).is_err());
    assert!(Session::open(&moved, key(&master, None).unwrap(), Some(&receipt)).is_ok());
    assert!(!path.exists());
    assert_eq!(digest(&fs::read(moved).unwrap()), receipt);
}

#[test]
fn typed_records_use_native_fields_binaries_and_shared_lifecycle() {
    use chain_engine::record::{
        edit::Mutation, lifecycle::Action, Interchange, Map, StoragePolicy,
    };
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("typed.kdbx");
    let master = uuid::Uuid::new_v4().to_string();
    Session::create(&path, "Synthetic", key(&master, None).unwrap()).unwrap();
    // Simulate a synced or restored file on a device with no receipt.
    let mut s = Session::open(&path, key(&master, None).unwrap(), None).unwrap();
    let otp = Interchange::decode(br#"{"version":1,"category":"totp","label":"Synthetic OTP","fields":{"value":"JBSWY3DPEHPK3PXP","account":"example:owner"}}"#).unwrap();
    let otp_id = s.add_record(&otp).unwrap();
    let mut login = Interchange::decode(br#"{"version":2,"category":"login","label":"Synthetic login","fields":{"username":"user","password":"synthetic-initial","custom":"synthetic-custom","document":"{\"name\":\"synthetic.bin\",\"data\":\"AAEC\"}"},"fieldTypes":{"custom":"password","document":"attachment"}}"#).unwrap();
    login.storage_policy = StoragePolicy::LocalOnly;
    assert!(s.add_record(&login).is_err());
    login.storage_policy = StoragePolicy::ICloud;
    let id = s.add_record(&login).unwrap();
    s.transition(
        otp_id,
        &s.password_revision(otp_id).unwrap(),
        Action::LinkOtp(Some(id.to_string())),
    )
    .unwrap();
    let rev = s
        .transition(
            id,
            &s.password_revision(id).unwrap(),
            Action::Favorite(true),
        )
        .unwrap();
    use chain_vault::kdbx::GroupChange;
    let folder = uuid::Uuid::new_v4();
    for name in ["Archive", " recycle BIN ", "ARCHIVE", "categories"] {
        assert!(s.change_group(GroupChange::Create {
            parent: s.root_id(), id: folder, name: name.into(),
        }).is_err());
    }
    s.change_group(GroupChange::Create {
        parent: s.root_id(), id: folder, name: "Work".into(),
    }).unwrap();
    assert!(s.change_group(GroupChange::Rename { id: folder, name: "Recycle Bin".into() }).is_err());
    s.change_group(GroupChange::Assign { entry: id, expected: rev, to: folder }).unwrap();
    let rev = s.password_revision(id).unwrap();
    let archived = s.transition(id, &rev, Action::Archive).unwrap();
    assert!(s.transition(id, &rev, Action::Unarchive).is_err());
    assert!(s.transition(id, &archived, Action::Restore).is_err());
    let receipt = s.save_in(dir.path(), None).unwrap();
    drop(s);
    let mut s = Session::open(&path, key(&master, None).unwrap(), Some(&receipt)).unwrap();
    assert!(s.entries().is_empty());
    assert!(s.record(id).is_err() && s.record(otp_id).is_err());
    let rows = s.archived_entries().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, id);
    assert_eq!(rows[0].destination, folder);
    let rev = s.transition(id, &rows[0].revision, Action::Unarchive).unwrap();
    assert!(s.archived_entries().unwrap().is_empty());
    assert_eq!(s.entry_group(id), Some(folder));
    assert_eq!(s.record(otp_id).unwrap().summary.linked_login_id, Some(s.record(id).unwrap().summary.id));
    assert!(chain_engine::record::is_favorite(&s.record(id).unwrap()).unwrap());
    let rev = s.transition(id, &rev, Action::Trash).unwrap();
    s.save_in(dir.path(), None).unwrap();
    let trashed = keepass::Database::open(
        &mut fs::File::open(&path).unwrap(),
        key(&master, None).unwrap(),
    )
    .unwrap();
    assert_eq!(trashed.recycle_bin().unwrap().name, "Recycle Bin");
    assert_eq!(
        trashed
            .entry(keepass::db::EntryId::from_uuid(id))
            .unwrap()
            .parent()
            .id(),
        trashed.recycle_bin().unwrap().id()
    );
    assert!(s.record(otp_id).unwrap().summary.linked_login_id.is_none());
    let rev = s.transition(id, &rev, Action::Restore).unwrap();
    s.edit(
        id,
        &rev,
        Mutation::Fields {
            values: Map(vec![("username".into(), "updated-user".into())]),
            label: Some("Renamed"),
        },
    )
    .unwrap();
    let receipt = s.save_in(dir.path(), None).unwrap();
    drop(s);
    let s = Session::open(&path, key(&master, None).unwrap(), Some(&receipt)).unwrap();
    let item = s.record(id).unwrap();
    assert!(chain_engine::record::is_favorite(&item).unwrap());
    assert_eq!(item.field("username"), Some("updated-user"));
    assert!(
        chain_engine::record::validate::attachment(item.field("document").unwrap())
            .unwrap()
            .1
            == [0, 1, 2]
    );
    let db = keepass::Database::open(
        &mut fs::File::open(&path).unwrap(),
        key(&master, None).unwrap(),
    )
    .unwrap();
    let entry = db.entry(keepass::db::EntryId::from_uuid(id)).unwrap();
    assert!(entry.fields["custom"].is_protected());
    assert!(
        entry
            .attachment_by_name("synthetic.bin")
            .unwrap()
            .data
            .get()
            == &[0, 1, 2]
    );
    let entry = db.entry(keepass::db::EntryId::from_uuid(otp_id)).unwrap();
    assert!(entry.fields["otp"].is_protected());
    assert_eq!(
        chain_engine::record::totp_from_uri(entry.get("otp").unwrap())
            .unwrap()
            .account,
        "example:owner"
    );
    drop(db);
    let mut s = Session::open(&path, key(&master, None).unwrap(), None).unwrap();
    let rev = s
        .transition(id, &s.password_revision(id).unwrap(), Action::Trash)
        .unwrap();
    s.purge(id, &rev).unwrap();
    s.save_in(dir.path(), None).unwrap();
    let db = keepass::Database::open(
        &mut fs::File::open(&path).unwrap(),
        key(&master, None).unwrap(),
    )
    .unwrap();
    assert!(db.deleted_objects.contains_key(&id));
    assert!(db.entry(keepass::db::EntryId::from_uuid(id)).is_none());
    assert!(db
        .iter_all_attachments()
        .all(|b| b.data.get().as_slice() != [0u8, 1, 2]));
}

#[test]
fn groups_and_large_native_attachment_survive_moves_and_reopen() {
    use chain_vault::kdbx::GroupChange;
    use uuid::Uuid;
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("synthetic.kdbx");
    let master = Uuid::new_v4().to_string();
    let mut session = Session::create(&db, "Synthetic", key(&master, None).unwrap()).unwrap();
    let root = session.groups()[0].id;
    let folder = Uuid::new_v4();
    session
        .change_group(GroupChange::Create {
            parent: root,
            id: folder,
            name: "First".into(),
        })
        .unwrap();
    session
        .change_group(GroupChange::Rename {
            id: folder,
            name: "Renamed".into(),
        })
        .unwrap();
    let entry = session.add_login("Synthetic", "user", &password()).unwrap();
    let path = dir.path().join("sample.bin");
    let bytes = vec![42u8; 10000];
    fs::write(&path, &bytes).unwrap();
    session
        .attach(entry, &session.password_revision(entry).unwrap(), &path)
        .unwrap();
    session
        .change_group(GroupChange::Assign {
            entry,
            expected: session.password_revision(entry).unwrap(),
            to: folder,
        })
        .unwrap();
    assert!(session
        .change_group(GroupChange::RemoveEmpty { id: folder })
        .is_err());
    session.save_in(dir.path(), None).unwrap();
    drop(session);
    let mut session = Session::open(&db, key(&master, None).unwrap(), None).unwrap();
    let revision = session.password_revision(entry).unwrap();
    assert_eq!(
        session.attachments(entry).unwrap(),
        vec![("sample.bin".to_owned(), bytes.len())]
    );
    let out = dir.path().join("export.bin");
    session
        .export_attachment(entry, &revision, "sample.bin", &out)
        .unwrap();
    assert_eq!(fs::read(&out).unwrap(), bytes);
    assert!(session
        .export_attachment(entry, &revision, "sample.bin", &out)
        .is_err());
    session
        .change_group(GroupChange::Assign {
            entry,
            expected: revision,
            to: root,
        })
        .unwrap();
    session
        .change_group(GroupChange::RemoveEmpty { id: folder })
        .unwrap();
    session
        .remove_attachment(
            entry,
            &session.password_revision(entry).unwrap(),
            "sample.bin",
        )
        .unwrap();
    session.save_in(dir.path(), None).unwrap();
    let model = keepass::Database::open(
        &mut fs::File::open(db).unwrap(),
        key(&master, None).unwrap(),
    )
    .unwrap();
    assert!(model.deleted_objects.contains_key(&folder));
    let current = model.entry(keepass::db::EntryId::from_uuid(entry)).unwrap();
    assert_eq!(current.parent().id().uuid(), root);
    assert!(current.attachment_by_name("sample.bin").is_none());
    let versions = current.history.as_ref().unwrap().get_entries().len();
    let previous = current.historical(versions - 1).unwrap();
    assert_eq!(
        previous
            .attachment_by_name("sample.bin")
            .unwrap()
            .data
            .get(),
        &bytes
    );
}

#[test]
fn offline_branches_merge_into_a_new_file_or_report_same_entry_conflict() {
    let directory = tempfile::tempdir().unwrap();
    let path = |name: &str| directory.path().join(name);
    let master = uuid::Uuid::new_v4().to_string();
    let key = || key(&master, None).unwrap();
    let base_file = path("base.kdbx");
    let mut base = Session::create(&base_file, "Synthetic", key()).unwrap();
    let original = password();
    let first = base.add_login("First", "user", &original).unwrap();
    let second = base.add_login("Second", "user", &original).unwrap();
    base.save_in(directory.path(), None).unwrap();
    let left_file = path("left.kdbx");
    let right_file = path("offline.kdbx");
    fs::copy(&base_file, &left_file).unwrap();
    fs::copy(&base_file, &right_file).unwrap();
    let mut left = Session::open(&left_file, key(), None).unwrap();
    let mut right = Session::open(&right_file, key(), None).unwrap();
    let left_password = password();
    let right_password = password();
    left.set_password(
        first,
        &left.password_revision(first).unwrap(),
        &left_password,
    )
    .unwrap();
    right
        .set_password(
            second,
            &right.password_revision(second).unwrap(),
            &right_password,
        )
        .unwrap();
    right.add_login("New", "user", &password()).unwrap();
    left.save_in(directory.path(), None).unwrap();
    right.save_in(directory.path(), None).unwrap();
    let originals = [&base_file, &left_file, &right_file].map(|p| fs::read(p).unwrap());
    let output = path("merged.kdbx");
    left.merge_copy(&base, &right, &output).unwrap();
    assert_eq!(
        [&base_file, &left_file, &right_file].map(|p| fs::read(p).unwrap()),
        originals
    );
    let merged = Session::open(&output, key(), None).unwrap();
    assert_eq!(merged.entries().len(), 3);
    assert!(merged.record(first).unwrap().field("password") == Some(left_password.as_str()));
    assert!(merged.record(second).unwrap().field("password") == Some(right_password.as_str()));
    right
        .set_password(first, &right.password_revision(first).unwrap(), &password())
        .unwrap();
    right.save_in(directory.path(), None).unwrap();
    let refused = path("conflict.kdbx");
    assert!(left.merge_copy(&base, &right, &refused).is_err());
    assert!(!refused.exists());
}

#[test]
fn manager_batches_check_limits_and_cancellation_before_installing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("Synthetic.kdbx");
    let key = key(&uuid::Uuid::new_v4().to_string(), None).unwrap();
    let mut db = Session::create(&path, "Synthetic", key.clone()).unwrap();
    let before = fs::read(&path).unwrap();
    let mut records: Vec<_> = (0..5000)
        .map(|n| Session::login_record(&format!("Mail {n}"), "demo", &password()).unwrap())
        .collect();
    // The exact same row count can fit with fewer fields.
    assert!(db.import_records_fit(&records).unwrap());
    for record in &mut records {
        record.fields.insert("url", "https://example.test".into());
    }
    assert!(!db.import_records_fit(&records).unwrap());
    assert!(db.import_records(&records, || Ok(())).is_err());
    let small = &records[..2];
    assert!(db.import_records_fit(small).unwrap());
    let mut checks = 0;
    let result = db.import_records(small, || {
        checks += 1;
        if checks > small.len() {
            return Err(std::io::ErrorKind::Interrupted.into());
        }
        Ok(())
    });
    assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::Interrupted);
    assert!(db.entries().is_empty());
    assert!(fs::read(&path).unwrap() == before);
    db.import_records(small, || Ok(())).unwrap();
    db.save_in(dir.path(), None).unwrap();
    assert_eq!(Session::open(&path, key, None).unwrap().entries().len(), 2);
}

#[test]
fn reviewed_csv_batches_preserve_links_and_rerun_without_duplicates() {
    use chain_engine::record::csv::Format;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("synthetic.kdbx");
    let csv = dir.path().join("synthetic.csv");
    fs::write(&csv,b"title,username,password,otpauth\nSynthetic,one,first-synthetic,\nSynthetic,two,second-synthetic,otpauth://totp/Synthetic?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ\n").unwrap();
    let master = uuid::Uuid::new_v4().to_string();
    let mut vault = Session::create(&path, "Synthetic", key(&master, None).unwrap()).unwrap();
    let preview = vault.preview_csv(&csv, Format::Generic).unwrap();
    assert_eq!(
        preview.rows(),
        [(2, "insert"), (3, "insert"), (3, "insert")]
    );
    assert_eq!(preview.apply().unwrap(), 3);
    vault.save_in(dir.path(), None).unwrap();
    let mut reopened = Session::open(&path, key(&master, None).unwrap(), None).unwrap();
    let entries = reopened.entries();
    let login = entries
        .iter()
        .find(|(_, title)| title == "Synthetic (two)")
        .unwrap()
        .0;
    let otp = entries
        .iter()
        .find(|(_, title)| title == "Synthetic (two) TOTP")
        .unwrap()
        .0;
    assert!(reopened
        .record(otp)
        .unwrap()
        .summary
        .linked_login_id
        .unwrap()
        .eq_ignore_ascii_case(&login.to_string()));
    let before = fs::read(&path).unwrap();
    let repeat = reopened.preview_csv(&csv, Format::Generic).unwrap();
    assert!(repeat.rows().iter().all(|(_, s)| *s == "unchanged"));
    assert!(!repeat.can_apply());
    fs::write(
        &csv,
        b"title,username,password\nSynthetic,one,changed-synthetic\nNew,three,new-synthetic\n",
    )
    .unwrap();
    let conflict = reopened.preview_csv(&csv, Format::Generic).unwrap();
    assert_eq!(conflict.rows(), [(2, "conflict"), (3, "insert")]);
    assert!(conflict.apply().is_err());
    assert_eq!(before, fs::read(&path).unwrap());
}
