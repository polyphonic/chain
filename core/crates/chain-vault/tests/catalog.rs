mod common;
#[cfg(windows)]
mod windows_agents;

use chain_vault::catalog::{Location, Store};
use common::password;
use std::fs;

#[cfg(windows)]
#[test]
fn restore_holds_the_selected_version_through_staging() {
    use chain_vault::kdbx::{key, Session};
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("Fixture.kdbx");
    let restored = dir.path().join("Restored.kdbx");
    let mut store = Store::open(dir.path()).unwrap();
    let first = password();
    let second = password();
    let old = || key(&first, None).unwrap();
    let new = || key(&second, None).unwrap();
    let id = store
        .create_kdbx("Fixture".into(), file.clone(), old())
        .unwrap();
    let before = fs::read(&file).unwrap();
    let mut db = Session::open(&file, old(), Some(&chain_vault::digest(&before))).unwrap();
    store.save_kdbx(id, &mut db, Some(new())).unwrap();
    let after = fs::read(&file).unwrap();
    let db = Session::open(&file, new(), Some(&chain_vault::digest(&after))).unwrap();
    let versions = store.access(id, &db).unwrap().versions(&db).unwrap();
    let point = Session::open(&versions[0], old(), None).unwrap();
    let checked = std::cell::Cell::new(false);
    assert!(store
        .restore_local_version(id, &db, &point, restored.clone(), || !checked.replace(true))
        .is_err());
    assert!(!restored.exists());
    assert!(store
        .restore_local_version(id, &db, &db, restored.clone(), || true)
        .is_err());
    assert!(!restored.exists());
    fs::write(&versions[0], &after).unwrap();
    assert!(store
        .restore_local_version(id, &db, &point, restored.clone(), || true)
        .is_err());
    assert!(!restored.exists());
    fs::write(&versions[0], &before).unwrap();
    store
        .restore_local_version(id, &db, &point, restored.clone(), || true)
        .unwrap();
    assert_eq!(fs::read(&restored).unwrap(), before);
    assert_eq!(fs::read(&file).unwrap(), after);
    assert!(Session::open(&restored, old(), None).is_ok());
    assert!(Session::open(&restored, new(), None).is_err());
}

#[cfg(windows)]
#[test]
fn local_snapshot_uses_the_current_authenticated_image_and_audits_access() {
    use chain_vault::kdbx::{key, Session};
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("Snapshot.kdbx");
    let mut store = Store::open(dir.path()).unwrap();
    let secret = password();
    let factors = || key(&secret, None).unwrap();
    let id = store
        .create_kdbx("Snapshot".into(), file.clone(), factors())
        .unwrap();
    let original = fs::read(&file).unwrap();
    let db = Session::open(&file, factors(), Some(&chain_vault::digest(&original))).unwrap();
    let access = store.access(id, &db).unwrap();
    let attempts = std::cell::Cell::new(0);
    assert!(access
        .local_snapshot(&db, || {
            attempts.set(attempts.get() + 1);
            attempts.get() == 1
        })
        .is_err());
    assert!(access.versions(&db).unwrap().is_empty());
    assert!(access.local_snapshot(&db, || true).unwrap());
    assert!(!access.local_snapshot(&db, || true).unwrap());
    let versions = access.versions(&db).unwrap();
    assert_eq!(versions.len(), 1);
    let path = &versions[0];
    assert_eq!(fs::read(path).unwrap(), original);
    assert_eq!(
        Session::open(path, factors(), None).unwrap().root_id(),
        db.root_id()
    );
    let audit = access.activity(&db).unwrap();
    for outcome in ["failed", "started", "succeeded"] {
        assert!(audit
            .rows
            .iter()
            .any(|event| event.operation == "backup" && event.outcome == outcome));
    }
    assert_eq!(fs::read(&file).unwrap(), original);
    fs::write(&file, b"unrelated replacement").unwrap();
    assert!(access.local_snapshot(&db, || true).is_err());
    assert_eq!(fs::read(path).unwrap(), original);
    assert_eq!(fs::read(&file).unwrap(), b"unrelated replacement");
}

#[test]
fn locate_checks_saved_identity_before_replacing_known_location() {
    let dir = tempfile::tempdir().unwrap();
    let original = dir.path().join("original.kdbx");
    let other = dir.path().join("other.kdbx");
    fs::write(&original, b"synthetic-original").unwrap();
    fs::write(&other, b"synthetic-other").unwrap();
    let mut catalog = chain_vault::catalog::Catalog::default();
    let id = catalog
        .add(
            "Known".into(),
            Location::Kdbx {
                path: original.clone(),
                writable_digest: Some(chain_vault::digest(b"synthetic-original")),
            },
        )
        .unwrap();
    let before = catalog.clone();
    assert!(catalog.relocate(id, &other).is_err());
    assert_eq!(catalog, before);
    let moved = dir.path().join("moved.kdbx");
    fs::rename(&original, &moved).unwrap();
    catalog.relocate(id, &moved).unwrap();
    assert_eq!(
        catalog.entries[0].location_label(),
        moved.canonicalize().unwrap().to_string_lossy()
    );
    assert!(!original.exists());
}

#[test]
fn rejected_addition_does_not_change_catalog_or_selection() {
    let mut catalog = chain_vault::catalog::Catalog::default();
    let before = catalog.clone();
    assert!(catalog
        .add(
            "".into(),
            Location::Kdbx {
                path: "/synthetic.kdbx".into(),
                writable_digest: None,
            }
        )
        .is_err());
    assert_eq!(catalog, before);
}

#[cfg(unix)]
#[test]
fn hardlinked_catalog_and_symlink_lock_fail_without_changing_targets() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("catalog");
    let mut store = Store::open(&root).unwrap();
    store.save().unwrap();
    let original = fs::read(root.join("vault-catalog.json")).unwrap();
    fs::hard_link(root.join("vault-catalog.json"), root.join("alias")).unwrap();
    assert!(Store::open(&root).is_err());
    assert!(store.save().is_err());
    assert_eq!(fs::read(root.join("alias")).unwrap(), original);
    fs::remove_file(root.join("alias")).unwrap();
    fs::remove_file(root.join("vault-catalog.lock")).unwrap();
    std::os::unix::fs::symlink(
        root.join("vault-catalog.json"),
        root.join("vault-catalog.lock"),
    )
    .unwrap();
    assert!(store.save().is_err());
    assert_eq!(fs::read(root.join("vault-catalog.json")).unwrap(), original);
}

#[test]
fn selection_location_and_receipt_survive_restart() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = Store::open(&dir.path().join("catalog")).unwrap();
    let file = dir.path().join("Personal.kdbx");
    let id = store
        .catalog
        .add(
            "Personal".into(),
            Location::Kdbx {
                path: file.clone(),
                writable_digest: None,
            },
        )
        .unwrap();
    store.save().unwrap();
    let reopened = Store::open(&dir.path().join("catalog")).unwrap();
    assert_eq!(reopened.catalog.selected, Some(id));
    assert_eq!(
        reopened.catalog.entries[0].label(),
        "Personal (KeePass compatible)"
    );
    assert_eq!(
        reopened.catalog.entries[0].location_label(),
        file.to_string_lossy()
    );
    assert!(!file.exists(), "catalog registration never creates a vault");
}
#[test]
fn stale_catalog_write_cannot_erase_other_process_selection() {
    let dir = tempfile::tempdir().unwrap();
    let mut a = Store::open(&dir.path().join("catalog")).unwrap();
    let mut b = Store::open(&dir.path().join("catalog")).unwrap();
    let id = a
        .catalog
        .add(
            "A".into(),
            Location::Kdbx {
                path: dir.path().join("a.kdbx"),
                writable_digest: None,
            },
        )
        .unwrap();
    a.save().unwrap();
    assert!(b.save().is_err());
    assert_eq!(
        Store::open(&dir.path().join("catalog"))
            .unwrap()
            .catalog
            .selected,
        Some(id)
    );
}
#[test]
fn malformed_or_unknown_catalog_never_becomes_empty() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("catalog");
    Store::open(&root).unwrap();
    let path = root.join("vault-catalog.json");
    for bytes in [
        b"broken".as_slice(),
        br#"{"version":2,"selected":null,"entries":[]}"#,
        br#"{"version":1,"selected":null,"entries":[],"future":true}"#,
    ] {
        fs::write(&path, bytes).unwrap();
        assert!(Store::open(&dir.path().join("catalog")).is_err());
        assert_eq!(fs::read(&path).unwrap(), bytes);
    }
}
#[cfg(unix)]
#[test]
fn symlink_catalog_refuses_to_overwrite_target() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("target");
    fs::write(&target, b"retain").unwrap();
    Store::open(&dir.path().join("catalog")).unwrap();
    std::os::unix::fs::symlink(&target, dir.path().join("catalog/vault-catalog.json")).unwrap();
    assert!(Store::open(&dir.path().join("catalog")).is_err());
    assert_eq!(fs::read(&target).unwrap(), b"retain");
}

#[test]
fn stale_catalog_cannot_create_an_orphan_or_replace_a_missing_vault() {
    use chain_vault::kdbx::key;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("catalog");
    let path = dir.path().join("known.kdbx");
    let mut writer = Store::open(&root).unwrap();
    let mut stale = Store::open(&root).unwrap();
    writer
        .catalog
        .add(
            "Known".into(),
            Location::Kdbx {
                path: path.clone(),
                writable_digest: None,
            },
        )
        .unwrap();
    writer.save().unwrap();
    for (store, target) in [
        (&mut stale, dir.path().join("orphan.kdbx")),
        (&mut writer, path),
    ] {
        assert!(store
            .create_kdbx(
                "Synthetic".into(),
                target.clone(),
                key(&password(), None).unwrap()
            )
            .is_err());
        assert!(!target.exists());
    }
    assert_eq!(Store::open(&root).unwrap().catalog.entries.len(), 1);
}

#[test]
fn save_preserves_other_selection_and_a_stale_editor_cannot_replace_the_receipt() {
    use chain_vault::kdbx::{key, Session};
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("catalog");
    let path = dir.path().canonicalize().unwrap().join("work.kdbx");
    let master = password();
    let factor = || key(&master, None).unwrap();
    let mut editor = Store::open(&root).unwrap();
    let id = editor
        .create_kdbx("Work".into(), path.clone(), factor())
        .unwrap();
    let Location::Kdbx {
        writable_digest, ..
    } = &editor.catalog.entries[0].location
    else {
        panic!()
    };
    let mut first = Session::open(&path, factor(), writable_digest.as_deref()).unwrap();
    let mut stale = Session::open(&path, factor(), writable_digest.as_deref()).unwrap();

    let mut other = Store::open(&root).unwrap();
    let selected = other
        .catalog
        .add(
            "Other".into(),
            Location::Kdbx {
                path: dir.path().join("other.kdbx"),
                writable_digest: None,
            },
        )
        .unwrap();
    other.save().unwrap();
    first.add_login("Synthetic", "user", &password()).unwrap();
    editor.save_kdbx(id, &mut first, None).unwrap();
    assert!(other.save_kdbx(id, &mut stale, None).is_err());
    let readback = Store::open(&root).unwrap();
    assert_eq!(readback.catalog.selected, Some(selected));
    assert_eq!(readback.catalog.entries.len(), 2);
    let Location::Kdbx {
        writable_digest, ..
    } = &readback.catalog.entries[0].location
    else {
        panic!()
    };
    let session = Session::open(&path, factor(), writable_digest.as_deref()).unwrap();
    assert_eq!(session.entries().len(), 1);
}

#[test]
fn blocked_device_audit_prevents_password_write() {
    use chain_vault::kdbx::{key, Session};
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("device");
    let path = dir.path().canonicalize().unwrap().join("synthetic.kdbx");
    let master = password();
    let factors = || key(&master, None).unwrap();
    let mut store = Store::open(&home).unwrap();
    let vault = store
        .create_kdbx("Synthetic".into(), path.clone(), factors())
        .unwrap();
    let Location::Kdbx {
        writable_digest, ..
    } = &store.catalog.entries[0].location
    else {
        panic!()
    };
    let mut session = Session::open(&path, factors(), writable_digest.as_deref()).unwrap();
    let login = session.add_login("Synthetic", "user", &password()).unwrap();
    store.save_kdbx(vault, &mut session, None).unwrap();
    let revision = session.password_revision(login).unwrap();
    let original = fs::read(&path).unwrap();
    fs::write(home.join("edit-audit"), b"synthetic blockage").unwrap();
    assert!(store
        .edit_password(vault, session, login, &revision, &password())
        .is_err());
    assert!(fs::read(&path).unwrap() == original);
}

#[test]
fn fresh_catalog_restores_exact_version_using_original_factors_without_overwrite() {
    use chain_vault::{
        catalog::Store,
        kdbx::{key, Session},
    };
    let dir = tempfile::tempdir().unwrap();
    let original = dir.path().join("Synthetic.kdbx");
    let restored = dir.path().join("Recovered.kdbx");
    let master = password();
    let factors = || key(&master, None).unwrap();
    let mut db = Session::create(&original, "Synthetic", factors()).unwrap();
    let first = password();
    let login = db.add_login("Login", "synthetic-user", &first).unwrap();
    db.save_in(dir.path(), None).unwrap();
    let reviewed = db.password_revision(login).unwrap();
    db.set_password(login, &reviewed, &password()).unwrap();
    db.save_in(dir.path(), None).unwrap();
    let mut fresh = Store::open(&dir.path().join("fresh-device")).unwrap();
    let backup = std::fs::read_dir(dir.path().join("Backups/KeePass"))
        .unwrap()
        .flatten()
        .map(|p| p.path())
        .filter(|p| p.to_string_lossy().ends_with(".backup.kdbx"))
        .find(|p| {
            Session::open(p, factors(), None)
                .unwrap()
                .record(login)
                .is_ok()
        })
        .unwrap();
    assert!(chain_vault::kdbx::versions(&original).unwrap().is_empty());
    let previous = Session::open(&backup, factors(), None).unwrap();
    let comparison = db.compare(&previous).unwrap();
    assert_eq!(comparison.changed, vec![login]);
    assert!(comparison.other_only.is_empty() && comparison.selected_only.is_empty());
    let bytes = std::fs::read(&backup).unwrap();
    let current = std::fs::read(&original).unwrap();
    assert!(fresh
        .restore_kdbx("Rejected".into(), &backup, original.clone(), factors())
        .is_err());
    assert_eq!(std::fs::read(&original).unwrap(), current);
    fresh
        .restore_kdbx("Restored".into(), &backup, restored.clone(), factors())
        .unwrap();
    assert_eq!(std::fs::read(&restored).unwrap(), bytes);
    assert_eq!(std::fs::read(&backup).unwrap(), bytes);
    assert!(
        Session::open(&restored, factors(), None)
            .unwrap()
            .record(login)
            .unwrap()
            .field("password")
            == Some(first.as_str())
    );
}

#[cfg(windows)]
#[test]
fn login_attachment_preview_checks_revision_size_and_current_image() {
    use chain_vault::kdbx::{key, Session};
    let temp = tempfile::tempdir().unwrap();
    let file = temp.path().join("sample.kdbx");
    let master = password();
    let factors = || key(&master, None).unwrap();
    let mut store = Store::open(&temp.path().join("device")).unwrap();
    let vault = store
        .create_kdbx("Test".into(), file.clone(), factors())
        .unwrap();
    let image = chain_vault::digest(&fs::read(&file).unwrap());
    let mut session = Session::open(&file, factors(), Some(&image)).unwrap();
    let id = session.add_login("Example", "sample", &password()).unwrap();
    let stale = session.password_revision(id).unwrap();
    for (name, size) in [("list.txt", 8192), ("large.txt", 8193)] {
        let path = temp.path().join(name);
        fs::write(&path, vec![b'x'; size]).unwrap();
        session
            .attach(id, &session.password_revision(id).unwrap(), &path)
            .unwrap();
        fs::remove_file(path).unwrap();
    }
    store.save_kdbx(vault, &mut session, None).unwrap();
    let access = store.access(vault, &session).unwrap();
    let revision = session.password_revision(id).unwrap();
    let preview = |token: &str, name: &str| access.preview_login_attachment(&session, id, token, name);
    let before = fs::read(&file).unwrap();
    assert!(preview(&revision, "list.txt").unwrap().as_slice() == [b'x'; 8192]);
    assert!(preview(&revision, "large.txt").is_err());
    assert!(preview(&stale, "list.txt").is_err());
    assert!(preview(&revision, "missing.txt").is_err());
    let events = access.recent_activity(&session).unwrap();
    assert!(events
        .iter()
        .any(|row| row.operation == "read" && row.outcome == "succeeded"));
    assert!(fs::read(&file).unwrap() == before);
    fs::write(&file, b"changed").unwrap();
    assert!(preview(&revision, "list.txt").is_err());
}

#[test]
fn owner_field_access_requires_a_device_receipt_and_keeps_values_out_of_history() {
    use chain_vault::kdbx::{key, Session};
    let temp = tempfile::tempdir().unwrap();
    let directory = temp.path().join("device");
    let file = temp.path().join("test.kdbx");
    let master = password();
    let factors = || key(&master, None).unwrap();
    let mut store = Store::open(&directory).unwrap();
    let vault = store
        .create_kdbx("Test".into(), file.clone(), factors())
        .unwrap();
    let mut session = Session::open(
        &file,
        factors(),
        Some(&chain_vault::digest(&fs::read(&file).unwrap())),
    )
    .unwrap();
    let secret = password();
    let item = session.add_login("Example", "example", &secret).unwrap();
    store.save_kdbx(vault, &mut session, None).unwrap();
    let access = store.access(vault, &session).unwrap();
    let revision = session.record(item).unwrap().summary.revision_token();
    assert!(
        access
            .reveal_field(&session, item, &revision, Some("password"))
            .unwrap()
            .as_str()
            == secret
    );
    assert!(access
        .reveal_field(&session, item, "stale", Some("password"))
        .is_err());
    let rows = access.recent_activity(&session).unwrap();
    let reads: Vec<_> = rows.iter().filter(|r| r.operation == "read").collect();
    assert_eq!(reads.len(), 4);
    for outcome in ["succeeded", "failed"] {
        let completed = reads.iter().find(|r| r.outcome == outcome).unwrap();
        assert!(reads
            .iter()
            .any(|r| r.request_id == completed.request_id && r.outcome == "started"));
    }
    assert!(reads.iter().all(|r| r.actor == "human"
        && r.item_id
            .as_deref()
            .and_then(|id| uuid::Uuid::parse_str(id).ok())
            == Some(item)));
    #[cfg(not(windows))]
    let audit = directory
        .join("permissions")
        .join(vault.to_string())
        .join("audit");
    #[cfg(not(windows))]
    for entry in fs::read_dir(&audit).unwrap() {
        assert!(!fs::read_to_string(entry.unwrap().path())
            .unwrap()
            .contains(&secret));
    }
    #[cfg(windows)]
    let audit = {
        let (token, _) = access.transfer_password(&session, item).unwrap();
        assert_eq!(token, revision);
        let page = access.activity_page(&session, None).unwrap();
        assert_eq!(
            page.rows.iter().filter(|e| e.operation == "read").count(),
            6
        );
        assert!(!serde_json::to_string(&page).unwrap().contains(&secret));
        let path = fs::read_dir(directory.join("Access History/KeePass"))
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .find(|p| p.extension().is_some_and(|e| e == "db"))
            .unwrap();
        assert!(!fs::read(path).unwrap().starts_with(b"SQLite format 3"));
        assert!(!directory
            .join("permissions")
            .join(vault.to_string())
            .join("audit")
            .exists());
        fs::read_dir(directory.join("History Keys"))
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .find(|p| p.extension().is_some_and(|e| e == "key"))
            .unwrap()
    };
    fs::rename(&audit, audit.with_file_name("retained-audit")).unwrap();
    fs::write(&audit, b"synthetic storage failure").unwrap();
    #[cfg(windows)]
    assert!(access.transfer_password(&session, item).is_err());
    assert!(access
        .reveal_field(&session, item, &revision, Some("password"))
        .is_err());
}

#[test]
fn named_field_permissions_are_atomic_and_individually_revocable() {
    use chain_engine::authz::{Approval, Audience};
    use chain_vault::kdbx::{key, Session};
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("fixture.kdbx");
    let master = password();
    let factors = || key(&master, None).unwrap();
    let mut store = Store::open(&temp.path().join("catalog")).unwrap();
    let vault = store
        .create_kdbx("Fixture".into(), path.clone(), factors())
        .unwrap();
    let original = fs::read(&path).unwrap();
    let mut session =
        Session::open(&path, factors(), Some(&chain_vault::digest(&original))).unwrap();
    let id = session
        .add_login("Fixture", "fixture", &password())
        .unwrap();
    store.save_kdbx(vault, &mut session, None).unwrap();
    let access = store.access(vault, &session).unwrap();
    let item = session.record(id).unwrap();
    let before = fs::read(&path).unwrap();
    let issue =
        |names: &[&str]| access.issue_named(&session, &item, names, "password", 5, Approval::OnUse);
    let labels: Vec<_> = (0..33).map(|i| format!("agent-{i}")).collect();
    let names: Vec<_> = labels.iter().map(String::as_str).collect();
    for bad in [
        &[][..],
        &["a", "a"],
        &["a", "*"],
        &["a", "bad name"],
        &names,
    ] {
        assert!(issue(bad).is_err());
        assert!(access.list(&session).unwrap().is_empty());
    }
    let existing = access
        .issue(&session, &item, "other", "password", 5, Approval::Automatic)
        .unwrap();
    assert_eq!(
        issue(&["first", "other"]).unwrap_err().kind(),
        std::io::ErrorKind::AlreadyExists
    );
    assert_eq!(access.list(&session).unwrap(), vec![existing.clone()]);
    let granted = issue(&names[..32]).unwrap();
    assert_eq!(granted.len(), 32);
    for (grant, agent) in granted.iter().zip(&names) {
        assert!(grant.includes(agent) && grant.covers_item(&item.summary.id));
        assert_eq!(grant.audience, Audience::Exact);
        assert_eq!(grant.approval, Approval::OnUse);
        assert_eq!(grant.fields, ["password"]);
        assert_eq!(grant.expires_at, granted[0].expires_at);
        assert_eq!(grant.expires_at.unwrap() - grant.issued_at.unwrap(), 300.);
    }
    assert!(issue(&["agent-1", "last"]).is_err());
    access.revoke(&session, &granted[0]).unwrap();
    let mut remaining = vec![existing];
    remaining.extend_from_slice(&granted[1..]);
    assert_eq!(access.list(&session).unwrap(), remaining);
    assert_eq!(fs::read(&path).unwrap(), before);
}

#[test]
fn exact_field_grants_stay_with_the_authenticated_device_catalog() {
    use chain_engine::authz::Approval;
    use chain_vault::kdbx::{key, Session};
    let temp = tempfile::tempdir().unwrap();
    let file = temp.path().join("synthetic.kdbx");
    let master = password();
    let factors = || key(&master, None).unwrap();
    let mut device = Store::open(&temp.path().join("device-one")).unwrap();
    let vault = device
        .create_kdbx("Synthetic".into(), file.clone(), factors())
        .unwrap();
    let original = fs::read(&file).unwrap();
    let mut session =
        Session::open(&file, factors(), Some(&chain_vault::digest(&original))).unwrap();
    let id = session
        .add_login("Synthetic", "synthetic-user", &password())
        .unwrap();
    device.save_kdbx(vault, &mut session, None).unwrap();
    let before = fs::read(&file).unwrap();
    let access = device.access(vault, &session).unwrap();
    let item = session.record(id).unwrap();
    assert!(access
        .issue(
            &session,
            &item,
            "synthetic-agent",
            "*",
            5,
            Approval::Automatic
        )
        .is_err());
    let grant = access
        .issue(
            &session,
            &item,
            "synthetic-agent",
            "username",
            5,
            Approval::Automatic,
        )
        .unwrap();
    assert_eq!(access.list(&session).unwrap(), vec![grant.clone()]);
    let permissions = temp
        .path()
        .join("device-one/permissions")
        .join(vault.to_string())
        .join("grants.json");
    let saved = fs::read_to_string(&permissions).unwrap();
    let version = if cfg!(windows) {
        r#""version":2,"#
    } else {
        r#""version":1,"#
    };
    assert!(saved.starts_with(&format!("{{{version}")));
    for replacement in ["", r#""version":3,"#] {
        let unsupported = saved.replacen(version, replacement, 1);
        fs::write(&permissions, unsupported).unwrap();
        assert!(access.list(&session).is_err());
    }
    fs::write(&permissions, saved).unwrap();
    let mut other = Store::open(&temp.path().join("device-two")).unwrap();
    let copied = other
        .catalog
        .add(
            "Synthetic".into(),
            Location::Kdbx {
                path: file.clone(),
                writable_digest: None,
            },
        )
        .unwrap();
    other.save().unwrap();
    assert!(other
        .access(copied, &session)
        .unwrap()
        .list(&session)
        .unwrap()
        .is_empty());
    assert_eq!(fs::read(&file).unwrap(), before);
    let agent = "synthetic-agent";
    let reviewed =
        chain_engine::authz::revocation_plan(agent, &access.list(&session).unwrap()).unwrap();
    let second = access
        .issue(&session, &item, agent, "username", 15, Approval::OnUse)
        .unwrap();
    assert!(access
        .revoke_agent(&session, agent, &reviewed.revision)
        .is_err());
    let current =
        chain_engine::authz::revocation_plan(agent, &access.list(&session).unwrap()).unwrap();
    assert_eq!(
        access
            .revoke_agent(&session, agent, &current.revision)
            .unwrap(),
        2
    );
    assert!(access.revoke(&session, &second).is_err());
    assert!(access.list(&session).unwrap().is_empty());
    assert!(access.revoke(&session, &grant).is_err());
    access
        .issue(
            &session,
            &item,
            "synthetic-agent",
            "username",
            5,
            Approval::Automatic,
        )
        .unwrap();
    let revision = session.password_revision(id).unwrap();
    let next = session.set_password(id, &revision, &password()).unwrap();
    device.save_kdbx(vault, &mut session, None).unwrap();
    assert_eq!(
        device
            .access(vault, &session)
            .unwrap()
            .list(&session)
            .unwrap()
            .len(),
        1
    );
    use chain_engine::record::lifecycle::Action;
    let archived = session.transition(id, &next, Action::Archive).unwrap();
    device.save_kdbx(vault, &mut session, None).unwrap();
    assert!(session.record(id).is_err());
    assert!(device.access(vault, &session).unwrap().list(&session).unwrap().is_empty());
    let next = session.transition(id, &archived, Action::Unarchive).unwrap();
    device.save_kdbx(vault, &mut session, None).unwrap();
    let access = device.access(vault, &session).unwrap();
    assert!(access.list(&session).unwrap().is_empty());
    access.issue(&session, &session.record(id).unwrap(), agent, "username", 5, Approval::Automatic).unwrap();
    let rev = session
        .transition(id, &next, Action::Trash)
        .unwrap();
    let _ = session
        .transition(id, &rev, chain_engine::record::lifecycle::Action::Restore)
        .unwrap();
    device.save_kdbx(vault, &mut session, None).unwrap();
    assert!(device
        .access(vault, &session)
        .unwrap()
        .list(&session)
        .unwrap()
        .is_empty());
    let access = device.access(vault, &session).unwrap();
    access
        .issue(
            &session,
            &session.record(id).unwrap(),
            "synthetic-agent",
            "username",
            5,
            Approval::Automatic,
        )
        .unwrap();
    // Independent compatible editor, outside this device's permission transaction.
    let mut external = Session::open(&file, factors(), None).unwrap();
    external.add_login("Other", "other", &password()).unwrap();
    external.save_in(temp.path(), None).unwrap();
    let external = Session::open(&file, factors(), None).unwrap();
    assert!(device
        .access(vault, &external)
        .unwrap()
        .list(&external)
        .unwrap()
        .is_empty());
}
