mod common;

use chain_engine::record::lifecycle::Action;
use chain_vault::kdbx::{key, GroupChange, Session};
use keepass::{db::EntryId, Database};
use std::fs;

const DESCRIPTOR: &str = "chain.v1.keepass.record";
const REVISION: &str = "chain.v1.revision";

#[test]
fn native_logins_can_be_archived_and_recycled_without_preparing_the_database() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("native.kdbx");
    let master = common::password();
    let factors = || key(&master, None).unwrap();
    let mut db = Database::new();
    db.meta.recyclebin_enabled = Some(true);
    let mut native = |name: &str| {
        let mut root = db.root_mut();
        let mut group = root.add_group();
        group.name = name.into();
        let id = group.id();
        let mut entry = group.add_entry();
        entry.set_unprotected("Title", name);
        entry.set_protected("Password", common::password());
        entry.history = Some(Default::default());
        (id, entry.id())
    };
    let (archive, first) = native("Archive");
    let (bin, second) = native("Recycle Bin");
    db.save(&mut fs::File::create(&path).unwrap(), factors())
        .unwrap();
    let original = fs::read(&path).unwrap();
    let open = || Session::open(&path, factors(), None).unwrap();
    let read = || Database::open(&mut fs::File::open(&path).unwrap(), factors()).unwrap();
    let mut session = open();
    let a = session.password_revision(first.uuid()).unwrap();
    let b = session.password_revision(second.uuid()).unwrap();
    assert!(fs::read(&path).unwrap() == original);
    let archived = session
        .transition(first.uuid(), &a, Action::Archive)
        .unwrap();
    session.save_in(dir.path(), None).unwrap();
    let after = read();
    assert_ne!(after.entry(first).unwrap().parent().id(), archive);
    assert!(after.recycle_bin().is_none());
    let untouched = after.entry(second).unwrap();
    assert_eq!(untouched.parent().id(), bin);
    assert!(!untouched.fields.contains_key(DESCRIPTOR));
    assert!(!untouched.custom_data.contains_key(REVISION));
    assert!(untouched.history == db.entry(second).unwrap().history);

    let mut session = open();
    let deleted = session
        .transition(second.uuid(), &b, Action::Trash)
        .unwrap();
    session.save_in(dir.path(), None).unwrap();
    let after = read();
    let actual = after.recycle_bin().unwrap().id();
    assert_ne!(actual, bin);
    assert_eq!(after.entry(second).unwrap().parent().id(), actual);
    let mut session = open();
    session
        .transition(second.uuid(), &deleted, Action::Restore)
        .unwrap();
    session
        .transition(first.uuid(), &archived, Action::Unarchive)
        .unwrap();
    session.save_in(dir.path(), None).unwrap();
    let restored = read();
    for (group, id) in [(archive, first), (bin, second)] {
        let entry = restored.entry(id).unwrap();
        assert_eq!(entry.parent().id(), group);
        assert!(entry.get("Password") == db.entry(id).unwrap().get("Password"));
        assert!(entry.fields["Password"].is_protected());
        let original = entry.historical(0).unwrap();
        assert!(original.get_password() == db.entry(id).unwrap().get_password());
        assert!(original.fields["Password"].is_protected());
    }
}

#[test]
fn new_subgroups_copy_the_icon_and_resolve_the_nearest_native_settings() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("inheritance.kdbx");
    let master = common::password();
    let factors = || key(&master, None).unwrap();
    let mut db = Database::new();
    let (parent, icon, hidden, visible) = {
        let mut root = db.root_mut();
        root.default_autotype_sequence = Some("{USERNAME}".into());
        let mut parent = root.add_group();
        parent.name = "Parent".into();
        parent.enable_searching = Some(false);
        parent.enable_autotype = Some(false);
        let icon = parent.set_icon_custom_new(vec![1, 2, 3, 4]).id();
        let mut child = parent.add_group();
        child.name = "Original".into();
        child.set_icon_builtin(24);
        let hidden = child.add_entry().id().uuid();
        let mut leaf = child.add_group();
        leaf.enable_searching = Some(true);
        leaf.default_autotype_sequence = Some("{TAB}".into());
        let visible = leaf.add_entry().id().uuid();
        (parent.id(), icon, hidden, visible)
    };
    db.save(&mut fs::File::create(&path).unwrap(), factors())
        .unwrap();
    let mut session = Session::open(&path, factors(), None).unwrap();
    let id = uuid::Uuid::new_v4();
    session
        .change_group(GroupChange::Create {
            parent: parent.uuid(),
            id,
            name: "New".into(),
        })
        .unwrap();
    session.save_in(dir.path(), None).unwrap();
    let session = Session::open(&path, factors(), None).unwrap();
    assert!(!session.entry_searchable(hidden));
    assert!(session.entry_searchable(visible));
    let inherited = session.group_settings(id).unwrap();
    assert!(!inherited.auto_type && !inherited.searching);
    assert_eq!(inherited.default_sequence.as_deref(), Some("{USERNAME}"));
    let leaf = session
        .group_settings(session.entry_group(visible).unwrap())
        .unwrap();
    assert!(leaf.searching && !leaf.auto_type);
    assert_eq!(leaf.default_sequence.as_deref(), Some("{TAB}"));
    let db = Database::open(&mut fs::File::open(&path).unwrap(), factors()).unwrap();
    let child = db.group(keepass::db::GroupId::from_uuid(id)).unwrap();
    assert_eq!(child.parent().unwrap().id(), parent);
    assert_eq!(child.custom_icon().unwrap().id(), icon);
    assert!(child.enable_autotype.is_none() && child.enable_searching.is_none());
    assert!(child.default_autotype_sequence.is_none());
    let original = db.entry(EntryId::from_uuid(hidden)).unwrap();
    assert_eq!(
        original.parent().icon(),
        Some(&keepass::db::Icon::BuiltIn(24))
    );
}

#[test]
fn damaged_siblings_only_block_changes_to_the_referenced_login() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("siblings.kdbx");
    let master = common::password();
    let factors = || key(&master, None).unwrap();
    let mut session = Session::create(&path, "Fixture", factors()).unwrap();
    let related = session
        .add_login("Linked", "tester", &common::password())
        .unwrap();
    let ordinary = session
        .add_login("Unrelated", "tester", &common::password())
        .unwrap();
    session.save_in(dir.path(), None).unwrap();
    let mut db = Database::open(&mut fs::File::open(&path).unwrap(), factors()).unwrap();
    let damaged = format!(r#"{{"summary":{{"linkedLoginID":"{related}"}}}}"#);
    let id = {
        let mut root = db.root_mut();
        let mut entry = root.add_entry();
        entry.set_protected(DESCRIPTOR, &damaged);
        entry.id()
    };
    db.save(&mut fs::File::create(&path).unwrap(), factors())
        .unwrap();
    let mut session = Session::open(&path, factors(), None).unwrap();
    session.prepare_library().unwrap();
    let revision = session.password_revision(related).unwrap();
    assert!(session
        .transition(related, &revision, Action::Archive)
        .is_err());
    assert!(session
        .transition(related, &revision, Action::Trash)
        .is_err());
    let revision = session.password_revision(ordinary).unwrap();
    let archived = session
        .transition(ordinary, &revision, Action::Archive)
        .unwrap();
    let restored = session
        .transition(ordinary, &archived, Action::Unarchive)
        .unwrap();
    session
        .transition(ordinary, &restored, Action::Trash)
        .unwrap();
    session.save_in(dir.path(), None).unwrap();
    let db = Database::open(&mut fs::File::open(&path).unwrap(), factors()).unwrap();
    assert_eq!(
        db.entry(id).unwrap().get(DESCRIPTOR),
        Some(damaged.as_str())
    );
}

#[test]
fn missing_groups_return_empty_and_deleted_entries_stay_deleted() {
    for permanent in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("groups.kdbx");
        let master = common::password();
        let factors = || key(&master, None).unwrap();
        let read = || Database::open(&mut fs::File::open(&path).unwrap(), factors()).unwrap();
        let mut session = Session::create(&path, "Synthetic", factors()).unwrap();
        let login = session
            .add_login("Archived", "user", &common::password())
            .unwrap();
        let active = session
            .add_login("Active", "user", &common::password())
            .unwrap();
        session
            .transition(
                login,
                &session.password_revision(login).unwrap(),
                Action::Archive,
            )
            .unwrap();
        session.save_in(dir.path(), None).unwrap();
        let mut db = read();
        let archive = db.entry(EntryId::from_uuid(login)).unwrap().parent().id();
        let bin = db.recycle_bin().unwrap().id();
        if permanent {
            db.group_mut(archive).unwrap().remove();
            db.group_mut(bin).unwrap().remove();
            db.meta.recyclebin_uuid = Some(bin.uuid());
        } else {
            db.group_mut(archive).unwrap().move_to(bin).unwrap();
        }
        let ordinary = {
            let mut root = db.root_mut();
            let mut group = root.add_group();
            group.name = "Archive".into();
            group.id()
        };
        let mut bytes = Vec::new();
        db.save(&mut bytes, factors()).unwrap();
        fs::write(&path, &bytes).unwrap();
        let mut session = Session::open(&path, factors(), None).unwrap();
        assert!(session.archived_entries().unwrap().is_empty());
        assert!(session.record(active).is_ok());
        assert!(session.prepare_library().unwrap());
        assert!(session.archived_entries().unwrap().is_empty());
        assert!(session.record(login).is_err());
        assert!(session.groups().iter().any(|g| g.id == ordinary.uuid()));
        assert!(!session.prepare_library().unwrap());
        session.save_in(dir.path(), None).unwrap();
        let restored = read();
        let new_group = restored
            .iter_all_groups()
            .find(|g| g.name == "Archive" && g.id() != ordinary && g.id() != archive)
            .unwrap();
        assert_eq!(new_group.enable_searching, Some(false));
        assert_eq!(new_group.enable_autotype, Some(false));
        assert!(new_group.entry_ids().next().is_none());
        assert_eq!(restored.recycle_bin().unwrap().id() == bin, !permanent);
        assert_eq!(
            restored.entry(EntryId::from_uuid(login)).is_none(),
            permanent
        );
        if !permanent {
            assert_eq!(restored.group(archive).unwrap().parent().unwrap().id(), bin);
        }
    }
}

#[test]
fn native_entries_gain_bindings_once_without_modifying_original_fields() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("native.kdbx");
    let master = common::password();
    let factors = || key(&master, None).unwrap();
    let read = || Database::open(&mut fs::File::open(&path).unwrap(), factors()).unwrap();
    let mut session = Session::create(&path, "Synthetic", factors()).unwrap();
    let missing_revision = session
        .add_login("Previously mapped", "tester", &common::password())
        .unwrap();
    session.save_in(dir.path(), None).unwrap();
    let mut db = read();
    db.entry_mut(EntryId::from_uuid(missing_revision))
        .unwrap()
        .custom_data
        .remove(REVISION);
    db.meta.recyclebin_enabled = Some(false);
    let (login, unknown, broken, future) = {
        let mut root = db.root_mut();
        let mut group = root.add_group();
        group.name = "Personal".into();
        let mut entry = group.add_entry();
        entry.set_unprotected("Title", "Native");
        entry.set_unprotected("UserName", "tester");
        entry.set_protected("Password", common::password());
        entry.set_protected("Extra", "synthetic");
        entry.set_unprotected("Notes", "first\nsecond");
        entry.set_protected("otp", "otpauth://totp/Synthetic?secret=JBSWY3DPEHPK3PXP");
        entry.tags = vec!["Synthetic".into()];
        entry.edit_tracking(|edit| {
            edit.set_protected("Password", common::password());
        });
        let login = entry.id();
        let unknown = group.add_entry().id();
        let mut entry = group.add_entry();
        entry.set_unprotected("Title", "Damaged");
        entry.set_protected("Password", common::password());
        entry.set_protected(DESCRIPTOR, r#"{"summary":[],"fields":{}}"#);
        let broken = entry.id();
        let mut entry = group.add_entry();
        entry.set_protected("chain.v2.keepass.record", "future");
        (login, unknown, broken, entry.id())
    };
    let mut bytes = vec![];
    db.save(&mut bytes, factors()).unwrap();
    fs::write(&path, &bytes).unwrap();
    let before = read();
    let mut session = Session::open(&path, factors(), None).unwrap();
    let previous = session.record(login.uuid()).unwrap();
    assert!(session.prepare_library().unwrap());
    assert!(!session.prepare_library().unwrap());
    assert!(session.record(login.uuid()).unwrap().encode() == previous.encode());
    assert!(session.record(missing_revision).is_ok());
    assert!(session.record(broken.uuid()).is_err());
    assert!(session.record(future.uuid()).is_err());
    assert!(session.record(unknown.uuid()).is_err());
    assert!(session
        .entries()
        .iter()
        .any(|(id, title)| *id == unknown.uuid() && title == "Untitled"));
    assert!(fs::read(&path).unwrap() == bytes);
    session.save_in(dir.path(), None).unwrap();
    let after = read();
    let entry = after.entry(login).unwrap();
    let prior = before.entry(login).unwrap();
    assert_eq!(prior.parent().id(), entry.parent().id());
    assert_eq!(prior.times, entry.times);
    assert!(prior.history == entry.history);
    assert_eq!(prior.tags, entry.tags);
    for (name, field) in &prior.fields {
        assert!(entry.fields.get(name) == Some(field));
    }
    assert!(entry.fields[DESCRIPTOR].is_protected());
    assert!(entry.custom_data.contains_key(REVISION));
    assert!(after.entry(unknown).unwrap().fields[DESCRIPTOR].is_protected());
    assert!(after.entry(broken).unwrap().fields == before.entry(broken).unwrap().fields);
    assert!(!after
        .entry(broken)
        .unwrap()
        .custom_data
        .contains_key(REVISION));
    assert!(!after.entry(future).unwrap().fields.contains_key(DESCRIPTOR));
    assert_eq!(after.meta.recyclebin_enabled, Some(false));
    let mut session = Session::open(&path, factors(), None).unwrap();
    assert!(!session.prepare_library().unwrap());
    let mut db = read();
    db.entry_mut(login).unwrap().fields.remove(DESCRIPTOR);
    let mut bytes = vec![];
    db.save(&mut bytes, factors()).unwrap();
    fs::write(&path, &bytes).unwrap();
    let mut session = Session::open(&path, factors(), None).unwrap();
    assert!(session.prepare_library().unwrap());
    fs::write(&path, b"synthetic competing write").unwrap();
    assert!(session.save_in(dir.path(), None).is_err());
    assert_eq!(fs::read(&path).unwrap(), b"synthetic competing write");
}
