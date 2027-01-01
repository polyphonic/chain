use super::*;
use chain_engine::authz::Approval;
use chain_vault::kdbx::{key, Session};

#[test]
fn device_pause_covers_all_registered_vaults_and_preserves_owner_access() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let mut store = Store::open(home).unwrap();
    let secret = password();
    let factors = || key(&secret, None).unwrap();
    let mut make = |name: &str| {
        let file = home.join(format!("{name}.kdbx"));
        let id = store
            .create_kdbx(name.into(), file.clone(), factors())
            .unwrap();
        let original = fs::read(&file).unwrap();
        let mut db =
            Session::open(&file, factors(), Some(&chain_vault::digest(&original))).unwrap();
        let item = db.add_login("Fixture", "fixture", &password()).unwrap();
        store.save_kdbx(id, &mut db, None).unwrap();
        let access = store.access(id, &db).unwrap();
        let grant = access
            .issue(
                &db,
                &db.record(item).unwrap(),
                "fixture",
                "username",
                5,
                Approval::Automatic,
            )
            .unwrap();
        let before = access.agent_access(&db).unwrap();
        assert!(!before.enabled());
        assert!(store
            .access(id, &db)
            .unwrap()
            .share(&db, "fixture")
            .is_err());
        assert!(access
            .set_agent_access(&db, before, true, || false)
            .is_err());
        access.set_agent_access(&db, before, true, || true).unwrap();
        (id, db, access, grant)
    };
    let (one, mut first, a, grant) = make("A");
    let (two, second, b, _) = make("B");
    let active = a.agent_access(&first).unwrap();
    let other = b.agent_access(&second).unwrap();
    assert!(active.require(&b).is_err());
    let stale = Store::open(home).unwrap();
    let saved = fs::read(home.join("A.kdbx")).unwrap();
    let permissions = home
        .join("permissions")
        .join(one.to_string())
        .join("grants.json");
    let original = fs::read(&permissions).unwrap();
    store.pause_agents().unwrap();
    let old = store.agent_pause().unwrap();
    assert!(stale.access(one, &first).is_err());
    assert!(active.require(&a).is_err());
    assert!(other.require(&b).is_err());
    assert!(b.set_agent_access(&second, other, false, || true).is_err());
    assert!(store
        .access(two, &second)
        .unwrap()
        .share(&second, "fixture")
        .is_err());
    assert!(store.resume_agents(two, &first, old, || true).is_err());
    let new_file = home.join("New.kdbx");
    let new_id = store
        .create_kdbx("New".into(), new_file.clone(), factors())
        .unwrap();
    let new_db = Session::open(&new_file, factors(), None).unwrap();
    assert!(!store.can_resume_agents(new_id));
    assert!(store.resume_agents(new_id, &new_db, old, || true).is_err());
    store.pause_agents().unwrap();
    assert!(store.resume_agents(one, &first, old, || true).is_err());
    let token = store.agent_pause().unwrap();
    assert!(store
        .resume_agents(new_id, &new_db, token, || true)
        .is_err());
    assert!(store.resume_agents(one, &first, token, || false).is_err());
    assert_eq!(fs::read(&permissions).unwrap(), original);
    assert_eq!(fs::read(home.join("A.kdbx")).unwrap(), saved);
    assert_eq!(a.list(&first).unwrap(), vec![grant.clone()]);
    first
        .add_login("Another", "synthetic", &password())
        .unwrap();
    store.save_kdbx(one, &mut first, None).unwrap();
    let mut reopened = Store::open(home).unwrap();
    assert_eq!(reopened.agent_pause(), Some(token));
    let fresh = reopened.access(one, &first).unwrap();
    assert_eq!(fresh.list(&first).unwrap(), vec![grant]);
    let paused = b.agent_access(&second).unwrap();
    assert!(paused.paused() && paused.enabled() && !paused.active());
    b.set_agent_access(&second, paused, false, || true).unwrap();
    let disabled = b.agent_access(&second).unwrap();
    b.set_agent_access(&second, disabled, true, || true)
        .unwrap();
    assert!(!b.agent_access(&second).unwrap().active());
    reopened.resume_agents(one, &first, token, || true).unwrap();
    assert!(fresh.agent_access(&first).unwrap().active());
    assert!(b.agent_access(&second).unwrap().active());
    assert!(other.require(&b).is_err());
    assert!(reopened.resume_agents(one, &first, token, || true).is_err());
}

#[test]
fn upgrading_grants_needs_explicit_enable_and_rejects_foreign_switches() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = Store::open(dir.path()).unwrap();
    let file = dir.path().join("prior.kdbx");
    let secret = password();
    let factors = || key(&secret, None).unwrap();
    let id = store
        .create_kdbx("A".into(), file.clone(), factors())
        .unwrap();
    let mut db = Session::open(
        &file,
        factors(),
        Some(&chain_vault::digest(&fs::read(&file).unwrap())),
    )
    .unwrap();
    let item = db.add_login("Fixture", "user", &password()).unwrap();
    store.save_kdbx(id, &mut db, None).unwrap();
    let access = store.access(id, &db).unwrap();
    let grant = access
        .issue(
            &db,
            &db.record(item).unwrap(),
            "fixture",
            "username",
            5,
            Approval::Automatic,
        )
        .unwrap();
    let path = dir
        .path()
        .join("permissions")
        .join(id.to_string())
        .join("grants.json");
    let mut legacy: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    legacy.as_object_mut().unwrap().remove("agents");
    legacy["version"] = 1.into();
    let bytes = serde_json::to_vec(&legacy).unwrap();
    fs::write(&path, &bytes).unwrap();
    let off = access.agent_access(&db).unwrap();
    assert!(!off.active() && !off.enabled());
    assert_eq!(access.list(&db).unwrap(), vec![grant.clone()]);
    assert_eq!(fs::read(&path).unwrap(), bytes);
    access.set_agent_access(&db, off, true, || true).unwrap();
    assert_eq!(access.list(&db).unwrap(), vec![grant]);
    let on = access.agent_access(&db).unwrap();
    on.require(&access).unwrap();
    let saved: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    for (key, replacement) in [
        ("/root", serde_json::json!(uuid::Uuid::new_v4())),
        ("/agents/vault", serde_json::json!(uuid::Uuid::new_v4())),
        ("/agents/revision", serde_json::json!(uuid::Uuid::nil())),
        ("/agents/enabled", "true".into()),
        ("/version", 1.into()),
        ("/agents", serde_json::Value::Null),
    ] {
        let mut broken = saved.clone();
        *broken.pointer_mut(key).unwrap() = replacement;
        fs::write(&path, serde_json::to_vec(&broken).unwrap()).unwrap();
        assert!(access.agent_access(&db).is_err());
        assert!(on.require(&access).is_err());
        assert!(access.list(&db).is_err());
    }
}

#[test]
fn invalid_device_pause_is_never_treated_as_resumed() {
    let temp = tempfile::tempdir().unwrap();
    let mut store = Store::open(temp.path()).unwrap();
    store.pause_agents().unwrap();
    let file = temp.path().join("vault-catalog.json");
    let original = fs::read_to_string(&file).unwrap();
    let token = format!("\"{}\"", store.agent_pause().unwrap());
    for malformed in ["null", "0", "\"00000000-0000-0000-0000-000000000000\""] {
        fs::write(&file, original.replace(&token, malformed)).unwrap();
        assert!(Store::open(temp.path()).is_err());
    }
}
