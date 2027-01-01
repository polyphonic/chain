#![cfg(windows)]

mod common;

use base64::{engine::general_purpose::STANDARD, Engine};
use chain_engine::{
    policy::{Category, FieldType},
    record::{Interchange, Map, StoragePolicy, Value},
};
use chain_vault::{
    catalog::Store,
    kdbx::{key, ssh_pair_record, KeyFormat, KeySearch, KeySelection, Session},
};
use std::{cell::Cell, fs};
use uuid::Uuid;

fn packet(data: &[u8]) -> Vec<u8> {
    [(data.len() as u32).to_be_bytes().as_slice(), data].concat()
}

// Format fixture only: the private field contains padding, never a real key.
fn pair(size: usize) -> (Vec<u8>, String) {
    let blob = [packet(b"ssh-ed25519"), packet(b"synthetic")].concat();
    let mut envelope = b"openssh-key-v1\0".to_vec();
    for field in [b"none".as_slice(), b"none", b""] {
        envelope.extend(packet(field));
    }
    envelope.extend(1_u32.to_be_bytes());
    envelope.extend(packet(&blob));
    envelope.extend(packet(&vec![b'x'; size]));
    (
        format!(
            "-----BEGIN OPENSSH PRIVATE KEY-----\r\n{}\r\n-----END OPENSSH PRIVATE KEY-----\r\n",
            STANDARD.encode(envelope)
        )
        .into_bytes(),
        format!("ssh-ed25519 {} fixture\n", STANDARD.encode(blob)),
    )
}

#[test]
fn discovery_is_metadata_only_and_limited_to_the_selected_locations() {
    use std::os::windows::fs::OpenOptionsExt;
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    for name in [
        r".ssh\id_ed25519_demo",
        r".ssh\service",
        r".ssh\service.pub",
        r".ssh\config",
        r".ssh\id_rsa.bak",
        r".ssh\nested\id_rsa",
        r".aws\credentials",
        r".aws\other.pem",
        r".kube\config",
        r".config\gcloud\application_default_credentials.json",
        r"AppData\Roaming\gnupg\private-keys-v1.d\0123456789abcdef0123456789abcdef01234567.key",
        r".gnupg\backup.asc",
        r".gnupg\trustdb.gpg",
        r".gnupg\pubring.gpg",
        r".gnupg\tofu.gpg",
        r".gnupg\unknown.key",
        r".private_keys\App.p8",
        r"private_keys\test.mobileprovision",
        "credentials",
        "example.PEM",
        "notes.txt",
        r"unrelated\.ssh\id_rsa",
    ] {
        let path = root.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, b"not a key").unwrap();
    }
    let private = root.join(r".ssh\id_ed25519_demo");
    // Another handle denies data reads. Attribute-only inspection must still work.
    let exclusive = fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(&private)
        .unwrap();
    let list = KeySearch::Home.find(root, || true).unwrap();
    let names: Vec<_> = list
        .iter()
        .map(|k| k.path().strip_prefix(root).unwrap().to_str().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            r".aws\credentials",
            r".config\gcloud\application_default_credentials.json",
            r".gnupg\backup.asc",
            r".kube\config",
            r".private_keys\App.p8",
            r".ssh\id_ed25519_demo",
            r".ssh\service",
            r"AppData\Roaming\gnupg\private-keys-v1.d\0123456789abcdef0123456789abcdef01234567.key",
            r"private_keys\test.mobileprovision",
        ]
    );
    let selected = list.iter().find(|k| k.path() == private).unwrap();
    assert!(selected.is_current());
    assert!(selected.draft("Test", KeyFormat::OpenPgpOrOpenSsh).is_err());
    drop(exclusive);
    assert!(selected.draft("Test", KeyFormat::OpenPgpOrOpenSsh).is_err());
    fs::rename(&private, root.join("original")).unwrap();
    fs::write(&private, b"not a key").unwrap();
    assert!(!selected.is_current());
    assert_eq!(KeySearch::Folder.find(root, || true).unwrap().len(), 2);
    assert_eq!(KeySearch::Ssh.find(root, || true).unwrap().len(), 1);
    assert_eq!(KeySearch::Aws.find(root, || true).unwrap().len(), 1);
    assert!(KeySearch::Home
        .find(&root.join(r".ssh\.."), || true)
        .is_err());
    assert!(KeySearch::Folder.find(&private, || true).is_err());
    let ticks = Cell::new(0);
    assert!(KeySearch::Home
        .find(root, || {
            ticks.set(ticks.get() + 1);
            ticks.get() < 4
        })
        .is_err());
}

#[test]
fn profile_traversal_does_not_allow_listing_shared_folders() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    let keys = home.join(".ssh");
    fs::create_dir(&keys).unwrap();
    let key = keys.join("id_ed25519");
    fs::write(&key, b"fixture").unwrap();
    fs::write(home.join("id_rsa"), b"ignored").unwrap();
    let grant = |path: &std::path::Path, rights: &str| {
        let result = std::process::Command::new(
            std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap())
                .join("System32/icacls.exe"),
        )
        .arg(path)
        .args(["/grant:r", rights])
        .output()
        .unwrap();
        assert!(result.status.success());
    };
    grant(home, "*S-1-1-0:(X,S)");
    assert!(KeySearch::Folder.find(home, || true).is_err());
    let results = KeySearch::Home.find(home, || true).unwrap();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].path(), key);
    grant(&keys, "*S-1-1-0:(X,S)");
    assert!(KeySearch::Home.find(home, || true).unwrap().is_empty());
    assert!(!results[0].is_current());
    grant(home, "*S-1-1-0:(R)");
    assert!(KeySearch::Home.find(home, || true).is_err());
    grant(home, "*S-1-1-0:(WD)");
    assert!(KeySearch::Home.find(home, || true).is_err());
}

#[test]
fn discovery_skips_links_and_broad_permissions_and_rejects_overflow() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let source = root.join("example.pem");
    fs::write(&source, b"fixture").unwrap();
    fs::hard_link(&source, root.join("link.pem")).unwrap();
    let shared = root.join("shared.pem");
    fs::write(&shared, b"fixture").unwrap();
    let allow_read = |path: &std::path::Path| {
        let result = std::process::Command::new(
            std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap())
                .join("System32/icacls.exe"),
        )
        .arg(path)
        .args(["/grant", "*S-1-1-0:(R)"])
        .output()
        .unwrap();
        assert!(result.status.success());
    };
    allow_read(&shared);
    assert!(KeySelection::inspect(&shared).is_err());
    assert!(KeySearch::Folder.find(root, || true).unwrap().is_empty());
    let folder = root.join("shared");
    fs::create_dir(&folder).unwrap();
    allow_read(&folder);
    assert!(KeySearch::Folder.find(&folder, || true).is_err());
    for n in 0..256 {
        fs::write(root.join(format!("fixture-{n}.pem")), b"x").unwrap();
    }
    assert_eq!(KeySearch::Folder.find(root, || true).unwrap().len(), 256);
    fs::write(root.join("overflow.pem"), b"x").unwrap();
    assert!(KeySearch::Folder.find(root, || true).is_err());
}

#[test]
fn inspected_sources_reject_replacement_links_and_changed_companions() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("synthetic");
    let public = temp.path().join("synthetic.pub");
    let (data, text) = pair(256);
    fs::write(&path, &data).unwrap();
    let selected = KeySelection::inspect(&path).unwrap();
    assert_eq!(selected.size(), data.len() as u64);
    let check = || selected.draft("Example", KeyFormat::OpenSshPair);
    assert!(check().is_err());
    fs::write(&public, &text).unwrap();
    let (_, before) = check().unwrap();
    assert!(check().unwrap().1 == before);
    assert!(selected.draft("Other", KeyFormat::OpenSshPair).unwrap().1 != before);
    fs::write(&public, text.replace("fixture", "changed")).unwrap();
    assert!(check().unwrap().1 != before);
    let original = temp.path().join("original");
    fs::rename(&path, &original).unwrap();
    fs::write(&path, &data).unwrap();
    assert!(check().is_err());
    let link = temp.path().join("link");
    fs::hard_link(&path, &link).unwrap();
    assert!(KeySelection::inspect(&link).is_err());
    assert!(KeySelection::inspect(&path).is_err());
    assert!(KeySelection::inspect(temp.path()).is_err());
    for name in [".env", ".env.dev", "chain-profile-1.part", "zero"] {
        let source = temp.path().join(name);
        fs::write(&source, if name == "zero" { &[] } else { data.as_slice() }).unwrap();
        assert!(KeySelection::inspect(&source).is_err());
    }
    let huge = temp.path().join("oversize");
    fs::File::create(&huge)
        .unwrap()
        .set_len(16 * 1024 * 1024 + 1)
        .unwrap();
    assert!(KeySelection::inspect(&huge).is_err());
}

#[test]
fn selected_configurations_are_backups_only_and_keep_the_original_bytes() {
    let temp = tempfile::tempdir().unwrap();
    let file = temp.path().join("fixture.kdbx");
    let master = common::password();
    let factors = || key(&master, None).unwrap();
    let mut store = Store::open(&temp.path().join("device")).unwrap();
    let vault = store
        .create_kdbx("Test".into(), file.clone(), factors())
        .unwrap();
    let image = chain_vault::digest(&fs::read(&file).unwrap());
    let mut session = Session::open(&file, factors(), Some(&image)).unwrap();
    let profile = format!(
        "0<key>UUID</key><key>Entitlements</key>{}",
        "x".repeat(17000)
    );
    let mut cases = vec![];
    for (format, kind, name, text) in [
        (
            KeyFormat::Aws,
            "aws",
            "credentials",
            "[example]\r\naws_access_key_id=x\r\naws_secret_access_key=y\r\n",
        ),
        (
            KeyFormat::GoogleCloud,
            "googleCloud",
            "test.json",
            r#"{"type":"authorized_user"}"#,
        ),
        (
            KeyFormat::Kubernetes,
            "kubernetes",
            "config",
            "clusters: []\nusers: []\n",
        ),
        (
            KeyFormat::ProvisioningProfile,
            "apple",
            "example.mobileprovision",
            &profile,
        ),
        (
            KeyFormat::GnuPgAgent,
            "openPGP",
            "test.key",
            "Key: (shadowed-private-key (fixture))",
        ),
        (
            KeyFormat::SshPem,
            "ssh",
            "example.pem",
            "-----BEGIN EC PRIVATE KEY-----\nYWJj\n-----END EC PRIVATE KEY-----\n",
        ),
    ] {
        let path = temp.path().join(name);
        fs::write(&path, text).unwrap();
        let selected = KeySelection::inspect(&path).unwrap();
        assert!(selected.draft(name, KeyFormat::OpenPgpOrOpenSsh).is_err());
        let (draft, _) = selected.draft(name, format).unwrap();
        let id = draft.insert(&mut session, Uuid::new_v4()).unwrap();
        cases.push((id, kind, name, text, path));
    }
    store.save_kdbx(vault, &mut session, None).unwrap();
    let digest = chain_vault::digest(&fs::read(&file).unwrap());
    let session = Session::open(&file, factors(), Some(&digest)).unwrap();
    let access = store.access(vault, &session).unwrap();
    assert!(access.list(&session).unwrap().is_empty());
    for (id, kind, name, text, path) in cases {
        let item = session.record(id).unwrap();
        let app = item.metadata.get("chain").unwrap().as_object().unwrap();
        let source = app.get("keySourceV1").unwrap().as_object().unwrap();
        assert_eq!(source.get("kind").and_then(Value::as_str), Some(kind));
        assert!(source.get("path").and_then(Value::as_str) == path.to_str());
        assert_eq!(item.field("value"), Some(name));
        assert!(fs::read(&path).unwrap() == text.as_bytes());
        let revision = item.summary.revision_token();
        assert_eq!(access.key_origin(&session, id, &revision).unwrap(), path);
        if kind == "ssh" {
            access.review_ssh_add(&session, id, &revision).unwrap();
            assert!(access.ssh_add(&session, id, &revision).unwrap().as_slice() == text.as_bytes());
        } else {
            assert!(access.review_ssh_add(&session, id, &revision).is_err());
            assert!(access.ssh_add(&session, id, &revision).is_err());
        }
        if kind == "aws" {
            assert!(access.aws_profiles(&session, id, "stale").is_err());
            assert_eq!(
                access.aws_profiles(&session, id, &revision).unwrap(),
                ["example"]
            );
            assert!(access
                .aws_process(&session, id, &revision, "absent")
                .is_err());
            assert!(access
                .aws_process(&session, id, "stale", "example")
                .is_err());
            let result = access
                .aws_process(&session, id, &revision, "example")
                .unwrap();
            assert!(
                serde_json::from_slice::<serde_json::Value>(&result).unwrap()
                    == serde_json::json!({"Version":1,"AccessKeyId":"x","SecretAccessKey":"y"})
            );
        } else {
            assert!(access.aws_profiles(&session, id, &revision).is_err());
            assert!(access
                .aws_process(&session, id, &revision, "example")
                .is_err());
        }
        let restore = || access.review_key_restore(&session, id, &revision, temp.path());
        assert!(restore().is_err());
        fs::remove_file(&path).unwrap();
        assert!(access
            .review_key_restore(&session, id, &revision, &temp.path().join("device"))
            .is_err());
        assert!(access
            .review_key_restore(&session, id, "stale", temp.path())
            .is_err());
        let cancelled = restore().unwrap();
        assert!(cancelled.restore(&access, &session, || false).is_err());
        assert!(!path.exists());
        let pending = restore().unwrap();
        fs::write(&path, b"new").unwrap();
        assert!(pending.restore(&access, &session, || true).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"new");
        fs::remove_file(&path).unwrap();
        let plan = restore().unwrap();
        assert_eq!(plan.files(), &[(name.to_owned(), text.len())]);
        plan.restore(&access, &session, || true).unwrap();
        assert!(fs::read(&path).unwrap() == text.as_bytes());
        fs::remove_file(path).unwrap();
        let bytes = access
            .reviewed_key(&session, id, &item.summary.revision_token())
            .unwrap();
        assert!(bytes.as_slice() == text.as_bytes());
    }
}

#[test]
fn key_batch_reviews_each_item_and_publishes_only_a_complete_folder() {
    use chain_vault::kdbx::text_file_record;
    let temp = tempfile::tempdir().unwrap();
    let file = temp.path().join("fixture.kdbx");
    let master = common::password();
    let factors = || key(&master, None).unwrap();
    let mut store = Store::open(&temp.path().join("device")).unwrap();
    let vault = store
        .create_kdbx("Test".into(), file.clone(), factors())
        .unwrap();
    let image = chain_vault::digest(&fs::read(&file).unwrap());
    let mut session = Session::open(&file, factors(), Some(&image)).unwrap();
    let mut add = |name, text| {
        text_file_record(name, "Synthetic", text)
            .unwrap()
            .insert(&mut session, Uuid::new_v4())
            .unwrap()
    };
    let a = add("id_test.pub", "First public file");
    let b = add("id_test.pub", "Second public file");
    let unrelated = add(".env.test.asc", "EXAMPLE=unrelated");
    let (private, public) = pair(16);
    let path = temp.path().join("id_test");
    fs::write(&path, &private).unwrap();
    fs::write(path.with_extension("pub"), &public).unwrap();
    let ssh = ssh_pair_record(&path, "SSH")
        .unwrap()
        .insert(&mut session, Uuid::new_v4())
        .unwrap();
    store.save_kdbx(vault, &mut session, None).unwrap();
    let before = fs::read(&file).unwrap();
    let session = Session::open(&file, factors(), Some(&chain_vault::digest(&before))).unwrap();
    let access = store.access(vault, &session).unwrap();
    let folder = temp.path().join("copies");
    fs::create_dir(&folder).unwrap();
    let row = |id| (id, session.record(id).unwrap().summary.revision_token());
    let review = |items| access.review_key_batch(&session, &folder, items, || true);
    assert!(review(vec![]).is_err());
    assert!(review(vec![row(a), row(a)]).is_err());
    assert!(review(vec![row(a), row(unrelated)]).is_err());
    assert!(review(vec![row(a), (b, "stale".into())]).is_err());
    assert!(access
        .review_key_batch(&session, &folder, vec![row(a)], || false)
        .is_err());
    let all = || review(vec![row(a), row(b), row(ssh)]).unwrap();
    let replaced = all();
    fs::rename(&folder, temp.path().join("previous")).unwrap();
    fs::create_dir(&folder).unwrap();
    assert!(replaced.export(&access, &session, || true).is_err());
    let collision = all();
    fs::create_dir(collision.directory()).unwrap();
    let existing = collision.directory().to_owned();
    assert!(collision.export(&access, &session, || true).is_err());
    fs::remove_dir(existing).unwrap();
    let cancelled = all();
    assert!(cancelled
        .export(&access, &session, || {
            !fs::read_dir(&folder).unwrap().any(|stage| {
                stage
                    .unwrap()
                    .path()
                    .join(a.to_string())
                    .join("id_test.pub")
                    .exists()
            })
        })
        .is_err());
    assert_eq!(fs::read_dir(&folder).unwrap().count(), 0);
    let plan = all();
    assert_eq!(
        plan.groups()
            .map(|(id, files)| (id, files.len()))
            .collect::<Vec<_>>(),
        [(a, 1), (b, 1), (ssh, 2)]
    );
    let target = plan.directory().to_owned();
    assert!(!target.exists());
    plan.export(&access, &session, || true).unwrap();
    assert_eq!(fs::read_dir(&target).unwrap().count(), 3);
    let copy = |id: Uuid, name: &str| fs::read(target.join(id.to_string()).join(name)).unwrap();
    assert!(copy(a, "id_test.pub") == b"First public file");
    assert!(copy(b, "id_test.pub") == b"Second public file");
    assert!(copy(ssh, "id_test") == private && copy(ssh, "id_test.pub") == public.as_bytes());
    assert!(fs::read(&file).unwrap() == before);
    let stale = all();
    fs::write(&file, b"changed").unwrap();
    assert!(stale.export(&access, &session, || true).is_err());
    assert_eq!(fs::read_dir(&folder).unwrap().count(), 1);
}

#[test]
fn import_and_export_ssh_pairs_across_the_inline_limit() {
    let temp = tempfile::tempdir().unwrap();
    let file = temp.path().join("fixture.kdbx");
    let master = common::password();
    let factors = || key(&master, None).unwrap();
    let mut store = Store::open(&temp.path().join("device")).unwrap();
    let vault = store
        .create_kdbx("Test".into(), file.clone(), factors())
        .unwrap();
    let image = chain_vault::digest(&fs::read(&file).unwrap());
    let mut session = Session::open(&file, factors(), Some(&image)).unwrap();
    let path = temp.path().join("id_test");
    let public = temp.path().join("id_test.pub");
    let mut cases = vec![];
    for size in [16, 16_384] {
        let (private, companion) = pair(size);
        fs::write(&path, &private).unwrap();
        assert!(ssh_pair_record(&path, "Missing").is_err());
        for malformed in [
            companion.replace("ssh-ed25519", "ssh-other"),
            format!("{companion}{companion}"),
            format!("ssh-ed25519 {}", STANDARD.encode(packet(b"other"))),
        ] {
            fs::write(&public, malformed).unwrap();
            assert!(ssh_pair_record(&path, "Mismatch").is_err());
        }
        fs::write(&public, &companion).unwrap();
        let draft = ssh_pair_record(&path, &format!("Synthetic {size}")).unwrap();
        cases.push((
            draft.insert(&mut session, Uuid::new_v4()).unwrap(),
            private,
            companion,
        ));
        fs::remove_file(&public).unwrap();
        fs::remove_file(&path).unwrap();
    }
    store.save_kdbx(vault, &mut session, None).unwrap();
    let before = fs::read(&file).unwrap();
    let session = Session::open(&file, factors(), Some(&chain_vault::digest(&before))).unwrap();
    let access = store.access(vault, &session).unwrap();
    let parent = temp.path().join("copies");
    fs::create_dir(&parent).unwrap();
    for (id, private, companion) in cases {
        let token = session.record(id).unwrap().summary.revision_token();
        let review = || {
            access
                .review_key_files(&session, id, &token, &parent)
                .unwrap()
        };
        assert!(access.reviewed_key(&session, id, &token).is_err());
        assert!(access.review_ssh_add(&session, id, "stale").is_err());
        assert!(access.ssh_add(&session, id, "stale").is_err());
        access.review_ssh_add(&session, id, &token).unwrap();
        assert!(access.ssh_add(&session, id, &token).unwrap().as_slice() == private);
        assert!(access
            .review_key_files(&session, id, "stale", &parent)
            .is_err());
        let collide = review();
        let existing = collide.directory().to_owned();
        fs::create_dir(&existing).unwrap();
        assert!(collide.export(&access, &session, || true).is_err());
        assert!(fs::read_dir(&existing).unwrap().next().is_none());
        fs::remove_dir(existing).unwrap();
        let calls = Cell::new(0);
        let count = fs::read_dir(&parent).unwrap().count();
        assert!(review()
            .export(&access, &session, || {
                calls.set(calls.get() + 1);
                calls.get() < 3
            })
            .is_err());
        assert_eq!(fs::read_dir(&parent).unwrap().count(), count);
        let plan = review();
        let folder = plan.directory().to_owned();
        assert_eq!(
            plan.files(),
            &[
                ("id_test".into(), private.len()),
                ("id_test.pub".into(), companion.len())
            ]
        );
        plan.export(&access, &session, || true).unwrap();
        assert!(fs::read(folder.join("id_test")).unwrap() == private);
        assert!(fs::read_to_string(folder.join("id_test.pub")).unwrap() == companion);
        assert!(!path.exists() && !public.exists());
        let restore = || access.review_key_restore(&session, id, &token, temp.path());
        let all = restore().unwrap();
        assert_eq!(all.files().len(), 2);
        fs::write(&public, &companion).unwrap();
        assert!(all.restore(&access, &session, || true).is_err());
        assert!(!path.exists());
        let one = restore().unwrap();
        assert_eq!(one.files(), &[("id_test".into(), private.len())]);
        fs::write(&public, "different").unwrap();
        assert!(one.restore(&access, &session, || true).is_err());
        assert!(restore().is_err());
        assert!(!path.exists());
        fs::remove_file(&public).unwrap();
        let interrupted = restore().unwrap();
        assert!(interrupted
            .restore(&access, &session, || !public.exists())
            .is_err());
        assert!(fs::read_to_string(&public).unwrap() == companion && !path.exists());
        restore()
            .unwrap()
            .restore(&access, &session, || true)
            .unwrap();
        assert!(fs::read(&path).unwrap() == private);
        assert!(restore().is_err());
        fs::remove_file(&public).unwrap();
        let sibling = restore().unwrap();
        assert_eq!(sibling.files(), &[("id_test.pub".into(), companion.len())]);
        sibling.restore(&access, &session, || true).unwrap();
        assert!(fs::read_to_string(&public).unwrap() == companion);
        fs::remove_file(&public).unwrap();
        fs::remove_file(&path).unwrap();
        restore()
            .unwrap()
            .restore(&access, &session, || true)
            .unwrap();
        assert!(
            fs::read(&path).unwrap() == private
                && fs::read_to_string(&public).unwrap() == companion
        );
        fs::remove_file(&public).unwrap();
        fs::remove_file(&path).unwrap();
    }
    assert!(fs::read(file).unwrap() == before);
    assert!(access.list(&session).unwrap().is_empty());
}

fn profile(name: &str, lengths: &[usize], fields: &[&str]) -> Interchange {
    let mut parts = Map(vec![("value".into(), name.to_owned())]);
    let mut types = Map::default();
    for (i, size) in lengths.iter().enumerate() {
        let key = ["attachment", "chainPart2", "chainPart3", "chainPart4"][i];
        let part = serde_json::json!({
            "name": format!("chain-profile-{}.part", i+1),
            "data": STANDARD.encode(vec![b'A' + i as u8; *size]),
        });
        parts.insert(key, part.to_string());
        types.insert(key, FieldType::Attachment);
    }
    let source = Value::Object(Map(vec![
        ("kind".into(), Value::String("apple".into())),
        ("provider".into(), Value::String("Fixture".into())),
        ("path".into(), Value::String("/ignored/profile".into())),
    ]));
    let app = Value::Object(Map(vec![
        ("kind".into(), Value::String("file".into())),
        ("keySourceV1".into(), source),
        (
            "keyFilesV1".into(),
            Value::Array(
                fields
                    .iter()
                    .map(|k| Value::String(k.to_string()))
                    .collect(),
            ),
        ),
    ]));
    Interchange::new(
        "Profile",
        Category::SecureNote,
        parts,
        vec![],
        types,
        Map(vec![("chain".into(), app)]),
        StoragePolicy::ICloud,
    )
    .unwrap()
}

#[test]
fn only_complete_ordered_profiles_export_as_one_file() {
    let temp = tempfile::tempdir().unwrap();
    let file = temp.path().join("fixture.kdbx");
    let master = common::password();
    let factors = || key(&master, None).unwrap();
    let mut store = Store::open(&temp.path().join("device")).unwrap();
    let vault = store
        .create_kdbx("Test".into(), file.clone(), factors())
        .unwrap();
    let image = chain_vault::digest(&fs::read(&file).unwrap());
    let mut session = Session::open(&file, factors(), Some(&image)).unwrap();
    let names = ["attachment", "chainPart2", "chainPart3", "chainPart4"];
    let filename = "Sample.mobileprovision";
    let mut invalid = vec![];
    for candidate in [
        profile(filename, &[8191, 2], &names[..2]),
        profile(filename, &[8192, 8193], &names[..2]),
        profile(filename, &[8192, 1], &names[..3]),
        profile(filename, &[8192, 8192, 5], &names[..2]),
        profile(
            filename,
            &[8192, 8192, 5],
            &["attachment", "chainPart3", "chainPart2"],
        ),
        profile("aux.mobileprovision", &[8192, 1], &names[..2]),
        profile("example.exe", &[8192, 1], &names[..2]),
    ] {
        invalid.push(session.add_record(&candidate).unwrap());
    }
    let id = session
        .add_record(&profile(filename, &[8192, 8192, 8192, 1], &names))
        .unwrap();
    store.save_kdbx(vault, &mut session, None).unwrap();
    let before = fs::read(&file).unwrap();
    let session = Session::open(&file, factors(), Some(&chain_vault::digest(&before))).unwrap();
    let access = store.access(vault, &session).unwrap();
    let review = |id| {
        let revision = session.record(id).unwrap().summary.revision_token();
        access.review_key_files(&session, id, &revision, temp.path())
    };
    for bad in invalid {
        assert!(review(bad).is_err());
    }
    let plan = review(id).unwrap();
    let folder = plan.directory().to_owned();
    assert_eq!(plan.files(), &[(filename.to_string(), 24577)]);
    plan.export(&access, &session, || true).unwrap();
    assert_eq!(fs::read_dir(&folder).unwrap().count(), 1);
    assert!(
        fs::read(folder.join(filename)).unwrap()
            == [
                vec![b'A'; 8192],
                vec![b'B'; 8192],
                vec![b'C'; 8192],
                vec![b'D']
            ]
            .concat()
    );
    let stale = review(id).unwrap();
    assert!(fs::read(&file).unwrap() == before);
    fs::write(file, b"changed").unwrap();
    assert!(stale.export(&access, &session, || true).is_err());
}
