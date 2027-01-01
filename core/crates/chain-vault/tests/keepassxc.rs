//! Explicit external-engine proof. Run with KEEPASSXC_CLI and --ignored.
mod common;

use chain_engine::record::{edit::Mutation, Interchange, Map};
use chain_vault::kdbx::{key, Session};
use std::{
    io::Write,
    process::{Command, Stdio},
};

#[test]
#[ignore = "Requires explicit KEEPASSXC_CLI"]
fn editing_a_native_login_keeps_history_and_does_not_map_its_sibling() {
    use keepass::{db::EntryId, Database};
    let cli = std::env::var_os("KEEPASSXC_CLI").unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("native.kdbx");
    let file = path.to_str().unwrap();
    let master = common::password();
    let factors = || key(&master, None).unwrap();
    let read = || Database::open(&mut std::fs::File::open(&path).unwrap(), factors()).unwrap();
    let call = |args: &[&str]| {
        let mut child = Command::new(&cli)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        writeln!(child.stdin.take().unwrap(), "{master}").unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success(), "KeePassXC {} failed", args[0]);
        String::from_utf8(output.stdout).unwrap()
    };
    Session::create(&path, "Synthetic", factors())
        .unwrap()
        .save_in(dir.path(), None)
        .unwrap();
    call(&["add", "-g", "-u", "before", file, "Login"]);
    call(&["add", "-g", file, "Sibling"]);
    let before = read();
    let mut session = Session::open(&path, factors(), None).unwrap();
    let entries = session.entries();
    let find = |name: &str| entries.iter().find(|(_, title)| title == name).unwrap().0;
    let id = find("Login");
    let sibling = EntryId::from_uuid(find("Sibling"));
    let old = before.entry(EntryId::from_uuid(id)).unwrap();
    let original = old.get_password().filter(|value| !value.is_empty()).unwrap();
    assert!(old.fields["Password"].is_protected());
    assert!(call(&["show", "-s", "-a", "Password", file, "Login"]).trim_end() == original);
    assert!(!old.fields.contains_key("chain.v1.keepass.record"));
    assert!(!old.custom_data.contains_key("chain.v1.revision"));
    let reviewed = session.password_revision(id).unwrap();
    let password = common::password();
    let user = "tést-user";
    let site = "https://example.invalid/account?a=1&b=2";
    let notes = "First\nSecond <line>";
    let changes = [
        ("username", user),
        ("url", site),
        ("notes", notes),
        ("password", &password),
    ];
    let values = Map(
        changes
            .map(|(name, value)| (name.into(), value.into()))
            .into(),
    );
    let saved = session
        .edit(
            id,
            &reviewed,
            Mutation::Fields {
                values,
                label: None,
            },
        )
        .unwrap();
    assert!(session.set_password(id, &reviewed, original).is_err());
    session.save_in(dir.path(), None).unwrap();
    drop(session);

    let after = read();
    let current = after.entry(old.id()).unwrap();
    assert!(current.fields["Password"].is_protected());
    assert!(current.get_password() == Some(password.as_str()));
    let history = current.history.as_ref().unwrap().get_entries();
    assert_eq!(
        history.len(),
        old.history.as_ref().map_or(0, |h| h.get_entries().len()) + 1
    );
    let prior = current.historical(history.len() - 1).unwrap();
    assert!(prior.get_password() == Some(original));
    assert!(prior.fields["Password"].is_protected());
    assert_eq!(prior.get("UserName"), Some("before"));
    assert!(prior.custom_data == old.custom_data);
    assert!(prior.fields == old.fields);
    let mapping = &current.fields["chain.v1.keepass.record"];
    assert!(mapping.is_protected());
    let descriptor: serde_json::Value = serde_json::from_str(mapping.get()).unwrap();
    assert_eq!(descriptor["fields"]["password"]["Text"], "Password");
    assert!(!mapping.get().contains(original) && !mapping.get().contains(&password));
    assert!(matches!(
        current.custom_data["chain.v1.revision"].value.as_ref(),
        Some(keepass::db::CustomDataValue::String(revision)) if revision == &saved
    ));
    let untouched = after.entry(sibling).unwrap();
    let other = before.entry(sibling).unwrap();
    assert!(untouched.fields == other.fields);
    assert!(untouched.custom_data == other.custom_data);
    assert!(untouched.history == other.history);
    let reopened = Session::open(&path, factors(), None).unwrap();
    assert_eq!(reopened.password_revision(id).unwrap(), saved);
    let item = reopened.record(id).unwrap();
    for (name, value) in changes {
        assert!(item.field(name) == Some(value));
    }
    for (field, value) in [
        ("UserName", user),
        ("URL", site),
        ("Notes", notes),
        ("Password", &password),
    ] {
        let output = call(&["show", "-s", "-a", field, file, "Login"]);
        assert!(
            output.trim_end() == value,
            "Unexpected native {field} value"
        );
    }
    // Check KeePassXC's interpretation of History independently of the Rust
    // reader. Keep the plaintext export in memory and out of test diagnostics.
    let xml = call(&["export", "-f", "xml", file]);
    let document = roxmltree::Document::parse(&xml).unwrap();
    let field = |entry: roxmltree::Node<'_, '_>, name: &str, value: &str| {
        entry
            .children()
            .filter(|n| n.has_tag_name("String"))
            .any(|s| {
                s.children()
                    .any(|n| n.has_tag_name("Key") && n.text() == Some(name))
                    && s.children()
                        .any(|n| n.has_tag_name("Value") && n.text() == Some(value))
            })
    };
    let live = document
        .descendants()
        .find(|n| {
            n.has_tag_name("Entry")
                && n.parent().is_some_and(|p| p.has_tag_name("Group"))
                && field(*n, "Title", "Login")
        })
        .unwrap();
    assert!(field(live, "Password", &password));
    let previous = live
        .children()
        .find(|n| n.has_tag_name("History"))
        .unwrap()
        .children()
        .rfind(|n| n.has_tag_name("Entry"))
        .unwrap();
    assert!(field(previous, "Password", original));
    assert!(field(previous, "UserName", "before"));

    // The attachment pool reference has no protected text of its own. Check
    // both readers after adding one to an entry that already has History.
    let source = dir.path().join("proof.bin");
    let output = dir.path().join("exported.bin");
    let bytes = b"\0synthetic\xff\n";
    std::fs::write(&source, bytes).unwrap();
    let mut session = reopened;
    session.attach(id, &saved, &source).unwrap();
    assert!(session.remove_attachment(id, &saved, "proof.bin").is_err());
    session.save_in(dir.path(), None).unwrap();
    call(&[
        "attachment-export",
        file,
        "Login",
        "proof.bin",
        output.to_str().unwrap(),
    ]);
    assert!(std::fs::read(&output).unwrap() == bytes);
    assert!(call(&["show", "-s", "-a", "Password", file, "Login"]).trim_end() == password);
    let attached = read();
    let live = attached.entry(old.id()).unwrap();
    assert!(live.attachment_by_name("proof.bin").unwrap().data.get() == bytes);
    assert!(live.get_password() == Some(password.as_str()));
    let last = live.historical(history.len()).unwrap();
    assert!(last.attachment_by_name("proof.bin").is_none());
    assert!(last.fields == current.fields);
    assert!(live.historical(history.len() - 1).unwrap().fields == old.fields);
}

#[test]
#[ignore = "Requires explicit KEEPASSXC_CLI"]
fn keepassxc_created_database_retains_nested_groups_after_chain_edit() {
    let cli = std::env::var_os("KEEPASSXC_CLI").unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("xc.kdbx");
    let file = path.to_str().unwrap();
    let master = common::password();
    let call = |args: &[&str], second: &str| {
        let mut child = Command::new(&cli).args(args).stdin(Stdio::piped())
            .stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        writeln!(child.stdin.take().unwrap(), "{master}\n{second}").unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success(), "KeePassXC {} failed", args[0]);
        output.stdout
    };
    call(&["db-create", "-p", "-t", "100", file], &master);
    call(&["mkdir", file, "Work"], "");
    call(&["mkdir", file, "Work/Hosting"], "");
    let name = "Work/Hosting/Fixture";
    call(&["add", "-p", "-u", "tester", "--notes", "First\nSecond", file, name], &common::password());
    // KeePassXC 2.8's CLI creates KDBX 3.1 by default. Verify rejection
    // leaves that file intact, then let XC write its tree into a 4.x copy.
    let original = std::fs::read(&path).unwrap();
    let path = if matches!(keepass::Database::get_version(&mut original.as_slice()), Ok(keepass::config::DatabaseVersion::KDB3(_))) {
        assert!(Session::open(&path, key(&master, None).unwrap(), None).is_err());
        let copy = dir.path().join("xc4.kdbx");
        let mut target = Session::create(&copy, "Fixture", key(&master, None).unwrap()).unwrap();
        target.save_in(dir.path(), None).unwrap();
        drop(target);
        call(&["merge", "-s", copy.to_str().unwrap(), file], "");
        assert!(std::fs::read(&path).unwrap() == original);
        copy
    } else { path };
    let file = path.to_str().unwrap();
    let mut session = Session::open(&path, key(&master, None).unwrap(), None).unwrap();
    let id = session.entries().iter().find(|(_, title)| title == "Fixture").unwrap().0;
    let native = std::fs::read(&path).unwrap();
    let group = session.entry_group(id);
    assert!(session.prepare_library().unwrap());
    assert!(std::fs::read(&path).unwrap() == native);
    session.save_in(dir.path(), None).unwrap();
    let mut session = Session::open(&path, key(&master, None).unwrap(), None).unwrap();
    assert!(!session.prepare_library().unwrap());
    assert_eq!(session.entry_group(id), group);
    let descriptor = call(&["show", "-s", "-a", "chain.v1.keepass.record", file, name], "");
    let descriptor: serde_json::Value = serde_json::from_slice(&descriptor).unwrap();
    assert_eq!(descriptor["fields"]["password"]["Text"], "Password");
    assert_eq!(descriptor["summary"]["category"], "login");
    assert!(!descriptor.to_string().contains("tester"));
    let item = session.record(id).unwrap();
    assert_eq!(item.field("notes"), Some("First\nSecond"));
    let replacement = common::password();
    session.set_password(id, &item.summary.revision_token(), &replacement).unwrap();
    session.save_in(dir.path(), None).unwrap();
    let output = call(&["show", "-s", "-a", "Password", file, name], "");
    assert!(String::from_utf8(output).unwrap().trim_end() == replacement);
    let notes = call(&["show", "-a", "Notes", file, name], "");
    assert_eq!(String::from_utf8(notes).unwrap().trim_end(), "First\nSecond");
}

#[test]
#[ignore = "Requires explicit KEEPASSXC_CLI; never counts as accepted when skipped"]
fn external_engine_edits_and_reopens_a_chain_password_in_both_directions() {
    let cli = std::env::var_os("KEEPASSXC_CLI")
        .expect("set KEEPASSXC_CLI to verified upstream executable");
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("synthetic.kdbx");
    let password = &common::password();
    let mut session = Session::create(&path, "Synthetic", key(password, None).unwrap()).unwrap();
    let login = session
        .add_login("Synthetic login", "synthetic-user", &common::password())
        .unwrap();
    session.transition(login, &session.password_revision(login).unwrap(),
                       chain_engine::record::lifecycle::Action::Favorite(true)).unwrap();
    let passkey = session.add_record(&Interchange::decode(br#"{
        "version":2,"category":"passkey","label":"Synthetic passkey",
        "fields":{"username":"synthetic-user","relyingParty":"example.org",
                  "credentialID":"AQID","userHandle":"BAUG",
                  "privateKey":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="},
        "fieldTypes":{"privateKey":"password"}
    }"#).unwrap()).unwrap();
    let bank = session
        .add_record(
            &Interchange::decode(
                br#"{"version":1,"category":"bank-account","label":"Synthetic bank","fields":{"accountNumber":"synthetic-account"}}"#,
            )
            .unwrap(),
        )
        .unwrap();
    let first = session.save_in(dir.path(), None).unwrap();
    drop(session);
    let mut session = Session::open(&path, key(password, None).unwrap(), Some(&first)).unwrap();
    let reviewed = session.password_revision(login).unwrap();
    let edited = common::password();
    session.set_password(login, &reviewed, &edited).unwrap();
    let receipt = session.save_in(dir.path(), None).unwrap();
    drop(session);
    let call = |args: &[&str]| {
        let mut child = Command::new(&cli)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(format!("{password}\n").as_bytes())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "KeePassXC command failed (payload suppressed)"
        );
        output.stdout
    };
    let output = call(&[
        "show",
        "-s",
        "-a",
        "Password",
        path.to_str().unwrap(),
        "Synthetic login",
    ]);
    assert!(String::from_utf8(output).unwrap().trim_end() == edited);
    let notes = "First line\nSecond line & <third>";
    call(&[
        "edit",
        "-t",
        "Renamed externally",
        "--notes",
        notes,
        path.to_str().unwrap(),
        "Synthetic login",
    ]);
    let external = std::fs::read(&path).unwrap();
    let db =
        keepass::Database::open(&mut external.as_slice(), key(password, None).unwrap()).unwrap();
    assert_eq!(
        db.entry(keepass::db::EntryId::from_uuid(login))
            .unwrap()
            .get_title(),
        Some("Renamed externally")
    );
    // KeePassXC writes a blank standard URL even on unrelated entries.
    let key_entry = db.entry(keepass::db::EntryId::from_uuid(passkey)).unwrap();
    let key_names: Vec<_> = key_entry.fields.keys().map(String::as_str).collect();
    eprintln!("Synthetic passkey field names after KeePassXC save: {key_names:?}");
    assert!(key_entry.fields["privateKey"].is_protected());
    let login_entry = db.entry(keepass::db::EntryId::from_uuid(login)).unwrap();
    assert!(login_entry.custom_data.contains_key("chain.v1.revision"));
    eprintln!("Synthetic login tags after KeePassXC save: {:?}", login_entry.tags);
    let row = db.entry(keepass::db::EntryId::from_uuid(bank)).unwrap();
    assert_eq!(row.get("URL"), Some(""));
    let mut reopened = Session::open(&path, key(password, None).unwrap(), Some(&receipt)).unwrap();
    assert_eq!(reopened.record(login).unwrap().field("notes"), Some(notes));
    let website = "https://bank.example.org/account?x=1&y=2";
    let revision = reopened.record(bank).unwrap().summary.revision_token();
    reopened
        .edit(
            bank,
            &revision,
            Mutation::Fields {
                values: Map(vec![("url".into(), website.into())]),
                label: None,
            },
        )
        .unwrap();
    let expected = reopened.password_revision(login).unwrap();
    let after_external = common::password();
    reopened
        .set_password(login, &expected, &after_external)
        .unwrap();
    reopened.save_in(dir.path(), None).unwrap();
    let output = call(&[
        "show",
        "-s",
        "-a",
        "Password",
        path.to_str().unwrap(),
        "Renamed externally",
    ]);
    assert!(String::from_utf8(output).unwrap().trim_end() == after_external);
    let fresh = Session::open(&path, key(password, None).unwrap(), None).unwrap();
    assert!(chain_engine::record::is_favorite(&fresh.record(login).unwrap()).unwrap());
    assert!(fresh.record(passkey).unwrap().field("privateKey").is_some());
    assert!(fresh.record(login).unwrap().field("password") == Some(after_external.as_str()));
    assert_eq!(fresh.record(login).unwrap().field("notes"), Some(notes));
    let output = call(&["show", "-s", "-a", "Notes", path.to_str().unwrap(), "Renamed externally"]);
    assert_eq!(String::from_utf8(output).unwrap().trim_end(), notes);
    let account = fresh.record(bank).unwrap();
    assert_eq!(account.field("url"), Some(website));
    assert_eq!(account.field("accountNumber"), Some("synthetic-account"));
    let output = call(&[
        "show",
        "-a",
        "URL",
        path.to_str().unwrap(),
        "Synthetic bank",
    ]);
    assert_eq!(String::from_utf8(output).unwrap().trim_end(), website);
    // Start the reverse journey from a KeePassXC-created database and entry.
    let other = dir.path().join("xc-origin.kdbx");
    let other = other.to_str().unwrap();
    let run = |args: &[&str], input: &str| {
        let mut child = Command::new(&cli)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        assert!(
            child.wait().unwrap().success(),
            "KeePassXC write failed (payload suppressed)"
        );
    };
    run(
        &["db-create", "-p", "-t", "100", other],
        &format!("{password}\n{password}\n"),
    );
    run(
        &["add", "-p", other, "Native login"],
        &format!("{password}\n{}\n", common::password()),
    );
    // The CLI creates 3.1 by default. A group tag requires 4.1 in KeePassXC.
    let mut xml = String::from_utf8(call(&["export", other])).unwrap();
    xml = xml.replacen("<Group>", "<Group><Tags>synthetic</Tags>", 1);
    let exchange = dir.path().join("synthetic.xml");
    std::fs::write(&exchange, xml).unwrap();
    let four = dir.path().join("xc-4.1.kdbx");
    let other = four.to_str().unwrap();
    run(
        &[
            "import",
            "-p",
            "-t",
            "100",
            exchange.to_str().unwrap(),
            other,
        ],
        &format!("{password}\n{password}\n"),
    );
    let mut native = Session::open(
        std::path::Path::new(other),
        key(password, None).unwrap(),
        None,
    )
    .unwrap();
    let id = native
        .entries()
        .into_iter()
        .find(|(_, title)| title == "Native login")
        .unwrap()
        .0;
    let update = common::password();
    native
        .set_password(id, &native.password_revision(id).unwrap(), &update)
        .unwrap();
    native.save_in(dir.path(), None).unwrap();
    let output = call(&["show", "-s", "-a", "Password", other, "Native login"]);
    assert!(String::from_utf8(output).unwrap().trim_end() == update);
}
