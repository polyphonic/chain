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
