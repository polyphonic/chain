//! Explicit external-engine proof. Run with KEEPASSXC_CLI and --ignored.
use chain_engine::record::{edit::Mutation, Interchange, Map};
use chain_vault::kdbx::{key, Session};
use std::{
    io::Write,
    process::{Command, Stdio},
};

#[test]
#[ignore = "Requires explicit KEEPASSXC_CLI; never counts as accepted when skipped"]
fn external_engine_edits_and_reopens_a_chain_password_in_both_directions() {
    let cli = std::env::var_os("KEEPASSXC_CLI")
        .expect("set KEEPASSXC_CLI to verified upstream executable");
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("synthetic.kdbx");
    let password = "synthetic-master-only";
    let mut session = Session::create(&path, "Synthetic", key(password, None).unwrap()).unwrap();
    let login = session
        .add_login("Synthetic login", "synthetic-user", "synthetic-secret")
        .unwrap();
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
    session
        .set_password(login, &reviewed, "synthetic-edited-in-chain")
        .unwrap();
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
    assert!(String::from_utf8(output).unwrap().trim_end() == "synthetic-edited-in-chain");
    call(&[
        "edit",
        "-t",
        "Renamed externally",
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
    let row = db.entry(keepass::db::EntryId::from_uuid(bank)).unwrap();
    assert_eq!(row.get("URL"), Some(""));
    let mut reopened = Session::open(&path, key(password, None).unwrap(), Some(&receipt)).unwrap();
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
    reopened
        .set_password(login, &expected, "synthetic-after-external-edit")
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
    assert!(String::from_utf8(output).unwrap().trim_end() == "synthetic-after-external-edit");
    let fresh = Session::open(&path, key(password, None).unwrap(), None).unwrap();
    assert!(
        fresh.record(login).unwrap().field("password") == Some("synthetic-after-external-edit")
    );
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
        &format!("{password}\nsynthetic-xc-original\n"),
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
    native
        .set_password(
            id,
            &native.password_revision(id).unwrap(),
            "synthetic-chain-update",
        )
        .unwrap();
    native.save_in(dir.path(), None).unwrap();
    let output = call(&["show", "-s", "-a", "Password", other, "Native login"]);
    assert!(String::from_utf8(output).unwrap().trim_end() == "synthetic-chain-update");
}
