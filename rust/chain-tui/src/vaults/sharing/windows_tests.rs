//! Exercise the release stdio client and the real local pipe. Only the terminal
//! approval surface is replaced. Each test owns a fresh synthetic vault.
use super::*;
use chain_vault::credential_manager::{Change, Vault};
use serde_json::{json, Value};
use std::{
    io::{BufRead, BufReader},
    process::{Child, Command, Stdio},
    sync::mpsc,
    time::SystemTime,
};

const AGENT: &str = "fixture";
const SECRET: &str = "synthetic-shared-value";

struct TestWindow(Instant);
impl Consent for TestWindow {
    fn active(&mut self) -> io::Result<()> {
        if Instant::now() >= self.0 {
            return Err(denied());
        }
        Ok(())
    }
    fn approve(&mut self, _: ReadApproval<'_>, _: &mut LocalSocketStream) -> bool {
        panic!("Windows grants must never open a second approval route")
    }
}

struct Client {
    process: Child,
    replies: mpsc::Receiver<String>,
}
impl Drop for Client {
    fn drop(&mut self) {
        drop(self.process.stdin.take());
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}
impl Client {
    fn start(
        home: &std::path::Path,
        channel: Channel,
        version: &str,
        agent: &str,
        no_prompt: bool,
    ) -> Self {
        Self::launch(home, channel, version, agent, no_prompt, true)
    }
    fn launch(
        home: &std::path::Path,
        channel: Channel,
        version: &str,
        agent: &str,
        no_prompt: bool,
        scoped: bool,
    ) -> Self {
        let (selector, vault) = match channel {
            Channel::Windows(vault) => ("--windows", vault),
            Channel::File(vault) => ("--db", vault),
        };
        let mut command = Command::new(std::env::var_os("CHAIN_KDBX_BINARY").unwrap());
        command.args(["mcp", selector, &vault.to_string(), "--agent", agent]);
        if no_prompt {
            command.arg("--no-prompt");
        }
        let mut process = command
            .env("CHAIN_HOME", home)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let pipe = process.stdout.take().unwrap();
        let (tx, replies) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(pipe).lines().map_while(Result::ok) {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        let mut client = Self { process, replies };
        let capabilities = if scoped {
            json!({"experimental":{"chain/scoped-read":{"version":"1"}}})
        } else {
            json!({})
        };
        client.send(
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{
                "protocolVersion":version,"clientInfo":{"name":AGENT,"version":"1"},
                "capabilities":capabilities
            }}),
        );
        assert_eq!(client.reply(1)["protocolVersion"], version);
        client.send(json!({"jsonrpc":"2.0","method":"notifications/initialized","params":{}}));
        client
    }
    fn send(&mut self, frame: Value) {
        writeln!(self.process.stdin.as_mut().unwrap(), "{frame}").unwrap();
    }
    fn read(&mut self, sequence: u32, item: Uuid, field: &str) {
        self.send(
            json!({"jsonrpc":"2.0","id":sequence,"method":"tools/call","params":{
                "name":"chain_read","arguments":{"id":item.to_string(),"field":field}
            }}),
        );
    }
    fn reply(&self, sequence: u32) -> Value {
        let line = self.replies.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(!line.contains("synthetic-user"));
        if sequence != 4 {
            assert!(!line.contains(SECRET));
        }
        let response: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(response["id"], sequence);
        response["result"].clone()
    }
}

struct Cleanup(Vault, std::path::PathBuf);
impl Drop for Cleanup {
    fn drop(&mut self) {
        if self.1.with_extension("saved").is_file() {
            let _ = std::fs::remove_file(&self.1);
            let _ = std::fs::rename(self.1.with_extension("saved"), &self.1);
        }
        for row in self.0.library().unwrap() {
            let deleted = if row.deleted {
                row
            } else {
                self.0.change(row.id, &row.revision, Change::Trash).unwrap()
            };
            self.0.purge(deleted.id, &deleted.revision).unwrap();
        }
    }
}

#[test]
#[ignore = "Requires a built CHAIN_KDBX_BINARY and Windows Credential Manager"]
fn windows_sharing_over_stdio() {
    for version in ["2025-06-18", "2025-11-25"] {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path();
        let vault = Vault::create(home).unwrap();
        let history = home
            .join("History Keys")
            .join(format!("Windows-{}.key", vault.id));
        let owner = Cleanup(Vault::open(home, vault.id).unwrap(), history.clone());
        let exclusive = vault.lock_window(AGENT).unwrap();
        assert!(owner.0.lock_window(AGENT).is_err());
        drop(exclusive);
        let _exclusive = vault.lock_window(AGENT).unwrap();
        let row = vault.add("Fixture", "original-user", SECRET).unwrap();
        let row = vault
            .change(row.id, &row.revision, Change::Username("synthetic-user"))
            .unwrap();
        let row = vault
            .change(row.id, &row.revision, Change::Label("Renamed"))
            .unwrap();
        assert!(
            vault
                .field(row.id, &row.revision, "username", None)
                .unwrap()
                .as_str()
                == "synthetic-user"
        );
        let channel = Channel::Windows(vault.id);
        let listener = listen(channel, AGENT).unwrap();
        let mut client = Client::start(home, channel, version, AGENT, true);
        check_isolation(home, channel, version, row.id);
        let mut state = broker_state(channel, AGENT).unwrap();
        let started = Instant::now();
        let mut window = TestWindow(started + Duration::from_secs(10));
        let mut source = Source::Login(Box::new(LoginGrant {
            vault,
            item: row.id,
            revision: row.revision.clone(),
            agent: AGENT.into(),
            field: "password".into(),
            opened: SystemTime::now(),
        }));
        let accept = || {
            let stream = wait_io(|| listener.accept(), &mut || {
                if started.elapsed() < Duration::from_secs(10) {
                    Ok(())
                } else {
                    Err(denied())
                }
            })
            .unwrap();
            peer(&stream).unwrap();
            stream
        };
        let mut respond = |source: &mut Source| {
            request(&mut accept(), source, &mut state, started, &mut window).unwrap();
        };
        client.read(2, row.id, "username");
        respond(&mut source);
        assert_eq!(client.reply(2)["isError"], true);
        client.read(3, Uuid::new_v4(), "password");
        respond(&mut source);
        assert_eq!(client.reply(3)["isError"], true);
        client.read(4, row.id, "password");
        respond(&mut source);
        let result = client.reply(4);
        let payload: Value =
            serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(payload, json!({"value":SECRET}));
        let activity = owner.0.activity().unwrap();
        assert!(activity.rows.iter().any(|receipt| {
            receipt.actor == format!("agent:{AGENT}")
                && receipt.operation == "read"
                && receipt.field.as_deref() == Some("password")
                && receipt.item_id == Some(row.id.to_string().to_uppercase())
                && receipt.outcome == "succeeded"
        }));
        assert!(activity.rows.iter().any(|r| r.outcome == "denied"
            && r.actor == format!("agent:{AGENT}")
            && r.field.as_deref() == Some("username")
            && r.item_id
                .as_ref()
                .is_some_and(|id| id.eq_ignore_ascii_case(&row.id.to_string()))));
        // An intact protected history key is required even with a valid grant.
        let saved = history.with_extension("saved");
        std::fs::rename(&history, &saved).unwrap();
        std::fs::write(&history, b"blocked").unwrap();
        client.read(5, row.id, "password");
        respond(&mut source);
        let refused = client.reply(5);
        std::fs::remove_file(&history).unwrap();
        std::fs::rename(&saved, &history).unwrap();
        assert_eq!(refused["isError"], true);
        if let Source::Login(grant) = &mut source {
            grant.opened = SystemTime::now() - Duration::from_secs(301);
        }
        client.read(6, row.id, "password");
        respond(&mut source);
        assert_eq!(client.reply(6)["isError"], true);
        if let Source::Login(grant) = &mut source {
            grant.opened = SystemTime::now();
        }
        // Hold an accepted connection until cancellation. Ping must be the
        // next reply even while the owner window is still open.
        client.read(7, row.id, "password");
        let pending = accept();
        client.send(
            json!({"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":7}}),
        );
        client.send(json!({"jsonrpc":"2.0","id":8,"method":"ping","params":{}}));
        assert_eq!(client.reply(8), json!({}));
        drop(pending);
        owner
            .0
            .change(row.id, &row.revision, Change::Favorite(true))
            .unwrap();
        client.read(9, row.id, "password");
        respond(&mut source);
        assert_eq!(client.reply(9)["isError"], true);
        client.read(10, row.id, "password");
        let _pending = accept();
        drop(client.process.stdin.take());
        assert!(matches!(
            client.replies.recv_timeout(Duration::from_secs(3)),
            Err(mpsc::RecvTimeoutError::Disconnected)
        ));
    }
}

fn check_isolation(home: &std::path::Path, channel: Channel, version: &str, item: Uuid) {
    let (other_store, other_vault) = match channel {
        Channel::File(id) => (Channel::Windows(id), Channel::File(Uuid::new_v4())),
        Channel::Windows(id) => (Channel::File(id), Channel::Windows(Uuid::new_v4())),
    };
    for (target, agent) in [
        (other_store, AGENT),
        (other_vault, AGENT),
        (channel, "another"),
    ] {
        let mut wrong = Client::start(home, target, version, agent, true);
        wrong.read(2, item, "password");
        assert_eq!(wrong.reply(2)["isError"], true);
    }
}

struct Review<'a> {
    until: Instant,
    grant: &'a chain_engine::authz::Grant,
    reviewed: bool,
    decision: &'a dyn Fn() -> bool,
}
impl Consent for Review<'_> {
    fn active(&mut self) -> io::Result<()> {
        if Instant::now() >= self.until {
            Err(denied())
        } else {
            Ok(())
        }
    }
    fn approve(&mut self, request: ReadApproval<'_>, _: &mut LocalSocketStream) -> bool {
        assert!(!self.reviewed);
        assert_eq!(request.agent, AGENT);
        assert_eq!(request.item, self.grant.item_ids[0]);
        assert_eq!(request.grant, self.grant.id);
        assert_eq!(request.field, "password");
        self.reviewed = true;
        (self.decision)()
    }
}

#[test]
#[ignore = "Requires a built CHAIN_KDBX_BINARY and a local Windows pipe"]
fn keepass_windows_sharing_over_stdio() {
    use chain_engine::authz::Approval;
    use chain_vault::{
        catalog::Store,
        kdbx::{key, Session},
    };
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    let path = home.canonicalize().unwrap().join("fixture.kdbx");
    let master = Uuid::new_v4().to_string();
    let factors = || key(&master, None).unwrap();
    let mut store = Store::open(home).unwrap();
    let vault = store
        .create_kdbx("Fixture".into(), path.clone(), factors())
        .unwrap();
    let channel = Channel::File(vault);
    let open = |store: &Store| {
        let chain_vault::catalog::Location::Kdbx {
            writable_digest, ..
        } = &store.catalog.entries[0].location
        else {
            unreachable!()
        };
        Session::open(&path, factors(), writable_digest.as_deref()).unwrap()
    };
    let login = Session::login_record("Fixture", "synthetic-user", SECRET).unwrap();
    let item = store
        .create_record(vault, open(&store), &login, false)
        .unwrap();
    let source = home.join("fixture.bin");
    std::fs::write(&source, b"synthetic-file-payload").unwrap();
    let file = chain_vault::kdbx::file_record(&source, "Document").unwrap();
    let document = store.create_file(vault, open(&store), file).unwrap();
    let code = chain_engine::record::Interchange::decode(
        br#"{"version":1,"category":"recovery-code","label":"Recovery","fields":{"value":"synthetic-one-use"}}"#,
    ).unwrap();
    let recovery = store
        .create_record(vault, open(&store), &code, false)
        .unwrap();
    let session = open(&store);
    let owner = store.access(vault, &session).unwrap();
    let record = session.record(item).unwrap();
    let file = session.record(document).unwrap();
    assert!(owner
        .issue(&session, &file, AGENT, "attachment", 5, Approval::Automatic)
        .is_err());
    let code = session.record(recovery).unwrap();
    assert!(owner
        .issue(&session, &code, AGENT, "value", 5, Approval::Automatic)
        .is_err());
    assert!(owner.list(&session).unwrap().is_empty());
    for version in ["2025-06-18", "2025-11-25"] {
        let grant = owner
            .issue(&session, &record, AGENT, "password", 5, Approval::OnUse)
            .unwrap();
        let share = store
            .access(vault, &session)
            .unwrap()
            .share(&session, AGENT)
            .unwrap();
        let _exclusive = share.lock_window().unwrap();
        let listener = listen(channel, AGENT).unwrap();
        let mut source = Source::File(Box::new(share));
        let mut client = Client::start(home, channel, version, AGENT, false);
        let mut unattended = Client::start(home, channel, version, AGENT, true);
        check_isolation(home, channel, version, item);
        let mut state = broker_state(channel, AGENT).unwrap();
        let started = Instant::now();
        let mut respond = |expected_review, decision: &dyn Fn() -> bool| {
            let mut window = Review {
                until: started + Duration::from_secs(10),
                grant: &grant,
                reviewed: false,
                decision,
            };
            let mut stream = wait_io(|| listener.accept(), &mut || window.active()).unwrap();
            peer(&stream).unwrap();
            request(&mut stream, &mut source, &mut state, started, &mut window).unwrap();
            assert_eq!(window.reviewed, expected_review);
        };
        client.read(8, document, "attachment");
        respond(false, &|| false);
        assert_eq!(client.reply(8)["isError"], true);
        client.read(9, recovery, "value");
        respond(false, &|| false);
        let denied = client.reply(9);
        assert_eq!(denied["isError"], true);
        assert!(!denied.to_string().contains("synthetic-one-use"));
        unattended.read(2, item, "password");
        respond(false, &|| false);
        assert_eq!(unattended.reply(2)["isError"], true);
        client.read(2, item, "username");
        respond(false, &|| false);
        assert_eq!(client.reply(2)["isError"], true);
        client.read(3, item, "password");
        respond(true, &|| false);
        assert_eq!(client.reply(3)["isError"], true);
        client.read(4, item, "password");
        respond(true, &|| true);
        let result = client.reply(4);
        let payload: Value =
            serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap();
        assert!(payload == json!({"value": SECRET}));
        let mut full = Client::launch(home, channel, version, AGENT, true, false);
        full.send(json!({"jsonrpc":"2.0","id":11,"method":"tools/call",
            "params":{"name":"chain_audit","arguments":{}}}));
        respond(false, &|| false);
        let history = full.reply(11);
        let events: Vec<Value> =
            serde_json::from_str(history["content"][0]["text"].as_str().unwrap()).unwrap();
        assert!(events
            .iter()
            .any(|e| e["operation"] == "read" && e["outcome"] == "succeeded"));
        assert!(events.iter().all(|e| e["actor"] == format!("agent:{AGENT}")
            && e.get("grantID").is_none()
            && e.get("field").is_none()));
        assert!(owner.recent_activity(&session).unwrap().iter().any(|e| {
            e.operation == "read" && e.outcome == "succeeded" && e.actor == format!("agent:{AGENT}")
        }));
        let snapshot = owner.activity(&session).unwrap();
        for status in ["denied", "succeeded"] {
            assert!(snapshot
                .rows
                .iter()
                .any(|r| r.actor == format!("agent:{AGENT}")
                    && r.outcome == status
                    && r.field.as_deref() == Some("password")
                    && r.approval.as_deref() == Some("onUse")
                    && r.grant_id
                        .as_ref()
                        .is_some_and(|id| id.eq_ignore_ascii_case(&grant.id))));
        }
        // Revocation during approval wins. Reissuing the same scope cannot
        // authorize an in-flight read or enlarge the already-open window.
        client.read(5, item, "password");
        respond(true, &|| {
            owner.revoke(&session, &grant).unwrap();
            owner
                .issue(&session, &record, AGENT, "password", 5, Approval::Automatic)
                .unwrap();
            true
        });
        assert_eq!(client.reply(5)["isError"], true);
        client.read(6, item, "password");
        respond(false, &|| false);
        assert_eq!(client.reply(6)["isError"], true);
        for remaining in owner.list(&session).unwrap() {
            owner.revoke(&session, &remaining).unwrap();
        }
        drop(listener);
        client.read(7, item, "password");
        assert_eq!(client.reply(7)["isError"], true);
    }
}
