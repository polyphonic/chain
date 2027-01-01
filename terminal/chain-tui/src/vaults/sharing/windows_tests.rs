//! Exercise the release stdio client and the real local pipe. Only the terminal
//! approval surface is replaced. Each test owns a fresh synthetic vault.
use super::*;
use serde_json::{json, Value};
use std::{
    io::{BufRead, BufReader},
    process::{Child, Command, Stdio},
    sync::{mpsc, LazyLock},
};

const AGENT: &str = "fixture";
// Share a fresh marker across the clients in this test process.
static SECRET: LazyLock<String> = LazyLock::new(|| Uuid::new_v4().to_string());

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
        channel: Uuid,
        version: &str,
        agent: &str,
        no_prompt: bool,
    ) -> Self {
        Self::launch(home, channel, version, agent, no_prompt, true)
    }
    fn launch(
        home: &std::path::Path,
        channel: Uuid,
        version: &str,
        agent: &str,
        no_prompt: bool,
        scoped: bool,
    ) -> Self {
        let (selector, vault) = ("--db", channel);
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
            assert!(!line.contains(SECRET.as_str()));
        }
        let response: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(response["id"], sequence);
        response["result"].clone()
    }
}

fn check_isolation(home: &std::path::Path, channel: Uuid, version: &str, item: Uuid) {
    for (target, agent) in [(Uuid::new_v4(), AGENT), (channel, "another")] {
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
    let channel = vault;
    let open = |store: &Store| {
        let chain_vault::catalog::Location::Kdbx {
            writable_digest, ..
        } = &store.catalog.entries[0].location
        else {
            unreachable!()
        };
        Session::open(&path, factors(), writable_digest.as_deref()).unwrap()
    };
    let login = Session::login_record("Fixture", "synthetic-user", SECRET.as_str()).unwrap();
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
    let initial = owner.agent_access(&session).unwrap();
    assert!(!initial.enabled() && !initial.active());
    owner
        .set_agent_access(&session, initial, true, || true)
        .unwrap();
    assert!(owner
        .set_agent_access(&session, initial, false, || true)
        .is_err());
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
        let mut source = share;
        let mut client = Client::start(home, channel, version, AGENT, false);
        let mut unattended = Client::start(home, channel, version, AGENT, true);
        check_isolation(home, channel, version, item);
        let mut state = broker_state(AGENT).unwrap();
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
        assert!(payload == json!({"value": SECRET.as_str()}));
        let device = std::cell::RefCell::new(Store::open(home).unwrap());
        client.read(12, item, "password");
        respond(true, &|| {
            device.borrow_mut().pause_agents().unwrap();
            true
        });
        assert_eq!(client.reply(12)["isError"], true);
        client.read(13, item, "password");
        respond(false, &|| true);
        assert_eq!(client.reply(13)["isError"], true);
        assert_eq!(owner.list(&session).unwrap(), vec![grant.clone()]);
        let token = device.borrow().agent_pause().unwrap();
        device
            .borrow_mut()
            .resume_agents(vault, &session, token, || true)
            .unwrap();
        // The unattended attempt also spends an approval slot. Leave the
        // fifth slot for the in-flight revocation below.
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
        let active = owner.agent_access(&session).unwrap();
        owner
            .set_agent_access(&session, active, false, || true)
            .unwrap();
        assert!(active.require(&owner).is_err());
        let disabled = owner.agent_access(&session).unwrap();
        owner
            .set_agent_access(&session, disabled, true, || true)
            .unwrap();
        assert!(active.require(&owner).is_err());
        for remaining in owner.list(&session).unwrap() {
            owner.revoke(&session, &remaining).unwrap();
        }
        drop(listener);
        client.read(7, item, "password");
        assert_eq!(client.reply(7)["isError"], true);
    }
}
