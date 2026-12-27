"""Windows integration tests. Only newly created UUIDs and temporary GnuPG homes."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
import uuid

BIN = Path(os.environ.get("CHAIN_KDBX_BINARY", Path(__file__).resolve().parents[1] / "rust/target/release/chain-tui.exe"))
GPG = Path(r"C:\Program Files\GnuPG\bin")
PASSWORD = "disposable-only-credential"
MASTER = "test-database-password"
RECOVERY = "synthetic-recovery-only"


@unittest.skipUnless(os.name == "nt", "Windows only")
class WindowsOwner(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.home = self.root / "Chain local"
        self.env = dict(os.environ, CHAIN_HOME=str(self.home))

    def cli(self, *args, payload=None, reject=False):
        result = subprocess.run([BIN, *args], capture_output=True, timeout=30, env=self.env,
                                input=json.dumps(payload or {}).encode())
        if RECOVERY.encode() in result.stderr or any(
            s.encode() in result.stderr + result.stdout for s in (MASTER, PASSWORD, "PRIVATE KEY BLOCK")
        ):
            self.fail("Sensitive output")
        if reject:
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(result.stdout)
            return
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def test_windows_logins(self):
        vault = self.cli("windows", "create")["vault"]
        other = self.cli("windows", "create")["vault"]
        def run(action, *args, **kw):
            return self.cli("windows", action, vault, *args, **kw)
        def update(action, row, *args, **kw):
            return run(action, row["id"], "--expected-revision", row["revision"], *args, **kw)
        def cleanup():
            for row in run("list"):
                update("delete", row, "--yes")
            for row in run("trash"):
                update("purge", row, "--yes")
        self.addCleanup(cleanup)
        self.assertEqual(set(self.cli("windows", "vaults")), {vault, other})
        payload = dict(label="Café 🗝", username="fixture", password=PASSWORD)
        run("add", "--stdin-json", payload=dict(payload, password="字"*1000), reject=True)
        run("add", "--stdin-json", payload=dict(payload, unknown="x"), reject=True)
        self.assertEqual(run("list"), [])
        row = run("add", "--stdin-json", payload=payload)
        self.assertEqual(run("search", "cafe"), [row])
        self.assertEqual(run("search", "FIXTURE"), [row])
        self.assertEqual(run("search", "disposable"), [])
        self.assertNotIn("username", row)
        self.assertNotIn("password", row)
        duplicate = run("add", "--stdin-json", payload=payload)
        self.assertNotEqual(row["id"], duplicate["id"])
        self.assertEqual(self.cli("windows", "list", other), [])
        self.cli("windows", "delete", other, row["id"], "--expected-revision", row["revision"], "--yes", reject=True)
        favorite = update("favorite", row)
        self.assertTrue(favorite["favorite"])
        update("edit", row, "--stdin-json", payload=dict(password="new"), reject=True)
        edited = update("edit", favorite, "--stdin-json", payload=dict(password=PASSWORD+"-new"))
        self.assertNotEqual(edited["revision"], favorite["revision"])
        def edit_field(row, field, **kw):
            return update("edit", row, "--field", field, "--stdin-json", **kw)
        for field, data in [("label", {"label": ""}), ("username", {"password": PASSWORD}),
                            ("username", {"username": "new", "label": "wrong"}),
                            ("notes", {"notes": "new"}), ("label", {"label": "字"*1000})]:
            edit_field(edited, field, payload=data, reject=True)
        renamed = edit_field(edited, "label", payload={"label": "Updated title"})
        self.assertTrue(renamed["favorite"])
        self.assertEqual(run("search", "updated"), [renamed])
        edit_field(edited, "username", payload={"username": "stale"}, reject=True)
        edited = edit_field(renamed, "username", payload={"username": "revised-fixture"})
        self.assertNotIn("revised-fixture", json.dumps(edited))
        self.assertEqual(run("search", "revised"), [edited])
        self.assertEqual(edited["label"], renamed["label"])
        self.assertNotEqual(edited["revision"], renamed["revision"])
        update("purge", edited, "--yes", reject=True)
        update("delete", edited, reject=True)
        trash = update("delete", edited, "--yes")
        edit_field(trash, "label", payload={"label": "no edit"}, reject=True)
        self.assertEqual(run("trash"), [trash])
        self.assertEqual(run("recycle-bin"), [trash])
        self.assertEqual(run("list"), [duplicate])
        restored = update("restore", trash)
        self.assertEqual(restored["id"], row["id"])
        self.assertTrue(restored["favorite"])
        update("purge", update("delete", restored, "--yes"), "--yes")
        self.assertEqual(run("list"), [duplicate])
        rows = run("audit", "--item", row["id"], "--actor", "human", "--details")
        self.assertTrue(all(r["itemID"].lower() == row["id"] for r in rows))
        self.assertGreaterEqual({r.get("action") for r in rows}, {
            "record.edit", "record.username.edit", "record.password.edit",
            "favorite.add", "trash.move", "trash.restore", "trash.purge"})
        self.assertEqual(len({r["id"] for r in rows}), len(rows))
        self.assertTrue(all(r["id"] != r["requestID"] for r in rows))
        failed, = run("audit", "--item", row["id"], "--outcome", "failed", "--limit", "1")
        self.assertNotIn("action", failed)
        self.assertTrue(any(r["id"] == failed["id"] for r in rows))
        self.assertEqual(run("audit", "--actor", "agent:example"), [])
        for args in [("--actor", "bad"), ("--outcome", "bogus"), ("--limit", "0"),
                     ("--limit", "10001"), ("--details", "--details"), ("--item", "x")]:
            run("audit", *args, reject=True)
        self.assertFalse(list(self.home.glob("Windows Logins/*/history/*.json")))
        self.assertNotIn("Updated title", json.dumps(rows))
        self.assertNotIn("fixture", json.dumps(rows))
        for file in self.home.rglob("*"):
            if file.is_file():
                for word in [PASSWORD, "fixture", "Café"]:
                    self.assertNotIn(word.encode(), file.read_bytes())

    def test_keepass_recovery_code_requires_review_and_can_only_be_used_once(self):
        file = self.root / "Codes.kdbx"
        code = RECOVERY

        def db(*args, reject=False, **extra):
            return self.cli("db", *args, "--stdin-json", reject=reject, payload=dict(masterPassword=MASTER, **extra))

        def codes():
            rows = db("recovery-code", "list", file)
            self.assertFalse(code in json.dumps(rows))
            return rows

        db("create", file)
        item = db("add", file, record=dict(version=1, label="Fixture", category="recovery-code",
                                           fields={"value": code}))["id"]
        stale, = codes()
        other = db("add", file, record=dict(version=1, label="Note", category="secure-note",
                                            fields={"value": PASSWORD}))["id"]
        row, = codes()
        self.assertEqual(row, {"id": item, "used": False, "label": "Fixture", "revision": row["revision"]})
        use = ("recovery-code", "use", file, item, "--expected-revision")
        before = file.read_bytes()
        for flags in [[], ["--yes"], ["--reveal"], ["--yes", "--reveal", "--yes"]]:
            db(*use, row["revision"], *flags, reject=True)
        db(*use, stale["revision"], "--yes", "--reveal", reject=True)
        db("recovery-code", "use", file, other, "--expected-revision", db("inspect", file, other)["revision"],
           "--yes", "--reveal", reject=True)
        db("show", file, item, "--field", "value", "--reveal", reject=True)
        receipts, = (self.home / "History Keys").glob("KeePass-*.key")
        hidden = receipts.with_name("held-aside")
        receipts.rename(hidden)
        receipts.write_bytes(b"blocked")
        db(*use, row["revision"], "--yes", "--reveal", reject=True)
        receipts.unlink()
        hidden.rename(receipts)
        self.assertTrue(file.read_bytes() == before)
        self.assertTrue(db(*use, row["revision"], "--yes", "--reveal") == {"value": code})
        used, = codes()
        self.assertTrue(used["used"])
        self.assertNotEqual(used["revision"], row["revision"])
        db(*use, used["revision"], "--yes", "--reveal", reject=True)
        db("edit", file, item, "--field", "state", "--expected-revision", used["revision"],
           value="available", reject=True)
        db("delete", file, item, "--yes", "--expected-revision", used["revision"])
        self.assertEqual(codes(), [])
        deleted, = db("recycle-bin", "list", file)
        db("restore", file, item, "--expected-revision", deleted["revision"])
        restored, = codes()
        self.assertTrue(restored["used"])
        db(*use, restored["revision"], "--yes", "--reveal", reject=True)
        events = db("audit", file, "--details", "--item", item)
        self.assertFalse(code in json.dumps(events))
        saved = [e["itemID"].lower() for e in events if e.get("action") == "recovery.consume" and e["outcome"] == "succeeded"]
        self.assertEqual(saved, [item])

    def test_history_key_database_and_legacy_binding(self):
        vault = self.cli("windows", "create")["vault"]
        other = self.cli("windows", "create")["vault"]
        history = self.home / "Windows Logins" / vault / "history"
        history.mkdir()
        request, item = str(uuid.uuid4()), str(uuid.uuid4())
        for status in ["started", "completed"]:
            event = dict(request=request, operation="read", time=1700000000,
                         item=item, agent="synthetic-agent", status=status)
            (history / f"{request}-{status}.json").write_text(json.dumps(event))
        def audit(which=vault, **kwargs):
            return self.cli("windows", "audit", which, "--actor", "agent:synthetic-agent", **kwargs)
        first = audit()
        self.assertEqual([r["outcome"] for r in first], ["succeeded", "started"])
        self.assertEqual(first, audit())
        self.assertEqual(audit(other), [])
        self.assertEqual(len({r["id"] for r in first}), 2)
        self.assertTrue(all(r["requestID"].lower() == request for r in first))
        db = self.home / "Access History" / "Windows" / f"audit-{vault}.db"
        key = self.home / "History Keys" / f"Windows-{vault}.key"
        self.assertNotIn(b"synthetic-agent", db.read_bytes())
        self.assertFalse(db.read_bytes().startswith(b"SQLite format 3"))
        self.assertGreater(len(key.read_bytes()), 32)
        for file in [key, db]:
            held = file.with_suffix(".held")
            file.rename(held)
            audit(reject=True)
            self.assertFalse(file.exists())
            other_file = file.with_name(file.name.replace(vault, other))
            file.write_bytes(other_file.read_bytes())
            audit(reject=True)
            file.unlink()
            held.rename(file)
            self.assertEqual(audit(), first)
        event["agent"] = "different"
        (history / f"{request}-completed.json").write_text(json.dumps(event))
        audit(reject=True)
        self.assertEqual(audit(other), [])

    def test_keepass_history_scope_and_import(self):
        file = self.root / "Test.kdbx"
        def db(verb, path=file, *args, **opts):
            return self.cli("db", verb, path, *args, "--stdin-json", payload=dict(masterPassword=MASTER), **opts)
        vault = db("create")["vault"]
        request, record = str(uuid.uuid4()), str(uuid.uuid4())
        edits = self.home / "edit-audit"
        edits.mkdir()
        for which in [vault, str(uuid.uuid4())]:
            event = dict(version=1, operation="record.create", vault=which, record=record, status="saved", time=1700000000)
            (edits / f"{request if which == vault else uuid.uuid4()}.json").write_text(json.dumps(event))
        previous = self.home / "permissions" / vault / "audit"
        previous.mkdir(parents=True, exist_ok=True)
        eid = str(uuid.uuid4())
        event = dict(id=eid, actor="human", itemID=record, operation="read", time="2023-11-14T22:13:20Z",
                     outcome="succeeded", requestID=str(uuid.uuid4()))
        (previous / f"1700000000-{eid}.attachmentPreview.json").write_text(json.dumps(dict(version=1, event=event)))
        def relevant(path):
            return db("audit", path, "--details", "--item", record, "--until", "2024-01-01T00:00:00Z")
        rows = relevant(file)
        self.assertCountEqual([r["action"] for r in rows], ["record.create", "attachmentPreview"])
        self.assertEqual(relevant(file), rows)
        copy = self.root / "Copy.kdbx"
        copy.write_bytes(file.read_bytes())
        self.assertEqual(relevant(copy), [])
        other = self.root / "Other.kdbx"
        db("create", other)
        file.write_bytes(other.read_bytes())
        self.assertEqual(relevant(file), [])
        file.write_bytes(copy.read_bytes())
        self.assertEqual(relevant(file), rows)
        db("audit", file, "--since", "2025-01-01T00:00:00Z", "--until", "2024-01-01T00:00:00Z", reject=True)
        self.assertEqual(len(list(edits.glob("*.json"))), 2)
        self.assertEqual(len(list(previous.glob("*.json"))), 1)

    def test_same_keepass_source_keeps_history_across_registrations(self):
        file = self.root / "Reopen.kdbx"
        def db(verb, **opts):
            return self.cli("db", verb, file, "--stdin-json", payload=dict(masterPassword=MASTER), **opts)
        first = db("create")["vault"]
        started, = db("audit")
        catalog = self.home / "vault-catalog.json"
        catalog.rename(self.home / "first.json")
        self.assertIn(started, db("audit"))
        other, = json.loads(catalog.read_text())["entries"]
        self.assertNotEqual(first, other["id"])
        catalog.rename(self.home / "second.json")
        key, = (self.home / "History Keys").glob("KeePass-*.key")
        history, = (self.home / "Access History" / "KeePass").glob("*.db")
        for path in [key, history]:
            path.rename(path.with_suffix(".saved"))
        db("audit", reject=True)
        for path in [key, history]:
            self.assertFalse(path.exists())
            path.with_suffix(".saved").rename(path)
        self.assertIn(started, db("audit"))

    def test_agent_previews_use_fixed_vault_ids_without_reading_items(self):
        file = self.root / "Synthetic library.kdbx"
        self.cli("db", "create", file, "--stdin-json", payload=dict(masterPassword=MASTER))
        db, = self.cli("vault", "list")
        windows = self.cli("windows", "create")["vault"]
        other = self.cli("windows", "create")["vault"]
        # Previewing needs the registration only. No file or login is available.
        file.rename(file.with_suffix(".offline"))
        item = str(uuid.uuid4())
        for backend, selector, vault in [("db", db["alias"], db["id"]), ("windows", windows, windows)]:
            scope = ("--" + backend, selector)
            for client, section in [("opencode", "mcp"), ("hermes", "mcp_servers"), ("claude", "mcpServers"),
                                    ("cursor", "mcpServers"), ("vscode", "servers")]:
                result = self.cli("agent", "config", "--client", client, *scope, "--agent", "fixture", "--no-prompt")
                key = f"chain-{backend}-{vault}-fixture"
                expected = ["mcp", scope[0], vault, "--agent", "fixture", "--no-prompt"]
                if client == "opencode":
                    server = result[section]["servers"][key]
                    self.assertEqual(server["type"], "local")
                    self.assertEqual(server["protocol"], "legacy")
                    path, *args = server["command"]
                else:
                    server = result[section][key]
                    path, args = server["command"], server["args"]
                self.assertTrue(Path(path).is_absolute() and Path(path).samefile(BIN))
                self.assertEqual(args, expected)
            ref = self.cli("agent", "reference", item, "--field", "username", *scope)
            uri = f"chain://{backend}/{vault}/{item}/username"
            self.assertEqual(ref, {"reference": uri, "tool": "chain_read",
                                   "arguments": {"id": item, "field": "username"}})
            self.assertEqual(self.cli("agent", "resolve", uri, *scope), ref)
            for invalid in [uri + "/extra", uri + "?x", uri.replace("username", ".."),
                            uri.replace("username", "%2f"), uri.replace(vault, other),
                            uri.replace(backend + "/", ("db" if backend == "windows" else "windows") + "/")]:
                self.cli("agent", "resolve", invalid, *scope, reject=True)
            self.cli("agent", "resolve", uri, "--windows", other, reject=True)
        self.cli("agent", "reference", item, "--field", "value", "--windows", windows, reject=True)
        self.cli("agent", "config", "--windows", windows, "--agent", "fixture", "--client", "unknown", reject=True)
        for bad in [[], ["--windows", windows, "--db", db["alias"]], ["--windows", windows, "--agent", "two"],
                    ["--db", str(uuid.uuid4())], ["--windows", str(uuid.uuid4())], ["--db", db["alias"], "--grant"]]:
            self.cli("agent", "config", "--agent", "fixture", "--client", "opencode", *bad, reject=True)
        self.cli("agent", "config", "--agent", "invalid name", "--client", "hermes", "--db", db["alias"], reject=True)
        self.cli("vault", "alias", "--db", db["alias"], "--name", "renamed")
        self.cli("agent", "config", "--db", db["alias"], "--agent", "fixture", "--client", "hermes", reject=True)
        server, = self.cli("agent", "config", "--db", "renamed", "--agent", "fixture", "--client", "hermes")["mcp_servers"].values()
        self.assertEqual(server["args"], ["mcp", "--db", db["id"], "--agent", "fixture"])

    def test_imported_key_signs(self):
        ring = self.root / "fixture"
        ring.mkdir()
        opts = ["--homedir", ring, "--no-options", "--batch", "--no-tty"]
        def gpg(*args, data=b""):
            p = subprocess.run([GPG / "gpg.exe", *opts, *args], input=data, capture_output=True, timeout=20)
            if p.returncode:
                self.fail("Disposable GnuPG operation failed")
            return p.stdout
        self.addCleanup(subprocess.run, [GPG / "gpgconf.exe", "--homedir", ring, "--kill", "all"],
                        capture_output=True, timeout=10, check=True)
        gpg("--pinentry-mode", "loopback", "--passphrase", "", "--quick-generate-key",
            "Chain fixture <fixture@example.invalid>", "ed25519", "sign", "1d")
        fpr = next(line.split(":")[9] for line in gpg("--with-colons", "--list-keys").decode().splitlines()
                   if line.startswith("fpr:"))
        key = self.root / "key backup é.asc"
        key.write_bytes(gpg("--armor", "--export-secret-keys", fpr))
        gpg("--yes", "--delete-secret-keys", fpr)
        self.assertNotIn(b"sec:", gpg("--with-colons", "--list-secret-keys"))
        db = self.root / "Sign ü.kdbx"
        fields = dict(masterPassword=MASTER)
        self.cli("db", "create", db, "--stdin-json", payload=fields)
        self.cli("key", "import", key, "--label", "Disposable", "--file", db, "--stdin-json", payload=fields)
        key.unlink()
        row, = self.cli("key", "list", "--file", db, "--stdin-json", payload=fields)
        message = self.root / "payload.txt"
        message.write_bytes(b"Chain synthetic detached signature\n")
        out = self.root / "signature.asc"
        isolated = self.root / "temporary homes"
        isolated.mkdir()
        self.env.update(TMP=str(isolated), TEMP=str(isolated))
        def sign(fingerprint=fpr, revision=row["revision"], reject=False):
            result = self.cli("key", "sign", row["id"], "--file", db, "--expected-revision", revision,
                              "--fingerprint", fingerprint, "--input", message, "--output", out,
                              "--stdin-json", payload=fields, reject=reject)
            self.assertEqual(list(isolated.glob("chain-gpg-*")), [])
            return result
        sign(revision=str(uuid.uuid4())+"@"+row["revision"].split("@")[1], reject=True)
        sign(fingerprint="A"*40, reject=True)
        self.assertFalse(out.exists())
        self.assertEqual(sign()["fingerprint"], fpr)
        status = gpg("--status-fd=1", "--verify", out, message)
        self.assertIn(b"VALIDSIG "+fpr.encode(), status)
        before = out.read_bytes()
        sign(reject=True)
        self.assertEqual(out.read_bytes(), before)

        # Git verifies the exact signed bytes in an unreferenced test object.
        # No branch, worktree, signing configuration or personal keyring is used.
        repo = self.root / "git-fixture"
        env = dict(self.env, GNUPGHOME=str(ring), GIT_CONFIG_NOSYSTEM="1",
                   GIT_CONFIG_GLOBAL=os.devnull, GIT_TERMINAL_PROMPT="0")
        def git(*args, data=b""):
            return subprocess.run(["git", "-c", f"gpg.openpgp.program={GPG / 'gpg.exe'}", *args],
                                  cwd=repo, env=env, input=data, capture_output=True, timeout=15, check=True)
        repo.mkdir()
        git("init", "--bare")
        tree = git("mktree").stdout.strip()
        identity = b"Chain fixture <fixture@example.invalid> 1700000000 +0000"
        headers = b"tree " + tree + b"\nauthor " + identity + b"\ncommitter " + identity + b"\n"
        body = b"\ntest(windows): verify disposable imported key\n"
        message.write_bytes(headers + body)
        out.unlink()
        sign()
        signature = b"gpgsig " + b"\n ".join(out.read_bytes().splitlines()) + b"\n"
        obj = git("hash-object", "-w", "-t", "commit", "--stdin", data=headers + signature + body).stdout.strip()
        verified = git("verify-commit", "--raw", obj.decode())
        self.assertIn(b"[GNUPG:] VALIDSIG " + fpr.encode() + b" ", verified.stderr)
        self.assertFalse(git("for-each-ref").stdout)


if __name__ == "__main__":
    unittest.main()
