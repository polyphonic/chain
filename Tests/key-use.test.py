"""Exercise the two owner commands with an isolated agent and disposable KeePass file."""
import errno
import fcntl
import json
import os
from pathlib import Path
import pty
import re
import select
import shutil
import subprocess
import tempfile
import termios
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
MASTER = "synthetic-developer-key-test"


class KeyUse(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.file = self.root / "Synthetic vault.kdbx"
        self.cli = self.root / "chain"
        self.tui = self.root / "chain-tui"
        shutil.copy2(ROOT / ".build/debug/chain", self.cli)
        shutil.copy2(ROOT / "rust/target/debug/chain-tui", self.tui)
        self.env = {"HOME": str(self.root), "CHAIN_HOME": str(self.root / "device"),
                    "PATH": "/usr/bin:/bin", "LANG": "en_US.UTF-8"}
        self.db("create")

    def db(self, verb, *args):
        result = subprocess.run([self.tui, "kdbx", verb, self.file, *args, "--stdin-json"],
                                input=json.dumps({"masterPassword": MASTER}), text=True,
                                env=self.env, capture_output=True, timeout=40, check=True)
        return json.loads(result.stdout)

    def consume(self, *args, password=MASTER, success=True, client=None):
        # readpassphrase uses the controlling terminal. The consumer sees a
        # separate pipe, just as it would when launched by an AWS client.
        terminal, slave = pty.openpty()
        try:
            command = subprocess.Popen(
                client or [self.cli, "key", *args, "--file", self.file], env=self.env,
                stdin=slave, stderr=slave, stdout=subprocess.PIPE, start_new_session=True,
                preexec_fn=lambda: fcntl.ioctl(0, termios.TIOCSCTTY, 0))
        finally:
            os.close(slave)
        transcript = b""
        deadline = time.monotonic() + 40
        try:
            prompts = [(b"master password:", password), (b"Return for none):", "")]
            # Drain the terminal before reaping its session leader. Darwin can
            # block process exit while the terminal has outstanding output.
            while True:
                self.assertTrue(select.select([terminal], [], [], max(0, deadline - time.monotonic()))[0])
                try:
                    chunk = os.read(terminal, 4096)
                except OSError as error:
                    if error.errno == errno.EIO:
                        break
                    raise
                if not chunk:
                    break
                transcript += chunk
                if prompts and prompts[0][0] in transcript:
                    _, response = prompts.pop(0)
                    os.write(terminal, response.encode() + b"\n")
            result, _ = command.communicate(timeout=5)
            self.assertFalse(prompts, "owner command ended before its factor prompt")
            self.assertEqual(command.returncode == 0, success)
            self.assertNotIn(password.encode(), transcript)
            self.assertNotIn(b"aws_secret_access_key", transcript)
            return result
        finally:
            os.close(terminal)
            if command.poll() is None:
                command.kill()
                command.wait(timeout=5)

    def test_aws_one_profile_only(self):
        source = self.root / "credentials"
        source.write_text("# synthetic comment\n" * 2000 +
                          "[default]\naws_access_key_id=other\naws_secret_access_key=other\n"
                          "[work]\naws_access_key_id=fixture\naws_secret_access_key=synthetic\n")
        source.chmod(0o600)
        item = self.db("import-file", source, "--label", "Fixture")["id"]
        args = ["aws-process", item, "--profile", "work"]
        with (self.root / "output").open("wb") as output:
            denied = subprocess.run([self.cli, "key", *args, "--file", self.file], env=self.env,
                                    stdout=output, stderr=subprocess.PIPE, timeout=10)
            self.assertNotEqual(denied.returncode, 0)
            self.assertEqual(output.tell(), 0)
        self.assertEqual(json.loads(self.consume(*args)),
                         {"Version": 1, "AccessKeyId": "fixture", "SecretAccessKey": "synthetic"})
        self.assertEqual(self.consume(*args, password="incorrect-test-password", success=False), b"")
        self.assertEqual(self.consume("aws-process", item, "--profile", "missing", success=False), b"")
        # Optional offline proof with the actual AWS CLI. Use a separate home,
        # no inherited credentials and no instance metadata lookups.
        if aws := os.environ.get("CHAIN_TEST_AWS_CLI"):
            config = self.root / "config"
            config.write_text(f'[profile fixture]\ncredential_process = "{self.cli}" key aws-process '
                              f'{item} --profile work --file "{self.file}"\n')
            self.env.update(AWS_CONFIG_FILE=str(config), AWS_SHARED_CREDENTIALS_FILE=str(self.root / "empty"),
                            AWS_EC2_METADATA_DISABLED="true", AWS_CLI_AUTO_PROMPT="off", AWS_PAGER="")
            client = [aws, "configure", "export-credentials", "--profile", "fixture", "--format", "process"]
            result = json.loads(self.consume(client=client))
            self.assertEqual((result["AccessKeyId"], result["SecretAccessKey"]), ("fixture", "synthetic"))

    def test_ssh_add_to_disposable_agent(self):
        key = self.root / "id_ed25519"
        subprocess.run(["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "fixture", "-f", key],
                       env=self.env, check=True, capture_output=True)
        item = self.db("import-file", key, "--label", "Fixture")["id"]
        agent = subprocess.check_output(["/usr/bin/ssh-agent", "-a", self.root / "agent.sock", "-s"],
                                        env=self.env, text=True)
        for name in ["SSH_AUTH_SOCK", "SSH_AGENT_PID"]:
            self.env[name] = re.search(rf"^{name}=([^;]+);", agent, re.M)[1]
        try:
            self.assertEqual(self.consume("ssh-add", item), b"")
            loaded = subprocess.check_output(["/usr/bin/ssh-add", "-L"], env=self.env)
            self.assertEqual(loaded.split()[:2], key.with_suffix(".pub").read_bytes().split()[:2])
        finally:
            subprocess.run(["/usr/bin/ssh-agent", "-k"], env=self.env, capture_output=True, check=True)


if __name__ == "__main__":
    unittest.main()
