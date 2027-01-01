import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


class WinGet(unittest.TestCase):
    def test_verified_package_handoff(self):
        workflow = Path('.github/workflows/publish.yml').read_text(encoding='utf-8')
        mac = workflow.split('bash scripts/verify-published-release.sh macos\n', 1)[1].split('      - name:', 1)[0]
        self.assertIn('version=$(node -p \'require("./package.json").version\')', mac.split('mv ')[0])
        win = workflow.split('bash scripts/verify-published-release.sh winget\n', 1)[1].split('      - uses:', 1)[0]
        self.assertIn('python3 scripts/winget.py "$RUNNER_TEMP/chain-release"', win)

    def test_submission_retry_uses_fresh_branch(self):
        workflow = Path(".github/workflows/publish.yml").read_text(encoding="utf-8")
        submit = workflow.split("\n  submit-winget:", 1)[1]
        branch = next(line.strip() for line in submit.splitlines() if line.strip().startswith("branch="))
        self.assertEqual(branch, 'branch="chain-$version-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT"')

    def test_chain_shorthand(self):
        version = json.loads(Path("package.json").read_text())["version"]
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            archive = root / f"chain-{version}-windows-x64.zip"
            archive.write_bytes(b"test archive")
            subprocess.run([sys.executable, "scripts/winget.py", str(root)], check=True)
            directory = root / "manifests/p/Polyphonic/Chain" / version
            self.assertEqual(len(list(directory.glob("*.yaml"))), 3)
            # Launch chain.exe beside opentui.dll, not via WinGet's separate Links directory.
            installer = (directory / "Polyphonic.Chain.installer.yaml").read_text()
            self.assertIn("ArchiveBinariesDependOnPath: true", installer.splitlines())
            text = "".join(p.read_text() for p in directory.glob("*.yaml"))
            for line in ["Moniker: chain", "  - chain", "    PortableCommandAlias: chain",
                         "  - RelativeFilePath: chain.exe", f"PackageVersion: {version}"]:
                self.assertIn(line, text.splitlines())
            self.assertIn(hashlib.sha256(archive.read_bytes()).hexdigest().upper(), text)
            self.assertIn(f"/releases/download/v{version}/{archive.name}", text)


if __name__ == "__main__":
    unittest.main()
