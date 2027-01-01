import hashlib
import json
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path


class WinGet(unittest.TestCase):
    def setUp(self):
        self.workflow = Path(".github/workflows/publish.yml").read_text(encoding="utf-8")

    def test_combined_release_requires_both_platforms(self):
        inputs, jobs = self.workflow.split("\njobs:\n")
        self.assertIn("options: [all, macos, winget]", inputs)
        self.assertIn("default: all", inputs)
        self.assertIn("default: false", inputs.split("submit_winget:", 1)[1].split("sha256:", 1)[0])
        self.assertIn("inputs.channel == 'winget' && inputs.sha256 || inputs.windows_sha256", jobs)
        for job in ("stage", "submit-winget"):
            guard = jobs.split(f"\n  {job}:\n", 1)[1].split("    environment:", 1)[0]
            for check in ("!cancelled()", "needs.verify.result == 'success'",
                          "needs.validate-winget.result == 'success'", "inputs.channel == 'all'",
                          "github.actor == vars.RELEASE_OPERATOR", "github.triggering_actor == vars.RELEASE_OPERATOR"):
                self.assertIn(check, guard, job)
            if job == "submit-winget":
                self.assertIn("inputs.submit_winget", guard)

    def test_single_channel_runs_only_its_publishers(self):
        mac, windows = self.workflow.split("\n  winget:\n")
        self.assertIn("(inputs.channel == 'all' || inputs.channel == 'macos')", mac)
        self.assertIn("(inputs.channel == 'all' || inputs.channel == 'winget')", windows)
        for route in (mac, windows):
            self.assertIn("github.ref == 'refs/heads/production' && github.ref_protected", route)
        self.assertIn("inputs.channel == 'macos' || (inputs.channel == 'all' && needs.validate-winget.result == 'success')", mac)
        self.assertIn("inputs.channel == 'winget' || (inputs.channel == 'all' && needs.verify.result == 'success')", windows)
        self.assertIn("needs.stage.result == 'success'", mac.split("\n  homebrew:\n")[1])

    def test_windows_install_and_submission_use_same_artifact(self):
        generate, jobs = self.workflow.split("\n  validate-winget:\n")
        self.assertIn("artifact: ${{ steps.manifests.outputs.artifact-id }}", generate)
        validate, submit = jobs.split("\n  submit-winget:\n")
        for job in (validate, submit):
            self.assertIn("artifact-ids: ${{ needs.winget.outputs.artifact }}", job)
        self.assertIn("needs: [verify, winget, validate-winget]", submit)
        self.assertIn("./scripts/test-winget.ps1 -Manifests manifests", validate)
        smoke = Path(".github/workflows/ci.yml").read_text(encoding="utf-8")
        self.assertIn("./scripts/test-winget.ps1 -Manifests", smoke)
        self.assertNotIn("secrets.", smoke.split("\n  winget:\n")[1].split("\n  linux:\n")[0])

    def test_verified_package_handoff(self):
        workflow = self.workflow
        mac = workflow.split('bash scripts/verify-published-release.sh macos\n', 1)[1].split('      - name:', 1)[0]
        self.assertIn('version=$(node -p \'require("./package.json").version\')', mac.split('mv ')[0])
        win = workflow.split('bash scripts/verify-published-release.sh winget\n', 1)[1].split('      - uses:', 1)[0]
        self.assertIn('python3 scripts/winget.py "$RUNNER_TEMP/chain-release"', win)

    def test_submission_retry_uses_fresh_branch(self):
        submit = self.workflow.split("\n  submit-winget:", 1)[1]
        script = textwrap.dedent(submit.split("        run: |\n", 1)[1])
        subprocess.run(["bash", "-n"], input=script, text=True, check=True)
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
            # The Windows loader needs chain.exe and opentui.dll in the same directory.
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
