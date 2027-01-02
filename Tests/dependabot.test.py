"""Test the merge policy offline. No token, checkout of PR code or network calls."""
import json
import os
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch


policy = runpy.run_path(str(Path(__file__).resolve().parents[1] / "scripts/merge-dependabot.py"))
main = policy["main"]
routine = policy["routine"]
EMPTY = {"packages": {}}


class DependabotTests(unittest.TestCase):
    def test_exact_pins(self):
        before = {"dependencies": {"one": "1.2.3", "two": "2.0.1"}}
        after = {"dependencies": {"one": "1.2.4", "two": "2.1.0"}}
        for scope in ("site/", "Tests/host/"):
            self.assertTrue(routine(scope, before, after, EMPTY, EMPTY))
        self.assertFalse(routine("", before, after, EMPTY, EMPTY))
        for other in (before, {**after, "scripts": {"postinstall": "unexpected"}},
                      {"dependencies": {"one": "1.2.4"}}, {"dependencies": {"one": "1.2.4", "two": "3.0.0"}}):
            self.assertFalse(routine("site/", before, other, EMPTY, EMPTY))
        for value in ("^1.3.0", "1.3.0-beta.1", "1.1.0", "2.0.0"):
            self.assertFalse(policy["compatible"]("1.2.3", value))
        self.assertFalse(policy["compatible"]("0.2.1", "0.3.0"))

    def test_transitive_major_or_unknown_source(self):
        def lock(version, origin="https://registry.npmjs.org/"):
            return {"packages": {"node_modules/lib": {"version": version, "resolved": origin + "lib.tgz"}}}
        args = ("", {"devDependencies": {"cli": "1.0.0"}}, {"devDependencies": {"cli": "1.0.1"}}, lock("3.2.0"))
        self.assertTrue(routine(*args, lock("3.2.1")))
        self.assertFalse(routine(*args, lock("4.0.0")))
        self.assertFalse(routine(*args, lock("3.2.1", "https://example.test/")))

    def setUp(self):
        bot = {"login": "dependabot[bot]"}
        self.pr = dict(number=12, user=bot, state="open", draft=False, changed_files=2, commits=1,
                       mergeable_state="clean", base=dict(ref="production", sha="base"),
                       head=dict(ref="dependabot/npm_and_yarn/tools", sha="head",
                                 repo=dict(full_name="polyphonic/chain")))
        self.commit = dict(sha="head", author=bot, committer=dict(login="web-flow"),
                           commit=dict(verification=dict(verified=True)), parents=[dict(sha="base")],
                           files=[dict(filename=f, status="modified") for f in ("package.json", "package-lock.json")])
        self.checks = [dict(name=n, state="SUCCESS") for n in ("Chain preflight", "Analyze Swift", "advise")]

    def exercise(self, *, merged=True, merge_sha="a" * 40, **latest):
        requests = []
        def api(path, *args):
            if args:
                requests.append((path, *args))
                return dict(merged=merged, sha=merge_sha)
            if path == "pulls/12":
                return next(revisions)
            return {"commits/head/pulls": [self.pr], "commits/head": self.commit}[path]
        revisions = iter([self.pr, {**self.pr, **latest}])
        data = [{"devDependencies": {"tool": v}} for v in ("1.0.0", "1.1.0")] + [EMPTY, EMPTY]
        with (tempfile.TemporaryDirectory() as folder,
              patch.dict(os.environ, TESTED_SHA="head", GITHUB_SHA="base", GITHUB_OUTPUT=str(Path(folder, "out"))),
              patch.dict(main.__globals__, api=api), patch("subprocess.run"), patch("builtins.print"),
              patch("subprocess.check_output", return_value=json.dumps(self.checks)),
              patch.dict(main.__globals__, read_json=lambda *_: data.pop(0))):
            output = Path(folder, "out")
            try:
                main()
            except SystemExit:
                self.assertFalse(output.exists())
                raise
            if requests:
                self.assertEqual(output.read_text(), "merged_sha=" + "a" * 40 + "\n")
            else:
                self.assertFalse(output.exists())
        return requests

    def test_no_scan_output_for_failed_or_invalid_merge(self):
        with self.assertRaisesRegex(SystemExit, "declined"):
            self.exercise(merged=False)
        with self.assertRaisesRegex(SystemExit, "Missing merge SHA"):
            self.exercise(merge_sha="a" * 40 + "\nother=value")

    def test_only_merges_tested_head(self):
        self.assertEqual(self.exercise(), [("pulls/12/merge", "--method", "PUT", "-f", "sha=head",
                                            "-f", "merge_method=merge")])
        self.assertFalse(self.exercise(head={"sha": "replacement"}))
        self.assertFalse(self.exercise(base={"ref": "other", "sha": "base"}))
        self.assertFalse(self.exercise(mergeable_state="behind"))
        self.checks.append(dict(name="extra", state="FAILURE"))
        self.assertFalse(self.exercise())
        self.checks = self.checks[:1]
        self.assertFalse(self.exercise())

    def test_native_checks_follow_the_verified_files(self):
        self.checks = [dict(name=n, state="SUCCESS") for n in ("Chain preflight", "advise")]
        for prefix in ("", "site/", "Tests/host/"):
            with self.subTest(prefix=prefix):
                self.commit["files"] = [dict(filename=prefix+f, status="modified")
                                        for f in ("package.json", "package-lock.json")]
                self.assertEqual(bool(self.exercise()), prefix != "Tests/host/")
                with patch.object(self, "checks", self.checks + [dict(name="Analyze Swift", state="SKIPPED")]):
                    self.assertEqual(bool(self.exercise()), prefix != "Tests/host/")
                with patch.object(self, "checks", self.checks + [dict(name="Analyze Swift", state="SUCCESS")]):
                    self.assertTrue(self.exercise())
                with patch.object(self, "checks", self.checks + [dict(name="Analyze Swift", state="FAILURE")]):
                    self.assertFalse(self.exercise())

    def test_rejects_untrusted_heads_and_paths(self):
        for changes in (dict(commits=2), dict(user=dict(login="someone")), dict(draft=True),
                        dict(head={**self.pr["head"], "repo": dict(full_name="fork/chain")})):
            with patch.dict(self.pr, changes):
                self.assertFalse(self.exercise())
        with patch.dict(self.commit["commit"]["verification"], verified=False):
            self.assertFalse(self.exercise())
        self.commit["files"][0]["filename"] = "Cargo.toml"
        self.assertFalse(self.exercise())


if __name__ == "__main__":
    unittest.main()
