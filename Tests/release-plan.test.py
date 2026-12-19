"""Exercise the pinned git-cliff against private refs in a disposable clone."""
from pathlib import Path
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]


def check(binary, directory):
    # Reuse signed history without inheriting the checkout's release tags.
    subprocess.run(["git", "clone", "--quiet", "--shared", "--no-checkout",
                    "--no-tags", ROOT, directory], check=True)

    def cliff(*messages, bump=False):
        args = [binary, "--config", ROOT / "cliff.toml", "--no-exec", "--unreleased"]
        for message in messages:
            args.extend(["--with-commit", message])
        if bump:
            args.append("--bumped-version")
        return subprocess.check_output(args, cwd=directory, text=True).strip()

    def tag(name):
        subprocess.run(["git", "update-ref", f"refs/tags/{name}", "HEAD"],
                       cwd=directory, check=True)

    tag("bar-v5.0.0")
    tag("v0.5.0-beta.1")
    assert cliff(bump=True) == "v1.0.1"
    tag("v1.0.1")
    for message, expected in [
        ("docs(cli): correct an example", "v1.0.1"),
        ("fix(cli): accept a valid option", "v1.0.2"),
        ("feat(cli): add an option", "v1.1.0"),
        ("feat(cli)!: remove an option", "v2.0.0"),
    ]:
        actual = cliff(message, bump=True)
        assert actual == expected, (message, actual, expected)

    fix = "fix(cli): repair the parser"
    notes = cliff(fix, fix, "feat(cli): repair the parser",
                  "feat(cli)!: change format\n\nBREAKING CHANGE: keep a backup",
                  "feat(cli)!: change format\n\nBREAKING CHANGE: check the revision")
    assert notes.count("- repair the parser") == 2, notes
    assert "- change format. keep a backup" in notes, notes
    assert "- change format. check the revision" in notes, notes


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as work:
        check(Path(sys.argv[1]).resolve(strict=True), work)
