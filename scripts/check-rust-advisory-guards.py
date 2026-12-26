#!/usr/bin/env python3
"""Check the owner protocol's RFC 3339-only date policy."""

import pathlib
import re
import subprocess
import tempfile
import tomllib


ROOT = pathlib.Path(__file__).resolve().parents[1]
BUILD = ROOT / "rust" / ".build"


def forbidden_sources(paths):
    # Rust 1.81 Clippy misses the unit-struct constructor in a fully qualified
    # expression. Conservatively reject this format's name in source, including
    # comments, imports/aliases and serde adapters; no source allowlist is used.
    return [path for path in paths if re.search(r"rfc_?2822", path.read_text(), re.I)]


def main():
    workspace = tomllib.loads((ROOT / "rust" / "Cargo.toml").read_text())
    engine = tomllib.loads((ROOT / "rust" / "chain-engine" / "Cargo.toml").read_text())
    time_version = engine["dependencies"]["time"]["version"]
    sources = [path for member in workspace["workspace"]["members"]
               for directory in (ROOT / "rust").glob(member)
               for path in directory.rglob("*.rs")]
    rejected = forbidden_sources(sources)
    if not sources or rejected:
        raise RuntimeError(f"RFC 3339-only source guard failed: {rejected}")
    print(f"PASS: {len(sources)} workspace Rust sources exclude RFC 2822", flush=True)
    BUILD.mkdir(exist_ok=True)
    # Put the isolated crate under rust/ so Clippy discovers the real parent
    # configuration. No production source or workspace lockfile is modified.
    with tempfile.TemporaryDirectory(prefix="advisory-guard-", dir=BUILD) as directory:
        root = pathlib.Path(directory)
        (root / "src").mkdir()
        (root / "Cargo.toml").write_text(f'''[package]
name = "chain-advisory-guard-probe"
version = "0.0.0"
edition = "2021"
publish = false

[workspace]

[dependencies]
time = {{ version = "{time_version}", features = ["parsing"] }}
''')
        source = root / "src" / "lib.rs"
        source.write_text("")
        subprocess.run(["cargo", "generate-lockfile", "--offline"], cwd=root,
                       check=True, capture_output=True, timeout=60)
        probes = [
            ("RFC 3339 remains available", True, '''
pub fn parse(input: &str) -> Result<time::OffsetDateTime, time::error::Parse> {
    time::OffsetDateTime::parse(input, &time::format_description::well_known::Rfc3339)
}
'''),
            ("RFC 2822 import is rejected", False, '''
use time::format_description::well_known::Rfc2822;
pub fn parse(input: &str) -> Result<time::OffsetDateTime, time::error::Parse> {
    time::OffsetDateTime::parse(input, &Rfc2822)
}
'''),
            ("qualified RFC 2822 use is rejected", False, '''
pub fn parse(input: &str) -> Result<time::OffsetDateTime, time::error::Parse> {
    time::OffsetDateTime::parse(input, &time::format_description::well_known::Rfc2822)
}
'''),
        ]
        for name, succeeds, code in probes:
            source.write_text(code)
            if bool(forbidden_sources([source])) == succeeds:
                raise RuntimeError(f"{name}: source guard returned an unexpected result")
            # The source guard covers qualified constructor expressions that
            # Clippy 1.81 does not report; the import probe exercises the lint.
            if name == "qualified RFC 2822 use is rejected":
                print(f"PASS: {name} by source guard", flush=True)
                continue
            result = subprocess.run(
                ["cargo", "clippy", "--offline", "--locked", "--", "-D", "warnings"],
                cwd=root, capture_output=True, text=True, timeout=120,
            )
            if succeeds:
                valid = result.returncode == 0
            else:
                valid = result.returncode != 0 and "disallowed_types" in result.stderr
            if not valid:
                raise RuntimeError(f"{name}: unexpected result\n{result.stderr}")
            print(f"PASS: {name}", flush=True)


if __name__ == "__main__":
    main()
