"""Generate WinGet manifests for the reviewed Windows x64 release."""
import hashlib
import json
import re
import sys
from pathlib import Path

root = Path(sys.argv[1])
version = json.loads(Path("package.json").read_text())["version"]
if not re.fullmatch(r"0\.5\.0-beta\.[1-9][0-9]*|1\.0\.1", version):
    raise SystemExit("Unexpected Chain release version")
repo = "https://github.com/polyphonic/chain"
archive = root / f"chain-{version}-windows-x64.zip"
digest = hashlib.sha256(archive.read_bytes()).hexdigest().upper()
directory = root / "manifests/p/Polyphonic/Chain" / version
directory.mkdir(parents=True, exist_ok=True)


def emit(suffix, kind, body):
    schema = kind
    text = f"""# yaml-language-server: $schema=https://aka.ms/winget-manifest.{schema}.1.28.0.schema.json

PackageIdentifier: Polyphonic.Chain
PackageVersion: {version}
{body}
ManifestType: {kind}
ManifestVersion: 1.28.0
"""
    (directory / f"Polyphonic.Chain{suffix}.yaml").write_text(text, encoding="utf-8", newline="\n")


emit("", "version", "DefaultLocale: en-US")
emit(".locale.en-US", "defaultLocale", f"""PackageLocale: en-US
Publisher: Polyphonic
PublisherUrl: https://github.com/polyphonic
PackageName: Chain
PackageUrl: {repo}
PublisherSupportUrl: {repo}/issues
License: GPL-3.0-only
LicenseUrl: {repo}/blob/v{version}/LICENSE
ShortDescription: Manage KeePass databases from the command line, a terminal interface or a scoped MCP server.
Moniker: chain
Tags:
  - cli
  - keepass
  - mcp
  - password-manager
  - tui""")
emit(".installer", "installer", f"""InstallerType: zip
NestedInstallerType: portable
ArchiveBinariesDependOnPath: true
NestedInstallerFiles:
  - RelativeFilePath: chain.exe
    PortableCommandAlias: chain
Commands:
  - chain
Installers:
  - Architecture: x64
    InstallerUrl: {repo}/releases/download/v{version}/{archive.name}
    InstallerSha256: {digest}""")
