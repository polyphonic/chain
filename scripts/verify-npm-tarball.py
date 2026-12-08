"""Compare the npm payload to the checkout; materialize only its signed bundle for verification."""
import json
from pathlib import Path
import sys
import tarfile

root = Path(__file__).resolve().parents[1]
manifest = json.loads((root / 'package.json').read_text())
bundle = Path('dist/Chain.app')
expected = {'package.json', *manifest['files']} - {str(bundle)}
if (root / bundle).exists():
    raise SystemExit('Verify in a clean checkout without a pre-existing bundle.')
contents = {str(bundle / 'Contents' / name) for name in (
    'Info.plist', 'PkgInfo', 'MacOS/chain', 'MacOS/chain-terminal', 'Resources/Chain.icns',
    'embedded.provisionprofile', '_CodeSignature/CodeResources', 'CodeResources')}
seen = set()
total = 0
with tarfile.open(sys.argv[1], 'r|gz') as archive:
    for member in archive:
        path = member.name.removeprefix('package/')
        total += member.size
        if (member.name != 'package/' + path or path in seen or path not in expected | contents
                or not member.isfile() or member.size <= 0 or total > 256 * 1024 * 1024):
            raise SystemExit('Unexpected archive member or package size.')
        seen.add(path)
        data = archive.extractfile(member).read()
        target = root / path
        if path in contents:
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open('xb') as output:
                output.write(data)
            target.chmod(member.mode & 0o755)
        elif path == 'package.json':
            if json.loads(data) != manifest:
                raise SystemExit('Package manifest differs from the checkout.')
        elif data != target.read_bytes():
            raise SystemExit('Packaged file differs from the checkout: ' + path)
if not expected <= seen:
    raise SystemExit('Required package files are missing.')
