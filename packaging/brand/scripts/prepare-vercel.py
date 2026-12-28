#!/usr/bin/env python3
"""Prepare only the curated public guide for a manual CLI upload."""
from pathlib import Path
import hashlib
import json
import shutil

ROOT = Path(__file__).resolve().parents[3]
SOURCE = ROOT / '.build/chain-design-site'
TARGET = ROOT / '.build/chain-design-vercel'
assert (SOURCE / 'index.html').is_file(), 'Run make brand-build first.'
TARGET.mkdir(parents=True, exist_ok=True)
if (TARGET / 'public').exists():
    shutil.rmtree(TARGET / 'public')
shutil.copytree(SOURCE, TARGET / 'public')
shutil.copy2(ROOT / 'packaging/brand/vercel.json', TARGET / 'vercel.json')
files = sorted(p for p in TARGET.rglob('*') if p.is_file() and '.vercel' not in p.parts)
manifest = []
for path in files:
    relative = path.relative_to(TARGET).as_posix()
    assert not any(part in {'.git', 'node_modules', 'previews', 'reversible', 'history'} for part in path.parts)
    assert not path.name.startswith('.env')
    manifest.append({'file': relative, 'bytes': path.stat().st_size,
                     'sha256': hashlib.sha256(path.read_bytes()).hexdigest()})
(ROOT / '.build/chain-design-deploy-manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
print(f'Ready: {len(files)} public files, {sum(p.stat().st_size for p in files):,} bytes in {TARGET}')
print('No upload performed. Run packaging/brand/scripts/deploy-vercel.sh --project NAME --scope TEAM after signing in.')
