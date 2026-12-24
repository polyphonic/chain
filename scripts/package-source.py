#!/usr/bin/env python3
"""Assemble source for the CLI from a clean release commit and pinned inputs."""
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile
import tomllib


ROOT = Path(__file__).resolve().parents[1]
OPENTUI = 'cb9e089dc7df546336f04580886bb3277e4ac7bd'
DOWNLOADS = {
    'ffmpeg-9.0.2.tar.xz': '8c3850283eb25fa026482078a04051e0be17347b09ef81a0849bec15a96e002e',
    'zlib-1.4.tar.gz': '02dd159783677a749c04adbdd02b55b8a2bcc7e054f51b76b549199a916ad584',
}


def git(repo, *args):
    return subprocess.check_output(['git', '-C', repo, *args], text=True).strip()


def add_sources(repo, commit, target, paths=()):
    if git(repo, 'rev-parse', 'HEAD') != commit:
        raise SystemExit(f'Unexpected source commit for {repo.name}')
    # Read only committed objects. Never copy local configuration or build products.
    with tempfile.TemporaryFile() as stream:
        subprocess.run(['git', '-C', repo, 'archive', commit, '--', *paths], stdout=stream, check=True)
        stream.seek(0)
        with tarfile.open(fileobj=stream) as archive:
            if any(not (m.isfile() or m.isdir()) for m in archive):
                raise SystemExit(f'Unexpected link or special file in {repo.name}')
            archive.extractall(target, filter='data')


def verified_copy(source, target, digest):
    shutil.copyfile(source, target)
    with target.open('rb') as stream:
        if hashlib.file_digest(stream, 'sha256').hexdigest() != digest:
            raise SystemExit('Source checksum mismatch: ' + target.name)


def write_archive(root, output):
    """Keep builder names, ownership and local timestamps out of the download."""
    def metadata(member):
        if not (member.isdir() or member.isfile()):
            raise ValueError('Expected only source files and directories')
        member.uid = member.gid = member.mtime = 0
        member.uname = member.gname = ''
        member.mode = 0o755 if member.isdir() or member.mode & 0o111 else 0o644
        return member

    with output.open('xb') as target, gzip.GzipFile(filename='', mode='wb', fileobj=target, mtime=0) as stream:
        with tarfile.open(fileobj=stream, mode='w') as archive:
            archive.add(root, arcname=root.name, filter=metadata)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--opentui', type=Path, required=True, help='OpenTUI v0.9.17 Git checkout')
    parser.add_argument('--downloads', type=Path, required=True, help='FFmpeg and zlib archives')
    parser.add_argument('--output', type=Path, required=True, help='Directory for the source tarball')
    args = parser.parse_args()
    if git(ROOT, 'status', '--porcelain', '--untracked-files=no'):
        raise SystemExit('Commit and review the release sources first.')
    commit = git(ROOT, 'rev-parse', 'HEAD')
    version = json.loads(git(ROOT, 'show', commit + ':package.json'))['version']
    if not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+(?:-beta\.[1-9][0-9]*)?', version):
        raise SystemExit('Unexpected release version')
    name = f'chain-{version}-source'
    args.output.mkdir(exist_ok=True, parents=True)
    output = args.output / (name + '.tar.gz')
    cache = Path(os.environ.get('CARGO_HOME', Path.home() / '.cargo')) / 'registry/cache'
    with tempfile.TemporaryDirectory(dir=args.output) as work:
        root = Path(work) / name
        add_sources(ROOT, commit, root, (
            'LICENSE', 'NOTICE', 'THIRD_PARTY_NOTICES.txt', 'README.md', 'Makefile',
            'Package.swift', 'Package.resolved', 'package.json', 'package-lock.json',
            'rust-toolchain.toml', 'rust', 'Sources', 'Tests', 'scripts', 'bin', 'docs', 'Formula',
            'brand/AppIcon.icon', 'brand/assets/chain-mark-flat-gold.svg', 'brand/README.md',
            'skills/chain', '.claude-plugin', '.cursor-plugin',
            'signing/chain-release.asc', 'signing/chain-ml-dsa-87.pub',
        ))
        vendor = root / 'dependencies'
        crates = vendor / 'crates'
        crates.mkdir(parents=True)
        (root / 'SOURCE_COMMIT').write_text(commit + '\n')
        for pkg in tomllib.loads((root / 'rust/Cargo.lock').read_text())['package']:
            if 'source' not in pkg:
                continue
            if pkg['source'] != 'registry+https://github.com/rust-lang/crates.io-index':
                raise SystemExit('Unrecognized dependency source')
            filename = f"{pkg['name']}-{pkg['version']}.crate"
            source = next(cache.glob('index.crates.io-*/' + filename), None)
            if not source:
                raise SystemExit('Missing locked crate: ' + filename)
            verified_copy(source, crates / filename, pkg['checksum'])
        if not (crates / 'libusb1-sys-0.7.0.crate').is_file():
            raise SystemExit('Review the libusb relinking instructions for this release.')
        for pin in json.loads((root / 'Package.resolved').read_text())['pins']:
            dep = pin['identity']
            add_sources(ROOT / '.build/arm64/checkouts' / dep, pin['state']['revision'], vendor / dep)
        add_sources(args.opentui, OPENTUI, vendor / 'opentui', ('LICENSE', 'packages/native'))
        for filename, digest in DOWNLOADS.items():
            verified_copy(args.downloads / filename, vendor / filename, digest)
        write_archive(root, Path(work) / output.name)
        os.link(Path(work) / output.name, output)
    with output.open('rb') as stream:
        print(hashlib.file_digest(stream, 'sha256').hexdigest(), output.name, sep='  ')


if __name__ == '__main__':
    main()
