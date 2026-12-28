#!/usr/bin/env python3
"""Local, redacted publication inventory. Never builds, publishes or changes Git."""
import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import stat
import subprocess
import tarfile
import tempfile
import zipfile
import zlib

SCANNER_VERSION = '8.30.1'
# Verified against the upstream v8.30.1 darwin_arm64 release archive.
SCANNER_SHA256 = 'ba52fb1bfabbcde42f032afad3d6e0b19dff8ed105229a16e7caa338bbc0e84f'
MAX_FILE = 64 * 1024 * 1024
# Only the outer, compressed source tarball gets a separate allowance. Git
# objects, individual members and binary projections keep the smaller limit.
MAX_SOURCE = 128 * 1024 * 1024
# One explicit source distribution includes the full locked dependency trees.
# Count its compressed bytes, all nested archives and printable projections.
SOURCE_TOTAL = 1024 * 1024 * 1024
SOURCE_ENTRIES = 32000
MAX_TOTAL = 512 * 1024 * 1024
MAX_ENTRIES = 10000
MAX_DEPTH = 3


def digest(data):
    return hashlib.sha256(data).hexdigest()


def command(args, *, cwd=None, data=None, timeout=180):
    result = subprocess.run(args, cwd=cwd, input=data, capture_output=True, timeout=timeout)
    if result.returncode:
        # Dependency diagnostics can contain payloads. Keep them out of reports.
        raise ValueError('Inventory command failed')
    return result.stdout


def read_regular(path, *, source=False):
    limit = MAX_SOURCE if source else MAX_FILE
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), 'rb') as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_size > limit:
            raise ValueError('Unsupported or oversized input')
        data = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
        if len(data) > limit or (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            raise ValueError('Input changed or exceeded its limit')
        return data


def safe_member(name):
    path = PurePosixPath(name)
    if not name or path.is_absolute() or '..' in path.parts or '\\' in name or '\0' in name:
        raise ValueError('Unsafe archive member')


class Snapshot:
    def __init__(self, directory):
        self.directory = directory
        self.entries = []
        self.total = 0
        self.members = 0
        self.source_used = False
        self.max_total = MAX_TOTAL
        self.max_entries = MAX_ENTRIES
        self.max_members = MAX_ENTRIES

    def member(self):
        self.members += 1
        if self.members > self.max_members:
            raise ValueError('Archive member count exceeds review budget')

    def add(self, label, data, depth=0, project_strings=True, *, source=False):
        if source and (depth or not data.startswith(b'\x1f\x8b')):
            raise ValueError('Expected a top-level gzip source archive')
        limit = MAX_SOURCE if source else MAX_FILE
        if len(data) > limit or self.total + len(data) > self.max_total or len(self.entries) >= self.max_entries:
            raise ValueError('Snapshot exceeds its size or entry budget')
        self.total += len(data)
        number = len(self.entries)
        text_input = b'\0' not in data and is_utf8(data)
        path = self.directory / (f'{number:06d}.txt' if text_input else f'{number:06d}.bin')
        path.write_bytes(data)
        self.entries.append({'input': label, 'snapshot': path.name, 'bytes': len(data), 'sha256': digest(data)})
        if not source and zipfile.is_zipfile(io.BytesIO(data)):
            if depth >= MAX_DEPTH:
                raise ValueError('Archive nesting exceeds review limit')
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                for member in archive.infolist():
                    self.member()
                    safe_member(member.filename)
                    mode = member.external_attr >> 16
                    if member.flag_bits & 1 or stat.S_ISLNK(mode):
                        raise ValueError('Encrypted archive or symbolic link refused')
                    if member.is_dir():
                        continue
                    if member.file_size > MAX_FILE:
                        raise ValueError('Oversized archive member')
                    with archive.open(member) as stream:
                        payload = stream.read(MAX_FILE + 1)
                    self.add(label + '!/' + member.filename, payload, depth + 1)
        else:
            try:
                archive = tarfile.open(fileobj=io.BytesIO(data), mode='r:gz' if source else 'r:*')
            except tarfile.ReadError:
                if source:
                    raise
                archive = None
            if archive is not None:
                with archive:
                    if depth >= MAX_DEPTH:
                        raise ValueError('Archive nesting exceeds review limit')
                    for member in archive:
                        self.member()
                        safe_member(member.name)
                        if member.isdir():
                            continue
                        if not member.isfile() or member.size > MAX_FILE:
                            raise ValueError('Unsupported archive member')
                        with archive.extractfile(member) as stream:
                            payload = stream.read(MAX_FILE + 1)
                        self.add(label + '!/' + member.name, payload, depth + 1)
            elif data.startswith(b'\x1f\x8b'):
                # Some vendored gzip examples are compressed streams, not tar.
                if depth >= MAX_DEPTH:
                    raise ValueError('Archive nesting exceeds review limit')
                self.member()
                with gzip.GzipFile(fileobj=io.BytesIO(data)) as stream:
                    payload = stream.read(MAX_FILE + 1)
                self.add(label + '!/gzip-payload', payload, depth + 1)
            elif data.startswith((b'PK\x03\x04', b'PK\x05\x06', b'BZh', b'\xfd7zXZ', b'7z\xbc\xaf\x27\x1c', b'Rar!')):
                raise ValueError('Unparsed or unsupported archive')
        # Some scanners skip binary formats. Scan their printable strings too;
        # this is a projection, not a guarantee about all encoded binary data.
        if project_strings and not text_input:
            text = command(['/usr/bin/strings', '-a', str(path)])
            self.add(label + '#printable-strings', text, depth, project_strings=False)


def is_utf8(data):
    try:
        data.decode('utf-8')
        return True
    except UnicodeDecodeError:
        return False


def git(root, *args, data=None):
    return command(['git', *args], cwd=root, data=data)


def is_source(name):
    filename = Path(name).name
    return filename.startswith('chain-') and filename.endswith('-source.tar.gz')


def add_artifact(snapshot, path, name):
    source = is_source(name)
    data = read_regular(path, source=source)
    if source:
        if snapshot.source_used:
            raise ValueError('Only one source distribution per scan')
        snapshot.source_used = True
        snapshot.max_total = snapshot.total + SOURCE_TOTAL
        snapshot.max_entries = len(snapshot.entries) + SOURCE_ENTRIES
        snapshot.max_members = snapshot.members + SOURCE_ENTRIES
    snapshot.add('artifact:' + name, data, source=source)
    return {'path': name, 'bytes': len(data), 'sha256': digest(data)}


def collect(root, snapshot, artifacts):
    untracked = git(root, 'ls-files', '--others', '--exclude-standard', '-z').split(b'\0')
    if any(untracked):
        raise ValueError('Untracked files require review and staging before inventory')
    refs = git(root, 'for-each-ref', '--format=%(refname) %(objectname)').decode().splitlines()
    head = git(root, 'rev-parse', 'HEAD').decode().strip()
    objects = git(root, 'rev-list', '--objects', '--all', 'HEAD', '--no-object-names')
    metadata = git(root, 'cat-file', '--batch-check=%(objectname) %(objecttype) %(objectsize)', data=objects).decode().splitlines()
    blobs = [line.split() for line in metadata if line.split()[1] == 'blob']
    if sum(int(row[2]) for row in blobs) > MAX_TOTAL or len(blobs) > MAX_ENTRIES:
        raise ValueError('Git inventory exceeds review budget')
    for oid, _, size in blobs:
        if int(size) > MAX_FILE:
            raise ValueError('Git blob exceeds review budget')
        snapshot.add('git-blob:' + oid, git(root, 'cat-file', 'blob', oid))
    # Diff scanning alone does not establish coverage of commit/tag messages.
    messages = [line.split() for line in metadata if line.split()[1] in ['commit', 'tag']]
    for oid, kind, size in messages:
        if int(size) > MAX_FILE:
            raise ValueError('Git metadata exceeds review budget')
        snapshot.add('git-' + kind + ':' + oid, git(root, 'cat-file', kind, oid))
    current = []
    for raw in git(root, 'ls-files', '-z').split(b'\0'):
        if not raw:
            continue
        name = os.fsdecode(raw)
        safe_member(name)
        path = root / name
        # Store a symlink's target text; never follow it into another workspace.
        data = os.fsencode(os.readlink(path)) if path.is_symlink() else read_regular(path)
        snapshot.add('working-tree:' + name, data)
        current.append({'path': name, 'sha256': digest(data)})
    artifact_inventory = []
    # The separate source allowance is last: no other input can spend it.
    for path in sorted(artifacts, key=lambda path: is_source(path.name)):
        name = str(path.relative_to(root))
        artifact_inventory.append(add_artifact(snapshot, path, name))
    # A concurrent ref change invalidates the scope; no silently partial success.
    if refs != git(root, 'for-each-ref', '--format=%(refname) %(objectname)').decode().splitlines():
        raise ValueError('Git refs changed during inventory')
    return {'head': head, 'refs': refs, 'reachableCommits': int(git(root, 'rev-list', '--count', '--all', 'HEAD')),
            'reachableBlobs': len(blobs), 'gitMessageObjects': len(messages),
            'workingTree': current, 'artifacts': artifact_inventory}


def scan(scanner, mode, target, output, config, ignore, root):
    # The snapshot already flattens every archive member into a numbered file.
    # Re-unpacking it by extension can misclassify *.br.c.inc as Brotli.
    args = [str(scanner), mode, str(target), '--config', str(config), '--gitleaks-ignore-path', str(ignore),
            '--ignore-gitleaks-allow', '--redact=100', '--no-banner', '--no-color', '--timeout', '180',
            '--max-decode-depth', '5', '--max-archive-depth', '3' if mode == 'git' else '0', '--report-path', str(output / (mode + '.json'))]
    if mode == 'git':
        args += ['--log-opts=--all HEAD --full-history --no-ext-diff --no-textconv']
    result = subprocess.run(args, cwd=root, capture_output=True, timeout=190)
    (output / (mode + '.log')).write_bytes(result.stdout + result.stderr)
    diagnostics = (result.stdout + result.stderr).lower()
    if (result.returncode not in [0, 1] or b'could not read file' in diagnostics
            or any(b'err' in line.split() for line in diagnostics.splitlines())):
        raise ValueError('Scanner failed; report is incomplete')
    report = output / (mode + '.json')
    rows = json.loads(report.read_text())
    if not isinstance(rows, list) or bool(rows) != (result.returncode == 1):
        raise ValueError('Scanner result is inconsistent')
    return len(rows)


def verify_inventory(root, inventory):
    """Reject stale evidence if inputs changed while the scanner was running."""
    refs = git(root, 'for-each-ref', '--format=%(refname) %(objectname)').decode().splitlines()
    head = git(root, 'rev-parse', 'HEAD').decode().strip()
    tracked = [os.fsdecode(name) for name in git(root, 'ls-files', '-z').split(b'\0') if name]
    if (refs != inventory['refs'] or head != inventory['head']
            or tracked != [row['path'] for row in inventory['workingTree']]
            or git(root, 'ls-files', '--others', '--exclude-standard', '-z')):
        raise ValueError('Git inventory changed during scanning')
    for row in inventory['workingTree']:
        path = root / row['path']
        data = os.fsencode(os.readlink(path)) if path.is_symlink() else read_regular(path)
        if digest(data) != row['sha256']:
            raise ValueError('Input changed during scanning')
    for row in inventory['artifacts']:
        path = root / row['path']
        if path.resolve() != path or digest(read_regular(path, source=is_source(path.name))) != row['sha256']:
            raise ValueError('Artifact changed during scanning')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--gitleaks', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True, help='new private report directory')
    parser.add_argument('--artifact', type=Path, action='append', required=True, help='explicit local archive or integration artifact; repeat for each')
    args = parser.parse_args()
    os.umask(0o077)
    root = Path(git(Path.cwd(), 'rev-parse', '--show-toplevel').decode().strip())
    scanner = args.gitleaks.resolve()
    if digest(read_regular(scanner)) != SCANNER_SHA256:
        raise ValueError('Scanner differs from reviewed darwin-arm64 Gitleaks 8.30.1')
    artifacts = [path.absolute() for path in args.artifact]
    for path in artifacts:
        path.relative_to(root)
        if path.resolve() != path:
            raise ValueError('Artifact links or noncanonical paths refused')
    output = args.output.absolute()
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    config, ignore = output / 'default.toml', output / 'ignore'
    config.write_text('[extend]\nuseDefault = true\n'); ignore.write_text('')
    with tempfile.TemporaryDirectory(prefix='chain-publication-snapshot-') as temporary:
        snapshot = Snapshot(Path(temporary))
        inventory = collect(root, snapshot, artifacts)
        inventory.update(scanner={'version': SCANNER_VERSION, 'sha256': SCANNER_SHA256},
                         entries=snapshot.entries, bytes=snapshot.total)
        (output / 'inventory.json').write_text(json.dumps(inventory, indent=2) + '\n')
        history_count = scan(scanner, 'git', root, output, config, ignore, root)
        snapshot_count = scan(scanner, 'dir', snapshot.directory, output, config, ignore, root)
        verify_inventory(root, inventory)
        result = {'head': inventory['head'], 'historyFindings': history_count, 'snapshotFindings': snapshot_count,
                  'reviewRequired': bool(history_count or snapshot_count), 'publicationAuthorized': False}
        (output / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result))
    return 1 if result['reviewRequired'] else 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (ValueError, OSError, EOFError, RuntimeError, subprocess.SubprocessError, zipfile.BadZipFile, tarfile.TarError, zlib.error):
        # Details live only in redacted scanner reports; never echo input bytes.
        import sys
        print('Publication scan incomplete; inspect inputs and private reports. Nothing published.', file=sys.stderr)
        raise SystemExit(2)