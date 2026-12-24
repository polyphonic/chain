#!/usr/bin/env python3
"""Build the Apple silicon terminal library without OpenTUI's video decoder."""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
COMMIT = 'cb9e089dc7df546336f04580886bb3277e4ac7bd'  # v0.9.17
NATIVE_SHA256 = 'c22f96b48a7aef4762995941563c7061507b5b5af03e2132183abb02b7c62ca0'
ZIG = '0.17.1'


def digest(path):
    return hashlib.sha256(path.read_bytes()).digest()


def check_sources(native):
    # Verify the same inputs from a Git archive or the corresponding source download.
    tree = hashlib.sha256()
    for path in sorted(native.rglob('*'), key=lambda p: p.relative_to(native).as_posix()):
        if path.is_symlink() or not (path.is_dir() or path.is_file()):
            raise ValueError('Unexpected link or special file in OpenTUI sources')
        if path.is_file():
            tree.update(path.relative_to(native).as_posix().encode() + b'\0' + digest(path))
    if tree.hexdigest() != NATIVE_SHA256:
        raise ValueError('OpenTUI sources differ from the pinned native tree')


def sources(work):
    native = work / 'packages/native'
    bundled = ROOT / 'dependencies/opentui/packages/native'
    if bundled.is_dir():
        shutil.copytree(bundled, native, symlinks=True)
    else:
        repo = os.environ.get('CHAIN_OPENTUI_REPO')
        if not repo:
            repo = work / 'upstream.git'
            subprocess.run(['git', 'init', '--quiet', '--bare', repo], check=True)
            subprocess.run(['git', '-C', repo, 'fetch', '--quiet', '--depth=1', '--no-tags',
                            'https://github.com/anomalyco/opentui.git', COMMIT], check=True)
        with tempfile.TemporaryFile() as stream:
            subprocess.run(['git', '-C', repo, 'archive', COMMIT, 'packages/native'],
                           stdout=stream, check=True)
            stream.seek(0)
            with tarfile.open(fileobj=stream) as archive:
                if any(not (m.isdir() or m.isfile()) for m in archive):
                    raise ValueError('Unexpected OpenTUI archive member')
                archive.extractall(work, filter='data')
    check_sources(native)
    return native


def verify_library(directory):
    lib = directory / 'libopentui.a'
    header = directory / 'opentui.h'
    data = lib.read_bytes()
    if (not data.startswith(b'!<arch>\n') or lib.is_symlink() or directory.is_symlink()
            or not header.is_file() or header.is_symlink() or (directory / 'libopentui.dylib').exists()
            or (directory / 'sha256').read_text() != hashlib.sha256(data).hexdigest()
            or any(marker in data for marker in (b'avcodec_', b'avformat_', b'FFmpeg'))):
        raise ValueError('Unexpected OpenTUI library. Remove the cached build and retry.')


def build():
    # Use a different directory from the upstream library, which includes FFmpeg.
    cache = ROOT / 'Artifacts/opentui'
    cache.mkdir(parents=True, exist_ok=True)
    dest = cache / ('darwin-arm64-no-video-' + digest(Path(__file__)).hex()[:16])
    if not dest.exists():
        if not shutil.which('zig') or subprocess.check_output(['zig', 'version'], text=True).strip() != ZIG:
            raise SystemExit(f'Install Zig {ZIG} on PATH to build the macOS terminal.')
        with tempfile.TemporaryDirectory(dir=cache) as temp:
            work = Path(temp)
            native = sources(work)
            subprocess.run(['sh', 'scripts/prepare-zig-deps.sh'], cwd=native, stdout=sys.stderr, check=True)
            subprocess.run(['zig', 'build', '-Doptimize=ReleaseFast', '-Dlibrary-target=aarch64-macos.13.0',
                            '-Dvideo=false'], cwd=native, stdout=sys.stderr, check=True)
            output = work / 'output'
            output.mkdir()
            lib = output / 'libopentui.a'
            # opentui-sys validates the generated header against its Rust bindings.
            for name in ('opentui.h', 'libopentui.a'):
                shutil.copyfile(native / 'lib/aarch64-macos' / name, output / name)
            (output / 'sha256').write_text(digest(lib).hex())
            verify_library(output)
            try:
                output.rename(dest)
            except OSError:
                if not dest.is_dir():  # A concurrent builder may have finished first.
                    raise
    verify_library(dest)
    return dest


if __name__ == '__main__':
    print(build())
