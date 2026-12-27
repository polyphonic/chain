#!/usr/bin/env python3
"""Tracked images carry pixels only: no text, time, ICC or EXIF beyond pixel dimensions.

Published assets must not carry personal or source-document metadata. This
guards the current tree; it does not review image content or historical blobs.
Standard library only.
"""
import hashlib
import json
import re
from pathlib import Path
import struct
import subprocess
import unittest
import xml.etree.ElementTree as ET
import zlib

ROOT = Path(__file__).resolve().parent.parent
IMAGE_SUFFIXES = {'.png', '.jpg', '.jpeg', '.gif', '.webp', '.heic', '.tif', '.tiff', '.bmp', '.ico', '.icns', '.svg'}
# Structural and colour chunks only. Text (tEXt/iTXt/zTXt), time (tIME), ICC profiles
# (iCCP, which can name a device or person) and anything unknown are refused.
ALLOWED_CHUNKS = {'IHDR', 'PLTE', 'IDAT', 'IEND', 'sRGB', 'gAMA', 'cHRM', 'pHYs', 'tRNS', 'bKGD'}
# EXIF may only point to its sub-IFD and state pixel dimensions.
ALLOWED_EXIF_TAGS = {0x8769, 0xA002, 0xA003}


def png_problems(data):
    if not data.startswith(b'\x89PNG\r\n\x1a\n'):
        return ['not a PNG']
    problems, offset = [], 8
    while offset < len(data):
        if offset + 12 > len(data):
            return problems + ['truncated chunk']
        length, = struct.unpack('>I', data[offset:offset + 4])
        kind = data[offset + 4:offset + 8]
        body = data[offset + 8:offset + 8 + length]
        crc, = struct.unpack('>I', data[offset + 8 + length:offset + 12 + length])
        if len(body) != length or zlib.crc32(kind + body) != crc:
            return problems + ['corrupt chunk']
        name = kind.decode('latin-1')
        if name == 'eXIf':
            problems += [f'EXIF tag {tag:#06x}' for tag in exif_tags(body) if tag not in ALLOWED_EXIF_TAGS]
        elif name not in ALLOWED_CHUNKS:
            problems.append(f'chunk {name}')
        offset += 12 + length
        if name == 'IEND':
            return problems + (['data after IEND'] if offset != len(data) else [])
    return problems + ['missing IEND']


def exif_tags(exif):
    order = {b'II': '<', b'MM': '>'}.get(exif[:2])
    if order is None:
        return [-1]
    tags, pending, seen = [], [struct.unpack(order + 'I', exif[4:8])[0]], set()
    while pending:
        offset = pending.pop()
        if offset in seen or offset + 2 > len(exif):
            return tags + [-1]
        seen.add(offset)
        count, = struct.unpack(order + 'H', exif[offset:offset + 2])
        for index in range(count):
            start = offset + 2 + 12 * index
            if start + 12 > len(exif):
                return tags + [-1]
            tag, kind, _, value = struct.unpack(order + 'HHII', exif[start:start + 12])
            tags.append(tag)
            if tag == 0x8769 and kind == 4:
                pending.append(value)
    return tags


def chunk(name, body):
    return struct.pack('>I', len(body)) + name + body + struct.pack('>I', zlib.crc32(name + body))


def svg_problems(data):
    """Static vector artwork may not embed scripts, references, raster data or editor metadata."""
    if b'<!DOCTYPE' in data.upper() or b'<!ENTITY' in data.upper():
        return ['XML declarations']
    try:
        root = ET.fromstring(data)
    except ET.ParseError:
        return ['invalid SVG']
    problems = []
    for element in root.iter():
        tag = element.tag.rsplit('}', 1)[-1]
        if tag not in {'svg', 'g', 'path', 'rect', 'circle', 'ellipse', 'line', 'polyline', 'polygon',
                       'defs', 'linearGradient', 'radialGradient', 'stop', 'mask', 'clipPath',
                       'title', 'desc', 'symbol', 'use'}:
            problems.append(f'element {tag}')
        for key, value in element.attrib.items():
            local = key.rsplit('}', 1)[-1]
            if local.lower().startswith('on'):
                problems.append('event handler')
            if local == 'href' and not value.startswith('#'):
                problems.append('external reference')
            if any(not reference.strip(' \"\'').startswith('#')
                   for reference in re.findall(r'url\s*\(([^)]*)\)', value, re.IGNORECASE)):
                problems.append('external style reference')
            if key.startswith('{') and not key.startswith('{http://www.w3.org/1999/xlink}'):
                problems.append('editor attribute')
    return problems


class AssetMetadataTests(unittest.TestCase):
    def tracked_images(self):
        files = subprocess.check_output(['git', 'ls-files', '-z'], cwd=ROOT).decode().split('\0')
        images = {ROOT / name for name in files if Path(name).suffix.lower() in IMAGE_SUFFIXES}
        # Include new current exports before git add; historical experiments are not publication inputs.
        images.update(path for path in (ROOT / 'packaging/brand' / 'assets').rglob('*') if path.suffix.lower() in IMAGE_SUFFIXES)
        return sorted(images)

    def test_published_images_are_metadata_checked(self):
        images = self.tracked_images()
        self.assertTrue(images, 'no tracked images found; the scan would prove nothing')
        for path in images:
            with self.subTest(path=str(path.relative_to(ROOT))):
                self.assertIn(path.suffix.lower(), {'.png', '.svg'}, 'only checked PNG and static SVG assets are published')
                checker = svg_problems if path.suffix.lower() == '.svg' else png_problems
                self.assertEqual(checker(path.read_bytes()), [])

    def test_every_documentation_capture_matches_its_provenance_record(self):
        captures = [path for path in self.tracked_images() if path.is_relative_to(ROOT / 'docs')]
        for image in captures:
            with self.subTest(path=str(image.relative_to(ROOT))):
                provenance = json.loads(image.with_suffix('.json').read_text())
                self.assertEqual(hashlib.sha256(image.read_bytes()).hexdigest(), provenance['image_sha256'])
                self.assertIn('synthetic', provenance['mode'])
                # Unknown origin details are declared, never left silently empty.
                missing = {key for key in ('source_revision', 'binary_sha256', 'terminal') if provenance.get(key) is None}
                self.assertEqual(missing, set(provenance.get('unrecorded', [])))

    def test_every_published_brand_image_has_a_digest(self):
        brand = ROOT / 'packaging/brand'
        records = {entry['file']: entry['sha256'] for entry in json.loads((brand / 'provenance.json').read_text())['assets']}
        images = [path for path in self.tracked_images() if path.is_relative_to(brand / 'assets')]
        self.assertTrue(images)
        for path in images:
            self.assertEqual(records[path.relative_to(brand).as_posix()], hashlib.sha256(path.read_bytes()).hexdigest())

    def test_the_checker_refuses_metadata_it_should_catch(self):
        header = b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', 1, 1, 8, 0, 0, 0, 0))
        pixels = chunk(b'IDAT', zlib.compress(b'\x00\x00')) + chunk(b'IEND', b'')
        self.assertEqual(png_problems(header + pixels), [])
        self.assertEqual(png_problems(header + chunk(b'tEXt', b'Author\x00Synthetic Person') + pixels), ['chunk tEXt'])
        self.assertEqual(png_problems(header + chunk(b'iCCP', b'synthetic\x00\x00') + pixels), ['chunk iCCP'])
        # EXIF with an artist tag (0x013B) beside pixel dimensions.
        exif = b'MM\x00\x2a\x00\x00\x00\x08' + struct.pack('>H', 2) + struct.pack('>HHII', 0x013B, 2, 4, 0) + \
            struct.pack('>HHII', 0xA002, 4, 1, 1) + b'\x00\x00\x00\x00'
        self.assertEqual(png_problems(header + chunk(b'eXIf', exif) + pixels), ['EXIF tag 0x013b'])
        self.assertEqual(png_problems(header + pixels + b'synthetic trailer'), ['data after IEND'])
        self.assertEqual(svg_problems(b'<svg xmlns="http://www.w3.org/2000/svg"><path d="M0 0h1"/></svg>'), [])
        self.assertEqual(svg_problems(b'<svg><script>alert(1)</script></svg>'), ['element script'])
        self.assertEqual(svg_problems(b'<svg><metadata>Editor name</metadata></svg>'), ['element metadata'])
        self.assertEqual(svg_problems(b'<svg><use href="https://example.com/x.svg"/></svg>'), ['external reference'])
        self.assertEqual(svg_problems(b'<svg onload="alert(1)"/>'), ['event handler'])
        self.assertEqual(svg_problems(b'<svg><style>@import "https://example.com/style.css";</style></svg>'), ['element style'])


if __name__ == '__main__':
    unittest.main()
