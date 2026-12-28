#!/usr/bin/env python3
"""Verify current geometry, asset provenance, public references and color contrast."""
from pathlib import Path
from html.parser import HTMLParser
from urllib.parse import urlsplit,unquote
import hashlib,importlib.util,json,math,re,struct,xml.etree.ElementTree as ET,zipfile

ROOT=Path(__file__).resolve().parents[1]
releases=json.loads((ROOT/'releases.json').read_text())
version=releases['version']
assert re.fullmatch(r'\d+\.\d+\.\d+',version)
assert version==releases['releases'][0]['version']
assert len({r['version'] for r in releases['releases']})==len(releases['releases'])
for name in ['site/package.json','site/package-lock.json','tokens.json','provenance.json']:
    assert json.loads((ROOT/name).read_text())['version']==version,f'Version drift: {name}'
assert f'Version {version}' in (ROOT/'GUIDE.md').read_text()
assert f'## {version} ' in (ROOT/'CHANGELOG.md').read_text()
for entry in json.loads((ROOT/'provenance.json').read_text())['assets']:assert hashlib.sha256((ROOT/entry['file']).read_bytes()).hexdigest()==entry['sha256'],entry['file']
assert all(p['pass_'] for p in json.loads((ROOT/'contrast.json').read_text()))
spec=importlib.util.spec_from_file_location('metadata',ROOT.parent.parent/'Tests/asset-metadata.test.py');metadata=importlib.util.module_from_spec(spec);spec.loader.exec_module(metadata)
for p in (ROOT/'assets').rglob('*.png'):assert not metadata.png_problems(p.read_bytes()),(p,metadata.png_problems(p.read_bytes()))
for p in (ROOT/'assets').rglob('*.svg'):
    tree=ET.fromstring(p.read_text());assert tree.attrib.get('viewBox') or (p.name=='sprite.svg' and all(e.attrib.get('viewBox') for e in tree))
    for e in tree.iter():
        assert e.tag.rsplit('}',1)[-1] not in ['script','metadata','image','foreignObject']
        assert not any(k.lower().startswith('on') for k in e.attrib)
        assert not any('href' in k and not v.startswith('#') for k,v in e.attrib.items())
data=(ROOT/'assets/chain-avatar-gold-4096.png').read_bytes();assert struct.unpack('>II',data[16:24])==(4096,4096)
class Links(HTMLParser):
    def __init__(self):super().__init__();self.links=[];self.ids=set()
    def handle_starttag(self,tag,attrs):
        a=dict(attrs)
        if 'id' in a:assert a['id'] not in self.ids,f'Duplicate id {a["id"]}';self.ids.add(a['id'])
        self.links += [a[k] for k in ['href','src'] if k in a]
for p in [ROOT/'index.html',ROOT/'geometry/index.html',ROOT/'site/src/content.html',ROOT/'site/src/header.html']:
    parser=Links();parser.feed(p.read_text())
    for link in parser.links:
        parsed=urlsplit(link)
        if p == ROOT/'site/src/header.html' and link == '/':continue  # developer site home
        if parsed.scheme or parsed.netloc:continue
        if not parsed.path:
            if parsed.fragment and p.name=='index.html' and p.parent.name=='geometry':assert parsed.fragment in parser.ids,(p,link)
        else:
            target=(ROOT if p.parent == ROOT/'site/src' else p.parent)/unquote(parsed.path)
            if target.is_dir():target=target/'index.html'
            assert target.is_file(),(p,link)
for p in [ROOT/'guide.css',ROOT/'tokens.css']:
    for url in re.findall(r'url\(([^)]+)\)',p.read_text()):assert (p.parent/url.strip('"\'')).exists(),url
with zipfile.ZipFile(ROOT/'downloads/chain-brand-kit.zip') as kit:
    assert not kit.testzip()
    for member in kit.namelist():
        name=member.removeprefix('chain-brand-kit/')
        assert name != member and not name.startswith('/') and '..' not in Path(name).parts
        source=ROOT.parent.parent/'LICENSE' if name=='LICENSE' else ROOT/name
        assert kit.read(member)==source.read_bytes(),f'Rebuild the kit: {name} changed'
    names=kit.namelist();assert not any('/previews/' in p or '/sharp/' in p or '/uniform/' in p or '/traced/' in p for p in names)
    banners = {
        'X-Bluesky-Mastodon': (1500, 500), 'LinkedIn-Profile': (1584, 396),
        'LinkedIn-Company': (1512, 256), 'Facebook-Page': (1640, 624),
        'YouTube': (2560, 1440), 'Twitch': (1200, 480), 'Share-Card': (1200, 630),
        'Instagram-Feed': (1080, 1350), 'Stories-Reels': (1080, 1920),
        'Apple-Business-Preview': (2400, 1560),
    }
    prefix = 'chain-brand-kit/assets/banners/'
    expected = {f'{prefix}veil/{name}-{w}x{h}.png': (w, h) for name, (w, h) in banners.items()}
    assert sorted(p for p in names if p.startswith(prefix)) == sorted(expected), 'Unexpected banner selection'
    for path, dimensions in expected.items():
        assert struct.unpack('>II', kit.read(path)[16:24]) == dimensions, path
def binary(path):
    d=path.read_bytes();n=struct.unpack_from('<I',d,12)[0];return d[20+n:]
for metal in ['gold','silver']:
    assert binary(ROOT/'geometry/current/single-link.glb')==binary(ROOT/f'assets/chain-link-{metal}.glb')
    data=(ROOT/f'assets/chain-avatar-{metal}-4096.png').read_bytes();assert struct.unpack('>II',data[16:24])==(4096,4096)
for avatar in json.loads((ROOT/'avatar-spacing.json').read_text()):
    assert (ROOT/avatar['source']).is_file(),f'Missing avatar source: {avatar["source"]}'
    m=avatar['margins'];assert abs(m['left']-m['right'])<=1 and abs(m['top']-m['bottom'])<=1
    assert .55<=avatar['visibleBounds']['width']/avatar['nativeCanvas']<=.60
report=json.loads((ROOT/'geometry/current/verification.json').read_text())
assert report['sha256']==hashlib.sha256((ROOT/'geometry/current/single-link.glb').read_bytes()).hexdigest()
mesh=json.loads((ROOT/'geometry/current/mesh.json').read_text())
positions,normals,indices=mesh['positions'],mesh['normals'],mesh['indices']
assert len(positions)==len(normals) and len(positions)%3==0
assert len(indices)==report['triangles']*3 and min(indices)>=0 and max(indices)<len(positions)//3
assert all(math.isfinite(x) for x in positions+normals)
assert max(abs(sum(normals[i+j]**2 for j in range(3))-1) for i in range(0,len(normals),3))<1e-5
assert report['watertight'] and report['components']==1 and report['euler']==0
assert report['half_turn_control_vertex_error']<1e-5
assert report['front_back_surface_error']<report['blend_tolerance']<=.01
face=report['filed_face']
assert face['short_vertical_edge']<face['long_horizontal_edge']
assert face['aligned_tip_error']<1e-7 and face['opposite_tip_offset']>0
assert abs(report['dimensions'][0]-report['dimensions'][1])<.001
assert report['aperture_dimensions'][0]==report['aperture_dimensions'][1]
for name in ['black','white','mono']:
    tree=ET.parse(ROOT/f'assets/chain-mark-{name}.svg')
    parts=tree.findall('.//{http://www.w3.org/2000/svg}path');assert len(parts)==4
    assert all(p.attrib.get('fill') not in ['none','currentColor',None] and 'stroke' not in p.attrib for p in parts)
print('PASS: current geometry, square outline and aperture, CAD control-vertex symmetry, four filled panels, centered Gold/Silver avatars, GLB binary parity, provenance, PNG/SVG hygiene, 4096px export, local links, CSS assets, contrast and curated ZIP.')
