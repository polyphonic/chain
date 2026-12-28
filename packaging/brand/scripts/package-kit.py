#!/usr/bin/env python3
"""Create an allowlisted static site and current kit, excluding exploratory history."""
from pathlib import Path
import hashlib, json, shutil, struct, zipfile

ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT.parent.parent/'.build/chain-design-site'
PUBLIC=['index.html','guide.css','guide.js','tokens.json','tokens.css','GUIDE.md','README.md','CHANGELOG.md','releases.json','THIRD-PARTY.md','contrast.json','provenance.json','geometry/index.html','geometry/logo-viewer.js','geometry/current/mesh.json','avatar-spacing.json']

def ratio(a,b):
    def luminance(s):
        v=[int(s[i:i+2],16)/255 for i in (1,3,5)]
        v=[x/12.92 if x<=.04045 else ((x+.055)/1.055)**2.4 for x in v]
        return sum(x*y for x,y in zip(v,[.2126,.7152,.0722]))
    a,b=sorted([luminance(a),luminance(b)])
    return (b+.05)/(a+.05)

def main():
    releases=json.loads((ROOT/'releases.json').read_text())
    assert releases['version']==releases['releases'][0]['version']
    changelog='# Chain design changelog\n\n'
    for release in releases['releases']:
        changelog+=f"## {release['version']} · {release['date']}\n\n{release['title']}\n\n"
        changelog+=''.join(f'- {change}\n' for change in release['changes'])+'\n'
    (ROOT/'CHANGELOG.md').write_text(changelog.rstrip()+'\n')
    # Public PNG copies retain pixels and color data only. Provider originals remain intact.
    allowed={b'IHDR',b'PLTE',b'IDAT',b'IEND',b'sRGB',b'gAMA',b'cHRM',b'pHYs',b'tRNS',b'bKGD'}
    for p in (ROOT/'assets').rglob('*.png'):
        source=p.read_bytes();out=source[:8];offset=8
        while offset<len(source):
            length=struct.unpack_from('>I',source,offset)[0];kind=source[offset+4:offset+8];part=source[offset:offset+length+12]
            if kind in allowed:out+=part
            offset+=length+12
        if out!=source:p.write_bytes(out)
    tokens=json.loads((ROOT/'tokens.json').read_text())
    contrast=[]
    for theme in ['gold','silver']:
      for mode in ['dark','light']:
        palette={**tokens[mode],**tokens['themes'][theme][mode]}
        for bg in ['canvas','surface','raised']:
            for fg in ['text','secondary','accent','success','danger','warning','info','controlBorder']:
                value=ratio(palette[fg],palette[bg]);minimum=3 if fg=='controlBorder' else 4.5
                contrast.append(dict(theme=theme,mode=mode,foreground=fg,background=bg,ratio=round(value,2),minimum=minimum,pass_=value>=minimum))
        for fg,bg in [('onPrimary','primary'),('onAccent','accent')]:
            value=ratio(palette[fg],palette[bg]);contrast.append(dict(theme=theme,mode=mode,foreground=fg,background=bg,ratio=round(value,2),minimum=4.5,pass_=value>=4.5))
    (ROOT/'contrast.json').write_text(json.dumps(contrast,indent=2)+'\n')

    # Both finishes share exactly the corrected model's binary geometry.
    glb=(ROOT/'geometry/current/single-link.glb').read_bytes()
    n,kind=struct.unpack_from('<II',glb,12);assert kind==0x4E4F534A
    tail=glb[20+n:]
    for metal,color in [('gold',[.92,.65,.24,1]),('silver',[.70,.75,.83,1])]:
        model=json.loads(glb[20:20+n])
        model['materials']=[{'name':'Chain '+metal,'pbrMetallicRoughness':{'baseColorFactor':color,'metallicFactor':1,'roughnessFactor':.16}}]
        for mesh in model['meshes']:
            for primitive in mesh['primitives']:primitive['material']=0
        encoded=json.dumps(model,separators=(',',':')).encode();encoded+=b' '*((-len(encoded))%4)
        payload=struct.pack('<III',0x46546C67,2,20+len(encoded)+len(tail))+struct.pack('<II',len(encoded),0x4E4F534A)+encoded+tail
        (ROOT/f'assets/chain-link-{metal}.glb').write_bytes(payload)

    assets=sorted(p for p in (ROOT/'assets').rglob('*') if p.is_file())
    records=[]
    for p in assets:
        rel=p.relative_to(ROOT).as_posix()
        if '/licenses/' in rel:origin='Unmodified upstream MIT license; see THIRD-PARTY.md'
        elif '/fonts/' in rel:origin='Official Geist 1.9.2 npm package; SIL OFL; see THIRD-PARTY.md'
        elif p.suffix=='.glb':origin='Material-only copy of current plate construction with rounded contact joins; shared geometry BIN unchanged'
        elif rel.startswith('assets/banners/veil/'):origin='Veil banner: rendered gold spheres behind fluted glass and the outlined Geist Medium wordmark'
        elif p.suffix=='.png':origin='Generated gold or silver product-icon artwork'
        elif '/icons/' in rel:origin='Original authored UI vector symbols'
        else:origin='Current Chain vector export from the traced master contour, or typed design tokens'
        record=dict(file=rel,sha256=hashlib.sha256(p.read_bytes()).hexdigest(),origin=origin,credentials='none',is_product_screenshot=False)
        if p.name.endswith('-4096.png'):record.update(source=rel.replace('-4096',''),export='4096px resampling of centered 1280px generated artwork; no claim of new native detail')
        records.append(record)
    provenance={'version':releases['version'],'date':releases['releases'][0]['date'],'assets':records,'geometrySourceSha256':hashlib.sha256(glb).hexdigest(),'referenceUse':'Custom reconstruction informed by flat Cuban jewelry photographs. Reference photographs are not included.','generatedArt':'Gold and silver raster icons are generated artwork. The vector marks and 3D model share a geometric profile with mirrored raised faces and rounded contact joins.'}
    (ROOT/'provenance.json').write_text(json.dumps(provenance,indent=2)+'\n')
    vendor=[ROOT/'geometry/vendor'/name for name in ['three.module.min.js','three.core.min.js','OrbitControls.js','LICENSE']]
    files=[ROOT/name for name in PUBLIC]+assets+vendor+sorted((ROOT/'guide-app').glob('*'))
    public_files = {p.relative_to(ROOT).as_posix(): p for p in files}
    public_files['LICENSE'] = ROOT.parent.parent / 'LICENSE'
    (ROOT/'downloads').mkdir(exist_ok=True)
    kit=ROOT/'downloads/chain-brand-kit.zip'
    with zipfile.ZipFile(kit,'w',zipfile.ZIP_DEFLATED) as archive:
        for name, p in public_files.items():
            entry = zipfile.ZipInfo('chain-brand-kit/' + name)
            entry.external_attr = 0o100644 << 16
            archive.writestr(entry, p.read_bytes(), compress_type=zipfile.ZIP_DEFLATED)
    OUT.mkdir(parents=True,exist_ok=True)
    public_files['downloads/chain-brand-kit.zip'] = kit
    allowed = set(public_files)
    for stale in OUT.rglob('*'):
        if stale.is_file() and stale.relative_to(OUT).as_posix() not in allowed:stale.unlink()
    for name, p in public_files.items():
        target=OUT/name;target.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(p,target)
    failures=[c for c in contrast if not c['pass_']]
    print(f'Packaged {len(public_files)-1} current files; {len(contrast)} contrast pairs; {len(failures)} contrast failures.')
    if failures:print(json.dumps(failures,indent=2));raise SystemExit(1)

if __name__=='__main__':main()
