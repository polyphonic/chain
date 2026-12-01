#!/usr/bin/env python3
"""Outline the licensed Geist wordmark; optional, only needed when changing artwork."""
from pathlib import Path
from io import BytesIO
import tarfile, importlib.util
from fontTools.ttLib import TTFont
from fontTools.pens.svgPathPen import SVGPathPen

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('kit',ROOT/'scripts/build-kit.py');kit=importlib.util.module_from_spec(spec);spec.loader.exec_module(kit)
with tarfile.open('/tmp/chain-geist-1.9.2.tgz') as archive:font=TTFont(BytesIO(archive.extractfile('package/dist/fonts/geist-sans/Geist-Medium.ttf').read()))
glyphs=font.getGlyphSet();cmap=font.getBestCmap();x=0;parts=[]
for char in 'Chain':
    glyph=cmap[ord(char)];pen=SVGPathPen(glyphs);glyphs[glyph].draw(pen)
    parts.append(f'<path transform="translate({x} 0)" d="{pen.getCommands()}"/>');x+=font['hmtx'][glyph][0]-18
for name,color in [('black','#08090B'),('white','#F5F5F5')]:
    mark=f'<g transform="translate(0 20) scale(.148)">{kit.paths(color,"none",True)}</g>'
    word=f'<g fill="{color}" transform="translate(134 96) scale(.12 -.12)">{"".join(parts)}</g>'
    (ROOT/f'assets/chain-lockup-{name}.svg').write_text(kit.svg(mark+word,'Chain wordmark',f'0 0 {int(144+x*.12)} 120'))
print('Outlined two portable Chain lockups from licensed Geist Medium.')
