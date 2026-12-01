#!/usr/bin/env python3
"""Build current vectors and themes from the shared straight-sided face profile."""
from pathlib import Path
import json
import tarfile
import sys
import numpy as np
from shapely.geometry import Polygon
from shapely.ops import unary_union

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'geometry'))
from profile import FACE, master, CENTER, panels as profile_panels
TRANSFORMS = ['rotate(90 355 273)', 'rotate(270 355 273)', '', 'rotate(180 355 273)']

def write(name, text):
    p = ROOT / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text + '\n')

def paths(front, back, outline=False):
    if outline:
        # Four filled panels, with a clear lane at each front/back transition.
        contours = profile_panels()
        raised = [Polygon(contours[i]) for i in [0,2]]
        recess = [Polygon(contours[i]) for i in [1,3]]
        cut = unary_union(raised).buffer(14,join_style=2)
        panels = raised + [p.difference(cut) for p in recess]
        assert len(panels)==4 and all(p.geom_type=='Polygon' and p.area>0 for p in panels)
        return ''.join(f'<path fill="{front}" d="'+ 'M'+'L'.join(f'{x:.3f} {y:.3f}' for x,y in p.exterior.coords)+'Z"/>' for p in panels)
    out = ''
    for i, transform in enumerate(TRANSFORMS):
        fill = front if i > 1 else back
        stroke = f' stroke="{front}" stroke-width="12" stroke-linejoin="round"' if outline and i < 2 else ''
        out += f'<path transform="{transform}" fill="{fill}"{stroke} d="{FACE}"/>'
    return out

def svg(content, title, viewbox='82 0 546 546'):
    return f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="{viewbox}"><title>{title}</title><g id="mark">{content}</g></svg>'

def main():
    for color, value in [('black','#08090B'),('white','#F5F5F5')]:
        mark = paths(value, 'none', True)
        write(f'assets/chain-mark-{color}.svg', svg(mark, f'Chain {color} mark with internal definition'))
        background = '#000000' if color == 'white' else '#FAFAFA'
        # 20% horizontal safe margin; fixed uniform transform, no optical distortion.
        avatar = f'<rect width="4096" height="4096" fill="{background}"/><g transform="translate(386.6 770.36) scale(4.68)">{mark}</g>'
        write(f'assets/chain-avatar-{color}.svg', svg(avatar, 'Chain social avatar', '0 0 4096 4096'))
    write('assets/chain-mark-mono.svg', svg(paths('#08090B','none',True), 'Chain black monochrome mark; use the white variant on dark backgrounds'))
    write('assets/chain-mark-flat-gold.svg', svg(paths('#E5C45B','#806A35'), 'Chain flat gold mark'))
    write('assets/chain-mark-silver.svg', svg(paths('#C3C8D0','#626873'), 'Chain silver mark'))

    icon_paths = {
      'key':'<circle cx="8" cy="8" r="5"/><path d="m12 12 9 9m-4-4 3-3m-6 0 3-3"/>',
      'vault':'<rect x="3" y="3" width="18" height="18" rx="3"/><circle cx="12" cy="12" r="4"/><path d="M12 8v8m-4-4h8M5 7H3m2 10H3"/>',
      'card':'<rect x="2" y="4" width="20" height="16" rx="3"/><path d="M2 9h20M6 15h4"/>',
      'note':'<path d="M14 3H5v18h14V8Z M14 3v5h5M8 12h8m-8 4h5"/>',
      'folder':'<path d="M3 7V4h6l3 3h9v13H3Z"/>',
      'authenticator':'<path d="m12 2 8 4v6c0 5-8 10-8 10S4 17 4 12V6Z"/><path d="m8 12 3 3 5-6"/>',
      'copy':'<rect x="8" y="8" width="13" height="13" rx="2"/><path d="M16 8V3H3v13h5"/>',
      'eye':'<path d="M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12Z"/><circle cx="12" cy="12" r="3"/>',
      'lock':'<rect x="5" y="10" width="14" height="11" rx="2"/><path d="M8 10V6a4 4 0 0 1 8 0v4m-4 5v2"/>',
      'search':'<circle cx="10.5" cy="10.5" r="7.5"/><path d="m16 16 5 5"/>',
      'check':'<path d="m5 12 4 4L19 6"/>',
      'error':'<circle cx="12" cy="12" r="9"/><path d="m9 9 6 6m0-6-6 6"/>',
      'warning':'<path d="m12 3 10 18H2Z M12 9v5m0 3v.1"/>',
      'info':'<circle cx="12" cy="12" r="9"/><path d="M12 11v6m0-10v.1"/>',
      'arrow':'<path d="M5 12h14m-6-6 6 6-6 6"/>',
      'download':'<path d="M12 3v12m-5-5 5 5 5-5M4 16v5h16v-5"/>',
      'sun':'<circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1.5 1.5m11 11L19 19M5 19l1.5-1.5m11-11L19 5"/>',
      'menu':'<path d="M4 6h16M4 12h16M4 18h16"/>',
    }
    for name, body in icon_paths.items():
        write(f'assets/icons/{name}.svg', f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><title>{name.title()}</title>{body}</svg>')
    write('assets/icons/sprite.svg','<svg xmlns="http://www.w3.org/2000/svg">'+''.join(f'<symbol id="{name}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">{body}</symbol>' for name,body in icon_paths.items())+'</svg>')

    tokens = {
      'name':'Chain','version':json.loads((ROOT/'releases.json').read_text())['version'],'updated':json.loads((ROOT/'releases.json').read_text())['releases'][0]['date'],
      'principle':'Polished metal for the identity; neutral surfaces and functional status colors for the interface.',
      'dark':{'canvas':'#08090B','surface':'#151619','raised':'#1D1F23','text':'#E7E9ED','secondary':'#9DA3AD','line':'#303238','controlBorder':'#737983','accent':'#E5C45B','onAccent':'#08090B','selection':'#29261B','primary':'#E7E9ED','onPrimary':'#08090B','success':'#83CEAA','danger':'#FF8F8F','warning':'#F2BC79','info':'#93B8FF'},
      'light':{'canvas':'#FAFAFA','surface':'#FFFFFF','raised':'#F1F2F3','text':'#17181B','secondary':'#60656E','line':'#DCDDE0','controlBorder':'#737983','accent':'#735819','onAccent':'#FFFFFF','selection':'#F2EBD9','primary':'#17181B','onPrimary':'#FFFFFF','success':'#236746','danger':'#B32636','warning':'#865018','info':'#2358A9'},
      'brand':{'gold':'#E5C45B','silver':'#C3C8D0','black':'#08090B','goldLightInk':'#735819'},
      'spacing':[4,8,12,16,24,32,48,64,96],
      'radius':{'control':6,'surface':12,'dialog':16},
      'type':{'web':'Geist Sans','data':'Geist Mono','native':'Platform system font','body':16,'label':14,'caption':12,'section':32,'display':64,'bodyLineHeight':1.6},
      'motion':{'feedbackMs':120,'transitionMs':180,'dialogMs':220,'autoplay':False,'reducedMotion':'instant state changes; static mark until requested'},
      'identity':{'clearSpaceFraction':0.25,'richMinPx':96,'flatMinPx':24,'monoMinPx':16,'avatarCanvasPx':4096,'avatarMarkFraction':0.60,'symmetry':'one master trapezoid, opposite raised face rotated 180 degrees'},
      'terminal':{'preset':'Chain','truecolor':'#E5C45B','ansi256':185,'ansi16':'bright yellow','background':'terminal default in limited-color mode','monochrome':'bold labels and reverse-video selection','savedPreferences':'preserved'},
      'rules':{'metal':'Logo, brand cover and occasional onboarding artwork only','controls':'Neutral primary actions; flat gold for focus and selected state','status':'Semantic color plus icon plus label; gold never means safe','native':'Use system semantic colors and high-contrast behavior before brand overrides'}
    }
    tokens['themes'] = {
      'gold': {'dark':{},'light':{}},
      'silver': {'dark':{'accent':'#C3C8D0','onAccent':'#08090B','selection':'#292C32'},
                 'light':{'accent':'#505864','onAccent':'#FFFFFF','selection':'#E7E9ED'}}
    }
    tokens['terminal']['silver']={'truecolor':'#C3C8D0','lightInk':'#505864','ansi256':251,'ansi16':'bright white'}
    write('tokens.json',json.dumps(tokens,indent=2))
    def css_vars(values):
        return ';'.join('--'+''.join('-'+c.lower() if c.isupper() else c for c in k)+':'+v for k,v in values.items())+';'
    css=':root,[data-theme="dark"]{'+css_vars(tokens['dark'])+'}\n[data-theme="light"]{'+css_vars(tokens['light'])+'}'
    for mode in ['dark','light']:
        css+='\n[data-metal="silver"][data-theme="'+mode+'"]{'+css_vars(tokens['themes']['silver'][mode])+'}'
    write('tokens.css',css)
    write('assets/terminal-theme.json',json.dumps(tokens['terminal'],indent=2))

    archive = Path('/tmp/chain-geist-1.9.2.tgz')
    if archive.exists():
        (ROOT/'assets/fonts').mkdir(parents=True,exist_ok=True)
        with tarfile.open(archive) as package:
            for source,target in [
              ('package/dist/fonts/geist-sans/Geist-Variable.woff2','Geist.woff2'),
              ('package/dist/fonts/geist-mono/GeistMono-Variable.woff2','GeistMono.woff2'),
              ('package/LICENSE.txt','OFL.txt')]:
                (ROOT/'assets/fonts'/target).write_bytes(package.extractfile(source).read())
    print('Built straight-sided vectors, four-panel monochrome, Gold/Silver tokens and local typefaces.')

if __name__=='__main__':main()
