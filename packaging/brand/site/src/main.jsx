import React, {useEffect, useRef} from 'react';
import {createRoot} from 'react-dom/client';
import {AnchorProvider, ScrollProvider, TOCItem, useActiveAnchor} from 'fumadocs-core/toc';
import content from './content.html?raw';
import header from './header.html?raw';
import overlays from './overlays.html?raw';
import releases from '../../releases.json';
import {initializeGuide} from '../../guide.js';
import '../../tokens.css';
import '../../guide.css';
const sections=[['overview','Overview'],['identity','Identity'],['color','Color'],['typography','Typography'],['components','Interface'],['icons','Iconography'],['platforms','Native & terminal'],['voice','Voice'],['downloads','Downloads'],['changelog','Changelog']];
const toc=sections.map(([id,title])=>({title,url:'#'+id,depth:2}));
const escapeHTML=value=>value.replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const releaseDate=date=>new Date(date+'T12:00:00Z').toLocaleDateString('en-GB',{day:'numeric',month:'long',year:'numeric',timeZone:'UTC'});
const releaseNotes=releases.releases.map(release=>`<article class="release-note"><div class="release-meta"><h3>v${escapeHTML(release.version)}</h3><time datetime="${escapeHTML(release.date)}">${releaseDate(release.date)}</time></div><h4>${escapeHTML(release.title)}</h4><ul>${release.changes.map(change=>`<li>${escapeHTML(change)}</li>`).join('')}</ul></article>`).join('');
const pageContent=content.replaceAll('{{version}}',releases.version).replace('{{release-notes}}',releaseNotes);
function Navigation(){
 const ref=useRef(null),active=useActiveAnchor();
 return <aside id="navigation"><nav ref={ref} aria-label="Design guide"><ScrollProvider containerRef={ref}>
  {toc.map((item,i)=><React.Fragment key={item.url}>{i===0&&<span className="nav-label">FOUNDATIONS</span>}{i===6&&<span className="nav-label second">IN PRACTICE</span>}<TOCItem href={item.url} aria-current={active===item.url.slice(1)?'location':undefined} autoScroll={false}>{item.title}</TOCItem></React.Fragment>)}
 </ScrollProvider></nav><div className="side-note"><span className="tiny-mark"/>Chain design system<br/><a href="#changelog">v{releases.version} · Changelog</a></div></aside>;
}
function Guide(){
 useEffect(()=>{initializeGuide().catch(error=>{console.error(error);document.getElementById('guide-error').hidden=false;});},[]);
 return <AnchorProvider toc={toc} single>
  <a className="skip" href="#main">Skip to content</a>
  <header className="topbar" dangerouslySetInnerHTML={{__html:header}}/>
  <div className="layout"><Navigation/><main id="main" dangerouslySetInnerHTML={{__html:pageContent}}/></div>
  <div dangerouslySetInnerHTML={{__html:overlays}}/>
  <p id="guide-error" role="alert" hidden>Some interactive examples could not load. The <a href="GUIDE.md">written guide</a> is still available.</p>
 </AnchorProvider>;
}
createRoot(document.getElementById('root')).render(<Guide/>);
