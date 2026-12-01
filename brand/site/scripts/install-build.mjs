import {cp,readdir,rm,mkdir} from 'node:fs/promises';
const root=new URL('../../',import.meta.url),dist=new URL('../dist/guide-app/',import.meta.url),target=new URL('guide-app/',root);
await mkdir(target,{recursive:true});
const current=new Set(await readdir(dist));
for(const name of await readdir(target))if(!current.has(name))await rm(new URL(name,target));
await cp(dist,target,{recursive:true});
await cp(new URL('../dist/index.html',import.meta.url),new URL('index.html',root));
