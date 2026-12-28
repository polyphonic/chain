// Export framing only: preserve the selected generated artwork, recenter its visible bounds.
import sharp from 'sharp';
import {writeFile} from 'node:fs/promises';
const root=new URL('../../',import.meta.url);
const report=[];
for(const metal of ['gold','silver']){
  const source=new URL(`assets/chain-avatar-${metal}.png`,root);
  const {data,info}=await sharp(source.pathname).removeAlpha().raw().toBuffer({resolveWithObject:true});
  let left=info.width,top=info.height,right=0,bottom=0;
  for(let y=0;y<info.height;y++)for(let x=0;x<info.width;x++){
    const i=(y*info.width+x)*info.channels;
    if(Math.max(data[i],data[i+1],data[i+2])>32){left=Math.min(left,x);top=Math.min(top,y);right=Math.max(right,x);bottom=Math.max(bottom,y);}
  }
  const width=right-left+1,height=bottom-top+1,pad=4;
  const crop=await sharp(source.pathname).extract({left:left-pad,top:top-pad,width:width+pad*2,height:height+pad*2}).png().toBuffer();
  const offsetX=Math.floor((1280-width-pad*2)/2),offsetY=Math.floor((1280-height-pad*2)/2);
  const centered=await sharp({create:{width:1280,height:1280,channels:3,background:'#000000'}}).composite([{input:crop,left:offsetX,top:offsetY}]).png().toBuffer();
  await writeFile(new URL(`assets/chain-avatar-${metal}.png`,root),centered);
  await writeFile(new URL(`assets/chain-${metal}.png`,root),centered);
  await sharp(centered).resize(4096,4096,{kernel:'lanczos3'}).png().toFile(new URL(`assets/chain-avatar-${metal}-4096.png`,root).pathname);
  report.push({metal,source:source.pathname.split('/brand/')[1],nativeCanvas:1280,exportCanvas:4096,export:'Resampled, not native 4096 detail',visibleBounds:{width,height},margins:{left:offsetX+pad,right:1280-(offsetX+pad+width),top:offsetY+pad,bottom:1280-(offsetY+pad+height)},threshold:32});
}
await writeFile(new URL('avatar-spacing.json',root),JSON.stringify(report,null,2)+'\n');
console.log(JSON.stringify(report,null,2));
