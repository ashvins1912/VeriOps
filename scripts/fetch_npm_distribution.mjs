// Resolve only the exact committed public npm distribution; no lifecycle execution.
import { createHash } from 'node:crypto';
import { readFile, writeFile } from 'node:fs/promises';
const lock=JSON.parse(await readFile(process.argv[2],'utf8'));
const output=process.argv[3];
if (lock.name!=='npm'|| !/^\d+\.\d+\.\d+$/.test(lock.version)||
    lock.tarball!==`https://registry.npmjs.org/npm/-/npm-${lock.version}.tgz` ||
    !/^sha512-[A-Za-z0-9+/]{86}==$/.test(lock.integrity)||!output) {
  throw Error('Invalid npm distribution lock');
}
async function bytes(url,max){
  const response=await fetch(url,{redirect:'error',signal:AbortSignal.timeout(60000)});
  if (!response.ok||!response.body) throw Error('Registry response failed');
  const chunks=[];let size=0;
  for await(const part of response.body){
    size+=part.byteLength;
    if(size>max)throw Error('Registry response exceeds budget');
    chunks.push(part);
  }
  return Buffer.concat(chunks);
}
const meta=JSON.parse((await bytes(`https://registry.npmjs.org/npm/${lock.version}`,2*1024*1024)).toString('utf8'));
if(meta.name!==lock.name||meta.version!==lock.version||meta.dist?.tarball!==lock.tarball||meta.dist?.integrity!==lock.integrity){
  throw Error('Official npm registry metadata does not match committed integrity');
}
const raw=await bytes(lock.tarball,32*1024*1024);
if('sha512-'+createHash('sha512').update(raw).digest('base64')!==lock.integrity)throw Error('npm distribution integrity mismatch');
await writeFile(output,raw,{flag:'wx'});
