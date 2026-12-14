// Experimental scanner-driven tar replacement, pinned to inspected registry bytes.
import { createHash } from 'node:crypto';
import { readFile, writeFile } from 'node:fs/promises';
const lock=JSON.parse(await readFile(process.argv[2],'utf8'));
const output=process.argv[3];
if(lock.name!=='tar'||lock.version!=='8.0.2'||lock.tarball!=='https://registry.npmjs.org/tar/-/tar-8.0.2.tgz'||!/^sha512-[A-Za-z0-9+/]{86}==$/.test(lock.integrity)||!/^[a-f0-9]{64}$/.test(lock.sha256)||!output)throw Error('Invalid tar lock');
async function bytes(url,max){
 const r=await fetch(url,{redirect:'error',signal:AbortSignal.timeout(60000)});
 if(!r.ok||!r.body)throw Error('Registry response failed');
 let size=0;const chunks=[];
 for await(const part of r.body){size+=part.byteLength;if(size>max)throw Error('Download budget');chunks.push(part)}
 return Buffer.concat(chunks);
}
const meta=JSON.parse(await bytes('https://registry.npmjs.org/tar/8.0.2',2**20));
if(meta.name!==lock.name||meta.version!==lock.version||meta.dist?.tarball!==lock.tarball||meta.dist?.integrity!==lock.integrity)throw Error('Registry identity mismatch');
const raw=await bytes(lock.tarball,8*2**20);
if('sha512-'+createHash('sha512').update(raw).digest('base64')!==lock.integrity||createHash('sha256').update(raw).digest('hex')!==lock.sha256)throw Error('Archive integrity mismatch');
await writeFile(output,raw,{flag:'wx'});
