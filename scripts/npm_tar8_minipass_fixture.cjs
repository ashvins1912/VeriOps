'use strict';
// Synthetic fixture experiment only. No runtime installation or extraction overrides.
const {createRequire}=require('node:module');
const {Readable}=require('node:stream');
const path=require('node:path');
const cli=process.argv[1];
if(!cli||path.basename(cli)!=='npm-cli.js')throw Error('Reviewed fixture CLI required');
const resolve=createRequire(path.join(path.dirname(cli),'..','package.json'));
const manifest=resolve('tar/package.json');
if(manifest.name!=='tar'||manifest.version!=='8.0.2')throw Error('Exact candidate required');
const entry=resolve.resolve('tar'), original=resolve('tar');
const mp=resolve('minipass');
const Minipass=mp.Minipass||mp;
if(typeof Minipass!=='function'||typeof original.create!=='function')throw Error('Unexpected public API');
function create(...args){
  const result=original.create(...args);
  if(!result||typeof result.then==='function'||typeof result.once==='function'||
      typeof result.getReader!=='function')return result;
  // Explicit WHATWG conversion, with the stream type npm's pacote expects.
  const input=Readable.fromWeb(result,{objectMode:false});
  const output=new Minipass();
  input.on('error',error=>output.destroy(error));
  output.on('error',error=>input.destroy(error));
  output.on('destroyed',()=>input.destroy());
  queueMicrotask(()=>{if(output.destroyed)input.destroy();else input.pipe(output)});
  return output;
}
const cached=require.cache[entry];
if(!cached||cached.exports!==original)throw Error('Unexpected module identity');
cached.exports={...original,create,c:create};
