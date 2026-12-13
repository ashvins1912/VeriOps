import {test as base,expect} from '@playwright/test';
import {spawn} from 'node:child_process';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
export {expect};
export const test=base.extend({
  repositoryServer:async({},use)=>{
    const root=mkdtempSync(join(tmpdir(),'veriops-ui-'));
    const workspace=fileURLToPath(new URL('../..',import.meta.url));
    const child=spawn('python',['tests/browser_qa_server.py',root],{cwd:workspace,stdio:['ignore','pipe','ignore']});
    try{
      const config=await new Promise((resolve,reject)=>{
        let text='';
        const timer=setTimeout(()=>reject(new Error('QA server startup timeout')),15000);
        child.once('error',e=>{clearTimeout(timer);reject(e)});
        child.once('exit',()=>{clearTimeout(timer);reject(new Error('QA server exited'))});
        child.stdout.on('data',chunk=>{
          text+=chunk.toString();
          if(text.includes('\n')){
            clearTimeout(timer);
            try{resolve(JSON.parse(text.split('\n')[0]))}catch{reject(new Error('QA server startup failed'))}
          }
        });
      });
      await use(config);
    }finally{
      child.kill('SIGTERM');
      await new Promise(resolve=>{if(child.exitCode!==null||child.signalCode!==null)return resolve();child.once('exit',resolve)});
      rmSync(root,{recursive:true,force:true});
    }
  }
});
