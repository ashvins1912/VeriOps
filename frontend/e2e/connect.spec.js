import {test,expect} from '@playwright/test';
import {spawn} from 'node:child_process';
import {mkdtempSync,rmSync,readFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';

test('connect, scan, sync and remove actual HTTPS Git repository from dashboard',async({page})=>{
  const root=mkdtempSync(join(tmpdir(),'veriops-connector-e2e-'));
  const workspace=fileURLToPath(new URL('../..',import.meta.url));
  const child=spawn('python',['tests/git_qa_dashboard.py',root],{cwd:workspace,stdio:['ignore','pipe','ignore']});
  try{
    const config=await new Promise((resolve,reject)=>{
      let text='';
      const timer=setTimeout(()=>reject(new Error('QA origin startup timeout')),20000);
      child.once('error',error=>{clearTimeout(timer);reject(error)});
      child.once('exit',()=>{clearTimeout(timer);reject(new Error('QA server exited'))});
      child.stdout.on('data',data=>{
        text+=data.toString();
        if(text.includes('\n')){
          clearTimeout(timer);
          try{resolve(JSON.parse(text.split('\n')[0]))}catch{reject(new Error('QA server startup failed'))}
        }
      });
    });
    await page.goto(config.base);
    await page.getByRole('button',{name:'Connect Codebase',exact:true}).click();
    const modal=page.getByRole('dialog');
    await modal.getByLabel('Repository URL').fill('file:///etc/passwd');
    await modal.getByLabel('Project ID').fill('browser-qa');
    await modal.getByRole('button',{name:'Connect repository'}).click();
    await expect(modal.getByRole('alert')).toContainText('approved Git host');
    await modal.getByLabel('Repository URL').fill(config.url);
    await modal.getByText('Authentication — private repository (optional)').click();
    await modal.getByLabel('Repository access token').fill('invalid-token');
    await modal.getByRole('button',{name:'Connect repository'}).click();
    await expect(modal.getByRole('alert')).toContainText('Git operation failed',{timeout:30000});
    await expect(modal.getByLabel('Repository access token')).toHaveValue('');
    await modal.getByLabel('Repository access token').fill(config.token);
    await modal.getByRole('button',{name:'Test Connection'}).click();
    await expect(modal.getByText('Repository reachable · authenticated')).toBeVisible();
    await modal.getByLabel('Repository access token').fill(config.token);
    await modal.getByRole('button',{name:'Connect repository'}).click();
    await expect(modal).toHaveCount(0);
    await expect(page.getByLabel('Connected repository')).toHaveValue('browser-qa');
    await expect(page.locator('.hero-result .status')).toHaveText('scanned');
    await expect(page.getByRole('button',{name:'Verify remediation'})).toBeDisabled();
    await page.getByRole('button',{name:/Compliance/}).click();
    await expect(page.getByText('PHI_LOG',{exact:true})).toBeVisible();
    await page.getByRole('button',{name:'Sync / Pull Latest'}).click();
    await modal.getByLabel('Upgrade to full Git history').check();
    await modal.getByText('Authentication — private repository (optional)').click();
    await modal.getByLabel('Repository access token').fill(config.token);
    await modal.getByRole('button',{name:'Fetch latest'}).click();
    await expect(modal).toHaveCount(0);
    await expect(page.getByText('Git · full · Read-Only Scan')).toBeVisible();
    const records=readFileSync(join(root,'state/veriops.db')).toString('latin1');
    const gitConfig=readFileSync(join(root,'state/repos/browser-qa/.git/config'),'utf8');
    expect(records.includes(config.token)||gitConfig.includes(config.token)).toBe(false);
    const browserStorage=await page.evaluate(()=>JSON.stringify({...localStorage,...sessionStorage}));
    expect(browserStorage.includes(config.token)).toBe(false);
    await page.getByRole('button',{name:'Remove Project'}).click();
    await page.getByLabel('Also delete the managed checkout').check();
    await page.getByRole('button',{name:'Confirm removal'}).click();
    await expect(page.getByText('Connect your codebase',{exact:true})).toBeVisible();
  }finally{
    child.kill('SIGTERM');
    await new Promise(resolve=>{if(child.exitCode!==null||child.signalCode!==null)return resolve();child.once('exit',resolve)});
    rmSync(root,{recursive:true,force:true});
  }
});
