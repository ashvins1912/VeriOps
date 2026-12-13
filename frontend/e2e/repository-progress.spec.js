import {test,expect} from './fixtures.js';
import {execFileSync} from 'node:child_process';
import {mkdtempSync,writeFileSync,rmSync,mkdirSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';


test('completed read-only scan has repository milestone status',async({page,repositoryServer})=>{
  test.setTimeout(60000);
  const root=mkdtempSync(join(tmpdir(),'veriops-progress-'));
  const workspace=fileURLToPath(new URL('../..',import.meta.url));
  const git=(...args)=>execFileSync('git',['-C',root,...args],{encoding:'utf8'});
  try{
    git('init','-q');mkdirSync(join(root,'src'));
    writeFileSync(join(root,'src/service.py'),"def handler(patient_id):\n    print(patient_id)\n");
    git('add','.');git('-c','user.name=QA','-c','user.email=qa@example.invalid','commit','-qm','real committed source');
    execFileSync('python',['-m','veriops.projects','--registry',repositoryServer.registry,'add','progress-qa',root],{cwd:workspace});
    await page.goto(repositoryServer.base);
    await expect(page.getByLabel('Connected repository')).toHaveValue('progress-qa',{timeout:15000});
    await page.getByRole('button',{name:'Start compliance scan'}).click({timeout:15000});
    await expect(page.locator('.hero-result .status')).toHaveText('scanned',{timeout:15000});
    await expect(page.getByRole('progressbar',{name:'Completed audit milestones'})).toHaveAttribute('value','2',{timeout:15000});
    await expect(page.getByText('RED, candidate patch and GREEN gates are not applicable to read-only scans.')).toBeVisible();
    await page.getByRole('navigation',{name:'Main navigation'}).getByRole('button',{name:/Repository status/}).click({timeout:10000});
    await expect(page.getByRole('heading',{name:'All repositories'})).toBeVisible();
    await expect(page.getByRole('heading',{name:'progress-qa',exact:true})).toBeVisible();
    await expect(page.getByText('Scan complete — verification was not requested.')).toBeVisible({timeout:15000});
    await expect(page.getByRole('progressbar',{name:'Completed audit milestones'})).toHaveAttribute('value','2');
    await page.getByRole('button',{name:'Open repository'}).click();
    await expect(page.getByRole('heading',{name:'Audit pipeline'})).toBeVisible();
    await expect(page.getByRole('progressbar',{name:'Completed audit milestones'})).toHaveAttribute('value','2');
  }finally{rmSync(root,{recursive:true,force:true})}
});
