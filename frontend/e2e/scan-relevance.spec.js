import {test,expect} from './fixtures.js';
import {execFileSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {mkdtempSync,mkdirSync,writeFileSync,rmSync,readFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';

test('real defect scan filters findings and a ranked selection opens revision-bound diff audit',async({page,repositoryServer})=>{
 const root=mkdtempSync(join(tmpdir(),'veriops-ranked-'));
 const workspace=fileURLToPath(new URL('../..',import.meta.url));
 const git=(...args)=>execFileSync('git',['-C',root,...args],{encoding:'utf8'}).trim();
 const id='ranking-fixture';
 try {
   git('init','-q');mkdirSync(join(root,'src'));
   const file=join(root,'src/a.py');
   writeFileSync(file,'def f(items=[]):\n    items.append(7)\n    return items\n');
   writeFileSync(join(root,'src/b.ts'),'// null.fake\nconst broken = null.real;\n');
   git('add','.');git('-c','user.name=QA','-c','user.email=qa@example.invalid','commit','-qm','fixture');
   const revision=git('rev-parse','HEAD');
   const original=readFileSync(file,'utf8');
   writeFileSync(file,'def f(items=None):\n    items = [] if items is None else items\n    items.append(7)\n    return items\n');
   const patch=execFileSync('git',['-C',root,'diff'],{encoding:'utf8'});
   git('restore','src/a.py');
   execFileSync('python',['-m','veriops.projects','--registry',repositoryServer.registry,'add',id,root,'--trust-execution'],{cwd:workspace});
   await page.goto(repositoryServer.base);
   await page.getByLabel('Connected repository').selectOption(id);
   await page.getByRole('button',{name:'Scan repository'}).click();
   await expect(page.locator('.hero-result .status')).toHaveText('scanned');
   await page.getByRole('navigation',{name:'Main navigation'}).getByRole('button',{name:'Workspace & QA Lab'}).click();
   await page.getByLabel('Audit type').selectOption('defects');
   await page.getByRole('button',{name:'Run Static defect diagnosis'}).click();
   await expect(page.getByText('2 of 2 review leads',{exact:true})).toBeVisible();
   await expect(page.getByRole('region',{name:'QA evidence validation'})).toContainText('Contract validated');
   const exported=page.waitForEvent('download');
   await page.getByRole('button',{name:'Export unique review findings'}).click();
   const download=await exported;
   const output=JSON.parse(readFileSync(await download.path(),'utf8'));
   expect(output.source_report_sha256).toMatch(/^[a-f0-9]{64}$/);
   expect(output.groups[0].findings).toHaveLength(2);
   await page.getByLabel('Rule filter').selectOption('DEF-002');
   await expect(page.getByText('1 of 2 review leads',{exact:true})).toBeVisible();
   await expect(page.getByText('src/b.ts:2:16',{exact:true})).toBeVisible();
   await page.getByLabel('Search QA findings').fill('not-a-match');
   await expect(page.getByText('0 of 2 review leads',{exact:true})).toBeVisible();

   // Inject only the scoped candidate response to test UI handoff; this
   // fixture does not assert actual runtime repair verification.
   const sha=createHash('sha256').update(patch).digest('hex');
   const row={revision,defect_id:'synthetic-defect',candidate_id:'branch',patch_sha256:sha,lines_changed:4,duplicate_leads:0,rank:1,evidence_level:'scoped_reproduction'};
   await page.route('**/api/audit/auto-heal',r=>r.fulfill({json:{revision,status:'verified_scoped',patch_sha256:sha,ranking:{ranked:[row],rejected:[{candidate_id:'blocked',reasons:['green']}],winner:row,methodology:'Synthetic UI fixture'},selectable_candidates:[{...row,file:'src/a.py',patch,original_probe_replay:{fixture:true}}]}}));
   await page.getByLabel('Audit type').selectOption('auto-heal');
   await page.getByLabel('I authorize isolated testing of the current reviewed source.').check();
   await page.getByRole('button',{name:'Run Scoped zero-test repair'}).click();
   await page.getByRole('radio',{name:/Rank 1/}).check();
   await expect(page.getByRole('heading',{name:'Selected candidate evidence'})).toBeVisible();
   await page.getByRole('button',{name:'Audit selected patch'}).click();
   await expect(page.getByLabel('Candidate unified diff')).toHaveValue(patch);
   await expect(page.getByText('Selected candidate revision:',{exact:false})).toBeVisible();
   const submitted=page.waitForRequest(r=>r.url().endsWith('/api/guardrail/audit-diff')&&r.method()==='POST');
   await page.getByRole('button',{name:'Audit candidate diff'}).click();
   expect((await submitted).postDataJSON().expected_revision).toBe(revision);
   await expect(page.getByRole('heading',{name:'Guardrail result'})).toBeVisible();
   expect(readFileSync(file,'utf8')).toBe(original);
   expect(git('status','--porcelain')).toBe('');
 }finally{rmSync(root,{recursive:true,force:true})}
});


test('deep-system real QA route displays bounded evidence and exact scoped repair handoff',async({page,repositoryServer})=>{
 const root=mkdtempSync(join(tmpdir(),'veriops-deep-ui-'));
 const workspace=fileURLToPath(new URL('../..',import.meta.url));
 const git=(...args)=>execFileSync('git',['-C',root,...args],{encoding:'utf8'}).trim();
 const id='deep-system-fixture';
 try{
  git('init','-q');mkdirSync(join(root,'src'));
  writeFileSync(join(root,'src/a.py'),'def f(items=[]):\n    items.append(7)\n    return items\n');
  git('add','.');git('-c','user.name=QA','-c','user.email=qa@example.invalid','commit','-qm','fixture');
  const revision=git('rev-parse','HEAD');
  execFileSync('python',['-m','veriops.projects','--registry',repositoryServer.registry,'add',id,root,'--trust-execution'],{cwd:workspace});
  await page.goto(repositoryServer.base);
  await page.getByLabel('Connected repository').selectOption(id);
  await page.getByRole('navigation',{name:'Main navigation'}).getByRole('button',{name:'Workspace & QA Lab'}).click();
  await page.getByLabel('Audit type').selectOption('deep-system');
  const errors=[];page.on('pageerror',e=>errors.push(e.message));
  const response=page.waitForResponse(r=>r.url().endsWith('/api/audit/deep-system')&&r.request().method()==='POST');
  await page.getByRole('button',{name:'Run Deep system analysis'}).click();
  const reply=await response;expect(reply.status(),await reply.text()).toBe(200);
  expect((await reply.json()).qa_validation.validation_status).toBe('CONTRACT_VALIDATED');
  await expect(page.getByRole('region',{name:'Deep system evidence'})).toBeVisible({timeout:10000});
  expect(errors).toEqual([]);
  await expect(page.getByText('DSA_MUTABLE_LIST_DEFAULT',{exact:true})).toBeVisible();
  await page.getByRole('button',{name:'Choose scoped repair candidate'}).click();
  await expect(page.getByLabel('Audit type')).toHaveValue('auto-heal');
  await expect(page.getByText('Selected finding:',{exact:false})).toContainText(revision);
  await expect(page.getByLabel('I authorize isolated testing of the current reviewed source.')).not.toBeChecked();
  expect(git('status','--porcelain')).toBe('');
 }finally{rmSync(root,{recursive:true,force:true})}
});
