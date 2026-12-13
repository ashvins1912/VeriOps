import { test, expect } from './fixtures.js';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

test('start a real audit, inspect history and export verified evidence', async ({page,repositoryServer}) => {
  const errors = [];
  page.on('pageerror', error => errors.push(error.message));
  const workspace = fileURLToPath(new URL('../..', import.meta.url));
  const root = mkdtempSync(join(tmpdir(),'veriops-verified-'));
  const id = 'verified-'+Date.now();
  const target=join(root,'target');
  const recipe=execFileSync('python',[join(workspace,'tests/qa_checkout.py'),target],{encoding:'utf8'}).trim();
  execFileSync('python',['-m','veriops.projects','--registry',repositoryServer.registry,'add',id,target,'--recipe',recipe,'--trust-execution'],{cwd:workspace});
  try {
  await page.goto(repositoryServer.base);
  await page.getByLabel('Connected repository').selectOption(id);
  await expect(page.getByRole('heading', {name:'Overview', exact:true})).toBeVisible();
  const run = page.getByRole('button', {name:'Verify remediation'});
  await expect(run).toBeEnabled();
  const response = page.waitForResponse(r => r.url().endsWith('/api/runs') && r.request().method() === 'POST');
  await run.click();
  const started = await response;
  expect(started.status()).toBe(202);
  const record = await started.json();
  await expect(page.locator('.hero-result .status')).toHaveText('verified');
  await page.getByRole('button', {name:/Findings/}).click();
  await expect(page.getByRole('heading', {name:'Static review leads'})).toBeVisible();
  await expect(page.locator('.finding')).toHaveCount(0);
  await page.getByLabel('Audit phase').selectOption('after');
  await expect(page.locator('.finding')).toHaveCount(0);
  await page.getByRole('button', {name:/System map/}).click();
  await expect(page.getByRole('heading', {name:'API routes', exact:true})).toBeVisible();
  await expect(page.getByText('src/service.py', {exact:true})).toBeVisible();
  await page.getByRole('button', {name:/Audit history/}).click();
  await page.getByRole('row').filter({hasText:record.id.slice(0,8)}).getByRole('button', {name:'Inspect'}).click();
  await expect(page.getByRole('heading', {name:'Verified source diff'})).toBeVisible();
  const patch = page.getByRole('button', {name:'Download verified patch'});
  await expect(patch).toBeEnabled();
  const [download] = await Promise.all([page.waitForEvent('download'), patch.click()]);
  expect(download.suggestedFilename()).toBe('verified.patch');
  expect(await download.failure()).toBeNull();
  expect(errors).toEqual([]);
  } finally {rmSync(root,{recursive:true,force:true});}
});

test('connect and scan an actual second Git repository in the browser', async ({page,repositoryServer}) => {
  const root = mkdtempSync(join(tmpdir(),'veriops-e2e-'));
  const workspace = fileURLToPath(new URL('../..', import.meta.url));
  const id = 'repo-e2e-'+Date.now();
  const git = (...args) => execFileSync('git',['-C',root,...args]);
  try {
    git('init','-q');
    writeFileSync(join(root,'server.js'),'router.get("/actual-orders", handler);\n');
    writeFileSync(join(root,'schema.sql'),'CREATE TABLE actual_orders (id INT);\n');
    git('add','.');git('-c','user.name=CI','-c','user.email=ci@example.invalid','commit','-qm','real source');
    execFileSync('python',['-m','veriops.projects','--registry',repositoryServer.registry,'add',id,root],{cwd:workspace});
    await page.goto(repositoryServer.base);
    await page.getByLabel('Connected repository').selectOption(id);
    await expect(page.getByRole('button',{name:'Verify remediation'})).toBeDisabled();
    await page.getByRole('button',{name:'Scan repository'}).click();
    await expect(page.locator('.hero-result .status')).toHaveText('scanned');
    await page.getByRole('button',{name:/System map/}).click();
    await expect(page.getByText('/actual-orders',{exact:true})).toBeVisible();
    await expect(page.getByText('actual_orders',{exact:true})).toBeVisible();
    await page.getByRole('button',{name:/Audit history/}).click();
    await page.getByRole('button',{name:'Inspect'}).first().click();
    await expect(page.getByRole('button',{name:'Download verified patch'})).toBeDisabled();
    const [download] = await Promise.all([page.waitForEvent('download'),page.getByRole('button',{name:'Export Markdown report'}).click()]);
    expect(download.suggestedFilename()).toBe('VERIOPS_REPORT.md');
  } finally {rmSync(root,{recursive:true,force:true});}
});


test('compliance and diff sandbox use live policy API and actual source', async ({page,repositoryServer}) => {
  const root=mkdtempSync(join(tmpdir(),'veriops-policy-'));
  const workspace=fileURLToPath(new URL('../..',import.meta.url));
  const id='policy-'+Date.now();
  const git=(...args)=>execFileSync('git',['-C',root,...args],{encoding:'utf8'});
  try {
    git('init','-q');
    const fs=await import('node:fs');
    fs.mkdirSync(join(root,'src'));
    const path=join(root,'src','service.py');
    writeFileSync(path,"def status(ssn):\n    logger.info(ssn)\n    return True\n");
    git('add','.');git('-c','user.name=CI','-c','user.email=ci@example.invalid','commit','-qm','actual source');
    writeFileSync(path,"def status(ssn):\n    logger.info(ssn)\n    print(ssn)\n    return True\n");
    const diff=git('diff');
    git('restore','src/service.py');
    execFileSync('python',['-m','veriops.projects','--registry',repositoryServer.registry,'add',id,root],{cwd:workspace});
    await page.goto(repositoryServer.base);
    await page.getByLabel('Connected repository').selectOption(id);
    await page.getByRole('button',{name:/Compliance/}).click();
    await page.getByRole('heading',{name:'Compliance & Policy Violations'}).waitFor();
    await expect(page.getByText('PHI_LOG',{exact:true})).toBeVisible();
    await page.getByLabel('Policy severity').selectOption('HIGH');
    await expect(page.getByText('PHI_LOG',{exact:true})).toBeVisible();
    await page.getByRole('button',{name:/Diff Guardrail Sandbox/}).click();
    await page.getByLabel('Candidate unified diff').fill(diff);
    await page.getByRole('button',{name:'Audit candidate diff'}).click();
    await expect(page.getByRole('heading',{name:'Guardrail result'})).toBeVisible();
    await expect(page.getByText('HIGH · PHI_LOG',{exact:true})).toBeVisible();
    assertNoMutation();
    function assertNoMutation(){if(git('status','--porcelain').trim())throw new Error('Live checkout mutated');}
  } finally {rmSync(root,{recursive:true,force:true});}
});
