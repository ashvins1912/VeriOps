import assert from 'node:assert/strict';
import { chromium } from 'playwright';
const browser=await chromium.launch({headless:true});
try {
  const page=await browser.newPage();
  const errors=[];
  page.on('pageerror',err=>errors.push(err.message));
  const login=async token=>{
    await page.getByLabel('Access token',{exact:true}).fill(token);
    await page.getByRole('button',{name:'Sign in',exact:true}).click();
    await page.getByRole('heading',{name:'Overview',exact:true}).waitFor();
  };
  const nav=async name=>page.getByRole('navigation',{name:'Workspace navigation'}).getByRole('button',{name:new RegExp(name+'$')}).click();
  const logout=async()=>{await page.getByRole('button',{name:'Sign out',exact:true}).click();await page.getByRole('heading',{name:'Sign in to VeriOps'}).waitFor()};
  await page.goto(process.env.VERIOPS_API_URL+'/enterprise');
  await page.getByLabel('Access token',{exact:true}).fill('invalid');
  await page.getByRole('button',{name:'Sign in',exact:true}).click();
  await page.getByRole('alert').waitFor();
  await login(process.env.VERIOPS_QA_ADMIN_TOKEN);
  await nav('Access management');
  await page.getByRole('heading',{name:'Tenant credentials'}).waitFor();
  await page.getByRole('button',{name:'Issue access token'}).click();
  await page.getByLabel('Issued token').waitFor();
  assert.ok((await page.getByLabel('Issued token').inputValue()).length>=32);
  await page.getByRole('button',{name:'Hide token permanently'}).click();
  await nav('Projects');
  await page.getByRole('heading',{name:'Import project'}).waitFor();
  await logout();
  for(const token of [process.env.VERIOPS_API_TOKEN,process.env.VERIOPS_QA_QA_TOKEN]){
    await login(token);await nav('Projects');
    assert.equal(await page.getByRole('heading',{name:'Import project'}).count(),0);
    await page.getByLabel('Repository',{exact:true}).selectOption(process.env.VERIOPS_QA_PROJECT);
    assert.equal(await page.getByLabel('Immutable commit SHA').inputValue(),process.env.VERIOPS_QA_REVISION);
    await page.getByRole('button',{name:'Queue repository scan'}).click();
    await page.getByText('Run queued. A configured worker will process it.').waitFor();
    await nav('Evidence');
    await page.getByRole('heading',{name:'Audit evidence'}).waitFor();
    await page.getByText(process.env.VERIOPS_QA_REVISION,{exact:true}).waitFor();
    await logout();
  }
  await login(process.env.VERIOPS_QA_VIEWER_TOKEN);await nav('Projects');
  await page.getByLabel('Repository',{exact:true}).selectOption(process.env.VERIOPS_QA_PROJECT);
  assert.equal(await page.getByRole('button',{name:'Queue repository scan'}).count(),0);
  assert.equal(await page.getByRole('button',{name:'Queue candidate verification'}).count(),0);
  await nav('Audit runs');
  assert.equal(await page.getByRole('button',{name:'Cancel',exact:true}).count(),0);
  await logout();
  assert.deepEqual(errors,[]);
  console.log('Enterprise four-role dashboard QA passed (live PostgreSQL-backed API).');
} finally {await browser.close()}
