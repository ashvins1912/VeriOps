import assert from 'node:assert/strict';
import { chromium } from 'playwright';
const browser=await chromium.launch({headless:true});
try {
  const page=await browser.newPage();
  const errors=[];
  page.on('pageerror',err=>errors.push(err.message));
  await page.goto(process.env.VERIOPS_API_URL+'/enterprise');
  await page.getByLabel('API token',{exact:true}).fill(process.env.VERIOPS_API_TOKEN);
  await page.getByRole('button',{name:'Connect',exact:true}).click();
  await page.getByLabel('Repository',{exact:true}).selectOption(process.env.VERIOPS_QA_PROJECT);
  assert.equal(await page.getByLabel('Immutable commit SHA').inputValue(),process.env.VERIOPS_QA_REVISION);
  await page.getByRole('button',{name:'Queue repository scan'}).click();
  await page.getByRole('heading',{name:'Audit evidence'}).waitFor();
  await page.getByText(process.env.VERIOPS_QA_REVISION,{exact:true}).waitFor();
  assert.deepEqual(errors,[]);
  console.log('Enterprise dashboard QA passed (live PostgreSQL-backed API).');
} finally {
  await browser.close();
}
