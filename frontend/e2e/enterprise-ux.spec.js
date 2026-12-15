import {test,expect} from './fixtures.js';
import {createHash} from 'node:crypto';
import {writeFileSync,mkdirSync} from 'node:fs';
import {join} from 'node:path';

const SHA='a'.repeat(40),TOKEN='synthetic-browser-token-not-a-real-credential';
const project={id:'fixture-project',name:'Synthetic order service',revision:SHA};
const runs=Array.from({length:200},(_,i)=>({id:'fixture-run-'+String(i).padStart(3,'0'),project_id:project.id,revision:SHA,kind:'scan',status:'scanned',created_at:'2026-01-01T00:00:00Z'}));
const findings=Array.from({length:5000},(_,i)=>({rule:'SYNTHETIC',summary:'Synthetic review lead '+String(i).padStart(4,'0')+' — generated browser workload only',file:'src/synthetic_'+i+'.py',line:i+1}));
const result={revision:SHA,scanned_files:5000,coverage:'Synthetic browser response; not an actual scan.',findings,routes:[],database_models:[]};
const role={tenant_id:'synthetic-ux',role:'qa',permissions:['read','scan','candidate','cancel','qa_lab'],import_enabled:false,remote_import_enabled:false};

async function fixture(page,base,{sso=false}={}){
 const origin=new URL(base).origin,index=await (await page.request.get(base)).text();
 const state={revoked:false,unavailable:false,exchange:0,challenge:null,approval:false,approvalError:false};
 const reply=(route,body,status=200)=>route.fulfill({status,contentType:'application/json',body:JSON.stringify(body)});
 await page.route(url=>url.origin===origin&&url.pathname==='/enterprise',route=>route.fulfill({status:200,contentType:'text/html',body:index}));
 await page.route(origin+'/v1/**',async route=>{
  const path=new URL(route.request().url()).pathname;
  if(path==='/v1/sso/config')return reply(route,sso?{enabled:true,authorization_endpoint:origin+'/synthetic-idp/authorize',token_endpoint:origin+'/synthetic-idp/token',client_id:'synthetic-public',redirect_uri:origin+'/enterprise',scope:'openid veriops'}:{enabled:false});
  if(state.revoked||route.request().headers().authorization!=='Bearer '+TOKEN)return reply(route,{detail:'Invalid credential.'},401);
  if(state.unavailable)return reply(route,{detail:'Synthetic service interruption.'},503);
  if(path==='/v1/me')return reply(route,role);
  if(path==='/v1/projects')return reply(route,[project]);
  if(path==='/v1/runs')return reply(route,runs);
  if(path==='/v1/events')return reply(route,[]);
  if(path.endsWith('/approval'))return state.approvalError?reply(route,{detail:'Approval service unavailable.'},503):reply(route,{enabled:true,approved:state.approval});
  if(path.startsWith('/v1/runs/')){const run=runs.find(r=>path.endsWith('/'+r.id));return run?reply(route,{...run,result}):reply(route,{detail:'Not found.'},404)}
  return reply(route,{detail:'Unexpected synthetic endpoint.'},404);
 });
 await page.route(origin+'/synthetic-idp/**',async route=>{
  const u=new URL(route.request().url());
  if(u.pathname.endsWith('/authorize')){
   expect(u.searchParams.get('code_challenge_method')).toBe('S256');
   expect(u.searchParams.get('response_type')).toBe('code');
   state.challenge=u.searchParams.get('code_challenge');
   // Playwright only intercepts the first request in a redirect chain.
   // Navigate from a synthetic IdP document so the callback is intercepted as a new request.
   const callback=origin+'/enterprise?'+new URLSearchParams({code:'synthetic-code',state:u.searchParams.get('state')});
   return route.fulfill({status:200,contentType:'text/html',body:'<!doctype html><script>location.replace('+JSON.stringify(callback)+')</script>'});
  }
  const params=new URLSearchParams(route.request().postData());
  expect(params.get('grant_type')).toBe('authorization_code');
  expect(params.get('code')).toBe('synthetic-code');
  expect(createHash('sha256').update(params.get('code_verifier')).digest('base64url')).toBe(state.challenge);
  state.exchange++;
  return reply(route,{access_token:TOKEN,token_type:'Bearer'});
 });
 return {origin,state};
}
async function login(page,origin){
 await page.goto(origin+'/enterprise');
 await page.getByLabel('Access token',{exact:true}).fill(TOKEN);
 await page.getByRole('button',{name:'Sign in',exact:true}).click();
 await expect(page.getByRole('heading',{name:'Overview',exact:true})).toBeVisible();
}
const nav=(page,name)=>page.getByRole('navigation',{name:'Workspace navigation'}).getByRole('button',{name,exact:true}).click();
async function reflow(page){const widths=await page.evaluate(()=>({doc:document.documentElement.scrollWidth,view:innerWidth}));expect(widths.doc).toBeLessThanOrEqual(widths.view+1)}
async function contrast(page,locator){
 const ratio=await locator.evaluate(el=>{const s=getComputedStyle(el);const lum=v=>{const a=v.match(/[\d.]+/g).slice(0,3).map(Number).map(x=>x/255).map(x=>x<=.04045?x/12.92:((x+.055)/1.055)**2.4);return .2126*a[0]+.7152*a[1]+.0722*a[2]};const a=lum(s.color),b=lum(s.backgroundColor);return (Math.max(a,b)+.05)/(Math.min(a,b)+.05)});
 expect(ratio).toBeGreaterThanOrEqual(4.5);return ratio
}

test('large enterprise evidence: bounded DOM, complete export, stale recovery and device evidence',async({page,repositoryServer},testInfo)=>{
 const {origin,state}=await fixture(page,repositoryServer.base);
 const evidence=process.env.VERIOPS_UX_EVIDENCE||testInfo.outputPath('ux-evidence');
 mkdirSync(evidence,{recursive:true});
 const errors=[];page.on('pageerror',e=>errors.push(e.message));
 await page.setViewportSize({width:1280,height:800});
 await page.goto(origin+'/enterprise');
 await page.screenshot({path:join(evidence,'enterprise-login-desktop.png')});
 const ratio=await contrast(page,page.getByRole('button',{name:'Sign in',exact:true}));
 await login(page,origin);
 await nav(page,'Audit runs');
 await expect(page.getByRole('row')).toHaveCount(26);
 await expect(page.getByRole('group',{name:'runs pagination'})).toContainText('1–25 of 200 runs');
 await page.getByRole('button',{name:'Next runs page'}).click();
 await expect(page.getByRole('group',{name:'runs pagination'})).toContainText('26–50');
 await page.getByLabel('Search runs',{exact:true}).fill('fixture-run-199');
 await expect(page.getByRole('row')).toHaveCount(2);
 const start=Date.now();
 await page.getByRole('button',{name:'Inspect',exact:true}).click();
 await expect(page.locator('.finding')).toHaveCount(25);
 const firstRenderMs=Date.now()-start;
 expect(firstRenderMs).toBeLessThan(10000);
 await expect(page.getByRole('group',{name:'review leads pagination'})).toContainText('1–25 of 5000');
 await page.getByRole('button',{name:'Next review leads page'}).click();
 await expect(page.getByRole('group',{name:'review leads pagination'})).toContainText('26–50');
 await expect(page.getByText('Synthetic review lead 0025',{exact:false})).toBeVisible();
 const filterStart=Date.now();
 await page.getByLabel('Search review leads',{exact:true}).fill('4999');
 await expect(page.locator('.finding')).toHaveCount(1);
 await expect(page.getByText('Synthetic review lead 4999',{exact:false})).toBeVisible();
 const filterMs=Date.now()-filterStart;expect(filterMs).toBeLessThan(5000);
 await expect(page.getByLabel('Evidence preview')).toHaveCount(0);
 await page.getByText('Full source inventory and policy evidence',{exact:true}).click();
 await expect(page.getByText('Preview limited to 100,000 characters.',{exact:false})).toBeVisible();
 expect((await page.getByLabel('Evidence preview').textContent()).length).toBeLessThanOrEqual(100000);
 const [download]=await Promise.all([page.waitForEvent('download'),page.getByRole('button',{name:'Download full JSON',exact:true}).click()]);
 const stream=await download.createReadStream();const chunks=[];for await(const chunk of stream)chunks.push(chunk);
 assertExport(JSON.parse(Buffer.concat(chunks).toString()));
 await page.getByText('Full source inventory and policy evidence',{exact:true}).click();
 await page.getByLabel('Search review leads',{exact:true}).fill('');
 await expect(page.locator('.finding')).toHaveCount(25);
 await page.screenshot({path:join(evidence,'enterprise-evidence-desktop.png')});
 for(const width of [1024,768,390,320]){
  await page.setViewportSize({width,height:844});await reflow(page);
  if(width===390)await page.screenshot({path:join(evidence,'enterprise-evidence-mobile.png')});
 }
 state.unavailable=true;
 await page.getByRole('button',{name:'Refresh workspace'}).click();
 await expect(page.getByText('Connection interrupted.',{exact:false})).toBeVisible();
 await expect(page.getByText('Evidence refresh failed.',{exact:false})).toBeVisible();
 state.unavailable=false;
 await page.getByRole('button',{name:'Refresh workspace'}).click();
 await expect(page.getByText('Connection interrupted.',{exact:false})).toHaveCount(0);
 await expect(page.getByText('Evidence refresh failed.',{exact:false})).toHaveCount(0);
 state.revoked=true;await page.getByRole('button',{name:'Refresh workspace'}).click();
 await expect(page.getByRole('heading',{name:'Sign in to VeriOps'})).toBeVisible();
 await expect(page.getByText('Session expired or revoked.',{exact:false})).toBeVisible();
 expect(errors).toEqual([]);
 writeFileSync(join(evidence,'large-evidence-metrics.json'),JSON.stringify({scope:'Synthetic intercepted enterprise UI responses; not backend throughput or user study',runs:200,findings:5000,maxRenderedFindings:25,firstRenderMs,filterMs,signInContrastRatio:ratio,viewportWidths:[1280,1024,768,390,320],fullExportFindings:5000,staleRecovery:true,revocation:true},null,2));
});
function assertExport(data){expect(data.findings).toHaveLength(5000);expect(data.findings[4999].file).toBe('src/synthetic_4999.py')}

test('synthetic browser PKCE round trip and mismatched state rejection',async({page,repositoryServer})=>{
 const {origin,state}=await fixture(page,repositoryServer.base,{sso:true});
 await page.goto(origin+'/enterprise');
 await page.getByRole('button',{name:'Continue with single sign-on'}).click();
 await expect(page.getByRole('heading',{name:'Overview',exact:true})).toBeVisible();
 expect(state.exchange).toBe(1);
 expect(new URL(page.url()).search).toBe('');
 expect(await page.evaluate(()=>sessionStorage.getItem('veriops-pkce-request'))).toBeNull();
 expect(await page.evaluate(()=>JSON.stringify({...sessionStorage,...localStorage}))).not.toContain(TOKEN);
 await page.getByRole('button',{name:'Sign out',exact:true}).click();
 await page.evaluate(()=>sessionStorage.setItem('veriops-pkce-request',JSON.stringify({state:'correct',verifier:'a'.repeat(43),created:Date.now(),client:'synthetic-public',redirect:location.origin+'/enterprise'})));
 await page.goto(origin+'/enterprise?code=synthetic-code&state=wrong');
 await expect(page.getByRole('alert')).toContainText('Single sign-on failed');
 expect(state.exchange).toBe(1);expect(new URL(page.url()).search).toBe('');
 expect(await page.evaluate(()=>sessionStorage.getItem('veriops-pkce-request'))).toBeNull();
});


test('candidate confirmation is cleared when approval becomes unavailable',async({page,repositoryServer})=>{
 const {origin,state}=await fixture(page,repositoryServer.base);
 state.approval=true;
 await login(page,origin);
 await nav(page,'Projects');
 await page.getByLabel('Repository',{exact:true}).selectOption(project.id);
 const confirm=page.getByLabel('Run only in the approved isolated verification environment');
 const queue=page.getByRole('button',{name:'Queue candidate verification'});
 await expect(confirm).toBeEnabled();
 await confirm.check();
 await expect(queue).toBeEnabled();
 state.approvalError=true;
 await expect(queue).toBeDisabled({timeout:10000});
 await expect(confirm).not.toBeChecked();
 state.approvalError=false;
 await expect(confirm).toBeEnabled({timeout:10000});
 await expect(queue).toBeDisabled();
});

test('QA supply-chain operation exposes optional base revision',async({page,repositoryServer})=>{
 const {origin}=await fixture(page,repositoryServer.base);
 await login(page,origin);
 await nav(page,'QA Lab');
 await page.getByLabel('QA operation').selectOption('supply-chain');
 await expect(page.getByLabel('Base commit',{exact:true})).toBeVisible();
 await expect(page.getByLabel('Base commit',{exact:true})).not.toHaveAttribute('required','');
 await page.getByLabel('Base commit',{exact:true}).fill('b'.repeat(40));
 await page.getByLabel('QA operation').selectOption('impact-analysis');
 await expect(page.getByLabel('Base commit',{exact:true})).toHaveValue('');
 await expect(page.getByLabel('Base commit',{exact:true})).toHaveAttribute('required','');
});


test('submissions work without crypto.randomUUID and preserve retry identity',async({page,repositoryServer})=>{
 const {origin,state}=await fixture(page,repositoryServer.base);
 await page.addInitScript(()=>Object.defineProperty(globalThis.crypto,'randomUUID',{value:undefined,configurable:true}));
 const submitted=[];
 const uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
 let first=true;
 const accept=async route=>{
  if(route.request().method()!=='POST')return route.fallback();
  const key=route.request().headers()['idempotency-key'];
  submitted.push({path:new URL(route.request().url()).pathname,key});
  expect(key).toMatch(uuid);
  if(first){first=false;return route.fulfill({status:503,contentType:'application/json',body:JSON.stringify({detail:'Synthetic lost response.'})})}
  return route.fulfill({status:202,contentType:'application/json',body:JSON.stringify({id:runs[0].id})});
 };
 for(const path of ['/v1/runs','/v1/qa-runs','/v1/candidate-runs'])await page.route(origin+path,accept);
 state.approval=true;
 await login(page,origin);
 expect(await page.evaluate(()=>typeof globalThis.crypto.randomUUID)).toBe('undefined');
 await nav(page,'Projects');
 await page.getByLabel('Repository',{exact:true}).selectOption(project.id);
 const scan=page.getByRole('button',{name:'Queue repository scan'});
 await scan.click();
 await expect(page.getByRole('alert')).toContainText('Synthetic lost response.');
 await scan.click();
 await expect(page.getByText('Run queued. A configured worker will process it.',{exact:true})).toBeVisible();
 expect(submitted[0].key).toBe(submitted[1].key);
 await nav(page,'QA Lab');
 await page.getByLabel('QA repository').selectOption(project.id);
 await page.getByRole('button',{name:'Run QA analysis',exact:true}).click();
 await expect(page.getByText('QA run queued. A configured worker will process it.',{exact:true})).toBeVisible();
 await nav(page,'Projects');
 await page.getByLabel('Repository',{exact:true}).selectOption(project.id);
 const confirm=page.getByLabel('Run only in the approved isolated verification environment');
 await expect(confirm).toBeEnabled();
 await confirm.check();
 await page.getByRole('button',{name:'Queue candidate verification'}).click();
 await expect(page.getByText('Run queued. A configured worker will process it.',{exact:true})).toBeVisible();
 expect(submitted.map(x=>x.path)).toEqual(['/v1/runs','/v1/runs','/v1/qa-runs','/v1/candidate-runs']);
 expect(new Set(submitted.map(x=>x.key)).size).toBe(3);
});


test('enterprise QA unique export preserves distinct evidence and rejects count drift',async({page,repositoryServer})=>{
 const {origin}=await fixture(page,repositoryServer.base);
 const run={...runs[0],kind:'qa',operation:'defects'};
 const finding={rule_id:'DEF-002',file:'src/a.py',line:2,column:1};
 const native={revision:SHA,findings:[finding,{...finding},{...finding,column:8}],coverage_details:{}};
 const validation={validation_status:'CONTRACT_VALIDATED',coverage_status:'BOUNDED_REVIEW_ONLY',
  operation:'defects',scope:'COMMITTED_SOURCE',observed_at:'2026-01-01T00:00:00Z',
  observed_revision:SHA,requested_revision:SHA,limitations:'Synthetic UI regression only.',
  report_sha256:'b'.repeat(64),validation_sha256:'c'.repeat(64),required_fields:['findings'],
  result_quality:{input_observations:3,unique_observations:2,duplicate_observations:1},
  record_counts:{findings:3}};
 const reply=(route,body)=>route.fulfill({status:200,contentType:'application/json',body:JSON.stringify(body)});
 await page.route(origin+'/v1/runs',route=>reply(route,[run]));
 await page.route(origin+'/v1/runs/'+run.id,route=>reply(route,{...run,result:native,qa_validation:validation}));
 await login(page,origin);
 await nav(page,'Audit runs');
 await page.getByRole('button',{name:'Inspect',exact:true}).click();
 const button=page.getByRole('button',{name:'Export unique review findings'});
 await expect(button).toBeVisible();
 const [download]=await Promise.all([page.waitForEvent('download'),button.click()]);
 const stream=await download.createReadStream();const chunks=[];for await(const chunk of stream)chunks.push(chunk);
 const exported=JSON.parse(Buffer.concat(chunks).toString());
 expect(exported.groups[0].findings.map(f=>f.column)).toEqual([1,8]);
 expect(exported.groups[0].input_observations).toBe(3);
 expect(exported.groups[0].duplicate_observations_removed).toBe(1);
 expect(exported.production_approved).toBe(false);
 validation.result_quality.unique_observations=3;
 await page.getByRole('button',{name:'Refresh workspace'}).click();
 await expect(page.getByText('Unique review export unavailable:',{exact:false})).toBeVisible();
 await expect(button).toHaveCount(0);
 await expect(page.getByRole('button',{name:'Export evidence',exact:true})).toBeVisible();
});


for(const who of ['admin','qa','operator','viewer']){
 test('enterprise scoped finding selection '+who,async({page,repositoryServer})=>{
  const {origin,state}=await fixture(page,repositoryServer.base);
  const run={...runs[0],id:'d'.repeat(32),kind:'qa',operation:'deep-system'};
  const selected='b'.repeat(64);
  const native={revision:SHA,findings:[{finding_id:'a'.repeat(64),rule_id:'DSA_MUTABLE_LIST_DEFAULT',message:'First fixture',location:{file:'src/a.py',line:1},remediation_handoff:{target:'1'.repeat(64),revision:SHA}},
    {finding_id:selected,rule_id:'DSA_MUTABLE_LIST_DEFAULT',message:'Second fixture',location:{file:'src/b.py',line:1},remediation_handoff:{target:'2'.repeat(64),revision:SHA}}],integration_checks:[],coverage:[],graph_counts:{files:2,nodes:10,edges:8}};
  const validation={validation_status:'CONTRACT_VALIDATED',coverage_status:'PARTIAL',operation:'deep-system',scope:'COMMITTED_SOURCE',observed_at:'2026-01-01T00:00:00Z',observed_revision:SHA,required_fields:['findings']};
  const reply=(route,body,status=200)=>route.fulfill({status,contentType:'application/json',body:JSON.stringify(body)});
  await page.route(origin+'/v1/me',route=>reply(route,{...role,role:who,permissions:who==='viewer'?['read']:who==='admin'?[...role.permissions,'import','manage_keys']:role.permissions}));
  await page.route(origin+'/v1/admin/keys',route=>reply(route,[]));
  await page.route(origin+'/v1/runs',route=>reply(route,[run]));
  await page.route(origin+'/v1/runs/'+run.id,route=>reply(route,{...run,result:native,qa_validation:validation}));
  const sent=[];
  await page.route(origin+'/v1/candidate-runs',route=>{sent.push(route.request().postDataJSON());return reply(route,{id:run.id,kind:'candidate',status:'queued'},202)});
  await login(page,origin);
  await nav(page,'Audit runs');
  await page.getByRole('button',{name:'Inspect',exact:true}).click();
  await expect(page.getByRole('region',{name:'Deep system evidence'})).toBeVisible();
  const select=page.getByRole('button',{name:'Choose scoped repair candidate'});
  if(who==='viewer'){await expect(select).toHaveCount(0);expect(sent).toEqual([]);return}
  await expect(select).toHaveCount(2);
  state.approval=true;
  await select.nth(1).click();
  await expect(page.getByText('Selected finding:',{exact:false})).toContainText('src/b.py');
  const queue=page.getByRole('button',{name:'Queue candidate verification'});
  await expect(queue).toBeDisabled();
  const consent=page.getByLabel('Run only in the approved isolated verification environment');
  await expect(consent).toBeEnabled();
  await consent.check();
  await expect(queue).toBeEnabled();
  await queue.click();
  expect(sent).toEqual([{project_id:project.id,revision:SHA,source_run_id:run.id,finding_id:selected,confirm_isolated:true}]);
 });
}


for(const who of ['admin','qa','operator','viewer']){
 test('enterprise deep workspace queue '+who,async({page,repositoryServer})=>{
  const {origin}=await fixture(page,repositoryServer.base);
  const peer={id:'b'.repeat(32),name:'Synthetic provider',revision:'c'.repeat(40)};
  const client={...project,id:'a'.repeat(32)};
  const group={id:'e'.repeat(32),name:'Synthetic fullstack',version:3,project_ids:[client.id,peer.id]};
  const reply=(route,body,status=200)=>route.fulfill({status,contentType:'application/json',body:JSON.stringify(body)});
  await page.route(origin+'/v1/me',route=>reply(route,{...role,role:who,permissions:who==='viewer'?['read']:who==='admin'?[...role.permissions,'import','manage_keys']:role.permissions}));
  await page.route(origin+'/v1/admin/keys',route=>reply(route,[]));
  await page.route(origin+'/v1/projects',route=>reply(route,[client,peer]));
  await page.route(origin+'/v1/workspaces',route=>reply(route,[group]));
  const sent=[];
  await page.route(origin+'/v1/workspaces/'+group.id+'/deep-runs',route=>{sent.push(route.request().postDataJSON());expect(route.request().headers()['idempotency-key']).toBeTruthy();return reply(route,{id:'d'.repeat(32),kind:'qa',operation:'deep-workspace',status:'queued'},202)});
  await login(page,origin);await nav(page,'Workspaces');
  await expect(page.getByRole('heading',{name:group.name})).toBeVisible();
  const queue=page.getByRole('button',{name:'Run deep workspace integration'});
  if(who==='viewer'){await expect(queue).toHaveCount(0);expect(sent).toEqual([]);return}
  await expect(queue).toBeEnabled();await queue.click();
  await expect.poll(()=>sent.length).toBe(1);
  expect(sent).toEqual([{version:3,revisions:{[client.id]:SHA,[peer.id]:peer.revision}}]);
 });
}


test('enterprise reviewed runtime action',async({page,repositoryServer})=>{
 const {origin}=await fixture(page,repositoryServer.base);
 const plan={id:'c'.repeat(64),revision:SHA,adapter:'pytest',image:'sha256:'+'b'.repeat(64),expected_tests:2,finding_ids:[]};
 const reply=(route,body,status=200)=>route.fulfill({status,contentType:'application/json',body:JSON.stringify(body)});
 await page.route(origin+'/v1/projects/'+project.id+'/runtime-plans?revision='+SHA,route=>reply(route,{enabled:true,can_execute:true,plans:[plan]}));
 const submitted=[];
 await page.route(origin+'/v1/runtime-runs',route=>{submitted.push(route.request().postDataJSON());return reply(route,{id:'f'.repeat(32),status:'queued'},202)});
 await login(page,origin);await nav(page,'Projects');
 await page.getByLabel('Repository',{exact:true}).selectOption(project.id);
 await page.getByLabel('Approved runtime plan').selectOption(plan.id);
 const queue=page.getByRole('button',{name:'Queue reviewed runtime verification'});
 await expect(queue).toBeDisabled();
 await page.getByLabel('I authorize isolated execution of this reviewed plan.').check();
 await queue.click();
 await expect.poll(()=>submitted.length).toBe(1);
 expect(submitted[0]).toEqual({project_id:project.id,revision:SHA,plan_id:plan.id,confirm_isolated:true});
});


test('enterprise reviewed command selection and consent',async({page,repositoryServer})=>{
 const {origin}=await fixture(page,repositoryServer.base);
 const plan={id:'c'.repeat(64),revision:SHA,command:'verify-provenance',inputs:{manifest:'b'.repeat(64)},parameters:{}};
 const reply=(route,body,status=200)=>route.fulfill({status,contentType:'application/json',body:JSON.stringify(body)});
 await page.route(origin+'/v1/projects/'+project.id+'/command-plans?revision='+SHA,route=>reply(route,{enabled:true,can_execute:true,plans:[plan]}));
 const submitted=[];
 await page.route(origin+'/v1/command-runs',route=>{submitted.push(route.request().postDataJSON());return reply(route,{id:'f'.repeat(32),status:'queued'},202)});
 await login(page,origin);await nav(page,'Command center');
 await page.getByLabel('Find command').fill('verify-provenance');
 await page.getByRole('button',{name:'Open operation'}).click();
 await page.getByLabel('Repository',{exact:true}).selectOption(project.id);
 await page.getByLabel('Reviewed command plan').selectOption(plan.id);
 const queue=page.getByRole('button',{name:'Queue reviewed command'});
 await expect(queue).toBeDisabled();
 await page.getByLabel('I authorize this reviewed command and its exact inputs.').check();
 await queue.click();
 await expect.poll(()=>submitted.length).toBe(1);
 expect(submitted[0]).toEqual({project_id:project.id,revision:SHA,plan_id:plan.id,confirm_reviewed:true});
});
