import {distinctRows} from './QAReviewProjection.js';
import QAValidation from './QAValidation.jsx';
import ExtendedScan from './ExtendedScan.jsx';
import DeepSystemEvidence from './DeepSystemEvidence.jsx';
import React,{useEffect,useState} from 'react';
import {api,download} from '../api.js';
import {EvidencePreview,Paged} from './UX.jsx';
import CandidateTournament from './CandidateTournament.jsx';
const basePacks=['hipaa_phi','tenant_isolation','change_guardrails','ai_security'];
const post=(path,body)=>api(path,{method:'POST',body:JSON.stringify(body)});
const labels={'deep-workspace':'Deep workspace integration','deep-system':'Deep system analysis','semantic-index':'Semantic dependency index','impact-analysis':'Dependency impact analysis','contract-diff':'OpenAPI compatibility diff','declared-contracts':'Declared service contracts','performance-profile':'Scan performance profile',benchmark:'Synthetic accuracy benchmark',defects:'Static defect diagnosis','scan-comparison':'Compare scan revisions','extended-scan':'Extended static assurance','exact-rule-replay':'Exact static rule replay','remediation-history':'Remediation history','auto-heal':'Scoped zero-test repair','runtime-shield':'Runtime security templates',profile:'Repository profile','integration-gaps':'Integration audit',compliance:'Compliance scan',aibom:'AI bill of materials','supply-chain':'Supply chain review',migrations:'DB migration audit',topology:'Detect topology','jira-verify':'Requirement traceability','incident-guard':'Incident regression plan',pentest:'HTTP security posture','load-test':'Load test','chaos-test':'Chaos simulation'};
export default function UniversalLab({projects,projectId,canRun,running,onAuditCandidate,onPlanFinding,onOpenVerification,initialTarget,initialKind}){
 const [workspaces,setWorkspaces]=useState([]),[catalog,setCatalog]=useState([]),[ai,setAI]=useState(null);
 const [id,setId]=useState(''),[members,setMembers]=useState([]),[topology,setTopology]=useState('microservices'),[packs,setPacks]=useState(projects.find(p=>p.id===projectId)?.policy_packs||basePacks);
 const selectedProject=projects.find(p=>p.id===projectId);
 const [driver,setDriver]=useState(selectedProject?.ai_profile?.driver||''),[model,setModel]=useState(selectedProject?.ai_profile?.model||'');
 const [workspace,setWorkspace]=useState(''),[kind,setKind]=useState(initialTarget?'auto-heal':initialKind||'integration-gaps'),[spec,setSpec]=useState(''),[issue,setIssue]=useState(''),[liveJira,setLiveJira]=useState(false);
 const [target,setTarget]=useState(''),[consent,setConsent]=useState(false),[vus,setVus]=useState(2),[duration,setDuration]=useState(5),[latency,setLatency]=useState(500),[faultRate,setFaultRate]=useState(20);
 const [base,setBase]=useState('');
 const [healConsent,setHealConsent]=useState(false);
 const [repairTarget,setRepairTarget]=useState(initialTarget||null);
 const [busy,setBusy]=useState(false),[result,setResult]=useState(null),[error,setError]=useState('');
 const [leadQuery,setLeadQuery]=useState(''),[leadRule,setLeadRule]=useState('');
 useEffect(()=>{let active=true;Promise.all([api('/workspaces'),api('/policies'),api('/ai/providers')]).then(([w,p,a])=>{if(active){setWorkspaces(w);setCatalog(p);setAI(a)}}).catch(e=>{if(active)setError(e.message)});return()=>{active=false}},[]);
 const change=(setter,value)=>{setter(value);setResult(null);setError('');setConsent(false);setHealConsent(false)};
 const active=['pentest','load-test','chaos-test'].includes(kind);
 async function execute(){
  setBusy(true);setError('');setResult(null);setLeadQuery('');setLeadRule('');
  try{
   let body={project_id:projectId};
   if(kind==='deep-workspace'||['integration-gaps','declared-contracts'].includes(kind)&&workspace)body={workspace_id:workspace};
   if(['impact-analysis','contract-diff','scan-comparison','exact-rule-replay'].includes(kind))body.base=base;
   if(kind==='compliance')body.policy_packs=packs;
   if(kind==='exact-rule-replay')body.spec=spec;
   if(kind==='auto-heal'){body.confirm_trusted_code=healConsent;setHealConsent(false);if(repairTarget){body.remediation_target=repairTarget.target;body.expected_revision=repairTarget.revision}}
   if(kind==='jira-verify')body[liveJira?'issue':'spec']=liveJira?issue:spec;
   if(kind==='incident-guard')body.incident=spec;
   if(active){
    body={target,confirm_authorized_target:consent};setConsent(false);
    if(kind==='load-test')Object.assign(body,{vus,duration_sec:duration});
    if(kind==='chaos-test')Object.assign(body,{latency_ms:latency,error_rate_pct:faultRate});
   }
   const report=kind==='benchmark'?await api('/accuracy-benchmark?validated=1'):await post('/audit/'+kind,{...body,include_validation:true});
   // Older deployments may return native reports. Never label them validated.
   setResult({kind,data:report.qa_validation?report.result:report,validation:report.qa_validation});
  }catch(e){setError(e.message)}finally{setBusy(false)}
 }
 async function saveProjectProfile(){
  setBusy(true);setError('');
  try{const p=await post('/audit/project-profile',{project_id:projectId,policy_packs:packs,ai_profile:driver?{driver,model}:null});setPacks(p.policy_packs);setResult({kind:'profile',data:{saved:true,policy_packs:p.policy_packs,ai_profile:p.ai_profile}})}
  catch(e){setError(e.message)}finally{setBusy(false)}
 }
 async function removeWorkspace(){
  if(!workspace||!window.confirm("Remove this workspace grouping? Its repositories and audit evidence will be retained."))return;
  setBusy(true);setError('');
  try{await post('/audit/remove-workspace',{workspace_id:workspace});setWorkspaces(old=>old.filter(v=>v.id!==workspace));setWorkspace('');setResult(null)}catch(e){setError(e.message)}finally{setBusy(false)}
 }
 async function save(){
  setBusy(true);setError('');
  try{const w=await post('/workspaces',{id,projects:members,topology,policy_packs:packs,ai_profile:driver?{driver,model}:null});setWorkspaces(old=>[...old.filter(v=>v.id!==w.id),w]);setWorkspace(w.id)}
  catch(e){setError(e.message)}finally{setBusy(false)}
 }
 const unavailable=busy||running||!canRun;
 const data=result?.data;
 const allLeads=distinctRows(data?.findings);
 const visibleLeads=allLeads.filter(f=>(!leadRule||(f.rule_id||f.rule)===leadRule)&&[f.rule_id,f.rule,f.file,f.remediation_principle,f.description,f.summary].join(' ').toLowerCase().includes(leadQuery.trim().toLowerCase()));
 return <section className="panel universal-lab">
  <h2>Workspace &amp; QA Lab</h2><p className="muted">Committed-source analysis and bounded authorized local/staging HTTP checks. Results are review evidence, not compliance certification.</p>
  {error&&<p role="alert" className="alert">{error}</p>}
  <details className="ux-disclosure"><summary>Workspace topology and policy settings</summary>
   <label>Workspace ID<input value={id} onChange={e=>setId(e.target.value)} maxLength={63}/></label>
   <label>Topology profile<select value={topology} onChange={e=>setTopology(e.target.value)}>{['monolith','modular_monolith','microservices','fullstack_pair'].map(v=><option key={v}>{v}</option>)}</select></label>
   <fieldset><legend>Registered repositories</legend>{projects.map(p=><label className="consent" key={p.id}><input type="checkbox" checked={members.includes(p.id)} onChange={e=>setMembers(old=>e.target.checked?[...old,p.id]:old.filter(v=>v!==p.id))}/>{p.id}</label>)}</fieldset>
   <fieldset><legend>Compliance policy packs</legend>{catalog.map(p=><label className="consent" key={p.name}><input type="checkbox" checked={packs.includes(p.name)} onChange={e=>setPacks(old=>e.target.checked?[...old,p.name]:old.filter(v=>v!==p.name))}/>{p.name} ({p.rule_count})</label>)}</fieldset>
   <button disabled={unavailable||!id.trim()||!members.length||!packs.length||(!!driver&&!model.trim())} onClick={save}>Save workspace</button>
   <label>Audit workspace<select value={workspace} onChange={e=>change(setWorkspace,e.target.value)}><option value="">Current repository</option>{workspaces.map(w=><option key={w.id}>{w.id}</option>)}</select></label><button disabled={unavailable||!workspace} onClick={removeWorkspace}>Remove workspace grouping</button>
  </details>
  <details className="ux-disclosure"><summary>AI provider configuration</summary><label>AI driver override<select value={driver} onChange={e=>setDriver(e.target.value)}><option value="">Use server default</option>{(ai?.drivers||[]).map(v=><option key={v}>{v}</option>)}</select></label>{driver&&<label>AI model identifier<input value={model} onChange={e=>setModel(e.target.value)} maxLength={300}/></label>}<p className="muted">Only the driver and model identifier are saved. Endpoint and credentials are configured on the server. Default verification packs cannot be disabled.</p><button disabled={unavailable||!projectId||(!!driver&&!model.trim())} onClick={saveProjectProfile}>Save repository profile</button><p>{ai?.configuration?.configured?ai.configuration.driver+' configured — inference not verified':'No provider configured. Static analysis does not require AI.'}</p></details>
  <h3>Choose an analysis</h3><label>Audit type<select aria-label="Audit type" disabled={busy} value={kind} onChange={e=>change(setKind,e.target.value)}>{[['Architecture',['deep-system','deep-workspace','integration-gaps','semantic-index','impact-analysis','contract-diff','declared-contracts','topology']],['Security and quality',['compliance','defects','extended-scan','scan-comparison','exact-rule-replay','supply-chain','aibom','migrations','runtime-shield']],['Verification and measurements',['benchmark','performance-profile','jira-verify','incident-guard','auto-heal','remediation-history']],['Authorized active QA',['pentest','load-test','chaos-test']]].map(([group,items])=><optgroup key={group} label={group}>{items.map(v=><option key={v} value={v}>{labels[v]}</option>)}</optgroup>)}</select></label>
  {!active&&kind!=='benchmark'&&<p>Repository: {projectId||'Not selected'}</p>}{kind==='benchmark'&&<p>Runs labeled built-in positive and negative cases without scanning your source or contacting an AI provider. This does not measure your repository's accuracy.</p>}
  {['impact-analysis','contract-diff','scan-comparison','exact-rule-replay'].includes(kind)&&<label>Base commit SHA<input value={base} onChange={e=>setBase(e.target.value)} maxLength={40} placeholder="Full 40-character SHA"/></label>}
  {kind==='jira-verify'&&<><label className="consent"><input type="checkbox" checked={liveJira} onChange={e=>setLiveJira(e.target.checked)}/>Read issue from locally configured Jira</label>{liveJira?<label>Issue key<input value={issue} onChange={e=>setIssue(e.target.value)} placeholder="PROJ-123"/></label>:<label>Acceptance criteria<textarea value={spec} onChange={e=>setSpec(e.target.value)} maxLength={100000} placeholder="AC-1: ..."/></label>}</>}
  {kind==='incident-guard'&&<label>Redacted incident description<textarea value={spec} onChange={e=>setSpec(e.target.value)} maxLength={100000}/></label>}
  {kind==='exact-rule-replay'&&<label>Exact replay evidence JSON<textarea value={spec} maxLength={1024} onChange={e=>setSpec(e.target.value)} placeholder={'{"finding_id":"64 hex characters","patch_sha256":"64 hex characters"}'}/></label>}
  {kind==='auto-heal'&&<>{repairTarget?<p role="status">Selected finding: <code>{repairTarget.file}:{repairTarget.line}</code> · {repairTarget.revision} <button type="button" onClick={()=>{setRepairTarget(null);setHealConsent(false)}}>Clear selected finding</button></p>:<p className="muted">No finding selected: legacy first-supported-defect mode. For an exact target, select a finding in Static defect diagnosis.</p>}<p>Requires a trusted repository, a locally approved Docker sandbox image and a supported zero-test Python defect. This is scoped reproduction, not full regression verification. No host execution fallback.</p><label className="consent"><input type="checkbox" checked={healConsent} onChange={e=>setHealConsent(e.target.checked)}/>I authorize isolated testing of the current reviewed source.</label></>}
  {active&&<><label>Authorized endpoint<input value={target} onChange={e=>change(setTarget,e.target.value)} placeholder="http://127.0.0.1:3000/health"/></label>
    <p className="muted">Use a disposable service you own. Public targets, credentials in URLs, redirects and arbitrary paths are refused. GET-only traffic can still affect a poorly designed service.</p>
    {kind==='load-test'&&<><label>Virtual users<input type="number" min="1" max="20" value={vus} onChange={e=>setVus(Number(e.target.value))}/></label><label>Duration seconds<input type="number" min="1" max="30" value={duration} onChange={e=>setDuration(Number(e.target.value))}/></label></>}
    {kind==='chaos-test'&&<><label>Added latency ms<input type="number" min="0" max="2000" value={latency} onChange={e=>setLatency(Number(e.target.value))}/></label><label>Injected error rate %<input type="number" min="0" max="100" value={faultRate} onChange={e=>setFaultRate(Number(e.target.value))}/></label></>}
    <label className="consent"><input type="checkbox" checked={consent} onChange={e=>setConsent(e.target.checked)}/>I own or am explicitly authorized to test this endpoint.</label></>}
  <button className="primary" disabled={(['impact-analysis','contract-diff','scan-comparison','exact-rule-replay'].includes(kind)&&!/^[0-9a-f]{40}$/.test(base))||(kind==='benchmark'?busy||running:unavailable)||(kind==='deep-workspace'&&!workspace)||(kind==='auto-heal'&&(!selectedProject?.can_execute||!healConsent))||(active?(!consent||!target):(!projectId&&kind!=='benchmark'&&!(['integration-gaps','declared-contracts','deep-workspace'].includes(kind)&&workspace)))} onClick={execute}>Run {labels[kind]}</button>
  <p className="ux-inline-status" role="status" aria-live="polite">{busy?'Audit running…':result?'Audit evidence received.':''}</p>
  {data&&<section className="panel"><div className="section-head"><h3>{labels[result.kind]} results</h3><button onClick={()=>download(result.kind+'.json',JSON.stringify(data,null,2))}>Download report</button></div>
    {data.coverage&&typeof data.coverage==='string'&&<p>{data.coverage}</p>}
    {result.kind!=='profile'&&<QAValidation validation={result.validation} data={data}/>}
    {result.validation&&<button onClick={()=>download(result.kind+'-validated-evidence.json',JSON.stringify({result:data,qa_validation:result.validation},null,2))}>Download validated evidence envelope</button>}
    {result.kind==='benchmark'&&<><p>{data.scope}</p><div className="stats">{[['Cases',data.cases],['Precision',data.metrics.precision],['Recall',data.metrics.recall],['F1',data.metrics.f1]].map(([name,value])=><article className="stat" key={name}><span>{name}</span><strong>{value==null?'Not measured':name==='Cases'?value:(value*100).toFixed(1)+'%'}</strong></article>)}</div><p>True positives: {data.metrics.tp} · False positives: {data.metrics.fp} · False negatives: {data.metrics.fn} · True negatives: {data.metrics.tn}</p></>}
    {result.kind==='semantic-index'&&<p>{data.files.length} parsed Python files · {data.symbols.length} symbols · {data.calls.length} direct call candidates · {data.unresolved_calls} unresolved calls</p>}
    {result.kind==='impact-analysis'&&<><p>{data.changed.length} changed paths · {data.affected.length} affected paths. Full regression remains mandatory.</p>{data.suggested_tests.map(p=><p key={p}><code>{p}</code></p>)}</>}
    {result.kind==='contract-diff'&&data.contracts.map(c=><article key={c.file}><strong>{c.file}</strong><p>{c.findings.length} compatibility leads · {c.unresolved.length} unresolved checks</p>{c.findings.map((f,i)=><p key={i}>{f.rule_id}: {f.description}</p>)}</article>)}
    {result.kind==='performance-profile'&&<p>Cold: {data.cold_ms} ms · warm p50: {data.warm_p50_ms??'Not measured'} ms · warm p95: {data.warm_p95_ms??'Not measured'} ms · cache payload: {data.cache_payload_bytes} bytes</p>}
    {data.execution&&<p>{data.execution.workers} verification workers · {data.execution.elapsed_ms} ms observed</p>}
    {data.ranking&&<CandidateTournament key={projectId+':'+data.revision+':'+(data.patch_sha256||'blocked')} data={data} onAudit={canRun?onAuditCandidate:null} />}
    {result.kind==='remediation-history'&&<section><h4>Recent scoped remediation receipts</h4><p>Metadata only. No patch approval or application is implied.</p><Paged items={data.receipts||[]} label="remediation receipts">{items=>items.map((r,i)=><article className="enterprise-operation" key={r.receipt_sha256+':'+i}><strong>{r.status}</strong><p>Revision <code>{r.revision}</code></p><p>Finding target <code>{r.remediation_target||'Legacy first supported'}</code></p><p>{r.candidates.length} verified scoped candidate records</p><details><summary>Receipt metadata</summary><pre className="diff">{JSON.stringify(r,null,2)}</pre></details></article>)}</Paged></section>}
    {result.kind==='deep-workspace'&&<DeepSystemEvidence report={data}/>}
    {result.kind==='deep-system'&&<><section className="enterprise-operation"><h4>Continue verification</h4><p>Select an approved immutable runtime plan for behavioral evidence; use authorized local/staging HTTP checks for observed transport behavior. Neither is automatically authorized by a static finding.</p><button type="button" disabled={!canRun||running||!projectId||!onOpenVerification} onClick={()=>onOpenVerification(data.revision)}>Open reviewed verification workflow</button><button type="button" disabled={!canRun||running} onClick={()=>change(setKind,'pentest')}>Configure authorized HTTP verification</button></section><DeepSystemEvidence report={data} onChooseRepair={canRun&&selectedProject?.can_execute?f=>{setRepairTarget({target:f.remediation_handoff.target,revision:f.remediation_handoff.revision,file:f.location.file,line:f.location.line});setHealConsent(false);change(setKind,'auto-heal')}:null}/></>}
    {result.kind==='extended-scan'&&<ExtendedScan report={data}/>}
    {result.kind==='scan-comparison'&&<section><h4>Observation comparison</h4><p>{data.comparable?'Comparable core evidence':'Incomplete comparison'} · No finding is automatically resolved.</p><Paged items={data.comparisons||[]} label="comparison observations">{items=>items.map(r=><article className="enterprise-operation" key={r.observation_id}><strong>{r.status}</strong><p><code>{r.observation_id}</code></p><p>Before: {r.before_finding||'Not observed'} · After: {r.after_finding||'Not observed'}</p></article>)}</Paged></section>}
    {data.components&&<p>{data.components.length} discovered asset references</p>}
    {data.requests!==undefined&&<div className="stats">{[['Requests',data.requests],['p50 ms',data.p50_ms],['p95 ms',data.p95_ms],['p99 ms',data.p99_ms],['RPS',data.rps],['SLA',data.sla_passed?'Passed':'Not passed']].map(([k,v])=><article className="stat" key={k}><span>{k}</span><strong>{v??'Not measured'}</strong></article>)}</div>}
    {result.kind==='auto-heal'&&<><p role="status">{data.status}: {data.reason||data.coverage}</p>{data.status==='verified_scoped'&&!data.ranking&&<button onClick={()=>download('scoped-candidate.patch',data.patch,'text/plain')}>Download scoped candidate patch</button>}</>}
    {result.kind==='runtime-shield'&&<><p>Review required: these restrictive scaffolds must not be deployed as-is.</p><div className="actions"><button onClick={()=>download('network-policy.yaml',JSON.stringify(data.network_policy,null,2),'application/yaml')}>NetworkPolicy template</button><button onClick={()=>download('seccomp-profile.json',JSON.stringify(data.seccomp_profile,null,2))}>Seccomp template</button><button onClick={()=>download('SECURITY_HARDENING_CHECKLIST.md','# Review required\n'+data.checklist.map(v=>'- '+v).join('\n'),'text/markdown')}>Security checklist</button></div></>}
    {result.kind==='defects'&&data.coverage_details?.sql_rule_ids&&<section><h4>SQL defect review</h4><p>{data.coverage_details.sql_files_reviewed} SQL files reviewed · {data.coverage_details.sql_rule_ids.length} bounded statement rules</p><p>These checks complement Compliance and Migration audits. No SQL is executed.</p>{data.coverage_details.sql_unresolved_statements?.length>0&&<details><summary>Unresolved SQL statements ({data.coverage_details.sql_unresolved_statements.length})</summary>{data.coverage_details.sql_unresolved_statements.slice(0,100).map((g,i)=><p key={i}><code>{g.file}{g.line?":"+g.line:""}</code> — {g.reason}</p>)}</details>}</section>}
    {data.coverage_details&&!['deep-system','deep-workspace'].includes(result.kind)&&<section><h4>Analysis coverage</h4><p>{data.coverage_details.evaluated_files} evaluated files · {data.coverage_details.parse_errors?.length??'Not measured'} parse failures · {data.coverage_details.unsupported_files?.length??'Not measured'} unsupported files · {data.coverage_details.skipped_files} skipped</p>{!data.coverage_details.all_selected_sources_evaluated&&<p className="alert">Incomplete coverage: absence of findings is not proof of safety.</p>}</section>}
    {result.kind!=='deep-system'&&Array.isArray(data.findings)&&<section><h4>Review leads</h4><div className="ux-filterbar"><label>Search QA findings<input type="search" value={leadQuery} onChange={e=>setLeadQuery(e.target.value)}/></label><label>Rule filter<select value={leadRule} onChange={e=>setLeadRule(e.target.value)}><option value="">All rules</option>{[...new Set(allLeads.map(f=>f.rule_id||f.rule).filter(Boolean))].sort().map(r=><option key={r}>{r}</option>)}</select></label></div><p role="status">{visibleLeads.length} of {allLeads.length} review leads</p><button onClick={()=>download('filtered-review-leads.json',JSON.stringify({revision:data.revision,source_report_sha256:result.validation?.report_sha256||null,kind:'derived_filtered_review',production_approved:false,findings:visibleLeads},null,2))}>Export filtered findings</button>{visibleLeads.length?<Paged items={visibleLeads} label="QA findings" resetKey={result.kind+':'+leadQuery+':'+leadRule}>{(items,start)=>items.map((f,i)=><article className="finding" key={start+i}><strong>{f.rule_id||f.rule} {f.severity}</strong><p>{f.remediation_principle||f.description||f.summary}</p>{f.file&&<code>{f.file}:{f.line}{f.column?':'+f.column:''}</code>}{f.remediation_target&&data.revision&&<button type="button" disabled={!canRun||!selectedProject?.can_execute} onClick={()=>{setRepairTarget({target:f.remediation_target,revision:data.revision,file:f.file,line:f.line});change(setKind,'auto-heal')}}>Choose finding for scoped repair</button>}{f.file&&onPlanFinding&&<button type="button" disabled={!canRun||!data.revision} onClick={()=>onPlanFinding(f,data.revision)}>Prepare reproduction proposal</button>}</article>)}</Paged>:<p>No matching review leads. This is not a security certification.</p>}</section>}
    <EvidencePreview data={data} file={result.kind+'.json'} onDownload={download}/>
  </section>}
 </section>
}
