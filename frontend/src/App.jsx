import React, {useEffect, useState} from 'react';
import {api, download} from './api.js';

const formatDate = value => value ? new Date(value).toLocaleString() : '—';
const count = (map, key) => map?.[key]?.length ?? '—';
const pretty = value => JSON.stringify(value, null, 2);
function report(run){
  const clean = value => String(value ?? '—').replace(/[\r\n|]/g,' ');
  const inventory = run.after || run.before || {};
  const findings = (run.before || inventory).findings || [];
  const lines = ['# VeriOps audit report','','Project: '+clean(run.project_id||'demo'),'Run: '+clean(run.id),'Status: '+clean(run.status),'Revision: '+clean(run.baseline_ref||inventory.revision),'','## Architecture inventory','','```mermaid','flowchart LR','  R[Git revision] --> S[Source discovery]','  S --> A[API routes: '+(inventory.routes?.length||0)+']','  S --> D[Database models: '+(inventory.database_models?.length||0)+']','  S --> Q[Queue consumers: '+(inventory.consumers?.length||0)+']','  S --> F[Static review leads]','  F --> V[Verification gate]','```','','## Review leads','','| Rule | Source | Description |','|---|---|---|', ...findings.map(f=>'| '+clean(f.rule)+' | '+clean(f.file)+':'+clean(f.line)+' | '+clean(f.summary)+' |'),'','## Verification','','RED exit: '+clean(run.red?.exit_code),'GREEN exit: '+clean(run.green?.exit_code),'','### RED reproductions',...(run.red?.failures||[]).map(f=>'- '+clean(f)),'','### Verified changed files',...(run.changed_files||[]).map(f=>'- '+clean(f)),'',clean(run.diff_stat),'','Coverage: '+clean(inventory.coverage||'Python AST inventory.'),'','Static findings are review leads, not confirmed vulnerabilities. Only a successful RED/GREEN run exports a verified patch.'];
  return lines.join('\n')+'\n';
}
const tabs = [['overview','Overview'],['findings','Findings'],['map','System map'],['runs','Audit history'],['evidence','Evidence']];
const rules = {
  LOG_SENSITIVE: ['Sensitive logging','Sensitive-named input reaches a log sink.','Omit raw principal and payload from logs.'],
  TENANT_SCOPE: ['Tenant isolation','Order reads lack a tenant predicate.','Bind the trusted principal’s tenant to the lookup.'],
  IDEMPOTENCY: ['Duplicate delivery','State mutation lacks a recognized event claim.','Claim the tenant-scoped event in the stock transaction.']
};
function Status({value}) { return <span className={'status ' + (value || 'idle')}><i/>{value || 'not run'}</span>; }
function Stat({label,value,detail}) {return <article className="stat"><span>{label}</span><strong>{value}</strong><small>{detail}</small></article>;}
function Empty({children}) {return <div className="empty">{children}</div>;}
function Table({headers,rows}) {return rows?.length ? <div className="table-wrap"><table><thead><tr>{headers.map(h=><th key={h}>{h}</th>)}</tr></thead><tbody>{rows.map((row,i)=><tr key={i}>{row.map((cell,j)=><td key={j}>{cell}</td>)}</tr>)}</tbody></table></div> : <Empty>No entries available.</Empty>;}
function Gate({name,stage,success}) {
  return <section className="gate"><div className="section-head"><h3>{name}</h3><Status value={stage ? (success ? 'passed' : 'blocked') : 'pending'}/></div>
  <div className="gate-number">{stage?.tests ?? '—'} <small>tests</small></div>
  <p>Exit code: <code>{stage?.exit_code ?? '—'}</code> · Failures: {stage?.failures?.length ?? '—'}</p>
  {stage?.failures?.length > 0 && <ul className="test-list">{stage.failures.map(f=><li key={f}>{f.split('::').at(-1)}</li>)}</ul>}</section>;
}
export default function App(){
  const [tab,setTab] = useState('overview');
  const [map,setMap] = useState(null);
  const [projects,setProjects] = useState([]);
  const [projectId,setProjectId] = useState(null);
  const project = projects.find(p=>p.id===projectId);
  const [runs,setRuns] = useState([]);
  const [selected,setSelected] = useState(null);
  const [detail,setDetail] = useState(null);
  const [error,setError] = useState('');
  const [online,setOnline] = useState(false);
  const [canRun,setCanRun] = useState(false);
  const [role,setRole] = useState('');
  const [token,setToken] = useState('');
  const [authVersion,setAuthVersion] = useState(0);
  function saveToken(e){e.preventDefault(); if(token)sessionStorage.setItem('veriops-token',token);else sessionStorage.removeItem('veriops-token');setToken('');setOnline(false);setCanRun(false);setMap(null);setRuns([]);setSelected(null);setDetail(null);setAuthVersion(v=>v+1);}
  const [starting,setStarting] = useState(false);
  const [query,setQuery] = useState('');
  const [phase,setPhase] = useState('before');
  const running = runs.some(r=>r.status==='running') || starting;
  useEffect(()=>{
    let stopped=false; let timer;
    async function tick(){
      try{
        const [health,available]=await Promise.all([api('/health'),api('/projects')]);
        if(stopped) return;
        setProjects(available);
        const pid=projectId || available[0]?.id || 'demo';
        if(!projectId){setProjectId(pid);return;}
        const suffix='?project='+encodeURIComponent(pid);
        const [history,inventory]=await Promise.all([api('/runs'+suffix),api('/system-map'+suffix)]);
        const id = selected || history[0]?.id;
        const run = id ? await api('/runs/'+id) : null;
        if(!stopped){setOnline(health.status==='ok');setRole(health.role||'');setCanRun(health.can_run===true);setRuns(history);setMap(inventory);setDetail(run);setError('');}
      } catch(e){if(!stopped){setOnline(false);setCanRun(false);setRole('');setError(e.message);}}
      finally{if(!stopped)timer=setTimeout(tick,1800);}
    }
    tick();return ()=>{stopped=true;clearTimeout(timer);};
  },[selected,projectId,authVersion]);
  async function start(mode='heal'){
    setStarting(true);setError('');
    try{
      const run=await api('/runs',{method:'POST',body:JSON.stringify({project_id:projectId,mode})});
      setRuns(old=>[run,...old.filter(r=>r.id!==run.id)]);setSelected(run.id);setDetail(run);setTab('overview');
    }catch(e){setError(e.message);}finally{setStarting(false);}
  }
  const inventory=detail?.mode==='scan' ? (detail?.after || map) : phase==='before' ? (detail?.before || map) : (detail?.after || map);
  const findings=(inventory?.findings || []).filter(f=>[f.rule,f.file,f.summary].join(' ').toLowerCase().includes(query.toLowerCase()));
  const active=detail?.status==='running';
  return <div className="shell">
    <aside className="sidebar">
      <div className="brand"><div className="mark">V</div><div>VeriOps<small>VERIFICATION CONSOLE</small></div></div>
      <div className="workspace"><span>WORKSPACE</span><select aria-label="Connected repository" value={projectId||''} onChange={e=>{setProjectId(e.target.value);setSelected(null);setDetail(null);setRuns([]);setMap(null);setPhase('before');}}>{projects.map(p=><option key={p.id} value={p.id}>{p.name}</option>)}</select><small>{project?.can_heal?'Trusted recipe enabled':'Read-only source scan'}</small></div>
      <nav aria-label="Main navigation">{tabs.map(([id,name],i)=><button className={tab===id?'nav active':'nav'} key={id} onClick={()=>setTab(id)}><span className="nav-index">0{i+1}</span>{name}</button>)}</nav>
      <div className="side-bottom"><span className="local-dot"/> Local-only mode<p>No deployment or automatic source changes.</p></div>
    </aside>
    <main>
      <header className="top"><div><div className="eyebrow">WORKSPACE / VERIOPS</div><h1>{tabs.find(x=>x[0]===tab)[1]}</h1></div><div className="actions"><Status value={online?'online':'offline'}/><button onClick={()=>start('scan')} disabled={!online||!canRun||running||!project}>Scan repository</button><button className="primary" onClick={()=>start('heal')} disabled={!online||!canRun||running||!project?.can_heal}>{running?'Audit running…':projectId==='demo'?'Run demo audit':'Verify remediation'}</button></div></header>
      <details className="panel"><summary>Local access {role && '· '+role}</summary><form className="actions" onSubmit={saveToken}><label htmlFor="access-token">Access token</label><input id="access-token" type="password" autoComplete="off" value={token} onChange={e=>setToken(e.target.value)} placeholder="Configured operator or viewer token"/><button type="submit">Apply token / clear if blank</button></form><p className="muted">Only required if local role authentication is configured. Token stays in this browser tab.</p></details>
      {projectId==='demo' && <div className="panel"><strong>Connect your codebase</strong><p className="muted">From the VeriOps directory, register a real local Git checkout. Refresh the repository selector automatically.</p><code>python -m veriops.projects add my-project /path/to/repo</code></div>}
      {error && <div className="alert" role="alert">{error}</div>}
      <div className="subline">Discover. Reproduce. Remediate. Verify. <span>Only verified patches are exportable.</span></div>
      {tab==='overview' && <>
        <section className="hero"><div><div className="eyebrow">VERIFICATION-FIRST ENGINE</div><h2>Prove the failure.<br/>Then prove the fix.</h2><p>{projectId==='demo'?'Replay the built-in demo against its historical vulnerable commit.':'Scan committed source in your connected Git checkout. Enable a trusted recipe locally to reproduce a failure and verify a patch.'}</p></div><div className="hero-result"><small>SELECTED RUN</small><Status value={detail?.status}/><strong>{detail?.id?.slice(0,8) || 'No run yet'}</strong><small>{formatDate(detail?.created_at)}</small></div></section>
        <div className="stats"><Stat label="Service files" value={count(map,'services')} detail="Source inventory"/><Stat label="API routes" value={count(map,'routes')} detail="Declared endpoints"/><Stat label="RED findings" value={count(detail?.before,'findings')} detail="Pre-fix review leads"/><Stat label="GREEN tests" value={detail?.green?.tests ?? '—'} detail="Historical regression suite"/></div>
        <section className="panel"><div className="section-head"><h2>Audit pipeline</h2><span className="muted">{detail?.mode==='scan'?'Read-only scan — no tests or patches executed':'Evidence-based stages'}</span></div><div className="pipeline">{[['Discovery',(detail?.before||detail?.after)?'complete':active?'running':'pending'],['RED gate',detail?.red?.exit_code===1?'evidence recorded':'pending'],['Candidate patch',detail?.mode==='heal'&&detail?.after?'scanned':'pending'],['GREEN gate',detail?.green?.exit_code===0?'passed':'pending'],['Report',detail?.status==='verified'?'verified':detail?.status==='scanned'?'scanned':detail?.status==='blocked'?'blocked':'pending']].map(([name,status],i)=><div key={name}><span className="stage-index">{i+1}</span><strong>{name}</strong><Status value={status}/></div>)}</div></section>
        <div className="two"><Gate name="RED · Reproduction" stage={detail?.red} success={detail?.red?.exit_code===1 && detail?.status==='verified'}/><Gate name="GREEN · Regression" stage={detail?.green} success={detail?.green?.exit_code===0 && detail?.status==='verified'}/></div>
        {detail?.error && <div className="alert">{detail.error}</div>}
      </>}
      {tab==='findings' && <section className="panel"><div className="section-head"><h2>Static review leads</h2><div className="actions"><select aria-label="Audit phase" value={phase} onChange={e=>setPhase(e.target.value)}><option value="before">Before patch</option><option value="after">After patch</option></select><input aria-label="Search findings" placeholder="Search findings…" value={query} onChange={e=>setQuery(e.target.value)}/></div></div><p className="muted">{detail?.[phase] ? 'Selected run snapshot' : 'Current checkout — run an audit for historical evidence'}. Findings are review leads, not a comprehensive security verdict.</p>{findings.length?findings.map((f,i)=><article className="finding" key={i}><div className="section-head"><h3>{rules[f.rule]?.[0]||f.rule}</h3><span className="tag">Review required</span></div><p>{f.summary}</p><code>{f.file}:{f.line}</code><p className="muted">{rules[f.rule]?.[2]}</p></article>):<Empty>No matching review leads.</Empty>}</section>}
      {tab==='map' && <><div className="section-head"><h2>Current source inventory</h2><button disabled={!map} onClick={()=>download('system-map.json',pretty(map))}>Export JSON</button></div><section className="panel">{map?.revision&&<><p className="muted">Commit: <code>{map.revision}</code></p><p className="muted">{map.coverage} Scanned: {map.scanned_files}; skipped by limits: {map.skipped_files}.</p></>}<h3>Service entry points</h3><Table headers={['Source file','Entry points']} rows={map?.services?.map(s=>[<code>{s.file}</code>,s.entry_points.join(', ')||'—'])}/><h3>API routes</h3><Table headers={['Method','Path','Handler']} rows={map?.routes?.map(r=>[<span className="tag">{r.method}</span>,<code>{r.path}</code>,r.handler])}/><h3>Queue consumers</h3><Table headers={['Topic','Handler','Source']} rows={map?.consumers?.map(r=>[r.topic,r.handler,r.file])}/><h3>Database models</h3><Table headers={['Table','Source']} rows={map?.database_models?.map(r=>[r.table,r.file])}/><h3>Sensitive flow candidates</h3><Table headers={['Ingress fields','Sink','Source']} rows={map?.sensitive_flow_candidates?.map(r=>[r.ingress_names.join(', '),r.sink,r.file+':'+r.line])}/><h3>Parse errors</h3><Table headers={['Source','Error']} rows={map?.parse_errors?.map(r=>[r.file,r.error])}/></section></>}
      {tab==='runs' && <section className="panel"><div className="section-head"><h2>Audit runs</h2><span className="muted">{runs.length} recorded</span></div><Table headers={['Run ID','Created','Status','Action']} rows={runs.map(r=>[<code>{r.id.slice(0,8)}</code>,formatDate(r.created_at),<Status value={r.status}/>,<button onClick={()=>{setSelected(r.id);setDetail(r);setTab('evidence');}}>Inspect</button>])}/></section>}
      {tab==='evidence' && <>{!detail?<Empty>Start an audit or select a run from Audit history.</Empty>:<><section className="panel"><div className="section-head"><h2>Run {detail.id.slice(0,8)}</h2><Status value={detail.status}/></div><p className="muted">{detail.mode==='scan'?'Read-only snapshot:':'Baseline:'} <code>{detail.baseline_ref||'Pending'}</code></p><div className="actions"><button onClick={()=>download('run-'+detail.id+'.json',pretty(detail))}>Export evidence JSON</button><button onClick={()=>download('VERIOPS_REPORT.md',report(detail),'text/markdown')}>Export Markdown report</button><button disabled={!detail.patch||detail.status!=='verified'} onClick={()=>download('verified.patch',detail.patch,'text/plain')}>Download verified patch</button></div>{detail.error&&<p className="alert">{detail.error}</p>}</section><div className="two"><Gate name="RED evidence" stage={detail.red} success={detail.red?.exit_code===1&&detail.status==='verified'}/><Gate name="GREEN evidence" stage={detail.green} success={detail.green?.exit_code===0&&detail.status==='verified'}/></div><section className="panel"><h2>Verified source diff</h2>{detail.patch?<pre className="diff">{detail.patch}</pre>:<Empty>A patch is available only after successful verification.</Empty>}</section></>}</>}
      <footer>VeriOps · Connected Git repositories · Human-reviewed remediation recipes · No automatic deployment</footer>
    </main>
  </div>;
}
