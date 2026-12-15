import React, {useEffect, useState, useRef} from 'react';
import {api, download, exportProjectReport} from './api.js';
import {WorkspaceNav,RunFilters,Paged} from './components/UX.jsx';
import UniversalLab from './components/UniversalLab.jsx';
import CommandCenter from './components/CommandCenter.jsx';
import ReviewedRuntime,{RuntimeEvidence} from './components/ReviewedRuntime.jsx';
import ReviewedCommands,{ReviewedCommandEvidence} from "./components/ReviewedCommands.jsx";
import LocalScanQueue from "./components/LocalScanQueue.jsx";
import UnifiedFindings from './components/UnifiedFindings.jsx';
import ConnectRepoModal from './components/ConnectRepoModal.tsx';
import {StageProgress,RepositorySummary,RepositoryProgress} from './components/RepositoryProgress.jsx';
import {CommandPalette,Triage,Onboarding,Scorecard,Doctor} from './components/Productivity.jsx';

const formatDate = value => value ? new Date(value).toLocaleString() : '—';
const count = (map, key) => map?.[key]?.length ?? '—';
const pretty = value => JSON.stringify(value, null, 2);
function report(run){
  const clean = value => String(value ?? '—').replace(/[\r\n|]/g,' ');
  const inventory = run.after || run.before || {};
  const findings = (run.before || inventory).findings || [];
  const lines = ['# VeriOps audit report','','Project: '+clean(run.project_id||'unknown'),'Run: '+clean(run.id),'Status: '+clean(run.status),'Revision: '+clean(run.baseline_ref||inventory.revision),'','## Architecture inventory','','```mermaid','flowchart LR','  R[Git revision] --> S[Source discovery]','  S --> A[API routes: '+(inventory.routes?.length||0)+']','  S --> D[Database models: '+(inventory.database_models?.length||0)+']','  S --> Q[Queue consumers: '+(inventory.consumers?.length||0)+']','  S --> F[Static review leads]','  F --> V[Verification gate]','```','','## Review leads','','| Rule | Source | Description |','|---|---|---|', ...findings.map(f=>'| '+clean(f.rule)+' | '+clean(f.file)+':'+clean(f.line)+' | '+clean(f.summary)+' |'),'','## Verification','','RED exit: '+clean(run.red?.exit_code),'GREEN exit: '+clean(run.green?.exit_code),'','### RED reproductions',...(run.red?.failures||[]).map(f=>'- '+clean(f)),'','### Verified changed files',...(run.changed_files||[]).map(f=>'- '+clean(f)),'',clean(run.diff_stat),'','Coverage: '+clean(inventory.coverage||'Python AST inventory.'),'','Static findings are review leads, not confirmed vulnerabilities. Only a successful RED/GREEN run exports a verified patch.'];
  return lines.join('\n')+'\n';
}
const tabs = [['overview','Overview'],['findings','Findings'],['map','System map'],['runs','Audit history'],['evidence','Evidence'],['proposals','AI proposals'],['compliance','Compliance'],['guardrail','Diff Guardrail Sandbox'],['metrics','Scorecard'],['doctor','Environment doctor'],['repositories','Repository status'],['universal','Workspace & QA Lab'],['runtime','Reviewed runtime'],['commands','Command center'],['reviewed-commands','Reviewed commands'],['local-scan-queue','Local scan queue']];
const rules = {
  LOG_SENSITIVE: ['Sensitive logging','Sensitive-named input reaches a log sink.','Omit raw principal and payload from logs.'],
  TENANT_SCOPE: ['Tenant isolation','Scope-bearing queries require an authorization boundary.','Bind the authorized scope or verify database-enforced row policies.'],
  IDEMPOTENCY: ['Duplicate delivery','State mutation lacks a recognized event claim.','Atomically claim a stable event identity with the state mutation.']
};
function Status({value}) { return <span className={'status ' + (value || 'idle')}><i/>{value || 'not run'}</span>; }
function Stat({label,value,detail}) {return <article className="stat"><span>{label}</span><strong>{value}</strong><small>{detail}</small></article>;}
function Empty({children}) {return <div className="empty">{children}</div>;}
function Table({headers,rows,resetKey=''}) {return rows?.length ? <Paged items={rows} label="rows" resetKey={resetKey}>{(visible,start)=><div className="table-wrap" role="region" aria-label={headers.join(', ')+' table'} tabIndex={0}><table><thead><tr>{headers.map(h=><th scope="col" key={h}>{h}</th>)}</tr></thead><tbody>{visible.map((row,i)=><tr key={start+i}>{row.map((cell,j)=><td key={j}>{cell}</td>)}</tr>)}</tbody></table></div>}</Paged> : <Empty>No entries available.</Empty>;}
function Gate({name,stage,success,gateStatus}) {
  return <section className="gate"><div className="section-head"><h3>{name}</h3><Status value={gateStatus==='complete'?'passed':gateStatus==='not_run'?'not run':gateStatus||(stage ? (success ? 'passed' : 'blocked') : 'not recorded')}/></div>
  <div className="gate-number">{stage?.tests ?? '—'} <small>tests</small></div>
  <p>Exit code: <code>{stage?.exit_code ?? '—'}</code> · Failures: {stage?.failures?.length ?? '—'}</p>
  {stage?.failures?.length > 0 && <ul className="test-list">{stage.failures.map(f=><li key={f}>{f.split('::').at(-1)}</li>)}</ul>}</section>;
}
export default function App(){
  const [tab,setTab] = useState('overview');
  const [palette,setPalette]=useState(false);
  const [triage,setTriage]=useState(null);
  const [metrics,setMetrics]=useState(null);
  const [diagnostics,setDiagnostics]=useState(null);
  const [doctorBusy,setDoctorBusy]=useState(false);
  const [map,setMap] = useState(null);
  const [projects,setProjects] = useState([]);
  const [repositoryStatuses,setRepositoryStatuses]=useState([]);
  const [statusStale,setStatusStale]=useState(true);
  const [connector,setConnector]=useState(null);
  const [trustNote,setTrustNote]=useState('');
  const [trustConfirm,setTrustConfirm]=useState(false);
  const [starter,setStarter]=useState(null);
  const [removeProject,setRemoveProject]=useState(null);
  const [deleteCheckout,setDeleteCheckout]=useState(false);
  const [repositoryBusy,setRepositoryBusy]=useState(false);
  const [projectId,setProjectId] = useState(null);
  const project = projects.find(p=>p.id===projectId);
  const [commandKind,setCommandKind]=useState(null);
  const [runs,setRuns] = useState([]);
  const [olderRuns,setOlderRuns]=useState([]);
  const [runQuery,setRunQuery]=useState(''),[runStatus,setRunStatus]=useState('');
  const [historyBusy,setHistoryBusy]=useState(false);
  const [historyEnd,setHistoryEnd]=useState(false);
  const historyRows=[...runs,...olderRuns.filter(r=>!runs.some(x=>x.id===r.id))];
  const filteredHistory=historyRows.filter(r=>(!runStatus||r.status===runStatus)&&[r.id,r.mode,r.status,r.baseline_ref,r.project_id].some(v=>String(v||'').toLowerCase().includes(runQuery.trim().toLowerCase())));
  const [selected,setSelected] = useState(null);
  const [detail,setDetail] = useState(null);
  const [error,setError] = useState('');
  const [connectionError,setConnectionError]=useState('');
  const [online,setOnline] = useState(false);
  const [canRun,setCanRun] = useState(false);
  const [role,setRole] = useState('');
  const [aiConfigured,setAiConfigured] = useState(false);
  const [githubAvailable,setGithubAvailable] = useState(false);
  const [kind,setKind] = useState('test');
  const [proposalWorkspaces,setProposalWorkspaces]=useState([]);
  const [proposalWorkspace,setProposalWorkspace]=useState('');
  const [profileReady,setProfileReady]=useState(false);
  const [adapter,setAdapter] = useState('pytest');
  const [files,setFiles] = useState('');
  const [finding,setFinding] = useState('');
  const [expected,setExpected] = useState('');
  const [consent,setConsent] = useState(false);
  const lines = value => value.split('\n').map(s=>s.trim()).filter(Boolean);
  const [token,setToken] = useState('');
  const [authVersion,setAuthVersion] = useState(0);
  const historyScope=useRef('');
  historyScope.current=String(projectId)+':'+authVersion;
  function saveToken(e){e.preventDefault(); if(token)sessionStorage.setItem('veriops-token',token);else sessionStorage.removeItem('veriops-token');setToken('');setRepositoryStatuses([]);setStatusStale(true);setRepairTarget(null);setCandidate('');setCandidateRevision('');setGuardResult(null);setTriage(null);setMetrics(null);setDiagnostics(null);setProjects([]);setProjectId(null);setProposalWorkspaces([]);setProposalWorkspace('');setProfileReady(false);setStarter(null);setConsent(false);setOnline(false);setCanRun(false);setMap(null);setRuns([]);setSelected(null);setDetail(null);setAuthVersion(v=>v+1);}
  const [starting,setStarting] = useState(false);
  const [query,setQuery] = useState('');
  const [severity,setSeverity]=useState('ALL');
  const [policyPacks,setPolicyPacks]=useState([]);
  const [candidate,setCandidate]=useState('');
  const [repairTarget,setRepairTarget]=useState(null);
  const [candidateRevision,setCandidateRevision]=useState('');
  const [guardResult,setGuardResult]=useState(null);
  const [guardBusy,setGuardBusy]=useState(false);
  const [phase,setPhase] = useState('before');
  const running = runs.some(r=>r.status==='running') || repositoryStatuses.some(p=>p.latest_run?.status==='running') || starting;
  useEffect(()=>{setOlderRuns([]);setHistoryEnd(false);setHistoryBusy(false);setRunQuery('');setRunStatus('')},[projectId,authVersion]);
  useEffect(()=>{let stopped=false,timer;async function tick(){try{const data=await api('/repository-status');if(!stopped){setRepositoryStatuses(data);setStatusStale(false)}}catch(e){if(!stopped)setStatusStale(true)}finally{if(!stopped)timer=setTimeout(tick,document.hidden?15000:2000)}}tick();return()=>{stopped=true;clearTimeout(timer)}},[authVersion]);
  useEffect(()=>{const listener=e=>{if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==='k'){e.preventDefault();if(!connector&&!triage)setPalette(v=>!v)}};window.addEventListener('keydown',listener);return()=>window.removeEventListener('keydown',listener)},[connector,triage]);
  useEffect(()=>{if(tab!=='proposals'||!projectId)return;let live=true;api('/workspaces').then(ws=>{if(live)setProposalWorkspaces(ws.filter(w=>w.projects.includes(projectId)))}).catch(()=>{});return()=>{live=false}},[tab,projectId,authVersion]);
  useEffect(()=>{if(tab!=='proposals'||!projectId)return;let live=true;setProfileReady(false);api('/ai/health?'+new URLSearchParams({project:projectId,...(proposalWorkspace?{workspace:proposalWorkspace}:{})})).then(v=>{if(live)setProfileReady(v.configured===true)}).catch(()=>{});return()=>{live=false}},[tab,projectId,proposalWorkspace,authVersion,project?.ai_profile?.model,project?.ai_profile?.driver]);
  useEffect(()=>{setProposalWorkspace('')},[projectId]);
  useEffect(()=>{if(tab!=='metrics')return;let live=true;api('/metrics').then(v=>{if(live)setMetrics(v)}).catch(e=>{if(live)setError(e.message)});return()=>{live=false}},[tab,detail?.status,projectId,authVersion]);
  useEffect(()=>{
    let stopped=false; let timer; let active=false;
    async function tick(){
      try{
        const [health,available,packs]=await Promise.all([api('/health'),api('/projects'),api('/policies')]);
        if(stopped) return;
        setProjects(available);setPolicyPacks(packs);
        const pid=available.some(p=>p.id===projectId)?projectId:available[0]?.id;
        if(!pid){setProjectId(null);setMap(null);setRuns([]);setDetail(null);setOnline(health.status==='ok');setRole(health.role||'');setCanRun(health.can_run===true);setAiConfigured(health.ai_configured===true);setGithubAvailable(health.github_cli_available===true);setConnectionError('');return;}
        if(pid!==projectId){setProjectId(pid);setSelected(null);return;}
        const suffix='?project='+encodeURIComponent(pid);
        const [history,inventory]=await Promise.all([api('/runs'+suffix+'&limit=100'),api('/system-map'+suffix)]);
        const id = selected&&(history.some(r=>r.id===selected)||olderRuns.some(r=>r.id===selected))?selected:history[0]?.id;
        active=history.some(r=>r.status==='running');
        const run = id ? await api('/runs/'+id) : null;
        if(!stopped){setOnline(health.status==='ok');setRole(health.role||'');setAiConfigured(health.ai_configured===true);setGithubAvailable(health.github_cli_available===true);setCanRun(health.can_run===true);setRuns(history);setMap(inventory);setDetail(run);setConnectionError('');}
      } catch(e){if(!stopped){setOnline(false);setCanRun(false);setRole('');setAiConfigured(false);setGithubAvailable(false);setConnectionError(e.message);}}
      finally{if(!stopped)timer=setTimeout(tick,document.hidden?15000:active?1800:5000);}
    }
    tick();return ()=>{stopped=true;clearTimeout(timer);};
  },[selected,projectId,authVersion,olderRuns]);
  async function loadOlder(){
    if(historyBusy||historyEnd||!projectId||!historyRows.length)return;
    const scope=historyScope.current;
    setHistoryBusy(true);
    try{
      const page=await api('/runs?'+new URLSearchParams({project:projectId,limit:'100',before:historyRows.at(-1).id}));
      if(historyScope.current!==scope)return;
      setOlderRuns(old=>[...old,...page.filter(r=>!old.some(x=>x.id===r.id))]);
      setHistoryEnd(page.length<100);
    }catch(e){if(historyScope.current===scope)setError(e.message)}finally{if(historyScope.current===scope)setHistoryBusy(false)}
  }
  async function runDoctor(probe=false){
    setTab('doctor');setDoctorBusy(true);
    try{setDiagnostics(await api('/doctor'+(probe===true?'?probe_provider=1':'')))}catch(e){setError(e.message)}finally{setDoctorBusy(false)}
  }
  async function exportReport(format){try{await exportProjectReport(projectId,format)}catch(e){setError(e.message)}}
  async function exportSarif(){
    try{download('veriops.sarif',pretty(await api('/export/sarif?project='+encodeURIComponent(projectId))))}catch(e){setError(e.message)}
  }
  useEffect(()=>{setTrustConfirm(false);setTrustNote('');setStarter(null)},[projectId,project?.head_sha,authVersion]);
  function chooseProject(id){
    setTrustConfirm(false);setTrustNote('');setStarter(null);setProjectId(id);setSelected(null);setDetail(null);setRuns([]);setMap(null);setPhase('before');setConsent(false);setFiles('');setFinding('');setExpected('');setRepairTarget(null);setCandidate('');setCandidateRevision('');setGuardResult(null);setTriage(null);
  }
  async function executionStep(operation){
    setRepositoryBusy(true);setError('');
    try{
      const result=await api('/projects/'+encodeURIComponent(projectId)+'/'+operation,{method:'POST',body:JSON.stringify(operation==='authorize-execution'?{confirm_trusted_code:trustConfirm,operator_note:trustNote,expected_head_sha:project?.head_sha}:{})});
      setProjects(old=>old.map(p=>p.id===result.project.id?result.project:p));
      setTrustConfirm(false);setTrustNote('');
      if(result.recipe)setStarter(result);
    }catch(e){setError(e.message)}finally{setRepositoryBusy(false)}
  }
  function connected(result){
    setStarter(null);setTrustConfirm(false);setTrustNote('');
    const p=result.project;
    setProjects(old=>[...old.filter(x=>x.id!==p.id),p]);
    setProjectId(p.id);setSelected(result.run?.id||null);setDetail(result.run||null);setRuns(result.run?[result.run]:[]);setMap(null);setConnector(null);setTab('overview');setAuthVersion(v=>v+1);
  }
  async function removeSelected(){
    setRepositoryBusy(true);setError('');
    try{
      await api('/projects/'+encodeURIComponent(removeProject.id),{method:'DELETE',body:JSON.stringify({delete_checkout:deleteCheckout})});
      setProjects(old=>old.filter(p=>p.id!==removeProject.id));setProjectId(null);setSelected(null);setDetail(null);setRuns([]);setMap(null);setRemoveProject(null);setDeleteCheckout(false);setAuthVersion(v=>v+1);
    }catch(e){setError(e.message)}finally{setRepositoryBusy(false)}
  }
  async function start(mode='heal'){
    setStarting(true);setError('');
    try{
      const run=await api('/runs',{method:'POST',body:JSON.stringify({project_id:projectId,mode})});
      setRuns(old=>[run,...old.filter(r=>r.id!==run.id)]);setSelected(run.id);setDetail(run);setTab('overview');
    }catch(e){setError(e.message);}finally{setStarting(false);}
  }
  async function propose(e){
    e.preventDefault();
    setStarting(true);setError('');
    try {
      const run=await api('/proposals',{method:'POST',body:JSON.stringify({project_id:projectId,kind,adapter,files:lines(files),finding,expected_failures:kind!=='test'?lines(expected):[],send_source:consent,...(proposalWorkspace?{workspace_id:proposalWorkspace}:{})})});
      setRuns(old=>[run,...old.filter(r=>r.id!==run.id)]);setSelected(run.id);setDetail(run);setConsent(false);
    } catch(e){setError(e.message);} finally{setStarting(false);}
  }
  async function checkDiff(e){
    e.preventDefault();setGuardBusy(true);setGuardResult(null);
    try{setGuardResult(await api('/guardrail/audit-diff',{method:'POST',body:JSON.stringify({project_id:projectId,diff:candidate,...(candidateRevision?{expected_revision:candidateRevision}:{})})}));}
    catch(e){setGuardResult({allowed:false,reason:e.message});}
    finally{setGuardBusy(false);}
  }
  const inventory=detail?.mode==='scan' ? (detail?.after || map) : phase==='before' ? (detail?.before || map) : (detail?.after || map);
  const findings=(inventory?.findings || []).filter(f=>[f.rule,f.file,f.summary].join(' ').toLowerCase().includes(query.toLowerCase()));
  const active=detail?.status==='running';
  const violations=(inventory?.policy_violations||[]).filter(v=>severity==='ALL'||v.severity===severity);
  const actions=[{label:'Connect Repository',disabled:!canRun||running,run:()=>setConnector('connect')},{label:'Run Scan',disabled:!canRun||running||!project,run:()=>start('scan')},{label:'Verify Remediation',disabled:!canRun||running||!project?.can_heal,run:()=>start('heal')},{label:'Audit Diff',disabled:!project,run:()=>setTab('guardrail')},{label:'Export SARIF',disabled:!project,run:exportSarif},{label:'Run Environment Doctor',disabled:!online,run:runDoctor},{label:'Executive scorecard',run:()=>setTab('metrics')},{label:'Repository status',run:()=>setTab('repositories')},...projects.map(p=>({label:'Switch project: '+p.name,run:()=>chooseProject(p.id)}))];
  return <div className="shell">
    <a className="skip-link" href="#main-content">Skip to main content</a><aside className="sidebar">
      <div className="brand"><div className="mark">V</div><div>VeriOps<small>VERIFICATION CONSOLE</small></div></div>
      <div className="workspace"><span>WORKSPACE</span><select aria-label="Connected repository" value={projectId||''} onChange={e=>chooseProject(e.target.value)}>{!projects.length&&<option value="">No repository connected</option>}{projects.map(p=><option key={p.id} value={p.id}>{p.name}</option>)}</select><small>{project?.can_heal?'Trusted recipe enabled':project?.can_execute?'Trusted test execution enabled':'Read-only source scan'}</small>{project?.provider&&<small>{({github:'GitHub',gitlab:'GitLab',bitbucket:'Bitbucket',generic_git:'Git'})[project.provider]} · {project.clone_mode} · {project.can_execute?'Execution Trusted':'Read-Only Scan'}</small>}<div className="repo-controls"><button disabled={!canRun||running} onClick={()=>setConnector('connect')}>Connect Codebase</button>{project?.connected_via==='web'&&<button disabled={!canRun||running} onClick={()=>setConnector('sync')}>Sync / Pull Latest</button>}{project&&<button disabled={!canRun||running} onClick={()=>{setRemoveProject(project);setDeleteCheckout(false)}}>Remove Project</button>}</div></div>
      <WorkspaceNav label="Main navigation" mainId="main-content" current={tab} onNavigate={id=>{setTab(id);if(id==='doctor')runDoctor()}} groups={[['Workspace',['overview','repositories','runs','evidence']],['Analyze',['findings','map','compliance','universal']],['Remediate',['guardrail','proposals']],['Operate',['metrics','doctor']]].map(([label,ids])=>({label,items:ids.map(id=>({id,label:tabs.find(x=>x[0]===id)[1]}))}))}/>
      <div className="side-bottom"><span className="local-dot"/> Local-only mode<p>No deployment or automatic source changes.</p></div>
    </aside>
    <main id="main-content">
      <header className="top"><div><div className="eyebrow">LOCAL WORKSPACE{project?' / '+project.name:''}</div><h1 tabIndex={-1}>{tabs.find(x=>x[0]===tab)[1]}</h1></div><div className="actions"><Status value={online?'online':'offline'}/><button onClick={()=>setPalette(true)} aria-label="Open command palette">Commands · Ctrl/⌘ K</button><button onClick={()=>start('scan')} disabled={!online||!canRun||running||!project}>Scan repository</button>{['md','json','xlsx'].map(format=><button key={format} disabled={!online||!project} onClick={()=>exportReport(format)}>Export report {format.toUpperCase()}</button>)}<button className="primary" onClick={()=>start('heal')} disabled={!online||!canRun||running||!project?.can_heal}>{running?'Audit running…':'Verify remediation'}</button></div></header>
      <details className="panel"><summary>Local access {role && '· '+role}</summary><form className="actions" onSubmit={saveToken}><label htmlFor="access-token">Access token</label><input id="access-token" type="password" autoComplete="off" value={token} onChange={e=>setToken(e.target.value)} placeholder="Configured operator or viewer token"/><button type="submit">Apply token / clear if blank</button></form><p className="muted">Only required if local role authentication is configured. Token stays in this browser tab.</p></details>
      <div className="sr-only" role="status" aria-live="polite">{detail?.status?'Audit '+detail.status:''}</div>
      {palette&&<CommandPalette actions={actions} onClose={()=>setPalette(false)}/>}
      {triage&&<Triage onExport={exportReport} finding={triage} revision={inventory?.revision} canPlan={!!projectId} onPreview={canRun&&inventory?.revision===map?.revision?()=>api('/finding-context?'+new URLSearchParams({project:projectId,revision:inventory.revision,file:triage.file,line:String(triage.line),rule:triage.rule_id||triage.rule})):null} onClose={()=>setTriage(null)} onPlan={f=>{setFiles(f.file);setFinding(f.remediation_principle||f.summary);setExpected('');setKind('qa-plan');setConsent(false);setTriage(null);setTab('proposals')}}/>}
      {project?.connected_via==='web'&&project.clone_mode==='full'&&tab==='overview'&&<section className="panel"><h2>Next step: reviewed remediation</h2><p>Revision: <code>{project.head_sha||'Legacy checkout'}</code>. Full history does not grant execution consent.</p>{!project.can_execute?<><label className="consent"><input type="checkbox" checked={trustConfirm} onChange={e=>setTrustConfirm(e.target.checked)}/>I reviewed this exact committed revision and authorize trusted tests (not a security sandbox).</label><label>Operator note<input value={trustNote} onChange={e=>setTrustNote(e.target.value)} maxLength={1000}/></label><button disabled={!canRun||running||repositoryBusy||!trustConfirm||!trustNote.trim()||!project.head_sha} onClick={()=>executionStep('authorize-execution')}>Authorize Execution Trust</button></>:<><button disabled={!canRun||running||repositoryBusy||!!project.starter_recipe} onClick={()=>executionStep('scaffold-recipe')}>Scaffold Verification Recipe</button><p className="muted">Starter recipe is not executable until a reviewed RED reproduction and candidate patch are supplied and registered.</p>{project.starter_recipe&&<code>{project.starter_recipe}</code>}</>}{starter&&<pre className="diff">{JSON.stringify(starter.recipe,null,2)}</pre>}</section>}
      {connector&&<ConnectRepoModal project={connector==='sync'?project:null} onClose={()=>setConnector(null)} onConnected={connected}/>}
      {removeProject&&<section className="panel" role="dialog" aria-label="Remove project confirmation"><h2>Remove {removeProject.name}?</h2><p className="muted">Audit history remains on disk. Existing local repositories are never deleted.</p>{removeProject.connected_via==='web'&&<label><input type="checkbox" checked={deleteCheckout} onChange={e=>setDeleteCheckout(e.target.checked)}/> Also delete the managed checkout</label>}<div className="actions"><button disabled={repositoryBusy} onClick={removeSelected}>Confirm removal</button><button disabled={repositoryBusy} onClick={()=>setRemoveProject(null)}>Cancel</button></div></section>}
      {!projectId && <div className="panel ux-empty-start"><strong>Connect your codebase</strong><p className="muted">Use Connect Codebase to clone from an approved Git host, or register a local checkout with the CLI.</p><code>python -m veriops.projects add my-project /path/to/repo</code></div>}
      {connectionError && <div className="alert" role="alert">{connectionError}</div>}
      {error && <div className="alert" role="alert">{error}<button type="button" onClick={()=>setError('')}>Dismiss</button></div>}
      <div className="subline"><span>Selected scope: {project?.name||'No repository'} · {role||'Local access'}.</span> Candidate proposals require independent verification.</div>
      {tab!=='repositories'&&<RepositorySummary item={repositoryStatuses.find(p=>p.id===projectId)} stale={statusStale} onOpen={()=>setTab('repositories')}/>}
      {tab==='repositories'&&<RepositoryProgress items={repositoryStatuses} stale={statusStale} onInspect={p=>{if(p.id!==projectId)chooseProject(p.id);setSelected(p.latest_run?.id||null);setTab('overview')}}/>}
      {tab==='commands'&&<CommandCenter canRun={canRun} onOpen={(target,kind)=>{setCommandKind(kind);setTab(target)}}/>}
      {tab==='universal'&&<UniversalLab initialKind={commandKind} key={authVersion+':'+(projectId||'workspace')+':'+(project?.head_sha||'')+':'+(commandKind||'')} projects={projects} projectId={projectId} canRun={canRun} running={running} initialTarget={repairTarget} onOpenVerification={revision=>{if(!projectId||!map?.revision||map.revision!==revision){setError('Refresh the repository scan before opening verification for a stale revision.');return}setTab('runtime')}} onAuditCandidate={(patch,revision)=>{if(!map?.revision||map.revision!==revision)return false;setCandidate(patch);setCandidateRevision(revision);setGuardResult(null);setTab('guardrail');return true}} onPlanFinding={(f,revision)=>{if(map?.revision!==revision)return;setFiles(f.file);setFinding(f.remediation_principle||f.description||f.summary||f.rule_id);setExpected('');setKind('test');setConsent(false);setTab('proposals')}}/>}
      {tab==='metrics'&&<Scorecard data={metrics}/>}
      {tab==='doctor'&&<Doctor data={diagnostics} busy={doctorBusy} onRefresh={()=>runDoctor()} onProbe={canRun?()=>runDoctor(true):null}/>}
      {tab==='local-scan-queue'&&<LocalScanQueue project={projectId} revision={map?.revision||project?.head_sha} canRun={canRun} busy={running}/>}
      {tab==='reviewed-commands'&&<ReviewedCommands key={authVersion+':'+projectId+':'+(commandKind||'')} project={projectId} revision={map?.revision||project?.head_sha} initialCommand={commandKind} canRun={canRun} busy={running} load={id=>api('/command-plans?project='+encodeURIComponent(id))} queue={async body=>{const run=await api('/command-runs',{method:'POST',body:JSON.stringify(body)});setRuns(old=>[run,...old.filter(r=>r.id!==run.id)]);setSelected(run.id);setDetail(run);setTab('overview')}}/>}
      {tab==='runtime'&&<ReviewedRuntime key={authVersion+':'+projectId} project={projectId} revision={map?.revision||project?.head_sha} canRun={canRun} busy={running} load={(id)=>api('/runtime-plans?project='+encodeURIComponent(id))} queue={async body=>{const run=await api('/runtime-runs',{method:'POST',body:JSON.stringify(body)});setRuns(old=>[run,...old.filter(r=>r.id!==run.id)]);setSelected(run.id);setDetail(run);setTab('overview')}}/>}
      {tab==='overview' && <>
        {!runs.length&&<Onboarding project={project} scanned={runs.some(r=>r.status==='scanned')} canRun={canRun} running={running} onConnect={()=>setConnector('connect')} onScan={()=>start('scan')} onPlan={()=>setTab('compliance')}/>}
        <section className="hero"><div><div className="eyebrow">VERIFICATION-FIRST ENGINE</div><h2>Prove the failure.<br/>Then prove the fix.</h2><p>Scan committed source in your connected Git checkout. Enable a trusted recipe locally to reproduce a failure and verify a patch.</p></div><div className="hero-result"><small>SELECTED RUN</small><Status value={detail?.status}/><strong>{detail?.id?.slice(0,8) || 'No run yet'}</strong><small>{formatDate(detail?.created_at)}</small></div></section>
        <div className="stats"><Stat label="Service files" value={count(map,'services')} detail="Source inventory"/><Stat label="API routes" value={count(map,'routes')} detail="Declared endpoints"/><Stat label="RED findings" value={count(detail?.before,'findings')} detail="Pre-fix review leads"/><Stat label="GREEN tests" value={detail?.green?.tests ?? '—'} detail="Historical regression suite"/></div>
        <section className="panel"><h2>Audit pipeline</h2><StageProgress run={detail}/></section>
        {detail&&['heal','propose_patch','propose_qa-plan'].includes(detail.mode)&&<div className="two"><Gate name="RED · Reproduction" stage={detail.red} success={detail.progress?.stages?.some(s=>['red','reproduce'].includes(s.id)&&s.status==='complete')||detail.status==='verified'} gateStatus={detail.progress?.stages?.find(s=>s.id==='red'||s.id==='reproduce')?.status}/>{detail.mode!=='propose_patch'&&<Gate name="GREEN · Regression" stage={detail.green} success={detail.progress?.stages?.some(s=>s.id==='green'&&s.status==='complete')||detail.status==='verified'} gateStatus={detail.progress?.stages?.find(s=>s.id==='green')?.status}/>}</div>}
        {detail?.error && <div className="alert">{detail.error}</div>}
      </>}
      {tab==='findings' && <section className="panel"><div className="section-head"><h2>Static review leads</h2><div className="actions"><select aria-label="Audit phase" value={phase} onChange={e=>setPhase(e.target.value)}><option value="before">Before patch</option><option value="after">After patch</option></select><input aria-label="Search findings" placeholder="Search findings…" value={query} onChange={e=>setQuery(e.target.value)}/></div></div><p className="muted">{detail?.[phase] ? 'Selected run snapshot' : 'Current checkout — run an audit for historical evidence'}. Findings are review leads, not a comprehensive security verdict.</p>{findings.length?<Paged items={findings} label="findings" resetKey={query+':'+phase+':'+projectId+':'+selected}>{(items,start)=>items.map((f,i)=><article className="finding" key={start+i}><div className="section-head"><h3>{rules[f.rule]?.[0]||f.rule}</h3><span className="tag">Review required</span></div><p>{f.summary}</p><code>{f.file}:{f.line}</code><p className="muted">{rules[f.rule]?.[2]}</p><button onClick={()=>setTriage(f)}>Triage finding</button><button disabled={!projectId} onClick={()=>{setFiles(f.file);setFinding(f.summary);setKind('test');setConsent(false);setTab('proposals');}}>Prepare reproduction proposal</button></article>)}</Paged>:<Empty>No matching review leads.</Empty>}</section>}
      {tab==='findings'&&inventory?.unified_scan&&<UnifiedFindings key={projectId+':'+inventory.revision} report={inventory.unified_scan} onTarget={canRun&&project?.can_execute&&inventory.revision===map?.revision?(f,revision)=>{setRepairTarget({target:f.remediation_target,revision,file:f.file,line:f.line});setTab('universal')}:null}/>}
      {tab==='map' && <><div className="section-head"><h2>Current source inventory</h2><div className="actions"><button disabled={!map} onClick={()=>download('system-map.json',pretty(map))}>Export JSON</button><button disabled={!projectId} onClick={exportSarif}>Export SARIF</button></div></div><section className="panel">{map?.revision&&<><p className="muted">Commit: <code>{map.revision}</code></p><p className="muted">{map.coverage} Scanned: {map.scanned_files}; skipped by limits: {map.skipped_files}.</p></>}<h3>Service entry points</h3><Table headers={['Source file','Entry points']} rows={map?.services?.map(s=>[<code>{s.file}</code>,s.entry_points.join(', ')||'—'])}/><h3>API routes</h3><Table headers={['Method','Path','Handler']} rows={map?.routes?.map(r=>[<span className="tag">{r.method}</span>,<code>{r.path}</code>,r.handler])}/><h3>Queue consumers</h3><Table headers={['Topic','Handler','Source']} rows={map?.consumers?.map(r=>[r.topic,r.handler,r.file])}/><h3>Database models</h3><Table headers={['Table','Source']} rows={map?.database_models?.map(r=>[r.table,r.file])}/><h3>Sensitive flow candidates</h3><Table headers={['Ingress fields','Sink','Source']} rows={map?.sensitive_flow_candidates?.map(r=>[r.ingress_names.join(', '),r.sink,r.file+':'+r.line])}/><h3>Parse errors</h3><Table headers={['Source','Error']} rows={map?.parse_errors?.map(r=>[r.file,r.error])}/></section></>}
      {tab==='runs' && <section className="panel"><div className="section-head"><h2>Audit runs</h2><span className="muted">Run history</span></div><RunFilters query={runQuery} setQuery={setRunQuery} status={runStatus} setStatus={setRunStatus} total={historyRows.length} visible={filteredHistory.length} options={[...new Set(historyRows.map(r=>r.status))].sort()}/><Table headers={['Run ID','Created','Status','Action']} resetKey={runQuery+':'+runStatus+':'+projectId} rows={filteredHistory.map(r=>[<code>{r.id.slice(0,8)}</code>,formatDate(r.created_at),<Status value={r.status}/>,<button onClick={()=>{setSelected(r.id);setDetail(r);setTab(r.mode?.startsWith('propose_')?'proposals':'evidence');}}>Inspect</button>])}/>{runs.length===100&&!historyEnd&&<button onClick={loadOlder} disabled={historyBusy}>{historyBusy?'Loading…':'Load older runs'}</button>}</section>}
      {tab==='compliance'&&<section className="panel"><div className="section-head"><h2>Compliance &amp; Policy Violations</h2><div className="actions"><select aria-label="Policy severity" value={severity} onChange={e=>setSeverity(e.target.value)}>{['ALL','BLOCKER','HIGH','MEDIUM'].map(v=><option key={v}>{v}</option>)}</select><select aria-label="Policy snapshot" value={phase} onChange={e=>setPhase(e.target.value)}><option value="before">Before / current</option><option value="after">After patch</option></select></div></div><p className="muted">Static review leads, not certification of HIPAA compliance. Evidence descriptions omit literal identifiers and credential values.</p><div className="actions">{policyPacks.map(p=><span className="tag" key={p.name}>{p.name} · {p.rule_count} rules</span>)}</div>{inventory?.policy_skipped_files>0&&<p className="alert">Incomplete scan: {inventory.policy_skipped_files} files exceeded limits.</p>}{violations.length?<Paged items={violations} label="policy leads" resetKey={severity+':'+phase+':'+projectId+':'+selected}>{(items,start)=>items.map((v,i)=><article className="finding" key={v.fingerprint+':'+(start+i)}><div className="section-head"><h3>{v.rule_id}</h3><span className={"severity "+v.severity}>{v.severity}</span></div><code>{v.file}:{v.line}</code><p>{v.evidence_snippet}</p><p className="muted">{v.remediation_principle}</p><button onClick={()=>setTriage(v)}>Triage finding</button><button disabled={!projectId} onClick={()=>{setFiles(v.file);setFinding(v.remediation_principle);setKind('test');setConsent(false);setTab('proposals')}}>Prepare reproduction proposal</button></article>)}</Paged>:<Empty>{inventory?'No matching policy leads in this snapshot.':'Connect and scan a repository first.'}</Empty>}</section>}
      {tab==='guardrail'&&<section className="panel"><h2>Diff Guardrail Sandbox</h2><p className="muted">Paste a Git unified diff for the committed repository HEAD. The static gate never modifies your live checkout or executes tests. Limit: 5 source files, 250 added/deleted lines. A static pass is not a verified fix.</p>{candidateRevision&&<p role="status">Selected candidate revision: <code>{candidateRevision}</code>. Editing the patch clears its evidence binding.</p>}<form className="proposal-form" onSubmit={checkDiff}><label>Candidate unified diff<textarea rows={14} value={candidate} maxLength={262144} required onChange={e=>{setCandidate(e.target.value);setCandidateRevision('');setGuardResult(null)}} placeholder="diff --git a/src/... b/src/..."/></label><button className="primary" disabled={!canRun||!projectId||!candidate.trim()||guardBusy}>{guardBusy?'Checking…':'Audit candidate diff'}</button></form>{guardResult&&<div className="panel"><div className="section-head"><h3>Guardrail result</h3><Status value={guardResult.allowed?'passed':'blocked'}/></div><p>{guardResult.reason}</p>{guardResult.revision&&<code>{guardResult.revision}</code>}{guardResult.blast_radius&&<p>Changed files: {guardResult.blast_radius.files} · Added/deleted lines: {guardResult.blast_radius.lines_changed} · Within budget: {String(guardResult.blast_radius.within_budget)}</p>}{guardResult.new_policy_violations?.map((v,i)=><article className="finding" key={i}><strong>{v.severity} · {v.rule_id}</strong><p><code>{v.file}:{v.line}</code> {v.evidence_snippet}</p><p>{v.remediation_principle}</p></article>)}</div>}</section>}
      {tab==='proposals' && <>
        <section className="panel"><div className="section-head"><h2>AI-assisted remediation</h2><Status value={profileReady?'configured':'not configured'}/></div>
          <p className="muted">The provider receives only the committed code files you select. Review them for secrets before consenting. Generated code is unverified until independently tested.</p>
          {!profileReady&&<p className="muted">Configure VERIOPS_AI_BASE_URL, VERIOPS_AI_MODEL and optionally VERIOPS_AI_API_KEY in the server environment and restart.</p>}
          {!projectId?<Empty>Select a registered real repository first.</Empty>:<form className="proposal-form" onSubmit={propose}>
            <label>AI workspace profile<select value={proposalWorkspace} onChange={e=>{setProposalWorkspace(e.target.value);setConsent(false)}}><option value="">Repository / server profile</option>{proposalWorkspaces.map(w=><option key={w.id} value={w.id}>{w.id}</option>)}</select></label><label>Proposal type<select value={kind} onChange={e=>{setKind(e.target.value);setConsent(false);}}><option value="test">Reproduction test</option><option value="patch">Candidate fix (requires RED)</option><option value="qa-plan">Verified QA fix plan (requires RED)</option></select></label>
            <label>Test adapter<select value={adapter} onChange={e=>{setAdapter(e.target.value);setConsent(false);}}><option value="pytest">Python / pytest</option><option value="node">Node.js native test</option><option value="maven">Java / Maven</option><option value="gradle">Java / Gradle</option><option value="playwright">Web QA / Playwright</option></select></label>
            <label>Committed source paths (one per line)<textarea rows={4} required value={files} onChange={e=>{setFiles(e.target.value);setConsent(false);}} placeholder="src/service.py"/></label>
            <label>Finding and expected behavior<textarea rows={4} required maxLength={4000} value={finding} onChange={e=>{setFinding(e.target.value);setConsent(false);}}/></label>
            {kind!=='test'&&<><label>Expected failing test IDs (one per line)<textarea rows={3} required value={expected} onChange={e=>{setExpected(e.target.value);setConsent(false);}}/></label>{!project?.can_execute&&<p className="alert">Enable trusted execution locally with --trust-execution before requesting a patch.</p>}</>}
            <label className="consent"><input type="checkbox" checked={consent} onChange={e=>setConsent(e.target.checked)}/>I reviewed the selected source and authorize sending it to the configured AI provider. For a patch, I authorize the trusted RED test run.</label>
            <button className="primary" disabled={!online||!canRun||!profileReady||running||!consent||!lines(files).length||!finding.trim()||(kind!=='test'&&(!project?.can_execute||!lines(expected).length))}>{running?'Working…':'Generate proposal'}</button>
          </form>}
        </section>
        {detail?.mode==='reviewed-command'&&<ReviewedCommandEvidence envelope={detail.command_evidence}/>}
        {detail?.mode==='runtime'&&<RuntimeEvidence envelope={detail.runtime_evidence}/>}
        {detail?.mode?.startsWith('propose_')&&<section className="panel"><div className="section-head"><h2>Proposal result</h2><Status value={detail.status}/></div>{detail.error&&<p className="alert">{detail.error}</p>}{detail.proposal&&<><p className="muted">{detail.status==='verified'?'Verified by RED/GREEN and policy gates — review before applying.':'Unverified proposal — review before committing tests or applying any change.'}</p>{detail.remediation_steps?.length>0&&<><h3>Step-by-Step Fix Plan</h3><p>{detail.proposal.root_cause}</p><ol>{detail.remediation_steps.map(s=><li key={s.step_number}><strong>{s.target_file}</strong><p>{s.action}</p><small>{s.verification_hint}</small></li>)}</ol></>}<pre className="diff">{detail.proposal.content||detail.proposal.patch||detail.proposal.candidate_patch}</pre>{detail.patch&&<><p className="muted">SHA-256 verified: <code>{detail.patch_sha256}</code></p><button onClick={()=>download('verified.patch',detail.patch,'text/plain')}>Download verified patch</button></>}<div className="actions"><button onClick={()=>download('proposal.json',pretty(detail.proposal))}>Download proposal JSON</button>{detail.proposal.content&&<button onClick={()=>download(detail.proposal.path.split('/').at(-1),detail.proposal.content,'text/plain')}>Download proposed test</button>}{detail.proposal.patch&&<button onClick={()=>download('candidate.patch',detail.proposal.patch,'text/plain')}>Download unverified candidate</button>}</div>{detail.candidate_recipe&&<><p className="muted">Candidate recipe saved locally. Review the patch, then register this recipe with trusted execution and use Verify remediation.</p><code>{'.veriops/runs/'+detail.id+'/proposal/recipe.json'}</code></>}</>}{detail.red&&<Gate name="RED reproduction evidence" stage={detail.red} success={detail.red.exit_code===1}/>}</section>}
        <section className="panel"><h2>GitHub publication</h2><p className="muted">{githubAvailable?'GitHub CLI detected. Authentication and remote base are checked at publication.':'Install GitHub CLI to publish verified remediation pull requests.'} Use the documented local publication command after review. No automatic merge.</p><code>python -m veriops.github_publish --help</code></section>
      </>}
      {tab==='evidence' && <>{!detail?<Empty>Start an audit or select a run from Audit history.</Empty>:<><section className="panel"><div className="section-head"><h2>Run {detail.id.slice(0,8)}</h2><Status value={detail.status}/></div><p className="muted">{detail.mode==='scan'?'Read-only snapshot:':'Baseline:'} <code>{detail.baseline_ref||'Pending'}</code></p><div className="actions"><button onClick={()=>download('run-'+detail.id+'.json',pretty(detail))}>Export evidence JSON</button><button onClick={()=>download('VERIOPS_REPORT.md',report(detail),'text/markdown')}>Export Markdown report</button><button disabled={!detail.patch||detail.status!=='verified'} onClick={()=>download('verified.patch',detail.patch,'text/plain')}>Download verified patch</button></div>{detail.error&&<p className="alert">{detail.error}</p>}</section>{detail.mode!=='scan'&&<div className="two"><Gate name="RED evidence" stage={detail.red} success={detail.red?.exit_code===1&&detail.status==='verified'}/><Gate name="GREEN evidence" stage={detail.green} success={detail.green?.exit_code===0&&detail.status==='verified'}/></div>}<section className="panel"><h2>Verified source diff</h2>{detail.patch&&detail.patch_sha256&&<p className="muted">SHA-256 verified: <code>{detail.patch_sha256}</code></p>}{detail.patch?<pre className="diff">{detail.patch}</pre>:<Empty>A patch is available only after successful verification.</Empty>}</section></>}</>}
      <details className="panel"><summary>Engineering terms</summary><dl><dt>RED / GREEN gate</dt><dd>Reproduce a deterministic failure, then pass the complete regression suite.</dd><dt>Detached worktree</dt><dd>A temporary checkout of a specific Git commit; not a security sandbox.</dd><dt>SHA-256 digest</dt><dd>A fingerprint of exact patch bytes, checked before download.</dd><dt>Taint chain</dt><dd>A sequence of observed data-flow locations. Static review leads do not prove cross-service flows.</dd></dl></details><footer>VeriOps · Connected Git repositories · Human-reviewed remediation recipes · No automatic deployment</footer>
    </main>
  </div>;
}
