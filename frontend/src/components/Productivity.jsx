import React,{useEffect,useRef,useState} from 'react';
import {download} from '../api.js';

function Dialog({title,onClose,children,drawer=false}){
  const ref=useRef(null);
  const closeRef=useRef(onClose);closeRef.current=onClose;
  useEffect(()=>{
    const el=ref.current;const previous=document.activeElement;
    el.showModal();
    el.querySelector('[data-autofocus]')?.focus();
    return ()=>{if(el.open)el.close();if(previous instanceof HTMLElement&&previous.isConnected)previous.focus()};
  },[]);
  return <dialog ref={ref} className={'repo-dialog '+(drawer?'triage-drawer':'')} aria-label={title} onCancel={e=>{e.preventDefault();closeRef.current()}}>
    <div className="section-head"><h2>{title}</h2><button onClick={onClose} aria-label={'Close '+title}>Close</button></div>{children}
  </dialog>
}
export function CommandPalette({actions,onClose}){
  const [query,setQuery]=useState('');
  const items=actions.filter(x=>x.label.toLowerCase().includes(query.trim().toLowerCase()));
  return <Dialog title="Command palette" onClose={onClose}>
    <label>Search commands<input data-autofocus value={query} onChange={e=>setQuery(e.target.value)} onKeyDown={e=>{if(e.key==='Enter'&&items.find(x=>!x.disabled)){onClose();items.find(x=>!x.disabled).run()}}}/></label>
    <p className="muted" role="status">{items.length} matching commands · Enter to run · Esc to close</p><div className="command-results">{items.map(x=><button key={x.label} disabled={x.disabled} onClick={()=>{onClose();x.run()}}>{x.label}</button>)}</div>
    {!items.length&&<p>No matching commands.</p>}
  </Dialog>
}
export function Triage({finding,onClose,onPlan,canPlan,revision,onPreview,onExport}){
  const [copied,setCopied]=useState('');
  const [preview,setPreview]=useState(null);
  const [previewError,setPreviewError]=useState('');
  const risk=finding.remediation_principle||finding.summary||'Review the indicated source and reproduce the issue.';
  const prompt='At the committed revision '+(revision||'shown in VeriOps')+', inspect '+finding.file+':'+finding.line+'. First call veriops_get_file_guardrails for that file. Reproduce the reported review lead with a deterministic test. Use veriops_audit_diff and veriops_verify_diff_in_worktree before finalizing. Never modify protected tests or apply unverified patches. Finding: '+risk;
  return <Dialog title="Finding triage" onClose={onClose} drawer>
    <p className={'severity '+(finding.severity||'MEDIUM')}>{finding.severity||'Review required'} · {finding.rule_id||finding.rule}</p>
    <h3>Business and security risk</h3><p>{risk}</p>
    <h3>Source location</h3><code>{finding.file}:{finding.line}</code><p className="muted">Revision: {revision||'Unknown'}. Redacted structural evidence; raw PHI or arbitrary source is not exposed by this panel.</p>
    <pre className="diff"><mark>{finding.evidence_snippet||finding.summary||'No structural snippet available.'}</mark></pre>{onPreview&&<button onClick={async()=>{try{setPreview(await onPreview());setPreviewError('')}catch(e){setPreviewError(e.message)}}}>Inspect masked source context</button>}{previewError&&<p role="alert">{previewError}</p>}{preview&&<><p className="muted">{preview.coverage}</p><pre className="diff">{preview.lines.map(l=><React.Fragment key={l.line}>{l.highlight?<mark>{l.line}: {l.text}</mark>:<span>{l.line}: {l.text}</span>}{'\n'}</React.Fragment>)}</pre></>}
    {finding.taint_chain?.length>0&&<><h3>Observed static taint chain</h3><ol>{finding.taint_chain.map((step,i)=><li key={i}><code>{step.file}:{step.line}</code> · {step.message}</li>)}</ol></>}
    <p>Confirm the lead before calling it a vulnerability. A verified fix requires committed RED reproduction, execution trust and source-disclosure consent.</p>
    <div className="actions"><button className="primary" disabled={!canPlan} onClick={()=>onPlan(finding)}>Generate verified fix plan</button><button onClick={async()=>{try{await navigator.clipboard.writeText(prompt);setCopied('Prompt copied.')}catch{setCopied('Clipboard unavailable; select the prompt below.')}}}>Copy MCP Prompt</button></div>
    {onExport&&<div className="actions">{['md','json','xlsx'].map(f=><button key={f} onClick={()=>onExport(f)}>Export report {f.toUpperCase()}</button>)}</div>}<p role="status">{copied}</p><details><summary>View MCP prompt</summary><pre className="diff">{prompt}</pre></details>
  </Dialog>
}
export function Onboarding({project,scanned,canRun,running,onConnect,onScan,onPlan}){
  return <section className="panel"><h2>Get started with VeriOps</h2><ol className="onboarding ux-onboarding">
    <li data-complete={!!project}><strong>{project?'Connected':'Connect a repository'}</strong><p>Use an approved Git URL or a local checkout. No preloaded demo data.</p><button disabled={!canRun||running} onClick={onConnect}>Connect a repository</button></li>
    <li data-complete={!!scanned}><strong>{scanned?'Audit recorded':'Run compliance and security scan'}</strong><p>Discover actual committed source without executing code.</p><button disabled={!project||!canRun||running} onClick={onScan}>Start compliance scan</button></li>
    <li><strong>Generate and verify a fix</strong><p>Prepare RED reproduction and explicitly approve trusted execution.</p><button disabled={!project} onClick={onPlan}>Review findings and plan</button></li>
  </ol></section>
}
export function Scorecard({data}){
  const show=v=>v??'Not measured';
  return <section className="panel"><h2>Executive &amp; compliance scorecard</h2>{!data?<p role="status">No metrics loaded.</p>:<>
    <div className="stats">{[['Workspace posture',show(data.workspace_score)],['Verified fixes',data.verified_fixes],['Gate-blocked candidates',data.gate_blocked_candidates],['Mean verification time',data.mttvf_seconds==null?'Not measured':data.mttvf_seconds+' s'],['Blocked outcome rate',data.regression_prevention_rate==null?'Not measured':(data.regression_prevention_rate*100).toFixed(1)+'%']].map(([name,value])=><article className="stat" key={name}><span>{name}</span><strong>{value}</strong></article>)}</div>
    {data.projects.map(p=><article className="finding" key={p.project_id}><h3>{p.project_id}</h3><p>Score: {show(p.score)} · {p.coverage_complete?'Complete tracked-source scan':p.stale?'Stale scan — rescan current revision':'Incomplete or not scanned'}</p><code>{p.revision||'No revision'}</code>{Object.entries(p.packs).map(([name,counts])=><p key={name}>{name}: {counts===null?'Not measured':Object.entries(counts).map(([level,n])=>level+' '+n).join(', ')||'No matching review leads'}</p>)}</article>)}
    {data.audit_integrity&&<p>Local metadata audit chain: {data.audit_integrity.valid?'Integrity check passed':'Integrity check failed'} ({data.audit_integrity.events_checked} events). Not an externally signed audit ledger.</p>}<p className="muted">{data.methodology}</p></>}</section>
}
export function Doctor({data,onRefresh,onProbe,busy}){
  return <section className="panel"><div className="section-head"><h2>Environment doctor</h2><div className="actions"><button disabled={busy} onClick={onRefresh}>Refresh diagnostics</button><button disabled={!data} onClick={()=>download('veriops-doctor.json',JSON.stringify(data,null,2))}>Download diagnostics</button>{onProbe&&<button disabled={busy} onClick={onProbe}>Probe AI transport</button>}</div></div>{!data?<p role="status">{busy?'Checking environment…':'No diagnostics yet.'}</p>:<><p>{data.note}</p>{Object.entries(data.checks).map(([name,item])=><article className="finding" key={name}><h3>{name}</h3><p>{item.status} {item.version||''} {item.reachability||''} {item.registration||''}</p>{item.browser_installation&&<p>Browser cache: {item.browser_installation}</p>}{item.client_configurations&&<p>{Object.entries(item.client_configurations).map(([k,v])=>k+": "+v).join(" · ")}</p>}<code>{item.fix}</code></article>)}</>}</section>
}
