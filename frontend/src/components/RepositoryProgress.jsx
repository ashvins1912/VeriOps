import React,{useState} from 'react';

const labels={scan:'Read-only scan',heal:'Remediation verification',propose_test:'Test proposal',propose_patch:'Candidate proposal', 'propose_qa-plan':'Verified QA plan'};
const readiness={read_only:'Read-only scan',recipe_required:'Reviewed recipe required',verification_ready:'Verification ready'};
const names={complete:'Complete',running:'Running',pending:'Pending',blocked:'Blocked',not_run:'Not run'};
const date=value=>value?new Date(value).toLocaleString():'Not recorded';

export function StageProgress({run}){
  if(!run)return <p className="muted">No audit started. Run a repository scan first.</p>;
  const stages=run.progress?.stages;
  if(!stages?.length)return <p className="muted">Run status: {run.status}. This historical run has no recorded milestone timeline.</p>;
  const complete=stages.filter(s=>s.status==='complete').length;
  const current=stages.find(s=>s.status==='running');
  const blocked=stages.find(s=>s.status==='blocked');
  const unknown=run.status==='running'&&!current;
  return <div className="stage-progress">
    <p className="muted">{labels[run.mode]||run.mode} · {complete} of {stages.length} milestones complete (not a time estimate).</p>
    <progress aria-label="Completed audit milestones" value={complete} max={stages.length}/>
    <p role="status" aria-live="polite">{current?'Current step: '+current.label:blocked?'Blocked at: '+blocked.label:unknown?'Preparing run…':run.status==='scanned'?'Scan complete — verification was not requested.':run.status==='proposed'?'Proposal saved — not a verified fix.':run.status==='verified'?'Verification complete.':'Run stopped.'}</p>
    <ol className="stage-list">{stages.map((stage,i)=><li key={stage.id}>
      <span className="stage-index">{i+1}</span><div><strong>{stage.label}</strong>{stage.started_at&&<small>Started {date(stage.started_at)}{stage.finished_at?' · Finished '+date(stage.finished_at):''}</small>}</div>
      <span className={'milestone '+stage.status}>{names[stage.status]||stage.status}</span>
    </li>)}</ol>
    <p className="muted">Last recorded stage update: {date(run.progress.updated_at)}.</p>
    {run.mode==='scan'&&<p className="muted">RED, candidate patch and GREEN gates are not applicable to read-only scans.</p>}
  </div>
}
export function RepositorySummary({item,stale,onOpen}){
  if(!item)return null;
  const run=item.latest_run;
  const current=run?.progress?.stages?.find(s=>s.status==='running');
  return <section className="panel repo-summary" aria-label="Selected repository status">
    <div><strong>{item.id}</strong><p className="muted">{readiness[item.readiness]} · {run?labels[run.mode]||run.mode:'No audit yet'} · {run?.status||'not started'}</p>
    <p role="status">{stale?'Live status unavailable; last recorded state shown.':current?'Current step: '+current.label:item.next_action}</p></div>
    <button onClick={onOpen}>Repository status</button>
  </section>
}
export function RepositoryProgress({items,stale,onInspect}){
  const [query,setQuery]=useState('');
  const filtered=items.filter(p=>p.id.toLowerCase().includes(query.trim().toLowerCase()));
  return <section className="panel"><div className="section-head"><h2>All repositories</h2><span className="muted">{items.length} connected · {items.filter(p=>p.latest_run?.status==='running').length} running</span></div>
    {stale&&<p role="status">Live status unavailable; last recorded state shown.</p>}
    <label className="ux-search">Find repository<input type="search" aria-label="Find repository" value={query} onChange={e=>setQuery(e.target.value)} placeholder="Repository ID"/></label>{!filtered.length&&<div className="empty">{items.length?'No repositories match your search.':'No connected repositories yet.'}</div>}
    {filtered.map(p=><article className="repo-progress-card" key={p.id}>
      <div className="section-head"><h3>{p.id}</h3><span className="milestone">{readiness[p.readiness]}</span></div>
      <p>Latest audit: <strong>{p.latest_run?.status||'Not started'}</strong> · {p.run_count} recorded runs</p>
      <p className="muted">Last completed scan: {date(p.last_scan_at)} {p.last_scan_revision&&<code>{p.last_scan_revision.slice(0,12)}</code>}</p>
      <StageProgress run={p.latest_run}/>
      <p>{p.next_action}</p>
      {p.latest_run?.error&&<p className="alert">{p.latest_run.error}</p>}
      <button onClick={()=>onInspect(p)}>Open repository</button>
    </article>)}
  </section>
}
