import React, {useEffect,useState} from 'react';
import {download} from './api.js';
const fmt=value=>value?new Date(value).toLocaleString():'—';
const pretty=value=>JSON.stringify(value,null,2);
function Status({value}){return <span className={'status '+value}><i/>{value}</span>}
async function request(token,path,options={}){
  const response=await fetch('/v1'+path,{...options,cache:'no-store',headers:{'Content-Type':'application/json',...(token?{Authorization:'Bearer '+token}:{}),...options.headers}});
  const body=await response.json().catch(()=>null);
  if(!response.ok)throw new Error(typeof body?.detail==='string'?body.detail:'Request failed ('+response.status+')');
  return body;
}
export default function EnterpriseApp(){
  const [input,setInput]=useState('');
  const [token,setToken]=useState('');
  const [identity,setIdentity]=useState(null);
  const [projects,setProjects]=useState([]);
  const [runs,setRuns]=useState([]);
  const [events,setEvents]=useState([]);
  const [project,setProject]=useState('');
  const [revision,setRevision]=useState('');
  const [selected,setSelected]=useState('');
  const [detail,setDetail]=useState(null);
  const [error,setError]=useState('');
  const [busy,setBusy]=useState(false);
  useEffect(()=>{
    if(!token)return;
    let stop=false,timer;
    async function refresh(){
      try{
        const [me,p,r,e]=await Promise.all([request(token,'/me'),request(token,'/projects'),request(token,'/runs'),request(token,'/events')]);
        const d=selected?await request(token,'/runs/'+encodeURIComponent(selected)):null;
        if(stop)return;
        setIdentity(me);setProjects(p);setRuns(r);setEvents(e);setDetail(d);setError('');
      }catch(err){if(!stop){setError(err.message);setIdentity(null);setProjects([]);setRuns([]);setEvents([]);setDetail(null);}}
      finally{if(!stop)timer=setTimeout(refresh,2500);}
    }
    refresh();return()=>{stop=true;clearTimeout(timer)};
  },[token,selected]);
  function login(e){e.preventDefault();setToken(input.trim());setInput('');setIdentity(null);setProjects([]);setRuns([]);setEvents([]);setSelected('');setDetail(null);setProject('');setRevision('');setError('');}
  function choose(e){setProject(e.target.value);setRevision(projects.find(p=>p.id===e.target.value)?.revision||'');}
  async function scan(e){
    e.preventDefault();setBusy(true);setError('');
    try{const job=await request(token,'/runs',{method:'POST',headers:{'Idempotency-Key':crypto.randomUUID()},body:JSON.stringify({project_id:project,revision})});setSelected(job.id);}
    catch(err){setError(err.message);}finally{setBusy(false);}
  }
  const map=detail?.result;
  return <div className="shell"><aside className="sidebar"><div className="brand"><div className="mark">V</div><div>VeriOps<small>ENTERPRISE CONTROL PLANE</small></div></div><div className="workspace"><span>TENANT</span><strong>{identity?.tenant_id||'Not authenticated'}</strong><small>{identity?.role||'Connect your account'}</small></div><div className="side-bottom"><span className="local-dot"/> Read-only worker<p>Execution and publication require separate approved verification workers.</p></div></aside>
  <main><header className="top"><div><div className="eyebrow">TENANT-SCOPED / REPOSITORY SECURITY</div><h1>Audit operations</h1></div><Status value={identity?'online':'offline'}/></header>
  <section className="panel"><h2>Connect workspace</h2><p className="muted">Enter an administrator-issued tenant token. Tokens remain in memory only.</p><form className="actions" onSubmit={login}><label htmlFor="enterprise-token">API token</label><input id="enterprise-token" type="password" required value={input} autoComplete="off" onChange={e=>setInput(e.target.value)}/><button className="primary">Connect</button><button type="button" onClick={()=>{setToken('');setIdentity(null);setProjects([]);setRuns([]);setEvents([]);setSelected('');setDetail(null);setProject('');setRevision('');setError('')}}>Disconnect</button></form></section>
  {error&&<div className="alert" role="alert">{error}</div>}
  {identity&&<><section className="panel"><h2>Registered repositories</h2>{!projects.length?<div className="empty">No repositories registered. Ask your administrator to connect a real Git checkout.</div>:<form className="proposal-form" onSubmit={scan}><label>Repository<select aria-label="Repository" required value={project} onChange={choose}><option value="">Choose repository</option>{projects.map(p=><option value={p.id} key={p.id}>{p.name}</option>)}</select></label><label>Immutable commit SHA<input value={revision} onChange={e=>setRevision(e.target.value)} required pattern="[a-f0-9]{40}"/></label><button className="primary" disabled={busy||identity.role!=='operator'||!project}>Queue repository scan</button></form>}</section>
  <section className="panel"><h2>Audit runs</h2>{!runs.length?<div className="empty">No audits submitted.</div>:<div className="table-wrap"><table><thead><tr><th>Project</th><th>Revision</th><th>Trigger</th><th>Status</th><th>Created</th><th>Evidence</th></tr></thead><tbody>{runs.map(r=><tr key={r.id}><td>{projects.find(p=>p.id===r.project_id)?.name||r.project_id}</td><td><code>{r.revision.slice(0,12)}</code></td><td>{r.trigger}{r.pr_number?' #'+r.pr_number:''}</td><td><Status value={r.status}/></td><td>{fmt(r.created_at)}</td><td><button onClick={()=>{setSelected(r.id);setDetail(null)}}>Inspect</button></td></tr>)}</tbody></table></div>}</section>
  {detail&&<section className="panel"><div className="section-head"><h2>Audit evidence</h2><Status value={detail.status}/></div><p className="muted"><code>{detail.revision}</code></p>{detail.error&&<div className="alert">{detail.error}</div>}{map&&<><p className="muted">{map.coverage}</p><div className="stats">{[['Files',map.scanned_files],['Routes',map.routes?.length],['Models',map.database_models?.length],['Review leads',map.findings?.length]].map(([label,value])=><div className="stat" key={label}><span>{label}</span><strong>{value??'—'}</strong></div>)}</div><div className="actions"><button onClick={()=>download('system-map.json',pretty(map))}>Export system map</button><button onClick={()=>download('run-'+detail.id+'.json',pretty(detail))}>Export evidence</button></div><h3>Review leads (not confirmed vulnerabilities)</h3>{map.findings?.length?map.findings.map((f,i)=><article key={i} className="finding"><strong>{f.rule}</strong><p>{f.summary}</p><code>{f.file}:{f.line}</code></article>):<div className="empty">No matching static leads. This is not a security certification.</div>}<details><summary>Full source inventory</summary><pre className="diff">{pretty(map)}</pre></details></>}</section>}
  <section className="panel"><h2>Audit trail</h2><div className="table-wrap"><table><thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Subject</th></tr></thead><tbody>{events.map(e=><tr key={e.id}><td>{fmt(e.created_at)}</td><td>{e.actor}</td><td>{e.action}</td><td><code>{e.subject}</code></td></tr>)}</tbody></table></div></section></>}
  <footer>VeriOps · Real committed source · Tenant-scoped evidence · No autonomous production changes</footer></main></div>
}
