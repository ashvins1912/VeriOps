import React,{useState} from 'react';
import {Paged} from './UX.jsx';
export default function DeepSystemEvidence({report,onChooseRepair}){
 const [query,setQuery]=useState('');
 const findings=report.findings||[];
 const checks=report.integration_checks||[];
 const visible=findings.filter(f=>[f.rule_id,f.message,f.location?.file].join(' ').toLowerCase().includes(query.trim().toLowerCase()));
 const coverage=(report.coverage||[]).flatMap(p=>(p.unresolved||[]).map(row=>({...row,project:p.project})));
 return <section aria-label="Deep system evidence"><h4>Deep system analysis</h4>
 <p role="status">Bounded static review only. Unsupported or unresolved integrations are not verified.</p>
 <div className="stats">{[['Files',report.graph_counts?.files],['Graph nodes',report.graph_counts?.nodes],['Graph edges',report.graph_counts?.edges],['Review leads',findings.length],['Integration checks',checks.length],['Unresolved checks',checks.filter(x=>x.status==='UNRESOLVED').length]].map(([label,value])=><article className="stat" key={label}><span>{label}</span><strong>{value??'—'}</strong></article>)}</div>
 <label>Search system findings<input type="search" value={query} onChange={e=>setQuery(e.target.value)}/></label>
 <p role="status">{visible.length} of {findings.length} review leads</p>
 <Paged items={visible} label="system findings" resetKey={query}>{items=>items.map(f=><article className="finding" key={f.finding_id}><strong>{f.rule_id}</strong><p>{f.message}</p><code>{f.location?.file}:{f.location?.line??'unknown'}{f.location?.column?':'+f.location.column:''}</code>
 {f.remediation_handoff&&<><p>Scoped repair candidate available; verification and approval required.</p>{onChooseRepair&&<button type="button" onClick={()=>onChooseRepair(f)}>Choose scoped repair candidate</button>}</>}
 {f.expected&&<details><summary>Expected versus supplied</summary><pre>{JSON.stringify({expected:f.expected,actual:f.actual},null,2)}</pre></details>}
 {f.steps?.length>1&&<details><summary>Declared evidence path</summary>{f.steps.map((s,i)=><p key={i}><code>{s.project}/{s.file}:{s.line??'unknown'}</code></p>)}</details>}
 </article>)}</Paged>
 <details><summary>Integration checks ({checks.length})</summary><Paged items={checks} label="integration checks">{items=>items.map((c,i)=><article key={c.call+':'+i}><strong>{c.status}</strong><p>{c.reason||'Declared or literal subset only'}</p><code>{c.call}</code></article>)}</Paged></details>
 <details><summary>Coverage limitations ({coverage.length})</summary><Paged items={coverage} label="coverage limitations">{items=>items.map((c,i)=><p key={i}>{c.project}/{c.file}: {c.layer} — {c.reason}</p>)}</Paged></details>
 </section>;
}
