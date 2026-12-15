import React,{useState} from 'react';
import {Paged} from './UX.jsx';
export default function DeepSystemEvidence({report,onChooseRepair}){
 const [query,setQuery]=useState('');
 const findings=report.findings||[];
 const checks=report.integration_checks||[];
 const locations=new Map((report.integration_evidence||[]).map(ev=>[ev.call,ev]));
 const visible=findings.filter(f=>[f.rule_id,f.message,f.location?.file].join(' ').toLowerCase().includes(query.trim().toLowerCase()));
 const coverage=(report.coverage||[]).flatMap(p=>(p.unresolved||[]).map(row=>({...row,project:p.project})));
 return <section aria-label="Deep system evidence"><h4>Deep system analysis</h4>
 {report.workspace_id&&<section><h5>Workspace revisions</h5><p>Cross-project findings are read-only here; select and rescan the individual repository for scoped remediation.</p>{Object.entries(report.revisions||{}).map(([p,rev])=><p key={p}>{p}: <code>{rev}</code></p>)}</section>}
 <p role="status">Static integration review. No application runtime was executed by this scan. Unsupported or unresolved integrations are not verified.</p>
 {report.native_toolchain&&<section><h5>Analysis toolchain</h5><p role="status">{report.native_toolchain.bundled_ready?'Bundled parser and solver smoke checks passed.':'One or more bundled parser/solver adapters are unavailable. Rebuild or repair the worker installation and rescan.'}</p><details open={!report.native_toolchain.bundled_ready}><summary>Parser and solver readiness</summary>{report.native_toolchain.parsers.map(p=><p key={p.language}>{p.language}: {p.status}{p.reason?' — '+p.reason:''}</p>)}<p>Z3: {report.native_toolchain.solver.status}</p><p>Not bundled: {report.native_toolchain.not_bundled.join(', ')}</p></details></section>}
 <p>For actual execution evidence, use the approved isolated candidate or reviewed test recipe workflow. Static findings alone do not prove runtime failure.</p>
 <div className="stats">{[['Files',report.graph_counts?.files],['Graph nodes',report.graph_counts?.nodes],['Graph edges',report.graph_counts?.edges],['Review leads',findings.length],['Integration checks',checks.length],['Unresolved checks',checks.filter(x=>x.status==='UNRESOLVED').length]].map(([label,value])=><article className="stat" key={label}><span>{label}</span><strong>{value??'—'}</strong></article>)}</div>
 <label>Search system findings<input type="search" value={query} onChange={e=>setQuery(e.target.value)}/></label>
 <p role="status">{visible.length} of {findings.length} review leads</p>
 <Paged items={visible} label="system findings" resetKey={query}>{items=>items.map(f=><article className="finding" key={f.finding_id}><strong>{f.rule_id}</strong><p>{f.message}</p><code>{f.location?.file}:{f.location?.line??'unknown'}{f.location?.column?':'+f.location.column:''}</code>
 {f.remediation_handoff&&<><p>Scoped repair candidate available; verification and approval required.</p>{onChooseRepair&&<button type="button" onClick={()=>onChooseRepair(f)}>Choose scoped repair candidate</button>}</>}
 {f.expected&&<details><summary>Expected versus supplied</summary><pre>{JSON.stringify({expected:f.expected,actual:f.actual},null,2)}</pre></details>}
 {f.steps?.length>1&&<details><summary>Declared evidence path</summary>{f.steps.map((s,i)=><p key={i}><code>{s.project}/{s.file}:{s.line??'unknown'}</code></p>)}</details>}
 </article>)}</Paged>
 <details><summary>Integration checks ({checks.length})</summary><Paged items={checks} label="integration checks">{items=>items.map((c,i)=><article key={c.call+':'+i}><strong>{c.status}</strong><p>{c.reason||'Declared or literal subset only'}</p>{(()=>{const ev=locations.get(c.call);return ev?.source?<p><code>{ev.source.project}/{ev.source.file}:{ev.source.line??"unknown"}</code>{ev.target&&<> → <code>{ev.target.project}/{ev.target.file}:{ev.target.line??"unknown"}</code></>}</p>:<code>{c.call}</code>})()}</article>)}</Paged></details>
 <details><summary>Coverage limitations ({coverage.length})</summary><Paged items={coverage} label="coverage limitations">{items=>items.map((c,i)=><p key={i}>{c.project}/{c.file}: {c.layer} — {c.reason}</p>)}</Paged></details>
 </section>;
}
