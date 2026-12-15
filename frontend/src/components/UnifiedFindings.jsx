import React,{useState} from 'react';
import {Paged} from './UX.jsx';
import {download} from '../api.js';
export default function UnifiedFindings({report,onTarget}){
 const [query,setQuery]=useState(''),[severity,setSeverity]=useState(''),[engine,setEngine]=useState('');
 const rows=report.findings||[], c=report.coverage_details||{};
 const visible=rows.filter(r=>(!severity||r.severity===severity)&&(!engine||r.analyzer===engine)&&[r.rule_id,r.file,r.description].join(' ').toLowerCase().includes(query.trim().toLowerCase()));
 return <section className="panel"><h3>Unified scan evidence</h3><p>{report.coverage}</p><p>Revision <code>{report.revision}</code></p>
 <p role="status">{report.complete_for_core_scope?'Core scan completed for supported scope':'Core scan incomplete'} · {c.source_files} files · {c.skipped_files} skipped · {c.parse_errors} parse failures · {c.defect_unsupported_files} unsupported for defect analysis · {c.omitted_findings} omitted observations</p>
 <p className="muted">Not run: {(c.not_run||[]).join(', ')}. Unknown reachability is not proof of safety.</p>
 <div className="ux-filterbar"><label>Search unified findings<input type="search" value={query} onChange={e=>setQuery(e.target.value)}/></label><label>Unified severity<select value={severity} onChange={e=>setSeverity(e.target.value)}><option value="">All severities</option>{[...new Set(rows.map(r=>r.severity))].map(v=><option key={v}>{v}</option>)}</select></label><label>Analyzer<select value={engine} onChange={e=>setEngine(e.target.value)}><option value="">All analyzers</option>{[...new Set(rows.map(r=>r.analyzer))].map(v=><option key={v}>{v}</option>)}</select></label></div>
 <p role="status">{visible.length} of {rows.length} displayed observations ({report.total_observations} total)</p><button onClick={()=>download('unified-scan.json',JSON.stringify(report,null,2))}>Export unified scan evidence</button>
 <Paged items={visible} label="unified observations" resetKey={report.revision+query+severity+engine}>{items=>items.map(r=><article className="enterprise-operation" key={r.finding_id}><strong>{r.severity} · {r.rule_id}</strong><p>{r.description}</p><code>{r.file}:{r.line}{r.column?':'+r.column:''}</code><p className="muted">{r.analyzer} · {r.confidence} · {r.status}</p><details><summary>Finding identity and evidence</summary><p>Finding <code>{r.finding_id}</code></p><p>Source <code>{r.source_sha256}</code></p><p>Location group <code>{r.location_group}</code></p></details>{r.remediation_target&&onTarget&&<button onClick={()=>onTarget(r,report.revision)}>Choose finding for scoped repair</button>}</article>)}</Paged>
 {!visible.length&&<p>No matching observations; not a security certification.</p>}</section>
}
