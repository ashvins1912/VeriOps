import React from 'react';
import UnifiedFindings from './UnifiedFindings.jsx';
import {Paged} from './UX.jsx';
export default function ExtendedScan({report}){
 return <section className="panel"><h3>Extended static assurance</h3><p>{report.coverage}</p><p role="status">{report.complete_for_selected_static_scope?'Selected static scope complete':'Partial or unavailable evidence'} · {report.omitted_specialized_findings} omitted specialized findings</p>
 <p>Not run: {report.not_run.join(', ')}</p>
 <table><thead><tr><th>Analyzer</th><th>Status</th><th>Findings</th></tr></thead><tbody>{report.sections.map(s=><tr key={s.analyzer}><td>{s.analyzer}</td><td>{s.status}</td><td>{s.finding_count??'Not applicable'}</td></tr>)}</tbody></table>
 <UnifiedFindings key={report.revision} report={report.core}/>
 <h4>Specialized evidence</h4><Paged items={report.specialized_findings} label="specialized findings">{items=>items.map(r=><article className="enterprise-operation" key={r.finding_id}><strong>{r.severity} · {r.rule_id}</strong><p>{r.description}</p><code>{r.file}:{r.line}</code><details><summary>Verified evidence envelope</summary><pre className="diff">{JSON.stringify(r.evidence,null,2)}</pre></details></article>)}</Paged>
 </section>
}
