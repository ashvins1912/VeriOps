import React from 'react';
import {download} from '../api.js';
import {reviewProjection} from './QAReviewProjection.js';
export default function QAValidation({validation,data}){
 if(!validation)return <p className="muted">This result predates the QA delivery contract or validation was not requested.</p>;
 const verified=validation.validation_status==='CONTRACT_VALIDATED';
 const quality=validation.result_quality;
 const groups=verified&&data&&quality?.input_observations>0?reviewProjection(data):null;
 const projectionMatches=groups!==null&&groups.reduce((n,g)=>n+g.input_observations,0)===quality.input_observations&&groups.reduce((n,g)=>n+g.findings.length,0)===quality.unique_observations&&groups.reduce((n,g)=>n+g.duplicate_observations_removed,0)===quality.duplicate_observations;
 return <section className="panel" aria-label="QA evidence validation"><h4>QA evidence validation</h4>
 <p role="status"><strong>{verified?'Contract validated':validation.validation_status}</strong> · {validation.coverage_status||'Coverage unavailable'}</p>
 <p>{verified?'Report identity, required fields and applicable consistency checks validated. This is not independent correctness or release certification.':'Do not rely on this evidence as a validated report.'}</p>
 {verified&&<><p>Scope: {validation.scope} · Observed at {validation.observed_at}</p><p>{validation.limitations}</p>
 {validation.observed_revision&&<p>Observed revision: <code>{validation.observed_revision}</code></p>}
 <div className="stats">{Object.entries(validation.record_counts||{}).map(([key,value])=><article className="stat" key={key}><span>{key.replaceAll('_',' ')}</span><strong>{value}</strong></article>)}</div>
 {validation.result_quality&&<><p>Review observations: {validation.result_quality.unique_observations} unique of {validation.result_quality.input_observations} · {validation.result_quality.duplicate_observations} exact repeats.</p>{projectionMatches&&<button onClick={()=>download(validation.operation+'-unique-review.json',JSON.stringify({kind:'derived_operator_review',operation:validation.operation,source_report_sha256:validation.report_sha256,requested_revision:validation.requested_revision,observed_revision:validation.observed_revision,production_approved:false,groups},null,2))}>Export unique review findings</button>}{groups&&!projectionMatches&&<p role="alert">Unique review export unavailable: projected counts do not match validated evidence. Export the native report for review.</p>}</>}
 <details open={validation.coverage_status==='PARTIAL'}><summary>Coverage and unresolved evidence</summary>{validation.coverage_observations?.length?<table><thead><tr><th>Measure</th><th>Observed</th><th>Interpretation</th></tr></thead><tbody>{validation.coverage_observations.map(v=><tr key={v.field}><td>{v.field}</td><td>{String(v.count??v.value)}</td><td>{v.incomplete?'Incomplete':'No gap recorded for this measure'}</td></tr>)}</tbody></table>:<p>No standardized completeness counters were supplied. Review the native report and its scope.</p>}</details>
 <details><summary>Report identity and validation contract</summary><p>Report SHA-256: <code>{validation.report_sha256}</code></p><p>Validation SHA-256: <code>{validation.validation_sha256}</code></p><p>Required fields: {validation.required_fields.join(', ')}</p><p>Independent verification: not established. Production approval: false.</p></details></>}
 </section>
}
