import React,{useState} from 'react';
import {download} from '../api.js';
export default function CandidateTournament({data,onAudit}){
 const ranking=data.ranking, rows=ranking.ranked||[];
 const [chosen,setChosen]=useState(''),[comparison,setComparison]=useState(''),[message,setMessage]=useState(''),[busy,setBusy]=useState(false);
 const row=rows.find(r=>r.patch_sha256===chosen);
 function evidenceFor(rank){
   const matches=(data.selectable_candidates||[]).filter(c=>rank&&c.candidate_id===rank.candidate_id&&c.defect_id===rank.defect_id&&c.revision===rank.revision&&c.revision===data.revision&&c.patch_sha256===rank.patch_sha256);
   return matches.length===1?matches[0]:null;
 }
 const item=evidenceFor(row);
 const alternative=rows.find(r=>r.patch_sha256===comparison&&r.patch_sha256!==chosen&&r.defect_id===row?.defect_id&&r.revision===row?.revision);
 const alternativeItem=evidenceFor(alternative);
 async function usePatch(action){
   if(!item||busy)return;
   setBusy(true);setMessage('');
   try{
     if(typeof item.patch!=='string'||!globalThis.crypto?.subtle)throw Error('Patch integrity verification unavailable.');
     const bytes=new TextEncoder().encode(item.patch);
     const digest=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',bytes)),b=>b.toString(16).padStart(2,'0')).join('');
     if(digest!==item.patch_sha256)throw Error('Patch integrity mismatch; selection blocked.');
     if(action==='download')download('candidate-'+item.patch_sha256.slice(0,12)+'.patch',item.patch,'text/plain');
     else if(onAudit?.(item.patch,item.revision)!==true)throw Error('Repository revision changed or unavailable. Rescan before auditing.');
   }catch(e){setMessage(e.message)}finally{setBusy(false)}
 }
 return <section className="panel"><h4>Candidate tournament</h4><p>{ranking.methodology}</p>
 <p className="muted">Select an eligible candidate to inspect its exact scoped evidence. Selection does not apply, publish or approve a patch.</p>
 <fieldset><legend>Choose ranked candidate</legend>{rows.map(c=><label className="finding" key={c.patch_sha256}><input type="radio" name="ranked-candidate" checked={chosen===c.patch_sha256} onChange={()=>{setChosen(c.patch_sha256);setComparison('');setMessage('')}} disabled={busy}/> <strong>Rank {c.rank} · {c.candidate_id}</strong><p>{c.evidence_level} · {c.lines_changed} changed lines · {c.duplicate_leads} duplicate leads</p><code>{c.patch_sha256}</code></label>)}</fieldset>
 {!rows.length&&<p>No eligible candidate.</p>}{row&&<section><h5>Selected candidate evidence</h5><p>Revision: <code>{row.revision}</code></p><p>Defect: <code>{row.defect_id}</code></p>{item?<><p>Source: <code>{item.file}</code></p><details><summary>Review patch and replay evidence</summary><pre className="diff">{item.patch}</pre><pre className="diff">{JSON.stringify(item.original_probe_replay,null,2)}</pre></details><div className="actions"><button disabled={busy} onClick={()=>usePatch('download')}>Download selected patch</button><button disabled={busy||!onAudit} onClick={()=>usePatch('audit')}>Audit selected patch</button></div></>:<p>Exact patch evidence unavailable for this candidate.</p>}</section>}
 {row&&rows.some(r=>r.patch_sha256!==chosen&&r.revision===row.revision&&r.defect_id===row.defect_id)&&<section><h5>Compare eligible alternatives</h5><label>Compare selected candidate with<select value={comparison} onChange={e=>setComparison(e.target.value)} disabled={busy}><option value="">Choose alternative</option>{rows.filter(r=>r.patch_sha256!==chosen&&r.revision===row.revision&&r.defect_id===row.defect_id).map(r=><option key={r.patch_sha256} value={r.patch_sha256}>Rank {r.rank} · {r.candidate_id}</option>)}</select></label>
 {alternative&&<><table><thead><tr><th>Evidence</th><th>Rank {row.rank}</th><th>Rank {alternative.rank}</th></tr></thead><tbody>{[['Changed lines','lines_changed'],['New duplicate leads','duplicate_leads'],['Evidence level','evidence_level']].map(([label,key])=><tr key={key}><th>{label}</th><td>{row[key]??'Unavailable'}</td><td>{alternative[key]??'Unavailable'}</td></tr>)}<tr><th>Negative controls killed</th>{[row,alternative].map(r=><td key={r.patch_sha256}>{r.negative_controls?r.negative_controls.killed+'/'+r.negative_controls.total:'Unavailable'}</td>)}</tr></tbody></table><p>Equal scoped evidence does not establish full application correctness or performance.</p>{item&&alternativeItem?<details><summary>Compare patch text (review only)</summary><div style={{display:'grid',gridTemplateColumns:'repeat(auto-fit,minmax(min(100%,22rem),1fr))',gap:'1rem'}}>{[item,alternativeItem].map((v,i)=><section key={v.patch_sha256}><h6>{i?'Alternative':'Selected'}</h6><pre className="diff">{v.patch}</pre></section>)}</div></details>:<p>One or both exact patch records are unavailable.</p>}</>}</section>}
 {message&&<p role="alert">{message}</p>}
 <details><summary>Rejected candidates ({(ranking.rejected||[]).length})</summary>{(ranking.rejected||[]).map((c,i)=><p key={i}>{c.candidate_id}: {(c.reasons||[]).join(', ')}</p>)}</details></section>
}
