import React,{useState} from 'react';
import {download} from '../api.js';
export default function CandidateTournament({data,onAudit}){
 const ranking=data.ranking, rows=ranking.ranked||[];
 const [chosen,setChosen]=useState(''),[message,setMessage]=useState(''),[busy,setBusy]=useState(false);
 const row=rows.find(r=>r.patch_sha256===chosen);
 const item=(data.selectable_candidates||[]).find(c=>row&&c.candidate_id===row.candidate_id&&c.defect_id===row.defect_id&&c.revision===row.revision&&c.revision===data.revision&&c.patch_sha256===row.patch_sha256);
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
 <fieldset><legend>Choose ranked candidate</legend>{rows.map(c=><label className="finding" key={c.patch_sha256}><input type="radio" name="ranked-candidate" checked={chosen===c.patch_sha256} onChange={()=>{setChosen(c.patch_sha256);setMessage('')}} disabled={busy}/> <strong>Rank {c.rank} · {c.candidate_id}</strong><p>{c.evidence_level} · {c.lines_changed} changed lines · {c.duplicate_leads} duplicate leads</p><code>{c.patch_sha256}</code></label>)}</fieldset>
 {!rows.length&&<p>No eligible candidate.</p>}{row&&<section><h5>Selected candidate evidence</h5><p>Revision: <code>{row.revision}</code></p><p>Defect: <code>{row.defect_id}</code></p>{item?<><p>Source: <code>{item.file}</code></p><details><summary>Review patch and replay evidence</summary><pre className="diff">{item.patch}</pre><pre className="diff">{JSON.stringify(item.original_probe_replay,null,2)}</pre></details><div className="actions"><button disabled={busy} onClick={()=>usePatch('download')}>Download selected patch</button><button disabled={busy||!onAudit} onClick={()=>usePatch('audit')}>Audit selected patch</button></div></>:<p>Exact patch evidence unavailable for this candidate.</p>}</section>}
 {message&&<p role="alert">{message}</p>}
 <details><summary>Rejected candidates ({(ranking.rejected||[]).length})</summary>{(ranking.rejected||[]).map((c,i)=><p key={i}>{c.candidate_id}: {(c.reasons||[]).join(', ')}</p>)}</details></section>
}
