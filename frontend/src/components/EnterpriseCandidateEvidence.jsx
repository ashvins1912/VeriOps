import React,{useState} from 'react';
export default function EnterpriseCandidateEvidence({rows}){
 const [selected,setSelected]=useState('');
 const row=rows.find(r=>r.patch_sha256===selected);
 return <section><h4>Verified scoped candidate alternatives</h4><p>Tenant-scoped evidence metadata only. Patch bytes are intentionally not exported.</p><fieldset><legend>Inspect candidate</legend>{rows.map(r=><label key={r.patch_sha256} className="enterprise-operation"><input type="radio" name="enterprise-ranked-candidate" checked={selected===r.patch_sha256} onChange={()=>setSelected(r.patch_sha256)}/> Rank {r.rank} · {r.candidate_id} · {r.lines_changed} changed lines</label>)}</fieldset>{row&&<pre className="diff">{JSON.stringify(row,null,2)}</pre>}</section>
}
