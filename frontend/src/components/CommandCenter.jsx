import React,{useState} from 'react';
import commands from './commandCatalog.json';
export default function CommandCenter({enterprise=false,onOpen,canRun}){
 const [query,setQuery]=useState('');
 const field=enterprise?'enterprise':'local';
 const visible=commands.filter(c=>[c.command,c.label,c.note].join(' ').toLowerCase().includes(query.trim().toLowerCase()));
 return <section className="panel"><h2>Command and operation center</h2><p>Open a structured operation form rather than running arbitrary command strings. Each form retains its existing permissions, approval and consent checks. Host-only commands are documented here but are not browser-executable.</p><label>Find command<input value={query} onChange={e=>setQuery(e.target.value)}/></label><p>{commands.filter(c=>c[field]).length} mapped command entries · {commands.filter(c=>!c[field]).length} not exposed in this dashboard</p>{visible.map(c=><article className="enterprise-operation" key={c.command}><strong>{c.label}</strong><p><code>{c.command}</code> · {c[field]?'UI workflow available':'Host-only / not exposed'}</p><p>{c.note}</p>{c[field]&&<button type="button" onClick={()=>onOpen(c[field],c.kind)}>{canRun?'Open operation':'Open read-only view'}</button>}{['benchmark','deep-system'].includes(c.command)&&<button type="button" onClick={()=>onOpen(enterprise?'Reviewed commands':'reviewed-commands',c.command==='deep-system'?'deep-archive':'benchmark')}>{c.command==='deep-system'?'Open approved archive analysis':'Open reviewed holdout evaluation'}</button>}</article>)}</section>
}
