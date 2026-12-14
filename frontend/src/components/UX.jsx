import React,{useEffect,useId,useState} from 'react';
import {flushSync} from 'react-dom';

const icons={
 overview:'M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z',
 repositories:'M3 6h7l2 2h9v12H3z M3 6V4h7l2 2',
 projects:'M3 6h7l2 2h9v12H3z',
 findings:'M12 3l10 18H2z M12 9v5 M12 17h.01',
 map:'M4 4h6v6H4z M14 14h6v6h-6z M10 7h7v7 M7 10v7h7',
 runs:'M4 5h16 M4 12h16 M4 19h16 M7 3v4 M17 10v4 M10 17v4',
 evidence:'M5 3h10l4 4v14H5z M14 3v5h5 M8 12h8 M8 16h8',
 universal:'M9 3h6 M10 3v7l-6 9q-.5 2 2 2h12q2 0 2-2l-6-9V3 M7 15h10',
 compliance:'M12 3l8 3v6q0 6-8 9-8-3-8-9V6z M8 12l3 3 5-6',
 guardrail:'M4 5h16v14H4z M9 9l-3 3 3 3 M15 9l3 3-3 3',
 proposals:'M12 3l2 6 7 3-7 3-2 6-2-6-7-3 7-3z',
 metrics:'M4 20V4 M4 20h16 M8 16v-5 M13 16V7 M18 16V4',
 doctor:'M4 12h4l3-7 4 14 3-7h2',
 trail:'M3 12a9 9 0 1 0 3-7 M3 4v8h8 M12 7v5l4 3',
 access:'M16 21v-3q0-3-4-3H6q-4 0-4 3v3 M9 3a4 4 0 1 0 0 8 4 4 0 1 0 0-8 M17 5a3 3 0 0 1 0 6 M18 15q4 0 4 4',
 menu:'M3 6h18 M3 12h18 M3 18h18'
};
export function NavIcon({name}){return <svg className="ux-icon" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.65" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d={icons[name]||icons.overview}/></svg>}
export function WorkspaceNav({groups,current,onNavigate,label,mainId}){
 const [expanded,setExpanded]=useState(false);
 const id=useId();
 function go(item){
  // Commit navigation before moving focus. A deferred animation callback can
  // otherwise steal focus from a control activated immediately after navigation.
  flushSync(()=>{onNavigate(item.id);setExpanded(false)});
  document.getElementById(mainId)?.querySelector('h1')?.focus();
 }
 return <div className="ux-navigation">
  <button type="button" className="ux-mobile-menu" aria-expanded={expanded} aria-controls={id} onClick={()=>setExpanded(v=>!v)}><NavIcon name="menu"/> Navigation <span aria-hidden="true">{expanded?'−':'+'}</span></button>
  <nav id={id} className={'ux-nav '+(expanded?'is-expanded':'')} aria-label={label}>
   {groups.map(group=><div className="ux-nav-group" key={group.label}><p className="ux-nav-title">{group.label}</p>{group.items.map(item=><button type="button" className={'nav '+(current===item.id?'active':'')} key={item.id} aria-current={current===item.id?'page':undefined} onClick={()=>go(item)}><NavIcon name={item.icon||item.id}/><span>{item.label}</span></button>)}</div>)}
  </nav>
 </div>
}
export function RunFilters({query,setQuery,status,setStatus,total,visible,options}){
 return <div className="ux-filterbar"><label>Search runs<input aria-label="Search runs" type="search" value={query} placeholder="Run, project or revision" onChange={e=>setQuery(e.target.value)}/></label><label>Run status<select aria-label="Run status" value={status} onChange={e=>setStatus(e.target.value)}><option value="">All statuses</option>{options.map(x=><option key={x} value={x}>{x.replaceAll('_',' ')}</option>)}</select></label><div className="ux-filter-summary"><span role="status">{visible} of {total} loaded runs</span>{(query||status)&&<button type="button" onClick={()=>{setQuery('');setStatus('')}}>Clear filters</button>}</div></div>
}
export function SecretField({id,label,value,onChange,disabled=false,required=false,maxLength=8192}){
 const [visible,setVisible]=useState(false);
 useEffect(()=>{if(disabled)setVisible(false)},[disabled]);
 return <div className="ux-secret"><label htmlFor={id}>{label}</label><div className="ux-secret-row"><input id={id} type={visible?'text':'password'} value={value} onChange={onChange} disabled={disabled} required={required} maxLength={maxLength} autoComplete="off" autoCapitalize="none" spellCheck={false}/><button type="button" aria-label={visible?'Hide access token':'Show access token'} aria-pressed={visible} disabled={disabled} onClick={()=>setVisible(v=>!v)}>{visible?'Hide':'Show'}</button></div></div>
}

/** Bound DOM size while retaining every loaded item and the existing full exports. */
export function Paged({items,children,label='records',size=25,resetKey=''}){
 const [page,setPage]=useState(0);
 useEffect(()=>setPage(0),[resetKey]);
 const pages=Math.max(1,Math.ceil(items.length/size)),current=Math.min(page,pages-1),start=current*size;
 useEffect(()=>{if(page!==current)setPage(current)},[page,current]);
 return <>{children(items.slice(start,start+size),start)}
 {items.length>size&&<div className="ux-pagination" role="group" aria-label={label+' pagination'}>
 <span role="status">{start+1}–{Math.min(start+size,items.length)} of {items.length} {label}</span>
 <button type="button" disabled={current===0} onClick={()=>setPage(current-1)} aria-label={'Previous '+label+' page'}>Previous</button>
 <span>Page {current+1} of {pages}</span>
 <button type="button" disabled={current===pages-1} onClick={()=>setPage(current+1)} aria-label={'Next '+label+' page'}>Next</button>
 </div>}</>
}
/** Serialize only on demand; bound DOM text, while leaving full evidence exports intact. */
export function EvidencePreview({data,label='Full structured evidence',file='evidence.json',onDownload}){
 const [open,setOpen]=useState(false);
 const text=React.useMemo(()=>open?JSON.stringify(data,null,2):'', [open,data]);
 return <details className="ux-disclosure" onToggle={e=>setOpen(e.currentTarget.open)}><summary>{label}</summary>{open&&<>{text.length>100000&&<p className="muted">Preview limited to 100,000 characters. Download the full JSON for complete evidence.</p>}<pre className="diff" tabIndex={0} aria-label="Evidence preview">{text.slice(0,100000)}</pre>{onDownload&&<button type="button" onClick={()=>onDownload(file,text)}>Download full JSON</button>}</>}</details>
}
