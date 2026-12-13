import React,{useEffect,useRef,useState} from 'react';
import {api} from '../api.js';

function detected(url){
  try{
    const host=new URL(url).hostname.toLowerCase();
    if(host==='github.com'||host.endsWith('.ghe.com'))return 'github';
    if(host==='gitlab.com'||host.split('.').includes('gitlab'))return 'gitlab';
    if(host==='bitbucket.org')return 'bitbucket';
    return 'generic_git';
  }catch{return 'auto'}
}
export default function ConnectRepoModal({onClose,onConnected,project=null}){
  const dialog=useRef(null);
  const [catalog,setCatalog]=useState(null);
  const [provider,setProvider]=useState(project?.provider||'auto');
  const [url,setUrl]=useState('');
  const [id,setId]=useState('');
  const [edited,setEdited]=useState(false);
  const [branch,setBranch]=useState('');
  const [mode,setMode]=useState('shallow');
  const [trusted,setTrusted]=useState(false);
  const [scan,setScan]=useState(true);
  const [upgrade,setUpgrade]=useState(false);
  const [token,setToken]=useState('');
  const [username,setUsername]=useState('');
  const [error,setError]=useState('');
  const [busy,setBusy]=useState(false);
  useEffect(()=>{
    let stopped=false;
    dialog.current.showModal();
    api('/git/providers').then(result=>{if(!stopped)setCatalog(result)}).catch(e=>{if(!stopped)setError(e.message)});
    return ()=>{stopped=true;};
  },[]);
  function changeUrl(value){
    setUrl(value);setError('');
    const guess=detected(value);if(guess!=='auto')setProvider(guess);
    if(!edited){
      try{setId(new URL(value).pathname.replace(/\/+$/,'').split('/').pop().replace(/\.git$/i,'').replace(/[^A-Za-z0-9._-]/g,'-').replace(/^[^A-Za-z0-9]+/,'').slice(0,63));}catch{setId('')}
    }
  }
  async function submit(e){
    e.preventDefault();setError('');
    if(!project){
      let parsed;
      try{parsed=new URL(url)}catch{return setError('Enter a valid repository HTTPS URL.')}
      if((parsed.protocol!=='https:'&&!(parsed.protocol==='http:'&&catalog?.allow_insecure_http))||parsed.username||parsed.password||parsed.search||parsed.hash||!catalog?.allowed_hosts.includes(parsed.hostname.toLowerCase()))return setError('Use an approved Git host and a clean HTTPS repository URL without embedded credentials.');
      if(!/^[A-Za-z0-9][A-Za-z0-9._-]{1,62}$/.test(id))return setError('Project ID must contain 2–63 permitted characters.');
      if(branch&&(!/^[A-Za-z0-9._/-]{1,128}$/.test(branch)||branch.startsWith('-')||branch.includes('..')))return setError('Invalid branch name.');
    }
    setBusy(true);
    const body=project?{auth_token:token||undefined,username:username||undefined,upgrade_to_full_history:upgrade}:{project_id:id,repo_url:url,provider,branch:branch||undefined,clone_mode:mode,auth_token:token||undefined,username:username||undefined,trust_execution:trusted,auto_scan:scan};
    // Repository credentials are never placed in browser storage or URL parameters.
    setToken('');setUsername('');
    try{
      const result=await api(project?'/projects/'+encodeURIComponent(project.id)+'/sync':'/projects/connect',{method:'POST',body:JSON.stringify(body)});
      onConnected(result);
    }catch(e){setError(e.message)}
    finally{delete body.auth_token;setBusy(false)}
  }
  const selected=catalog?.providers.find(p=>p.id===provider);
  return <dialog ref={dialog} className="repo-dialog" aria-label={project?'Sync repository':'Connect Codebase'} onCancel={e=>{e.preventDefault();if(!busy)onClose()}}>
    <div className="section-head"><h2>{project?'Sync repository':'Connect Codebase'}</h2><button type="button" disabled={busy} onClick={onClose} aria-label="Close connector">Close</button></div>
    <p className="muted">{project?'Fetch the configured branch. Non-fast-forward and dirty checkouts are refused.':'Clone a real repository for local discovery and compliance scanning.'}</p>
    <form className="proposal-form" onSubmit={submit} autoComplete="off">
    {!project&&<>
      <div className="actions" aria-label="Git provider">{(catalog?.providers||[]).map(p=><button type="button" key={p.id} aria-pressed={provider===p.id} className={provider===p.id?'primary':''} onClick={()=>setProvider(p.id)}>{p.name}</button>)}</div>
      <label>Repository URL<input required value={url} onChange={e=>changeUrl(e.target.value)} placeholder="https://github.com/owner/repo.git"/></label>
      <label>Project ID<input required value={id} maxLength={63} onChange={e=>{setEdited(true);setId(e.target.value)}}/></label>
      <label>Branch (optional)<input value={branch} maxLength={128} onChange={e=>setBranch(e.target.value)} placeholder="Remote default branch"/></label>
      <label>Clone mode<select value={mode} onChange={e=>{setMode(e.target.value);setTrusted(false)}}><option value="shallow">Quick Audit — shallow history</option><option value="full">Full Remediation — full history</option></select></label>
      <label className="consent"><input type="checkbox" checked={trusted} disabled={mode!=='full'} onChange={e=>setTrusted(e.target.checked)}/>Allow executing trusted repository test suites in isolated worktrees (not a security sandbox).</label>
      <label className="consent"><input type="checkbox" checked={scan} onChange={e=>setScan(e.target.checked)}/>Run read-only discovery and compliance scan after connecting.</label>
    </>}
    {project?.clone_mode==='shallow'&&<label className="consent"><input type="checkbox" checked={upgrade} onChange={e=>setUpgrade(e.target.checked)}/>Upgrade to full Git history (does not grant execution trust).</label>}
    <details><summary>Authentication — private repository (optional)</summary><p className="muted">{selected?.auth_hint||'Use a read-only repository token.'}</p><label>Repository access token<input type="password" value={token} maxLength={4096} onChange={e=>setToken(e.target.value)} autoComplete="off" spellCheck={false}/></label><label>Git username (optional)<input value={username} maxLength={200} onChange={e=>setUsername(e.target.value)} autoComplete="off"/></label><p className="muted">Token is used in memory for this Git operation only and is not saved by VeriOps. Private sync may require entering it again.</p></details>
    {!project&&catalog&&<p className="muted">Allowed hosts: {catalog.allowed_hosts.join(', ')}. Custom hosts require local administrator allowlisting; private and local IPs are blocked.</p>}
    {error&&<div className="alert" role="alert">{error}</div>}
    <button className="primary" disabled={busy||!catalog}>{busy?'Git operation running…':project?'Fetch latest':'Connect repository'}</button>
    </form>
  </dialog>
}
