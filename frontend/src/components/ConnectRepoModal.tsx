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
  const [refType,setRefType]=useState('branch');
  const [preflight,setPreflight]=useState(null);
  const [scan,setScan]=useState(true);
  const [upgrade,setUpgrade]=useState(false);
  const [token,setToken]=useState('');
  const [username,setUsername]=useState('');
  const [error,setError]=useState('');
  const [busy,setBusy]=useState(false);
  useEffect(()=>{
    let stopped=false;
    const el=dialog.current;const previous=document.activeElement;
    if(!el.open)el.showModal();
    api('/git/providers').then(result=>{if(!stopped)setCatalog(result)}).catch(e=>{if(!stopped)setError(e.message)});
    return ()=>{stopped=true;if(el.open)el.close();if(previous instanceof HTMLElement&&previous.isConnected)previous.focus();};
  },[]);
  function changeUrl(value){
    setUrl(value);setError('');setPreflight(null);
    const guess=detected(value);if(guess!=='auto')setProvider(guess);
    if(!edited){
      try{setId(new URL(value).pathname.replace(/\/+$/,'').split('/').pop().replace(/\.git$/i,'').replace(/[^A-Za-z0-9._-]/g,'-').replace(/^[^A-Za-z0-9]+/,'').slice(0,63));}catch{setId('')}
    }
  }
  async function testConnection(){
    setError('');setPreflight(null);setBusy(true);
    const body={repo_url:url,provider,auth_token:token||undefined,username:username||undefined};
    setToken('');setUsername('');
    try{setPreflight(await api('/git/test-connection',{method:'POST',body:JSON.stringify(body)}))}
    catch(e){setError(e.message)}
    finally{delete body.auth_token;setBusy(false)}
  }
  async function submit(e){
    e.preventDefault();setError('');
    if(!project){
      let parsed;
      try{parsed=new URL(url)}catch{return setError('Enter a valid repository HTTPS URL.')}
      if((parsed.protocol!=='https:'&&!(parsed.protocol==='http:'&&catalog?.allow_insecure_http))||parsed.username||parsed.password||parsed.search||parsed.hash||!catalog?.allowed_hosts.includes(parsed.hostname.toLowerCase()))return setError('Use an approved Git host and a clean HTTPS repository URL without embedded credentials.');
      if(!/^[A-Za-z0-9][A-Za-z0-9._-]{1,62}$/.test(id))return setError('Project ID must contain 2–63 permitted characters.');
      if(refType==='commit'&&!/^[0-9a-fA-F]{7,40}$/.test(branch))return setError('Enter a 7–40 character commit SHA.');
      if(refType==='tag'&&!branch)return setError('Enter a tag name.');
      if(branch&&(!/^[A-Za-z0-9._/-]{1,128}$/.test(branch)||branch.startsWith('-')||branch.includes('..')))return setError('Invalid ref name.');
    }
    setBusy(true);
    const body=project?{auth_token:token||undefined,username:username||undefined,upgrade_to_full_history:upgrade,new_ref:branch||undefined,ref_type:refType}:{project_id:id,repo_url:url,provider,ref:branch||undefined,ref_type:refType,clone_mode:mode,auth_token:token||undefined,username:username||undefined,trust_execution:false,auto_scan:scan};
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
    <form className="proposal-form" onSubmit={submit} autoComplete="off" aria-busy={busy}>
    {!project&&<>
      <div className="actions" aria-label="Git provider">{(catalog?.providers||[]).map(p=><button type="button" key={p.id} aria-pressed={provider===p.id} className={provider===p.id?'primary':''} onClick={()=>setProvider(p.id)}>{p.name}</button>)}</div>
      <label>Repository URL<input required value={url} onChange={e=>changeUrl(e.target.value)} placeholder="https://github.com/owner/repo.git"/></label>
      <label>Project ID<input required value={id} maxLength={63} onChange={e=>{setEdited(true);setId(e.target.value)}}/></label>
      <label>Ref type<select aria-label="Ref type" value={refType} onChange={e=>{setRefType(e.target.value);setBranch('')}}><option value="branch">Branch</option><option value="tag">Tag</option><option value="commit">Commit SHA</option></select></label><label>Git ref<input value={branch} maxLength={128} onChange={e=>setBranch(e.target.value)} placeholder={refType==='branch'?'Remote default branch':'Required'}/></label>
      <label>Clone mode<select aria-label="Clone mode" value={mode} onChange={e=>{setMode(e.target.value)}}><option value="shallow">Quick Audit — shallow history</option><option value="full">Full Remediation — full history</option></select></label>
      <p className="muted">All clones are read-only. Authorize execution of the reviewed full-history revision separately after onboarding.</p>
      <label className="consent"><input type="checkbox" checked={scan} onChange={e=>setScan(e.target.checked)}/>Run read-only discovery and compliance scan after connecting.</label>
    </>}
    {project&&<><p>{project.pinned_immutable_ref?'Pinned revision; sync leaves this commit unchanged.':'Current branch can fast-forward.'}</p><label>Switch ref type<select value={refType} onChange={e=>setRefType(e.target.value)}><option value="branch">Branch</option><option value="tag">Tag</option><option value="commit">Commit SHA</option></select></label><label>New ref (optional)<input value={branch} onChange={e=>setBranch(e.target.value)} /></label><p className="muted">Switching to new code revokes execution consent.</p></>}
    {project?.clone_mode==='shallow'&&<label className="consent"><input type="checkbox" checked={upgrade} onChange={e=>setUpgrade(e.target.checked)}/>Upgrade to full Git history (does not grant execution trust).</label>}
    <details><summary>Authentication — private repository (optional)</summary><p className="muted">{selected?.auth_hint||'Use a read-only repository token.'}</p><label>Repository access token<input type="password" value={token} maxLength={4096} onChange={e=>setToken(e.target.value)} autoComplete="off" spellCheck={false}/></label><label>Git username (optional)<input value={username} maxLength={200} onChange={e=>setUsername(e.target.value)} autoComplete="off"/></label><p className="muted">Credentials are supplied through a short-lived memory broker. No token is stored in Git configuration or helper files. OS memory, swap and same-user process access remain host security concerns. Re-enter credentials after testing or for private sync.</p></details>
    {!project&&catalog&&<p className="muted">Allowed hosts: {catalog.allowed_hosts.join(', ')}. Custom hosts require administrator allowlisting. Private networks require explicit CIDR configuration; link-local is always blocked.</p>}
    {!project&&<button type="button" disabled={busy||!url||!catalog} onClick={testConnection}>Test Connection</button>}
    {preflight&&<section role="status"><strong>{preflight.reachable?'Repository reachable':'Connection failed'} · {preflight.auth_status}</strong><p>{preflight.error_hint||('Default branch: '+(preflight.default_branch||'Unknown'))}</p>{preflight.reachable&&<><label>Discovered branches<select value="" onChange={e=>{setRefType('branch');setBranch(e.target.value)}}><option value="">Choose branch</option>{preflight.available_branches.map(v=><option key={v}>{v}</option>)}</select></label><label>Discovered tags<select value="" onChange={e=>{setRefType('tag');setBranch(e.target.value)}}><option value="">Choose tag</option>{preflight.available_tags.map(v=><option key={v}>{v}</option>)}</select></label><p>Re-enter credentials before cloning a private repository.</p></>}</section>}
    {busy&&<p className="ux-inline-status" role="status">Git operation in progress. Keep this dialog open until the result is returned.</p>}{error&&<div className="alert" role="alert">{error}</div>}
    <button className="primary" disabled={busy||!catalog}>{busy?'Git operation running…':project?'Fetch latest':'Connect repository'}</button>
    </form>
  </dialog>
}
