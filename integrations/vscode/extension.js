const vscode=require('vscode');
const {randomUUID}=require('node:crypto');
function activate(context){
  async function call(path,body){
    const base=vscode.workspace.getConfiguration('veriops').get('apiUrl').replace(/\/+$/,'');
    const url=new URL(base);
    if(url.username||url.password||url.search||url.hash||(url.protocol!=='https:'&&!(url.protocol==='http:'&&['localhost','127.0.0.1','[::1]'].includes(url.hostname))))throw new Error('Configure HTTPS or loopback VeriOps API.');
    const credential=await context.secrets.get('veriops.credential');
    if(!credential)throw new Error('Connect your authorized VeriOps workspace first.');
    const auth=JSON.parse(credential);
    if(auth.base!==base)throw new Error('Reconnect after changing the API URL.');
    const response=await fetch(base+'/v1'+path,{method:body?'POST':'GET',redirect:'error',signal:AbortSignal.timeout(30000),headers:{Authorization:'Bearer '+auth.token,'Content-Type':'application/json',...(body?{'Idempotency-Key':randomUUID()}:{})},...(body?{body:JSON.stringify(body)}:{})});
    if(!response.ok)throw new Error('VeriOps request failed ('+response.status+').');
    return response.json();
  }
  function command(name,handler){
    context.subscriptions.push(vscode.commands.registerCommand(name,async()=>{try{await handler()}catch(error){vscode.window.showErrorMessage('VeriOps: '+error.message)}}));
  }
  command('veriops.connect',async()=>{
    const base=vscode.workspace.getConfiguration('veriops').get('apiUrl').replace(/\/+$/,'');
    const token=await vscode.window.showInputBox({prompt:'Tenant API token for '+base,password:true,ignoreFocusOut:true});
    if(!token)return;
    await context.secrets.store('veriops.credential',JSON.stringify({base,token}));
    try{const me=await call('/me');vscode.window.showInformationMessage('Connected to '+me.tenant_id+' ('+me.role+').');}
    catch(error){await context.secrets.delete('veriops.credential');throw error;}
  });
  command('veriops.scan',async()=>{
    const projects=await call('/projects');
    const selected=await vscode.window.showQuickPick(projects.map(p=>({label:p.name,description:p.revision,project:p})),{placeHolder:'Select a registered repository'});
    if(!selected)return;
    const revision=await vscode.window.showInputBox({prompt:'Full commit SHA',value:selected.project.revision,validateInput:v=>/^[a-f0-9]{40}$/.test(v)?undefined:'Enter a full lowercase commit SHA.'});
    if(!revision)return;
    const result=await call('/runs',{project_id:selected.project.id,revision});
    vscode.window.showInformationMessage('VeriOps scan queued: '+result.id);
  });
  command('veriops.evidence',async()=>{
    const runs=await call('/runs');
    const chosen=await vscode.window.showQuickPick(runs.map(r=>({label:r.revision.slice(0,12)+' · '+r.status,description:r.id,run:r})),{placeHolder:'Choose audit evidence'});
    if(!chosen)return;
    const result=await call('/runs/'+encodeURIComponent(chosen.run.id));
    const doc=await vscode.workspace.openTextDocument({language:'json',content:JSON.stringify(result,null,2)});
    await vscode.window.showTextDocument(doc,{preview:true});
  });
}
module.exports={activate};
