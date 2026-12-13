export async function api(path, options = {}) {
  const token = sessionStorage.getItem('veriops-token');
  const response = await fetch('/api' + path, { ...options, signal:options.signal||((!options.method||options.method==='GET')?AbortSignal.timeout(30000):undefined), headers: {'Content-Type': 'application/json', ...(token ? {Authorization: 'Bearer '+token} : {}), ...options.headers}, cache: 'no-store' });
  const body = await response.json().catch(() => null);
  if (!response.ok || body === null) throw new Error(body?.error || 'API unavailable (' + response.status + '). Start the local VeriOps server.');
  return body;
}
export function download(name, content, type = 'application/json') {
  const url = URL.createObjectURL(new Blob([content], {type}));
  const link = document.createElement('a'); link.href = url; link.download = name;
  link.click(); setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export async function exportProjectReport(projectId,format){
  const token=sessionStorage.getItem('veriops-token');
  const response=await fetch('/api/projects/'+encodeURIComponent(projectId)+'/export?format='+encodeURIComponent(format),{headers:token?{Authorization:'Bearer '+token}:{},cache:'no-store'});
  if(!response.ok)throw new Error('Report export failed ('+response.status+').');
  download('veriops-report.'+format,await response.blob(),response.headers.get('Content-Type')||'application/octet-stream');
}
