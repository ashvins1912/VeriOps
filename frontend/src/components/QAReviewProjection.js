// Derived operator view only. Do not mutate native evidence or sample arrays.
function stable(value){
 if(Array.isArray(value))return value.map(stable);
 if(value!==null&&typeof value==='object')return Object.fromEntries(Object.keys(value).sort().map(k=>[k,stable(value[k])]));
 return value;
}
export function distinctRows(rows){
 const seen=new Set();
 return (Array.isArray(rows)?rows:[]).filter(row=>{
  const key=JSON.stringify(stable(row));
  if(seen.has(key))return false;
  seen.add(key);return true;
 });
}
export function reviewProjection(data){
 const scopes=[['',data]];
 if(data?.core)scopes.push(['core.',data.core]);
 Object.entries(data?.reports||{}).sort(([a],[b])=>a.localeCompare(b)).forEach(([key,row])=>scopes.push(['reports.'+key+'.',row]));
 if(Array.isArray(data?.contracts))data.contracts.forEach((row,i)=>scopes.push(['contracts['+i+'].',row]));
 return scopes.flatMap(([prefix,scope])=>['findings','policy_violations','specialized_findings'].filter(name=>Array.isArray(scope?.[name])).map(name=>{
  const rows=distinctRows(scope[name]);
  return {collection:prefix+name,input_observations:scope[name].length,duplicate_observations_removed:scope[name].length-rows.length,findings:rows};
 }));
}
