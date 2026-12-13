"""Declared dependency delta and exact normalized Python duplicate-body leads."""
import ast
from .analysis_context import parse_source
import json
import re
import hashlib
import tomllib
from datetime import datetime,timezone
from urllib.parse import quote
from urllib.request import Request,build_opener,ProxyHandler
from urllib.error import HTTPError
from .ai_providers import NoRedirect
from pathlib import PurePosixPath
from .tracked import tracked
from .projects import revision,git

def dependencies(items):
    result=set()
    for path,source in items:
        name=PurePosixPath(path).name
        try:
            if name=="package.json":
                data=json.loads(source)
                for key in ("dependencies","devDependencies","optionalDependencies"):
                    result.update(("npm",x) for x in data.get(key,{}))
            elif name=="pyproject.toml":
                for entry in tomllib.loads(source).get("project",{}).get("dependencies",[]):
                    m=re.match(r"[A-Za-z0-9_.-]+",entry)
                    if m: result.add(("pypi",m[0]))
            elif name.startswith("requirements") and name.endswith(".txt"):
                for line in source.splitlines():
                    m=re.match(r"[A-Za-z0-9_.-]+",line)
                    if m: result.add(("pypi",m[0]))
        except (ValueError,TypeError,AttributeError): continue
    return result

def duplicate_functions(items):
    bodies={}
    for path,source in items:
        if not path.endswith(".py"): continue
        try: tree=parse_source(source)
        except SyntaxError:continue
        for node in ast.walk(tree):
            if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef)) and len(node.body)>1:
                signature=hashlib.sha256(ast.dump(ast.Module(body=node.body,type_ignores=[]),include_attributes=False).encode()).hexdigest()
                bodies.setdefault(signature,[]).append({"file":path,"line":node.lineno,"symbol":node.name})
    return [v for v in bodies.values() if len(v)>1]

COMMON={"pypi":("requests","fastapi","pydantic","pytest","numpy","pandas","openai","anthropic","langchain","transformers"),"npm":("react","axios","express","typescript","playwright","vite","openai","zod","next")}

def one_edit(a,b):
    if a==b or abs(len(a)-len(b))>1:
        return False
    if len(a)==len(b):
        return sum(x!=y for x,y in zip(a,b))==1 or any(a[:i]+a[i+1]+a[i]+a[i+2:]==b for i in range(len(a)-1))
    if len(a)<len(b):a,b=b,a
    return any(a[:i]+a[i+1:]==b for i in range(len(a)))

def registry_metadata(ecosystem,name):
    # Exact fixed public registry origins; no arbitrary registry URLs or redirects.
    url=("https://pypi.org/pypi/"+quote(name,safe="")+"/json" if ecosystem=="pypi" else "https://registry.npmjs.org/"+quote(name,safe=""))
    try:
        with build_opener(ProxyHandler({}),NoRedirect()).open(Request(url,headers={"Accept":"application/json","User-Agent":"VeriOps-dependency-review/1"}),timeout=4) as response:
            data=response.read(2*1024*1024+1)
        if len(data)>2*1024*1024:
            return {"registry_status":"unknown","reason":"Registry metadata exceeded the response budget."}
        value=json.loads(data)
        if not isinstance(value,dict):
            raise ValueError()
        identity=value.get("info",{}).get("name") if ecosystem=="pypi" else value.get("name")
        normalize=lambda n:re.sub(r"[-_.]+","-",n).lower() if ecosystem=="pypi" else n
        if not isinstance(identity,str) or normalize(identity)!=normalize(name):
            return {"registry_status":"identity_mismatch"}
        dates=[]
        if ecosystem=="pypi":
            for records in value.get("releases",{}).values():
                if isinstance(records,list):
                    dates.extend(r.get("upload_time_iso_8601") for r in records if isinstance(r,dict) and r.get("upload_time_iso_8601"))
        else:
            created=value.get("time",{}).get("created")
            if created:dates.append(created)
        parsed=[]
        for d in dates:
            try:parsed.append(datetime.fromisoformat(d.replace("Z","+00:00")).astimezone(timezone.utc))
            except (ValueError,TypeError,AttributeError):pass
        age=max(0,(datetime.now(timezone.utc)-min(parsed)).days) if parsed else None
        return {"registry_status":"exists","age_days":age,"downloads":None,"age_note":"Oldest observed upload or registry creation; age and existence do not establish safety."}
    except HTTPError as exc:
        return {"registry_status":"not_found" if exc.code==404 else "unknown"}
    except Exception:
        return {"registry_status":"unknown"}

def supply_chain(root,base=None,verify_registries=False,ref=None):
    ref,items,skipped=tracked(root,ref,select=lambda p:PurePosixPath(p).suffix in {".py",".json",".toml",".txt"})
    if base:
        if not re.fullmatch(r"[0-9a-f]{40}",base): raise ValueError("Use a full base commit SHA.")
        _,old,_=tracked(root,base,lambda p:PurePosixPath(p).suffix in {".json",".toml",".txt"})
    else: old=[]
    additions=dependencies(items)-dependencies(old)
    if type(verify_registries) is not bool:raise ValueError("Invalid online registry option.")
    findings=[];checked=0
    for ecosystem,name in sorted(additions):
        valid=bool(re.fullmatch(r"(?:@[a-z0-9._-]+/)?[a-z0-9._-]+",name,re.I))
        item={"ecosystem":ecosystem,"name":name,"status":"unverified_registry" if valid else "invalid_name","recommendation":"Confirm exact registry identity, provenance and lockfile before installation.","similar_known_packages":[p for p in COMMON[ecosystem] if len(p)>=5 and one_edit(name.lower(),p)]}
        if verify_registries and valid and checked<10:
            checked+=1;item.update(registry_metadata(ecosystem,name))
            if item.get("registry_status")=="not_found":item["status"]="missing_registry_package"
            elif item.get("registry_status")=="exists" and item.get("age_days") is not None and item["age_days"]<30:item["status"]="recent_registry_package"
            elif item.get("registry_status")=="exists":item["status"]="registry_exists_review_required"
        findings.append(item)
    return {"revision":ref,"base":base,"dependencies":findings,"duplicates":duplicate_functions(items),"skipped":skipped,"registry_verified":False,"registry_lookup_requested":verify_registries,"registry_queries":checked,"registry_note":"Public registry identity/age checks only; no downloads or trust certification. At most ten names are queried."}
