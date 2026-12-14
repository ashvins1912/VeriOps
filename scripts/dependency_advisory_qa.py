"""Explicit online advisory check of pinned public PyPI/npm identities.

No source, credentials, repository metadata or dependency installation is sent.
The public OSV database is not complete, and a clean result is not certification.
"""
import argparse
import hashlib
import json
import re
import time
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

MAX_INPUT=4*1024*1024
MAX_RESPONSE=4*1024*1024
MAX_PACKAGES=2000
NAME=re.compile(r"(?:@[a-zA-Z0-9_.-]+/)?[a-zA-Z0-9_.-]+")
VERSION=re.compile(r"[0-9][0-9A-Za-z.+!_-]{0,127}")
SRI=re.compile(r"sha512-[A-Za-z0-9+/]{86}==")
ADVISORY=re.compile(r"[A-Za-z0-9_.:-]{1,128}")

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        return None

def read(path):
    with Path(path).open("rb") as stream:
        raw=stream.read(MAX_INPUT+1)
    if not raw or len(raw)>MAX_INPUT:
        raise ValueError("Dependency evidence exceeds input budget.")
    return raw

def identities(python_raw,npm_raw):
    pairs=set()
    for line in python_raw.decode("utf-8").splitlines():
        line=line.strip()
        if not line or line.startswith("#"):continue
        parts=line.split("==")
        if len(parts)!=2 or not NAME.fullmatch(parts[0]) or not VERSION.fullmatch(parts[1]) or "/" in parts[0]:
            raise ValueError("Exact public Python dependency versions required.")
        pairs.add(("PyPI",re.sub(r"[-_.]+","-",parts[0]).lower(),parts[1]))
    if not pairs:raise ValueError("Python dependency scope empty.")
    lock=json.loads(npm_raw)
    packages=lock.get("packages") if isinstance(lock,dict) else None
    if not isinstance(packages,dict) or lock.get("lockfileVersion")!=3 or "" not in packages:
        raise ValueError("npm lockfile version 3 required.")
    npm_count=0
    for path,row in packages.items():
        if not path:continue
        if not isinstance(row,dict) or not path.startswith("node_modules/") or row.get("link"):
            raise ValueError("Unsupported npm lock entry.")
        name=path.rsplit("node_modules/",1)[-1]
        if row.get("name",name)!=name or not NAME.fullmatch(name):
            raise ValueError("Unsupported npm package identity or alias.")
        version=row.get("version")
        resolved=row.get("resolved")
        integrity=row.get("integrity")
        if not isinstance(version,str) or not VERSION.fullmatch(version) or not isinstance(resolved,str) or not isinstance(integrity,str) or not SRI.fullmatch(integrity):
            raise ValueError("Exact version, HTTPS registry URL and SHA-512 integrity required.")
        uri=urlsplit(resolved)
        if uri.scheme!="https" or uri.netloc!="registry.npmjs.org" or not uri.path.endswith(".tgz") or uri.query or uri.fragment:
            raise ValueError("Unapproved npm artifact origin.")
        pairs.add(("npm",name,version));npm_count+=1
    if not npm_count or len(pairs)>MAX_PACKAGES:
        raise ValueError("Dependency scope empty or exceeds budget.")
    return sorted(pairs)

def query(batch):
    data=json.dumps({"queries":[{"package":{"ecosystem":e,"name":n},"version":v} for e,n,v in batch]}).encode()
    req=Request("https://api.osv.dev/v1/querybatch",data=data,headers={"Content-Type":"application/json","User-Agent":"VeriOps-advisory-qa/1"},method="POST")
    opener=build_opener(ProxyHandler({}),NoRedirect())
    for attempt in range(3):
        try:
            with opener.open(req,timeout=20) as response:
                raw=response.read(MAX_RESPONSE+1)
            if len(raw)>MAX_RESPONSE:raise ValueError("Advisory response exceeds budget.")
            return json.loads(raw)
        except HTTPError as exc:
            if exc.code not in (429,500,502,503,504) or attempt==2:raise
        except (URLError,TimeoutError):
            if attempt==2:raise
        time.sleep(2**attempt)

def evaluate(python_path,npm_path,query_fn=query):
    py,npm=read(python_path),read(npm_path)
    packages=identities(py,npm)
    findings=[]
    for start in range(0,len(packages),100):
        batch=packages[start:start+100]
        result=query_fn(batch)
        rows=result.get("results") if isinstance(result,dict) else None
        if not isinstance(rows,list) or len(rows)!=len(batch):
            raise ValueError("Incomplete advisory response.")
        for (ecosystem,name,version),row in zip(batch,rows):
            if not isinstance(row,dict) or set(row)-{"vulns","next_page_token"} or row.get("next_page_token"):
                raise ValueError("Unsupported or paginated advisory response.")
            vulnerabilities=row.get("vulns",[])
            if not isinstance(vulnerabilities,list):raise ValueError("Invalid advisory result.")
            ids=[]
            for item in vulnerabilities:
                ident=item.get("id") if isinstance(item,dict) else None
                if not isinstance(ident,str) or not ADVISORY.fullmatch(ident):
                    raise ValueError("Invalid advisory identifier.")
                ids.append(ident)
            if ids:findings.append({"ecosystem":ecosystem,"name":name,"version":version,"advisories":sorted(set(ids))})
    return {"passed":not findings,"packages_checked":len(packages),"findings":findings,
            "python_sha256":hashlib.sha256(py).hexdigest(),"npm_sha256":hashlib.sha256(npm).hexdigest(),
            "scope":"Known OSV advisories for the exact supplied public PyPI/npm versions only; no image, Maven/Gradle, wheel-hash, provenance or independent production certification."}

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--python-constraints",required=True)
    parser.add_argument("--npm-lock",required=True)
    args=parser.parse_args()
    try:
        result=evaluate(args.python_constraints,args.npm_lock)
    except (ValueError,OSError,TypeError,URLError,TimeoutError):
        print(json.dumps({"passed":False,"error":"Dependency evidence or advisory lookup failed."}))
        return 1
    print(json.dumps(result,indent=2))
    return 0 if result["passed"] else 1

if __name__=="__main__":raise SystemExit(main())
