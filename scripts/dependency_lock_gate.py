"""Offline dependency integrity and drift gate for the reviewed CI scope."""
import argparse
import hashlib
import json
import re
from pathlib import Path

from dependency_advisory_qa import identities, read, NAME, VERSION

def versions(raw):
    result={}
    for line in raw.decode("utf-8").splitlines():
        line=line.strip()
        if not line or line.startswith("#"):
            continue
        fields=line.split("==")
        if len(fields)!=2 or not NAME.fullmatch(fields[0]) or "/" in fields[0] or not VERSION.fullmatch(fields[1]):
            raise ValueError("Expected exact dependency versions.")
        name=re.sub(r"[-_.]+","-",fields[0]).lower()
        if name in result:
            raise ValueError("Duplicate normalized Python package.")
        result[name]=fields[1]
    if not result:
        raise ValueError("Empty dependency list.")
    return result

def verify(root, observed=None):
    root=Path(root)
    py=read(root/"constraints"/"ci-linux-test.txt")
    npm=read(root/"frontend"/"package-lock.json")
    manifest=json.loads(read(root/"frontend"/"package.json"))
    packages=identities(py,npm)
    lock=json.loads(npm)
    entry=lock["packages"][""]
    if not isinstance(manifest,dict) or not isinstance(entry,dict):
        raise ValueError("Invalid frontend manifest.")
    for field in ("name","version","dependencies","devDependencies","optionalDependencies","peerDependencies","engines"):
        default={} if field not in ("name","version") else None
        if manifest.get(field,default)!=entry.get(field,default):
            raise ValueError("Frontend manifest/lock drift: "+field)
    expected=versions(py)
    if observed is not None:
        actual=versions(read(observed))
        if actual!=expected:
            missing=sorted(expected.keys()-actual.keys())
            extra=sorted(actual.keys()-expected.keys())
            changed=sorted(k for k in expected.keys()&actual.keys() if expected[k]!=actual[k])
            raise ValueError(f"Python CI dependency drift: missing={missing}, extra={extra}, changed={changed}")
    return {"passed":True,"python_constraints":len(expected),
            "npm_lock_entries":len(lock["packages"])-1,"unique_identities":len(packages),
            "python_sha256":hashlib.sha256(py).hexdigest(),"npm_sha256":hashlib.sha256(npm).hexdigest(),
            "installed_python_verified":observed is not None,
            "scope":"Linux backend matrix constraints and committed npm lock only; not wheel hashes or vulnerability clearance."}

if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root",default=".")
    parser.add_argument("--observed-python")
    args=parser.parse_args()
    print(json.dumps(verify(args.root,args.observed_python),indent=2))
