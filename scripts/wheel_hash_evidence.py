"""Record reviewed-scope wheel identities and actual SHA-256 hashes without executing wheel contents."""
import argparse
import hashlib
import json
from email.parser import BytesParser
from pathlib import Path
import re
import zipfile

NAME=re.compile(r"[A-Za-z0-9_.-]+")
VERSION=re.compile(r"[0-9][A-Za-z0-9.+!_-]{0,127}")
def normalize(name):
    return re.sub(r"[-_.]+","-",name).lower()
def read_constraints(path):
    out={}
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line=line.strip()
        if not line or line.startswith("#"):continue
        parts=line.split("==")
        if len(parts)!=2 or not NAME.fullmatch(parts[0]) or not VERSION.fullmatch(parts[1]):
            raise ValueError("Expected exact public package pin.")
        key=normalize(parts[0])
        if key in out:raise ValueError("Duplicate dependency pin.")
        out[key]=parts[1]
    if not out or len(out)>1000:raise ValueError("Invalid lock scope.")
    return out
def build(constraints,wheelhouse):
    expected=read_constraints(constraints)
    paths=sorted(Path(wheelhouse).iterdir())
    if len(paths)!=len(expected):raise ValueError("Incomplete or unexpected wheel set.")
    found={}
    total=0
    for path in paths:
        if path.is_symlink() or not path.is_file() or path.suffix!=".whl":
            raise ValueError("Only regular wheels accepted.")
        size=path.stat().st_size
        total+=size
        if size<=0 or total>1024*1024*1024:raise ValueError("Wheel budget exceeded.")
        with zipfile.ZipFile(path) as z:
            entries=[x for x in z.infolist() if x.filename.endswith(".dist-info/METADATA")]
            if len(entries)!=1 or entries[0].file_size>1024*1024:raise ValueError("Invalid wheel metadata.")
            with z.open(entries[0]) as stream:raw=stream.read(1024*1024+1)
            if len(raw)>1024*1024:raise ValueError("Wheel metadata exceeds budget.")
        meta=BytesParser().parsebytes(raw)
        names=meta.get_all("Name",[]);versions=meta.get_all("Version",[])
        if len(names)!=1 or len(versions)!=1:raise ValueError("Ambiguous wheel identity.")
        name=normalize(names[0]);version=versions[0]
        if name in found or expected.get(name)!=version:raise ValueError("Wheel identity/version mismatch.")
        with path.open("rb") as stream:digest=hashlib.file_digest(stream,"sha256").hexdigest()
        found[name]={"version":version,"sha256":digest,"wheel":path.name}
    if found.keys()!=expected.keys():raise ValueError("Missing wheel.")
    requirements="".join(f"{name}=={row['version']} --hash=sha256:{row['sha256']}\n" for name,row in sorted(found.items()))
    return requirements,found

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("constraints","wheelhouse","output"):p.add_argument("--"+name,required=True)
    a=p.parse_args();requirements,found=build(a.constraints,a.wheelhouse)
    target=Path(a.output);target.mkdir(parents=True,exist_ok=True)
    (target/"requirements-hashed.txt").write_text(requirements,encoding="utf-8")
    (target/"wheel-inventory.json").write_text(json.dumps(found,sort_keys=True,indent=2)+"\n",encoding="utf-8")
