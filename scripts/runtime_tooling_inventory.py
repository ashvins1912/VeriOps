"""Read-only inventory of Python tooling and libxml2 in synthetic application images."""
import importlib.metadata
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import hashlib
import stat

def pip_vendor_evidence(distribution):
    """Identify pip's embedded claims and actual vendored files without altering them."""
    root=Path(distribution.locate_file("pip/_vendor"))
    rows=[]
    for relative in ("vendor.txt","bom.cdx.json","pkg_resources/__init__.py","setuptools/package_index.py","setuptools/__init__.py"):
        path=root/relative
        if path.is_symlink():raise ValueError("Unexpected linked vendor evidence.")
        if not path.exists():
            rows.append({"file":relative,"present":False});continue
        fd=os.open(path,os.O_RDONLY|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_NONBLOCK",0))
        with os.fdopen(fd,"rb") as stream:
            info=os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size>2*1024*1024:
                raise ValueError("Vendor evidence exceeds regular-file budget.")
            raw=stream.read(2*1024*1024+1)
        if len(raw)>2*1024*1024:raise ValueError("Vendor evidence exceeds budget.")
        row={"file":relative,"present":True,"sha256":hashlib.sha256(raw).hexdigest(),"bytes":len(raw)}
        if relative=="vendor.txt":
            row["setuptools_entries"]=[line.strip() for line in raw.decode("utf-8").splitlines() if re.fullmatch(r"setuptools==[0-9A-Za-z.+_-]{1,128}",line.strip(),re.I)]
        if relative=="bom.cdx.json":
            data=json.loads(raw)
            components=data.get("components",[])
            if not isinstance(components,list) or len(components)>5000:raise ValueError("Invalid vendor BOM.")
            row["setuptools_versions"]=[part["version"] for part in components if isinstance(part,dict) and part.get("name")=="setuptools" and isinstance(part.get("version"),str)]
        rows.append(row)
    return rows

def inventory():
    names={"pip","setuptools"}
    roots=[Path(sys.prefix)/"lib"/f"python{sys.version_info.major}.{sys.version_info.minor}",Path("/usr/local/lib")/f"python{sys.version_info.major}.{sys.version_info.minor}",Path("/usr/lib/python3/dist-packages"),Path("/usr/share/python-wheels")]
    roots=list(dict.fromkeys(roots))
    installed=[];vendor_evidence=[]
    for distribution in importlib.metadata.distributions():
        name=(distribution.metadata.get("Name") or "").lower()
        if name in names:
            installed.append({"name":name,"version":distribution.version,"location":str(distribution.locate_file(""))})
            if name=="pip":
                vendor_evidence.extend(pip_vendor_evidence(distribution))
    paths=[];count=0
    for root in roots:
        if not root.is_dir():continue
        for directory,dirs,files in os.walk(root,followlinks=False):
            count+=len(dirs)+len(files)
            if count>200000:raise ValueError("Python inventory exceeds traversal budget.")
            for entry in dirs+files:
                lower=entry.lower()
                if lower.startswith(("setuptools","pip-")) and lower.endswith((".whl",".dist-info",".egg-info")):
                    path=Path(directory)/entry
                    if path.is_symlink():raise ValueError("Unexpected linked tooling metadata.")
                    paths.append(str(path))
    if len(paths)>100:raise ValueError("Tooling inventory exceeds budget.")
    packages=subprocess.check_output(["dpkg-query","-W","-f","\x24{Package}\t\x24{Version}\t\x24{Depends}\n"],text=True,timeout=10)
    xml_packages=[];dependers=[]
    for row in packages.splitlines():
        name,version,depends=row.split("\t",2)
        if name.startswith("libxml2"):
            xml_packages.append({"name":name,"version":version})
        if re.search(r"\blibxml2(?:-[0-9]+)?(?:\s|:|,|\||\(|$)",depends):
            dependers.append({"name":name,"version":version})
    return {"pip_vendor_evidence":vendor_evidence,"installed_tooling":sorted(installed,key=lambda x:(x["name"],x["version"],x["location"])),"tooling_metadata_and_wheel_paths":sorted(set(paths)),"libxml2_packages":xml_packages,"libxml2_direct_dependers":dependers,"scope":"Read-only inventory of the actual synthetic image filesystem; does not establish scanner false positives, exploitability, or vulnerability clearance."}

if __name__=="__main__":
    print(json.dumps(inventory(),indent=2,sort_keys=True))
