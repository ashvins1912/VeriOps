"""Read-only inventory of Python tooling and libxml2 in synthetic application images."""
import importlib.metadata
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import zipfile

def inventory():
    names={"pip","setuptools"}
    roots=[Path("/usr/local/lib")/f"python{sys.version_info.major}.{sys.version_info.minor}",Path("/usr/lib/python3/dist-packages"),Path("/usr/share/python-wheels")]
    installed=[]
    for distribution in importlib.metadata.distributions():
        name=(distribution.metadata.get("Name") or "").lower()
        if name in names:
            installed.append({"name":name,"version":distribution.version,"location":str(distribution.locate_file(""))})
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
    return {"installed_tooling":sorted(installed,key=lambda x:(x["name"],x["version"],x["location"])),"tooling_metadata_and_wheel_paths":sorted(set(paths)),"libxml2_packages":xml_packages,"libxml2_direct_dependers":dependers,"scope":"Read-only inventory of the actual synthetic image filesystem; does not establish scanner false positives, exploitability, or vulnerability clearance."}

if __name__=="__main__":
    print(json.dumps(inventory(),indent=2,sort_keys=True))
