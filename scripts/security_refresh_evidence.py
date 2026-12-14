"""Read-only candidate refresh evidence; does not modify Dockerfiles or publish images."""
import hashlib
import json
import re
import subprocess
from pathlib import Path
import zipfile
from urllib.request import urlopen
from urllib.parse import urlsplit
import tempfile

CANDIDATES=(
    "docker.io/library/python:3.13-slim-trixie",
    "docker.io/library/node:22-bookworm-slim",
    "docker.io/library/gradle:9.9.4-jdk17-noble",
    "docker.io/library/maven:3.10.2-eclipse-temurin-17-noble",
)
PIP_VERSION="26.3.1"
DIGEST=re.compile(r"sha256:[0-9a-f]{64}")

def resolve_image(ref):
    result=subprocess.run(["docker","buildx","imagetools","inspect",ref],capture_output=True,text=True,timeout=60,check=True)
    matches=re.findall(r"^Digest:\s+(sha256:[0-9a-f]{64})\s*$",result.stdout,re.M)
    if len(matches)!=1:raise ValueError("Ambiguous registry manifest digest.")
    digest=matches[0]
    raw=subprocess.check_output(["docker","buildx","imagetools","inspect","--raw",ref+"@"+digest],timeout=60)
    if len(raw)>4*1024*1024:raise ValueError("Manifest budget exceeded.")
    manifest=json.loads(raw)
    platforms=[]
    for item in manifest.get("manifests",[]):
        platform=item.get("platform",{})
        if platform.get("os")=="linux" and platform.get("architecture") in {"amd64","arm64"} and DIGEST.fullmatch(item.get("digest","")):
            platforms.append({"os":"linux","architecture":platform["architecture"],"digest":item["digest"]})
    if {p["architecture"] for p in platforms}!={"amd64","arm64"}:
        raise ValueError("Candidate does not establish both Linux architecture manifests.")
    return {"reference":ref+"@"+digest,"platforms":platforms,"raw_manifest_sha256":hashlib.sha256(raw).hexdigest()}

def pip_candidate():
    with urlopen("https://pypi.org/pypi/pip/"+PIP_VERSION+"/json",timeout=30) as response:
        raw=response.read(2*1024*1024+1)
    if len(raw)>2*1024*1024:raise ValueError("Metadata budget exceeded.")
    metadata=json.loads(raw)
    if metadata.get("info",{}).get("version")!=PIP_VERSION:raise ValueError("Unexpected pip version.")
    matches=[x for x in metadata["urls"] if x.get("filename")==f"pip-{PIP_VERSION}-py3-none-any.whl" and not x.get("yanked")]
    if len(matches)!=1:raise ValueError("Missing unyanked candidate wheel.")
    item=matches[0]
    url=urlsplit(item["url"])
    if url.scheme!="https" or url.netloc!="files.pythonhosted.org" or url.query or url.fragment:
        raise ValueError("Unapproved wheel origin.")
    digest=item["digests"]["sha256"]
    if not re.fullmatch(r"[0-9a-f]{64}",digest):raise ValueError("Invalid wheel digest.")
    with urlopen(item["url"],timeout=60) as response:
        final=urlsplit(response.geturl())
        if final.scheme!="https" or final.netloc!="files.pythonhosted.org":raise ValueError("Unapproved wheel redirect.")
        wheel=response.read(16*1024*1024+1)
    if len(wheel)>16*1024*1024 or hashlib.sha256(wheel).hexdigest()!=digest:
        raise ValueError("Wheel hash mismatch.")
    import io
    with zipfile.ZipFile(io.BytesIO(wheel)) as archive:
        names=archive.namelist()
        vendor="pip/_vendor/vendor.txt"
        if names.count(vendor)!=1 or archive.getinfo(vendor).file_size>65536:
            raise ValueError("Vendor inventory absent or oversized.")
        text=archive.read(vendor).decode("utf-8")
    return {"version":PIP_VERSION,"wheel_sha256":digest,"vendor_inventory":text}

def main():
    result={"scope":"Registry/PyPI observed candidate identities only; not approved locks, vulnerability clearance, provenance verification or compatibility evidence.","images":[],"failures":[]}
    for ref in CANDIDATES:
        try:result["images"].append(resolve_image(ref))
        except (ValueError,OSError,subprocess.SubprocessError,KeyError,TypeError):
            result["failures"].append(ref)
    try:result["pip"]=pip_candidate()
    except (ValueError,OSError,KeyError,TypeError,zipfile.BadZipFile):
        result["failures"].append("pip "+PIP_VERSION)
    target=Path("refresh-evidence");target.mkdir(exist_ok=True)
    (target/"candidates.json").write_text(json.dumps(result,indent=2)+"\n")
    return int(bool(result["failures"]))
if __name__=="__main__":raise SystemExit(main())
