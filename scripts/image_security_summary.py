"""Summarize exact-image Trivy QA reports; missing evidence is never a clean scan."""
import argparse
import json
from pathlib import Path
import re
from collections import Counter

PROFILES={"local":{"os-pkgs","python-pkg","node-pkg"},"enterprise":{"os-pkgs","python-pkg"},"jvm":{"os-pkgs","jar"}}
SEVERITIES={"HIGH","CRITICAL"}
DIGEST=re.compile(r"sha256:[a-f0-9]{64}")
REVISION=re.compile(r"[a-f0-9]{40}|[a-f0-9]{64}")

def read(path,limit):
    path=Path(path)
    if path.is_symlink() or not path.is_file():raise ValueError("Regular evidence file required.")
    with path.open("rb") as stream:raw=stream.read(limit+1)
    if not raw or len(raw)>limit:raise ValueError("Invalid evidence size.")
    return raw

def json_object(path):
    def pairs(items):
        result={}
        for key,value in items:
            if key in result:raise ValueError("Duplicate JSON key.")
            result[key]=value
        return result
    def reject_constant(value):
        raise ValueError("Invalid JSON number.")
    obj=json.loads(read(path,32*1024*1024),object_pairs_hook=pairs,parse_constant=reject_constant)
    if not isinstance(obj,dict):raise ValueError("Expected JSON object.")
    return obj

def summarize(root,revision):
    root=Path(root)
    if not isinstance(revision,str) or not REVISION.fullmatch(revision) or read(root/"source-sha.txt",256).decode().strip()!=revision:
        raise ValueError("Evidence revision mismatch.")
    profiles={};unique=set();total=Counter();remediation=Counter()
    for profile,required in PROFILES.items():
        image=read(root/(profile+"-image-id.txt"),256).decode().strip()
        report=json_object(root/(profile+"-vulnerabilities.json"))
        metadata=report.get("Metadata")
        if not DIGEST.fullmatch(image) or report.get("ArtifactName")!="veriops:security-"+profile or report.get("ArtifactType")!="container_image" or not isinstance(metadata,dict) or metadata.get("ImageID")!=image:
            raise ValueError("Image report identity mismatch: "+profile)
        sbom=json_object(root/(profile+"-sbom.json"))
        if sbom.get("bomFormat")!="CycloneDX" or not isinstance(sbom.get("components"),list) or not sbom["components"]:
            raise ValueError("Missing SBOM inventory: "+profile)
        metadata=sbom.get("metadata")
        component=metadata.get("component") if isinstance(metadata,dict) else None
        properties=component.get("properties") if isinstance(component,dict) else None
        if not isinstance(properties,list) or any(not isinstance(p,dict) for p in properties):
            raise ValueError("Missing SBOM image identity: "+profile)
        ids=[p.get("value") for p in properties if p.get("name")=="aquasecurity:trivy:ImageID"]
        if component.get("name")!="veriops:security-"+profile or component.get("type")!="container" or ids!=[image]:
            raise ValueError("SBOM image identity mismatch: "+profile)
        results=report.get("Results")
        if not isinstance(results,list) or not results:raise ValueError("Missing scanner results.")
        seen=set();counts=Counter();ids=set()
        for group in results:
            if not isinstance(group,dict):raise ValueError("Invalid scanner result.")
            cls=group.get("Class")
            kind=group.get("Type")
            if not isinstance(cls,str) or not isinstance(kind,str):raise ValueError("Missing scanner ecosystem.")
            seen.add("os-pkgs" if cls=="os-pkgs" else kind)
            rows=group.get("Vulnerabilities")
            if rows is None:rows=[]
            if not isinstance(rows,list):raise ValueError("Malformed vulnerability list.")
            for row in rows:
                if not isinstance(row,dict):raise ValueError("Malformed vulnerability row.")
                severity=row.get("Severity");ident=row.get("VulnerabilityID")
                if severity not in SEVERITIES or not isinstance(ident,str) or not ident or not isinstance(row.get("PkgName"),str) or not row["PkgName"]:
                    raise ValueError("Unexpected vulnerability row.")
                fixed=row.get("FixedVersion","")
                if fixed is None:fixed=""
                if not isinstance(fixed,str):raise ValueError("Invalid fixed version.")
                counts[severity]+=1;counts["fixed_version_listed" if fixed.strip() else "no_fixed_version_listed"]+=1
                installed=row.get("InstalledVersion","")
                if not isinstance(installed,str):raise ValueError("Invalid installed version.")
                ecosystem="os-pkgs" if cls=="os-pkgs" else kind
                location=row.get("PkgPath","")
                target=group.get("Target","")
                layer=row.get("Layer") or {}
                if not isinstance(location,str) or not isinstance(target,str) or not isinstance(layer,dict):
                    raise ValueError("Invalid finding provenance.")
                diff_id=layer.get("DiffID","")
                if not isinstance(diff_id,str) or (diff_id and not DIGEST.fullmatch(diff_id)):
                    raise ValueError("Invalid finding layer digest.")
                remediation[(profile,ecosystem,ident,row["PkgName"],installed,fixed.strip(),severity,location,target,diff_id)]+=1
                ids.add(ident);unique.add(ident)
        if not required<=seen:raise ValueError("Incomplete scan ecosystem coverage: "+profile)
        count=counts["HIGH"]+counts["CRITICAL"]
        profiles[profile]={"image_id":image,"high":counts["HIGH"],"critical":counts["CRITICAL"],"finding_rows":count,"fixed_version_listed":counts["fixed_version_listed"],"no_fixed_version_listed":counts["no_fixed_version_listed"],"distinct_advisory_ids":len(ids),"ecosystems":sorted(seen)}
        total.update(counts)
    actions=[{"profile":p,"ecosystem":e,"advisory_id":i,"package":n,"installed_version":v,"fixed_version":f or None,"severity":s,"package_path":loc or None,"scan_target":target or None,"layer_diff_id":diff or None,"finding_rows":count,"disposition":"review_available_fix" if f else "upstream_fix_or_supported_replacement_required"} for (p,e,i,n,v,f,s,loc,target,diff),count in sorted(remediation.items())]
    return {"remediation":actions,"revision":revision,"passed":total["HIGH"]+total["CRITICAL"]==0,"profiles":profiles,"totals":{"high":total["HIGH"],"critical":total["CRITICAL"],"finding_rows":total["HIGH"]+total["CRITICAL"],"fixed_version_listed":total["fixed_version_listed"],"no_fixed_version_listed":total["no_fixed_version_listed"],"distinct_advisory_ids":len(unique)},"scope":"Observed high/critical Trivy findings across three exact images; row counts can overlap, a net decrease is not proof of CVE closure, no fixed version listed is not a waiver, and zero reported findings does not prove absence of vulnerabilities."}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--root",required=True);p.add_argument("--revision",required=True)
    a=p.parse_args()
    try:result=summarize(a.root,a.revision)
    except (ValueError,OSError,TypeError,RecursionError):
        print(json.dumps({"passed":False,"error":"Incomplete, inconsistent or malformed image evidence."}));return 1
    print(json.dumps(result,indent=2,sort_keys=True))
    return 0 if result["passed"] else 1
if __name__=="__main__":raise SystemExit(main())
