"""Trace declared QA tracks to actual JUnit outcomes. Never certify release."""
import argparse
import hashlib
import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path

IDS={f"QA-{i:02}" for i in range(1,14)}

def evaluate(matrix,junit,revision):
    if not re.fullmatch(r"[a-f0-9]{40}",revision):raise ValueError("Exact revision required")
    raw=Path(matrix).read_bytes()
    spec=json.loads(raw)
    rows=spec["tracks"]
    if spec.get("version")!=1 or len(rows)!=13 or {r["id"] for r in rows}!=IDS:
        raise ValueError("Incomplete or duplicate QA requirements")
    payload=Path(junit).read_bytes()
    if len(payload)>16*1024*1024 or b"<!DOCTYPE" in payload.upper() or b"<!ENTITY" in payload.upper():
        raise ValueError("Invalid JUnit input")
    root=ET.fromstring(payload)
    if root.tag not in {"testsuites","testsuite"}:raise ValueError("Invalid JUnit root")
    observed={}
    for row in root.iter("testcase"):
        name=row.get("name","");module=row.get("classname","")
        # pytest JUnit may remove the tests package prefix.
        if not module.startswith("tests."):module="tests."+module
        if not name or not row.get("classname"):raise ValueError("JUnit testcase identity missing")
        key=module+"::"+name
        state="FAILED" if row.find("failure") is not None or row.find("error") is not None else "SKIPPED" if row.find("skipped") is not None else "PASSED"
        observed.setdefault(key,[]).append(state)
        if "[" in name:
            observed.setdefault(module+"::"+name.split("[",1)[0],[]).append(state)
    results=[]
    for row in rows:
        if not row["tests"] or len(set(row["tests"]))!=len(row["tests"]) or not row["remaining"].strip():raise ValueError("Invalid requirement mapping")
        checks=[]
        for test in row["tests"]:
            states=observed.get(test,[])
            status="MISSING" if not states else "FAILED" if "FAILED" in states else "SKIPPED" if "SKIPPED" in states else "PASSED"
            checks.append({"test":test,"status":status,"observations":len(states)})
        results.append({**row,"checks":checks,"regression_passed":all(v["status"]=="PASSED" for v in checks),"acceptance_closed":False})
    return {"revision":revision,"matrix_sha256":hashlib.sha256(raw).hexdigest(),"junit_sha256":hashlib.sha256(payload).hexdigest(),
            "tracks":results,"regression_tracks_passed":sum(r["regression_passed"] for r in results),"requirements_closed":0,
            "production_approved":False,"scope":"Observed authored regression tests only. JUnit provenance and independent acceptance remain external."}

if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    for field in ("matrix","junit","revision","output"):parser.add_argument("--"+field,required=True)
    args=parser.parse_args()
    result=evaluate(args.matrix,args.junit,args.revision)
    Path(args.output).write_text(json.dumps(result,indent=2)+"\n")
    raise SystemExit(0 if result["regression_tracks_passed"]==13 else 1)
