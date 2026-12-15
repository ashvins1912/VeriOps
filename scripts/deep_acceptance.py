"""Trace DeepSystemAnalyzer's bounded implementation to observed regression results.

This does not close any complete specification task or approve release.
"""
import argparse
import hashlib
import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path

TASKS={f"{letter}{i}" for letter,count in (("A",3),("B",3),("C",2),("D",4),("E",3),("F",3),("G",3)) for i in range(1,count+1)}
PHASES={f"P{i:02}" for i in range(1,13)}
def bounded(path):
    with Path(path).open("rb") as f:raw=f.read(16*1024*1024+1)
    if len(raw)>16*1024*1024:raise ValueError("Evidence exceeds budget.")
    return raw

def evaluate(matrix,unit,native,revision):
    if not re.fullmatch(r"[a-f0-9]{40}",revision):raise ValueError("Exact revision required.")
    raw=bounded(matrix);spec=json.loads(raw)
    if spec["version"]!=1 or spec.get("production_approved") is not False:raise ValueError("Invalid acceptance schema.")
    rows=spec["tasks"];phases=spec["phases"]
    if len(rows)!=len(TASKS) or {r["id"] for r in rows}!=TASKS or len(phases)!=len(PHASES) or {r["id"] for r in phases}!=PHASES:raise ValueError("Incomplete specification register.")
    observed={};digests={}
    for label,path,module in (("unit",unit,"test_deep_system"),("native",native,"test_deep_native_adapters")):
        payload=bounded(path);digests[label]=hashlib.sha256(payload).hexdigest()
        if b"<!DOCTYPE" in payload.upper() or b"<!ENTITY" in payload.upper():raise ValueError("Invalid JUnit input.")
        root=ET.fromstring(payload)
        if root.tag not in {"testsuite","testsuites"}:raise ValueError("Invalid JUnit root.")
        for row in root.iter("testcase"):
            if row.get("classname","").split(".")[-1]!=module:continue
            name=row.get("name")
            if not name:raise ValueError("Missing JUnit name.")
            key=module+"::"+name
            status="FAILED" if row.find("failure") is not None or row.find("error") is not None else "SKIPPED" if row.find("skipped") is not None else "PASSED"
            observed.setdefault(key,[]).append(status)
    def checks(ids):
        if not ids or len(set(ids))!=len(ids):raise ValueError("Invalid test mapping.")
        return [{"test":test,"status":observed.get(test,["MISSING"])[0] if len(observed.get(test,[]))<=1 else "AMBIGUOUS"} for test in ids]
    output=[]
    for row in rows:
        if row["priority"] not in {"P0","P1"} or row["acceptance_closed"] is not False or not row["remaining"].strip():raise ValueError("Unsupported closure claim.")
        evidence=checks(row["tests"])
        output.append({**row,"checks":evidence,"bounded_regression_passed":all(c["status"]=="PASSED" for c in evidence)})
    verified={r["id"] for r in output if r["bounded_regression_passed"]}
    stage=[]
    for row in phases:
        if row["acceptance_closed"] is not False or not row["remaining"].strip() or not row["tasks"] or not set(row["tasks"])<=TASKS:raise ValueError("Invalid phase mapping.")
        stage.append({**row,"bounded_regression_passed":set(row["tasks"])<=verified})
    benchmark=checks(spec["benchmark_tests"])
    return {"revision":revision,"matrix_sha256":hashlib.sha256(raw).hexdigest(),"junit_sha256":digests,
            "tasks":output,"phases":stage,"benchmark_checks":benchmark,"bounded_tasks_passed":len(verified),
            "bounded_regression_passed":len(verified)==len(TASKS) and all(c["status"]=="PASSED" for c in benchmark),
            "tasks_closed":0,"phases_closed":0,"production_approved":False,
            "scope":"Bounded authored regression mapping only; independent acceptance is not established."}

if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    for field in ("matrix","unit","native","revision","output"):parser.add_argument("--"+field,required=True)
    args=parser.parse_args()
    result=evaluate(args.matrix,args.unit,args.native,args.revision)
    Path(args.output).write_text(json.dumps(result,indent=2)+"\n")
    raise SystemExit(0 if result["bounded_regression_passed"] else 1)
