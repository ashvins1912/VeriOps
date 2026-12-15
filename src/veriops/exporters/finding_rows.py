"""Canonical actionable review rows. Deduplicate exact evidence, not guesses.

An occurrence at the same location is not necessarily the same defect.
Never invent a coordinate or promote a static lead to a verified defect.
"""
from collections import Counter
from pathlib import PurePosixPath
from ..assurance_models import digest
from ..security import redact_data
from ..unified_findings import SEVERITY

def valid_path(value):
    return (type(value) is str and bool(value) and len(value)<=1024 and
            "\\" not in value and not PurePosixPath(value).is_absolute() and
            all(p not in {"",".",".."} for p in value.split("/")) and redact_data(value)==value)

def review_rows(revision,groups):
    rows={};raw_count=0;invalid=0
    for analyzer,items in groups:
        for item in items:
            raw_count+=1
            if type(item) is not dict:
                invalid+=1;continue
            item=redact_data(item)
            rule=item.get("rule_id",item.get("rule"))
            if type(rule) is not str or not rule:
                invalid+=1;continue
            path=item.get("file");line=item.get("line");column=item.get("column")
            if not valid_path(path) or type(line) is not int or line<1:
                path=line=column=None
            if type(column) is not int or column<1:column=None
            severity=item.get("severity","MEDIUM" if analyzer=="inventory" else "UNKNOWN")
            if severity not in SEVERITY:severity="UNKNOWN"
            description=next((item[k] for k in ("description","summary","reason","remediation_principle") if type(item.get(k)) is str and item[k]),"Review evidence for this rule.")
            remediation=item.get("remediation_principle")
            if type(remediation) is not str or not remediation:
                remediation="Inspect the rule evidence and reproduce the suspected behavior before proposing a change."
            evidence_hash=digest(item)
            identity=digest({"revision":revision,"analyzer":analyzer,"evidence_sha256":evidence_hash})
            if identity in rows:
                rows[identity]["occurrences"]+=1
                continue
            chain=item.get("taint_chain",[])
            locations=[{"file":s["file"],"line":s["line"]} for s in chain if type(s) is dict and valid_path(s.get("file")) and type(s.get("line")) is int and s["line"]>=1] if type(chain) is list else []
            rows[identity]={"finding_id":identity,"revision":revision,"analyzer":analyzer,"rule_id":rule,
                "severity":severity,"file":path,"line":line,"column":column,
                "location_group":digest([revision,path,line]) if path else None,
                "description":description,"remediation":remediation,"confidence":"HEURISTIC_UNVERIFIED",
                "status":"REVIEW_REQUIRED","evidence_sha256":evidence_hash,"taint_locations":locations,
                "verification":"Reproduce the selected rule; run relevant negative and positive tests, policy gates and regression before closure.",
                "occurrences":1}
    ordered=sorted(rows.values(),key=lambda x:(SEVERITY[x["severity"]],x["file"] or "",x["line"] or 0,x["column"] or 0,x["analyzer"],x["finding_id"]))
    counts={"input_observations":raw_count,"unique_findings":len(ordered),
            "duplicate_observations_removed":sum(x["occurrences"]-1 for x in ordered),
            "invalid_observations":invalid,"unlocated_findings":sum(x["file"] is None for x in ordered)}
    assert counts["unique_findings"]+counts["duplicate_observations_removed"]+invalid==raw_count
    return ordered,counts
