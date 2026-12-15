"""Bounded, revision-bound core scan evidence. Never infer a resolved defect."""
import hashlib
import re
from pathlib import PurePosixPath
from .assurance_models import digest
from .security import redact_data
from .defect_analyzer import analyze_sources

MAX_FINDINGS=400
MAX_BYTES=768*1024
DEFECT_SUFFIXES={".py",".js",".jsx",".mjs",".cjs",".ts",".tsx",".java",".sql"}
SEVERITY={"BLOCKER":0,"CRITICAL":0,"HIGH":1,"MEDIUM":2,"LOW":3,"INFO":4,"UNKNOWN":5}

def defect_target(revision,row,source):
    """Use exact detector output and exact source, not user-provided coordinates."""
    return digest({"revision":revision,"detector":"defect_analyzer:v2",
                   "source_sha256":hashlib.sha256(source.encode()).hexdigest(),"row":row})

def build(revision,sources,inventory,policy_digest):
    if not re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}",revision):
        raise ValueError("Immutable revision required")
    by_path=dict(sources)
    lines={p:s.count('\n')+1 for p,s in sources}
    hashes={p:hashlib.sha256(s.encode()).hexdigest() for p,s in sources}
    defects=analyze_sources([(p,s) for p,s in sources if PurePosixPath(p).suffix.lower() in DEFECT_SUFFIXES])
    rows=[];seen=set();rejected=0
    for engine,observations in (("inventory",inventory["findings"]),("policy",inventory["policy_violations"]),("defect",defects)):
        for raw in observations:
            path=raw.get("file");line=raw.get("line");rule=raw.get("rule_id",raw.get("rule"))
            if (path not in hashes or type(line) is not int or line<1 or
                not isinstance(rule,str) or redact_data(path)!=path or
                line>lines[path]):
                rejected+=1;continue
            severity=raw.get("severity","UNKNOWN")
            if severity not in SEVERITY:severity="UNKNOWN"
            column=raw.get("column")
            if type(column) is not int or column<1:column=None
            observation=redact_data({"analyzer":engine,"rule_id":rule,"file":path,
                "line":line,"column":column,"source_sha256":hashes[path],
                "description":raw.get("remediation_principle",raw.get("summary",raw.get("description","Review required"))),
                "severity":severity,"original_row_sha256":digest(raw)})
            fingerprint=digest(observation)
            if fingerprint in seen:continue
            seen.add(fingerprint)
            target=defect_target(revision,raw,by_path[path]) if engine=="defect" and raw.get("automatic_candidate") is True else None
            rows.append({**observation,"observation_id":fingerprint,
                "finding_id":digest({"revision":revision,"observation_id":fingerprint}),
                "revision":revision,"confidence":"HEURISTIC_UNVERIFIED","status":"REVIEW_REQUIRED",
                "reachability":"UNKNOWN","remediation_target":target})
    # Same location across engines is a review group, not proof of equivalence.
    rows.sort(key=lambda r:(SEVERITY[r["severity"]],r["file"],r["line"],r["column"] or 0,r["finding_id"]))
    for r in rows:r["location_group"]=digest([r["file"],r["line"]])
    count=len(rows);out=[];size=0
    for r in rows:
        from .production_acceptance import canonical
        size+=len(canonical(r))
        if len(out)>=MAX_FINDINGS or size>MAX_BYTES:break
        out.append(r)
    from .sql_defects import review as review_sql
    sql_gaps=sum(len(review_sql(p,s)[1]) for p,s in sources if p.lower().endswith(".sql"))
    coverage={"sql_unresolved_statements":sql_gaps,"source_files":len(sources),"skipped_files":inventory.get("skipped_files",0),
        "parse_errors":len(inventory.get("parse_errors",[])),
        "defect_unsupported_files":sum(PurePosixPath(p).suffix.lower() not in DEFECT_SUFFIXES for p,_ in sources),
        "invalid_observations":rejected,"omitted_findings":count-len(out),
        "engines":["inventory","policy","defect"],
        "not_run":["compiler_semantics","runtime_verification","supply_chain_registry","specialized_assurance"]}
    body={"schema_version":1,"revision":revision,"policy_sha256":policy_digest,
          "findings":out,"total_observations":count,"coverage_details":coverage,
          "complete_for_core_scope":not any(coverage[k] for k in ("skipped_files","parse_errors","invalid_observations","omitted_findings","defect_unsupported_files","sql_unresolved_statements")),
          "production_approved":False,
          "coverage":"Core committed-source inventory, policy and defect leads. Correlation is not equivalence. Unrun engines, unsupported language/rule pairs and runtime behavior remain unresolved."}
    return {**body,"artifact_sha256":digest(body)}

def compare(before,after):
    """Conservative exact observation comparison. Absence is not resolution."""
    for report in (before,after):
        if report.get("artifact_sha256")!=digest({k:v for k,v in report.items() if k!="artifact_sha256"}):
            raise ValueError("Report digest mismatch")
    comparable=before["policy_sha256"]==after["policy_sha256"] and before["complete_for_core_scope"] and after["complete_for_core_scope"]
    old={r["observation_id"]:r for r in before["findings"]}
    new={r["observation_id"]:r for r in after["findings"]}
    rows=[]
    for key in sorted(old.keys()|new.keys()):
        status="UNCHANGED_OBSERVATION" if key in old and key in new else "NEW_OBSERVATION" if key in new else "NOT_REOBSERVED_REVIEW_REQUIRED"
        rows.append({"observation_id":key,"before_finding":old.get(key,{}).get("finding_id"),"after_finding":new.get(key,{}).get("finding_id"),
                     "status":status if comparable else "INCOMPLETE_COMPARISON"})
    body={"base":before["revision"],"revision":after["revision"],"comparable":comparable,
          "comparisons":rows,"resolved_findings":0,"production_approved":False}
    return {**body,"artifact_sha256":digest(body)}
