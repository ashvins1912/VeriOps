"""Replay the actual original static detector for the narrow supported repair.

Never mark the live repository finding resolved: this proves only the exact
candidate bytes in the approved isolated worktree.
"""
import ast
import hashlib
import re
from .defect_analyzer import analyze_sources
from .remediation_guard import verify_scoped
from .assurance_models import digest

def replay_scoped(path,before,after,revision,patch_sha256):
    if not isinstance(path,str) or not re.fullmatch(r"[A-Za-z0-9_./-]+\.py",path) or not re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}",revision) or not re.fullmatch(r"[a-f0-9]{64}",patch_sha256):
        raise ValueError("Invalid replay identity.")
    if not verify_scoped(before,after)["allowed"]:
        return {"passed":False,"reason":"structural_guard"}
    # Explicit parse prevents treating an analyzer's parse-error skip as a pass.
    ast.parse(before);ast.parse(after)
    original=analyze_sources([(path,before)])
    patched=analyze_sources([(path,after)])
    before_hits=[r for r in original if r["rule_id"]=="DEF-005"]
    after_hits=[r for r in patched if r["rule_id"]=="DEF-005"]
    passed=len(before_hits)==1 and before_hits[0]["automatic_candidate"] is True and not after_hits
    # No original source text or diff is exported.
    evidence={"kind":"ASTNodeRef","probe_id":"defect_analyzer:DEF-005:v1","revision":revision,"file":path,"patch_sha256":patch_sha256,"before_artifact_sha256":hashlib.sha256(before.encode()).hexdigest(),"after_artifact_sha256":hashlib.sha256(after.encode()).hexdigest(),"before_hits":len(before_hits),"after_hits":len(after_hits),"passed":passed}
    return {**evidence,"artifact_sha256":digest(evidence),"status":"ORIGINAL_PROBE_PASSED" if passed else "UNRESOLVED"}


def valid_scoped_replay(proof,revision,patch_sha256):
    """Validate worker-produced replay integrity and binding, not external truth."""
    keys={"kind","probe_id","revision","file","patch_sha256","before_artifact_sha256","after_artifact_sha256","before_hits","after_hits","passed","artifact_sha256","status"}
    if not isinstance(proof,dict) or set(proof)!=keys:return False
    if proof["revision"]!=revision or proof["patch_sha256"]!=patch_sha256 or proof["kind"]!="ASTNodeRef" or proof["probe_id"]!="defect_analyzer:DEF-005:v1":return False
    if not isinstance(revision,str) or not re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}",revision):return False
    if any(not isinstance(proof[k],str) or not re.fullmatch(r"[a-f0-9]{64}",proof[k]) for k in ("before_artifact_sha256","after_artifact_sha256","patch_sha256","artifact_sha256")):return False
    if proof["before_artifact_sha256"]==proof["after_artifact_sha256"] or not isinstance(proof["file"],str) or not re.fullmatch(r"src/[A-Za-z0-9_./-]+\.py",proof["file"]):return False
    if type(proof["before_hits"]) is not int or proof["before_hits"]!=1 or type(proof["after_hits"]) is not int or proof["after_hits"]!=0 or proof["passed"] is not True or proof["status"]!="ORIGINAL_PROBE_PASSED":return False
    return digest({k:v for k,v in proof.items() if k not in {"artifact_sha256","status"}})==proof["artifact_sha256"]


def replay_python_defects(root,base,ref):
    """Re-execute every existing Python defect rule on bounded committed bytes.

    Missing files, unsupported inputs, parse errors and exhausted budgets
    make the result incomplete; absence of findings is not runtime proof.
    """
    from collections import Counter
    from .tracked import tracked
    from .analysis_context import analysis_scope,parse_source
    def read(revision):
        with analysis_scope(root,revision):
            _,items,skipped=tracked(root,revision,lambda p:p.endswith(".py"))
            paths={p for p,_ in items}
            if skipped or len(paths)!=len(items) or not items or len(items)>128 or sum(len(s.encode()) for _,s in items)>2*1024*1024:
                return paths,Counter(),False
            nodes=0
            for _,source in items:
                try:count=sum(1 for _ in ast.walk(parse_source(source)))
                except (SyntaxError,ValueError,RecursionError):return paths,Counter(),False
                nodes+=count
                if count>5000 or nodes>40000:return paths,Counter(),False
            rows=analyze_sources(items)
            if len(rows)>5000:return paths,Counter(),False
            return paths,Counter((r["file"],r["rule_id"],r["remediation_principle"]) for r in rows),True
    old_paths,old,old_complete=read(base)
    new_paths,new,new_complete=read(ref)
    complete=old_complete and new_complete and old_paths<=new_paths
    rows=[]
    if complete:
        for key in sorted(old.keys()|new.keys()):
            rows.append({"probe_key":digest(key),"before_count":old[key],"after_count":new[key]})
    payload={"revision":ref,"base":base,"analyzer":"defect_analyzer","scope":"All existing Python static defect rules; bounded committed sources only.","complete_for_supported_scope":complete,"before_matches":sum(old.values()) if old_complete else None,"after_matches":sum(new.values()) if new_complete else None,"cleared_matches":sum((old-new).values()) if complete else 0,"new_matches":sum((new-old).values()) if complete else None,"comparisons":rows,"production_approved":False}
    return {**payload,"artifact_sha256":digest(payload)}

def replay_assurance(root,base,ref):
    """Run original supported static probes on both revisions and bind results.

    This is a review aid. It does not execute the target, approve a patch,
    establish a production resolution, or substitute for independent gates.
    """
    from .security_perimeter import recheck as perimeter
    from .fullstack_lineage_auditor import recheck as lineage
    from .compliance_verifier import recheck as compliance
    from .analysis_context import analysis_scope
    with analysis_scope(root,ref):
        reports={"python_defects":replay_python_defects(root,base,ref),"perimeter":perimeter(root,base,ref),"lineage":lineage(root,base,ref),"compliance":compliance(root,base,ref)}
    p=reports["perimeter"];l=reports["lineage"];c=reports["compliance"];d=reports["python_defects"]
    summaries={
        "python_defects":{"complete":d["complete_for_supported_scope"],"cleared":d["cleared_matches"],"remaining":d["after_matches"]},
        "perimeter":{"complete":p["complete_for_supported_scope"] and p["baseline_files"]>0 and all(row["status"]!="INCONCLUSIVE" for row in p["rechecks"]),"cleared":sum(row["status"]=="RULE_MATCH_CLEARED" for row in p["rechecks"]),"remaining":p["after_findings"]},
        "lineage":{"complete":l["complete_for_supported_scope"],"cleared":l["cleared_matches"],"remaining":l["after_findings"]},
        "compliance":{"complete":c["complete_for_supported_scope"],"cleared":sum(row["status"]=="MATCH_CLEARED" for row in c["rechecks"]),"remaining":sum(row["status"]=="STILL_PRESENT" for row in c["rechecks"]) if c["complete_for_supported_scope"] else None}
    }
    complete=all(row["complete"] is True for row in summaries.values())
    cleared=complete and any(row["cleared"]>0 for row in summaries.values()) and all(row["remaining"]==0 for row in summaries.values())
    payload={"revision":ref,"base":base,"schema_version":1,"kind":"StaticAssuranceReplay","summaries":summaries,"report_sha256":{k:digest(v) for k,v in reports.items()},"complete_for_supported_scope":complete,"status":"STATIC_REPLAY_CLEARED" if cleared else "REVIEW_REQUIRED" if complete else "INCOMPLETE_EVIDENCE","production_approved":False,"coverage":"Combined Python defects, perimeter, declared lineage and declared compliance replay. Not a general runtime regression or resolved finding verdict."}
    return {**payload,"artifact_sha256":digest(payload),"reports":reports}
