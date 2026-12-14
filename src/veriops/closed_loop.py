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
    if proof["before_artifact_sha256"]==proof["after_artifact_sha256"] or not isinstance(proof["file"],str) or not re.fullmatch(r"src/[A-Za-z0-9_./-]+\\.py",proof["file"]):return False
    if type(proof["before_hits"]) is not int or proof["before_hits"]!=1 or type(proof["after_hits"]) is not int or proof["after_hits"]!=0 or proof["passed"] is not True or proof["status"]!="ORIGINAL_PROBE_PASSED":return False
    return digest({k:v for k,v in proof.items() if k not in {"artifact_sha256","status"}})==proof["artifact_sha256"]
