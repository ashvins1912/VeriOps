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
