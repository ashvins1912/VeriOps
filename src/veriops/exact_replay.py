"""Exact committed-candidate static RED/GREEN replay; never executes target code."""
from __future__ import annotations
import re
from hashlib import sha256
from .projects import git
from .tracked import tracked
from .assurance_models import digest
from .closed_loop import replay_scoped,valid_scoped_replay
from .defect_analyzer import analyze_sources
from .mcp_guardrail_server import compare_file

def verify(root,base,head,*,path,expected_finding_sha256,expected_patch_sha256):
    for ref in (base,head):
        if type(ref) is not str or not re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}",ref) or git(root,"rev-parse","--verify",ref+"^{commit}").decode().strip()!=ref:
            raise ValueError("Immutable commit required.")
    if not isinstance(path,str) or not re.fullmatch(r"src/[A-Za-z0-9_./-]+\.py",path) or any(x in {"",".","..","tests","test"} for x in path.split("/")) or path.split("/")[-1].startswith("test_"):
        raise ValueError("Supported production source required.")
    for value in (expected_finding_sha256,expected_patch_sha256):
        if type(value) is not str or not re.fullmatch(r"[a-f0-9]{64}",value):raise ValueError("Pinned evidence digest required.")
    result={"base":base,"revision":head,"file":path,"probe_id":"defect_analyzer:DEF-005:v1",
            "expected_finding_sha256":expected_finding_sha256,"expected_patch_sha256":expected_patch_sha256,
            "red_verified":False,"green_verified":False,"runtime_verified":False,"production_approved":False}
    def finish(reason):
        body={**result,"status":reason}
        return {**body,"artifact_sha256":digest(body)}
    git(root,"merge-base","--is-ancestor",base,head)
    changes=git(root,"diff","--raw","--no-renames","-z",base,head).split(b"\0")
    if len(changes)!=3 or changes[1]!=path.encode() or not re.fullmatch(rb":100644 100644 [a-f0-9]+ [a-f0-9]+ M",changes[0]):
        return finish("PATCH_SCOPE_REJECTED")
    patch=git(root,"diff","--binary","--no-ext-diff","--no-textconv",base,head,"--",path)
    if len(patch)>256*1024 or sha256(patch).hexdigest()!=expected_patch_sha256:return finish("PATCH_IDENTITY_REJECTED")
    def source(ref):
        _,items,skip=tracked(root,ref,lambda p:p==path)
        if skip or len(items)!=1 or items[0][0]!=path or len(items[0][1].encode())>262144:raise ValueError("Source unavailable.")
        return items[0][1]
    before,after=source(base),source(head)
    hits=analyze_sources([(path,before)])
    originals=[row for row in hits if row["rule_id"]=="DEF-005" and row["automatic_candidate"] is True]
    if len(originals)!=1 or digest(originals[0])!=expected_finding_sha256:return finish("ORIGINAL_FINDING_MISMATCH")
    result["red_verified"]=True
    if compare_file(path,before,after):return finish("PROTECTED_SYNTAX_CHANGED")
    proof=replay_scoped(path,before,after,base,expected_patch_sha256)
    if not valid_scoped_replay(proof,base,expected_patch_sha256):return finish("ORIGINAL_PROBE_NOT_CLEARED")
    if analyze_sources([(path,after)]):return finish("CANDIDATE_DETECTOR_FINDINGS")
    result["green_verified"]=True
    result["replay_sha256"]=proof["artifact_sha256"]
    return finish("STATIC_RED_GREEN_VERIFIED")
