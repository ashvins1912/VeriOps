"""Exact selected-rule static replay across committed candidates.

Never executes repository code, approves a patch, or declares runtime resolution.
Other rule counts and descriptions must be preserved; this is not semantic equivalence.
"""
from collections import Counter
from pathlib import PurePosixPath
import re
import hashlib
from .projects import git,inventory
from .assurance_models import digest
from .unified_findings import compare

REV=re.compile(r"[a-f0-9]{40}|[a-f0-9]{64}")
SHA=re.compile(r"[a-f0-9]{64}")

def replay(root,base,head,*,finding_id,patch_sha256):
    for ref in (base,head):
        if type(ref) is not str or not REV.fullmatch(ref) or git(root,"cat-file","-t",ref).strip()!=b"commit":
            raise ValueError("Immutable commit required.")
    for value in (finding_id,patch_sha256):
        if type(value) is not str or not SHA.fullmatch(value):raise ValueError("Exact evidence digest required.")
    git(root,"merge-base","--is-ancestor",base,head)
    result={"base":base,"revision":head,"finding_id":finding_id,"patch_sha256":patch_sha256,
            "red_verified":False,"green_verified":False,"runtime_verified":False,"production_approved":False}
    def finish(status):
        body={**result,"status":status}
        return {**body,"artifact_sha256":digest(body)}
    old=inventory(root,base)["unified_scan"]
    matches=[r for r in old["findings"] if r["finding_id"]==finding_id]
    if len(matches)!=1 or not old["complete_for_core_scope"]:return finish("ORIGINAL_EVIDENCE_UNAVAILABLE")
    target=matches[0];path=target["file"]
    # Restrict to a single regular, tracked production source file.
    if not re.fullmatch(r"src/[A-Za-z0-9_./-]+\.(?:py|java|js|jsx|mjs|cjs|ts|tsx)",path) or any(x in {"",".","..","test","tests","__tests__"} for x in path.split("/")) or PurePosixPath(path).name.startswith("test_"):
        return finish("UNSUPPORTED_SOURCE")
    raw=git(root,"diff","--raw","--no-renames","-z",base,head).split(b"\0")
    if len(raw)!=3 or raw[1]!=path.encode() or not re.fullmatch(rb":100644 100644 [a-f0-9]+ [a-f0-9]+ M",raw[0]):
        return finish("PATCH_SCOPE_REJECTED")
    patch=git(root,"diff","--binary","--no-ext-diff","--no-textconv",base,head,"--",path)
    if len(patch)>256*1024 or hashlib.sha256(patch).hexdigest()!=patch_sha256:
        return finish("PATCH_IDENTITY_REJECTED")
    result.update(red_verified=True,file=path,rule_id=target["rule_id"],analyzer=target["analyzer"],base_report_sha256=old["artifact_sha256"])
    new=inventory(root,head)["unified_scan"]
    result["candidate_report_sha256"]=new["artifact_sha256"]
    comparison=compare(old,new)
    if not comparison["comparable"]:return finish("INCOMPLETE_REPLAY")
    # Replay the original rule on the entire changed file, not only the old line.
    # If multiple same-rule findings existed, do not infer which disappeared.
    key=lambda r:(r["analyzer"],r["rule_id"],r["file"])
    selected=key(target)
    before=Counter(key(r) for r in old["findings"])
    after=Counter(key(r) for r in new["findings"])
    if before[selected]!=1 or after[selected]!=0:return finish("ORIGINAL_RULE_NOT_UNAMBIGUOUSLY_CLEARED")
    # Retain all other observations on the changed file by semantic metadata.
    # Do not compare source hash/line here, which necessarily changes with edits.
    signature=lambda r:(r["analyzer"],r["rule_id"],r["file"],r["severity"],r["description"])
    remaining=Counter(signature(r) for r in old["findings"] if r["finding_id"]!=finding_id)
    candidate=Counter(signature(r) for r in new["findings"])
    if remaining!=candidate:return finish("OTHER_OBSERVATIONS_CHANGED")
    from .tracked import tracked
    from .mcp_guardrail_server import compare_file
    def read(ref):
        _,items,skipped=tracked(root,ref,lambda p:p==path)
        if skipped or len(items)!=1:raise ValueError("Source unavailable.")
        return items[0][1]
    if compare_file(path,read(base),read(head)):return finish("PROTECTED_SYNTAX_CHANGED")
    result["green_verified"]=True
    return finish("STATIC_RULE_REPLAY_VERIFIED")

def replay_spec(spec):
    from .production_acceptance import _decode
    if type(spec) is not str or len(spec.encode())>1024:raise ValueError("Bounded replay spec required.")
    row=_decode(spec.encode())
    if type(row) is not dict or set(row)!={"finding_id","patch_sha256"} or any(type(v) is not str or not SHA.fullmatch(v) for v in row.values()):
        raise ValueError("Exact finding and patch digests required.")
    return row
