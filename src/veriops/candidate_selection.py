"""Validate scoped candidate selection independently of database dependencies."""
import re

def candidate_selection(envelope,project,ref,finding_id):
    """Resolve only a server-stored, validated finding; no client-supplied patch."""
    from .qa_results import verify
    verify(envelope,operation="deep-system",revision=ref,project_id=project)
    rows=[f for f in envelope["result"]["findings"] if f["finding_id"]==finding_id]
    if len(rows)!=1:raise ValueError("Selected finding unavailable; rerun analysis.")
    f=rows[0];h=f.get("remediation_handoff")
    def hash64(v):return type(v) is str and re.fullmatch(r"[a-f0-9]{64}",v) is not None
    if not isinstance(h,dict) or f.get("rule_id")!="DSA_MUTABLE_LIST_DEFAULT" or h.get("revision")!=ref or h.get("execution_authorized") is not False or h.get("status")!="UNVERIFIED_CANDIDATE_HANDOFF" or not hash64(h.get("target")):
        raise ValueError("Finding has no supported scoped candidate.")
    hashes=h.get("candidate_patch_sha256")
    file=f["location"]["file"]
    if not isinstance(hashes,list) or not 1<=len(hashes)<=3 or not all(hash64(x) for x in hashes) or len(set(hashes))!=len(hashes) or not re.fullmatch(r"src/[A-Za-z0-9_./-]+\.py",file):
        raise ValueError("Invalid scoped candidate evidence.")
    from .deep_ingest import checked_path
    checked_path(file)
    return {"finding_id":finding_id,"target":h["target"],"revision":ref,"file":file,"candidate_patch_sha256":hashes}

