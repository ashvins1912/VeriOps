"""Bounded, metadata-only remediation history. No patch storage or approval."""
from .assurance_models import digest
from .closed_loop import valid_scoped_replay
from .security import redact_data
import re

def candidate_metadata(proof,ref):
    if type(proof) is not dict or proof.get("revision")!=ref:
        raise ValueError("Candidate revision mismatch.")
    rows=[]
    ranked=(proof.get("ranking") or {}).get("ranked",[])
    if type(ranked) is not list or len(ranked)>100:
        raise ValueError("Candidate budget exceeded.")
    evidence=proof.get("selectable_candidates",[])
    if type(evidence) is not list or len(evidence)>100:
        raise ValueError("Candidate evidence budget exceeded.")
    for row in ranked:
        if row.get("revision")!=ref:continue
        matches=[v for v in evidence if all(v.get(k)==row.get(k) for k in ("revision","candidate_id","defect_id","patch_sha256"))]
        if len(matches)!=1:continue
        replay=matches[0].get("original_probe_replay")
        if not valid_scoped_replay(replay,ref,row.get("patch_sha256")) or redact_data(replay)!=replay:continue
        public={k:row[k] for k in ("revision","candidate_id","defect_id","patch_sha256","rank","lines_changed","duplicate_leads","evidence_level","negative_controls") if k in row}
        if redact_data(public)!=public:continue
        rows.append({**public,"replay_artifact_sha256":replay["artifact_sha256"]})
    return rows

def receipt(project,proof,ref,target=None):
    rows=candidate_metadata(proof,ref)
    if target is not None and (not isinstance(target,str) or not re.fullmatch(r"[a-f0-9]{64}",target)):
        raise ValueError("Invalid target.")
    body={"project_id":project,"revision":ref,"remediation_target":target,
          "status":"SCOPED_CANDIDATES_AVAILABLE" if rows else "BLOCKED_OR_UNVERIFIED",
          "candidates":rows,"production_approved":False}
    return {**body,"receipt_sha256":digest(body)}
