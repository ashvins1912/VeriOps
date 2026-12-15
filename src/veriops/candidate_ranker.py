"""Deterministic evidence-first ranking. Scores are not confidence probabilities."""
import re

GATES=("exact_red","green","characterization","policy","integrity","coverage")

def _typed_evidence(value):
    """Preserve JSON scalar types when comparing duplicate-patch evidence."""
    if type(value) is dict:
        return ("dict", tuple((k,_typed_evidence(v)) for k,v in sorted(value.items()) if isinstance(k,str))) if all(isinstance(k,str) for k in value) else ("invalid",id(value))
    if type(value) in (list,tuple):
        return (type(value).__name__,tuple(_typed_evidence(v) for v in value))
    if type(value) in (bool,int,float,str,type(None)):
        return (type(value).__name__,value)
    return ("invalid",id(value))

def rank_candidates(records,*,require_verified_replay=False):
    """Rank only alternatives for the same defect and revision. Unknown gates abstain."""
    if not isinstance(records,(list,tuple)) or len(records)>100:
        raise ValueError("Bounded candidate list required.")
    if not records:return {"winner":None,"ranked":[],"rejected":[]}
    for r in records:
        if (not isinstance(r,dict) or not isinstance(r.get("revision"),str)
            or not re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}",r["revision"])
            or not isinstance(r.get("defect_id"),str) or not 1<=len(r["defect_id"])<=128
            or not isinstance(r.get("candidate_id"),str) or not 1<=len(r["candidate_id"])<=128):
            raise ValueError("Invalid candidate scope.")
    if len({r["candidate_id"] for r in records})!=len(records):
        raise ValueError("Duplicate candidate identifier.")
    scope={(r["revision"],r["defect_id"]) for r in records}
    if len(scope)!=1:raise ValueError("Candidates must target the same defect and revision.")
    accepted=[];rejected=[];seen=set()
    # Contradictory evidence for the same patch cannot be used to rank it.
    conflicting=set();signatures={}
    for row in records:
        digest=row.get("patch_sha256")
        if not isinstance(digest,str) or not re.fullmatch(r"[a-f0-9]{64}",digest):continue
        signature=tuple(_typed_evidence(row.get(k)) for k in ("gates","lines_changed","duplicate_leads","mutation","replay"))
        if digest in signatures and signatures[digest]!=signature:conflicting.add(digest)
        signatures[digest]=signature
    # Preserve the first submitted representative for identical patch evidence.
    # Patch ranking itself remains independent of submission order.
    for row in records:
        digest=row.get("patch_sha256")
        gates=row.get("gates")
        reasons=[gate for gate in GATES if not isinstance(gates,dict) or gates.get(gate) is not True]
        if isinstance(digest,str) and digest in conflicting:reasons.append("conflicting_patch_evidence")
        if not isinstance(digest,str) or not re.fullmatch(r"[a-f0-9]{64}",digest):reasons.append("patch_digest")
        if type(row.get("lines_changed")) is not int or row["lines_changed"]<=0:reasons.append("diff_size")
        if type(row.get("duplicate_leads")) is not int or row["duplicate_leads"]<0:reasons.append("duplicate_evidence")
        public={k:row[k] for k in ("revision","defect_id","candidate_id","patch_sha256","lines_changed","duplicate_leads") if k in row}
        mutation=row.get("mutation")
        if require_verified_replay:
            from .closed_loop import valid_scoped_replay
            if not valid_scoped_replay(row.get("replay"),row["revision"],digest):
                reasons.append("original_detector_replay")
            if mutation is None:reasons.append("negative_controls_missing")
            else:
                outcomes=mutation.get("outcomes") if type(mutation) is dict else None
                required={"shared_default","missing_append","wrong_return"}
                if (type(outcomes) is not list or len(outcomes)!=len(required)
                        or any(type(v) is not dict or set(v)!={"id","status"} or type(v["id"]) is not str or v["status"]!="killed" for v in outcomes)
                        or {v["id"] for v in outcomes}!=required
                        or mutation.get("total")!=len(required) or mutation.get("killed")!=len(required)):
                    reasons.append("negative_control_evidence_invalid")
        if mutation is not None:
            if (not isinstance(mutation,dict) or mutation.get("complete") is not True
                or type(mutation.get("score")) not in {int,float} or mutation["score"]!=1
                or type(mutation.get("killed")) is not int or type(mutation.get("total")) is not int
                or not 0<mutation["killed"]==mutation["total"]):
                reasons.append("negative_controls")
            else:public["negative_controls"]={"killed":mutation.get("killed"),"total":mutation.get("total")}
        if reasons:
            rejected.append({**public,"reasons":reasons});continue
        if digest in seen:
            rejected.append({**public,"reasons":["duplicate_patch"]});continue
        seen.add(digest)
        accepted.append(public)
    # All candidates have the same fixed harness and evidence tier. Do not
    # invent behavioral, compatibility or performance scores to break ties.
    accepted.sort(key=lambda r:(r["duplicate_leads"],r["lines_changed"],r["patch_sha256"]))
    ranked=[{**r,"rank":i+1,"evidence_level":"scoped_reproduction"} for i,r in enumerate(accepted)]
    return {"winner":ranked[0] if ranked else None,"ranked":ranked,"rejected":rejected,"verified_replay_required":require_verified_replay,"methodology":"Mandatory gates first; equal scoped evidence then fewer new duplicate leads, smaller diff, stable digest tie-break. No measured full-suite or performance ranking."}
