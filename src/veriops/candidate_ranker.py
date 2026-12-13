"""Deterministic evidence-first ranking. Scores are not confidence probabilities."""
import re

GATES=("exact_red","green","characterization","policy","integrity","coverage")

def rank_candidates(records):
    """Rank only alternatives for the same defect and revision. Unknown gates abstain."""
    if not records:return {"winner":None,"ranked":[],"rejected":[]}
    scope={(r["revision"],r["defect_id"]) for r in records}
    if len(scope)!=1:raise ValueError("Candidates must target the same defect and revision.")
    accepted=[];rejected=[];seen=set()
    for row in records:
        digest=row.get("patch_sha256")
        reasons=[gate for gate in GATES if row.get("gates",{}).get(gate) is not True]
        if not isinstance(digest,str) or not re.fullmatch(r"[a-f0-9]{64}",digest):reasons.append("patch_digest")
        if type(row.get("lines_changed")) is not int or row["lines_changed"]<=0:reasons.append("diff_size")
        if type(row.get("duplicate_leads")) is not int or row["duplicate_leads"]<0:reasons.append("duplicate_evidence")
        public={k:row[k] for k in ("revision","defect_id","candidate_id","patch_sha256","lines_changed","duplicate_leads") if k in row}
        mutation=row.get("mutation")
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
    return {"winner":ranked[0] if ranked else None,"ranked":ranked,"rejected":rejected,"methodology":"Mandatory gates first; equal scoped evidence then fewer new duplicate leads, smaller diff, stable digest tie-break. No measured full-suite or performance ranking."}
