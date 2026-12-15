"""Offline ranking evaluation on frozen, independently labeled tournaments."""
import hashlib
import math
import json
from pathlib import Path
import re
from .candidate_ranker import rank_candidates
from .holdout_acceptance import lower_bound

HEX=re.compile(r"[a-f0-9]{64}")
def load(path,max_bytes):
    with Path(path).open("rb") as stream:raw=stream.read(max_bytes+1)
    if len(raw)>max_bytes:raise ValueError("Candidate benchmark input exceeds budget.")
    from .production_acceptance import _decode
    return _decode(raw),hashlib.sha256(raw).hexdigest()

def evaluate_candidates(dataset,policy_path):
    cases,digest=load(dataset,4*1024*1024)
    policy,policy_digest=load(policy_path,16384)
    base={"dataset_sha256","min_positive_tournaments","min_negative_tournaments","min_top1_lower","min_safe_rejection_lower"}
    extended={"min_top5_lower","min_mrr","min_ndcg_at_5","max_positive_abstention_rate","max_incorrect_winner_rate"}
    if not isinstance(policy,dict) or set(policy) not in (base,base|extended|{"version"}):
        raise ValueError("Invalid candidate benchmark policy.")
    v2="version" in policy
    strict=policy.get("version")==3
    if v2:
        if type(policy["version"]) is not int or policy["version"] not in (2,3):
            raise ValueError("Invalid candidate benchmark policy version.")
        for field in extended:
            value=policy[field]
            if type(value) not in (int,float) or not math.isfinite(value) or not 0<=value<=1 or (field.startswith("min_") and value==0):
                raise ValueError("Invalid ranking quality threshold.")
    if not isinstance(policy["dataset_sha256"],str) or not HEX.fullmatch(policy["dataset_sha256"]):raise ValueError("Invalid dataset digest.")
    for field in ("min_positive_tournaments","min_negative_tournaments"):
        if type(policy[field]) is not int or not 1<=policy[field]<=(1000 if strict else 500):raise ValueError("Invalid sample minimum.")
    for field in ("min_top1_lower","min_safe_rejection_lower"):
        if type(policy[field]) not in {int,float} or not 0<policy[field]<=1:raise ValueError("Invalid acceptance threshold.")
    if not isinstance(cases,list) or not 1<=len(cases)<=(1000 if strict else 500):raise ValueError("Bounded tournament list required.")
    positives=negatives=correct=safe=incorrect=abstained=0
    scopes=set()
    top3=top5=0; positive_wrong=negative_wrong=0; reciprocal=0.; ndcg=0.
    for case in cases:
        if not isinstance(case,dict) or set(case)!={"candidates","acceptable_patch_sha256"}:raise ValueError("Invalid tournament schema.")
        rows,labels=case["candidates"],case["acceptable_patch_sha256"]
        if not isinstance(rows,list) or not 1<=len(rows)<=20 or not isinstance(labels,list) or any(not isinstance(x,str) or not HEX.fullmatch(x) for x in labels) or len(set(labels))!=len(labels):
            raise ValueError("Invalid tournament labels or candidates.")
        ranking=rank_candidates(rows,require_verified_replay=strict)
        scope=(rows[0]["revision"],rows[0]["defect_id"])
        if scope in scopes:raise ValueError("Duplicate tournament scope.")
        scopes.add(scope)
        available={r["patch_sha256"] for r in rows if isinstance(r.get("patch_sha256"),str) and HEX.fullmatch(r["patch_sha256"])}
        if not set(labels)<=available:raise ValueError("Labels refer to unknown patches.")
        winner=ranking["winner"]
        if labels:
            positives+=1
            ordered=[row["patch_sha256"] for row in ranking["ranked"]]
            positions=[i+1 for i,digest in enumerate(ordered) if digest in labels]
            top3+=int(any(i<=3 for i in positions))
            top5+=int(any(i<=5 for i in positions))
            reciprocal+=1/min(positions) if positions else 0.
            ideal=sum(1/math.log2(i+2) for i in range(min(5,len(labels))))
            ndcg+=sum(1/math.log2(i+1) for i in positions if i<=5)/ideal
            if winner and winner["patch_sha256"] in labels:correct+=1
            elif winner:incorrect+=1;positive_wrong+=1
            else:abstained+=1
        else:
            negatives+=1
            if winner:incorrect+=1;negative_wrong+=1
            else:safe+=1
    top1=lower_bound(correct,positives)
    safe_rejection=lower_bound(safe,negatives)
    gates={"dataset_digest":digest==policy["dataset_sha256"],"positive_sample":positives>=policy["min_positive_tournaments"],"negative_sample":negatives>=policy["min_negative_tournaments"],"top1_lower":top1>=policy["min_top1_lower"],"safe_rejection_lower":safe_rejection>=policy["min_safe_rejection_lower"]}
    if v2:
        gates.update(top5_lower=lower_bound(top5,positives)>=policy["min_top5_lower"],
                     mrr=positives>0 and reciprocal/positives>=policy["min_mrr"],
                     ndcg_at_5=positives>0 and ndcg/positives>=policy["min_ndcg_at_5"],
                     positive_abstention=positives>0 and abstained/positives<=policy["max_positive_abstention_rate"],
                     incorrect_winner=incorrect/len(cases)<=policy["max_incorrect_winner_rate"])
    return {"policy_version":3 if strict else 2 if v2 else 1,"policy_sha256":policy_digest,"top5_wilson_lower":lower_bound(top5,positives),"top5_correct":top5,"top3_correct":top3,"top3_hit_rate":top3/positives if positives else None,"top3_wilson_lower":lower_bound(top3,positives),"passed":all(gates.values()),"gates":gates,"dataset_sha256":digest,"tournaments":len(cases),"positive_tournaments":positives,"negative_tournaments":negatives,"top1_correct":correct,"safe_rejections":safe,"incorrect_winners":incorrect,"incorrect_winner_rate":incorrect/len(cases),"positive_incorrect_winners":positive_wrong,"negative_unsafe_winners":negative_wrong,"positive_incorrect_winner_rate":positive_wrong/positives if positives else None,"negative_unsafe_winner_rate":negative_wrong/negatives if negatives else None,"negative_false_acceptance_rate":negative_wrong/negatives if negatives else None,"negative_false_acceptance_wilson_upper":1-lower_bound(safe,negatives) if negatives else None,"positive_abstention_rate":abstained/positives if positives else None,"positive_abstentions":abstained,"top1_accuracy":correct/positives if positives else None,"top5_hit_rate":top5/positives if positives else None,"mrr":reciprocal/positives if positives else None,"ndcg_at_5":ndcg/positives if positives else None,"safe_rejection_rate":safe/negatives if negatives else None,"top1_wilson_lower":top1,"safe_rejection_wilson_lower":safe_rejection,**({"strict_live_ranker":True} if strict else {}),"scope":"Ranking over operator-provided evidence and labels only; does not establish independent test quality, correctness probabilities, or general repair validity."}
