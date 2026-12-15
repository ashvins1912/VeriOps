"""Minimum independent QA acceptance policy; never creates labels or approvals.

Validate the independently frozen policy files before a release evaluation.
The evaluators still need to execute, and independent review still applies.
"""
import math
from .production_acceptance import _read,_decode
from .holdout_acceptance import lower_bound

DETECTOR_MIN={"min_positives":100,"min_negatives":100,"min_precision_lower":.95,
              "min_recall_lower":.90,"min_coverage":.99}
CANDIDATE_MIN={"min_positive_tournaments":200,"min_negative_tournaments":400,
               "min_top1_lower":.90,"min_top5_lower":.98,
               "min_safe_rejection_lower":.99,"min_mrr":.90,"min_ndcg_at_5":.90}
def _require(ok,message):
    if not ok:raise ValueError(message)
def _number(value):
    return type(value) in (int,float) and math.isfinite(value)
def validate_minima(detector,candidate):
    _require(type(detector) is dict and detector.get("version")==2,"Strict rule/language detector policy v2 required.")
    _require(type(candidate) is dict and candidate.get("version")==3,"Strict live-ranker candidate policy v3 required.")
    for policy,limits in ((detector,DETECTOR_MIN),(candidate,CANDIDATE_MIN)):
        for key,floor in limits.items():
            value=policy.get(key)
            _require(_number(value) and value>=floor,"Insufficient "+key)
            if key.startswith("min_") and key not in {"min_positives","min_negatives","min_positive_tournaments","min_negative_tournaments"}:
                _require(value<=1,"Invalid "+key)
    for policy,fields in ((detector,("min_positives","min_negatives")),(candidate,("min_positive_tournaments","min_negative_tournaments"))):
        for key in fields:_require(type(policy[key]) is int,"Integer sample minimum required.")
    for policy,limits in ((detector,{"max_negative_failure_upper":.05}),(candidate,{"max_positive_abstention_rate":.05,"max_incorrect_winner_rate":.01})):
        for key,ceiling in limits.items():
            value=policy.get(key)
            _require(_number(value) and 0<=value<=ceiling,"Excessive "+key)
    _require(type(detector.get("rule_scopes")) is list and bool(detector["rule_scopes"]),"Explicit rule scopes required.")
    _require(type(detector.get("languages")) is list and bool(detector["languages"]),"Explicit language scopes required.")
    _require(candidate["min_positive_tournaments"]+candidate["min_negative_tournaments"]<=1000,"Candidate sample budget exceeded.")
    _require(lower_bound(candidate["min_positive_tournaments"],candidate["min_positive_tournaments"])>=max(candidate["min_top1_lower"],candidate["min_top5_lower"]),"Positive sample minimum cannot meet required Wilson bound.")
    _require(lower_bound(candidate["min_negative_tournaments"],candidate["min_negative_tournaments"])>=candidate["min_safe_rejection_lower"],"Negative sample minimum cannot meet required Wilson bound.")
    return {"policy_minima_satisfied":True,"production_approved":False,
            "scope":"Policy floors only; no observed detector or candidate accuracy."}

def verify_policy_files(detector_path,candidate_path):
    return validate_minima(_decode(_read(detector_path,16384)),_decode(_read(candidate_path,16384)))
