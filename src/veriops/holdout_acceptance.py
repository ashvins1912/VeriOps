"""Explicit, digest-pinned holdout gates. No claim of corpus independence."""
import hashlib
import json
import math
from pathlib import Path
from .accuracy_benchmark import external_benchmark

LANGUAGES={"py","js","ts","java","sql"}

def lower_bound(successes,total):
    """Two-sided 95% Wilson interval lower endpoint."""
    if not total:return 0.
    z=1.959963984540054;p=successes/total
    return (p+z*z/(2*total)-z*math.sqrt((p*(1-p)+z*z/(4*total))/total))/(1+z*z/total)

def check(report,policy):
    keys={"dataset_sha256","languages","min_positives","min_negatives","min_precision_lower","min_recall_lower","min_coverage"}
    if not isinstance(policy,dict) or set(policy)!=keys:raise ValueError("Invalid holdout policy.")
    langs=policy["languages"]
    if not isinstance(langs,list) or not langs or any(x not in LANGUAGES for x in langs) or len(set(langs))!=len(langs):raise ValueError("Invalid holdout language scope.")
    for name in ("min_positives","min_negatives"):
        if type(policy[name]) is not int or not 1<=policy[name]<=500:raise ValueError("Invalid sample minimum.")
    for name in ("min_precision_lower","min_recall_lower","min_coverage"):
        if type(policy[name]) not in {int,float} or not 0<policy[name]<=1:raise ValueError("Invalid threshold.")
    digest=policy["dataset_sha256"]
    if not isinstance(digest,str) or len(digest)!=64 or any(x not in "0123456789abcdef" for x in digest):raise ValueError("Invalid dataset digest.")
    if not isinstance(report,dict) or not isinstance(report.get("outcomes"),list) or not isinstance(report.get("by_language"),dict):
        raise ValueError("Invalid holdout report.")
    for row in report["outcomes"]:
        if not isinstance(row,dict) or row.get("language") not in LANGUAGES or type(row.get("expected")) is not bool or row.get("status") not in {"evaluated","abstained"} or (type(row.get("detected")) is not bool if row["status"]=="evaluated" else row.get("detected") is not None):
            raise ValueError("Invalid holdout outcome.")
    actual_languages={row["language"] for row in report["outcomes"]}
    gates={"dataset_digest_matches":report["dataset_sha256"]==digest,"language_scope_matches":set(report["by_language"])==actual_languages==set(langs)}
    results={}
    for lang in langs:
        rows=[o for o in report["outcomes"] if o["language"]==lang]
        evaluated=[o for o in rows if o["status"]=="evaluated"]
        tp=sum(o["expected"] and o["detected"] for o in evaluated)
        fp=sum(not o["expected"] and o["detected"] for o in evaluated)
        fn=sum(o["expected"] and not o["detected"] for o in evaluated)
        tn=sum(not o["expected"] and not o["detected"] for o in evaluated)
        coverage=len(evaluated)/len(rows) if rows else 0.
        positives=sum(o["expected"] is True for o in rows)
        # A positive abstention is a missed detection, never a recall success.
        precision=lower_bound(tp,tp+fp);recall=lower_bound(tp,positives)
        status={"positives":tp+fn>=policy["min_positives"],"negatives":tn+fp>=policy["min_negatives"],"precision":precision>=policy["min_precision_lower"],"recall":recall>=policy["min_recall_lower"],"coverage":coverage>=policy["min_coverage"]}
        negatives=len(rows)-positives
        negative_abstentions=negatives-tn-fp
        # Count uncertainty separately and expose conservative specificity.
        # A negative abstention must never inflate observed specificity.
        results[lang]={"evaluated":len(evaluated),"cases":len(rows),"coverage":coverage,"tp":tp,"fp":fp,"fn":fn,"tn":tn,"positive_abstentions":positives-tp-fn,"negative_abstentions":negative_abstentions,"false_positive_rate":fp/(tn+fp) if tn+fp else None,"false_positive_rate_wilson_upper":1-lower_bound(tn,tn+fp) if tn+fp else None,"conservative_negative_failure_rate":(fp+negative_abstentions)/negatives if negatives else None,"precision_wilson_lower":precision,"recall_wilson_lower":recall,"gates":status}
    return {"passed":all(gates.values()) and all(all(v["gates"].values()) for v in results.values()),"gates":gates,"by_language":results,"dataset_sha256":report["dataset_sha256"],"scope":"Operator-selected rule-presence holdout; Wilson bounds do not establish independent or representative sampling. Candidate repair accuracy not measured."}

def evaluate_holdout(dataset,policy_path):
    with Path(policy_path).open("rb") as stream:raw=stream.read(16385)
    if len(raw)>16384:raise ValueError("Holdout policy exceeds budget.")
    policy=json.loads(raw)
    return check(external_benchmark(dataset),policy)
