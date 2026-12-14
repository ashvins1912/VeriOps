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
    extended={"version","rule_scopes","max_negative_failure_upper"}
    if not isinstance(policy,dict) or set(policy) not in (keys,keys|extended):raise ValueError("Invalid holdout policy.")
    strict="version" in policy
    if strict and (type(policy["version"]) is not int or policy["version"]!=2 or type(policy["max_negative_failure_upper"]) not in (int,float) or not 0<policy["max_negative_failure_upper"]<1):
        raise ValueError("Invalid strict holdout policy.")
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
    def measure(rows):
        evaluated=[o for o in rows if o["status"]=="evaluated"]
        tp=sum(o["expected"] and o["detected"] for o in evaluated)
        fp=sum(not o["expected"] and o["detected"] for o in evaluated)
        fn=sum(o["expected"] and not o["detected"] for o in evaluated)
        tn=sum(not o["expected"] and not o["detected"] for o in evaluated)
        coverage=len(evaluated)/len(rows) if rows else 0.
        positives=sum(o["expected"] is True for o in rows)
        negatives=len(rows)-positives
        precision=lower_bound(tp,tp+fp);recall=lower_bound(tp,positives)
        negative_abstentions=negatives-tn-fp
        status={"positives":tp+fn>=policy["min_positives"],"negatives":tn+fp>=policy["min_negatives"],"precision":precision>=policy["min_precision_lower"],"recall":recall>=policy["min_recall_lower"],"coverage":coverage>=policy["min_coverage"]}
        negative_upper=1-lower_bound(tn,negatives) if negatives else None
        if strict:status["negative_failure_upper"]=negative_upper is not None and negative_upper<=policy["max_negative_failure_upper"]
        return {"evaluated":len(evaluated),"cases":len(rows),"coverage":coverage,"tp":tp,"fp":fp,"fn":fn,"tn":tn,"positive_abstentions":positives-tp-fn,"negative_abstentions":negative_abstentions,"false_positive_rate":fp/(tn+fp) if tn+fp else None,"false_positive_rate_wilson_upper":1-lower_bound(tn,tn+fp) if tn+fp else None,"conservative_negative_failure_rate":(fp+negative_abstentions)/negatives if negatives else None,"conservative_negative_failure_wilson_upper":negative_upper,"observed_precision":tp/(tp+fp) if tp+fp else None,"observed_recall":tp/positives if positives else None,"observed_accuracy":(tp+tn)/len(evaluated) if evaluated else None,"conservative_accuracy":(tp+tn)/len(rows) if rows else None,"precision_wilson_lower":precision,"recall_wilson_lower":recall,"gates":status}
    results={lang:measure([o for o in report["outcomes"] if o["language"]==lang]) for lang in langs}
    by_scope={}
    if strict:
        import re
        declared=policy["rule_scopes"]
        if not isinstance(declared,list) or not 1<=len(declared)<=100:
            raise ValueError("Bounded explicit rule scopes required.")
        scopes=set()
        for row in declared:
            if not isinstance(row,dict) or set(row)!={"language","rule_id"} or row["language"] not in langs or not isinstance(row["rule_id"],str) or not re.fullmatch(r"[A-Z][A-Z0-9_-]{0,63}",row["rule_id"]):
                raise ValueError("Invalid rule scope.")
            key=(row["language"],row["rule_id"])
            if key in scopes:raise ValueError("Duplicate rule scope.")
            scopes.add(key)
        seen=set();case_ids=set()
        for row in report["outcomes"]:
            rule=row.get("rule_id");case=row.get("case_id")
            if not isinstance(rule,str) or not re.fullmatch(r"[A-Z][A-Z0-9_-]{0,63}",rule) or not isinstance(case,str) or not re.fullmatch(r"[a-f0-9]{64}",case) or case in case_ids:
                raise ValueError("Invalid or duplicated strict case identity.")
            case_ids.add(case);seen.add((row["language"],rule))
        gates["rule_scope_matches"]=seen==scopes and {lang for lang,_ in scopes}==set(langs)
        for lang,rule in sorted(scopes):
            by_scope[lang+":"+rule]=measure([o for o in report["outcomes"] if o["language"]==lang and o["rule_id"]==rule])
    all_results=list(results.values())+list(by_scope.values())
    return {"policy_version":2 if strict else 1,"passed":all(gates.values()) and all(all(v["gates"].values()) for v in all_results),"gates":gates,"by_language":results,"by_rule_language":by_scope,"overall":measure(report["outcomes"]),"dataset_sha256":report["dataset_sha256"],"scope":"Operator-selected rule-presence holdout; strict v2 requires every declared language/rule stratum to meet the same minima, coverage and conservative negative failure bound. Wilson bounds do not establish independent or representative sampling. Candidate repair accuracy not measured."}

def evaluate_holdout(dataset,policy_path):
    with Path(policy_path).open("rb") as stream:raw=stream.read(16385)
    if len(raw)>16384:raise ValueError("Holdout policy exceeds budget.")
    from .production_acceptance import _decode
    policy=_decode(raw)
    return check(external_benchmark(dataset),policy)
