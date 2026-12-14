import hashlib
import json
from veriops.holdout_acceptance import check,evaluate_holdout,lower_bound

def test_small_perfect_dataset_does_not_pass_confidence_threshold(tmp_path):
    rows=[{"language":"py","source":"def f(items=[]):\n    return items\n","rule_id":"DEF-005","expected":True},{"language":"py","source":"def f(items=None):\n    return items\n","rule_id":"DEF-005","expected":False}]
    dataset=tmp_path/"dataset.json";raw=json.dumps(rows).encode();dataset.write_bytes(raw)
    policy={"dataset_sha256":hashlib.sha256(raw).hexdigest(),"languages":["py"],"min_positives":1,"min_negatives":1,"min_precision_lower":.8,"min_recall_lower":.8,"min_coverage":1}
    spec=tmp_path/"policy.json";spec.write_text(json.dumps(policy))
    result=evaluate_holdout(dataset,spec)
    assert not result["passed"]
    assert result["gates"]["dataset_digest_matches"]
    assert result["by_language"]["py"]["coverage"]==1
    assert not result["by_language"]["py"]["gates"]["recall"]
    assert lower_bound(100,100)>.95
    policy["dataset_sha256"]="0"*64
    spec.write_text(json.dumps(policy))
    assert not evaluate_holdout(dataset,spec)["gates"]["dataset_digest_matches"]

def test_abstentions_and_missing_languages_fail():
    policy={"dataset_sha256":"a"*64,"languages":["py","java"],"min_positives":1,"min_negatives":1,"min_precision_lower":.1,"min_recall_lower":.1,"min_coverage":1}
    report={"dataset_sha256":"a"*64,"by_language":{"py":{}},"outcomes":[{"language":"py","expected":True,"detected":None,"status":"abstained"}]}
    result=check(report,policy)
    assert not result["passed"] and not result["gates"]["language_scope_matches"]
    assert not result["by_language"]["py"]["gates"]["coverage"]


def test_positive_abstention_is_in_recall_denominator():
    policy={"dataset_sha256":"a"*64,"languages":["py"],"min_positives":1,"min_negatives":1,"min_precision_lower":.01,"min_recall_lower":.01,"min_coverage":.5}
    rows=[{"language":"py","expected":True,"detected":True,"status":"evaluated"},{"language":"py","expected":True,"detected":None,"status":"abstained"},{"language":"py","expected":False,"detected":False,"status":"evaluated"}]
    report={"dataset_sha256":"a"*64,"by_language":{"py":{}},"outcomes":rows}
    result=check(report,policy)["by_language"]["py"]
    assert result["recall_wilson_lower"]==lower_bound(1,2)
    assert result["precision_wilson_lower"]==lower_bound(1,1)
