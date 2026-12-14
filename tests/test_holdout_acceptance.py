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


def test_unsupported_cases_cannot_inflate_holdout_accuracy(tmp_path):
    import pytest
    from veriops.accuracy_benchmark import external_benchmark
    dataset=tmp_path/"dataset.json"
    rows=[
        {"language":"sql","source":"SELECT * FROM records WHERE id = 1;","rule_id":"TENANT_QUERY","expected":True},
        {"language":"sql","source":"SELECT * FROM records WHERE tenant_id = 1;","rule_id":"TENANT_QUERY","expected":False},
        {"language":"sql","source":"SELECT 1;","rule_id":"PHI_LOG","expected":False},
        {"language":"sql","source":"SELECT 2;","rule_id":"DEF-005","expected":False},
        {"language":"sql","source":"SELECT 3;","rule_id":"TENANT_ROUTE","expected":False},
        {"language":"sql","source":"SELECT 4;","rule_id":"CRYPTO_LEGACY","expected":False},
        {"language":"py","source":"   \n","rule_id":"DEF-005","expected":False},
    ]
    raw=json.dumps(rows).encode();dataset.write_bytes(raw)
    report=external_benchmark(dataset)
    assert report["evaluated"]==2 and report["abstained"]==5
    assert report["metrics"]["tn"]==1
    assert all(row["detected"] is None and row["status"]=="abstained" for row in report["outcomes"][2:])
    assert report["outcomes"][2]["reason"]=="unsupported_rule_language"
    assert report["outcomes"][-1]["reason"]=="invalid_or_unavailable_source"
    policy={"dataset_sha256":hashlib.sha256(raw).hexdigest(),"languages":["sql","py"],"min_positives":1,"min_negatives":1,"min_precision_lower":.01,"min_recall_lower":.01,"min_coverage":1}
    result=check(report,policy)
    sql=result["by_language"]["sql"]
    assert not result["passed"] and sql["tn"]==1 and sql["negative_abstentions"]==4
    assert sql["false_positive_rate"]==0 and sql["false_positive_rate_wilson_upper"]>0
    assert sql["conservative_negative_failure_rate"]==.8
    dataset.write_text('[{"language":"py","language":"sql","source":"SELECT 1;","rule_id":"PHI_LOG","expected":false}]')
    with pytest.raises(ValueError):external_benchmark(dataset)

def test_holdout_rejects_malformed_outcomes_and_unreported_languages():
    import pytest
    policy={"dataset_sha256":"a"*64,"languages":["py"],"min_positives":1,"min_negatives":1,"min_precision_lower":.01,"min_recall_lower":.01,"min_coverage":1}
    row={"language":"py","expected":True,"detected":True,"status":"evaluated"}
    report={"dataset_sha256":"a"*64,"by_language":{"py":{}},"outcomes":[row,{**row,"language":"java"}]}
    assert not check(report,policy)["gates"]["language_scope_matches"]
    for bad in ({**row,"expected":1},{**row,"detected":1},{**row,"status":"abstained"},{**row,"status":"unknown"}):
        with pytest.raises(ValueError):check({**report,"outcomes":[bad]},policy)


def test_strict_holdout_cannot_hide_weak_rule_in_language_average():
    import pytest
    rows=[]
    def add(rule,expected,detected):
        rows.append({"language":"py","rule_id":rule,"case_id":hashlib.sha256(str(len(rows)).encode()).hexdigest(),"expected":expected,"detected":detected,"status":"abstained" if detected is None else "evaluated"})
    for _ in range(100):
        add("DEF-005",True,True);add("DEF-005",False,False)
    add("DEF-003",True,False);add("DEF-003",False,None)
    report={"dataset_sha256":"a"*64,"by_language":{"py":{}},"outcomes":rows}
    policy={"dataset_sha256":"a"*64,"languages":["py"],"min_positives":1,"min_negatives":1,"min_precision_lower":.8,"min_recall_lower":.8,"min_coverage":.95}
    assert check(report,policy)["passed"]
    strict={**policy,"version":2,"rule_scopes":[{"language":"py","rule_id":"DEF-005"},{"language":"py","rule_id":"DEF-003"}],"max_negative_failure_upper":.1}
    result=check(report,strict)
    assert not result["passed"] and result["gates"]["rule_scope_matches"]
    assert all(result["by_language"]["py"]["gates"].values())
    weak=result["by_rule_language"]["py:DEF-003"]
    assert weak["negative_abstentions"]==1 and weak["conservative_accuracy"]==0
    assert weak["conservative_negative_failure_wilson_upper"]==1
    assert not weak["gates"]["recall"] and not weak["gates"]["negative_failure_upper"]
    assert not check(report,{**strict,"rule_scopes":strict["rule_scopes"][:1]})["gates"]["rule_scope_matches"]
    assert check({**report,"outcomes":rows[:-2]}, {**strict,"rule_scopes":strict["rule_scopes"][:1]})["passed"]
    with pytest.raises(ValueError,match="duplicated strict case"):
        check({**report,"outcomes":[*rows,rows[0]]},strict)

def test_strict_policy_json_duplicate_rejected(tmp_path):
    import pytest
    dataset=tmp_path/"dataset.json";dataset.write_text("[]")
    policy=tmp_path/"policy.json";policy.write_text('{"version":1,"version":2}')
    with pytest.raises(ValueError):evaluate_holdout(dataset,policy)
