import hashlib
import json
from veriops.candidate_acceptance import evaluate_candidates
from veriops.candidate_ranker import GATES

def test_independent_candidate_gate_counts_wrong_winners_and_abstentions(tmp_path):
    def row(scope,patch,passed=True):
        return {"revision":"a"*40,"defect_id":scope,"candidate_id":"candidate","patch_sha256":patch*64,"gates":dict.fromkeys(GATES,passed),"lines_changed":3,"duplicate_leads":0}
    cases=[{"candidates":[row("one","b")],"acceptable_patch_sha256":["b"*64]},
           {"candidates":[row("two","c",False)],"acceptable_patch_sha256":[]},
           {"candidates":[row("three","d")],"acceptable_patch_sha256":[]},
           {"candidates":[row("four","e",False)],"acceptable_patch_sha256":["e"*64]}]
    raw=json.dumps(cases).encode();dataset=tmp_path/"dataset.json";dataset.write_bytes(raw)
    policy={"dataset_sha256":hashlib.sha256(raw).hexdigest(),"min_positive_tournaments":2,"min_negative_tournaments":2,"min_top1_lower":.8,"min_safe_rejection_lower":.8}
    spec=tmp_path/"policy.json";spec.write_text(json.dumps(policy))
    result=evaluate_candidates(dataset,spec)
    assert result["top1_correct"]==1 and result["safe_rejections"]==1
    assert result["incorrect_winners"]==1 and result["positive_abstentions"]==1
    assert not result["passed"] and result["gates"]["dataset_digest"]
    assert result["top1_accuracy"]==.5 and result["safe_rejection_rate"]==.5

    assert result["top3_hit_rate"]==.5 and result["top3_correct"]==1
    assert result["positive_abstention_rate"]==.5
    assert result["positive_incorrect_winner_rate"]==0
    assert result["negative_unsafe_winner_rate"]==.5
    assert result["incorrect_winner_rate"]==.25

def test_candidate_duplicate_json_labels_rejected(tmp_path):
    import pytest
    from veriops.candidate_acceptance import load
    data=tmp_path/"duplicate.json";data.write_text('{"version":1,"version":2}')
    with pytest.raises(ValueError):load(data,16384)


def test_ranking_metrics_include_top_three_and_uncertainty(tmp_path):
    import pytest
    rows=[]
    for i in range(4):
        rows.append({"revision":"a"*40,"defect_id":"four-alternatives","candidate_id":str(i),"patch_sha256":str(i+1)*64,"gates":dict.fromkeys(GATES,True),"lines_changed":i+1,"duplicate_leads":0})
    cases=[{"candidates":rows,"acceptable_patch_sha256":[rows[3]["patch_sha256"]]},
           {"candidates":[{**rows[0],"defect_id":"negative"}],"acceptable_patch_sha256":[]}]
    dataset=tmp_path/"dataset.json";policy_path=tmp_path/"policy.json"
    raw=json.dumps(cases).encode();dataset.write_bytes(raw)
    policy={"dataset_sha256":hashlib.sha256(raw).hexdigest(),"min_positive_tournaments":1,"min_negative_tournaments":1,"min_top1_lower":.01,"min_safe_rejection_lower":.01}
    policy_path.write_text(json.dumps(policy))
    result=evaluate_candidates(dataset,policy_path)
    assert result["top1_accuracy"]==0 and result["top3_hit_rate"]==0 and result["top5_hit_rate"]==1
    assert result["incorrect_winner_rate"]==1 and result["positive_abstention_rate"]==0
    assert result["negative_false_acceptance_rate"]==1 and result["negative_false_acceptance_wilson_upper"]==1
    assert not result["passed"]
    policy_path.write_text(json.dumps(policy)[:-1]+',"min_top1_lower":0.9}')
    with pytest.raises(ValueError):evaluate_candidates(dataset,policy_path)
