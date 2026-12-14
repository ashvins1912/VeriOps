import hashlib
import json
import pytest
from veriops.candidate_acceptance import evaluate_candidates
from veriops.candidate_ranker import GATES
from veriops.queue_telemetry import render

def test_extended_ranking_policy(tmp_path):
    def row(scope,patch,passed=True):
        return {"revision":"a"*40,"defect_id":scope,"candidate_id":patch,"patch_sha256":patch*64,"gates":dict.fromkeys(GATES,passed),"lines_changed":3,"duplicate_leads":0}
    cases=[{"candidates":[row("one","b")],"acceptable_patch_sha256":["b"*64]},
           {"candidates":[row("two","c",False)],"acceptable_patch_sha256":[]},
           {"candidates":[row("three","d",False)],"acceptable_patch_sha256":["d"*64]}]
    raw=json.dumps(cases).encode()
    dataset=tmp_path/"data.json";dataset.write_bytes(raw)
    policy={"version":2,"dataset_sha256":hashlib.sha256(raw).hexdigest(),"min_positive_tournaments":2,"min_negative_tournaments":1,"min_top1_lower":.01,"min_safe_rejection_lower":.01,"min_top5_lower":.01,"min_mrr":.4,"min_ndcg_at_5":.4,"max_positive_abstention_rate":.5,"max_incorrect_winner_rate":0}
    spec=tmp_path/"policy.json";spec.write_text(json.dumps(policy))
    result=evaluate_candidates(dataset,spec)
    assert result["passed"] and result["policy_version"]==2
    assert result["top5_correct"]==1 and result["mrr"]==.5
    assert result["policy_sha256"]==hashlib.sha256(spec.read_bytes()).hexdigest()
    policy["max_positive_abstention_rate"]=.49
    spec.write_text(json.dumps(policy))
    result=evaluate_candidates(dataset,spec)
    assert not result["passed"] and not result["gates"]["positive_abstention"]
    policy["min_mrr"]=float("nan")
    spec.write_text(json.dumps(policy))
    with pytest.raises(ValueError):evaluate_candidates(dataset,spec)

@pytest.mark.parametrize("age",[-1,float("nan"),float("inf"),True])
def test_queue_invalid_age(age):
    with pytest.raises(ValueError):render({"queued":0,"running":1,"expired":0,"oldest":age})

@pytest.mark.parametrize("count",[-1,True,1.5])
def test_queue_invalid_count(count):
    with pytest.raises(ValueError):render({"queued":count,"running":1,"expired":0,"oldest":1.0})
