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
