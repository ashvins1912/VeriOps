import hashlib
import itertools
import json
import pytest

from veriops.analysis_context import analysis_scope
from veriops.candidate_ranker import GATES, rank_candidates
from veriops.candidate_acceptance import evaluate_candidates


def blob(value):
    return hashlib.sha1(b"blob "+str(len(value)).encode()+b"\0"+value).hexdigest()


def test_blob_integrity_and_scope(tmp_path):
    data=b"hello"
    entry=("src/a.py",blob(data),len(data))
    with analysis_scope(tmp_path,"a"*40) as ctx:
        for response in ([], [("wrong.py",data)], [("src/a.py",b"world")]):
            with pytest.raises(ValueError):
                ctx.read_blobs(tmp_path,[entry],lambda root,entries:response)
            assert not ctx.blobs
        with pytest.raises(ValueError):
            ctx.read_blobs(tmp_path/"other",[entry],lambda root,entries:[])
        assert ctx.read_blobs(tmp_path,[entry],lambda root,entries:[(entry[0],data)])==[(entry[0],data)]
        assert ctx.read_blobs(tmp_path,[("src/b.py",entry[1],entry[2])],lambda *_:pytest.fail("cache miss"))==[("src/b.py",data)]
    assert not ctx.blobs


def candidate(identifier,digest,lines=1,valid=True,revision="a"*40):
    return {"revision":revision,"defect_id":"defect","candidate_id":identifier,
            "patch_sha256":digest*64,"lines_changed":lines,"duplicate_leads":0,
            "gates":{key:valid for key in GATES}}


def test_patch_ranking_permutation_invariant_preserves_first_representative():
    candidates=[candidate("z","b"),candidate("a","b"),candidate("c","c",2)]
    for order in itertools.permutations(candidates):
        report=rank_candidates(list(order))
        first=next(row for row in order if row["patch_sha256"]=="b"*64)
        assert report["winner"]["candidate_id"]==first["candidate_id"]
        assert [row["patch_sha256"] for row in report["ranked"]]==["b"*64,"c"*64]
        assert len(report["rejected"])==1
        assert report["rejected"][0]["reasons"]==["duplicate_patch"]


def test_candidate_metrics_count_abstentions(tmp_path):
    cases=[
        {"candidates":[candidate("a","b"),candidate("b","c",2)],"acceptable_patch_sha256":["c"*64]},
        {"candidates":[candidate("a","d",valid=False,revision="b"*40)],"acceptable_patch_sha256":["d"*64]},
        {"candidates":[candidate("a","e",valid=False,revision="c"*40)],"acceptable_patch_sha256":[]},
    ]
    data=tmp_path/"cases.json";data.write_text(json.dumps(cases))
    policy=tmp_path/"policy.json"
    policy.write_text(json.dumps({"dataset_sha256":hashlib.sha256(data.read_bytes()).hexdigest(),
        "min_positive_tournaments":2,"min_negative_tournaments":1,
        "min_top1_lower":0.01,"min_safe_rejection_lower":0.01}))
    result=evaluate_candidates(data,policy)
    assert result["top5_hit_rate"]==0.5
    assert result["mrr"]==0.25
    assert 0<result["ndcg_at_5"]<0.5
    assert result["positive_abstentions"]==1
    assert result["safe_rejection_rate"]==1
    assert result["passed"] is False
