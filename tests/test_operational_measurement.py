import copy
import json
import hashlib
import pytest
from veriops.operational_measurement import evaluate,main
from veriops.assurance_models import digest

@pytest.fixture
def inputs():
    policy={"version":1,"workload_sha256":"a"*64,"min_duration_seconds":10,"min_requests":4,"max_p95_ms":200,"max_error_rate":.25,"min_successful_requests_per_second":.2,"max_sampled_rss_bytes":1000,"max_tenant_error_rate":0}
    observations={"version":1,"workload_sha256":"a"*64,"duration_seconds":10,"planned_by_tenant":{"tenant-1":2,"tenant-2":2},"memory_scope":"runner_process_rss","requests":[{"id":"sample-"+str(i),"tenant":"tenant-"+str(1+i//2),"latency_ms":20*(i+1),"success":True} for i in range(4)],"memory_samples":[{"elapsed_seconds":0,"rss_bytes":500},{"elapsed_seconds":5,"rss_bytes":700},{"elapsed_seconds":10,"rss_bytes":600}]}
    return observations,policy

def test_recomputed_operational_samples(inputs):
    obs,policy=inputs
    result=evaluate(obs,policy)
    assert result["passed"] and not result["production_approved"]
    assert result["p95_ms"]==80 and result["requests"]==4
    assert result["successful_requests_per_second"]==.4
    assert result["sampled_peak_rss_bytes"]==700
    assert result["observations_sha256"]==digest(obs)
    assert result["artifact_sha256"]==digest({k:v for k,v in result.items() if k!="artifact_sha256"})
    assert "sample-0" not in json.dumps(result)

def test_aggregate_cannot_hide_tenant_failure(inputs):
    obs,policy=inputs
    obs["requests"][2]["success"]=False
    result=evaluate(obs,policy)
    assert result["gates"]["error_rate"] and not result["gates"]["tenant_error_rate"]
    assert not result["passed"]
    obs["requests"].pop()
    result=evaluate(obs,policy)
    assert not result["issuance_complete"] and not result["passed"]

def test_memory_budget_and_incomplete_evidence(inputs):
    obs,policy=inputs
    obs["memory_samples"][1]["rss_bytes"]=1001
    assert not evaluate(obs,policy)["gates"]["sampled_memory"]
    obs["memory_samples"].pop()
    with pytest.raises(ValueError,match="boundaries"):evaluate(obs,policy)

def test_duplicate_or_raw_payload_refused(inputs):
    obs,policy=inputs
    bad=copy.deepcopy(obs);bad["requests"][1]["id"]=bad["requests"][0]["id"]
    with pytest.raises(ValueError,match="duplicated"):evaluate(bad,policy)
    bad=copy.deepcopy(obs);bad["requests"][0]["body"]="private"
    with pytest.raises(ValueError):evaluate(bad,policy)
    bad=copy.deepcopy(obs);bad["requests"][0]["latency_ms"]=float("nan")
    with pytest.raises(ValueError):evaluate(bad,policy)

def test_policy_pin_cli(inputs,tmp_path,monkeypatch,capsys):
    obs,policy=inputs
    a=tmp_path/"observations.json";b=tmp_path/"policy.json"
    a.write_text(json.dumps(obs));b.write_text(json.dumps(policy))
    args=["operational_measurement","--observations",str(a),"--policy",str(b),"--policy-sha256"]
    monkeypatch.setattr("sys.argv",args+[hashlib.sha256(b.read_bytes()).hexdigest()])
    assert main()==0 and json.loads(capsys.readouterr().out)["passed"]
    monkeypatch.setattr("sys.argv",args+["b"*64])
    assert main()==3 and json.loads(capsys.readouterr().out)["status"]=="INCOMPLETE_EVIDENCE"


def test_strict_policy_pins_tenant_plan_and_memory_cadence(inputs):
    obs,policy=inputs
    strict={**policy,"version":2,"planned_by_tenant":{"tenant-1":2,"tenant-2":2},"max_memory_sample_gap_seconds":5}
    result=evaluate(obs,strict)
    assert result["passed"] and result["policy_version"]==2
    assert result["max_observed_memory_gap_seconds"]==5
    assert result["pinned_tenant_plan_sha256"]==digest(strict["planned_by_tenant"])
    # A sparse boundary-only sample must not pass the pinned cadence gate.
    sparse=copy.deepcopy(obs);sparse["memory_samples"].pop(1)
    result=evaluate(sparse,strict)
    assert not result["passed"] and not result["gates"]["memory_sampling_cadence"]
    # An internally consistent but rewritten issuance plan fails independently.
    changed=copy.deepcopy(obs)
    changed["planned_by_tenant"]={"tenant-1":3,"tenant-2":1}
    changed["requests"][2]["tenant"]="tenant-1"
    result=evaluate(changed,strict)
    assert result["gates"]["issuance_complete"] and not result["gates"]["pinned_tenant_plan"] and not result["passed"]
    # Legacy v1 remains readable without the additional claims.
    legacy=evaluate(obs,policy)
    assert legacy["passed"] and "memory_sampling_cadence" not in legacy["gates"]
    for invalid in (0,float("nan"),True):
        with pytest.raises(ValueError):evaluate(obs,{**strict,"max_memory_sample_gap_seconds":invalid})
