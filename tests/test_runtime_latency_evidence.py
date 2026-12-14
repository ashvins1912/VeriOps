import pytest
from veriops.runtime_latency_evidence import evaluate_latency, REQUIRED_TRACKS, PATHS
from veriops.assurance_models import digest


def fixture():
    args = dict(revision="a"*40, source_tree="b"*40, image_sha256="c"*64, workload_sha256="d"*64)
    report = {**args, "scope":"synthetic", "boundary":"full_enforcement_request",
              "concurrency":8, "dependencies":dict.fromkeys(REQUIRED_TRACKS,"e"*40),
              "samples":{p:[{"elapsed_ns":1_000_000,"expected_outcome_observed":True}
                            for _ in range(1000)] for p in PATHS}}
    return report,args


def test_latency_numeric_only():
    report,args=fixture()
    result=evaluate_latency(report,**args)
    assert result["numeric_gate"]
    assert not any(result[k] for k in ("measurement_provenance_verified","dependencies_verified","production_approved"))
    assert result["artifact_sha256"]==digest({k:v for k,v in result.items() if k!="artifact_sha256"})
    # Ten outliers do not shift nearest-rank p99; eleven do.
    for row in report["samples"]["signed_approval"][:10]:
        row["elapsed_ns"]=5_000_000
    assert evaluate_latency(report,**args)["numeric_gate"]
    report["samples"]["signed_approval"][10]["elapsed_ns"]=5_000_000
    result=evaluate_latency(report,**args)
    assert result["paths"]["signed_approval"]["p99_ns"]==5_000_000
    assert not result["numeric_gate"]


def test_load_and_outcome_failures():
    report,args=fixture()
    report["concurrency"]=1
    assert not evaluate_latency(report,**args)["numeric_gate"]
    report["concurrency"]=8
    report["samples"]["ordinary"].pop()
    assert not evaluate_latency(report,**args)["numeric_gate"]
    report["samples"]["ordinary"].append({"elapsed_ns":1,"expected_outcome_observed":False})
    assert not evaluate_latency(report,**args)["numeric_gate"]


@pytest.mark.parametrize("change", [{"boundary":"policy_lookup"},{"revision":"f"*40},
    {"dependencies":{}},{"concurrency":True},{"samples":{}},{"scope":"production"}])
def test_reject_invalid_or_incomplete_evidence(change):
    report,args=fixture()
    with pytest.raises(ValueError):
        evaluate_latency({**report,**change},**args)
