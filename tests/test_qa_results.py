import copy
import subprocess
import pytest
from veriops.qa_results import seal,verify,CATALOG
from veriops.accuracy_benchmark import benchmark
from veriops.enterprise_lab import OPERATIONS
from veriops.universal import KINDS,checked_audit
from veriops.projects import ProjectRegistry
from veriops.assurance_models import digest

def test_operation_catalog_complete():
    assert set(CATALOG)==(set(OPERATIONS)|set(KINDS)-{"project-profile","remove-workspace"}|{"deep-runtime","reviewed-command"})

def test_benchmark_recomputed_not_merely_hashed():
    native=benchmark()
    envelope=seal("benchmark",native)
    assert verify(envelope)
    assert envelope["qa_validation"]["scope"]=="SYNTHETIC"
    assert envelope["qa_validation"]["observed_revision"] is None
    bad=copy.deepcopy(native);bad["metrics"]["precision"]=0.1
    with pytest.raises(ValueError,match="metric"):seal("benchmark",bad)
    altered=copy.deepcopy(envelope);altered["result"]["cases"]+=1
    with pytest.raises(ValueError,match="digest"):verify(altered)
    altered=copy.deepcopy(envelope);altered["qa_validation"]["coverage_status"]="COMPLETE"
    altered["qa_validation"]["validation_sha256"]=digest({k:v for k,v in altered["qa_validation"].items() if k!="validation_sha256"})
    with pytest.raises(ValueError,match="claims"):verify(altered)

def test_revision_and_partial_coverage():
    ref="a"*40
    native={"revision":ref,"findings":[],"coverage_details":{"skipped_files":2,"parse_errors":[],"all_selected_sources_evaluated":False}}
    env=seal("defects",native,expected_revision=ref,project_id="a")
    assert env["qa_validation"]["coverage_status"]=="PARTIAL"
    assert env["qa_validation"]["record_counts"]["findings"]==0
    assert verify(env,operation="defects",revision=ref,project_id="a")
    with pytest.raises(ValueError,match="revision"):seal("defects",native,expected_revision="b"*40)
    with pytest.raises(ValueError,match="project"):verify(env,project_id="b")
    with pytest.raises(ValueError,match="Missing"):seal("defects",{"revision":ref,"findings":[]})

def test_load_metrics_and_no_false_certification():
    data={"requests":20,"errors":2,"error_rate":.1,"measurement_complete":False,"sla_passed":False,
          "issued_requests":21,"request_cap_reached":False,"target_sha256":"a"*64,
          "p50_ms":10.0,"p95_ms":10.0,"p99_ms":10.0,"thresholds":{"max_p95_ms":1000,"max_error_rate":.05},
          "samples":[{"id":i,"latency_ms":10.0,"http_status":503 if i<=2 else 200,"outcome":"http_error" if i<=2 else "success"} for i in range(1,21)]}
    assert seal("load-test",data)["qa_validation"]["coverage_status"]=="PARTIAL"
    with pytest.raises(ValueError):seal("load-test",{**data,"error_rate":0})
    with pytest.raises(ValueError):seal("load-test",{**data,"sla_passed":True})
    with pytest.raises(ValueError,match="percentile"):seal("load-test",{**data,"p95_ms":0})
    with pytest.raises(ValueError):seal("load-test",{**data,"production_approved":True})

def test_pinned_local_native_reports(tmp_path):
    root=tmp_path/"repo";root.mkdir()
    def git(*args):return subprocess.check_output(["git","-C",str(root),*args],text=True).strip()
    git("init","-q");(root/"src").mkdir();(root/"src/a.py").write_text("value=None.foo\n")
    git("add",".");git("-c","user.name=QA","-c","user.email=qa@example.invalid","commit","-qm","fixture")
    registry=ProjectRegistry(tmp_path/"projects.json");registry.add("a",root)
    ref=git("rev-parse","HEAD")
    result=checked_audit(registry,"defects",{"project_id":"a"})
    assert verify(result,revision=ref,project_id="a")
    assert result["result"]["findings"][0]["rule_id"]=="DEF-002"
    bom=checked_audit(registry,"aibom",{"project_id":"a"})
    assert verify(bom,revision=ref,project_id="a")
    assert "qa_validation" not in bom["result"] and bom["result"]["bomFormat"]=="CycloneDX"


@pytest.mark.parametrize("operation",OPERATIONS)
def test_every_enterprise_operation_produces_validated_native_evidence(tmp_path,operation):
    import json
    from veriops.enterprise_lab import run
    root=tmp_path/"repo";root.mkdir()
    def git(*args):return subprocess.check_output(["git","-C",str(root),*args],text=True).strip()
    git("init","-q");(root/"src").mkdir()
    (root/"src/a.py").write_text("def f(items=[]):\n    items.append(7)\n    return items\n")
    git("add",".");git("-c","user.name=QA","-c","user.email=qa@example.invalid","commit","-qm","fixture")
    ref=git("rev-parse","HEAD")
    base=ref if operation in {"scan-comparison","exact-rule-replay","impact-analysis","contract-diff","perimeter-recheck","lineage-recheck","rollout-compatibility"} else None
    spec={"jira-verify":"AC-1: review function","incident-guard":"src/a.py:1","exact-rule-replay":json.dumps({"finding_id":"0"*64,"patch_sha256":"1"*64})}.get(operation)
    result=run(root,ref,operation,base,spec)
    envelope=seal(operation,result,expected_revision=ref,project_id="fixture")
    assert verify(envelope,operation=operation,revision=ref,project_id="fixture")
    assert envelope["qa_validation"]["independently_verified"] is False
    assert envelope["qa_validation"]["production_approved"] is False
    assert git("status","--porcelain")==""


def test_review_quality_does_not_mutate_or_conflate_evidence():
    ref="a"*40
    row={"rule_id":"DEF-004","file":"src/a.py","line":2,"column":1}
    native={"revision":ref,"findings":[row,row,{**row,"column":4}],"coverage_details":{}}
    envelope=seal("defects",native)
    assert envelope["result"]==native
    assert envelope["qa_validation"]["result_quality"]=={"input_observations":3,"unique_observations":2,"duplicate_observations":1}
    assert verify(envelope)
