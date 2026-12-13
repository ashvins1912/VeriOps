import json
import threading
from test_universal import fixture,git
from veriops.semantic_index import index,affected
from veriops.contract_compatibility import audit
from veriops.service_contracts import compare_workspace
from veriops.projects import ProjectRegistry
from veriops.verification_scheduler import run_candidates
from veriops.performance_profile import profile

def test_dependency_impact(tmp_path):
    root=fixture(tmp_path/"repo",{"src/pkg/__init__.py":"","src/pkg/store.py":"def read():\n    return 1\n","src/pkg/service.py":"from .store import read\n\ndef serve():\n    return read()\n","tests/test_service.py":"from pkg.service import serve\n\ndef test_service():\n    assert serve()\n"})
    before=git(root,"rev-parse","HEAD")
    assert any(c["caller"]=="serve" and c["target_file"]=="src/pkg/store.py" for c in index(root)["calls"])
    (root/"src/pkg/store.py").write_text("def read():\n    return 2\n")
    git(root,"add",".");git(root,"-c","user.name=QA","-c","user.email=qa@example.invalid","commit","-qm","change")
    result=affected(root,before)
    assert result["suggested_tests"]==["tests/test_service.py"]
    assert result["full_regression_required"]

def test_openapi_diff(tmp_path):
    old={"openapi":"3.0.3","paths":{"/orders":{"get":{"responses":{"200":{"description":"ok"}}}}}}
    root=fixture(tmp_path/"repo",{"openapi.json":json.dumps(old)})
    base=git(root,"rev-parse","HEAD")
    (root/"openapi.json").write_text(json.dumps({"openapi":"3.0.3","paths":{}}))
    git(root,"add",".");git(root,"-c","user.name=QA","-c","user.email=qa@example.invalid","commit","-qm","contract change")
    result=audit(root,base)
    assert result["contracts"][0]["findings"][0]["rule_id"]=="CONTRACT_ROUTE"
    assert not result["compatibility_proven"]

def test_declared_contract_mismatch(tmp_path):
    def manifest(role,kind):
        return json.dumps([{"protocol":"kafka","name":"order.created","role":role,"fields":{"id":kind},"required":["id"]}])
    producer=fixture(tmp_path/"producer",{"veriops-contracts.json":manifest("producer","string")})
    consumer=fixture(tmp_path/"consumer",{"veriops-contracts.json":manifest("consumer","integer")})
    registry=ProjectRegistry(tmp_path/"state/projects.json")
    registry.add("producer",producer);registry.add("consumer",consumer)
    result=compare_workspace(registry,["producer","consumer"])
    assert result["findings"][0]["rule_id"]=="CONTRACT_TYPE"
    assert not result["compatibility_proven"]

def test_parallel_candidate_bound(monkeypatch):
    monkeypatch.setenv("VERIOPS_VERIFY_WORKERS","2")
    barrier=threading.Barrier(2)
    def work(value):
        barrier.wait(timeout=5)
        return {"value":value}
    outcomes,stats=run_candidates([1,2],work)
    assert stats["workers"]==2
    assert [x["value"] for x in outcomes]==[1,2]

def test_profile_cache_reuse(tmp_path):
    root=fixture(tmp_path/"repo",{"src/a.py":"x=1\n","src/b.py":"x=2\n"})
    result=profile(root,3)
    assert result["samples"][0]["policy_files_evaluated"]==2
    assert result["samples"][1]["policy_files_reused"]==2
    assert result["warm_p95_ms"]>=0
