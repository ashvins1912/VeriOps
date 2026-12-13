import pytest
from test_universal import fixture,git
from veriops.projects import ProjectRegistry
from veriops.local_scan_queue import LocalScanQueue

def setup_queue(tmp_path):
    root=fixture(tmp_path/"repo",{"src/a.py":"x=1\n"})
    registry=ProjectRegistry(tmp_path/"state/projects.json");registry.add("sample",root)
    return root,registry

def test_durable_scan_claim_fencing_cancel_and_restart(tmp_path,monkeypatch):
    root,registry=setup_queue(tmp_path)
    ref=git(root,"rev-parse","HEAD");now=[100.]
    q=LocalScanQueue(registry,lambda:now[0])
    first=q.enqueue("sample",ref,"one")
    assert q.enqueue("sample",ref,"one")==first
    job=q.claim(10);assert job["id"]==first["id"]
    assert LocalScanQueue(registry,lambda:now[0]).claim() is None
    with pytest.raises(RuntimeError):registry.state.begin_operation(registry.namespace,"other")
    now[0]+=11
    monkeypatch.setattr("veriops.local_scan_queue.owner_gone",lambda *args:False)
    assert q.claim() is None
    monkeypatch.setattr("veriops.local_scan_queue.owner_gone",lambda *args:True)
    recovered=q.claim(10)
    assert recovered["id"]==job["id"] and recovered["lease"]!=job["lease"] and recovered["attempts"]==2
    assert not q.finish(job,result={"stale":True})
    assert q.cancel(first["id"])["cancel_requested"]
    assert q.finish(recovered,result={"revision":ref})
    assert q.status(first["id"])["status"]=="blocked" and q.status(first["id"])["result"] is None

def test_actual_read_only_worker(tmp_path):
    root,registry=setup_queue(tmp_path)
    ref=git(root,"rev-parse","HEAD")
    q=LocalScanQueue(registry)
    record=q.enqueue("sample",ref,"run")
    result=LocalScanQueue(registry).work_once()
    assert result["id"]==record["id"] and result["status"]=="scanned"
    assert result["result"]["revision"]==ref
    assert git(root,"status","--porcelain")==""
    assert registry.state.audit_integrity()["valid"]
