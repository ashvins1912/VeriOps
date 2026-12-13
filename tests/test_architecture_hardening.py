import pytest
from veriops.store import StateStore
from veriops.progress import repository_status
from test_server import api,request

def test_health_optional_ai_failure_does_not_disable_static_analysis(api,monkeypatch):
    base,_=api
    monkeypatch.setenv("VERIOPS_AI_PROVIDER","unsupported_driver")
    status,health=request(base,"/api/health")
    assert status==200 and health["status"]=="ok"
    assert not health["ai_configured"] and health.get("ai_state", "invalid_configuration")=="invalid_configuration"
    assert health["can_run"]

def test_status_projection_matches_full_history(tmp_path,monkeypatch):
    store=StateStore(tmp_path/"state.db")
    projects=[{"id":"a","can_execute":True,"can_heal":True},{"id":"b","can_execute":False,"can_heal":False}]
    for i in range(80):
        store.save_run("scope",{"id":f"{i:032x}","project_id":"a" if i%2 else "b","status":"scanned" if i%5==0 else "blocked","created_at":f"2026-01-01T00:{i//60:02}:{i%60:02}Z"})
    store.save_run("scope",{"id":"f"*32,"project_id":"a","status":"running","created_at":"2026-01-01T00:00:00Z"})
    expected=repository_status(projects,store.runs("scope"))
    from veriops import store as module
    decoded=[]
    original=module.unpack
    def count(payload,digest):
        decoded.append(1)
        return original(payload,digest)
    monkeypatch.setattr(module,"unpack",count)
    rows,counts=store.progress_summary("scope",["a","b"])
    assert repository_status(projects,rows,counts)==expected
    assert len(decoded)<=4
    assert store.has_running("scope") and not store.has_running("other")
    assert len(decoded)<=4

def test_runtime_failure_is_not_a_conflict_and_releases_reservation(api,monkeypatch):
    from urllib.error import HTTPError
    from veriops import server
    base,store=api
    def unavailable(*args):
        raise RuntimeError("fixture internal failure")
    monkeypatch.setattr(server,"universal_audit",unavailable)
    with pytest.raises(HTTPError) as exc:
        request(base,"/api/audit/semantic-index",{"project_id":"fixture"})
    assert exc.value.code==503
    store.state.begin_operation(store.namespace,"next")
    store.state.end_operation(store.namespace,"next")
