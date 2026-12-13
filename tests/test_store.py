import json
from concurrent.futures import ThreadPoolExecutor
import pytest
from veriops.store import StateStore
from veriops.security import redact_secrets,assert_within_base,RateLimiter

def test_migration_and_concurrent_transactions(tmp_path):
    legacy=tmp_path/"projects.json"
    legacy.write_text(json.dumps({"old":{"root":"/old","recipe":None,"trusted":False,"auth_token":"never-import"}}))
    path=tmp_path/"veriops.db"
    store=StateStore(path)
    store.migrate_projects(legacy)
    def add(i):
        other=StateStore(path)
        with other.edit_projects(str(legacy)) as records:
            records[str(i)]={"root":"/repo","recipe":None}
    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(add,range(20)))
    legacy.write_text("{}")
    store.migrate_projects(legacy)
    records=store.projects(str(legacy))
    assert len(records)==21 and "auth_token" not in records["old"]
    from contextlib import closing
    with closing(store.connect()) as conn:
        assert conn.execute("PRAGMA journal_mode").fetchone()[0]=="wal"
        assert conn.execute("PRAGMA busy_timeout").fetchone()[0]==5000

def test_active_run_and_integrity(tmp_path):
    store=StateStore(tmp_path/"veriops.db")
    run={"id":"a"*32,"status":"running","created_at":"2026-01-01","error":"Bearer abcdefghijklmnop"}
    store.save_run("runs",run)
    with pytest.raises(RuntimeError):
        store.save_run("runs",{**run,"id":"b"*32})
    assert "abcdefghijklmnop" not in str(store.run("runs",run["id"]))
    with store.transaction() as conn:
        conn.execute("UPDATE runs SET payload='{}'")
    with pytest.raises(ValueError,match="integrity"):
        store.run("runs",run["id"])

def test_security_paths_redaction_and_rate_limit(tmp_path):
    outside=tmp_path/"outside";outside.mkdir()
    base=tmp_path/"base";base.mkdir()
    (base/"escape").symlink_to(outside,target_is_directory=True)
    with pytest.raises(ValueError):
        assert_within_base(base,base/"escape/file")
    with pytest.raises(ValueError):
        assert_within_base(base,base/"../outside")
    token="ghp_"+"a"*36
    assert token not in redact_secrets("Authorization: Bearer "+token)
    assert "PRIVATE KEY" not in redact_secrets("-----BEGIN PRIVATE KEY-----\nprivate\n-----END PRIVATE KEY-----")
    clock=[0.]
    limiter=RateLimiter(read=2,write=1,clock=lambda:clock[0])
    assert limiter.allow("write") and not limiter.allow("write")
    clock[0]=60
    assert limiter.allow("write")


def test_operation_reservation_and_run_fencing(tmp_path):
    one=StateStore(tmp_path/"veriops.db")
    two=StateStore(tmp_path/"veriops.db")
    one.begin_operation("runs","owner")
    with pytest.raises(RuntimeError):
        two.begin_operation("runs","other")
    run={"id":"c"*32,"status":"running","created_at":"2026-01-01"}
    with pytest.raises(RuntimeError):
        two.save_run("runs",run)
    one.save_run("runs",run,operation="owner")
    two.end_operation("runs","other")
    with pytest.raises(RuntimeError):
        two.begin_operation("runs","other")
    one.end_operation("runs","owner")
    with pytest.raises(RuntimeError):
        two.begin_operation("runs","other")
    one.save_run("runs",{**run,"status":"verified"})
    two.begin_operation("runs","other")
    two.end_operation("runs","other")

def test_legacy_run_migration(tmp_path):
    directory=tmp_path/"runs";folder=directory/("a"*32);folder.mkdir(parents=True)
    run={"id":folder.name,"created_at":"2026-01-01","project_id":"actual","status":"running"}
    (folder/"run.json").write_text(json.dumps(run))
    store=StateStore(tmp_path/"veriops.db")
    store.migrate_runs(directory)
    assert store.run(str(directory),folder.name)["status"]=="blocked"
    (folder/"run.json").write_text(json.dumps({**run,"status":"verified"}))
    store.migrate_runs(directory)
    assert store.run(str(directory),folder.name)["status"]=="blocked"

def test_http_rate_limit(tmp_path):
    import threading
    from urllib.request import urlopen
    from urllib.error import HTTPError
    from veriops.server import AuditStore,make_server
    store=AuditStore(tmp_path,tmp_path/"runs")
    with make_server(store,port=0,limiter=RateLimiter(read=1,write=1,clock=lambda:0)) as server:
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        try:
            base=f"http://127.0.0.1:{server.server_port}"
            with urlopen(base+"/api/health") as response:
                assert response.status==200
            with pytest.raises(HTTPError) as err:
                urlopen(base+"/api/health")
            assert err.value.code==429
        finally:
            server.shutdown();thread.join(timeout=5)


def test_local_audit_chain_detects_metadata_event_tampering(tmp_path):
    state=StateStore(tmp_path/"veriops.db")
    with state.edit_projects("registry") as projects:
        projects["actual"]={"root":"/repo","recipe":None}
    record={"id":"a"*32,"status":"running","created_at":"2026-01-01"}
    state.save_run("runs",record)
    state.save_run("runs",{**record,"status":"verified"})
    result=state.audit_integrity()
    assert result["valid"] and result["events_checked"]==3
    with state.transaction() as conn:
        conn.execute("UPDATE audit_events SET action='modified' WHERE seq=2")
    assert not state.audit_integrity()["valid"]
