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
    with store.connect() as conn:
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
