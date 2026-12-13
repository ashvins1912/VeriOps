"""Regression checks for reliability and bounded state reads."""
import hashlib
import json
import sqlite3
import threading
from urllib.error import HTTPError
from urllib.request import urlopen
import pytest
from veriops.server import AuditStore,make_server
from veriops.store import StateStore
from veriops.projects import ProjectRegistry
from test_universal import fixture

def test_busy_query_does_not_unpack_history(tmp_path,monkeypatch):
    store=AuditStore(tmp_path,tmp_path/"runs")
    store.state.save_run(store.namespace,{"id":"a"*32,"status":"scanned","created_at":"2026-01-01"})
    def forbidden(*args):
        raise AssertionError("History must not be loaded for busy check")
    monkeypatch.setattr(store.state,"runs",forbidden)
    assert not store.is_busy()
    store.state.save_run(store.namespace,{"id":"b"*32,"status":"running","created_at":"2026-01-02"})
    assert store.is_busy()

def test_verified_evidence_fails_closed(tmp_path):
    store=AuditStore(tmp_path,tmp_path/"runs")
    run={"id":"a"*32,"status":"verified","created_at":"2026-01-01","patch_sha256":hashlib.sha256(b"fixture diff").hexdigest()}
    store.state.save_run(store.namespace,run)
    folder=store.directory/run["id"];folder.mkdir()
    assert store.detail(run["id"])["status"]=="blocked"
    patch=folder/"verified.patch"
    patch.write_bytes(b"fixture diff")
    assert store.detail(run["id"])["patch"]=="fixture diff"
    patch.write_bytes(b"changed")
    assert store.detail(run["id"])["status"]=="blocked"
    bad=b"\xff"
    store.state.save_run(store.namespace,{**run,"patch_sha256":hashlib.sha256(bad).hexdigest()})
    patch.write_bytes(bad)
    assert store.detail(run["id"])["status"]=="blocked"

def test_invalid_scan_evidence(tmp_path):
    store=AuditStore(tmp_path,tmp_path/"runs")
    run={"id":"a"*32,"status":"scanned","created_at":"2026-01-01"}
    store.state.save_run(store.namespace,run)
    folder=store.directory/run["id"];folder.mkdir()
    (folder/"system-map.json").write_text("[]")
    assert store.detail(run["id"])["status"]=="blocked"

def test_api_failure_is_structured_and_health_independent(tmp_path,monkeypatch):
    store=AuditStore(tmp_path,tmp_path/"runs")
    monkeypatch.setenv("VERIOPS_AI_PROVIDER","invalid-driver")
    def broken():
        raise sqlite3.OperationalError("private fixture metadata")
    monkeypatch.setattr(store.registry,"list",broken)
    with make_server(store,port=0) as server:
        worker=threading.Thread(target=server.serve_forever,daemon=True);worker.start()
        try:
            base=f"http://127.0.0.1:{server.server_port}"
            with urlopen(base+"/api/health",timeout=5) as res:
                assert json.load(res)["ai_configured"] is False
            with pytest.raises(HTTPError) as err:
                urlopen(base+"/api/projects",timeout=5)
            assert err.value.code==503
            assert "private fixture metadata" not in err.value.read().decode()
        finally:server.shutdown();worker.join(timeout=5)

def test_registry_listing_reads_once_and_cache_bounded(tmp_path,monkeypatch):
    registry=ProjectRegistry(tmp_path/"registry.json")
    root=fixture(tmp_path/"repo",{"src/a.py":"x=1\n"})
    for i in range(10):
        registry.add("project"+str(i),root)
    reads=0;original=registry._records
    def counted():
        nonlocal reads
        reads+=1
        return original()
    monkeypatch.setattr(registry,"_records",counted)
    assert len(registry.list())==10 and reads==1
    for i in range(10):
        registry.inventory("project"+str(i))
    assert len(registry.cache)<=8
    assert sum(map(len,registry.cache.values()))<=16*1024*1024
    assert registry.inventory("project9")["analysis_work"]["snapshot_cache_hit"]


def test_progress_summary_matches_full_history(tmp_path):
    from veriops.progress import repository_status
    store=StateStore(tmp_path/"veriops.db")
    for i in range(30):
        store.save_run("runs",{"id":f"{i:032x}","project_id":"p","status":"scanned" if i%3==0 else "blocked","created_at":f"2026-01-{i+1:02d}"})
    store.save_run("runs",{"id":"f"*32,"project_id":"p","status":"running","created_at":"2026-01-01"})
    rows,counts=store.progress_summary("runs",["p","empty"])
    projects=[{"id":"p","can_execute":False,"can_heal":False},{"id":"empty","can_execute":False,"can_heal":False}]
    assert len(rows)==2 and counts=={"p":31,"empty":0}
    assert repository_status(projects,rows,counts)==repository_status(projects,store.runs("runs"))
