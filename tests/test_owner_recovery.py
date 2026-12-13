import os
import threading
import pytest
from veriops.store import StateStore
from veriops.owner_identity import inspect_owner,owner_gone
from veriops.progress import initial
from veriops.server import AuditStore
from test_server import registry_for

def test_owner_probe_and_conservative_recovery(tmp_path,monkeypatch):
    from veriops import store as module
    state=StateStore(tmp_path/"veriops.db")
    record={"id":"a"*32,"status":"running","created_at":"2026-01-01","owner_pid":1234,"owner_identity":"old","progress":initial("scan")}
    state.save_run("scope",record)
    monkeypatch.setattr(module,"owner_gone",lambda pid,identity:False)
    assert state.recover_interrupted("scope")==[]
    assert state.has_running("scope")
    monkeypatch.setattr(module,"owner_gone",lambda pid,identity:(pid,identity)==(1234,"old"))
    assert state.recover_interrupted("scope")==[record["id"]]
    assert state.run("scope",record["id"])["status"]=="blocked"
    assert state.recover_interrupted("scope")==[]
    assert state.audit_integrity()["valid"]

def test_current_process_is_not_recovered():
    state,identity=inspect_owner(os.getpid())
    assert state=="live"
    assert not owner_gone(os.getpid(),identity)

def test_worker_start_failure_is_persisted(tmp_path,monkeypatch):
    store=AuditStore(tmp_path,tmp_path/"runs",registry=registry_for(tmp_path))
    def fail(self):raise RuntimeError("fixture")
    monkeypatch.setattr(threading.Thread,"start",fail)
    with pytest.raises(OSError,match="worker unavailable"):
        store.start("fixture","scan")
    assert not store.is_busy()
    assert store.list()[0]["status"]=="blocked"
