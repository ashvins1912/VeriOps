from veriops.analysis_context import analysis_scope,parse_source
from veriops.store import StateStore
from veriops.security import redact_data
from test_universal import fixture
from veriops.projects import revision
import pytest

def test_shared_ast_lifetime(tmp_path):
    root=fixture(tmp_path/"repo",{"src/a.py":"x=1\n"})
    with analysis_scope(root,revision(root)) as ctx:
        assert parse_source("x=1\n") is parse_source("x=1\n")
        assert ctx.stats["ast_parses"]==1 and ctx.stats["ast_reuses"]==1
    assert not ctx.asts

def test_history_keyset_stable_and_project_scoped(tmp_path):
    db=StateStore(tmp_path/"state.db")
    for i in range(7):
        db.save_run("scope",{"id":str(i),"project_id":"a","status":"scanned","created_at":"2026-01-01"})
    db.save_run("scope",{"id":"other","project_id":"b","status":"scanned","created_at":"2026-01-01"})
    first=db.runs_page("scope","a",3)
    second=db.runs_page("scope","a",3,first[-1]["id"])
    assert [r["id"] for r in first+second]==["6","5","4","3","2","1"]
    with pytest.raises(ValueError):db.runs_page("scope","a",3,"other")

def test_structured_sensitive_evidence():
    data=redact_data({"patient_id":"synthetic-patient","nested":{"card_number":"test","safe":"value"},"rule_id":"PHI_LOG"})
    assert data=={"patient_id":"[REDACTED]","nested":{"card_number":"[REDACTED]","safe":"value"},"rule_id":"PHI_LOG"}
