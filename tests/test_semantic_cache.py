import sqlite3
import pytest
from veriops.semantic_cache import SemanticCache
from veriops.semantic_index import affected,index
from test_universal import fixture,git

def test_persistent_revision_scope_and_dependency_invalidation(tmp_path,monkeypatch):
    monkeypatch.delenv("VERIOPS_JAVA_PARSER",raising=False)
    monkeypatch.delenv("VERIOPS_TYPESCRIPT_MODULE",raising=False)
    root=fixture(tmp_path/"repo",{"src/pkg/__init__.py":"","src/pkg/a.py":"def value():\n    return 1\n","src/pkg/b.py":"from .a import value\ndef call():\n    return value()\n"})
    before=git(root,"rev-parse","HEAD")
    directory=tmp_path/"cache"
    assert SemanticCache(directory).index(root)==index(root)
    cache=SemanticCache(directory)
    assert cache.index(root)==index(root) and cache.hits==1
    (root/"src/pkg/a.py").write_text("def value():\n    return 2\n")
    git(root,"add",".");git(root,"-c","user.name=QA","-c","user.email=qa@example.invalid","commit","-qm","change")
    result=affected(root,before,indexer=cache.index)
    assert result==affected(root,before)
    assert "src/pkg/b.py" in result["affected"] and result["full_regression_required"]
    assert cache.hits==2 and cache.misses==1
    with sqlite3.connect(cache.path) as conn:conn.execute("UPDATE graphs SET digest='invalid'")
    reopened=SemanticCache(directory)
    assert reopened.index(root)==index(root) and reopened.misses==1
    with pytest.raises(ValueError):SemanticCache(root/"cache").index(root)
    assert not (root/"cache").exists()

def test_queue_metric_render_fixed_labels():
    from veriops.queue_telemetry import render
    result=render({"queued":2,"running":1,"expired":0,"oldest":3.5}).decode()
    assert 'state="queued"} 2' in result and "veriops_scan_queue_oldest_seconds 3.500000" in result
