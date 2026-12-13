import os
import pytest
from veriops.compiler_index import compiler_index
from veriops.semantic_index import index
from test_universal import fixture

def test_disabled_compilers_are_explicit(monkeypatch):
    monkeypatch.delenv("VERIOPS_JAVA_PARSER",raising=False)
    monkeypatch.delenv("VERIOPS_TYPESCRIPT_MODULE",raising=False)
    result=compiler_index([("A.java","class A {}"),("a.ts","class A {}")])
    assert result["java"]["status"]==result["typescript"]["status"]=="disabled"
    assert result["java"]["skipped"]==1

@pytest.mark.skipif(os.getenv("VERIOPS_JAVA_PARSER")!="1",reason="Trusted JDK parser opt-in")
def test_actual_java_parser(tmp_path):
    root=fixture(tmp_path/"repo",{"src/A.java":"// class Fake {}\nclass A { int value(){return 1;} }","src/B.java":"class B { void broken( }"})
    result=index(root)["compiler_index"]["java"]
    assert result["status"]=="partial" and result["files"]==2
    assert {s["name"] for s in result["symbols"]}=={"A","value"}
    assert result["parse_errors"]==["src/B.java"]

@pytest.mark.skipif(not os.getenv("VERIOPS_TYPESCRIPT_MODULE"),reason="Trusted TS parser opt-in")
def test_actual_typescript_parser(tmp_path):
    root=fixture(tmp_path/"repo",{"src/a.ts":"// class Fake {}\ninterface A {}\nfunction value(): number { return 1; }","src/b.ts":"function broken( {"})
    result=index(root)["compiler_index"]["typescript"]
    assert result["status"]=="partial" and result["files"]==2
    assert {s["name"] for s in result["symbols"]}=={"A","value"}
    assert result["parse_errors"]==["src/b.ts"]
