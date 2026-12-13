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


@pytest.mark.skipif(os.getenv("VERIOPS_JAVA_PARSER")!="1" or not os.getenv("VERIOPS_TYPESCRIPT_MODULE"),reason="Trusted compiler adapters required")
def test_compiler_imports_and_persistent_file_reuse(tmp_path,monkeypatch):
    from veriops import compiler_index as module
    from veriops.semantic_cache import SemanticCache
    from veriops.semantic_index import affected
    from test_universal import git
    root=fixture(tmp_path/"repo",{
        "src/p/A.java":"package p; public class A {}",
        "src/q/B.java":"package q; import p.A; class B { A a; }",
        "src/a.ts":"export function value(){return 1}",
        "src/b.ts":"import {value} from './a'; export function b(){return value()}"
    })
    before=git(root,"rev-parse","HEAD")
    monkeypatch.setenv("VERIOPS_COMPILER_TOOLCHAIN_ID","a"*64)
    calls=[];original=module._run
    def counted(language,items,command):
        calls.extend(path for path,_ in items)
        return original(language,items,command)
    monkeypatch.setattr(module,"_run",counted)
    directory=tmp_path/"cache"
    first=SemanticCache(directory).index(root)
    assert {"from":"src/q/B.java","to":"src/p/A.java"} in first["imports"]
    assert {"from":"src/b.ts","to":"src/a.ts"} in first["imports"]
    assert len(calls)==4
    calls.clear()
    assert SemanticCache(directory).index(root)==first and not calls
    (root/"src/a.ts").write_text("export function value(){return 2}")
    git(root,"add",".");git(root,"-c","user.name=QA","-c","user.email=qa@example.invalid","commit","-qm","change")
    calls.clear()
    result=affected(root,before,indexer=SemanticCache(directory).index)
    assert "src/b.ts" in result["affected"] and result["full_regression_required"]
    assert calls==["src/a.ts"]


@pytest.mark.skipif(os.getenv("VERIOPS_COMPILER_SEMANTICS")!="1" or os.getenv("VERIOPS_JAVA_PARSER")!="1" or not os.getenv("VERIOPS_TYPESCRIPT_MODULE"),reason="Opt-in source-only semantic compilers required")
def test_source_only_type_checks_and_internal_call_resolution():
    from veriops.compiler_semantics import semantic_report
    source=[
        ("src/p/A.java","package p; public class A { public static int value(){return 1;} }"),
        ("src/p/B.java","package p; public class B { int call(){return A.value();} }"),
        ("src/a.ts","export function value(): number {return 1}"),
        ("src/b.ts","import {value} from './a'; export function call(): number {return value()}")
    ]
    report=semantic_report(source)
    for language in ("java","typescript"):
        assert report[language]["status"]=="checked",report[language]
        assert report[language]["errors"]==0
    assert any(x["from"]=="src/p/B.java" and x["to"]=="src/p/A.java" for x in report["java"]["internal_calls"])
    assert any(x["from"]=="src/b.ts" and x["to"]=="src/a.ts" for x in report["typescript"]["internal_calls"])
    source.append(("src/error.ts","const x: number = 'wrong';"))
    report=semantic_report(source)
    assert report["typescript"]["status"]=="partial" and report["typescript"]["errors"]>0
    assert not report["typescript"]["internal_calls"]
