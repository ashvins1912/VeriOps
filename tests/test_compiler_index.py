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


@pytest.mark.skipif(os.getenv("VERIOPS_COMPILER_SEMANTICS")!="1" or os.getenv("VERIOPS_JAVA_PARSER")!="1" or not os.getenv("VERIOPS_TYPESCRIPT_MODULE"),reason="Opt-in source-only semantic compilers required")
def test_constructor_only_dependencies_feed_real_semantic_impact(tmp_path):
    from veriops.compiler_semantics import semantic_report
    from veriops.semantic_index import affected
    from test_universal import git
    sources={
        "src/p/A.java":"package p;\npublic class A { public A(int value) {} public static int value(){return 1;} }\n",
        "src/p/B.java":"package p;\nclass B {\n    A make(){return new A(7);}\n    int call(){return A.value();}\n}\n",
        "src/a.ts":"export class A { constructor(public value: number) {} }\nexport function value():number {return 1;}\n",
        "src/b.ts":"import {A, value} from './a';\nexport function make(){return new A(7);}\nexport function call(){return value();}\n",
    }
    report=semantic_report(list(sources.items()))
    for language,caller,target,lines in (
        ("java","src/p/B.java","src/p/A.java",{3,4}),
        ("typescript","src/b.ts","src/a.ts",{2,3}),
    ):
        assert report[language]["status"]=="checked",report[language]
        assert {row["line"] for row in report[language]["internal_calls"] if row["from"]==caller and row["to"]==target}==lines
    # Same-package Java constructor dependency has no explicit import.
    sources["src/p/B.java"]="package p;\nclass B { A make(){return new A(7);} }\n"
    root=fixture(tmp_path/"constructors",sources)
    before=git(root,"rev-parse","HEAD")
    (root/"src/p/A.java").write_text(sources["src/p/A.java"].replace("return 1","return 2"),encoding="utf-8")
    git(root,"add",".");git(root,"-c","user.name=QA","-c","user.email=qa@example.invalid","commit","-qm","constructor dependency fixture")
    impact=affected(root,before)
    assert "src/p/B.java" in impact["affected"]
    assert impact["semantic_call_edges"]>=1 and impact["full_regression_required"]
    sources["src/p/B.java"]='package p; class B { A make(){return new A("wrong");} }'
    sources["src/b.ts"]="import {A} from './a'; export function make(){return new A('wrong');}"
    invalid=semantic_report(list(sources.items()))
    for language in ("java","typescript"):
        assert invalid[language]["status"]=="partial" and invalid[language]["errors"]>0
        assert invalid[language]["internal_calls"]==[]


def test_semantic_compiler_rejects_collisions_partial_and_bad_coordinates(monkeypatch):
    from types import SimpleNamespace
    from veriops.compiler_semantics import _report
    from veriops import compiler_semantics
    calls=[]
    def fake(command,**kwargs):
        calls.append(command)
        return SimpleNamespace(stdout=b"errors\t0\ncall\t0\t0\t1\n")
    monkeypatch.setattr(compiler_semantics.subprocess,"run",fake)
    source=[("src/A.java","class A {}"),("src/a.java","class a {}")]
    result=_report("java",source,["fake"])
    assert result["status"]=="partial" and result["skipped"]==2 and not result["internal_calls"] and not calls
    result=_report("java",[source[0],source[0]],["fake"])
    assert result["status"]=="partial" and not calls
    result=_report("java",[source[0],("src/../Other.java","class Other {}")],["fake"])
    assert result["status"]=="partial" and result["skipped"]==1 and not result["internal_calls"]
    result=_report("java",[source[0]],["fake"])
    assert result["status"]=="checked" and len(result["internal_calls"])==1
    for output in (b"errors\t0\ncall\t0\t0\t2\n",b"errors\t0\ncall\t0\t0\t999999999\n",b"errors\t1\ncall\t0\t0\t1\n"):
        monkeypatch.setattr(compiler_semantics.subprocess,"run",lambda *a,**kw:SimpleNamespace(stdout=output))
        result=_report("java",[source[0]],["fake"])
        assert result["status"]=="unavailable" and not result["internal_calls"]
