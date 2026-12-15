import subprocess
from veriops.defect_analyzer import analyze_sources, defect_audit
from veriops.guardrails import audit_diff

def test_non_code_literals_are_not_defect_leads():
    source='// null.member\nconst label = "null.member";\n/* catch (err) {} */\nconst bad = null.member;\ntry { work(); } catch (err) {}\n'
    hits=analyze_sources([("src/example.ts",source)])
    assert [(x["rule_id"],x["line"]) for x in hits]==[("DEF-002",4),("DEF-001",5)]
    assert hits[0]["column"]==13

def test_nested_loop_same_sink_only_once_and_deferred_function_excluded():
    source="""for batch in batches:
    for item in batch:
        db.execute(item); db.execute(item)
    def deferred():
        db.execute('later')
"""
    hits=[x for x in analyze_sources([("src/example.py",source)]) if x["rule_id"]=="DEF-004"]
    assert len(hits)==2
    assert [x["line"] for x in hits]==[3,3]
    assert len({x["column"] for x in hits})==2

def test_coverage_and_stale_patch_are_explicit(tmp_path):
    def git(*args):
        return subprocess.check_output(["git","-C",str(tmp_path),*args],text=True).strip()
    git("init","-q")
    src=tmp_path/"src";src.mkdir()
    (src/"good.py").write_text("def f(items=[]):\n    items.append(7)\n    return items\n")
    (src/"bad.py").write_text("def broken(:\n")
    (src/"query.sql").write_text("SELECT 1;\n")
    git("add",".");git("-c","user.name=QA","-c","user.email=qa@example.invalid","commit","-qm","fixture")
    report=defect_audit(tmp_path)
    coverage=report["coverage_details"]
    assert coverage["evaluated_files"]==2
    assert coverage["parse_errors"][0]["file"]=="src/bad.py"
    assert not coverage["unsupported_files"]
    assert coverage["sql_files_reviewed"]==1
    assert not coverage["sql_unresolved_statements"]
    assert coverage["all_selected_sources_evaluated"] is False
    assert len(report["findings"])==1
    result=audit_diff(tmp_path,"not applicable",expected_revision="0"*40)
    assert result["allowed"] is False and "stale" in result["reason"]
    assert result["revision"]==report["revision"]
