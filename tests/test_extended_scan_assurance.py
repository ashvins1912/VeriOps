import subprocess
from veriops.extended_scan import scan
from veriops.assurance_models import digest
from veriops.projects import ProjectRegistry
from veriops.remediation_receipts import receipt

def git(root,*args):
    return subprocess.check_output(["git","-C",str(root),*args],text=True).strip()

def test_extended_scan_reports_partial_without_manifests(tmp_path):
    git(tmp_path,"init","-q")
    (tmp_path/"src").mkdir()
    (tmp_path/"src/a.py").write_text("def f(items=[]):\n    items.append(7)\n    return items\n")
    git(tmp_path,"add",".")
    git(tmp_path,"-c","user.name=QA","-c","user.email=qa@example.invalid","commit","-qm","fixture")
    ref=git(tmp_path,"rev-parse","HEAD")
    report=scan(tmp_path,ref)
    assert report["revision"]==ref
    assert report["production_approved"] is False
    assert report["complete_for_selected_static_scope"] is False
    assert report["artifact_sha256"]==digest({k:v for k,v in report.items() if k!="artifact_sha256"})
    assert len(report["sections"])==5
    assert next(s for s in report["sections"] if s["analyzer"]=="fullstack_lineage_auditor")["complete"] is False
    assert any(r["rule_id"]=="DEF-005" for r in report["core"]["findings"])
    assert report["analysis_work"]["blobs_reused"]>0
    assert git(tmp_path,"status","--porcelain")==""

def test_receipt_metadata_scoping_and_project_deletion(tmp_path):
    registry=ProjectRegistry(tmp_path/"registry.json")
    state=registry.state
    ns=registry.namespace
    with state.edit_projects(ns) as projects:
        projects["a"]={"id":"a"}
        projects["b"]={"id":"b"}
    ref="a"*40
    proof={"revision":ref,"status":"blocked","patch":"private fixture patch","ranking":{"ranked":[]}}
    row=receipt("a",proof,ref,"b"*64)
    assert "patch" not in row and "private fixture patch" not in str(row)
    state.save_remediation_receipt(ns,"a",row)
    assert state.remediation_history(ns,"a")==[row]
    assert state.remediation_history(ns,"b")==[]
    assert state.audit_integrity()["valid"]
    with state.edit_projects(ns) as projects:
        del projects["a"]
    with state.edit_projects(ns) as projects:
        projects["a"]={"id":"a"}
    assert state.remediation_history(ns,"a")==[]

def test_async_binding_relevance():
    from veriops.defect_analyzer import analyze_sources
    cases=[
        ("async def f():\n    return 1\nasync def g():\n    f()\n",True),
        ("async def f():\n    return 1\ndef g(f):\n    f()\n",False),
        ("async def f():\n    return 1\ndef g():\n    f=lambda: 1\n    f()\n",False),
        ("async def f():\n    return 1\nf=lambda: 2\ndef g():\n    f()\n",False),
        ("@wrapper\nasync def f():\n    return 1\ndef g():\n    f()\n",False),
        ("async def f():\n    return 1\ndef g():\n    def nested(f):\n        f()\n",False),
        ("async def f():\n    return 1\ndef g():\n    f()\n",True),
    ]
    for source,expected in cases:
        assert any(r["rule_id"]=="DEF-001" for r in analyze_sources([("src/example.py",source)])) is expected
