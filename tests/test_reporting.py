import json
import subprocess
from pathlib import Path
from urllib.request import urlopen
from veriops.ci_check import ci_check
from veriops.exporters.sarif import export_sarif
from veriops.doctor import diagnose
from veriops.metrics import scorecard

def git(root,*args):
    return subprocess.check_output(["git","-C",str(root),*args],text=True).strip()

def commit(root):
    git(root,"add",".")
    git(root,"-c","user.name=QA","-c","user.email=qa@example.invalid","commit","-qm","fixture")
    return git(root,"rev-parse","HEAD")

def test_ci_check_and_sarif(tmp_path,monkeypatch):
    for key in ("CI_MERGE_REQUEST_DIFF_BASE_SHA","GITHUB_BASE_REF"):
        monkeypatch.delenv(key,raising=False)
    git(tmp_path,"init","-q")
    (tmp_path/"src").mkdir()
    old=tmp_path/"src/old.py";old.write_text("def old(ssn):\n    print(ssn)\n")
    base=commit(tmp_path)
    (tmp_path/"src/new.py").write_text("def new(patient_id):\n    print(patient_id)\n")
    commit(tmp_path)
    snapshot,status=ci_check(tmp_path,base)
    assert not status["passed"] and status["blocking_violations"]==1
    sarif=export_sarif(snapshot)
    assert sarif["version"]=="2.1.0" and sarif["$schema"].endswith("sarif-2.1.0.json")
    run=sarif["runs"][0]
    assert all(r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]=="src/new.py" for r in run["results"])
    assert any(r["ruleId"]=="PHI_LOG" and r["level"]=="error" for r in run["results"])
    assert not any("codeFlows" in r for r in run["results"])
    import sys
    result=subprocess.run([sys.executable,"-m","veriops.cli","ci-check","--root",str(tmp_path),"--base",base,"--sarif-out",str(tmp_path/"gate.sarif")],capture_output=True,text=True)
    assert result.returncode==1
    assert json.loads((tmp_path/"gate.sarif").read_text())==sarif
    result=subprocess.run([sys.executable,"-m","veriops.cli","export","--format","sarif","--root",str(tmp_path),"--output",str(tmp_path/"all.sarif")],capture_output=True,text=True)
    assert result.returncode==0
    assert len(json.loads((tmp_path/"all.sarif").read_text())["runs"][0]["results"])>=len(run["results"])

def test_sarif_supplied_chain():
    snapshot={"findings":[{"rule":"FLOW","file":"src/x.py","line":2,"summary":"Review","taint_chain":[{"file":"src/x.py","line":1},{"file":"src/y.py","line":3}]}]}
    result=export_sarif(snapshot)["runs"][0]["results"][0]
    assert len(result["codeFlows"][0]["threadFlows"][0]["locations"])==2

def test_doctor_reports_unknowns(tmp_path,monkeypatch):
    monkeypatch.delenv("VERIOPS_AI_BASE_URL",raising=False)
    result=diagnose(tmp_path)
    assert result["checks"]["python"]["status"]=="ready"
    assert result["checks"]["mcp"]["registration"]=="not_verified"
    assert result["checks"]["ai_provider"]["reachability"]=="not_probed"

def test_metrics_use_real_evidence_only():
    projects=[{"id":"actual"},{"id":"unscanned"}]
    history=[{"id":"scan","project_id":"actual","status":"scanned"},{"id":"good","project_id":"actual","status":"verified","patch_sha256":"digest","created_at":"2026-01-01T00:00:00+00:00","finished_at":"2026-01-01T00:01:00+00:00"},{"id":"gate","project_id":"actual","status":"blocked","gate_blocked":True},{"id":"error","project_id":"actual","status":"blocked"}]
    data={"scan":{"after":{"policy_violations":[{"rule_id":"PHI_LOG","severity":"HIGH"}],"revision":"sha"}},"good":{"status":"verified","patch":"actual diff"}}
    result=scorecard(projects,history,data.get)
    assert result["workspace_score"]==90 and result["projects"][1]["score"] is None
    assert result["verified_fixes"]==1 and result["gate_blocked_candidates"]==1
    assert result["regression_prevention_rate"]==.5 and result["mttvf_seconds"]==60
    assert scorecard([],[],data.get)["regression_prevention_rate"] is None


def test_context_only_known_committed_finding(tmp_path):
    import pytest
    from veriops.projects import ProjectRegistry
    from veriops.finding_context import finding_context
    root=tmp_path/"target";root.mkdir()
    git(root,"init","-q");(root/"src").mkdir()
    path=root/"src/api.py"
    path.write_text("def handler(patient_id):\n    diagnosis = 'sensitive-actual-value'\n    print(patient_id)\n")
    ref=commit(root)
    registry=ProjectRegistry(tmp_path/"projects.json");registry.add("actual",root)
    preview=finding_context(registry,"actual",ref,"src/api.py",3,"PHI_LOG")
    assert "sensitive-actual-value" not in json.dumps(preview)
    assert any(l["highlight"] and "print(patient_id)" in l["text"] for l in preview["lines"])
    with pytest.raises(ValueError):
        finding_context(registry,"actual",ref,"src/api.py",1,"PHI_LOG")
    with pytest.raises(ValueError):
        finding_context(registry,"actual","0"*40,"src/api.py",3,"PHI_LOG")


def test_actual_bounded_interprocedural_taint_sarif():
    from veriops.policy_engine import evaluate,load_packs
    source="def entry(patient_id):\n    helper(patient_id)\n\ndef helper(value):\n    logger.info(value)\n"
    hits=evaluate([("src/service.py",source)],load_packs("hipaa_phi"))
    item=next(v for v in hits if v["rule_id"]=="PHI_LOG" and v["line"]==5)
    assert [v["line"] for v in item["taint_chain"]]==[1,2,5]
    report=export_sarif({"policy_violations":hits})
    result=next(v for v in report["runs"][0]["results"] if v["ruleId"]=="PHI_LOG")
    assert len(result["codeFlows"][0]["threadFlows"][0]["locations"])==3
    safe=source.replace("helper(patient_id)","helper(mask(patient_id))")
    assert not any(v["rule_id"]=="PHI_LOG" for v in evaluate([("src/service.py",safe)],load_packs("hipaa_phi")))
