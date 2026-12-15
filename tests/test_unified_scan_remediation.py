import subprocess
from veriops.projects import inventory
from veriops.unified_findings import compare
from veriops.autonomous_healer import candidates
from veriops.candidate_ranker import rank_candidates,GATES
from veriops.defect_analyzer import analyze_sources
from veriops.unified_findings import defect_target

OLD="def f(items=[]):\n    items.append(7)\n    return items\n"
NEW="def f(items=None):\n    return items\n"

def test_unified_report_stable_and_conservative_rescan(tmp_path):
    def git(*args):
        return subprocess.check_output(["git","-C",str(tmp_path),*args],text=True).strip()
    def commit():
        git("add",".")
        git("-c","user.name=QA","-c","user.email=qa@example.invalid","commit","-qm","fixture")
        return git("rev-parse","HEAD")
    git("init","-q");(tmp_path/"src").mkdir()
    file=tmp_path/"src/a.py";file.write_text(OLD)
    (tmp_path/"src/log.py").write_text("def run(patient_id):\n    logger.info(patient_id)\n")
    base=commit()
    old=inventory(tmp_path,base)["unified_scan"]
    assert old==inventory(tmp_path,base)["unified_scan"]
    assert old["complete_for_core_scope"]
    assert {r["analyzer"] for r in old["findings"]}>={"defect","policy"}
    target=next(r for r in old["findings"] if r["rule_id"]=="DEF-005")
    assert target["revision"]==base and target["remediation_target"]
    file.write_text(NEW);head=commit()
    new=inventory(tmp_path,head)["unified_scan"]
    result=compare(old,new)
    assert result["comparable"]
    assert result["resolved_findings"]==0
    assert any(x["before_finding"]==target["finding_id"] and x["status"]=="NOT_REOBSERVED_REVIEW_REQUIRED" for x in result["comparisons"])
    assert any(x["status"]=="UNCHANGED_OBSERVATION" for x in result["comparisons"])

def test_selected_second_defect_never_falls_back():
    ref="a"*40
    items=[("src/a.py",OLD),("src/z.py",OLD.replace("append(7)","append(8)"))]
    path,source=items[1]
    row=analyze_sources([(path,source)])[0]
    target=defect_target(ref,row,source)
    selected=candidates(items,ref=ref,target=target)
    assert len(selected)==2 and all(c["file"]==path for c in selected)
    assert candidates(items,ref="b"*40,target=target)==[]
    assert candidates(items,ref=ref,target="0"*64)==[]

def test_live_ranker_requires_replay_and_mutations():
    row={"revision":"a"*40,"defect_id":"d","candidate_id":"c","patch_sha256":"b"*64,
         "gates":dict.fromkeys(GATES,True),"lines_changed":3,"duplicate_leads":0}
    assert rank_candidates([row])["winner"]
    result=rank_candidates([row],require_verified_replay=True)
    assert result["winner"] is None
    assert set(result["rejected"][0]["reasons"])>={"original_detector_replay","negative_controls_missing"}

def test_live_ranker_rejects_fabricated_mutation_summary():
    row={"revision":"a"*40,"defect_id":"d","candidate_id":"c","patch_sha256":"b"*64,
         "gates":dict.fromkeys(GATES,True),"lines_changed":3,"duplicate_leads":0,
         "mutation":{"complete":True,"score":1,"killed":3,"total":3,
                     "outcomes":[{"id":"shared_default","status":"killed"}]*3}}
    result=rank_candidates([row],require_verified_replay=True)
    assert result["winner"] is None
    assert "negative_control_evidence_invalid" in result["rejected"][0]["reasons"]
