import copy
import json
import subprocess
from io import BytesIO
import pytest
from veriops.exporters.finding_rows import review_rows
from veriops.exporters.report_exporter import build_report,render
from veriops.exporters.sarif import export_sarif
from veriops.qa_inputs import validate_local

def test_exact_dedup_keeps_distinct_columns_and_analyzers():
    row={"rule_id":"DEF-004","file":"src/a.py","line":4,"column":2,"severity":"MEDIUM","description":"Review call"}
    other={**row,"column":8}
    rows,quality=review_rows("a"*40,[("defect",[row,row,other]),("policy",[row]),("integration",[{"rule_id":"INT-001"}])])
    assert len(rows)==4
    assert quality=={"input_observations":5,"unique_findings":4,"duplicate_observations_removed":1,"invalid_observations":0,"unlocated_findings":1}
    assert len({v["finding_id"] for v in rows})==4
    assert sorted(v["column"] for v in rows if v["analyzer"]=="defect")==[2,8]
    assert next(v for v in rows if v["analyzer"]=="integration")["line"] is None
    assert review_rows("a"*40,[("defect",[other,row,row]),("integration",[{"rule_id":"INT-001"}]),("policy",[row])])[0]==rows

def test_sarif_exact_dedup_and_distinct_columns():
    row={"rule":"REVIEW","summary":"Review","file":"src/a.py","line":3,"column":2}
    run=export_sarif({"findings":[row,row,{**row,"column":5}]})["runs"][0]
    assert len(run["results"])==2 and run["properties"]["duplicateObservationsRemoved"]==1
    assert {v["locations"][0]["physicalLocation"]["region"]["startColumn"] for v in run["results"]}=={2,5}
    assert len({v["partialFingerprints"]["veriops/evidence-v1"] for v in run["results"]})==2

@pytest.mark.parametrize("kind,body",[
    ("defects",{"project_id":["a"]}),
    ("scan-comparison",{"project_id":"a","base":"HEAD"}),
    ("impact-analysis",{"project_id":"a"}),
    ("supply-chain",{"project_id":"a","verify_registries":1}),
    ("auto-heal",{"project_id":"a","expected_revision":"a"*40}),
    ("jira-verify",{"project_id":"a","spec":"   "}),
    ("incident-guard",{"project_id":"a","incident":None}),
    ("compliance",{"project_id":"a","policy_packs":[{}]}),
    ("pentest",{"target":"http://127.0.0.1","confirm_authorized_target":1}),
])
def test_invalid_inputs_fail_before_analysis(kind,body):
    with pytest.raises(ValueError):validate_local(kind,body)

def test_actual_report_all_export_formats_and_tamper(tmp_path):
    from openpyxl import load_workbook
    def git(*args):return subprocess.check_output(["git","-C",str(tmp_path),*args],text=True).strip()
    git("init","-q");(tmp_path/"src").mkdir()
    (tmp_path/"src/a.py").write_text("def f(items=[]):\n    items.append(7)\n    return items\n")
    git("add",".");git("-c","user.name=QA","-c","user.email=qa@example.invalid","commit","-qm","fixture")
    report=build_report(tmp_path)
    assert report["findings"] and report["production_approved"] is False
    ids=[r["finding_id"] for r in report["findings"]]
    assert len(ids)==len(set(ids))==sum(report["severity_counts"].values())
    assert json.loads(render(report,"json")[0])==report
    markdown=render(report,"md")[0].decode()
    assert "Coverage and result quality" in markdown and all(v in markdown for v in ids)
    wb=load_workbook(BytesIO(render(report,"xlsx")[0]),read_only=True)
    assert wb["Defects & Findings"].max_row==len(ids)+1
    assert wb["Remediation & Fix Steps"].max_row==len(ids)+1
    assert {r[5] for r in wb["Defects & Findings"].iter_rows(min_row=2,values_only=True)}==set(ids)
    wb.close()
    bad=copy.deepcopy(report);bad["findings"][0]["line"]=999
    with pytest.raises(ValueError,match="integrity"):render(bad,"json")
