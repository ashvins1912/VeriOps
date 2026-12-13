import json
from pathlib import Path
import pytest
from veriops.adapters import parse_reports

def test_junit_rejects_dtd_and_non_junit(tmp_path):
    path=tmp_path/"evidence.xml"
    for xml in ('<!DOCTYPE testsuite [<!ENTITY x "test">]><testsuite><testcase name="&x;"/></testsuite>','<other><testcase name="fake"/></other>'):
        path.write_text(xml)
        with pytest.raises(ValueError):
            parse_reports([path],0)

def test_release_evidence_gate(tmp_path):
    import runpy
    verify=runpy.run_path(str(Path(__file__).resolve().parents[1]/"scripts/release_evidence_gate.py"))["verify"]
    accuracy={"dataset":"synthetic-smoke-v1","cases":18,"metrics":{"tp":9,"tn":9,"fp":0,"fn":0}}
    sample={"files":1000,"skipped":0,"tree_reads":1,"tree_index_builds":1}
    scale={"fixture_files":1000,"full_scan_equivalent":True,"cold":sample,"warm":{**sample,"policy_files_reused":1000},"incremental":{**sample,"policy_files_reused":999,"policy_files_evaluated":1}}
    (tmp_path/"accuracy.json").write_text(json.dumps(accuracy))
    (tmp_path/"scale.json").write_text(json.dumps(scale))
    verify(tmp_path)
    scale["full_scan_equivalent"]=False
    (tmp_path/"scale.json").write_text(json.dumps(scale))
    with pytest.raises(ValueError):
        verify(tmp_path)


def test_junit_rejects_non_regular_report(tmp_path):
    with pytest.raises(ValueError):
        parse_reports([tmp_path],0)
