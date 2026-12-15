"""Gap closure regressions: catalog, boundary inputs and exact test evidence."""
import importlib.util
import json
import re
from pathlib import Path
import xml.etree.ElementTree as ET

import pytest
from veriops.enterprise_lab import OPERATIONS, validate_inputs

ROOT = Path(__file__).resolve().parents[1]
BASE_REQUIRED = {
    "exact-rule-replay", "scan-comparison", "impact-analysis", "contract-diff",
    "perimeter-recheck", "lineage-recheck", "rollout-compatibility",
}
BASE_OPTIONAL = {"supply-chain", "assurance-report"}
TEXT_REQUIRED = {"jira-verify", "incident-guard"}
REPLAY = json.dumps({"finding_id": "a"*64, "patch_sha256": "b"*64})

def test_enterprise_catalog_readme_ui_parity():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    section = readme.split("### Enterprise QA Lab:", 1)[1].split("\n### ", 1)[0]
    documented = re.findall(r"^\| ([a-z][a-z-]+) \|", section, re.M)
    source = (ROOT / "frontend/src/EnterpriseApp.jsx").read_text(encoding="utf-8")
    form = source.split('aria-label="QA operation"', 1)[1].split("</select>", 1)[0]
    groups = re.findall(r"\['(?:Architecture|Security and quality|Verification and measurement)',\[(.*?)\]\]", form)
    ui = [op for group in groups for op in re.findall(r"'([a-z-]+)'", group)]
    assert len(OPERATIONS) == len(set(OPERATIONS)) == 28
    assert len(documented) == len(ui) == len(OPERATIONS)
    assert set(documented) == set(ui) == set(OPERATIONS)

@pytest.mark.parametrize("op", sorted(TEXT_REQUIRED))
@pytest.mark.parametrize("spec", ["", " \n\t ", "x"*100001, 12, None])
def test_enterprise_invalid_text(op, spec):
    with pytest.raises(ValueError):
        validate_inputs(op, spec=spec)

@pytest.mark.parametrize("op", OPERATIONS)
def test_enterprise_input_contract(op):
    base = "a"*40 if op in BASE_REQUIRED else None
    spec = REPLAY if op == "exact-rule-replay" else "AC-1: verify behavior" if op in TEXT_REQUIRED else None
    validate_inputs(op, base, spec)
    with pytest.raises(ValueError):
        validate_inputs(op, "main", spec)
    if op in BASE_REQUIRED:
        with pytest.raises(ValueError):
            validate_inputs(op, None, spec)
    elif op not in BASE_OPTIONAL:
        with pytest.raises(ValueError):
            validate_inputs(op, "a"*40, spec)
    if op in TEXT_REQUIRED or op == "exact-rule-replay":
        with pytest.raises(ValueError):
            validate_inputs(op, base, None)
    else:
        with pytest.raises(ValueError):
            validate_inputs(op, base, "unexpected")

def test_traceability_requires_each_operation(tmp_path):
    module_spec = importlib.util.spec_from_file_location(
        "traceability", ROOT / "scripts/qa_traceability.py"
    )
    mod = importlib.util.module_from_spec(module_spec)
    module_spec.loader.exec_module(mod)
    matrix = ROOT / "docs/qa_acceptance_matrix.json"
    tracks = json.loads(matrix.read_text())["tracks"]
    ids = sorted({test for row in tracks for test in row["tests"]})
    op_ids = [test for test in ids if "test_every_enterprise_operation_produces_validated_native_evidence[" in test]
    assert len(op_ids) == len(OPERATIONS)
    missing = op_ids[0]
    root = ET.Element("testsuite")
    for test in ids:
        if test == missing:
            continue
        classname, name = test.split("::", 1)
        ET.SubElement(root, "testcase", classname=classname, name=name)
    junit = tmp_path / "report.xml"
    ET.ElementTree(root).write(junit)
    result = mod.evaluate(matrix, junit, "a"*40)
    row = next(row for row in result["tracks"] if row["id"] == "QA-03")
    assert not row["regression_passed"]
    assert next(check for check in row["checks"] if check["test"] == missing)["status"] == "MISSING"
    assert result["requirements_closed"] == 0
    assert result["production_approved"] is False
    classname, name = missing.split("::", 1)
    ET.SubElement(root, "testcase", classname=classname, name=name)
    ET.ElementTree(root).write(junit)
    assert mod.evaluate(matrix, junit, "a"*40)["regression_tracks_passed"] == 13
    ET.SubElement(root[-1], "failure")
    ET.ElementTree(root).write(junit)
    assert mod.evaluate(matrix, junit, "a"*40)["regression_tracks_passed"] == 12


def test_requirement_result_rejects_inconsistent_references():
    from copy import deepcopy
    from veriops.qa_results import seal, verify
    ref = "a"*40
    row = {
        "id": "AC-1", "requirement": "Verify behavior",
        "status": "MISSING_TEST",
        "implementation_reference_count": 1, "test_reference_count": 0,
        "omitted_references": 0,
        "implementation_references": [{"file":"src/a.py","line":1}],
        "test_references": [],
    }
    result = {"revision":ref, "criteria":[row], "satisfied":0, "skipped":0}
    assert verify(seal("jira-verify", result, expected_revision=ref))
    for change in [
        {"implementation_reference_count": 2},
        {"omitted_references": 1},
        {"status": "PARTIAL"},
        {"id":"AC-01"},
        {"implementation_references":[{"file":"src/a.py","line":0}]},
        {"implementation_reference_count":2, "implementation_references":[
            {"file":"src/a.py","line":1},{"file":"src/a.py","line":1}]},
    ]:
        invalid=deepcopy(result)
        invalid["criteria"][0].update(change)
        with pytest.raises(ValueError):
            seal("jira-verify", invalid, expected_revision=ref)


def test_assurance_manifest_rechecked():
    from copy import deepcopy
    from veriops.release_attestation import build
    from veriops.qa_results import seal, verify
    ref="a"*40
    reports={"perimeter":{"revision":ref,"findings":[]}}
    data={"revision":ref,"reports":reports,**build(ref,"2026-01-01T00:00:00Z",reports)}
    assert verify(seal("assurance-report",data,expected_revision=ref))
    altered=deepcopy(data)
    altered["reports"]["perimeter"]["findings"].append({"rule_id":"synthetic"})
    with pytest.raises(ValueError,match="integrity"):
        seal("assurance-report",altered,expected_revision=ref)
    altered=deepcopy(data)
    altered["sha256"]="0"*64
    with pytest.raises(ValueError):
        seal("assurance-report",altered,expected_revision=ref)
    with pytest.raises(ValueError):
        seal("assurance-report",{**data,"revision":"b"*40},expected_revision="b"*40)

def test_ai_inventory_identity_and_boundary():
    from copy import deepcopy
    from veriops.qa_results import seal, verify
    ref="a"*40
    data={"bomFormat":"CycloneDX","metadata":{"properties":[{"name":"veriops:revision","value":ref}]},"components":[{"bom-ref":"asset-1","name":"synthetic"}]}
    assert verify(seal("aibom",data,expected_revision=ref))
    altered=deepcopy(data)
    altered["components"]*=2
    with pytest.raises(ValueError,match="Duplicate"):
        seal("aibom",altered,expected_revision=ref)
    for meta in (None,{"properties":[None]},{"properties":"invalid"}):
        with pytest.raises(ValueError):
            seal("aibom",{**data,"metadata":meta},expected_revision=ref)

def test_invalid_unicode_and_revision_rejected():
    from veriops.qa_inputs import validate_local
    from veriops.qa_results import seal
    from veriops.accuracy_benchmark import benchmark
    with pytest.raises(ValueError):
        validate_local("jira-verify",{"spec":"AC-1: \ud800"})
    with pytest.raises(ValueError):
        validate_inputs("jira-verify",spec="AC-1: \ud800")
    with pytest.raises(ValueError,match="requested revision"):
        seal("benchmark",benchmark(),expected_revision="main")


def test_legacy_tuple_evidence_redacted_after_normalization(monkeypatch):
    from veriops.qa_results import seal, verify
    monkeypatch.setenv("VERIOPS_AI_API_KEY","synthetic-credential-not-real")
    ref="a"*40
    native={"revision":ref,"findings":[{"rule_id":"DEF-002","evidence":("synthetic-credential-not-real",)}],"coverage_details":{}}
    envelope=seal("defects",native,expected_revision=ref)
    assert envelope["result"]["findings"][0]["evidence"]==["[REDACTED]"]
    assert "synthetic-credential-not-real" not in json.dumps(envelope)
    assert verify(envelope)
