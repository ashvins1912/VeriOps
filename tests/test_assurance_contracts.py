"""Contract-level regression tests against actual v1 producers and evaluators."""
import copy
import hashlib
import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from veriops.assurance_contracts import (
    ContractError, analyze_checked, decode_report, validate_analyzer_report,
    validate_candidate_acceptance, validate_detector_acceptance, validate_finding,
)
from veriops.assurance_models import VeriOpsAnalyzer, bind_findings, digest, finding
from veriops.candidate_acceptance import evaluate_candidates
from veriops.candidate_ranker import GATES
from veriops.holdout_acceptance import evaluate_holdout
from veriops.release_attestation import build, verify_bundle

REV = "a"*40
SOURCE = "b"*64
ROW = {"rule_id":"DEF-005","severity":"HIGH","file":"src/fixture.py","line":2,
       "description":"Reviewed synthetic finding."}

def schema_check(definition, value):
    schema = json.loads((Path(__file__).resolve().parents[1]/"docs/schemas/platform-assurance.schema.json").read_text())
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator({"$schema":schema["$schema"],"$defs":schema["$defs"],"$ref":"#/$defs/"+definition})
    validator.validate(value)

def normalized():
    return finding(REV,"fixture","1",ROW,SOURCE,kind="ASTNodeRef")

def bound():
    return bind_findings([{**ROW,"status":"DETECTED","confidence":"DETERMINISTIC","automatic_candidate":False,
                          "evidence":[{"kind":"ASTNodeRef","probe_id":"fixture:1:DEF-005","file":ROW["file"],"line":2}]}],REV,"fixture","1")[0]

def envelope(row):
    return {"schema_version":1,"revision":row["revision"],"analyzer":row["analyzer"],
            "analyzer_version":row["analyzer_version"],"findings":[row],
            "complete_for_supported_scope":True,"production_approved":False}

@pytest.mark.parametrize("producer,identity",[(normalized,"normalized-v1"),(bound,"bound-v1")])
def test_existing_finding_identity_compatibility(producer,identity):
    row=producer()
    assert validate_finding(row)==identity
    schema_check("finding",row)
    report=envelope(row)
    result=validate_analyzer_report(report,revision=REV,analyzer="fixture",version="1")
    assert result["integrity_verified"] and result["identity_formats"]=={identity:1}
    assert result["report_sha256"]==digest(report) and result["production_approved"] is False
    schema_check("analyzerReport",report)
    manifest=build(REV,"2026-12-14T12:00:00Z",{"fixture":report})
    assert verify_bundle(manifest["manifest"],manifest["sha256"],{"fixture":report})["integrity_verified"]

@pytest.mark.parametrize("mutation",[
    {"finding_id":"c"*64},{"schema_version":True},{"schema_version":2},
    {"automatic_candidate":True},{"status":"RESOLVED"},{"severity":"UNKNOWN"},
    {"revision":"c"*40},{"confidence":"PROVEN"},{"line":True},{"line":3},
    {"description":"Changed observation"},{"evidence":[]},
])
def test_finding_negative_controls(mutation):
    row=normalized()
    row.update(mutation)
    with pytest.raises(ContractError):
        validate_finding(row,revision=REV,analyzer="fixture",version="1")

def test_artifact_digest_and_secret_rejection():
    row=bound()
    row["evidence"][0]["line"]=99
    with pytest.raises(ContractError,match="digest mismatch"):validate_finding(row)
    row=bound()
    body={k:v for k,v in row["evidence"][0].items() if k!="artifact_sha256"}
    body["kind"]="UnreviewedArtifact"
    row["evidence"]=[{**body,"artifact_sha256":digest(body)}]
    with pytest.raises(ContractError,match="Unsupported evidence"):validate_finding(row)
    row=bound()
    row["description"]="password='fixture-secret-123'"
    with pytest.raises(ContractError,match="Unredacted"):validate_finding(row)

@pytest.mark.parametrize("raw",[b'{"a":1,"a":2}',b'{"a":NaN}',b'{"a":Infinity}',b'[]',b'{"a":1e999}'])
def test_duplicate_nonfinite_and_nonobject_json_refused(raw):
    with pytest.raises(ContractError):decode_report(raw)

def test_report_rejects_duplicate_and_incomplete_claims():
    report=envelope(normalized())
    report["findings"]*=2
    with pytest.raises(ContractError,match="Duplicate"):validate_analyzer_report(report,revision=REV,analyzer="fixture",version="1")
    report=envelope(normalized())
    report["unresolved"]=["unsupported"]
    with pytest.raises(ContractError,match="Incomplete"):validate_analyzer_report(report,revision=REV,analyzer="fixture",version="1")
    report=envelope(normalized())
    report["artifact_sha256"]=digest(report)
    assert validate_analyzer_report(report,revision=REV,analyzer="fixture",version="1")["integrity_verified"]
    report["coverage"]="altered"
    with pytest.raises(ContractError,match="Report digest"):validate_analyzer_report(report,revision=REV,analyzer="fixture",version="1")

def test_checked_interface_and_explicit_legacy_compatibility(tmp_path):
    class Fixture(VeriOpsAnalyzer):
        name="fixture"
        version="1"
        targets=("*.py",)
        def analyze(self,root,revision):
            return envelope(normalized())
    analyzer=Fixture()
    assert analyzer.analyze_checked(tmp_path,REV)==analyzer.analyze(tmp_path,REV)
    with pytest.raises(ContractError,match="Report revision"):analyze_checked(analyzer,tmp_path,"c"*40)
    legacy={"revision":REV,"analyzer":"mcp_guardrail_server","analyzer_version":"2","findings":[],"production_approved":False}
    args={"revision":REV,"analyzer":"mcp_guardrail_server","version":"2"}
    with pytest.raises(ContractError,match="schema version"):validate_analyzer_report(legacy,**args)
    assert validate_analyzer_report(legacy,**args,allow_legacy_envelope=True)["integrity_verified"]
    schema_check("analyzerReport",legacy)

def test_actual_lineage_and_perimeter_producers(tmp_path):
    from veriops.fullstack_lineage_auditor import FullstackLineageAnalyzer
    from veriops.security_perimeter import PerimeterAnalyzer
    from test_fullstack_lineage import MANIFEST,UI,API,DB,event
    from test_universal import fixture,git
    root=fixture(tmp_path/"repo",{"veriops-lineage.json":json.dumps(MANIFEST),"frontend/order.ts":UI,
        "backend/order.py":API,"db/V1__orders.sql":DB,"events/producer.json":event("integer"),
        "events/consumer.json":event("string"),"nginx.conf":"ssl_protocols TLSv1.0 TLSv1.2;\n"})
    revision=git(root,"rev-parse","HEAD")
    for analyzer,identity,minimum in ((FullstackLineageAnalyzer(),"lineage-v1",4),(PerimeterAnalyzer(),"normalized-v1",1)):
        report=analyzer.analyze_checked(root,revision)
        assert len(report["findings"])>=minimum
        assert {validate_finding(row) for row in report["findings"]}=={identity}
        schema_check("analyzerReport",report)

@pytest.mark.parametrize("strict",[False,True])
def test_actual_detector_acceptance_contract(tmp_path,strict):
    rows=[{"language":"py","source":"def f(items=[]):\n    return items\n","rule_id":"DEF-005","expected":True},
          {"language":"py","source":"def f(items=None):\n    return items\n","rule_id":"DEF-005","expected":False},
          {"language":"py","source":"def broken(:\n","rule_id":"DEF-005","expected":True}]
    data=tmp_path/"data.json"
    raw=json.dumps(rows).encode()
    data.write_bytes(raw)
    sha=hashlib.sha256(raw).hexdigest()
    policy={"dataset_sha256":sha,"languages":["py"],"min_positives":1,"min_negatives":1,
            "min_precision_lower":.01,"min_recall_lower":.01,"min_coverage":.5}
    if strict:
        policy.update(version=2,rule_scopes=[{"language":"py","rule_id":"DEF-005"}],max_negative_failure_upper=.99)
    spec=tmp_path/"policy.json";spec.write_text(json.dumps(policy))
    report=evaluate_holdout(data,spec)
    assert report["overall"]["positive_abstentions"]==1
    assert validate_detector_acceptance(report,dataset_sha256=sha)["integrity_verified"]
    schema_check("detectorAcceptance",report)
    for field,value in (("tp",100),("observed_recall",1),("coverage",1),("positive_abstentions",0)):
        modified=copy.deepcopy(report);modified["overall"][field]=value
        with pytest.raises(ContractError):validate_detector_acceptance(modified,dataset_sha256=sha)
    modified=copy.deepcopy(report);modified["passed"]=not report["passed"]
    with pytest.raises(ContractError):validate_detector_acceptance(modified,dataset_sha256=sha)
    with pytest.raises(ContractError):validate_detector_acceptance(report,dataset_sha256="f"*64)

@pytest.mark.parametrize("extended",[False,True])
def test_actual_candidate_acceptance_contract(tmp_path,extended):
    def row(scope,patch,passed=True):
        return {"revision":REV,"defect_id":scope,"candidate_id":"candidate","patch_sha256":patch*64,
                "gates":dict.fromkeys(GATES,passed),"lines_changed":3,"duplicate_leads":0}
    cases=[{"candidates":[row("one","b")],"acceptable_patch_sha256":["b"*64]},
           {"candidates":[row("two","c",False)],"acceptable_patch_sha256":[]},
           {"candidates":[row("three","d")],"acceptable_patch_sha256":[]},
           {"candidates":[row("four","e",False)],"acceptable_patch_sha256":["e"*64]}]
    data=tmp_path/"cases.json";raw=json.dumps(cases).encode();data.write_bytes(raw)
    sha=hashlib.sha256(raw).hexdigest()
    policy={"dataset_sha256":sha,"min_positive_tournaments":1,"min_negative_tournaments":1,
            "min_top1_lower":.01,"min_safe_rejection_lower":.01}
    if extended:
        policy.update(version=2,min_top5_lower=.01,min_mrr=.01,min_ndcg_at_5=.01,
                      max_positive_abstention_rate=1,max_incorrect_winner_rate=1)
    spec=tmp_path/"policy.json";spec.write_text(json.dumps(policy))
    args={"dataset_sha256":sha,"policy_sha256":hashlib.sha256(spec.read_bytes()).hexdigest()}
    report=evaluate_candidates(data,spec)
    assert validate_candidate_acceptance(report,**args)["integrity_verified"]
    schema_check("candidateAcceptance",report)
    for field,value in (("top3_correct",0),("negative_false_acceptance_rate",0),("incorrect_winners",0),("top1_accuracy",True),("passed",not report["passed"])):
        modified={**report,field:value}
        with pytest.raises(ContractError):validate_candidate_acceptance(modified,**args)
