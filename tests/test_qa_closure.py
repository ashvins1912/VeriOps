import hashlib,json,subprocess
import pytest
from veriops.candidate_ranker import GATES
from veriops.candidate_acceptance import evaluate_candidates
from veriops.jira_verifier import verify_requirements
from veriops.aibom import aibom
from veriops.qa_results import seal,verify
from veriops.qa_inputs import validate_local

def test_strict_holdout_uses_live_ranker(tmp_path):
    row={"revision":"a"*40,"defect_id":"positive","candidate_id":"a","patch_sha256":"b"*64,
         "gates":dict.fromkeys(GATES,True),"lines_changed":1,"duplicate_leads":0}
    cases=[{"candidates":[row],"acceptable_patch_sha256":["b"*64]},
           {"candidates":[{**row,"defect_id":"negative"}],"acceptable_patch_sha256":[]}]
    dataset=tmp_path/"data.json";raw=json.dumps(cases).encode();dataset.write_bytes(raw)
    policy={"dataset_sha256":hashlib.sha256(raw).hexdigest(),"version":2,
        "min_positive_tournaments":1,"min_negative_tournaments":1,"min_top1_lower":.1,
        "min_safe_rejection_lower":.1,"min_top5_lower":.1,"min_mrr":.1,"min_ndcg_at_5":.1,
        "max_positive_abstention_rate":1,"max_incorrect_winner_rate":1}
    path=tmp_path/"policy.json";path.write_text(json.dumps(policy))
    legacy=evaluate_candidates(dataset,path)
    assert legacy["top1_correct"]==1 and legacy["incorrect_winners"]==1
    path.write_text(json.dumps({**policy,"version":3}))
    strict=evaluate_candidates(dataset,path)
    assert strict["strict_live_ranker"] and strict["top1_correct"]==0
    assert strict["positive_abstentions"]==1 and strict["safe_rejections"]==1
    assert not strict["passed"]

@pytest.fixture
def repository(tmp_path):
    def git(*args):return subprocess.check_output(["git","-C",str(tmp_path),*args],text=True).strip()
    git("init","-q");(tmp_path/"src").mkdir()
    (tmp_path/"src/a.py").write_text("# AC-1 AC-1\nmodel='gpt-example'\n# gpt-example gpt-example\n")
    (tmp_path/"mcp.json").write_text("{invalid")
    git("add",".");git("-c","user.name=QA","-c","user.email=qa@example.invalid","commit","-qm","fixture")
    return tmp_path,git("rev-parse","HEAD")

def test_requirements_unique_nonempty_traceable(repository):
    root,ref=repository
    for spec in ("AC-1: one\nac-1: different","AC-1: one\nAC-01: two","AC-1:","AC-0: invalid"):
        with pytest.raises(ValueError):verify_requirements(root,spec,ref)
    result=verify_requirements(root,"AC-1: Review model behavior\nAC-2: Test unsupported operation",ref)
    assert result["satisfied"]==0
    first=result["criteria"][0]
    assert first["requirement"]=="Review model behavior"
    assert first["implementation_reference_count"]==1 and first["test_reference_count"]==0
    assert first["status"]=="MISSING_TEST"
    assert verify(seal("jira-verify",result,expected_revision=ref))

def test_aibom_reports_invalid_configuration_and_unique_locations(repository):
    root,ref=repository
    report=aibom(root,{"model":["GPT-EXAMPLE"]},ref)
    props={p["name"]:p["value"] for p in report["metadata"]["properties"]}
    assert props["veriops:parse-errors"]=="1"
    assert json.loads(props["veriops:review-leads"])==[]
    asset=next(v for v in report["components"] if v["name"]=="gpt-example")
    loc=json.loads(next(p["value"] for p in asset["properties"] if p["name"]=="veriops:locations"))
    assert len(loc)==2
    assert seal("aibom",report,expected_revision=ref)["qa_validation"]["coverage_status"]=="PARTIAL"

@pytest.mark.parametrize("kind,body",[
    ("aibom",{"approved":{"model":"gpt-example"}}),
    ("aibom",{"approved":{"model":["GPT-example","gpt-example"]}}),
    ("performance-profile",{"iterations":True}),
    ("chaos-test",{"target":"http://127.0.0.1","confirm_authorized_target":True,"fault_status":503.0}),
    ("pentest",{"target":"http://127.0.0.1","confirm_authorized_target":False}),
])
def test_extra_input_boundaries(kind,body):
    with pytest.raises(ValueError):validate_local(kind,body)
