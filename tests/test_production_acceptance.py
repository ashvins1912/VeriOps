import base64
from datetime import datetime,timezone
import hashlib
import json
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from veriops.production_acceptance import GATES,REQUIRED_JOBS,canonical,verify

REV="a"*40
IMAGE="b"*64
NOW=datetime(2026,1,10,tzinfo=timezone.utc)

def fixture(tmp_path):
    keys={role:Ed25519PrivateKey.generate() for role in set(GATES.values())}
    policy={"version":1,"max_age_days":14,"reviewers":[{"id":role,"role":role,"public_key_hex":key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw).hex()} for role,key in keys.items()]}
    raw=canonical(policy);path=tmp_path/"policy.json";path.write_bytes(raw)
    digest=hashlib.sha256(raw).hexdigest();bundle=tmp_path/"bundle";bundle.mkdir()
    reviews=[]
    for gate,role in GATES.items():
        report={"synthetic_fixture":True}
        if gate=="exact_ci":
            report={"revision":REV,"candidate_sha":"d"*40,"source_tree":"e"*40,**{event:{"sha":REV if event=="main" else "d"*40,"tree":"e"*40,"run_ids":[i*2+1,i*2+2],"jobs":dict.fromkeys(REQUIRED_JOBS,"success")} for i,event in enumerate(("push","pull_request","main"))}}
        if gate=="branch_protection":report={"branch":"main","require_pull_request":True,"strict_up_to_date":True,"admin_bypass_disabled":True,"force_push_disabled":True,"deletion_disabled":True,"required_checks":["release-acceptance","postgres-recovery-qa"]}
        if gate=="detector_holdout":report={"passed":True,"gates":dict.fromkeys(("dataset_digest_matches","language_scope_matches"),True),"by_language":{"py":{"gates":dict.fromkeys(("positives","negatives","precision","recall","coverage"),True)}},"dataset_sha256":"c"*64}
        if gate=="candidate_holdout":report={"passed":True,"gates":dict.fromkeys(("dataset_digest","positive_sample","negative_sample","top1_lower","safe_rejection_lower"),True),"dataset_sha256":"c"*64}
        raw=canonical(report);(bundle/(gate+".json")).write_bytes(raw)
        s={"gate":gate,"reviewer":role,"revision":REV,"image_sha256":IMAGE,"environment":"synthetic","artifact_sha256":hashlib.sha256(raw).hexdigest(),"issued_at":"2026-01-09T00:00:00Z","expires_at":"2026-01-20T00:00:00Z","passed":True}
        reviews.append({"statement":s,"signature":base64.b64encode(keys[role].sign(canonical(s))).decode()})
    def write(): (bundle/"reviews.json").write_bytes(canonical({"version":1,"reviews":reviews}))
    def check():return verify(bundle,path,digest,REV,IMAGE,"synthetic",NOW)
    write()
    return bundle,reviews,write,check,keys,path,digest

def test_acceptance_requires_all_signed_reviews(tmp_path):
    bundle,reviews,write,check,*_=fixture(tmp_path)
    assert check()["passed"]
    reviews.pop();write()
    result=check();assert not result["passed"] and "missing" in result["gates"].values()

def test_tampered_artifact_signature_and_expiry_fail(tmp_path):
    bundle,reviews,write,check,keys,*_=fixture(tmp_path)
    (bundle/"sandbox_security.json").write_text("{}")
    assert check()["gates"]["sandbox_security"]=="artifact_mismatch"
    target=next(r for r in reviews if r["statement"]["gate"]=="capacity")
    target["statement"]["expires_at"]="2026-01-30T00:00:00Z";write()
    assert check()["gates"]["capacity"]=="expired_or_future"
    target["statement"]["expires_at"]="2026-01-19T00:00:00Z";write()
    assert check()["gates"]["capacity"]=="invalid_evidence"

def test_signed_but_failed_ci_is_rejected(tmp_path):
    bundle,reviews,write,check,keys,*_=fixture(tmp_path)
    file=bundle/"exact_ci.json";report=json.loads(file.read_bytes())
    report["main"]["jobs"]["docker-local"]="skipped"
    raw=canonical(report);file.write_bytes(raw)
    review=next(r for r in reviews if r["statement"]["gate"]=="exact_ci")
    review["statement"]["artifact_sha256"]=hashlib.sha256(raw).hexdigest()
    review["signature"]=base64.b64encode(keys["governance"].sign(canonical(review["statement"]))).decode()
    write()
    assert check()["gates"]["exact_ci"]=="invalid_evidence"

def test_wrong_revision_and_untrusted_policy_fail(tmp_path):
    bundle,_,_,_,_,path,digest=fixture(tmp_path)
    assert not verify(bundle,path,digest,"d"*40,IMAGE,"synthetic",NOW)["passed"]
    with pytest.raises(ValueError):verify(bundle,path,"0"*64,REV,IMAGE,"synthetic",NOW)


def test_signed_ci_tree_mismatch_and_branch_bypass_fail(tmp_path):
    bundle,reviews,write,check,keys,*_=fixture(tmp_path)
    for gate,change in (("exact_ci",lambda report:report["main"].update(tree="f"*40)),("branch_protection",lambda report:report.update(admin_bypass_disabled=False))):
        file=bundle/(gate+".json");report=json.loads(file.read_bytes());change(report)
        raw=canonical(report);file.write_bytes(raw)
        review=next(r for r in reviews if r["statement"]["gate"]==gate)
        review["statement"]["artifact_sha256"]=hashlib.sha256(raw).hexdigest()
        review["signature"]=base64.b64encode(keys["governance"].sign(canonical(review["statement"]))).decode()
        write()
        assert check()["gates"][gate]=="invalid_evidence"


def test_strict_review_policy_rejects_missing_and_failed_operational_evidence(tmp_path):
    bundle,reviews,write,_,keys,path,_=fixture(tmp_path)
    policy=json.loads(path.read_bytes())
    policy.update(version=2,operational_limits={"min_requests":100,"max_p95_ms":200,"max_error_rate":.01,"min_failover_trials":2,"max_rto_seconds":60,"max_rpo_seconds":10,"min_alert_trials":2})
    path.write_bytes(canonical(policy))
    digest=hashlib.sha256(path.read_bytes()).hexdigest()
    def check():
        return verify(bundle,path,digest,REV,IMAGE,"synthetic",NOW)
    assert check()["gates"]["capacity"]=="invalid_evidence"
    assert check()["gates"]["branch_protection"]=="invalid_evidence"
    assert check()["gates"]["candidate_holdout"]=="invalid_evidence"
    def replace(gate,report):
        raw=canonical(report)
        (bundle/(gate+".json")).write_bytes(raw)
        review=next(r for r in reviews if r["statement"]["gate"]==gate)
        review["statement"]["artifact_sha256"]=hashlib.sha256(raw).hexdigest()
        review["signature"]=base64.b64encode(keys[GATES[gate]].sign(canonical(review["statement"]))).decode()
        write()
    gov=json.loads((bundle/"branch_protection.json").read_bytes())
    gov.update(independent_review_required=True,stale_approvals_dismissed=True,latest_push_approval_required=True)
    replace("branch_protection",gov)
    cand=json.loads((bundle/"candidate_holdout.json").read_bytes())
    cand.update(policy_version=2,policy_sha256="f"*64)
    cand["gates"].update(dict.fromkeys(("top5_lower","mrr","ndcg_at_5","positive_abstention","incorrect_winner"),True))
    replace("candidate_holdout",cand)
    replace("capacity",{"requests":100,"errors":1,"p95_ms":150,"issuance_complete":True})
    replace("availability",{"trials":2,"successful":2,"lost_jobs":0,"duplicate_mutations":0})
    replace("disaster_recovery",{"restore_integrity_verified":True,"rto_seconds":30,"rpo_seconds":5})
    replace("observability",{"alert_trials":2,"delivered":2,"sensitive_labels_absent":True})
    assert check()["passed"] and check()["review_policy_version"]==2
    replace("capacity",{"requests":100,"errors":2,"p95_ms":150,"issuance_complete":True})
    assert check()["gates"]["capacity"]=="invalid_evidence"
    replace("disaster_recovery",{"restore_integrity_verified":True,"rto_seconds":61,"rpo_seconds":5})
    assert check()["gates"]["disaster_recovery"]=="invalid_evidence"


def test_v3_rejects_generic_signed_security_assertions(tmp_path):
    bundle,reviews,write,_,keys,path,_=fixture(tmp_path)
    policy=json.loads(path.read_bytes())
    policy.update(version=3,operational_limits={"min_requests":100,"max_p95_ms":200,"max_error_rate":.01,"min_failover_trials":2,"max_rto_seconds":60,"max_rpo_seconds":10,"min_alert_trials":2})
    path.write_bytes(canonical(policy))
    digest=hashlib.sha256(path.read_bytes()).hexdigest()
    def check():
        return verify(bundle,path,digest,REV,IMAGE,"synthetic",NOW)
    for gate in ("sandbox_security","data_protection","identity_integration","semantic_analysis"):
        assert check()["gates"][gate]=="invalid_evidence"
    report=dict.fromkeys(("non_root","network_denied","read_only_source","credentials_isolated","resource_limits_verified","process_cleanup_verified","tenant_isolation_verified","dependency_advisories_reviewed","container_vulnerabilities_reviewed","image_provenance_verified"),True)
    report.update(unresolved_critical_or_high_findings=0,review_evidence_sha256="c"*64)
    def replace(report):
        raw=canonical(report)
        (bundle/"sandbox_security.json").write_bytes(raw)
        review=next(r for r in reviews if r["statement"]["gate"]=="sandbox_security")
        review["statement"]["artifact_sha256"]=hashlib.sha256(raw).hexdigest()
        review["signature"]=base64.b64encode(keys["security"].sign(canonical(review["statement"]))).decode()
        write()
    replace(report)
    assert check()["gates"]["sandbox_security"]=="accepted"
    report["image_provenance_verified"]=False
    replace(report)
    assert check()["gates"]["sandbox_security"]=="invalid_evidence"


def test_v4_requires_frozen_recomputed_holdouts_and_security_checks(tmp_path):
    from veriops.production_acceptance import SECURITY_JOBS
    from veriops.holdout_acceptance import evaluate_holdout
    from veriops.candidate_acceptance import evaluate_candidates
    from veriops.candidate_ranker import GATES as ranking_gates
    bundle,reviews,write,_,keys,path,_=fixture(tmp_path)
    def digest(raw):return hashlib.sha256(raw).hexdigest()
    def bind(gate,rows,policy,evaluator):
        data=bundle/(gate+".dataset.json");spec=bundle/(gate+".policy.json")
        raw=canonical(rows);data.write_bytes(raw)
        policy["dataset_sha256"]=digest(raw);spec.write_bytes(canonical(policy))
        return {"dataset_sha256":digest(raw),"policy_sha256":digest(spec.read_bytes())},evaluator(data,spec)
    detector,det_report=bind("detector_holdout",[
        {"language":"py","source":"def f(items=[]):\n    return items\n","rule_id":"DEF-005","expected":True},
        {"language":"py","source":"def f(items=None):\n    return items\n","rule_id":"DEF-005","expected":False}],
        {"languages":["py"],"min_positives":1,"min_negatives":1,"min_precision_lower":.01,"min_recall_lower":.01,"min_coverage":1},evaluate_holdout)
    def row(scope,patch,passed):
        return {"revision":REV,"defect_id":scope,"candidate_id":patch,"patch_sha256":patch*64,"gates":dict.fromkeys(ranking_gates,passed),"lines_changed":3,"duplicate_leads":0}
    candidate,cand_report=bind("candidate_holdout",[
        {"candidates":[row("positive","c",True)],"acceptable_patch_sha256":["c"*64]},
        {"candidates":[row("negative","d",False)],"acceptable_patch_sha256":[]}],
        {"version":2,"min_positive_tournaments":1,"min_negative_tournaments":1,"min_top1_lower":.01,"min_safe_rejection_lower":.01,"min_top5_lower":.01,"min_mrr":1,"min_ndcg_at_5":1,"max_positive_abstention_rate":0,"max_incorrect_winner_rate":0},evaluate_candidates)
    assert det_report["passed"] and cand_report["passed"]
    policy=json.loads(path.read_bytes())
    policy.update(version=4,operational_limits={"min_requests":100,"max_p95_ms":200,"max_error_rate":.01,"min_failover_trials":2,"max_rto_seconds":60,"max_rpo_seconds":10,"min_alert_trials":2},frozen_holdouts={"detector_holdout":detector,"candidate_holdout":candidate})
    path.write_bytes(canonical(policy))
    def check():return verify(bundle,path,digest(path.read_bytes()),REV,IMAGE,"synthetic",NOW)["gates"]
    def replace(gate,report):
        raw=canonical(report);(bundle/(gate+".json")).write_bytes(raw)
        review=next(r for r in reviews if r["statement"]["gate"]==gate)
        review["statement"]["artifact_sha256"]=digest(raw)
        review["signature"]=base64.b64encode(keys[GATES[gate]].sign(canonical(review["statement"]))).decode();write()
    assert check()["exact_ci"]=="invalid_evidence"
    ci=json.loads((bundle/"exact_ci.json").read_bytes())
    for event in ("push","pull_request","main"):ci[event]["jobs"].update(dict.fromkeys(SECURITY_JOBS,"success"))
    replace("exact_ci",ci)
    assert check()["exact_ci"]=="accepted"
    gov=json.loads((bundle/"branch_protection.json").read_bytes())
    gov.update(independent_review_required=True,stale_approvals_dismissed=True,latest_push_approval_required=True)
    replace("branch_protection",gov)
    assert check()["branch_protection"]=="invalid_evidence"
    gov["required_checks"]+=sorted(SECURITY_JOBS);replace("branch_protection",gov)
    assert check()["branch_protection"]=="accepted"
    replace("detector_holdout",det_report);replace("candidate_holdout",cand_report)
    assert check()["detector_holdout"]=="accepted" and check()["candidate_holdout"]=="accepted"
    replace("candidate_holdout",{**cand_report,"mrr":.99})
    assert check()["candidate_holdout"]=="invalid_evidence"
    (bundle/"detector_holdout.dataset.json").write_bytes(b"[]")
    assert check()["detector_holdout"]=="invalid_evidence"


def test_production_cli_defaults_to_current_assurance_policy(tmp_path,monkeypatch,capsys):
    from veriops.production_acceptance import main
    bundle,_,_,_,_,path,digest=fixture(tmp_path)
    args=["veriops.production_acceptance","--bundle",str(bundle),"--policy",str(path),
          "--policy-sha256",digest,"--revision",REV,"--image-sha256",IMAGE,"--environment","synthetic"]
    monkeypatch.setattr("sys.argv",args)
    assert main()==1
    assert json.loads(capsys.readouterr().out)["passed"] is False
    # Legacy verification requires an explicit, visible compatibility decision.
    monkeypatch.setattr("sys.argv",args+["--minimum-policy-version","1"])
    # The test fixture's signatures have a historical validity window, so check
    # compatibility by supplying its deterministic clock to the library API.
    assert verify(bundle,path,digest,REV,IMAGE,"synthetic",NOW,minimum_policy_version=1)["passed"]
    with pytest.raises(ValueError,match="required assurance version"):
        verify(bundle,path,digest,REV,IMAGE,"synthetic",NOW,minimum_policy_version=4)


def test_ci_accepts_explicit_pr_merge_revision_only_for_identical_tree(tmp_path):
    from veriops.production_acceptance import _ci_report,SECURITY_JOBS
    bundle,*_=fixture(tmp_path)
    report=json.loads((bundle/"exact_ci.json").read_bytes())
    for event in ("push","pull_request","main"):
        report[event]["jobs"].update(dict.fromkeys(SECURITY_JOBS,"success"))
    report["pull_request_sha"]="f"*40
    report["pull_request"]["sha"]="f"*40
    _ci_report(canonical(report),REV,security=True)
    report["pull_request"]["tree"]="9"*40
    with pytest.raises(ValueError,match="commit/tree mismatch"):
        _ci_report(canonical(report),REV,security=True)
    report["pull_request"]["tree"]=report["source_tree"]
    report["pull_request"]["sha"]=report["candidate_sha"]
    with pytest.raises(ValueError,match="commit/tree mismatch"):
        _ci_report(canonical(report),REV,security=True)
    report["pull_request"]["sha"]=report["pull_request_sha"]
    report["pull_request"]["jobs"]["image-vulnerability-qa"]="failure"
    with pytest.raises(ValueError,match="not successful"):
        _ci_report(canonical(report),REV,security=True)
