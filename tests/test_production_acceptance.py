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
            report={"revision":REV,**{event:{"sha":REV,"run_ids":[i+1],"jobs":dict.fromkeys(REQUIRED_JOBS,"success")} for i,event in enumerate(("push","pull_request","main"))}}
        if gate in {"detector_holdout","candidate_holdout"}:report={"passed":True,"gates":{"sample":True},"dataset_sha256":"c"*64}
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
