import ast
import pytest
from veriops.remediation_guard import verify_scoped
from veriops.security_perimeter import analyze_sources
from veriops.reachability_triage import annotate
from veriops.adversarial_qa import evaluate_bola
from veriops.release_attestation import build,verify_signature
from veriops.production_acceptance import canonical
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

BEFORE="def f(items=[]):\n    items.append(1)\n    return items\n"
AFTER="_veriops_missing = object()\n\ndef f(items=_veriops_missing):\n    if items is _veriops_missing:\n        items = []\n    items.append(1)\n    return items\n"
def test_structural_gate():
    assert verify_scoped(BEFORE,AFTER)["allowed"]
    assert not verify_scoped(BEFORE,AFTER.replace("append(1)","append(2)"))["allowed"]
    assert not verify_scoped(BEFORE,AFTER+"\nprint('unexpected')\n")["allowed"]
    assert not verify_scoped(BEFORE,AFTER.replace("return items","return []"))["allowed"]

def test_perimeter_leads_no_raw_config():
    findings,truncated=analyze_sources([("nginx.conf","ssl_protocols TLSv1.0 TLSv1.2;\nssl_ciphers RC4;\n# ssl_protocols TLSv1.1;\n"),("notes.txt","ssl_protocols TLSv1.1;")])
    assert not truncated
    assert [x["rule_id"] for x in findings]==["TLS_LEGACY","TLS_WEAK_CIPHER"]
    assert findings[0]["line"]==1
    assert "TLSv1.0" not in str(findings)

def test_reachability_never_claims_dead_code():
    items=[("app.py","@app.get('/orders')\ndef route():\n    helper()\n\ndef helper():\n    return 1\n\ndef unknown():\n    return 2\n")]
    graph={"calls":[{"file":"app.py","caller":"route","target_file":"app.py","target_symbol":"helper","evidence":"direct_static_candidate"}]}
    rows=annotate(graph,items,[{"file":"app.py","line":6,"severity":"HIGH"},{"file":"app.py","line":9,"severity":"HIGH"}])
    assert rows[0]["reachability"]["tag"]=="REACHABLE_FROM_ENTRYPOINT"
    assert rows[1]["reachability"]["tag"]=="UNKNOWN"
    assert rows[1]["severity"]=="HIGH"

def test_paired_authorization_requires_positive_control():
    fixture={"owner_context_digest":"a"*64,"foreign_context_digest":"b"*64,"resource_digest":"c"*64,"owner_status":200,"foreign_status":403,"fixture_scope":"synthetic"}
    assert evaluate_bola(fixture)["verdict"]=="DENIAL_OBSERVED"
    assert evaluate_bola({**fixture,"foreign_status":200})["verdict"]=="REVIEW_POTENTIAL_CROSS_TENANT_ACCESS"
    assert evaluate_bola({**fixture,"owner_status":404})["verdict"]=="INCONCLUSIVE_OWNER_CONTROL"
    with pytest.raises(ValueError):evaluate_bola({**fixture,"foreign_context_digest":"a"*64})

def test_evidence_manifest_determinism_and_signature():
    rev="a"*40;reports={"perimeter":{"revision":rev,"findings":[]}}
    report=build(rev,"2026-12-14T12:00:00Z",reports)
    assert report==build(rev,"2026-12-14T12:00:00Z",reports)
    assert report["manifest"]["production_approved"] is False
    key=Ed25519PrivateKey.generate()
    pub=key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
    sig=key.sign(canonical(report["manifest"]))
    assert verify_signature(report["manifest"],sig,pub)
    assert not verify_signature({**report["manifest"],"production_approved":True},sig,pub)
    with pytest.raises(ValueError):build("b"*40,"2026-12-14T12:00:00Z",reports)


def test_original_detector_replay_rejects_tampering():
    from veriops.closed_loop import replay_scoped,valid_scoped_replay
    from veriops.remediation_guard import verify_scoped
    rev="a"*40;patch="b"*64
    proof=replay_scoped("src/fixture.py",BEFORE,AFTER,rev,patch)
    assert proof["passed"] and proof["before_hits"]==1 and proof["after_hits"]==0
    assert valid_scoped_replay(proof,rev,patch)
    assert not valid_scoped_replay({**proof,"after_hits":1},rev,patch)
    assert not valid_scoped_replay(proof,"c"*40,patch)
    assert not valid_scoped_replay(proof,rev,"d"*64)
    assert not verify_scoped(BEFORE,AFTER+"# noqa\n")["allowed"]
    assert not replay_scoped("src/fixture.py",BEFORE,BEFORE,rev,patch)["passed"]

def test_perimeter_recheck_and_report_on_committed_bytes(tmp_path):
    import subprocess
    from veriops.enterprise_lab import run
    from veriops.assurance_models import digest
    def git(*args):
        return subprocess.check_output(["git","-C",str(tmp_path),*args],text=True).strip()
    git("init","-q")
    config=tmp_path/"nginx.conf"
    config.write_text("ssl_protocols TLSv1.0 TLSv1.2;\n")
    git("add",".");git("-c","user.name=QA","-c","user.email=qa@example.invalid","commit","-qm","before")
    before=git("rev-parse","HEAD")
    config.write_text("ssl_protocols TLSv1.2 TLSv1.3;\n")
    git("add",".");git("-c","user.name=QA","-c","user.email=qa@example.invalid","commit","-qm","after")
    after=git("rev-parse","HEAD")
    config.write_text("ssl_protocols TLSv1.0;\n")
    report=run(tmp_path,before,"security-perimeter")
    row=report["findings"][0]
    assert row["confidence"]=="HEURISTIC_UNVERIFIED" and not row["automatic_candidate"]
    evidence=row["evidence"][0]
    assert evidence["artifact_sha256"]==digest({k:v for k,v in evidence.items() if k!="artifact_sha256"})
    replay=run(tmp_path,after,"perimeter-recheck",before)
    assert replay["rechecks"][0]["status"]=="RULE_MATCH_CLEARED"
    assert replay["production_approved"] is False
    bundle=run(tmp_path,after,"assurance-report")
    assert bundle["manifest"]["production_approved"] is False
    assert bundle["reports"]["security_perimeter"]["findings"]==[]

def test_tls_policy_denies_before_socket(tmp_path,monkeypatch):
    import hashlib,json,socket
    from veriops.security_perimeter import inspect_local_tls
    def forbidden(*args,**kwargs):
        pytest.fail("socket created before policy validation")
    monkeypatch.setattr(socket,"socket",forbidden)
    policy=tmp_path/"target.json"
    data={"scope":"approved_loopback_fixture","address":"127.0.0.1","port":8443,"hostname":"localhost"}
    policy.write_text(json.dumps(data))
    monkeypatch.delenv("VERIOPS_ALLOWED_TARGETS",raising=False)
    with pytest.raises(ValueError,match="allowlisted"):
        inspect_local_tls(policy,hashlib.sha256(policy.read_bytes()).hexdigest())
    monkeypatch.setenv("VERIOPS_ALLOWED_TARGETS","127.0.0.1:8443")
    with pytest.raises(ValueError,match="digest"):
        inspect_local_tls(policy,"0"*64)
    data["address"]="192.0.2.1";policy.write_text(json.dumps(data))
    with pytest.raises(ValueError,match="loopback"):
        inspect_local_tls(policy,hashlib.sha256(policy.read_bytes()).hexdigest())


def test_manifest_recomputes_report_contents_and_trusted_signature():
    from veriops.release_attestation import verify_bundle
    rev="a"*40
    reports={"perimeter":{"revision":rev,"findings":[]}}
    export=build(rev,"2026-12-14T12:00:00Z",reports)
    manifest=export["manifest"]
    verified=verify_bundle(manifest,export["sha256"],reports)
    assert verified["integrity_verified"] is True and verified["signature_verified"] is False
    assert verified["production_approved"] is False
    key=Ed25519PrivateKey.generate()
    pub=key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
    sig=key.sign(canonical(manifest))
    assert verify_bundle(manifest,export["sha256"],reports,signature=sig,public_key=pub)["signature_verified"]
    with pytest.raises(ValueError,match="integrity"):
        verify_bundle(manifest,export["sha256"],{"perimeter":{"revision":rev,"findings":[{"rule_id":"changed"}]}})
    with pytest.raises(ValueError,match="integrity"):
        verify_bundle({**manifest,"production_approved":True},export["sha256"],reports)
    with pytest.raises(ValueError,match="signature"):
        verify_bundle(manifest,export["sha256"],reports,signature=bytes(64),public_key=pub)
    with pytest.raises(ValueError,match="Unredacted"):
        verify_bundle(manifest,export["sha256"],{"perimeter":{"revision":rev,"password":"synthetic-placeholder"}})

def test_static_performance_budget_rejects_incomplete_and_regressed_samples():
    from veriops.performance_profile import compare_profiles
    from veriops.assurance_models import digest
    def profile(revision,times,files=10,skipped=0):
        return {"revision":revision,"platform":"Linux-x86_64","samples":[{"wall_ms":v,"files":files,"skipped":skipped} for v in times]}
    before=profile("a"*40,[300,100,102,104,106])
    after=profile("b"*40,[300,110,112,114,116])
    result=compare_profiles(before,after,max_regression_pct=10,absolute_slack_ms=0)
    assert result["status"]=="WITHIN_OBSERVED_BUDGET"
    assert result["production_approved"] is False
    assert result["artifact_sha256"]==digest({k:v for k,v in result.items() if k!="artifact_sha256"})
    assert compare_profiles(before,profile("b"*40,[300,100,100,100,200]),max_regression_pct=10,absolute_slack_ms=0)["status"]=="OBSERVED_BUDGET_EXCEEDED"
    for bad in (profile("b"*40,[1,2]),profile("b"*40,[1,2,3,4,5],skipped=1),profile("b"*40,[1,2,3,4,5],files=11),profile("b"*40,[1,2,3,4,float("nan")])):
        with pytest.raises(ValueError):compare_profiles(before,bad)
    with pytest.raises(ValueError):compare_profiles(before,after,max_regression_pct=-1)

def test_contract_loader_rejects_duplicate_and_removed_request_fields():
    from veriops.contract_compatibility import parse,compare
    with pytest.raises(ValueError,match="Duplicate"):
        parse('openapi: "3.0.0"\npaths: {}\npaths: {}\n')
    def spec(properties):
        return {"openapi":"3.0.0","paths":{"/orders":{"post":{"requestBody":{"content":{"application/json":{"schema":{"type":"object","properties":properties}}}},"responses":{"200":{"description":"ok"}}}}}}
    old=spec({"name":{"type":"string"},"note":{"type":"string"}})
    new=spec({"name":{"type":"string"}})
    assert any(row["rule_id"]=="CONTRACT_PROPERTY" and "/request/" in row["location"] for row in compare(old,new)["findings"])
