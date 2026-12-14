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
