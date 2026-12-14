import hashlib
import pytest
from veriops.crypto_agility_auditor import analyze_sources
from veriops.assurance_models import digest
REV="a"*40
def scan(source,path="src/app.py"):
    return analyze_sources(REV,[(path,source)])

def test_legacy_and_quantum_are_distinct():
    source="""import hashlib as h
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
h.sha1(b'fixture')
h.md5(b'fixture', usedforsecurity=False)
rsa.generate_private_key(public_exponent=65537,key_size=2048)
jwt.encode({}, key, algorithm="RS256")
jwt.decode(token,key,algorithms=["HS256"],options={"verify_signature":False})
"""
    report=scan(source)
    rows=report["findings"]
    assert {(r["rule_id"],r["classification"]) for r in rows}=={
        ("LEGACY_HASH","LEGACY_SECURITY_REVIEW"),("PUBLIC_KEY_PQC_MIGRATION","QUANTUM_MIGRATION"),
        ("JWT_PQC_MIGRATION","QUANTUM_MIGRATION"),("JWT_SIGNATURE_DISABLED","LEGACY_SECURITY_REVIEW")}
    assert all(r["severity"]=="INFO" for r in rows if r["classification"]=="QUANTUM_MIGRATION")
    for r in rows:
        assert r["source_text_sha256"]==hashlib.sha256(source.encode()).hexdigest()
        assert r["evidence_sha256"]==digest({k:v for k,v in r.items() if k!="evidence_sha256"})
    assert report["artifact_sha256"]==digest({k:v for k,v in report.items() if k!="artifact_sha256"})

def test_comments_and_shadowed_calls_are_not_crypto():
    source="""# hashlib.md5('fixture')
import hashlib
def f(hashlib):
    return hashlib.md5(b'fixture')
description = "jwt.encode(... algorithm='none')"
hashlib.sha256(b'fixture')
"""
    assert scan(source)["findings"]==[]
    assert scan("from hashlib import *\nmd5(data)\n")["unresolved"]
    assert scan("import jwt\njwt.decode(data,key,algorithms=chosen)\n")["unresolved"]
    assert scan("def broken(:\n")["unresolved"]

def test_config_tls_kms_and_jwt_context():
    report=scan("# ssl_protocols TLSv1.0;\nssl_protocols TLSv1.1 TLSv1.3;\nssl_ciphers HIGH:!RC4:3DES;\n","nginx.conf")
    assert {r["algorithm"] for r in report["findings"]}=={"TLSv1.1","3DES"}
    assert scan("ssl_protocols \u0024variable;\n","nginx.conf")["unresolved"]
    kms='resource "aws_kms_key" "fixture" {\n key_spec = "RSA_2048"\n}\n'
    assert scan(kms,"keys.tf")["findings"][0]["classification"]=="QUANTUM_MIGRATION"
    assert scan('key_spec = "RSA_2048"\n',"other.tf")["findings"]==[]
    assert scan("jwt.algorithm=HS256\n","application.properties")["findings"]==[]
    assert scan("jwt.algorithm=none\n","application.properties")["findings"][0]["rule_id"]=="JWT_UNSIGNED"

def test_bounds_and_revision():
    assert not scan("x"*262145)["complete_for_supported_scope"]
    with pytest.raises(ValueError):analyze_sources("HEAD",[])
