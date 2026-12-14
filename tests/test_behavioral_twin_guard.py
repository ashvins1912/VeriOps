from hashlib import sha256
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from veriops.runtime_contracts import BehavioralTwinManifest,NetworkEndpoint,RuntimeScope,TrustedSigner,PolicyDocument,SignedPolicy,signing_bytes
from veriops.behavioral_twin_guard import evaluate
from veriops.assurance_models import digest

@pytest.fixture
def signed():
    k=Ed25519PrivateKey.generate()
    scope=RuntimeScope(revision="a"*40,deployment_id="qa",service_id="orders",tenant_id="tenant")
    signer=TrustedSigner(key_id="review",public_key_hex=k.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw).hex(),purpose="behavioral_twin",deployment_id="qa",service_id="orders",tenant_id="tenant")
    policy=BehavioralTwinManifest(read_paths=("/app/config.json",),outbound=(NetworkEndpoint(host="192.0.2.10",port=443,protocol="tcp"),NetworkEndpoint(host="example.invalid",port=8443,protocol="tcp")))
    doc=PolicyDocument(key_id="review",policy_id="twin",generation=1,issued_at=100,expires_at=200,scope=scope,payload=policy)
    message=signing_bytes(doc)
    raw=SignedPolicy(document=doc,document_sha256=sha256(message).hexdigest(),signature_hex=k.sign(message).hex()).model_dump_json().encode()
    return raw,{"signer":signer,"scope":scope,"policy_id":"twin","minimum_generation":1,"now":150,"expected_namespace":"ns-1","expected_container":"container-1","expected_observation_count":5}

def event(seq,op,**extra):
    return {"fixture_scope":"synthetic","namespace":"ns-1","container":"container-1","sequence":seq,"operation":op,**extra}

def test_signed_twin_default_deny_and_unknown(signed):
    raw,kw=signed
    cases=[event(1,"read",path="/app/config.json",identity_verified=True),
           event(2,"exec",path="/bin/sh",identity_verified=True),
           event(3,"connect",ip="192.0.2.10",port=443,protocol="tcp"),
           event(4,"connect",ip="192.0.2.11",port=8443,protocol="tcp"),
           event(6,"write",path="/app/data",identity_verified=False)]
    r=evaluate(raw,cases,**kw)
    assert [x["verdict"] for x in r["observations"]]==["WITHIN_DECLARED_POLICY","BEHAVIORAL_DRIFT_REVIEW","WITHIN_DECLARED_POLICY","UNKNOWN_DNS_BINDING","UNKNOWN_IDENTITY"]
    assert not r["complete_for_supported_scope"] and not r["production_approved"]
    assert all(not x["automatic_isolation"] for x in r["observations"])
    assert r["artifact_sha256"]==digest({k:v for k,v in r.items() if k!="artifact_sha256"})
    assert not evaluate(raw,cases[:3],**kw)["complete_for_supported_scope"]
    assert evaluate(raw,cases[:3],**{**kw,"expected_observation_count":3})["complete_for_supported_scope"]
    for bad in ([{**cases[0],"namespace":"wrong"}],[cases[0],cases[0]],[{**cases[0],"path":"/app/../secret"}],[{**cases[0],"sequence":True}],cases*201):
        with pytest.raises(ValueError):evaluate(raw,bad,**kw)
    with pytest.raises(ValueError):evaluate(raw,cases,**{**kw,"now":200})
    with pytest.raises(ValueError):evaluate(raw[:-2]+b'xx',cases,**kw)
