"""Runtime contract negative controls. No target code or network executes."""
import json
from hashlib import sha256
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from jsonschema import Draft202012Validator
from pydantic import ValidationError
from veriops.runtime_contracts import (
    AgentToolPolicy, BehavioralTwinManifest, ContractError, EvidenceArtifact,
    FileInvariantSpec, NetworkEndpoint, PolicyDocument, RuntimeFinding,
    RuntimeScope, SignedPolicy, SLSAReleaseAttestation, SynthesizedIncidentTest,
    ToolPermission, TrustedSigner, VirtualPatchRule, canonical, contract_schema,
    decode_signed_policy, signing_bytes, verify_signed_policy,
)

REV="a"*40
HASH="b"*64
SCOPE=RuntimeScope(revision=REV,deployment_id="qa",service_id="orders",tenant_id="tenant-1")

@pytest.fixture
def keys():
    private=Ed25519PrivateKey.generate()
    pub=private.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw).hex()
    signer=TrustedSigner(key_id="test-key",public_key_hex=pub,purpose="agent_tool_policy",
        deployment_id="qa",service_id="orders",tenant_id="tenant-1")
    return private,signer

def signed(private,payload=None,**patch):
    document=PolicyDocument(**{
        "key_id":"test-key","policy_id":"orders-tools","generation":3,
        "issued_at":100,"expires_at":200,"scope":SCOPE,
        "payload":payload or AgentToolPolicy(permissions=(
            ToolPermission(role="qa",tool="read_orders",max_records=5,max_amount_minor=0,
                approval_over_records=3,approval_over_amount_minor=0),
        )),**patch})
    message=signing_bytes(document)
    return SignedPolicy(document=document,document_sha256=sha256(message).hexdigest(),
        signature_hex=private.sign(message).hex())

def verify(envelope,signer,**patch):
    return verify_signed_policy(envelope.model_dump_json().encode(),**{
        "signer":signer,"expected_scope":SCOPE,"expected_policy_id":"orders-tools",
        "expected_purpose":"agent_tool_policy","minimum_generation":3,"now":150,**patch})

def test_signed_policy_and_schema(keys):
    private,signer=keys
    envelope=signed(private)
    assert verify(envelope,signer)==envelope.document
    schema=contract_schema()
    Draft202012Validator.check_schema(schema)
    validator=Draft202012Validator(schema)
    validator.validate(envelope.model_dump(mode="json"))
    validator.validate(signer.model_dump(mode="json"))
    assert decode_signed_policy(envelope.model_dump_json().encode())==envelope

@pytest.mark.parametrize("patch",[
    {"minimum_generation":4},{"now":99},{"now":200},
    {"expected_policy_id":"other"},{"expected_purpose":"behavioral_twin"},
    {"expected_scope":RuntimeScope(revision="c"*40,deployment_id="qa",service_id="orders",tenant_id="tenant-1")},
    {"expected_scope":RuntimeScope(revision=REV,deployment_id="qa",service_id="orders",tenant_id="tenant-2")},
    {"minimum_generation":True},{"now":True},
])
def test_signature_context_negative_controls(keys,patch):
    private,signer=keys
    with pytest.raises(ContractError):verify(signed(private),signer,**patch)

def test_untrusted_key_and_tampered_document(keys):
    private,signer=keys
    envelope=signed(private)
    wrong=Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.Raw,PublicFormat.Raw).hex()
    for replacement in ({"public_key_hex":wrong},{"purpose":"behavioral_twin"},{"service_id":"other"}):
        with pytest.raises(ContractError):verify(envelope,signer.model_copy(update=replacement))
    altered=envelope.document.model_copy(update={"generation":4})
    with pytest.raises(ContractError):verify(envelope.model_copy(update={"document":altered}),signer)
    altered_digest=sha256(signing_bytes(altered)).hexdigest()
    with pytest.raises(ContractError):verify(envelope.model_copy(update={"document":altered,"document_sha256":altered_digest}),signer)

def test_strict_decoding_and_lifetime(keys):
    private,signer=keys
    raw=signed(private).model_dump_json().encode()
    for bad in (b'{"document":{},"document":{}}',b'{"x":NaN}',b'[]',b" "*262145):
        with pytest.raises(ContractError):decode_signed_policy(bad)
    changed=json.loads(raw)
    changed["document"]["generation"]=True
    with pytest.raises(ContractError):decode_signed_policy(json.dumps(changed).encode())
    for patch in ({"expires_at":100},{"expires_at":100+86401},{"generation":0}):
        with pytest.raises(ValidationError):signed(private,**patch)

def test_default_deny_and_bounded_permissions():
    twin=BehavioralTwinManifest()
    assert twin.default_action=="deny" and twin.executable_paths==() and twin.outbound==()
    assert AgentToolPolicy().permissions==()
    valid=NetworkEndpoint(host="api.example.invalid",port=443,protocol="tcp")
    assert BehavioralTwinManifest(outbound=(valid,),read_paths=("/app/config.json",)).read_paths==("/app/config.json",)
    for path in ("/app/../secret","/app//file","/app/*","/app/./file","relative"):
        with pytest.raises(ValidationError):BehavioralTwinManifest(read_paths=(path,))
    for host in ("*.example.invalid","HTTP://example.invalid","127.000.0.1","example.invalid."):
        with pytest.raises(ValidationError):NetworkEndpoint(host=host,port=443,protocol="tcp")
    with pytest.raises(ValidationError):BehavioralTwinManifest(outbound=(valid,valid))
    with pytest.raises(ValidationError):ToolPermission(role="qa",tool="read",max_records=1,max_amount_minor=0,approval_over_records=2,approval_over_amount_minor=0)
    row=ToolPermission(role="qa",tool="read",max_records=1,max_amount_minor=0,approval_over_records=0,approval_over_amount_minor=0)
    with pytest.raises(ValidationError):AgentToolPolicy(permissions=(row,row))
    with pytest.raises(ValidationError):AgentToolPolicy(require_tenant_match=False)

def test_all_payloads_and_evidence_identity(keys):
    private,_=keys
    payloads=(FileInvariantSpec(source_path="src/app.py",source_sha256=HASH,invariant_ids=("auth-required",)),
        BehavioralTwinManifest(),VirtualPatchRule(finding_id=HASH,evidence_sha256=HASH,method="GET",route="/orders"),
        AgentToolPolicy(),SynthesizedIncidentTest(sanitized_trace_sha256=HASH,source_ast_sha256=HASH,fixture_sha256=HASH,original_probe_id="test"),
        SLSAReleaseAttestation(subject_sha256=HASH,sbom_sha256=HASH,behavioral_manifest_sha256=HASH,verification_bundle_sha256=HASH))
    validator=Draft202012Validator(contract_schema())
    for payload in payloads:
        envelope=signed(private,payload)
        validator.validate(envelope.model_dump(mode="json"))
        assert decode_signed_policy(envelope.model_dump_json().encode()).document.payload==payload
    evidence=EvidenceArtifact(kind="ASTNodeRef",artifact_sha256=HASH,probe_id="probe",revision=REV)
    body={"schema_version":1,"scope":SCOPE.model_dump(mode="json"),"rule_id":"review",
        "severity":"HIGH","confidence":"HEURISTIC_UNVERIFIED","status":"DETECTED",
        "evidence":[evidence.model_dump(mode="json")],"automatic_candidate":False,"production_approved":False}
    finding_id=sha256(canonical(body)).hexdigest()
    finding=RuntimeFinding.model_validate_json(json.dumps({**body,"finding_id":finding_id}))
    validator.validate(finding.model_dump(mode="json"))
    with pytest.raises(ValidationError):RuntimeFinding.model_validate_json(json.dumps({**body,"finding_id":finding_id,"rule_id":"changed"}))
    with pytest.raises(ValidationError):RuntimeFinding.model_validate_json(json.dumps({**body,"finding_id":finding_id,"automatic_candidate":True}))
    with pytest.raises(ValidationError):VirtualPatchRule(finding_id=HASH,evidence_sha256=HASH,method="GET",route="/../orders")
