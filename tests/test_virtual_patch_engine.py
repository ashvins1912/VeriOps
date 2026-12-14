"""Synthetic signature and lifecycle regression tests, with no live gateway."""
from hashlib import sha256

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from veriops.runtime_contracts import (
    ContractError, EvidenceArtifact, PolicyDocument, RuntimeFinding, RuntimeScope,
    SignedPolicy, TrustedSigner, VirtualPatchRule, canonical, signing_bytes,
)
from veriops.virtual_patch_engine import PatchState, activate, revoke, simulate


@pytest.fixture
def candidate():
    scope = RuntimeScope(revision="a"*40, deployment_id="synthetic", service_id="api", tenant_id="qa")
    replay = "b"*64
    evidence = EvidenceArtifact(kind="HTTPAttackReplay", artifact_sha256=replay,
                                probe_id="fixture", revision=scope.revision)
    finding = RuntimeFinding.model_construct(
        schema_version=1, scope=scope, finding_id="0"*64, rule_id="rule",
        severity="HIGH", confidence="DETERMINISTIC", status="DETECTED",
        evidence=(evidence,), automatic_candidate=False, production_approved=False,
    )
    body = finding.model_dump(mode="json", exclude={"finding_id"})
    finding = RuntimeFinding.model_validate({**finding.model_dump(),
        "finding_id": sha256(canonical(body)).hexdigest()})
    key = Ed25519PrivateKey.from_private_bytes(b"\x01"*32)
    signer = TrustedSigner(key_id="test-key", public_key_hex=key.public_key().public_bytes(
        Encoding.Raw, PublicFormat.Raw).hex(), purpose="virtual_patch",
        deployment_id=scope.deployment_id, service_id=scope.service_id, tenant_id=scope.tenant_id)
    rule = VirtualPatchRule(finding_id=finding.finding_id, evidence_sha256=replay,
                            method="POST", route="/fixture/item")
    doc = PolicyDocument(key_id=signer.key_id, policy_id="patch", generation=1,
                         issued_at=100, expires_at=200, scope=scope, payload=rule)
    def signed(document):
        raw = signing_bytes(document)
        return SignedPolicy(document=document, document_sha256=sha256(raw).hexdigest(),
                            signature_hex=key.sign(raw).hex()).model_dump_json().encode()
    state = PatchState(scope, "patch")
    return state, doc, signed, dict(signer=signer, reviewed_finding=finding,
                                     reviewed_replay_sha256=replay, expected_generation=0, now=110)


def test_exact_scope_method_expiry_and_revocation(candidate):
    state, doc, signed, args = candidate
    assert simulate(state, scope=state.scope, method="POST", route="/fixture/item", now=110) == "INACTIVE"
    updated = activate(state, signed(doc), **args)
    assert state.generation == 0 and updated.generation == 1
    def decision(method="POST", route="/fixture/item", now=110, scope=state.scope):
        return simulate(updated, scope=scope, method=method, route=route, now=now)
    assert decision() == "WOULD_DENY"
    assert decision(method="GET") == "NO_MATCH"
    assert decision(route="/fixture/item/other") == "NO_MATCH"
    assert decision(scope=state.scope.model_copy(update={"tenant_id": "other"})) == "SCOPE_MISMATCH"
    assert decision(now=200) == "EXPIRED"
    revoked = revoke(updated, expected_generation=1)
    assert revoked.active is None and revoked.generation == 1
    assert simulate(revoked, scope=state.scope, method="POST", route="/fixture/item", now=110) == "INACTIVE"
    with pytest.raises(ContractError):
        activate(revoked, signed(doc), **{**args, "expected_generation": 1})
    renewed = activate(revoked, signed(doc.model_copy(update={"generation": 2})),
                       **{**args, "expected_generation": 1})
    assert renewed.generation == 2


@pytest.mark.parametrize("change", [
    {"reviewed_replay_sha256": "c"*64}, {"expected_generation": 1}, {"now": 99}, {"now": 200},
])
def test_untrusted_or_stale_reference_rejected(candidate, change):
    state, doc, signed, args = candidate
    with pytest.raises(ContractError):
        activate(state, signed(doc), **{**args, **change})


def test_tampered_signature_and_cross_scope_rejected(candidate):
    state, doc, signed, args = candidate
    import json
    envelope = json.loads(signed(doc))
    envelope["signature_hex"] = "0"*128
    with pytest.raises(ContractError):
        activate(state, json.dumps(envelope).encode(), **args)
    other = doc.model_copy(update={"scope": state.scope.model_copy(update={"tenant_id": "other"})})
    with pytest.raises(ContractError):
        activate(state, signed(other), **args)
    with pytest.raises(ContractError):
        revoke(state, expected_generation=1)


def test_unvalidated_finding_models_fail_closed(candidate):
    state, doc, signed, args = candidate
    finding = args["reviewed_finding"]
    # These copies retain the old finding ID but silently bypass model validators.
    invalid = (
        finding.model_copy(update={"rule_id": "changed"}),
        finding.model_copy(update={"severity": "CRITICAL"}),
        finding.model_copy(update={"production_approved": True}),
        finding.model_copy(update={"evidence": (finding.evidence[0].model_copy(
            update={"revision": "c"*40}),)}),
        finding.model_copy(update={"evidence": finding.evidence * 2}),
    )
    for altered in invalid:
        with pytest.raises(ContractError):
            activate(state, signed(doc), **{**args, "reviewed_finding": altered})
    assert state.generation == 0 and state.active is None
    assert activate(state, signed(doc), **args).generation == 1
