"""Versioned, offline runtime-defense contracts.

These models describe review evidence and signed desired policy. Validation
does not deploy a policy, execute a probe, establish source truth, or certify
SLSA conformance. Trust keys and anti-rollback generation state must be
provided by the independently controlled enforcement adapter.
"""
from __future__ import annotations

import json
import re
from hashlib import sha256
from ipaddress import ip_address
from pathlib import PurePosixPath
from typing import Annotated, Literal, Union

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, ValidationError, field_validator, model_validator
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

Digest = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$", min_length=64, max_length=64)]
Revision = Annotated[str, StringConstraints(pattern=r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")]
Identifier = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,95}$", max_length=96)]
Signature = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{128}$", min_length=128, max_length=128)]
BoundedInt = Annotated[int, Field(ge=0, le=2**53-1)]
PositiveInt = Annotated[int, Field(ge=1, le=2**53-1)]
Port = Annotated[int, Field(ge=1, le=65535)]
PathText = Annotated[str, StringConstraints(min_length=1, max_length=512)]
RouteText = Annotated[str, StringConstraints(pattern=r"^/[A-Za-z0-9_./-]{0,199}$")]
EvidenceKind = Literal["ASTNodeRef", "CrossLayerLineageTrace", "TLSHandshakeProof",
    "HTTPAttackReplay", "SyscallBehavioralDiff", "MigrationCompatibilityProof", "TestRunArtifact"]
Purpose = Literal["file_invariants", "behavioral_twin", "virtual_patch",
    "agent_tool_policy", "incident_test", "release_attestation"]
MAX_WIRE_BYTES = 256 * 1024
MAX_LIFETIME_SECONDS = 86400

class ContractError(ValueError):
    """Invalid or untrusted runtime contract."""

class Contract(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", frozen=True)

class RuntimeScope(Contract):
    revision: Revision
    deployment_id: Identifier
    service_id: Identifier
    tenant_id: Identifier

class EvidenceArtifact(Contract):
    # This is an artifact reference, not an assertion that the artifact exists
    # or that its contents establish runtime truth.
    kind: EvidenceKind
    artifact_sha256: Digest
    probe_id: Identifier
    revision: Revision

class RuntimeFinding(Contract):
    schema_version: Literal[1] = 1
    scope: RuntimeScope
    finding_id: Digest
    rule_id: Identifier
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    confidence: Literal["DETERMINISTIC", "HEURISTIC_UNVERIFIED"]
    status: Literal["DETECTED"] = "DETECTED"
    evidence: Annotated[tuple[EvidenceArtifact, ...], Field(min_length=1, max_length=64)]
    automatic_candidate: Literal[False] = False
    production_approved: Literal[False] = False

    @model_validator(mode="after")
    def bound_evidence(self):
        if any(item.revision != self.scope.revision for item in self.evidence):
            raise ValueError("Evidence revision mismatch")
        identities = {(item.kind, item.probe_id, item.artifact_sha256) for item in self.evidence}
        if len(identities) != len(self.evidence):
            raise ValueError("Duplicate evidence reference")
        body = self.model_dump(mode="json", exclude={"finding_id"})
        if sha256(canonical(body)).hexdigest() != self.finding_id:
            raise ValueError("Finding identity mismatch")
        return self

def exact_path(value: str) -> str:
    # Exact normalized POSIX paths only. No traversal, glob, shell or
    # alternate separator semantics. Kernel adapters must resolve mounts,
    # symlinks and namespaces independently; a string is not a file identity.
    if (not re.fullmatch(r"/[A-Za-z0-9_./-]{1,511}", value)
            or any(part in {"", ".", ".."} for part in value.split("/")[1:])
            or str(PurePosixPath(value)) != value):
        raise ValueError("Exact normalized absolute path required")
    return value

def unique(values: tuple) -> tuple:
    if len(set(values)) != len(values):
        raise ValueError("Duplicate policy entry")
    return values

class NetworkEndpoint(Contract):
    host: Annotated[str, StringConstraints(min_length=1, max_length=253)]
    port: Port
    protocol: Literal["tcp", "udp"]

    @field_validator("host")
    @classmethod
    def host_identity(cls, value: str) -> str:
        try:
            parsed = ip_address(value)
        except ValueError:
            labels = value.split(".")
            if (len(labels) < 2 or value.lower() != value
                    or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", x) for x in labels)
                    or all(x.isdigit() for x in labels)):
                raise ValueError("Exact lowercase DNS name or canonical IP required")
        else:
            if str(parsed) != value or "%" in value:
                raise ValueError("Canonical IP required")
        return value

class FileInvariantSpec(Contract):
    kind: Literal["file_invariants"] = "file_invariants"
    source_path: PathText
    source_sha256: Digest
    invariant_ids: Annotated[tuple[Identifier, ...], Field(min_length=1, max_length=128)]

    @field_validator("source_path")
    @classmethod
    def source_location(cls, value: str) -> str:
        if (value.startswith("/") or not re.fullmatch(r"[A-Za-z0-9_./-]+", value)
                or any(x in {"", ".", ".."} for x in value.split("/"))):
            raise ValueError("Normalized repository-relative path required")
        return value

    @field_validator("invariant_ids")
    @classmethod
    def no_duplicates(cls, values):
        return unique(values)

class BehavioralTwinManifest(Contract):
    kind: Literal["behavioral_twin"] = "behavioral_twin"
    default_action: Literal["deny"] = "deny"
    outbound: Annotated[tuple[NetworkEndpoint, ...], Field(max_length=256)] = ()
    read_paths: Annotated[tuple[PathText, ...], Field(max_length=256)] = ()
    write_paths: Annotated[tuple[PathText, ...], Field(max_length=256)] = ()
    executable_paths: Annotated[tuple[PathText, ...], Field(max_length=64)] = ()

    @field_validator("read_paths", "write_paths", "executable_paths")
    @classmethod
    def paths(cls, values):
        return unique(tuple(exact_path(value) for value in values))

    @field_validator("outbound")
    @classmethod
    def endpoints(cls, values):
        return unique(values)

class VirtualPatchRule(Contract):
    kind: Literal["virtual_patch"] = "virtual_patch"
    finding_id: Digest
    evidence_sha256: Digest
    method: Literal["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]
    route: RouteText
    action: Literal["deny_exact_route"] = "deny_exact_route"
    # This intentionally cannot express arbitrary executable gateway code or
    # attacker payload signatures. Enforcement is a separately reviewed adapter.
    @field_validator("route")
    @classmethod
    def exact_route(cls, value: str) -> str:
        if value != "/" and any(part in {"", ".", ".."} for part in value.split("/")[1:]):
            raise ValueError("Exact normalized route required")
        return value

class ToolPermission(Contract):
    role: Identifier
    tool: Identifier
    max_records: BoundedInt
    max_amount_minor: BoundedInt
    approval_over_records: BoundedInt
    approval_over_amount_minor: BoundedInt

    @model_validator(mode="after")
    def thresholds(self):
        if self.approval_over_records > self.max_records or self.approval_over_amount_minor > self.max_amount_minor:
            raise ValueError("Approval thresholds exceed hard limits")
        return self

class AgentToolPolicy(Contract):
    kind: Literal["agent_tool_policy"] = "agent_tool_policy"
    default_action: Literal["deny"] = "deny"
    require_tenant_match: Literal[True] = True
    permissions: Annotated[tuple[ToolPermission, ...], Field(max_length=256)] = ()

    @field_validator("permissions")
    @classmethod
    def distinct_permissions(cls, values):
        if len({(row.role, row.tool) for row in values}) != len(values):
            raise ValueError("Ambiguous tool permission")
        return values

class SynthesizedIncidentTest(Contract):
    kind: Literal["incident_test"] = "incident_test"
    sanitized_trace_sha256: Digest
    source_ast_sha256: Digest
    fixture_sha256: Digest
    original_probe_id: Identifier
    fixture_scope: Literal["synthetic"] = "synthetic"
    # No incident payloads, secrets, source code or executable commands.

class SLSAReleaseAttestation(Contract):
    kind: Literal["release_attestation"] = "release_attestation"
    subject_sha256: Digest
    sbom_sha256: Digest
    behavioral_manifest_sha256: Digest
    verification_bundle_sha256: Digest
    # Contract for reviewed references only; a separate signed provenance
    # producer must create and verify actual in-toto/SLSA statements.
    production_approved: Literal[False] = False

Payload = Annotated[Union[FileInvariantSpec, BehavioralTwinManifest, VirtualPatchRule,
    AgentToolPolicy, SynthesizedIncidentTest, SLSAReleaseAttestation], Field(discriminator="kind")]

class PolicyDocument(Contract):
    schema_version: Literal[1] = 1
    key_id: Identifier
    policy_id: Identifier
    generation: PositiveInt
    issued_at: BoundedInt
    expires_at: BoundedInt
    scope: RuntimeScope
    payload: Payload

    @model_validator(mode="after")
    def valid_lifetime(self):
        if not 0 < self.expires_at - self.issued_at <= MAX_LIFETIME_SECONDS:
            raise ValueError("Bounded positive policy lifetime required")
        return self

class SignedPolicy(Contract):
    document: PolicyDocument
    document_sha256: Digest
    signature_hex: Signature

class TrustedSigner(Contract):
    key_id: Identifier
    public_key_hex: Digest
    purpose: Purpose
    deployment_id: Identifier
    service_id: Identifier
    tenant_id: Identifier

def canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")

def signing_bytes(document: PolicyDocument) -> bytes:
    return b"VeriOps/runtime-policy/v1\x00" + canonical(document.model_dump(mode="json"))

def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ContractError("Duplicate JSON key")
        result[key] = value
    return result

def _invalid_constant(value):
    raise ContractError("Non-finite JSON constant")

def decode_signed_policy(raw: bytes) -> SignedPolicy:
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_WIRE_BYTES:
        raise ContractError("Bounded policy bytes required")
    try:
        json.loads(raw, object_pairs_hook=_unique_object, parse_constant=_invalid_constant)
        return SignedPolicy.model_validate_json(raw)
    except (ValueError, TypeError, RecursionError, UnicodeError) as exc:
        raise ContractError("Invalid signed policy document") from exc

def verify_signed_policy(raw: bytes, *, signer: TrustedSigner, expected_scope: RuntimeScope,
                         expected_policy_id: str, expected_purpose: Purpose,
                         minimum_generation: int, now: int) -> PolicyDocument:
    """Verify a policy against trusted context supplied by the caller.

    The caller must persist the accepted generation/digest atomically and
    enforce replay protection on individual requests. This function does not
    advance durable state or authorize a live deployment.
    """
    if type(minimum_generation) is not int or minimum_generation < 1 or type(now) is not int or now < 0:
        raise ContractError("Trusted generation and clock required")
    if not isinstance(signer, TrustedSigner) or not isinstance(expected_scope, RuntimeScope):
        raise ContractError("Trusted signer and scope required")
    envelope = decode_signed_policy(raw)
    doc = envelope.document
    if (doc.key_id != signer.key_id or doc.policy_id != expected_policy_id
            or doc.scope != expected_scope or doc.payload.kind != expected_purpose
            or signer.purpose != expected_purpose
            or (signer.deployment_id, signer.service_id, signer.tenant_id)
            != (doc.scope.deployment_id, doc.scope.service_id, doc.scope.tenant_id)):
        raise ContractError("Policy identity, signer purpose or scope mismatch")
    if doc.generation < minimum_generation or not doc.issued_at <= now < doc.expires_at:
        raise ContractError("Stale, future or expired policy")
    message = signing_bytes(doc)
    if sha256(message).hexdigest() != envelope.document_sha256:
        raise ContractError("Policy digest mismatch")
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(signer.public_key_hex)).verify(
            bytes.fromhex(envelope.signature_hex), message)
    except (InvalidSignature, ValueError) as exc:
        raise ContractError("Invalid policy signature") from exc
    return doc

def contract_schema() -> dict:
    """Generate the authoritative JSON Schema from the typed Python models."""
    from pydantic.json_schema import models_json_schema
    _, schema = models_json_schema(
        [(model, "validation") for model in (SignedPolicy, RuntimeFinding, TrustedSigner)],
        title="VeriOps runtime contracts v1",
    )
    return {"$schema": "https://json-schema.org/draft/2020-12/schema",
            **schema, "oneOf": [{"$ref": "#/$defs/SignedPolicy"},
                                {"$ref": "#/$defs/RuntimeFinding"},
                                {"$ref": "#/$defs/TrustedSigner"}]}

if __name__ == "__main__":
    print(json.dumps(contract_schema(), sort_keys=True, indent=2))
