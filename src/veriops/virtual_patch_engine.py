"""Offline desired-state lifecycle for reviewed exact-route virtual patches.

No gateway, sockets, live deployment or durable state mutation. The trusted
caller must authenticate reviewers, independently verify artifact bytes,
persist generations atomically, and handle expiry/revocation before adapting
any policy to a real enforcement layer.
"""
from dataclasses import dataclass, replace
from typing import Literal

from .runtime_contracts import (
    ContractError, PolicyDocument, RuntimeFinding, RuntimeScope,
    MAX_WIRE_BYTES,
    TrustedSigner, VirtualPatchRule, verify_signed_policy,
)

Decision = Literal["WOULD_DENY", "NO_MATCH", "INACTIVE", "EXPIRED", "SCOPE_MISMATCH"]


@dataclass(frozen=True)
class PatchState:
    scope: RuntimeScope
    policy_id: str
    generation: int = 0
    active: PolicyDocument | None = None

    def __post_init__(self):
        if not isinstance(self.scope, RuntimeScope) or not self.policy_id:
            raise ContractError("Trusted scope and policy identity required")
        if type(self.generation) is not int or self.generation < 0:
            raise ContractError("Invalid generation")
        if self.active is not None and (
            not isinstance(self.active.payload, VirtualPatchRule)
            or self.active.scope != self.scope
            or self.active.policy_id != self.policy_id
            or self.active.generation != self.generation
        ):
            raise ContractError("Inconsistent patch state")


def activate(
    state: PatchState, raw: bytes, *, signer: TrustedSigner,
    reviewed_finding: RuntimeFinding, reviewed_replay_sha256: str,
    expected_generation: int, now: int,
) -> PatchState:
    """Advance desired state only after signed scope and reviewed reference checks.

    A caller-provided reviewed replay reference is not proof of artifact
    authenticity or independent review. This function never deploys a patch.
    """
    if type(expected_generation) is not int or expected_generation != state.generation:
        raise ContractError("Generation conflict")
    doc = verify_signed_policy(
        raw, signer=signer, expected_scope=state.scope,
        expected_policy_id=state.policy_id, expected_purpose="virtual_patch",
        minimum_generation=state.generation + 1, now=now,
    )
    rule = doc.payload
    if not isinstance(rule, VirtualPatchRule):
        raise ContractError("Expected exact-route patch")
    # Frozen Pydantic models can still be constructed or copied without
    # validation. Reparse bounded wire bytes before trusting the finding ID,
    # nested evidence revisions, or severity/confidence fields.
    if type(reviewed_finding) is not RuntimeFinding:
        raise ContractError("Reviewed finding model required")
    try:
        finding_bytes = reviewed_finding.model_dump_json(warnings="error").encode("utf-8")
        if not 0 < len(finding_bytes) <= MAX_WIRE_BYTES:
            raise ValueError("Finding exceeds budget")
        reviewed_finding = RuntimeFinding.model_validate_json(finding_bytes)
    except (ValueError, TypeError, AttributeError, RecursionError, UnicodeError) as exc:
        raise ContractError("Invalid reviewed finding") from exc
    if (
        reviewed_finding.scope != state.scope
        or reviewed_finding.confidence != "DETERMINISTIC"
        or reviewed_finding.severity not in ("HIGH", "CRITICAL")
        or reviewed_finding.finding_id != rule.finding_id
        or reviewed_replay_sha256 != rule.evidence_sha256
        or not any(
            item.kind == "HTTPAttackReplay"
            and item.artifact_sha256 == reviewed_replay_sha256
            for item in reviewed_finding.evidence
        )
    ):
        raise ContractError("Reviewed deterministic replay reference mismatch")
    return replace(state, generation=doc.generation, active=doc)


def revoke(state: PatchState, *, expected_generation: int) -> PatchState:
    """Local trusted-caller transition; retain generation tombstone."""
    if type(expected_generation) is not int or expected_generation != state.generation:
        raise ContractError("Generation conflict")
    return replace(state, active=None)


def simulate(state: PatchState, *, scope: RuntimeScope, method: str,
             route: str, now: int) -> Decision:
    """Exact synthetic comparison; no request parsing or enforcement.

    NO_MATCH is not an authorization decision. Real adapters must resolve
    canonical route identity and separately enforce baseline authorization.
    """
    if type(now) is not int or now < 0:
        raise ContractError("Trusted clock required")
    if scope != state.scope:
        return "SCOPE_MISMATCH"
    doc = state.active
    if doc is None:
        return "INACTIVE"
    if not doc.issued_at <= now < doc.expires_at:
        return "EXPIRED"
    rule = doc.payload
    return "WOULD_DENY" if (method, route) == (rule.method, rule.route) else "NO_MATCH"
