"""Offline verification of paired authorization observations from approved fixtures.

This module does not send requests, discover targets, accept credentials, or
generate attack payloads. Status-only observations are not runtime proof unless
the fixture runner and ownership assertions are independently trusted.
"""
import re

SHA=re.compile(r"[a-f0-9]{64}")
def evaluate_bola(observation):
    fields={"owner_context_digest","foreign_context_digest","resource_digest","owner_status","foreign_status","fixture_scope"}
    if not isinstance(observation,dict) or set(observation)!=fields or observation["fixture_scope"]!="synthetic":
        raise ValueError("Synthetic paired observation required.")
    for name in ("owner_context_digest","foreign_context_digest","resource_digest"):
        value=observation[name]
        if not isinstance(value,str) or not SHA.fullmatch(value):raise ValueError("Invalid fixture identity digest.")
    if observation["owner_context_digest"]==observation["foreign_context_digest"]:raise ValueError("Distinct fixture contexts required.")
    owner,foreign=(observation[k] for k in ("owner_status","foreign_status"))
    if any(type(v) is not int or not 100<=v<=599 for v in (owner,foreign)):raise ValueError("HTTP status required.")
    if not 200<=owner<300:verdict="INCONCLUSIVE_OWNER_CONTROL"
    elif foreign in (403,404):verdict="DENIAL_OBSERVED"
    elif 200<=foreign<300:verdict="REVIEW_POTENTIAL_CROSS_TENANT_ACCESS"
    else:verdict="INCONCLUSIVE_FOREIGN_RESPONSE"
    return {"verdict":verdict,"evidence":dict(observation),"production_certified":False,"coverage":"Synthetic status-only comparison; ownership, payload and side-effect isolation require trusted runtime fixture evidence."}


def evaluate_denial_replay(observation):
    """Compare supplied synthetic observations; do not claim unobserved state."""
    from .assurance_models import digest
    keys={"fixture_scope","resource_digest","before_state_sha256","after_state_sha256","denied_status","control_status"}
    if not isinstance(observation,dict) or set(observation)!=keys or observation["fixture_scope"]!="synthetic":
        raise ValueError("Synthetic denial replay required.")
    for k in ("resource_digest","before_state_sha256","after_state_sha256"):
        if not isinstance(observation[k],str) or not SHA.fullmatch(observation[k]):raise ValueError("Invalid fixture digest.")
    for k in ("denied_status","control_status"):
        if type(observation[k]) is not int or not 100<=observation[k]<=599:raise ValueError("Invalid HTTP status.")
    if not 200<=observation["control_status"]<300:verdict="INCONCLUSIVE_CONTROL"
    elif observation["denied_status"] not in (403,404):verdict="EXPECTED_DENIAL_NOT_OBSERVED"
    elif observation["before_state_sha256"]!=observation["after_state_sha256"]:verdict="OBSERVED_STATE_CHANGED"
    else:verdict="DENIAL_WITH_UNCHANGED_OBSERVED_STATE"
    payload={"kind":"HTTPExchangeTrace","verdict":verdict,"evidence":dict(observation),"production_certified":False,"coverage":"Synthetic supplied control/status and selected state digest only; does not establish other side effects or deployed behavior."}
    return {**payload,"artifact_sha256":digest(payload)}
