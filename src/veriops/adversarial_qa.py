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


def evaluate_mutation_authorization(observation):
    """Offline synthetic authorization check for one resource and operation.

    A successful status alone is insufficient: the owner control must change
    selected state after denied attempts. No live request or payload is accepted.
    """
    from .assurance_models import digest
    fields={"fixture_scope","revision","operation","resource_digest","owner_context_digest",
            "restricted_context_digest","before_state_sha256","after_denial_sha256",
            "after_control_sha256","denied_status","control_status"}
    if not isinstance(observation,dict) or set(observation)!=fields or observation["fixture_scope"]!="synthetic":
        raise ValueError("Synthetic mutation observation required.")
    if not isinstance(observation["revision"],str) or not re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}",observation["revision"]):
        raise ValueError("Immutable revision required.")
    if not isinstance(observation["operation"],str) or not re.fullmatch(r"[a-z][a-z0-9_.-]{0,63}",observation["operation"]):
        raise ValueError("Explicit fixture operation required.")
    for key in fields-{"fixture_scope","revision","operation","denied_status","control_status"}:
        if not isinstance(observation[key],str) or not SHA.fullmatch(observation[key]):
            raise ValueError("Invalid fixture digest.")
    if observation["owner_context_digest"]==observation["restricted_context_digest"]:
        raise ValueError("Distinct authorization contexts required.")
    for key in ("denied_status","control_status"):
        if type(observation[key]) is not int or not 100<=observation[key]<=599:
            raise ValueError("Invalid HTTP status.")
    if observation["before_state_sha256"]!=observation["after_denial_sha256"]:
        verdict="OBSERVED_STATE_CHANGED_AFTER_DENIAL"
    elif observation["denied_status"] not in (403,404):
        verdict="EXPECTED_DENIAL_NOT_OBSERVED"
    elif not 200<=observation["control_status"]<300:
        verdict="INCONCLUSIVE_CONTROL_STATUS"
    elif observation["after_control_sha256"]==observation["after_denial_sha256"]:
        verdict="INCONCLUSIVE_CONTROL_NO_STATE_CHANGE"
    else:
        verdict="DENIAL_AND_MUTATION_CONTROL_OBSERVED"
    payload={"kind":"HTTPExchangeTrace","schema_version":1,"revision":observation["revision"],
             "verdict":verdict,"evidence":dict(observation),"production_approved":False,
             "coverage":"Supplied synthetic observations only; requires independent trusted fixture runner, ownership and selected-state capture. No claim about other side effects."}
    return {**payload,"artifact_sha256":digest(payload)}
