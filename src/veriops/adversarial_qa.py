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
