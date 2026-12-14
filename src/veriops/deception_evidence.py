"""Synthetic deception-event review; no token issuance, live sensors or revocation.

The caller must independently authenticate the event source and registration.
Only opaque synthetic digests are accepted, not raw tokens, IPs or fingerprints.
"""
import re
from .assurance_models import digest
from .runtime_contracts import RuntimeScope

HASH = re.compile(r"[a-f0-9]{64}")
IDENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,95}")


def _hash(value):
    return type(value) is str and HASH.fullmatch(value) is not None


def _clock(value):
    return type(value) is int and 0 <= value <= 2**53-1


def review_events(scope, registrations, events, *, now, expected_count):
    if not isinstance(scope, RuntimeScope) or not _clock(now):
        raise ValueError("Trusted scope and clock required.")
    if type(registrations) is not list or not 1 <= len(registrations) <= 256:
        raise ValueError("Bounded registrations required.")
    if type(events) is not list or len(events) > 1000 or type(expected_count) is not int or not 1 <= expected_count <= 1000:
        raise ValueError("Observation budget.")
    registry = {}
    identity = scope.model_dump(mode="json")
    fields = {"token_sha256", "scope", "issued_at", "expires_at", "fixture_scope"}
    for row in registrations:
        if (type(row) is not dict or set(row) != fields or row["fixture_scope"] != "synthetic"
                or row["scope"] != identity or not _hash(row["token_sha256"])
                or not _clock(row["issued_at"]) or not _clock(row["expires_at"])
                or not 0 < row["expires_at"] - row["issued_at"] <= 86400
                or row["token_sha256"] in registry):
            raise ValueError("Invalid or duplicate synthetic registration.")
        registry[row["token_sha256"]] = row
    common = {"fixture_scope", "scope", "sequence", "observed_at", "token_sha256",
              "client_fingerprint_sha256", "ip_sha256", "session_sha256"}
    prior = 0
    results = []
    for event in events:
        if (type(event) is not dict or set(event) != common or event["fixture_scope"] != "synthetic"
                or event["scope"] != identity or not _clock(event["sequence"])
                or event["sequence"] <= prior or not _clock(event["observed_at"])
                or event["observed_at"] > now or any(not _hash(event[k]) for k in (
                    "token_sha256", "client_fingerprint_sha256", "ip_sha256", "session_sha256"))):
            raise ValueError("Invalid synthetic observation.")
        gap = event["sequence"] != prior + 1
        prior = event["sequence"]
        registration = registry.get(event["token_sha256"])
        if registration is None:
            verdict = "UNKNOWN_TOKEN"
        elif not registration["issued_at"] <= event["observed_at"] < registration["expires_at"]:
            verdict = "OUTSIDE_REGISTRATION_WINDOW"
        else:
            verdict = "DECEPTION_ACCESS_REVIEW"
        # Recommendations never cause session or gateway state changes.
        row = {"sequence": prior, "gap": gap, "event_sha256": digest(event),
               "verdict": verdict, "session_revocation_review": verdict == "DECEPTION_ACCESS_REVIEW",
               "virtual_patch_review": verdict == "DECEPTION_ACCESS_REVIEW",
               "automatic_revocation": False, "automatic_patch": False}
        results.append(row)
    result = {"scope": identity, "fixture_scope": "synthetic", "observations": results,
              "expected_count": expected_count, "observed_count": len(results),
              "complete_for_supported_scope": len(results) == expected_count and not any(
                  row["gap"] or row["verdict"] != "DECEPTION_ACCESS_REVIEW" for row in results),
              "sensor_authenticity_verified": False, "production_approved": False}
    return {**result, "artifact_sha256": digest(result)}
