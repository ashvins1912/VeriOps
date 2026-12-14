"""Strict release-review preflight; never issues reviewer signatures.

The independently provisioned policy digest and reviewer bundle must be
provided by the operator. No legacy policy downgrade is available here.
"""
from .production_acceptance import GATES, verify


def assess(bundle, policy_path, *, policy_sha256, revision, image_sha256,
           environment):
    result = verify(bundle, policy_path, policy_sha256, revision, image_sha256,
                    environment, minimum_policy_version=4)
    gates = result["gates"]
    accepted = (result["passed"] is True and result["review_policy_version"] == 4
                and set(gates) == set(GATES)
                and all(value == "accepted" for value in gates.values()))
    return {
        "revision": revision, "image_sha256": image_sha256, "environment": environment,
        "review_policy_sha256": policy_sha256,
        "review_policy_version": result["review_policy_version"],
        "signed_review_evidence_accepted": accepted,
        "unresolved_gates": sorted(key for key, value in gates.items() if value != "accepted"),
        "gate_status": dict(gates),
        "independent_reviewers_provisioned_by_tool": False,
        "release_execution_authorized": False,
        "scope": "Strict v4 evidence verification only. No deployment, merge, or reviewer identity certification.",
    }
