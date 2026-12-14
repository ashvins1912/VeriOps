"""Non-mutating release preparation against pinned Git commits.

This tool never merges, pushes, signs, or deploys. A clean diff and ancestry
cannot replace independently reviewed CI/security evidence or branch protection.
"""
import re
import subprocess
from .assurance_models import digest
from .projects import git

REV = re.compile(r"(?:[a-f0-9]{40}|[a-f0-9]{64})")


def _commit(root, value):
    if type(value) is not str or not REV.fullmatch(value):
        raise ValueError("Immutable commit required.")
    if git(root, "rev-parse", "--verify", value + "^{commit}").decode().strip() != value:
        raise ValueError("Commit mismatch.")
    return value


def prepare_release(root, *, expected_main, candidate):
    _commit(root, expected_main)
    _commit(root, candidate)
    observed_main = git(root, "rev-parse", "--verify", "refs/heads/main^{commit}").decode().strip()
    tree = git(root, "rev-parse", "--verify", candidate + "^{tree}").decode().strip()
    if not REV.fullmatch(tree):
        raise ValueError("Invalid candidate tree.")
    reasons = []
    if observed_main != expected_main:
        reasons.append("MAIN_MOVED")
    if candidate == expected_main:
        reasons.append("NO_NEW_CANDIDATE")
    try:
        git(root, "merge-base", "--is-ancestor", expected_main, candidate)
    except subprocess.CalledProcessError as exc:
        reasons.append("DIVERGED" if exc.returncode == 1 else "ANCESTRY_UNAVAILABLE")
    except (OSError, subprocess.SubprocessError):
        reasons.append("ANCESTRY_UNAVAILABLE")
    try:
        git(root, "diff", "--check", "--no-ext-diff", "--no-textconv", expected_main, candidate, "--")
    except subprocess.CalledProcessError:
        reasons.append("DIFF_CHECK_FAILED")
    except (OSError, subprocess.SubprocessError):
        reasons.append("DIFF_CHECK_UNAVAILABLE")
    result = {
        "expected_main": expected_main, "observed_local_main": observed_main,
        "candidate": candidate, "candidate_tree": tree,
        "structural_preflight_passed": not reasons, "blockers": reasons,
        "remote_main_verified": False, "branch_protection_verified": False,
        "integrated_ci_verified": False, "security_verified": False,
        "signed_production_acceptance_verified": False,
        "merge_authorized": False, "deployment_authorized": False,
        "scope": "Local immutable Git ancestry and diff hygiene only; remote lease and all review gates remain mandatory.",
    }
    return {**result, "artifact_sha256": digest(result)}
