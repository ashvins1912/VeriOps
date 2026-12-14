"""Read-only T-13 preflight for immutable integration candidate ancestry.

Ancestry is necessary, not sufficient: a descendant may revert a fix.
The caller must independently supply reviewed track heads. This checker
does not establish CI, source equivalence, security or release approval.
"""
import re
import subprocess

from .assurance_models import digest
from .projects import git

REQUIRED_TRACKS = tuple(f"T-{i:02}" for i in (*range(1, 13), *range(16, 31)))
REVISION = re.compile(r"(?:[a-f0-9]{40}|[a-f0-9]{64})")


def _immutable_commit(root, value):
    if type(value) is not str or not REVISION.fullmatch(value):
        raise ValueError("Immutable full commit identity required.")
    if git(root, "rev-parse", "--verify", value + "^{commit}").decode().strip() != value:
        raise ValueError("Commit identity mismatch.")
    return value


def inspect_integration(root, candidate, track_heads):
    """Report missing, unknown and non-ancestor track pins without merging."""
    if type(track_heads) is not dict or set(track_heads) - set(REQUIRED_TRACKS):
        raise ValueError("Unexpected track identifiers.")
    _immutable_commit(root, candidate)
    tree = git(root, "rev-parse", "--verify", candidate + "^{tree}").decode().strip()
    if not REVISION.fullmatch(tree):
        raise ValueError("Invalid tree identity.")
    rows = {}
    for track in REQUIRED_TRACKS:
        if track not in track_heads:
            rows[track] = {"status": "MISSING_PIN"}
            continue
        head = track_heads[track]
        if type(head) is not str or not REVISION.fullmatch(head):
            raise ValueError("Invalid track pin.")
        try:
            _immutable_commit(root, head)
        except (ValueError, OSError, subprocess.SubprocessError):
            rows[track] = {"head": head, "status": "COMMIT_UNAVAILABLE"}
            continue
        try:
            git(root, "merge-base", "--is-ancestor", head, candidate)
        except subprocess.CalledProcessError as exc:
            status = "NOT_ANCESTOR" if exc.returncode == 1 else "ANCESTRY_UNAVAILABLE"
        except (OSError, subprocess.SubprocessError):
            status = "ANCESTRY_UNAVAILABLE"
        else:
            status = "ANCESTOR_PRESENT"
        rows[track] = {"head": head, "status": status}
    result = {
        "candidate": candidate, "source_tree": tree, "tracks": rows,
        "all_track_ancestors_present": all(x["status"] == "ANCESTOR_PRESENT" for x in rows.values()),
        "ci_verified": False, "e2e_verified": False, "security_verified": False,
        "production_approved": False,
        "scope": "Commit ancestry only. Track pins, retained behavior and CI require independent verification.",
    }
    return {**result, "artifact_sha256": digest(result)}
