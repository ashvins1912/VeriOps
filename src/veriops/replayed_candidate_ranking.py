"""Rank exact, committed static remediation replays, never execute target code.

This is a scoped tournament, not a production acceptance gate. Runtime,
characterization, independent labels and policy review remain separate.
"""
import re
import subprocess

from .assurance_models import digest
from .exact_replay import verify
from .projects import git

REV = re.compile(r"(?:[a-f0-9]{40}|[a-f0-9]{64})")
SHA = re.compile(r"[a-f0-9]{64}")
MAX_CANDIDATES = 20


def rank_exact_replays(root, base, candidates, *, path, expected_finding_sha256):
    if type(base) is not str or not REV.fullmatch(base):
        raise ValueError("Immutable base required.")
    if type(expected_finding_sha256) is not str or not SHA.fullmatch(expected_finding_sha256):
        raise ValueError("Pinned finding digest required.")
    if type(candidates) not in (list, tuple) or not 1 <= len(candidates) <= MAX_CANDIDATES:
        raise ValueError("Bounded nonempty tournament required.")
    for row in candidates:
        if (type(row) is not dict or set(row) != {"head", "patch_sha256"}
                or type(row["head"]) is not str or not REV.fullmatch(row["head"])
                or type(row["patch_sha256"]) is not str or not SHA.fullmatch(row["patch_sha256"])):
            raise ValueError("Only immutable candidate and patch references accepted.")
    if len({row["head"] for row in candidates}) != len(candidates):
        raise ValueError("Duplicate head.")
    accepted, rejected = [], []
    for row in sorted(candidates, key=lambda r: (r["patch_sha256"], r["head"])):
        head, patch = row["head"], row["patch_sha256"]
        try:
            proof = verify(root, base, head, path=path,
                           expected_finding_sha256=expected_finding_sha256,
                           expected_patch_sha256=patch)
            if (proof.get("status") != "STATIC_RED_GREEN_VERIFIED"
                    or proof.get("red_verified") is not True
                    or proof.get("green_verified") is not True
                    or proof.get("base") != base or proof.get("revision") != head
                    or proof.get("file") != path
                    or proof.get("expected_finding_sha256") != expected_finding_sha256
                    or proof.get("expected_patch_sha256") != patch
                    or proof.get("artifact_sha256") != digest({
                        k: v for k, v in proof.items() if k != "artifact_sha256"
                    })):
                rejected.append({**row, "reason": "EXACT_REPLAY_NOT_VERIFIED"})
                continue
            # Read measured diff size only after the exact single-file gate.
            raw = git(root, "diff", "--numstat", "--no-renames", "--no-ext-diff",
                      "--no-textconv", "-z", base, head, "--", path)
            fields = raw.split(b"\t", 2)
            if (len(fields) != 3 or not fields[0].isdigit() or not fields[1].isdigit()
                    or fields[2] != path.encode() + b"\0"):
                raise ValueError("Unsupported diff statistics.")
            size = int(fields[0]) + int(fields[1])
            if not 0 < size <= 262144:
                raise ValueError("Invalid diff size.")
        except (ValueError, OSError, subprocess.SubprocessError):
            rejected.append({**row, "reason": "EVIDENCE_UNAVAILABLE"})
            continue
        accepted.append({**row, "lines_changed": size,
                         "replay_artifact_sha256": proof["artifact_sha256"]})
    # Verify each head first. Only then deduplicate identical patches.
    accepted.sort(key=lambda r: (r["lines_changed"], r["patch_sha256"], r["head"]))
    unique, seen = [], set()
    for row in accepted:
        if row["patch_sha256"] in seen:
            rejected.append({**row, "reason": "DUPLICATE_VERIFIED_PATCH"})
        else:
            unique.append(row)
            seen.add(row["patch_sha256"])
    ranked = [{**row, "rank": i + 1} for i, row in enumerate(unique)]
    result = {
        "base": base, "path": path, "finding_sha256": expected_finding_sha256,
        "ranked": ranked, "rejected": sorted(rejected, key=lambda r: r["head"]),
        "static_preferred_candidate": ranked[0] if ranked else None,
        "production_winner": None, "runtime_verified": False,
        "production_approved": False,
        "scope": "Exact static RED/GREEN only; smaller measured diff, stable digest tie-break. "
                 "No independent labels, runtime or general repair correctness established.",
    }
    return {**result, "artifact_sha256": digest(result)}
