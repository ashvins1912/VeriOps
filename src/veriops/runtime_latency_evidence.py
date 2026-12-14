"""Validate recorded full-boundary latency samples; does not run a benchmark.

The caller must establish provenance and representative workloads independently.
Synthetic or untrusted records never confer production acceptance.
"""
import re
from .assurance_models import digest

REV = re.compile(r"(?:[a-f0-9]{40}|[a-f0-9]{64})")
HASH = re.compile(r"[a-f0-9]{64}")
REQUIRED_TRACKS = ("T-26", "T-27", "T-28", "T-29", "T-30")
PATHS = ("ordinary", "signed_approval", "denied")


def evaluate_latency(report, *, revision, source_tree, image_sha256, workload_sha256,
                     minimum_concurrency=8, minimum_per_path=1000):
    if not all(type(v) is str and REV.fullmatch(v) for v in (revision, source_tree)):
        raise ValueError("Immutable source identity required.")
    if not all(type(v) is str and HASH.fullmatch(v) for v in (image_sha256, workload_sha256)):
        raise ValueError("Pinned image and workload digests required.")
    if (type(minimum_concurrency) is not int or not 2 <= minimum_concurrency <= 256
            or type(minimum_per_path) is not int or not 1000 <= minimum_per_path <= 100000):
        raise ValueError("Bounded representative load requirements.")
    fields = {"revision", "source_tree", "image_sha256", "workload_sha256", "scope",
              "boundary", "concurrency", "dependencies", "samples"}
    if type(report) is not dict or set(report) != fields:
        raise ValueError("Invalid measurement schema.")
    if tuple(report[k] for k in ("revision","source_tree","image_sha256","workload_sha256")) != (
            revision, source_tree, image_sha256, workload_sha256):
        raise ValueError("Measurement scope mismatch.")
    if report["scope"] not in ("synthetic", "reviewed_candidate") or report["boundary"] != "full_enforcement_request":
        raise ValueError("Full request boundary required; isolated lookup not supported.")
    concurrency = report["concurrency"]
    if type(concurrency) is not int or not 1 <= concurrency <= 256:
        raise ValueError("Invalid concurrency.")
    deps = report["dependencies"]
    if type(deps) is not dict or set(deps) != set(REQUIRED_TRACKS) or any(
            type(v) is not str or not REV.fullmatch(v) for v in deps.values()):
        raise ValueError("Pinned runtime dependency revisions required.")
    samples = report["samples"]
    if type(samples) is not dict or set(samples) != set(PATHS):
        raise ValueError("All required request paths must be represented.")
    results = {}
    for path, rows in samples.items():
        if type(rows) is not list or not 1 <= len(rows) <= 100000:
            raise ValueError("Sample budget.")
        elapsed = []
        failed = 0
        for row in rows:
            if (type(row) is not dict or set(row) != {"elapsed_ns", "expected_outcome_observed"}
                    or type(row["elapsed_ns"]) is not int or not 0 < row["elapsed_ns"] <= 60_000_000_000
                    or type(row["expected_outcome_observed"]) is not bool):
                raise ValueError("Invalid timed request.")
            elapsed.append(row["elapsed_ns"])
            failed += not row["expected_outcome_observed"]
        elapsed.sort()
        n = len(elapsed)
        p99 = elapsed[(99*n + 99)//100 - 1]
        results[path] = {"samples": n, "p99_ns": p99, "unexpected_outcomes": failed,
                         "numeric_gate": n >= minimum_per_path and failed == 0 and p99 < 5_000_000}
    result = {"revision": revision, "source_tree": source_tree, "image_sha256": image_sha256,
              "workload_sha256": workload_sha256, "input_sha256": digest(report),
              "concurrency": concurrency, "paths": results,
              "numeric_gate": concurrency >= minimum_concurrency and all(v["numeric_gate"] for v in results.values()),
              "measurement_provenance_verified": False, "dependencies_verified": False,
              "production_approved": False,
              "coverage": "Numeric checks only; no benchmark execution or source authenticity established."}
    return {**result, "artifact_sha256": digest(result)}
