"""Executable shared assurance contracts (T-01).

Validation is structural, arithmetic and cryptographic integrity checking,
not evidence of runtime truth, corpus independence or release approval.
Existing version-1 finding identities and report envelopes remain readable.
"""
from __future__ import annotations

import math
import re
from pathlib import Path
from typing import Protocol, Any, runtime_checkable
from .assurance_models import SCHEMA_VERSION, KINDS, SEVERITIES, MAX_FINDINGS, digest
from .production_acceptance import canonical, _decode
from .security import redact_data

MAX_REPORT_BYTES = 4 * 1024 * 1024
MAX_FINDING_BYTES = 128 * 1024
SHA = re.compile(r"[a-f0-9]{40}|[a-f0-9]{64}")
HASH = re.compile(r"[a-f0-9]{64}")
IDENT = re.compile(r"[A-Za-z0-9_.:-]{1,128}")
CONFIDENCE = {"DETERMINISTIC", "HEURISTIC_UNVERIFIED"}

class ContractError(ValueError):
    """Invalid, unsupported or internally inconsistent assurance evidence."""

@runtime_checkable
class Analyzer(Protocol):
    name: str
    version: str
    targets: tuple[str, ...]
    def analyze(self, root: Path | str, revision: str) -> dict[str, Any]:
        """Produce a revision-bound report without mutating the repository."""

def require(condition: bool, message: str) -> None:
    if not condition:
        raise ContractError(message)

def _matches(value: Any, pattern: re.Pattern[str]) -> bool:
    return isinstance(value, str) and pattern.fullmatch(value) is not None

def _json(value: Any, limit: int) -> bytes:
    # Reject Python-only values and excessive nesting before serialization.
    stack = [(value, 0)]
    nodes = 0
    text_bytes = 0
    while stack:
        item, depth = stack.pop()
        nodes += 1
        require(nodes <= 200000 and depth <= 32, "JSON complexity budget exceeded.")
        if type(item) is dict:
            require(len(item) <= 10000 and all(type(k) is str for k in item), "Invalid JSON object.")
            stack.extend((k, depth + 1) for k in item)
            stack.extend((v, depth + 1) for v in item.values())
        elif type(item) is list:
            require(len(item) <= 100000, "JSON array budget exceeded.")
            stack.extend((v, depth + 1) for v in item)
        elif type(item) is str:
            try:
                text_bytes += len(item.encode("utf-8"))
            except UnicodeError as exc:
                raise ContractError("Invalid Unicode evidence.") from exc
            require(text_bytes <= limit, "JSON text budget exceeded.")
        elif type(item) is int:
            require(item.bit_length() <= 256, "JSON integer budget exceeded.")
        elif type(item) is float:
            require(math.isfinite(item), "Non-finite JSON number.")
        else:
            require(item is None or type(item) is bool, "Non-JSON evidence value.")
    try:
        raw = canonical(value)
    except (ValueError, TypeError, RecursionError) as exc:
        raise ContractError("Invalid canonical JSON.") from exc
    require(len(raw) <= limit, "Canonical evidence exceeds byte budget.")
    return raw

def decode_report(raw: bytes) -> dict[str, Any]:
    """Bounded untrusted JSON reader; duplicate keys and NaN fail closed."""
    require(type(raw) is bytes and len(raw) <= MAX_REPORT_BYTES, "Report byte budget exceeded.")
    try:
        value = _decode(raw)
    except (ValueError, TypeError, RecursionError, UnicodeError) as exc:
        raise ContractError("Invalid report JSON.") from exc
    require(type(value) is dict, "Report object required.")
    _json(value, MAX_REPORT_BYTES)
    return value

def _location(file: Any, line: Any) -> None:
    require(type(file) is str and 0 < len(file) <= 1024, "Invalid finding path.")
    require(type(line) is int and 1 <= line <= 10000000, "Invalid finding line.")

def validate_finding(row: Any, *, revision: str | None = None,
                     analyzer: str | None = None, version: str | None = None) -> str:
    """Verify a v1 finding, returning its identity format for audit/migration.

    The historical identity algorithms are deliberately preserved. Specialized
    v1 identities do not bind all display metadata: a manifest must bind the
    complete report as well. Never promote this result to production approval.
    """
    _json(row, MAX_FINDING_BYTES)
    require(type(row) is dict, "Finding object required.")
    require(redact_data(row) == row, "Unredacted finding refused.")
    require(type(row.get("schema_version")) is int and row["schema_version"] == SCHEMA_VERSION, "Unsupported finding version.")
    require(_matches(row.get("revision"), SHA), "Invalid finding revision.")
    require(_matches(row.get("finding_id"), HASH), "Invalid finding identity.")
    for field in ("analyzer", "analyzer_version", "rule_id"):
        require(_matches(row.get(field), IDENT), "Invalid finding identifier.")
    require(revision is None or row["revision"] == revision, "Finding revision mismatch.")
    require(analyzer is None or row["analyzer"] == analyzer, "Finding analyzer mismatch.")
    require(version is None or row["analyzer_version"] == version, "Finding analyzer version mismatch.")
    require(type(row.get("severity")) is str and row["severity"] in SEVERITIES, "Invalid severity.")
    require(type(row.get("confidence")) is str and row["confidence"] in CONFIDENCE, "Invalid confidence.")
    require(row.get("status") == "DETECTED" and row.get("automatic_candidate") is False, "Finding cannot authorize remediation.")
    if "file" in row or "line" in row:
        _location(row.get("file"), row.get("line"))
    if "description" in row:
        require(isinstance(row["description"], str), "Invalid finding description.")
    evidence = row.get("evidence")
    require(type(evidence) is list and 1 <= len(evidence) <= 64, "Bounded nonempty evidence required.")
    bodies = []
    for artifact in evidence:
        require(type(artifact) is dict and type(artifact.get("kind")) is str and artifact["kind"] in KINDS, "Unsupported evidence kind.")
        require(_matches(artifact.get("artifact_sha256"), HASH), "Invalid evidence digest.")
        if "probe_id" in artifact:
            require(_matches(artifact["probe_id"], IDENT), "Invalid evidence probe.")
        body = {k: v for k, v in artifact.items() if k != "artifact_sha256"}
        require(digest(body) == artifact["artifact_sha256"], "Evidence digest mismatch.")
        bodies.append(body)
    # Common normalizer, specialized binder and the earlier lineage emitter
    # used different v1 identities. Match only the corresponding known shapes.
    if len(bodies) == 1 and "observation" in bodies[0] and "source_text_sha256" in bodies[0]:
        body = bodies[0]
        observation = body["observation"]
        require(type(observation) is dict and observation.get("rule_id") == row["rule_id"], "Observation rule mismatch.")
        require(observation.get("location") == {"file": row.get("file"), "line": row.get("line")}, "Observation location mismatch.")
        require(observation.get("description") == row.get("description") and observation.get("reachability") == row.get("reachability"), "Observation metadata mismatch.")
        require(_matches(body["source_text_sha256"], HASH), "Invalid source digest.")
        require(body.get("probe_id") == ":".join((row["analyzer"], row["analyzer_version"], row["rule_id"])), "Observation probe mismatch.")
        expected = digest({"revision": row["revision"], "analyzer": row["analyzer"], "evidence": body})
        identity_format = "normalized-v1"
    elif row["analyzer"] == "fullstack_lineage_auditor" and len(bodies) == 1 and bodies[0]["kind"] == "CrossLayerLink" and "comparison_key" in row:
        require(_matches(row["comparison_key"], HASH), "Invalid lineage comparison key.")
        expected = digest({"revision": row["revision"], "evidence": bodies[0]})
        identity_format = "lineage-v1"
    else:
        expected = digest({"revision": row["revision"], "analyzer": row["analyzer"], "rule_id": row["rule_id"], "evidence": evidence})
        identity_format = "bound-v1"
    require(expected == row["finding_id"], "Finding identity mismatch.")
    return identity_format

def validate_analyzer_report(report: Any, *, revision: str, analyzer: str,
                             version: str, allow_legacy_envelope: bool = False) -> dict[str, Any]:
    """Check analyzer identity, coverage claims, bounded payload and every finding."""
    _json(report, MAX_REPORT_BYTES)
    require(type(report) is dict and redact_data(report) == report, "Invalid or unredacted report.")
    require(_matches(revision, SHA) and report.get("revision") == revision, "Report revision mismatch.")
    require(_matches(analyzer, IDENT) and report.get("analyzer") == analyzer, "Report analyzer mismatch.")
    require(_matches(version, IDENT) and report.get("analyzer_version") == version, "Report version mismatch.")
    # Older guardrail and unsupported incident reports omitted the envelope
    # version; only explicit compatibility mode may read those reports.
    if "schema_version" not in report:
        require(allow_legacy_envelope and analyzer in {"mcp_guardrail_server", "incident_synthesizer"}, "Report schema version required.")
    else:
        require(type(report["schema_version"]) is int and report["schema_version"] == SCHEMA_VERSION, "Unsupported report schema version.")
    require(report.get("production_approved") is False, "Report cannot approve production.")
    for flag in ("certification", "runtime_proven", "compatibility_proven", "red_verified", "green_verified"):
        if flag in report:
            require(report[flag] is False, "Unverified assurance claim.")
    if "complete_for_supported_scope" in report:
        require(type(report["complete_for_supported_scope"]) is bool, "Invalid coverage flag.")
        if report["complete_for_supported_scope"]:
            require(not any(report.get(k) for k in ("skipped", "truncated", "unresolved", "coverage_incomplete")), "Incomplete evidence declared complete.")
    findings = report.get("findings")
    require(type(findings) is list and len(findings) <= MAX_FINDINGS, "Finding count budget exceeded.")
    identities = set()
    formats: dict[str, int] = {}
    for row in findings:
        identity_format = validate_finding(row, revision=revision, analyzer=analyzer, version=version)
        require(row["finding_id"] not in identities, "Duplicate finding identity.")
        identities.add(row["finding_id"])
        formats[identity_format] = formats.get(identity_format, 0) + 1
    if "artifact_sha256" in report:
        require(_matches(report["artifact_sha256"], HASH) and report["artifact_sha256"] == digest({k: v for k, v in report.items() if k != "artifact_sha256"}), "Report digest mismatch.")
    return {"contract_version": 1, "revision": revision, "analyzer": analyzer,
            "analyzer_version": version, "finding_count": len(findings),
            "identity_formats": formats, "report_sha256": digest(report),
            "integrity_verified": True, "production_approved": False}

def analyze_checked(analyzer: Analyzer, root: Path | str, revision: str,
                    *, allow_legacy_envelope: bool = False) -> dict[str, Any]:
    """Additive checked entry point; preserves the original analyzer wire format."""
    require(isinstance(analyzer, Analyzer), "Analyzer interface required.")
    require(_matches(revision, SHA) and _matches(analyzer.name, IDENT) and _matches(analyzer.version, IDENT), "Invalid analyzer identity.")
    require(type(analyzer.targets) is tuple and 1 <= len(analyzer.targets) <= 128 and all(isinstance(v, str) and 0 < len(v) <= 1024 for v in analyzer.targets), "Invalid analyzer targets.")
    report = analyzer.analyze(root, revision)
    validate_analyzer_report(report, revision=revision, analyzer=analyzer.name,
                             version=analyzer.version, allow_legacy_envelope=allow_legacy_envelope)
    return report

COUNT_FIELDS = ("tp", "fp", "fn", "tn", "positive_abstentions", "negative_abstentions")
def _count(value: Any) -> int:
    require(type(value) is int and 0 <= value <= 100000, "Invalid observation count.")
    return value

def _equal_number(actual: Any, expected: float | int | None) -> None:
    if expected is None:
        require(actual is None, "Undefined metric must be null.")
    else:
        require(type(actual) in (int, float) and math.isfinite(actual) and math.isclose(actual, expected, rel_tol=1e-9, abs_tol=1e-12), "Metric does not match observation counts.")

def _ratio(n: int, d: int) -> float | None:
    return n / d if d else None

def _wilson(n: int, d: int) -> float:
    require(0 <= n <= d, "Invalid Wilson sample counts.")
    if not d:
        return 0.0
    z = 1.959963984540054
    p = n / d
    return (p + z*z/(2*d) - z*math.sqrt((p*(1-p)+z*z/(4*d))/d))/(1+z*z/d)

def _gates(gates: Any, keys: set[str]) -> bool:
    require(type(gates) is dict and set(gates) == keys and all(type(v) is bool for v in gates.values()), "Invalid acceptance gate set.")
    return all(gates.values())

def _stratum(row: Any, strict: bool) -> tuple[tuple[int, ...], bool]:
    require(type(row) is dict, "Accuracy stratum required.")
    counts = tuple(_count(row.get(k)) for k in COUNT_FIELDS)
    tp, fp, fn, tn, pa, na = counts
    evaluated = tp+fp+fn+tn
    total = evaluated+pa+na
    positives, negatives = tp+fn+pa, tn+fp+na
    require(_count(row.get("evaluated")) == evaluated and _count(row.get("cases")) == total, "Stratum sample conservation mismatch.")
    expected = {
        "coverage": evaluated/total if total else 0.,
        "false_positive_rate": _ratio(fp, tn+fp),
        "false_positive_rate_wilson_upper": 1-_wilson(tn,tn+fp) if tn+fp else None,
        "conservative_negative_failure_rate": _ratio(fp+na, negatives),
        "conservative_negative_failure_wilson_upper": 1-_wilson(tn,negatives) if negatives else None,
        "observed_precision": _ratio(tp,tp+fp),
        "observed_recall": _ratio(tp,positives),
        "observed_accuracy": _ratio(tp+tn,evaluated),
        "conservative_accuracy": _ratio(tp+tn,total),
        "precision_wilson_lower": _wilson(tp,tp+fp),
        "recall_wilson_lower": _wilson(tp,positives),
    }
    for key, value in expected.items():
        require(key in row, "Missing accuracy metric.")
        _equal_number(row[key], value)
    keys = {"positives","negatives","precision","recall","coverage"}
    if strict:
        keys.add("negative_failure_upper")
    return counts, _gates(row.get("gates"), keys)

def validate_detector_acceptance(report: Any, *, dataset_sha256: str) -> dict[str, Any]:
    """Validate current v1/v2 holdout arithmetic, not the independent labels.

    Policy gate values are checked for shape and pass consistency; the signed
    acceptance verifier must still recompute them using the pinned raw corpus
    and policy. A report that is internally consistent can still be false.
    """
    _json(report, MAX_REPORT_BYTES)
    require(type(report) is dict and _matches(dataset_sha256, HASH) and report.get("dataset_sha256") == dataset_sha256, "Detector corpus identity mismatch.")
    require(type(report.get("policy_version")) is int and report["policy_version"] in {1,2}, "Unsupported holdout policy version.")
    strict = report["policy_version"] == 2
    keys = {"dataset_digest_matches","language_scope_matches"}
    if strict:
        keys.add("rule_scope_matches")
    valid = _gates(report.get("gates"), keys)
    overall, _ = _stratum(report.get("overall"), strict)
    langs = report.get("by_language")
    scopes = report.get("by_rule_language")
    require(type(langs) is dict and 1 <= len(langs) <= 5 and set(langs) <= {"py","js","ts","java","sql"}, "Invalid language strata.")
    require(type(scopes) is dict and (1 <= len(scopes) <= 100 if strict else not scopes), "Invalid rule strata.")
    language_counts = {}
    for name, row in langs.items():
        counts, passed = _stratum(row, strict)
        language_counts[name] = counts
        valid = valid and passed
    require(tuple(map(sum,zip(*language_counts.values()))) == overall, "Language sample conservation mismatch.")
    if strict:
        sums = {k: [0]*len(COUNT_FIELDS) for k in langs}
        for scope, row in scopes.items():
            language, sep, rule = scope.partition(":")
            require(bool(sep) and language in langs and _matches(rule,IDENT), "Invalid rule/language stratum.")
            counts, passed = _stratum(row, True)
            sums[language] = [a+b for a,b in zip(sums[language],counts)]
            valid = valid and passed
        require(all(tuple(sums[k]) == v for k,v in language_counts.items()), "Rule sample conservation mismatch.")
    require(type(report.get("passed")) is bool and report["passed"] == valid, "Detector acceptance verdict mismatch.")
    return {"contract_version":1,"dataset_sha256":dataset_sha256,"report_sha256":digest(report),
            "integrity_verified":True,"production_approved":False}

def validate_candidate_acceptance(report: Any, *, dataset_sha256: str,
                                  policy_sha256: str) -> dict[str, Any]:
    """Validate ranking count/rate consistency; rank positions require replay."""
    _json(report, MAX_REPORT_BYTES)
    require(type(report) is dict and _matches(dataset_sha256,HASH) and _matches(policy_sha256,HASH) and report.get("dataset_sha256")==dataset_sha256 and report.get("policy_sha256")==policy_sha256, "Candidate corpus or policy identity mismatch.")
    require(type(report.get("policy_version")) is int and report["policy_version"] in {1,2}, "Unsupported ranking policy version.")
    fields=("tournaments","positive_tournaments","negative_tournaments","top1_correct","top3_correct","top5_correct","safe_rejections","incorrect_winners","positive_incorrect_winners","negative_unsafe_winners","positive_abstentions")
    n,p,q,t1,t3,t5,safe,wrong,pwrong,nwrong,abstained=(_count(report.get(k)) for k in fields)
    require(1<=n<=500 and p+q==n and t1<=t3<=t5<=p and t1+pwrong+abstained==p and safe+nwrong==q and wrong==pwrong+nwrong, "Ranking sample conservation mismatch.")
    metrics={
        "top1_accuracy":_ratio(t1,p),"top3_hit_rate":_ratio(t3,p),"top5_hit_rate":_ratio(t5,p),
        "safe_rejection_rate":_ratio(safe,q),"incorrect_winner_rate":_ratio(wrong,n),
        "positive_incorrect_winner_rate":_ratio(pwrong,p),"negative_unsafe_winner_rate":_ratio(nwrong,q),
        "negative_false_acceptance_rate":_ratio(nwrong,q),"positive_abstention_rate":_ratio(abstained,p),
        "top1_wilson_lower":_wilson(t1,p),"top3_wilson_lower":_wilson(t3,p),"top5_wilson_lower":_wilson(t5,p),
        "safe_rejection_wilson_lower":_wilson(safe,q),
        "negative_false_acceptance_wilson_upper":1-_wilson(safe,q) if q else None,
    }
    for key,value in metrics.items():
        require(key in report,"Missing ranking metric.")
        _equal_number(report[key],value)
    for key in ("mrr","ndcg_at_5"):
        metric=report.get(key)
        require(metric is None if not p else type(metric) in (int,float) and math.isfinite(metric) and 0<=metric<=1+1e-12, "Invalid ranking position metric.")
    keys={"dataset_digest","positive_sample","negative_sample","top1_lower","safe_rejection_lower"}
    if report["policy_version"]==2:
        keys|={"top5_lower","mrr","ndcg_at_5","positive_abstention","incorrect_winner"}
    passed=_gates(report.get("gates"),keys)
    require(type(report.get("passed")) is bool and report["passed"]==passed,"Candidate acceptance verdict mismatch.")
    return {"contract_version":1,"dataset_sha256":dataset_sha256,"policy_sha256":policy_sha256,
            "report_sha256":digest(report),"integrity_verified":True,"production_approved":False}
