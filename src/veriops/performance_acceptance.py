"""Check observed read-only analysis performance against an operator-pinned policy.

This is a local workload gate, not a production capacity certification.
"""
import hashlib
import json
import math
import re
from pathlib import Path

HEX=re.compile(r"[a-f0-9]{64}")
REV=re.compile(r"[a-f0-9]{40}|[a-f0-9]{64}")
def load(path):
    with Path(path).open("rb") as stream:
        raw=stream.read(1024*1024+1)
    if len(raw)>1024*1024:raise ValueError("Performance input exceeds budget.")
    return json.loads(raw),hashlib.sha256(raw).hexdigest()

def number(value):
    return type(value) in (int,float) and math.isfinite(value) and value>=0

def evaluate(report_path,policy_path,policy_sha256):
    report,report_digest=load(report_path)
    policy,digest=load(policy_path)
    fields={"revision","platform","min_files","min_warm_samples","max_cold_ms","max_warm_p95_ms","max_peak_rss_bytes","max_cache_bytes"}
    if not isinstance(policy_sha256,str) or not HEX.fullmatch(policy_sha256) or digest!=policy_sha256:
        raise ValueError("Performance policy digest mismatch.")
    if not isinstance(policy,dict) or set(policy)!=fields:raise ValueError("Invalid performance policy.")
    if not isinstance(policy["revision"],str) or not REV.fullmatch(policy["revision"]) or not isinstance(policy["platform"],str) or not policy["platform"]:
        raise ValueError("Invalid workload scope.")
    for key in ("min_files","min_warm_samples"):
        if type(policy[key]) is not int or policy[key]<1:raise ValueError("Invalid sample requirement.")
    if not 2<=policy["min_warm_samples"]<=4:raise ValueError("At least two warm observations required.")
    for key in ("max_cold_ms","max_warm_p95_ms","max_peak_rss_bytes","max_cache_bytes"):
        if not number(policy[key]) or policy[key]<=0:raise ValueError("Invalid performance threshold.")
    if not isinstance(report,dict):raise ValueError("Invalid report.")
    samples=report.get("samples")
    if not isinstance(samples,list) or not 1<=len(samples)<=5:raise ValueError("Invalid sample count.")
    for row in samples:
        if not isinstance(row,dict) or not number(row.get("wall_ms")) or type(row.get("files")) is not int or type(row.get("skipped")) is not int or row["files"]<0 or row["skipped"]<0:
            raise ValueError("Invalid measurement or coverage.")
    warm=sorted(row["wall_ms"] for row in samples[1:])
    p95=warm[math.ceil(.95*len(warm))-1] if warm else None
    rss=report.get("process_lifetime_peak_rss_bytes");cache=report.get("cache_payload_bytes")
    gates={"scope":report.get("revision")==policy["revision"] and report.get("platform")==policy["platform"],
           "sample_count":len(warm)>=policy["min_warm_samples"],
           "complete_coverage":all(row["files"]>=policy["min_files"] and row["files"]==samples[0]["files"] and row["skipped"]==0 for row in samples),
           "cold_latency":samples[0]["wall_ms"]<=policy["max_cold_ms"],
           "warm_latency":p95 is not None and p95<=policy["max_warm_p95_ms"],
           "memory":number(rss) and rss>0 and rss<=policy["max_peak_rss_bytes"],
           "cache":number(cache) and cache<=policy["max_cache_bytes"]}
    return {"passed":all(gates.values()),"gates":gates,"report_sha256":report_digest,"policy_sha256":digest,
            "warm_p95_ms":p95,"scope":"Operator-defined observed workload; no independent measurement authenticity, production SLA or calibration claim."}
