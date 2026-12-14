"""Offline recomputation of bounded, privacy-minimal operational evidence.

The collector must be independently trusted. This verifies sample arithmetic,
not completeness of real-world capture, actual peak memory or a production SLA.
"""
import hashlib
import math
import re
from .assurance_models import digest
from .production_acceptance import _decode,_read

MAX_REQUESTS=100000
ALIAS=re.compile(r"tenant-[0-9]{1,4}")
ID=re.compile(r"sample-[0-9]{1,8}")
SHA=re.compile(r"[a-f0-9]{64}")

def _number(value,low,high,integer=False):
    if type(value) not in ((int,) if integer else (int,float)) or not low<=value<=high or not math.isfinite(value):
        raise ValueError("Invalid operational measurement or budget.")
    return value

def evaluate(observations,policy):
    keys={"version","workload_sha256","min_duration_seconds","min_requests","max_p95_ms","max_error_rate","min_successful_requests_per_second","max_sampled_rss_bytes","max_tenant_error_rate"}
    extra={"planned_by_tenant","max_memory_sample_gap_seconds"}
    if not isinstance(policy,dict) or type(policy.get("version")) is not int or policy["version"] not in (1,2) or set(policy)!=(keys|extra if policy["version"]==2 else keys) or not isinstance(policy["workload_sha256"],str) or not SHA.fullmatch(policy["workload_sha256"]):
        raise ValueError("Invalid operational budget.")
    for key,lo,hi in (("min_duration_seconds",.001,86400),("max_p95_ms",.001,86400000),("max_error_rate",0,1),("min_successful_requests_per_second",.000001,100000000),("max_tenant_error_rate",0,1)):
        _number(policy[key],lo,hi)
    _number(policy["min_requests"],1,MAX_REQUESTS,True)
    _number(policy["max_sampled_rss_bytes"],1,2**50,True)
    keys={"version","workload_sha256","duration_seconds","planned_by_tenant","requests","memory_samples","memory_scope"}
    if not isinstance(observations,dict) or set(observations)!=keys or type(observations["version"]) is not int or observations["version"]!=1 or observations["workload_sha256"]!=policy["workload_sha256"]:
        raise ValueError("Invalid sample envelope or workload identity.")
    if observations["memory_scope"]!="runner_process_rss":raise ValueError("Explicit process RSS scope required.")
    duration=_number(observations["duration_seconds"],.001,86400)
    plan=observations["planned_by_tenant"]
    if not isinstance(plan,dict) or not 1<=len(plan)<=100 or any(not isinstance(k,str) or not ALIAS.fullmatch(k) for k in plan):raise ValueError("Bounded anonymous tenant plan required.")
    for n in plan.values():_number(n,1,MAX_REQUESTS,True)
    if sum(plan.values())>MAX_REQUESTS:raise ValueError("Planned request budget exceeded.")
    strict=policy["version"]==2
    if strict:
        declared=policy["planned_by_tenant"]
        if not isinstance(declared,dict) or not 1<=len(declared)<=100 or any(not isinstance(k,str) or not ALIAS.fullmatch(k) for k in declared):raise ValueError("Pinned anonymous tenant plan required.")
        for n in declared.values():_number(n,1,MAX_REQUESTS,True)
        if sum(declared.values())>MAX_REQUESTS:raise ValueError("Pinned request budget exceeded.")
        _number(policy["max_memory_sample_gap_seconds"],.001,86400)
    samples=observations["requests"];memory=observations["memory_samples"]
    if not isinstance(samples,list) or not 1<=len(samples)<=MAX_REQUESTS or not isinstance(memory,list) or not 2<=len(memory)<=10000:raise ValueError("Bounded request and memory samples required.")
    seen=set();groups={k:[] for k in plan}
    for row in samples:
        if not isinstance(row,dict) or set(row)!={"id","tenant","latency_ms","success"} or not isinstance(row["id"],str) or not ID.fullmatch(row["id"]) or row["id"] in seen or not isinstance(row["tenant"],str) or row["tenant"] not in plan or type(row["success"]) is not bool:raise ValueError("Invalid or duplicated request observation.")
        _number(row["latency_ms"],0,duration*1000)
        seen.add(row["id"]);groups[row["tenant"]].append(row)
    prior=-1;peak=0;largest_gap=0
    for row in memory:
        if not isinstance(row,dict) or set(row)!={"elapsed_seconds","rss_bytes"}:raise ValueError("Invalid memory observation.")
        elapsed=_number(row["elapsed_seconds"],0,duration)
        if elapsed<=prior:raise ValueError("Memory samples out of order.")
        if prior>=0:largest_gap=max(largest_gap,elapsed-prior)
        prior=elapsed;peak=max(peak,_number(row["rss_bytes"],1,2**50,True))
    if memory[0]["elapsed_seconds"]!=0 or memory[-1]["elapsed_seconds"]!=duration:raise ValueError("Memory observations must cover workload boundaries.")
    def summary(rows):
        n=len(rows);errors=sum(not row["success"] for row in rows);latencies=sorted(row["latency_ms"] for row in rows)
        return {"requests":n,"errors":errors,"error_rate":errors/n if n else None,"p95_ms":latencies[math.ceil(.95*n)-1] if n else None}
    tenants={k:{**summary(v),"planned":plan[k]} for k,v in sorted(groups.items())}
    total=summary(samples);throughput=(total["requests"]-total["errors"])/duration
    gates={"issuance_complete":all(v["requests"]==v["planned"] for v in tenants.values()),"minimum_requests":total["requests"]>=policy["min_requests"],"minimum_duration":duration>=policy["min_duration_seconds"],"latency":total["p95_ms"]<=policy["max_p95_ms"],"error_rate":total["error_rate"]<=policy["max_error_rate"],"successful_throughput":throughput>=policy["min_successful_requests_per_second"],"sampled_memory":peak<=policy["max_sampled_rss_bytes"],"tenant_error_rate":all(v["error_rate"] is not None and v["error_rate"]<=policy["max_tenant_error_rate"] for v in tenants.values()),"tenant_latency":all(v["p95_ms"] is not None and v["p95_ms"]<=policy["max_p95_ms"] for v in tenants.values())}
    if strict:
        gates["pinned_tenant_plan"]=plan==declared
        gates["memory_sampling_cadence"]=largest_gap<=policy["max_memory_sample_gap_seconds"]
    result={"kind":"OperationalSampleReport","version":1,"workload_sha256":policy["workload_sha256"],"observations_sha256":digest(observations),"policy_sha256":digest(policy),"duration_seconds":duration,**total,"issuance_complete":gates["issuance_complete"],"successful_requests_per_second":throughput,"sampled_peak_rss_bytes":peak,"memory_scope":observations["memory_scope"],"memory_samples":len(memory),"by_tenant":tenants,"gates":gates,"passed":all(gates.values()),"production_approved":False,"coverage":"Supplied samples only; independent runner provenance, actual peak RSS, capture completeness, sustained production workload and scheduling fairness are not proven."}
    if strict:result.update(policy_version=2,max_observed_memory_gap_seconds=largest_gap,pinned_tenant_plan_sha256=digest(declared))
    return {**result,"artifact_sha256":digest(result)}

def main():
    import argparse,json
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--observations",required=True)
    parser.add_argument("--policy",required=True)
    parser.add_argument("--policy-sha256",required=True)
    args=parser.parse_args()
    try:
        raw=_read(args.policy,16384)
        if hashlib.sha256(raw).hexdigest()!=args.policy_sha256:raise ValueError("Trusted policy digest mismatch.")
        result=evaluate(_decode(_read(args.observations,16*1024*1024)),_decode(raw))
    except (ValueError,TypeError,KeyError,OSError,OverflowError,RecursionError):
        print(json.dumps({"status":"INCOMPLETE_EVIDENCE","production_approved":False}));return 3
    print(json.dumps(result,indent=2,sort_keys=True))
    return 0 if result["passed"] else 1

if __name__=="__main__":raise SystemExit(main())
