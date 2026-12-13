"""Bounded local static-analysis profiling; reports observed timings only."""
import math
import time
from .projects import inventory,revision
from .tracked import tracked
from .policy_cache import PolicyCache
from .policy_engine import load_packs

def profile(root,iterations=3):
    if type(iterations) is not int or not 1<=iterations<=5:raise ValueError("Iterations must be 1–5.")
    ref=revision(root);rules=load_packs();cache=PolicyCache()
    results=[]
    for i in range(iterations):
        start=time.perf_counter();cpu=time.process_time()
        snap=inventory(root,ref,policy_rules=rules,policy_cache=cache,cache_scope="profile")
        results.append({"wall_ms":round((time.perf_counter()-start)*1000,3),"process_cpu_ms":round((time.process_time()-cpu)*1000,3),**snap["analysis_work"]})
    def percentile(values,p):
        return sorted(values)[max(0,math.ceil(p*len(values))-1)] if values else None
    warm=[x["wall_ms"] for x in results[1:]]
    return {"revision":ref,"samples":results,"cold_ms":results[0]["wall_ms"],"warm_p50_ms":percentile(warm,.5),"warm_p95_ms":percentile(warm,.95),"cache_payload_bytes":cache.bytes,"coverage":"Same committed revision, policy cache cold/warm; reads and discovery still execute. Process CPU includes concurrent activity, excludes child CPU. No RSS or large-repository SLA measurement."}
