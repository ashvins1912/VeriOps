"""Bounded local static-analysis profiling; reports observed timings only."""
import math
import time
from .projects import inventory,revision
from .policy_cache import PolicyCache
from .policy_engine import load_packs

def profile(root,iterations=3,ref=None):
    if type(iterations) is not int or not 1<=iterations<=5:raise ValueError("Iterations must be 1–5.")
    import platform
    ref=ref or revision(root);rules=load_packs();cache=PolicyCache()
    results=[]
    for i in range(iterations):
        start=time.perf_counter();cpu=time.process_time()
        snap=inventory(root,ref,policy_rules=rules,policy_cache=cache,cache_scope="profile")
        results.append({"wall_ms":round((time.perf_counter()-start)*1000,3),"process_cpu_ms":round((time.process_time()-cpu)*1000,3),"files":snap["scanned_files"],"skipped":snap["skipped_files"],**snap["analysis_work"]})
    def percentile(values,p):
        return sorted(values)[max(0,math.ceil(p*len(values))-1)] if values else None
    warm=[x["wall_ms"] for x in results[1:]]
    rss=None
    try:
        import resource,sys
        rss=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss*(1 if sys.platform=="darwin" else 1024)
    except ImportError:pass
    return {"revision":ref,"platform":platform.system()+"-"+platform.machine(),"process_lifetime_peak_rss_bytes":rss,"samples":results,"cold_ms":results[0]["wall_ms"],"warm_p50_ms":percentile(warm,.5),"warm_p95_ms":percentile(warm,.95),"cache_payload_bytes":cache.bytes,"coverage":"Same committed revision, policy cache cold/warm; reads and discovery still execute. Process CPU includes concurrent activity, excludes child CPU. RSS is process-lifetime high-water where supported, not per-scan memory. No production SLA measurement."}


def scale_profile(files=1000):
    """Isolated synthetic repository; no changes to user repositories or external services."""
    import tempfile
    import subprocess
    import os
    from pathlib import Path
    from .analysis_context import analysis_scope
    if type(files) is not int or not 10<=files<=1500:raise ValueError("Scale fixture requires 10–1500 files.")
    env={k:v for k,v in os.environ.items() if k in {"PATH","HOME","USERPROFILE","SYSTEMROOT","WINDIR","TEMP","TMP","TMPDIR","LANG"}}
    env.update(GIT_CONFIG_NOSYSTEM="1",GIT_CONFIG_GLOBAL=os.devnull)
    with tempfile.TemporaryDirectory(prefix="veriops-scale-") as folder:
        root=Path(folder);src=root/"src";src.mkdir()
        def call(*args):
            subprocess.run(["git","-C",str(root),"-c","core.hooksPath="+os.devnull,*args],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True,timeout=60)
        call("init","-q")
        for i in range(files):
            (src/f"f{i:04d}.py").write_text(f"def value_{i}():\n    return {i}\n",encoding="utf-8")
        def commit():
            call("add","--all")
            call("-c","user.name=QA","-c","user.email=qa@example.invalid","commit","-qm","synthetic")
        commit();ref=revision(root);rules=load_packs();cache=PolicyCache()
        def measure(ref):
            start=time.perf_counter();cpu=time.process_time()
            with analysis_scope(root,ref) as context:
                snap=inventory(root,ref,policy_rules=rules,policy_cache=cache,cache_scope="synthetic")
                work=dict(context.stats)
            return {"wall_ms":round((time.perf_counter()-start)*1000,3),"process_cpu_ms":round((time.process_time()-cpu)*1000,3),"files":snap["scanned_files"],"skipped":snap["skipped_files"],**snap["analysis_work"],**work},snap
        cold,_=measure(ref);warm,_=measure(ref)
        (src/"f0000.py").write_text("def value_0():\n    return 99999\n",encoding="utf-8");commit()
        changed=revision(root);incremental,snap=measure(changed)
        full=inventory(root,changed,policy_rules=rules)
        same=all(snap[k]==full[k] for k in full if k!="analysis_work")
        rss=None
        try:
            import resource,sys
            rss=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss*(1 if sys.platform=="darwin" else 1024)
        except ImportError:pass
        return {"fixture_files":files,"cold":cold,"warm":warm,"incremental":incremental,"full_scan_equivalent":same,"process_lifetime_peak_rss_bytes":rss,"cache_payload_bytes":cache.bytes,"scope":"Synthetic trivial Python files only; process lifetime high-water RSS, not per-audit memory; no real repository, concurrency or production SLA claim."}
