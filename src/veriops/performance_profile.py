"""Bounded local static-analysis profiling; reports observed timings only."""
import math
import time
import subprocess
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


def compare_profiles(before,after,*,max_regression_pct=20.0,absolute_slack_ms=25.0,max_cpu_regression_pct=None,max_peak_rss_regression_pct=None,max_cache_payload_bytes=None):
    """Compare bounded static audit samples, never certify production latency.

    Require five scans per revision, four warm observations and no skipped
    inputs. The cold sample and process-lifetime RSS are descriptive only.
    The caller must run on the same otherwise-idle reviewed runner; a matching
    platform string alone cannot prove an identical environment.
    """
    import re
    from .assurance_models import digest
    for value,limit in ((max_regression_pct,100.0),(absolute_slack_ms,1000.0)):
        if type(value) not in (int,float) or not math.isfinite(value) or not 0<=value<=limit:
            raise ValueError("Invalid static performance budget.")
    def extract(report):
        if not isinstance(report,dict) or not isinstance(report.get("revision"),str) or not re.fullmatch(r"[a-f0-9]{40}",report["revision"]):
            raise ValueError("Immutable profile revision required.")
        if not isinstance(report.get("platform"),str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,80}",report["platform"]):
            raise ValueError("Bounded platform identity required.")
        samples=report.get("samples")
        if not isinstance(samples,list) or len(samples)!=5:raise ValueError("Five observed samples required.")
        counts=set();warm=[]
        for i,sample in enumerate(samples):
            if not isinstance(sample,dict):raise ValueError("Invalid sample.")
            files=sample.get("files");skipped=sample.get("skipped");duration=sample.get("wall_ms")
            if type(files) is not int or not 1<=files<=100000 or type(skipped) is not int or skipped!=0:
                raise ValueError("Incomplete or empty profile.")
            if type(duration) not in (int,float) or not math.isfinite(duration) or not 0<duration<=3600000:
                raise ValueError("Invalid observed duration.")
            counts.add(files)
            if i:warm.append(duration)
        if len(counts)!=1:raise ValueError("Inconsistent file count.")
        return next(iter(counts)),warm
    base_files,old=extract(before);head_files,new=extract(after)
    if before["platform"]!=after["platform"] or base_files!=head_files:
        raise ValueError("Incomparable platform or file count; independently review changed workloads.")
    # Nearest-rank p95 with four samples is the maximum; avoid interpolation.
    base_p95=max(old);head_p95=max(new)
    budget=max(base_p95*(1+max_regression_pct/100),base_p95+absolute_slack_ms)
    payload={"kind":"StaticPerformanceComparison","base":before["revision"],"revision":after["revision"],"platform":before["platform"],"files":head_files,"base_profile_sha256":digest(before),"head_profile_sha256":digest(after),"warm_samples_per_revision":4,"base_warm_p95_ms":base_p95,"head_warm_p95_ms":head_p95,"budget_ms":round(budget,3),"max_regression_pct":max_regression_pct,"absolute_slack_ms":absolute_slack_ms,"status":"WITHIN_OBSERVED_BUDGET" if head_p95<=budget else "OBSERVED_BUDGET_EXCEEDED","production_approved":False,"coverage":"Small-sample static analysis comparison, not a production SLA, throughput benchmark or isolated memory measurement."}
    resource_checks={}
    def relative_budget(name,old_value,new_value,limit,unit,slack=0):
        if type(limit) not in (int,float) or not math.isfinite(limit) or not 0<=limit<=100:
            raise ValueError("Invalid resource regression threshold.")
        if any(type(v) not in (int,float) or not math.isfinite(v) or v<0 for v in (old_value,new_value)):
            raise ValueError("Invalid resource measurement.")
        maximum=max(old_value*(1+limit/100),old_value+slack)
        resource_checks[name]={"before":old_value,"after":new_value,"maximum":maximum,"unit":unit,"passed":new_value<=maximum}
    if max_cpu_regression_pct is not None:
        def cpu(report):
            values=[s.get("process_cpu_ms") for s in report["samples"][1:]]
            if any(type(v) not in (int,float) or not math.isfinite(v) or not 0<=v<=3600000 for v in values):
                raise ValueError("Incomplete CPU measurements.")
            return max(values)
        relative_budget("warm_process_cpu",cpu(before),cpu(after),max_cpu_regression_pct,"ms",absolute_slack_ms)
    if max_peak_rss_regression_pct is not None:
        if any(report.get("isolated_profile_process") is not True or type(report.get("process_lifetime_peak_rss_bytes")) is not int or report["process_lifetime_peak_rss_bytes"]<=0 for report in (before,after)):
            raise ValueError("Separate process peak RSS evidence required.")
        relative_budget("process_peak_rss",before["process_lifetime_peak_rss_bytes"],after["process_lifetime_peak_rss_bytes"],max_peak_rss_regression_pct,"bytes")
    if max_cache_payload_bytes is not None:
        if type(max_cache_payload_bytes) is not int or not 0<=max_cache_payload_bytes<=2**31:
            raise ValueError("Invalid cache payload budget.")
        values=[report.get("cache_payload_bytes") for report in (before,after)]
        if any(type(v) is not int or not 0<=v<=2**63-1 for v in values):
            raise ValueError("Incomplete cache payload evidence.")
        resource_checks["cache_payload"]={"before":values[0],"after":values[1],"maximum":max_cache_payload_bytes,"unit":"bytes","passed":values[1]<=max_cache_payload_bytes}
    if resource_checks:
        payload["resource_checks"]=resource_checks
        if not all(v["passed"] for v in resource_checks.values()):payload["status"]="OBSERVED_BUDGET_EXCEEDED"
        payload["coverage"]+=" Optional CPU/cache and separate-process peak RSS budgets describe the static profiler only; RSS includes interpreter overhead and excludes child-process memory."
    return {**payload,"artifact_sha256":digest(payload)}

def _isolated_profile(root,ref):
    """Run trusted installed profiler in a fresh interpreter, never target code."""
    import json,sys
    from pathlib import Path
    from .production_acceptance import _decode
    script="import json,sys;from veriops.performance_profile import profile;print(json.dumps(profile(sys.argv[1],5,ref=sys.argv[2]),allow_nan=False))"
    proc=subprocess.run([sys.executable,"-I","-c",script,str(Path(root).resolve()),ref],capture_output=True,timeout=180,check=True)
    if len(proc.stdout)>1024*1024:raise ValueError("Profile result exceeds budget.")
    result=_decode(proc.stdout)
    if not isinstance(result,dict) or result.get("revision")!=ref:raise ValueError("Isolated profile revision mismatch.")
    return {**result,"isolated_profile_process":True}

def compare_revisions(root,base,ref,*,max_regression_pct=20.0,absolute_slack_ms=25.0,max_cpu_regression_pct=None,max_peak_rss_regression_pct=None,max_cache_payload_bytes=None):
    """Execute real paired profiles against immutable revisions without a checkout mutation."""
    import re
    from .projects import git
    for sha in (base,ref):
        if not isinstance(sha,str) or not re.fullmatch(r"[a-f0-9]{40}",sha) or git(root,"cat-file","-t",sha).strip()!=b"commit":
            raise ValueError("Available immutable commits required.")
    if max_peak_rss_regression_pct is not None:
        before=_isolated_profile(root,base);after=_isolated_profile(root,ref)
    else:
        before=profile(root,5,ref=base);after=profile(root,5,ref=ref)
    return {"before":before,"after":after,"comparison":compare_profiles(before,after,max_regression_pct=max_regression_pct,absolute_slack_ms=absolute_slack_ms,max_cpu_regression_pct=max_cpu_regression_pct,max_peak_rss_regression_pct=max_peak_rss_regression_pct,max_cache_payload_bytes=max_cache_payload_bytes)}

def main():
    import argparse,json
    parser=argparse.ArgumentParser(description="Observed static analysis performance comparison, not production certification.")
    parser.add_argument("--root",required=True)
    parser.add_argument("--base",required=True)
    parser.add_argument("--head",required=True)
    parser.add_argument("--max-regression-pct",type=float,default=20.0)
    parser.add_argument("--absolute-slack-ms",type=float,default=25.0)
    parser.add_argument("--max-cpu-regression-pct",type=float)
    parser.add_argument("--max-peak-rss-regression-pct",type=float)
    parser.add_argument("--max-cache-payload-bytes",type=int)
    args=parser.parse_args()
    try:
        result=compare_revisions(args.root,args.base,args.head,max_regression_pct=args.max_regression_pct,absolute_slack_ms=args.absolute_slack_ms,max_cpu_regression_pct=args.max_cpu_regression_pct,max_peak_rss_regression_pct=args.max_peak_rss_regression_pct,max_cache_payload_bytes=args.max_cache_payload_bytes)
    except (ValueError,OSError,RuntimeError,subprocess.SubprocessError):
        print(json.dumps({"status":"INCOMPLETE_EVIDENCE","production_approved":False}));return 3
    print(json.dumps(result,sort_keys=True,indent=2))
    return 0 if result["comparison"]["status"]=="WITHIN_OBSERVED_BUDGET" else 1

if __name__=="__main__":raise SystemExit(main())
