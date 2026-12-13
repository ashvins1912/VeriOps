"""Bounded concurrent read-only traffic and measured latency distributions."""
import asyncio
from concurrent.futures import ThreadPoolExecutor
import threading
import math
import os
import time
from .target_guard import authorize,request
def percentile(values,p):
    if not values:return None
    ordered=sorted(values);return round(ordered[max(0,math.ceil(len(ordered)*p)-1)],2)
def run_load(target,confirm_authorized_target=False,vus=2,duration_sec=5,ramp_up_sec=0,max_p95_ms=1000,max_error_rate=0.05):
    cap=min(100,max(1,int(os.environ.get("VERIOPS_MAX_LOAD_VUS","20"))))
    if type(vus) is not int or not 1<=vus<=cap or type(duration_sec) is not int or not 1<=duration_sec<=30 or type(ramp_up_sec) is not int or not 0<=ramp_up_sec<duration_sec:
        raise ValueError("Invalid VU, duration or ramp-up budget.")
    if type(max_p95_ms) not in {int,float} or not 1<=max_p95_ms<=60000 or type(max_error_rate) not in {int,float} or not 0<=max_error_rate<=1:
        raise ValueError("Invalid SLA threshold.")
    endpoint=authorize(target,confirm_authorized_target)
    async def run():
        samples=[];errors=0;issued=0;start=time.monotonic();deadline=start+duration_sec
        active=peak=0;lock=threading.Lock()
        def measured():
            nonlocal active,peak
            with lock:
                active+=1;peak=max(peak,active)
            try:return request(endpoint)
            finally:
                with lock:active-=1
        async def worker(i):
            nonlocal errors,issued
            await asyncio.sleep(i*ramp_up_sec/vus)
            while time.monotonic()<deadline and issued<2000:
                issued+=1;begin=time.monotonic()
                try:
                    status,_,_=await asyncio.get_running_loop().run_in_executor(pool,measured)
                    if not 200<=status<300:errors+=1
                except (OSError,ValueError,TimeoutError):errors+=1
                except Exception:errors+=1
                samples.append((time.monotonic()-begin)*1000)
                # Bound aggregate issuance even on immediate responses.
                await asyncio.sleep(min(max(.05,vus/100),max(0,deadline-time.monotonic())))
        # One bounded executor slot per configured VU, not the interpreter's
        # smaller default pool. Every issued sample is drained before reporting.
        with ThreadPoolExecutor(max_workers=vus) as pool:
            await asyncio.gather(*(worker(i) for i in range(vus)))
        elapsed=time.monotonic()-start;n=len(samples);p95=percentile(samples,.95);rate=errors/n if n else None
        complete=issued==n and issued<2000
        return {"measurement_complete":complete,"issued_requests":issued,"peak_active_requests":peak,"configured_duration_sec":duration_sec,"request_cap_reached":issued>=2000,"requests":n,"errors":errors,"error_rate":rate,"elapsed_sec":round(elapsed,3),"rps":round(n/elapsed,2),"p50_ms":percentile(samples,.5),"p95_ms":p95,"p99_ms":percentile(samples,.99),"sla_passed":bool(complete and n and p95<=max_p95_ms and rate<=max_error_rate),"vus":vus,"limitations":"Client-observed latency, including failures and executor scheduling; elapsed includes bounded request drain. Peak active requests is not server concurrency. No production SLA certification."}
    return asyncio.run(run())
