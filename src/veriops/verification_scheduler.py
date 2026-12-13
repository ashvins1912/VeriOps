"""Bounded synchronous candidate worker pool, no background jobs."""
from concurrent.futures import ThreadPoolExecutor
import os
import time
import threading

# Across simultaneous calls in this process. Each worker uses one independently
# bounded sandbox. Not a cross-process or enterprise scheduler.
_slots=threading.BoundedSemaphore(2)
def run_candidates(options,worker):
    if not 1<=len(options)<=3:raise ValueError("Candidate budget exceeded.")
    cap=int(os.environ.get("VERIOPS_VERIFY_WORKERS","1"))
    if not 1<=cap<=2:raise ValueError("Verification worker budget must be 1 or 2.")
    workers=min(cap,len(options))
    def run(option):
        with _slots:
            started=time.monotonic()
            result=worker(option)
            return {**result,"elapsed_ms":round((time.monotonic()-started)*1000,2)}
    start=time.monotonic()
    with ThreadPoolExecutor(max_workers=workers) as pool:
        outcomes=list(pool.map(run,options))
    return outcomes,{"workers":workers,"elapsed_ms":round((time.monotonic()-start)*1000,2),"scope":"Local bounded candidate workers; per-process maximum two. Not a distributed queue."}
