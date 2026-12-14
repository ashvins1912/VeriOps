"""Fixed-cardinality tenant-scoped queue gauges."""
import math

def render(metrics):
    for state in ("queued","running","expired"):
        if type(metrics[state]) is not int or metrics[state]<0:
            raise ValueError("Invalid queue count.")
    age=metrics["oldest"]
    if type(age) not in (int,float) or not math.isfinite(age) or age<0:
        raise ValueError("Invalid queue age.")
    rows=["# TYPE veriops_scan_queue_jobs gauge"]
    rows.extend('veriops_scan_queue_jobs{state="%s"} %d'%(state,metrics[state]) for state in ("queued","running","expired"))
    rows.extend(["# TYPE veriops_scan_queue_oldest_seconds gauge","veriops_scan_queue_oldest_seconds %.6f"%metrics["oldest"]])
    return ("\n".join(rows)+"\n").encode()
