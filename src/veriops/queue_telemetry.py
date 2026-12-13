"""Fixed-cardinality tenant-scoped queue gauges."""
def render(metrics):
    rows=["# TYPE veriops_scan_queue_jobs gauge"]
    rows.extend('veriops_scan_queue_jobs{state="%s"} %d'%(state,metrics[state]) for state in ("queued","running","expired"))
    rows.extend(["# TYPE veriops_scan_queue_oldest_seconds gauge","veriops_scan_queue_oldest_seconds %.6f"%metrics["oldest"]])
    return ("\n".join(rows)+"\n").encode()
