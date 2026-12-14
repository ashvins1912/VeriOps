"""Fixed-cardinality process-local request metrics; never record paths or payloads."""
from collections import Counter
import threading
import math
STATUS_CLASSES=("1xx","2xx","3xx","4xx","5xx","other")
BUCKETS=(.005,.01,.025,.05,.1,.25,.5,1,2.5,5,10,30)
class RequestMetrics:
    def __init__(self):
        self.lock=threading.Lock();self.counts=Counter();self.buckets=Counter();self.total=0;self.seconds=0.
    def observe(self,status,elapsed):
        if type(elapsed) not in (int,float) or not math.isfinite(elapsed) or elapsed<0:
            raise ValueError("Finite nonnegative request duration required.")
        group=str(status//100)+"xx" if type(status) is int and 100<=status<600 else "other"
        with self.lock:
            self.counts[group]+=1;self.total+=1;self.seconds+=max(0.,elapsed)
            for b in BUCKETS:
                if elapsed<=b:self.buckets[b]+=1
    def prometheus(self):
        with self.lock:
            rows=["# TYPE veriops_http_requests_total counter"]
            rows.extend('veriops_http_requests_total{status_class="%s"} %d'%(k,v) for k,v in ((k,self.counts[k]) for k in STATUS_CLASSES))
            rows.append("# TYPE veriops_http_request_duration_seconds histogram")
            rows.extend('veriops_http_request_duration_seconds_bucket{le="%s"} %d'%(b,self.buckets[b]) for b in BUCKETS)
            rows.extend(['veriops_http_request_duration_seconds_bucket{le="+Inf"} %d'%self.total,"veriops_http_request_duration_seconds_count %d"%self.total,"veriops_http_request_duration_seconds_sum %.9f"%self.seconds])
            return ("\n".join(rows)+"\n").encode()
