"""Fixed-route fault simulation through a disposable local reverse proxy."""
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import random
import threading
import time
from .target_guard import authorize,request
from .load_tester import run_load

@contextmanager
def fault_proxy(endpoint,latency_ms=0,error_rate_pct=0,fault_status=503,malformed_json=False):
    if type(latency_ms) is not int or not 0<=latency_ms<=2000 or type(error_rate_pct) is not int or not 0<=error_rate_pct<=100 or fault_status not in {429,503,504} or type(malformed_json) is not bool:
        raise ValueError("Invalid fault budget.")
    rng=random.Random(42);lock=threading.Lock();stats={"injected":0,"forwarded":0}
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args):pass
        def do_GET(self):
            if self.path!="/probe":
                self.send_error(404);return
            with lock:
                inject=rng.randrange(100)<error_rate_pct
                stats["injected" if inject else "forwarded"]+=1
            time.sleep(latency_ms/1000)
            try:
                if inject:status,body=fault_status,b'{"fault":"injected"}'
                else:
                    status,_,body=request(endpoint,read_body=True)
                    if malformed_json:body=b'{"incomplete":'
            except Exception:status,body=502,b'{"error":"upstream unavailable"}'
            self.send_response(status);self.send_header("Content-Type","application/json");self.send_header("Content-Length",str(len(body)));self.end_headers()
            try:self.wfile.write(body)
            except OSError:pass
    with ThreadingHTTPServer(("127.0.0.1",0),Handler) as server:
        server.daemon_threads=True
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        try:yield f"http://127.0.0.1:{server.server_port}/probe",stats
        finally:server.shutdown();thread.join(timeout=5)

def chaos_test(target,confirm_authorized_target=False,latency_ms=0,error_rate_pct=0,fault_status=503,malformed_json=False):
    endpoint=authorize(target,confirm_authorized_target)
    before,_,_=request(endpoint)
    with fault_proxy(endpoint,latency_ms,error_rate_pct,fault_status,malformed_json) as (proxy,stats):
        report=run_load(proxy,True,vus=1,duration_sec=3)
    after,_,_=request(endpoint)
    return {"before_status":before,"after_status":after,"upstream_responded":True,"upstream_health_ok":200<=after<300,"faults":dict(stats),"load":report,"behavior_verified":False,"coverage":"Fixed read-only proxy probes; does not establish client retries, UI fallback or crash-free behavior."}
