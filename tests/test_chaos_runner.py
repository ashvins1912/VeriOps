from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import threading
import time
from urllib.request import urlopen
from urllib.error import HTTPError
import pytest
from veriops.target_guard import authorize
from veriops.security_pentest import pentest
from veriops.load_tester import run_load
from veriops.chaos_runner import fault_proxy,chaos_test

@contextmanager
def local_service():
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*a):pass
        def do_GET(self):
            self.send_response(200)
            self.send_header("Access-Control-Allow-Origin","*")
            self.send_header("Set-Cookie","fixture=not-persisted")
            self.end_headers()
            self.wfile.write(b'{"healthy":true}')
    with ThreadingHTTPServer(("127.0.0.1",0),Handler) as server:
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        try:yield f"http://127.0.0.1:{server.server_port}/health"
        finally:server.shutdown();thread.join(timeout=5)

def test_target_lock():
    for url,consent in [("https://example.com",True),("http://127.0.0.1",False),("http://169.254.169.254",True),("http://user:pass@127.0.0.1",True)]:
        with pytest.raises(ValueError):authorize(url,consent)
    with pytest.raises(ValueError):run_load("http://127.0.0.1",True,vus=101)

def test_actual_http_posture_and_bounded_load():
    with local_service() as url:
        result=pentest(url,True,protected=True)
        assert result["http_status"]==200
        assert {"DAST_AUTH","DAST_CORS","DAST_COOKIE"}<={f["rule_id"] for f in result["findings"]}
        assert "not-persisted" not in str(result)
        load=run_load(url,True,vus=2,duration_sec=1)
        assert 0<load["requests"]<=2000 and load["sla_passed"]
        assert load["p50_ms"]<=load["p95_ms"]<=load["p99_ms"]
        from veriops.qa_results import seal,verify
        assert verify(seal("load-test",load)) and verify(seal("pentest",result))
        assert len(load["samples"])==load["requests"]
        assert "not-persisted" not in str(load)

def test_actual_chaos_proxy():
    with local_service() as url:
        with fault_proxy(authorize(url,True),latency_ms=50,error_rate_pct=100) as (proxy,stats):
            start=time.monotonic()
            with pytest.raises(HTTPError) as exc:urlopen(proxy,timeout=5)
            assert exc.value.code==503 and time.monotonic()-start>=.045
            assert stats["injected"]==1
        result=chaos_test(url,True,error_rate_pct=100)
        assert result["upstream_health_ok"] and result["faults"]["injected"]>0
        assert not result["behavior_verified"]
        from veriops.qa_results import seal,verify
        assert verify(seal("chaos-test",result))


def test_total_deadline_stops_trickling_response():
    from veriops.target_guard import request
    class Slow(BaseHTTPRequestHandler):
        def log_message(self,*args):pass
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length","100")
            self.end_headers()
            try:
                for _ in range(100):
                    self.wfile.write(b"x")
                    self.wfile.flush()
                    time.sleep(.03)
            except OSError:pass
    with ThreadingHTTPServer(("127.0.0.1",0),Slow) as server:
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        try:
            endpoint=authorize(f"http://127.0.0.1:{server.server_port}/health",True)
            start=time.monotonic()
            with pytest.raises(TimeoutError):
                request(endpoint,read_body=True,timeout=.25)
            assert time.monotonic()-start<1.5
        finally:
            server.shutdown();thread.join(timeout=5)

def test_dns_deadline_is_bounded():
    from veriops.target_guard import _resolve
    release=threading.Event()
    def slow(*args,**kwargs):
        release.wait(5)
        return []
    try:
        start=time.monotonic()
        with pytest.raises(TimeoutError):
            _resolve("localhost",80,slow,timeout=.05)
        assert time.monotonic()-start<1
    finally:
        release.set()

def test_load_reports_actual_concurrency():
    with local_service() as url:
        result=run_load(url,True,vus=3,duration_sec=1)
        assert result["measurement_complete"]
        assert result["issued_requests"]==result["requests"]
        assert 1<=result["peak_active_requests"]<=3
        assert not result["request_cap_reached"]
