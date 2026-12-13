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
