import os
import pytest
from veriops.isolated_tests import enabled,run_isolated
from veriops.pipeline import pytest_run
from test_universal import fixture

def test_isolated_mode_never_falls_back(tmp_path,monkeypatch):
    monkeypatch.setenv("VERIOPS_EXECUTION_MODE","docker")
    monkeypatch.delenv("VERIOPS_TEST_SANDBOX_IMAGE",raising=False)
    assert enabled()
    with pytest.raises(ValueError,match="approved local test image"):
        run_isolated(tmp_path,"pytest",tmp_path/"out.xml",["tests/"])
    monkeypatch.delenv("VERIOPS_JVM_SANDBOX_IMAGE",raising=False)
    with pytest.raises(ValueError,match="approved local test image"):
        run_isolated(tmp_path,"maven",tmp_path/"out.xml")
    with pytest.raises(ValueError,match="offline"):
        run_isolated(tmp_path,"unsupported",tmp_path/"out.xml")

@pytest.mark.skipif(not os.getenv("VERIOPS_TEST_SANDBOX_IMAGE"),reason="Approved local Docker image required")
def test_actual_offline_pytest(tmp_path,monkeypatch):
    root=fixture(tmp_path/"repo",{"src/service.py":"def value():\n    return 7\n","tests/test_sample.py":"from service import value\ndef test_value():\n    assert value()==7\n"})
    monkeypatch.setenv("VERIOPS_EXECUTION_MODE","docker")
    out=tmp_path/"out";out.mkdir()
    result=pytest_run(root,out,"green",["tests/"])
    assert result["exit_code"]==0 and result["tests"]==1
    assert not (out/"green.xml").exists()


@pytest.mark.skipif(not os.getenv("VERIOPS_TEST_SANDBOX_IMAGE"),reason="Approved local Docker image required")
def test_actual_offline_security_boundaries(tmp_path,monkeypatch):
    # Synthetic sentinel only; never read actual host credentials or contact a remote service.
    monkeypatch.setenv("VERIOPS_QA_SECRET_SENTINEL","synthetic-not-a-real-secret")
    root=fixture(tmp_path/"repo",{"tests/test_boundary.py":'''
import os
from pathlib import Path
import pytest

def test_boundary():
    assert os.getuid()==65534 and os.getgid()==65534
    status=dict(line.split(":",1) for line in Path("/proc/self/status").read_text().splitlines() if ":" in line)
    assert status["NoNewPrivs"].strip()=="1"
    assert int(status["CapEff"].strip(),16)==0
    assert int(status["CapBnd"].strip(),16)==0
    assert {p.name for p in Path("/sys/class/net").iterdir()}=={"lo"}
    assert "VERIOPS_QA_SECRET_SENTINEL" not in os.environ
    assert not Path("/var/run/docker.sock").exists()
    assert not Path("/input/.git").exists()
    assert not Path("/input/untracked-secret.txt").exists()
    with pytest.raises(OSError):
        Path("/input/unauthorized.txt").write_text("synthetic")
    with pytest.raises(OSError):
        Path("/app/unauthorized.txt").write_text("synthetic")
    Path("/tmp/allowed.txt").write_text("synthetic")
'''})
    (root/"untracked-secret.txt").write_text("synthetic-not-a-real-secret")
    out=tmp_path/"evidence.xml"
    result=run_isolated(root,"pytest",out,["tests/"])
    assert result.returncode==0
    import xml.etree.ElementTree as ET
    cases=list(ET.parse(out).getroot().iter("testcase"))
    assert len(cases)==1 and cases[0].get("name")=="test_boundary"
    assert all(cases[0].find(tag) is None for tag in ("failure","error","skipped"))
    assert not (root/"unauthorized.txt").exists()


@pytest.mark.skipif(not os.getenv("VERIOPS_TEST_SANDBOX_IMAGE"),reason="Approved local Docker image required")
def test_reviewed_deep_runtime_http_database_transaction_on_committed_bytes(tmp_path):
    """Real offline container: HTTP service, SQLite transaction, rollback, immutable source."""
    import json,hashlib
    from veriops.projects import revision
    from veriops.deep_system import committed_report,digest
    from veriops.deep_runtime_evidence import run
    source='''
import json, sqlite3, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.request import Request,urlopen
from urllib.error import HTTPError

def test_http_database_transaction(tmp_path):
    db=tmp_path/"fixture.db"
    with sqlite3.connect(db) as conn:conn.execute("create table orders (quantity integer not null)")
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            payload=json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            value=payload.get("quantity")
            try:
                with sqlite3.connect(db) as conn:
                    if type(value) is not int:raise ValueError()
                    conn.execute("insert into orders values (?)",(value,))
                    if value<0:raise ValueError()
                status=200
            except ValueError:status=422
            self.send_response(status);self.end_headers()
        def log_message(self,*args):pass
    with ThreadingHTTPServer(("127.0.0.1",0),Handler) as server:
        worker=threading.Thread(target=server.serve_forever,daemon=True);worker.start()
        try:
            for value,expected in [(2,200),(-1,422),("bad",422)]:
                request=Request("http://127.0.0.1:"+str(server.server_port),data=json.dumps({"quantity":value}).encode(),method="POST")
                try:
                    with urlopen(request,timeout=2) as response:actual=response.status
                except HTTPError as response:
                    with response:actual=response.code
                assert actual==expected
            with sqlite3.connect(db) as conn:assert conn.execute("select quantity from orders").fetchall()==[(2,)]
        finally:server.shutdown();worker.join(timeout=3)
'''
    root=fixture(tmp_path/"repo",{"tests/test_flow.py":source})
    ref=revision(root);static=committed_report(root,ref)
    plan={"revision":ref,"source_report_sha256":static["report_sha256"],"adapter":"pytest","image":os.environ["VERIOPS_TEST_SANDBOX_IMAGE"],"expected_test_ids":["tests.test_flow::test_http_database_transaction"],"test_paths":["tests/test_flow.py"],"finding_ids":[]}
    path=tmp_path/"plan.json";raw=json.dumps(plan).encode();path.write_bytes(raw)
    (root/"tests/test_flow.py").write_text("raise AssertionError('dirty checkout must not execute')\n")
    result=run(root,path,hashlib.sha256(raw).hexdigest(),True)
    assert result["runtime_status"]=="PASSED_REVIEWED_SUITE",result
    assert result["evidence"]["tests"]==1 and not result["full_integration_verified"]
    assert result["evidence_sha256"]==digest({k:v for k,v in result.items() if k!="evidence_sha256"})
    assert (root/"tests/test_flow.py").read_text().startswith("raise AssertionError")
