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
