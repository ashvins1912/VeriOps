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
