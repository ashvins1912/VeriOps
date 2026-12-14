import pytest
from veriops.synthetic_authorization_qa import run
from veriops.assurance_models import digest

def test_actual_in_process_authorization_and_input_validation(monkeypatch):
    import socket
    def blocked(*args,**kwargs):raise AssertionError("Network access forbidden in fixture.")
    monkeypatch.setattr(socket,"create_connection",blocked)
    monkeypatch.setattr(socket,"getaddrinfo",blocked)
    monkeypatch.setattr(socket.socket,"connect",blocked)
    report=run("a"*40)
    assert report["passed"] and all(report["checks"].values())
    assert [r["status"] for r in report["observations"]]==[200,404,404,403,422,422,200]
    assert len(report["observations"])==7
    assert report["transport"]=="in_process_asgi" and not report["production_approved"]
    assert report["artifact_sha256"]==digest({k:v for k,v in report.items() if k!="artifact_sha256"})
    assert run("a"*40)==report
    with pytest.raises(ValueError):run("HEAD")
