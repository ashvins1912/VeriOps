"""Dedicated browser QA server with a controlled authenticated HTTPS Git origin."""
import json
from pathlib import Path
import sys
import pytest
from git_qa_fixture import fixture,install_override
from veriops.projects import ProjectRegistry
from veriops.server import AuditStore,make_server

root=Path(sys.argv[1]).resolve()
workspace=Path(__file__).resolve().parents[1]
with fixture(root/"remote") as data, pytest.MonkeyPatch.context() as monkeypatch:
    install_override(monkeypatch,data)
    registry=ProjectRegistry(root/"state/projects.json")
    store=AuditStore(root,root/"runs",registry=registry)
    with make_server(store,port=0,dist=workspace/"frontend/dist") as server:
        print(json.dumps({"base":f"http://127.0.0.1:{server.server_port}","url":data["url"],"token":data["token"]}),flush=True)
        server.serve_forever()
