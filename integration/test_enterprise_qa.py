"""Run against the dedicated QA PostgreSQL database, not production."""
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import subprocess
from concurrent.futures import ThreadPoolExecutor
from uuid import uuid4

import pytest

DSN=os.environ.get("VERIOPS_QA_DSN")
pytestmark=pytest.mark.skipif(not DSN,reason="Dedicated QA PostgreSQL required")

def test_real_qa_lifecycle(tmp_path):
    from fastapi.testclient import TestClient
    from veriops.enterprise import Store, create_app, work_once
    root=tmp_path/"repo"
    root.mkdir()
    subprocess.run(["git","init","-q",str(root)],check=True)
    (root/"app.py").write_text('def endpoint():\n    pass\n')
    (root/"api.js").write_text('router.get("/qa-orders", handler);\n')
    subprocess.run(["git","-C",str(root),"add","."],check=True)
    subprocess.run(["git","-C",str(root),"-c","user.name=QA","-c","user.email=qa@example.invalid","commit","-qm","qa source"],check=True)
    sha=subprocess.check_output(["git","-C",str(root),"rev-parse","HEAD"],text=True).strip()
    store=Store(DSN)
    store.initialize()
    tenant_a,tenant_b=str(uuid4()),str(uuid4())
    operator,viewer,other=(secrets.token_urlsafe(40) for _ in range(3))
    store.provision(tenant_a,"operator",operator)
    store.provision(tenant_a,"viewer",viewer)
    store.provision(tenant_b,"operator",other)
    project=store.register(tenant_a,"QA source",root,repo_name="example/qa",installation_id=12345)
    secret=secrets.token_hex(32)
    app=create_app(store,secret)
    headers=lambda token: {"Authorization":"Bearer "+token}
    with TestClient(app) as client:
        assert client.get("/v1/projects").status_code==401
        assert client.get("/v1/projects",headers=headers(other)).json()==[]
        assert client.get("/v1/projects",headers=headers(operator)).json()[0]["id"]==project
        body={"project_id":project,"revision":sha}
        assert client.post("/v1/runs",json=body,headers=headers(viewer)).status_code==403
        assert client.post("/v1/runs",json=body,headers=headers(other)).status_code==404
        request_headers={**headers(operator),"Idempotency-Key":"qa-"+uuid4().hex}
        first=client.post("/v1/runs",json=body,headers=request_headers)
        assert first.status_code==202,first.text
        run=first.json()["id"]
        assert client.post("/v1/runs",json=body,headers=request_headers).json()["id"]==run
        assert client.get("/v1/runs/"+run,headers=headers(other)).status_code==404
        assert work_once(store)
        detail=client.get("/v1/runs/"+run,headers=headers(viewer)).json()
        assert detail["status"]=="scanned"
        assert detail["result"]["revision"]==sha
        assert any(r["path"]=="/qa-orders" for r in detail["result"]["routes"])
        event={"action":"opened","installation":{"id":12345},"repository":{"full_name":"example/qa"},"pull_request":{"number":7,"head":{"sha":sha}}}
        payload=json.dumps(event).encode()
        signature="sha256="+hmac.new(secret.encode(),payload,hashlib.sha256).hexdigest()
        delivery=uuid4().hex
        wh={"X-GitHub-Event":"pull_request","X-GitHub-Delivery":delivery,"X-Hub-Signature-256":signature}
        assert client.post("/v1/webhooks/github",content=payload,headers={**wh,"X-Hub-Signature-256":"bad"}).status_code==401
        x=client.post("/v1/webhooks/github",content=payload,headers=wh)
        assert x.status_code==202,x.text
        assert client.post("/v1/webhooks/github",content=payload,headers=wh).json()==x.json()
        assert work_once(store)
        assert client.get("/v1/runs/"+x.json()["id"],headers=headers(operator)).json()["status"]=="scanned"
        assert client.get("/v1/events",headers=headers(operator)).json()
        assert all("root" not in p for p in client.get("/v1/projects",headers=headers(operator)).json())
