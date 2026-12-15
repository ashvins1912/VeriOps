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
    store=Store(DSN,repository_root=tmp_path)
    store.initialize()
    tenant_a,tenant_b=str(uuid4()),str(uuid4())
    operator,viewer,other=(secrets.token_urlsafe(40) for _ in range(3))
    store.provision(tenant_a,"operator",operator)
    store.provision(tenant_a,"viewer",viewer)
    store.provision(tenant_b,"operator",other)
    browser_admin,browser_qa=(secrets.token_urlsafe(40) for _ in range(2))
    store.provision(tenant_a,"admin",browser_admin)
    store.provision(tenant_a,"qa",browser_qa)
    project=store.register(tenant_a,"QA source",root,repo_name="example/qa",installation_id=12345)
    secret=secrets.token_hex(32)
    app=create_app(store,secret)
    headers=lambda token: {"Authorization":"Bearer "+token,"Idempotency-Key":"qa-"+uuid4().hex}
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
        assert client.post("/v1/runs",json={**body,"revision":"0"*40},headers=request_headers).status_code==409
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


        # Exercise real concurrent submissions and lease fencing in PostgreSQL.
        key="concurrent-"+uuid4().hex
        with ThreadPoolExecutor(max_workers=8) as pool:
            ids=list(pool.map(lambda _:store.enqueue(tenant_a,project,sha,key,"operator")["id"],range(12)))
        assert len(set(ids))==1
        first_lease=store.claim()
        assert first_lease["id"]==ids[0]
        with store.connect() as conn:
            conn.execute("UPDATE runs SET lease_until=now()-interval '1 second' WHERE id=%s",(ids[0],))
        second_lease=store.claim()
        assert second_lease["id"]==ids[0] and second_lease["lease"]!=first_lease["lease"]
        assert not store.renew(first_lease)
        assert store.renew(second_lease)
        assert not store.finish(first_lease,error="stale worker")
        from veriops.projects import inventory
        assert store.finish(second_lease,result=inventory(root,sha))
        assert store.run(tenant_a,ids[0])["status"]=="scanned"
    # Real HTTP server, real subprocess worker, and official MCP stdio client.
    import asyncio
    import socket
    import sys
    import threading
    import time
    import uvicorn
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client
    from veriops.client import Client
    from veriops.pr_review import report
    sock=socket.socket()
    sock.bind(("127.0.0.1",0))
    sock.listen(128)
    port=sock.getsockname()[1]
    api_url=f"http://127.0.0.1:{port}"
    app=create_app(store,secret,Path.cwd()/"frontend/dist")
    server=uvicorn.Server(uvicorn.Config(app,log_level="warning",access_log=False))
    thread=threading.Thread(target=lambda:server.run(sockets=[sock]),daemon=True)
    thread.start()
    try:
        deadline=time.monotonic()+15
        while not server.started and time.monotonic()<deadline:
            time.sleep(.05)
        assert server.started
        client=Client(api_url,operator)
        assert client.projects()[0]["id"]==project
        queued=client.scan(project,sha,"worker-"+uuid4().hex)
        subprocess.run([sys.executable,"-m","veriops.enterprise","worker","--once"],env={**os.environ,"VERIOPS_DATABASE_URL":DSN},check=True,timeout=60)
        result=client.run(queued["id"])
        assert result["status"]=="scanned" and result["result"]["revision"]==sha
        assert sha in report(result)

        async def exercise_mcp():
            params=StdioServerParameters(command=sys.executable,args=["-m","veriops.mcp_server"],env={**os.environ,"VERIOPS_API_URL":api_url,"VERIOPS_API_TOKEN":operator})
            async with stdio_client(params) as (read,write):
                async with ClientSession(read,write) as session:
                    await session.initialize()
                    tools=await session.list_tools()
                    assert {t.name for t in tools.tools}>={"list_projects","queue_scan","list_runs","get_evidence"}
                    projects=await session.call_tool("list_projects",{})
                    assert not projects.isError
                    assert project in json.dumps(projects.model_dump())
                    evidence=await session.call_tool("get_evidence",{"run_id":queued["id"]})
                    assert not evidence.isError
                    assert sha in json.dumps(evidence.model_dump())
        asyncio.run(exercise_mcp())
        if os.environ.get("VERIOPS_QA_BROWSER")=="1":
            (tmp_path/tenant_a).mkdir()
            subprocess.run(["git","clone","--no-local","-q",str(root),str(tmp_path/tenant_a/"browser-import")],check=True)
            subprocess.run(["node","frontend/qa_enterprise.mjs"],env={**os.environ,"VERIOPS_API_URL":api_url,"VERIOPS_API_TOKEN":operator,"VERIOPS_QA_ADMIN_TOKEN":browser_admin,"VERIOPS_QA_QA_TOKEN":browser_qa,"VERIOPS_QA_VIEWER_TOKEN":viewer,"VERIOPS_QA_PROJECT":project,"VERIOPS_QA_REVISION":sha},check=True,timeout=90)
    finally:
        server.should_exit=True
        thread.join(timeout=10)
        sock.close()
        # The browser intentionally queues a scan without a worker. Do not
        # leave this tenant's queued fixtures for later global scheduler tests.
        for run in store.runs(tenant_a):
            if run["status"]=="queued":
                store.cancel_queued(tenant_a,run["id"],"operator")

def test_database_rls_without_application_filter(tmp_path):
    from veriops.enterprise import Store
    from psycopg import sql
    store=Store(DSN);store.initialize()
    tenant_a,tenant_b=str(uuid4()),str(uuid4())
    store.provision(tenant_a,"operator",secrets.token_urlsafe(40))
    store.provision(tenant_b,"operator",secrets.token_urlsafe(40))
    role="tenant_"+uuid4().hex[:12]
    with store.connect() as conn:
        conn.execute(sql.SQL("CREATE ROLE {} NOLOGIN").format(sql.Identifier(role)))
    try:
        store.initialize_rls(role)
        with store.connect() as conn:
            conn.execute("INSERT INTO audit_events(tenant_id,actor,action,subject) VALUES (%s,'qa','test','a'),(%s,'qa','test','b')",(tenant_a,tenant_b))
            conn.execute(sql.SQL("SET LOCAL ROLE {}").format(sql.Identifier(role)))
            conn.execute("SELECT set_config('veriops.tenant_id',%s,true)",(tenant_a,))
            assert conn.execute("SELECT row_security_active('audit_events') AS active").fetchone()["active"]
            assert {r["tenant_id"] for r in conn.execute("SELECT tenant_id FROM audit_events").fetchall()}=={tenant_a}
            conn.execute("SELECT set_config('veriops.tenant_id','',true)")
            assert conn.execute("SELECT count(*) AS n FROM audit_events").fetchone()["n"]==0
    finally:
        with store.connect() as conn:
            for table in ("projects","runs","audit_events","candidate_approvals","finding_reviews","workspaces","workspace_projects"):
                for policy in ("veriops_tenant_scope","veriops_tenant_guard"):
                    conn.execute(sql.SQL("DROP POLICY IF EXISTS {} ON {}").format(sql.Identifier(policy),sql.Identifier(table)))
                conn.execute(sql.SQL("ALTER TABLE {} DISABLE ROW LEVEL SECURITY").format(sql.Identifier(table)))
            conn.execute(sql.SQL("DROP OWNED BY {}").format(sql.Identifier(role)))
            conn.execute(sql.SQL("DROP ROLE {}").format(sql.Identifier(role)))


def test_tenant_worker_budget_and_queued_cancellation(tmp_path,monkeypatch):
    from veriops.enterprise import Store
    store=Store(DSN);store.initialize()
    tenant=str(uuid4());store.provision(tenant,"operator",secrets.token_urlsafe(40))
    root=tmp_path/"repo";root.mkdir()
    subprocess.run(["git","init","-q",str(root)],check=True)
    (root/"app.py").write_text("x=1\n")
    subprocess.run(["git","-C",str(root),"add","."],check=True)
    subprocess.run(["git","-C",str(root),"-c","user.name=QA","-c","user.email=qa@example.invalid","commit","-qm","fixture"],check=True)
    ref=subprocess.check_output(["git","-C",str(root),"rev-parse","HEAD"],text=True).strip()
    project=store.register(tenant,"Budget fixture",root)
    ids=[store.enqueue(tenant,project,ref,"budget-"+uuid4().hex,"operator")["id"] for _ in range(3)]
    other=str(uuid4());store.provision(other,"operator",secrets.token_urlsafe(40))
    other_root=tmp_path/"other-repo"
    subprocess.run(["git","clone","--local","-q",str(root),str(other_root)],check=True)
    other_project=store.register(other,"Second budget fixture",other_root)
    other_id=store.enqueue(other,other_project,ref,"budget-"+uuid4().hex,"operator")["id"]
    monkeypatch.setenv("VERIOPS_TENANT_ACTIVE_SCANS","1")
    with ThreadPoolExecutor(max_workers=3) as pool:
        jobs=[x for x in pool.map(lambda _:store.claim(),range(3)) if x is not None]
    own=[job for job in jobs if job["tenant_id"]==tenant]
    second=[job for job in jobs if job["tenant_id"]==other]
    # A cap of one is per tenant, not a cap of one across the global queue.
    assert len(own)==1 and own[0]["id"] in ids
    assert len(second)==1 and second[0]["id"]==other_id
    assert len(jobs)==2
    assert store.claim() is None
    remaining=[i for i in ids if i!=own[0]["id"]]
    assert store.cancel_queued(tenant,remaining[0],"operator")["status"]=="blocked"
    assert store.finish(second[0],error="QA fixture")
    assert store.finish(own[0],error="QA fixture")
    next_job=store.claim()
    assert next_job["id"]==remaining[1]
    assert store.finish(next_job,error="QA fixture")


def test_running_cancel_fences_results_and_expired_jobs(tmp_path,monkeypatch):
    from veriops.enterprise import Store,create_app
    from fastapi.testclient import TestClient
    store=Store(DSN);store.initialize()
    tenant,other=str(uuid4()),str(uuid4())
    operator,viewer,outsider=(secrets.token_urlsafe(40) for _ in range(3))
    store.provision(tenant,"operator",operator)
    store.provision(tenant,"viewer",viewer)
    store.provision(other,"operator",outsider)
    root=tmp_path/"repo";root.mkdir()
    subprocess.run(["git","init","-q",str(root)],check=True)
    (root/"app.py").write_text("x=1\n")
    subprocess.run(["git","-C",str(root),"add","."],check=True)
    subprocess.run(["git","-C",str(root),"-c","user.name=QA","-c","user.email=qa@example.invalid","commit","-qm","fixture"],check=True)
    ref=subprocess.check_output(["git","-C",str(root),"rev-parse","HEAD"],text=True).strip()
    project=store.register(tenant,"Cancellation fixture",root)
    monkeypatch.setenv("VERIOPS_TENANT_ACTIVE_SCANS","1")
    first=store.enqueue(tenant,project,ref,"cancel-"+uuid4().hex,"operator")["id"]
    second=store.enqueue(tenant,project,ref,"cancel-"+uuid4().hex,"operator")["id"]
    job=store.claim()
    assert job["id"]==first
    with TestClient(create_app(store)) as client:
        headers=lambda token:{"Authorization":"Bearer "+token}
        url="/v1/runs/"+first+"/cancel"
        assert client.post(url,headers=headers(viewer)).status_code==403
        assert client.post(url,headers=headers(outsider)).status_code==404
        for _ in range(2):
            response=client.post(url,headers=headers(operator))
            assert response.status_code==200 and response.json()["cancel_requested"] is True
            assert response.json()["status"]=="running"
        assert store.claim() is None # live worker still occupies the slot
        assert store.renew(job)
        assert store.finish(job,result={"revision":ref})
        row=store.run(tenant,first)
        assert row["status"]=="blocked" and row["result"] is None
        assert not store.finish(job,result={"revision":ref})
        assert client.post(url,headers=headers(operator)).json()["status"]=="blocked"
        next_job=store.claim()
        assert next_job["id"]==second
        assert client.post("/v1/runs/"+second+"/cancel",headers=headers(operator)).status_code==200
        with store.connect() as conn:
            conn.execute("UPDATE runs SET lease_until=now()-interval '1 second' WHERE id=%s",(second,))
        assert store.claim() is None
        assert store.run(tenant,second)["status"]=="blocked"
        assert not store.finish(next_job,result={"revision":ref})
    assert sum(x["action"]=="run.cancel_requested" for x in store.events(tenant))==2


def test_queue_telemetry_is_tenant_scoped(tmp_path):
    from veriops.enterprise import Store,create_app
    from fastapi.testclient import TestClient
    store=Store(DSN);store.initialize()
    tenant,other=str(uuid4()),str(uuid4())
    token,other_token=secrets.token_urlsafe(40),secrets.token_urlsafe(40)
    store.provision(tenant,"viewer",token);store.provision(other,"viewer",other_token)
    root=tmp_path/"repo";root.mkdir()
    subprocess.run(["git","init","-q",str(root)],check=True)
    (root/"app.py").write_text("x=1\n")
    subprocess.run(["git","-C",str(root),"add","."],check=True)
    subprocess.run(["git","-C",str(root),"-c","user.name=QA","-c","user.email=qa@example.invalid","commit","-qm","fixture"],check=True)
    ref=subprocess.check_output(["git","-C",str(root),"rev-parse","HEAD"],text=True).strip()
    project=store.register(tenant,"Telemetry fixture",root)
    ident=store.enqueue(tenant,project,ref,"metrics-"+uuid4().hex,"operator")["id"]
    try:
        with TestClient(create_app(store)) as client:
            assert client.get("/v1/queue-telemetry").status_code==401
            response=client.get("/v1/queue-telemetry",headers={"Authorization":"Bearer "+token})
            assert response.status_code==200
            assert 'veriops_scan_queue_jobs{state="queued"} 1' in response.text
            assert ident not in response.text and tenant not in response.text
            response=client.get("/v1/queue-telemetry",headers={"Authorization":"Bearer "+other_token})
            assert 'veriops_scan_queue_jobs{state="queued"} 0' in response.text
    finally:
        store.cancel_queued(tenant,ident,"operator")


def test_oidc_mapped_principal_is_scoped_and_revocable_by_configuration(tmp_path):
    import time
    import jwt
    from cryptography.hazmat.primitives.asymmetric import rsa
    from fastapi.testclient import TestClient
    from veriops.enterprise import Store,create_app
    from veriops.oidc_auth import OidcVerifier
    tenant,other=str(uuid4()),str(uuid4())
    key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    jwk=json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()))
    jwk.update(kid="qa",alg="RS256",use="sig")
    config={"issuer":"https://issuer.example.invalid/","audience":"veriops-api","clients":["qa-client"],"keys":[jwk],"principals":[{"subject":"qa-user","tenant_id":tenant,"role":"viewer"}]}
    store=Store(DSN,oidc=OidcVerifier(config));store.initialize()
    store.provision(tenant,"operator",secrets.token_urlsafe(40))
    store.provision(other,"operator",secrets.token_urlsafe(40))
    now=int(time.time())
    claims={"iss":config["issuer"],"aud":config["audience"],"sub":"qa-user","client_id":"qa-client","iat":now,"exp":now+300,"jti":"qa-id","role":"operator","tenant_id":other}
    token=jwt.encode(claims,key,algorithm="RS256",headers={"kid":"qa","typ":"at+jwt"})
    with TestClient(create_app(store)) as client:
        headers={"Authorization":"Bearer "+token}
        assert client.get("/v1/me",headers=headers).json()=={"tenant_id":tenant,"role":"viewer","permissions":["read"],"import_enabled":False,"remote_import_enabled":False}
        response=client.post("/v1/runs",headers={**headers,"Idempotency-Key":"qa"},json={"project_id":"other","revision":"a"*40})
        assert response.status_code==403
    store.oidc=OidcVerifier({**config,"principals":[]})
    assert store.authenticate("Bearer "+token) is None


def test_trace_context_crosses_durable_scan_queue_without_public_metadata(tmp_path):
    from veriops.enterprise import Store,work_once
    from veriops.tracing import TraceService
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import SimpleSpanProcessor
    from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
    provider=TracerProvider()
    exporter=InMemorySpanExporter();provider.add_span_processor(SimpleSpanProcessor(exporter))
    tracing=TraceService(provider)
    store=Store(DSN,tracing=tracing);store.initialize()
    tenant=str(uuid4());store.provision(tenant,"operator",secrets.token_urlsafe(40))
    root=tmp_path/"repo";root.mkdir()
    subprocess.run(["git","init","-q",str(root)],check=True)
    (root/"app.py").write_text("x=1\n")
    subprocess.run(["git","-C",str(root),"add","."],check=True)
    subprocess.run(["git","-C",str(root),"-c","user.name=QA","-c","user.email=qa@example.invalid","commit","-qm","fixture"],check=True)
    ref=subprocess.check_output(["git","-C",str(root),"rev-parse","HEAD"],text=True).strip()
    project=store.register(tenant,"Trace fixture",root)
    try:
        with tracing.span("http.request"):
            queued=store.enqueue(tenant,project,ref,"trace-"+uuid4().hex,"operator")
        assert "traceparent" not in queued
        # The global queue must be clean before claiming this test's job.
        # Never silently consume another test's job or skip the worker path.
        assert work_once(store)
        assert store.run(tenant,queued["id"])["status"]=="scanned"
        assert "traceparent" not in store.run(tenant,queued["id"])
        parent,child=exporter.get_finished_spans()
        assert child.name=="scan.execute" and child.context.trace_id==parent.context.trace_id
        assert child.parent.span_id==parent.context.span_id
    finally:
        if "queued" in locals() and store.run(tenant,queued["id"])["status"]=="queued":
            store.cancel_queued(tenant,queued["id"],"operator")
        tracing.shutdown()


def test_cluster_admission_and_queue_budget(tmp_path,monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from veriops.enterprise import Store,Conflict
    store=Store(DSN);store.initialize()
    monkeypatch.setenv("VERIOPS_CLUSTER_ACTIVE_SCANS","1")
    monkeypatch.setenv("VERIOPS_TENANT_PENDING_SCANS","1")
    jobs=[]
    for i in range(2):
        tenant=str(uuid4());store.provision(tenant,"operator",secrets.token_urlsafe(40))
        root=tmp_path/f"repo{i}";root.mkdir()
        subprocess.run(["git","init","-q",str(root)],check=True)
        (root/"app.py").write_text("x=1\n")
        subprocess.run(["git","-C",str(root),"add","."],check=True)
        subprocess.run(["git","-C",str(root),"-c","user.name=QA","-c","user.email=qa@example.invalid","commit","-qm","fixture"],check=True)
        ref=subprocess.check_output(["git","-C",str(root),"rev-parse","HEAD"],text=True).strip()
        project=store.register(tenant,"Budget fixture",root)
        key="admission-"+uuid4().hex
        run=store.enqueue(tenant,project,ref,key,"operator")
        assert store.enqueue(tenant,project,ref,key,"operator")["id"]==run["id"]
        with pytest.raises(Conflict):
            store.enqueue(tenant,project,ref,key+"-new","operator")
        jobs.append(run["id"])
    with ThreadPoolExecutor(max_workers=4) as pool:
        claimed=[job for job in pool.map(lambda _:store.claim(),range(4)) if job]
    assert len(claimed)==1 and claimed[0]["id"] in jobs
    assert store.claim() is None
    assert store.finish(claimed[0],error="Synthetic fixture complete.")
    other=store.claim()
    assert other["id"] in jobs and other["id"]!=claimed[0]["id"]
    assert store.finish(other,error="Synthetic fixture complete.")


def test_distributed_candidate_admission_and_revocation(tmp_path,monkeypatch):
    from veriops.enterprise import Store,Conflict,work_once,create_app
    from fastapi.testclient import TestClient
    from veriops import autonomous_healer
    store=Store(DSN);store.initialize()
    tenant,other=str(uuid4()),str(uuid4())
    operator,viewer,outsider=(secrets.token_urlsafe(40) for _ in range(3))
    store.provision(tenant,"operator",operator);store.provision(tenant,"viewer",viewer);store.provision(other,"operator",outsider)
    root=tmp_path/"candidate";root.mkdir()
    subprocess.run(["git","init","-q",str(root)],check=True)
    (root/"app.py").write_text("x=1\n")
    subprocess.run(["git","-C",str(root),"add","."],check=True)
    subprocess.run(["git","-C",str(root),"-c","user.name=QA","-c","user.email=qa@example.invalid","commit","-qm","fixture"],check=True)
    ref=subprocess.check_output(["git","-C",str(root),"rev-parse","HEAD"],text=True).strip()
    project=store.register(tenant,"Candidate fixture",root)
    monkeypatch.setenv("VERIOPS_ENABLE_DISTRIBUTED_CANDIDATES","1")
    monkeypatch.setenv("VERIOPS_HEAL_SANDBOX_IMAGE","sha256:"+"a"*64)
    monkeypatch.setenv("VERIOPS_CLUSTER_ACTIVE_CANDIDATES","1")
    with pytest.raises(Conflict):store.enqueue(tenant,project,ref,"unapproved-"+uuid4().hex,"operator",kind="candidate")
    store.candidate_approval(tenant,project,ref)
    def enqueue(client,token,key):
        return client.post("/v1/candidate-runs",headers={"Authorization":"Bearer "+token,"Idempotency-Key":key},json={"project_id":project,"revision":ref})
    with TestClient(create_app(store)) as client:
        assert enqueue(client,viewer,"viewer").status_code==403
        assert enqueue(client,outsider,"other").status_code==404
        response=enqueue(client,operator,"candidate-"+uuid4().hex)
        assert response.status_code==202 and response.json()["kind"]=="candidate"
        first=response.json()["id"]
        second=enqueue(client,operator,"candidate-"+uuid4().hex).json()["id"]
        job=store.claim()
        assert job["id"]==first and store.claim() is None
        store.candidate_approval(tenant,project,ref,approve=False)
        store.candidate_approval(tenant,project,ref) # reapproval must not resurrect an old lease
        assert store.finish(job,result={"status":"verified_scoped"})
        assert store.run(tenant,first)["status"]=="blocked" and store.run(tenant,first)["result"] is None
        # The second job was queued under the old approval too; block it, then request a new job.
        assert work_once(store)
        assert store.run(tenant,second)["status"]=="blocked"
        third=enqueue(client,operator,"candidate-"+uuid4().hex).json()["id"]
        def fake(root_arg,consent,ref=None):
            assert root_arg==root and consent is True and ref==job["revision"]
            from veriops.closed_loop import replay_scoped
            before="def f(items=[]):\n    items.append(1)\n    return items\n"
            after="_veriops_missing = object()\n\ndef f(items=_veriops_missing):\n    if items is _veriops_missing:\n        items = []\n    items.append(1)\n    return items\n"
            replay=replay_scoped("src/fixture.py",before,after,ref,"a"*64)
            return {"status":"verified_scoped","revision":ref,"patch_sha256":"a"*64,"patch":"private synthetic patch","coverage":"fixture","original_probe_replay":replay}
        monkeypatch.setattr(autonomous_healer,"auto_heal",fake)
        assert work_once(store)
        result=store.run(tenant,third)
        assert "approval_epoch" not in result
        assert result["status"]=="scanned" and result["result"]["winner_verified"]
        assert "patch" not in result["result"]
        assert result["result"]["original_probe_replay"]["passed"] is True
    store.candidate_approval(tenant,project,ref,approve=False)


def test_abandoned_worker_process_reclaims_lease_and_fences_stale_result(tmp_path,monkeypatch):
    """Dedicated QA DB only; simulate worker disappearance without touching live services."""
    import sys
    import time
    from veriops.enterprise import Store
    from veriops.projects import inventory
    store=Store(DSN);store.initialize()
    tenant=str(uuid4());store.provision(tenant,"operator",secrets.token_urlsafe(40))
    root=tmp_path/"abandoned";root.mkdir()
    subprocess.run(["git","init","-q",str(root)],check=True)
    (root/"app.py").write_text("x=1\n")
    subprocess.run(["git","-C",str(root),"add","."],check=True)
    subprocess.run(["git","-C",str(root),"-c","user.name=QA","-c","user.email=qa@example.invalid","commit","-qm","fixture"],check=True)
    ref=subprocess.check_output(["git","-C",str(root),"rev-parse","HEAD"],text=True).strip()
    project=store.register(tenant,"Abandoned worker fixture",root)
    monkeypatch.setenv("VERIOPS_CLUSTER_ACTIVE_SCANS","1")
    monkeypatch.setenv("VERIOPS_ENABLE_DISTRIBUTED_CANDIDATES","0")
    for _ in range(3):
        ident=store.enqueue(tenant,project,ref,"abandoned-"+uuid4().hex,"operator")["id"]
        # A distinct worker process claims and exits without renewing or finishing.
        # Only the synthetic lease identity is returned; never print the QA DSN.
        code="import json,os; from veriops.enterprise import Store; j=Store(os.environ['VERIOPS_QA_DSN']).claim(lease_seconds=1); print(json.dumps({k:j[k] for k in ('id','tenant_id','lease')}))"
        child=subprocess.run([sys.executable,"-c",code],env=os.environ.copy(),capture_output=True,text=True,check=True,timeout=20)
        stale=json.loads(child.stdout.strip().splitlines()[-1])
        assert stale["id"]==ident
        deadline=time.monotonic()+10
        recovered=None
        while recovered is None and time.monotonic()<deadline:
            recovered=store.claim()
            if recovered is None:time.sleep(.1)
        assert recovered is not None and recovered["id"]==ident and recovered["lease"]!=stale["lease"]
        assert recovered["attempts"]==2
        assert not store.renew(stale)
        assert not store.finish(stale,result={"revision":ref})
        assert store.finish(recovered,result=inventory(root,ref))
        assert not store.finish(recovered,result={"revision":ref})
        assert store.run(tenant,ident)["status"]=="scanned"
    assert store.claim() is None


def test_missing_lease_timestamp_recovers_or_blocks(tmp_path,monkeypatch):
    """A damaged running row must not be stranded or evade the retry budget."""
    from veriops.enterprise import Store
    store=Store(DSN);store.initialize()
    tenant=str(uuid4());store.provision(tenant,"operator",secrets.token_urlsafe(40))
    root=tmp_path/"missing-lease";root.mkdir()
    subprocess.run(["git","init","-q",str(root)],check=True)
    (root/"app.py").write_text("x=1\n")
    subprocess.run(["git","-C",str(root),"add","."],check=True)
    subprocess.run(["git","-C",str(root),"-c","user.name=QA","-c","user.email=qa@example.invalid","commit","-qm","fixture"],check=True)
    ref=subprocess.check_output(["git","-C",str(root),"rev-parse","HEAD"],text=True).strip()
    project=store.register(tenant,"Missing lease fixture",root)
    monkeypatch.setenv("VERIOPS_ENABLE_DISTRIBUTED_CANDIDATES","0")
    for attempts,cancelled in ((1,False),(3,False),(1,True)):
        ident=store.enqueue(tenant,project,ref,"missing-"+uuid4().hex,"operator")["id"]
        first=store.claim()
        assert first["id"]==ident
        with store.connect() as conn:
            conn.execute("UPDATE runs SET lease_until=NULL,attempts=%s,cancel_requested=%s WHERE id=%s",(attempts,cancelled,ident))
        assert not store.renew(first)
        assert not store.finish(first,result={"revision":ref})
        recovered=store.claim()
        if attempts==1 and not cancelled:
            assert recovered is not None and recovered["id"]==ident and recovered["attempts"]==2
            assert recovered["lease"]!=first["lease"]
            assert store.finish(recovered,result={"revision":ref})
            assert store.run(tenant,ident)["status"]=="scanned"
        else:
            assert recovered is None
            result=store.run(tenant,ident)
            assert result["status"]=="blocked" and result["result"] is None


def test_multi_tenant_queue_contention_evidence(tmp_path,monkeypatch):
    """Real isolated QA database; synthetic queue operations, not a production capacity SLA."""
    from collections import Counter
    from time import perf_counter
    from veriops.enterprise import Store
    store=Store(DSN);store.initialize()
    monkeypatch.setenv("VERIOPS_CLUSTER_ACTIVE_SCANS","4")
    monkeypatch.setenv("VERIOPS_TENANT_ACTIVE_SCANS","2")
    monkeypatch.setenv("VERIOPS_TENANT_PENDING_SCANS","8")
    monkeypatch.setenv("VERIOPS_ENABLE_DISTRIBUTED_CANDIDATES","0")
    tenants=[]
    inputs=[]
    for i in range(4):
        tenant=str(uuid4());tenants.append(tenant)
        store.provision(tenant,"operator",secrets.token_urlsafe(40))
        root=tmp_path/f"contention-{i}";root.mkdir()
        subprocess.run(["git","init","-q",str(root)],check=True)
        (root/"app.py").write_text("x=1\n")
        subprocess.run(["git","-C",str(root),"add","."],check=True)
        subprocess.run(["git","-C",str(root),"-c","user.name=QA","-c","user.email=qa@example.invalid","commit","-qm","fixture"],check=True)
        ref=subprocess.check_output(["git","-C",str(root),"rev-parse","HEAD"],text=True).strip()
        project=store.register(tenant,"Queue contention fixture",root)
        inputs.extend((tenant,project,ref,"contention-"+uuid4().hex) for _ in range(6))
    started=perf_counter()
    def enqueue(item):
        tenant,project,ref,key=item
        return store.enqueue(tenant,project,ref,key,"operator")["id"]
    with ThreadPoolExecutor(max_workers=8) as pool:
        initial=list(pool.map(enqueue,inputs))
        repeated=list(pool.map(enqueue,reversed(inputs)))
        assert initial==list(reversed(repeated)) and len(set(initial))==24
        assert all(store.queue_metrics(tenant)["queued"]==6 for tenant in tenants)
        completed=set()
        max_running=0
        max_tenant=0
        batches=0
        while len(completed)<len(initial):
            batches+=1
            assert batches<=len(initial)
            # When remaining jobs are concentrated in a tenant, its cap may
            # legitimately prevent filling all four cluster slots.
            expected=min(4,sum(min(2,store.queue_metrics(t)["queued"]) for t in tenants))
            assert expected>0
            claimed=[job for job in pool.map(lambda _:store.claim(),range(8)) if job]
            assert len(claimed)==expected
            ids={job["id"] for job in claimed}
            assert len(ids)==expected and ids<=set(initial) and not ids&completed
            by_tenant=Counter(job["tenant_id"] for job in claimed)
            assert max(by_tenant.values())<=2
            max_running=max(max_running,len(claimed));max_tenant=max(max_tenant,max(by_tenant.values()))
            assert sum(store.queue_metrics(t)["running"] for t in tenants)==expected
            assert store.claim() is None
            def finish(job):
                return (job["id"],store.finish(job,result={"synthetic_queue_fixture":True}))
            outcomes=list(pool.map(finish,claimed+claimed))
            successes=Counter(ident for ident,accepted in outcomes if accepted)
            assert successes==Counter(dict.fromkeys(ids,1))
            completed.update(ids)
        assert completed==set(initial) and max_running==4
        assert store.claim() is None
        assert all(all(store.queue_metrics(t)[k]==0 for k in ("queued","running","expired")) for t in tenants)
        for ident,item in zip(initial,inputs):
            result=store.run(item[0],ident)
            assert result["status"]=="scanned" and result["result"]=={"synthetic_queue_fixture":True}
    report={"passed":True,"tenants":4,"enqueue_requests":48,"unique_jobs":24,"worker_threads":8,"claim_batches":batches,"completion_attempts":48,"accepted_completions":24,"duplicate_completions":0,"lost_jobs":0,"max_cluster_active":max_running,"max_tenant_active":max_tenant,"wall_seconds":round(perf_counter()-started,6),"scope":"Synthetic concurrent queue admission and fencing against dedicated QA PostgreSQL; no actual repository scan load, production latency SLO, HA or external assurance claim."}
    path=os.environ.get("VERIOPS_QA_QUEUE_REPORT")
    if path:
        output=Path(path);output.parent.mkdir(parents=True,exist_ok=True)
        output.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")


def test_actual_concurrent_scan_workload(tmp_path,monkeypatch):
    """Bounded committed-source scans through the API and actual workers in QA."""
    import math
    from time import perf_counter
    from fastapi.testclient import TestClient
    from veriops.enterprise import Store,create_app,work_once
    store=Store(DSN);store.initialize()
    monkeypatch.setenv("VERIOPS_CLUSTER_ACTIVE_SCANS","4")
    monkeypatch.setenv("VERIOPS_TENANT_ACTIVE_SCANS","2")
    monkeypatch.setenv("VERIOPS_TENANT_PENDING_SCANS","8")
    monkeypatch.setenv("VERIOPS_ENABLE_DISTRIBUTED_CANDIDATES","0")
    inputs=[]
    for i in range(2):
        tenant=str(uuid4());token=secrets.token_urlsafe(40)
        store.provision(tenant,"operator",token)
        root=tmp_path/f"scan-workload-{i}";root.mkdir()
        subprocess.run(["git","init","-q",str(root)],check=True)
        source=root/"src";source.mkdir()
        for j in range(40):
            (source/f"module_{j}.py").write_text(f"def value_{j}(n):\n    return n + {j}\n",encoding="utf-8")
        subprocess.run(["git","-C",str(root),"add","."],check=True)
        subprocess.run(["git","-C",str(root),"-c","user.name=QA","-c","user.email=qa@example.invalid","commit","-qm","fixture"],check=True)
        ref=subprocess.check_output(["git","-C",str(root),"rev-parse","HEAD"],text=True).strip()
        project=store.register(tenant,"Synthetic scan workload",root)
        inputs.extend((tenant,token,project,ref,"workload-"+uuid4().hex) for _ in range(4))
    # Capture actual current-process RSS, not lifetime peak or child memory.
    # Linux QA runs expose VmRSS. Other platforms must report missing evidence.
    from veriops.assurance_models import digest
    def current_rss():
        try:
            for line in Path("/proc/self/status").read_text().splitlines():
                if line.startswith("VmRSS:"):
                    parts=line.split()
                    if len(parts)==3 and parts[2]=="kB":return int(parts[1])*1024
        except (OSError,ValueError):pass
        return None
    workload={"version":1,"tenants":2,"scans_per_tenant":4,"files_per_scan":40,"workers":4,"request_types":["submit_scan","read_result"],"transport":"in_process_asgi","database":"dedicated_qa_postgresql"}
    initial_rss=current_rss()
    started=perf_counter()
    memory=[{"elapsed_seconds":0,"rss_bytes":initial_rss}]
    with TestClient(create_app(store)) as client, ThreadPoolExecutor(max_workers=4) as pool:
        def submit(item):
            tenant,token,project,ref,key=item
            start=perf_counter()
            response=client.post("/v1/runs",headers={"Authorization":"Bearer "+token,"Idempotency-Key":key},json={"project_id":project,"revision":ref})
            latency=(perf_counter()-start)*1000
            assert response.status_code==202
            return response.json()["id"],latency
        submissions=list(pool.map(submit,inputs))
        ids=[ident for ident,_ in submissions]
        assert len(set(ids))==8
        scan_start=perf_counter()
        # Each tenant has four jobs; two waves can fill its two active slots.
        # Retrying an empty claim is bounded and does not synthesize a result.
        for _ in range(8):
            progressed=list(pool.map(lambda _:work_once(store),range(4)))
            if all(store.run(item[0],ident)["status"]=="scanned" for item,ident in zip(inputs,ids)):
                break
            assert any(progressed)
        else:raise AssertionError("Synthetic scans did not drain within the bounded workload.")
        scan_seconds=perf_counter()-scan_start
        memory.append({"elapsed_seconds":perf_counter()-started,"rss_bytes":current_rss()})
        def read(item):
            record,ident=item
            tenant,token,project,ref,key=record
            start=perf_counter()
            response=client.get("/v1/runs/"+ident,headers={"Authorization":"Bearer "+token})
            latency=(perf_counter()-start)*1000
            assert response.status_code==200
            result=response.json()
            assert result["status"]=="scanned" and result["result"]["revision"]==ref
            assert result["result"]["scanned_files"]==40 and not result["result"]["skipped_files"]
            return latency
        reads=list(pool.map(read,zip(inputs,ids)))
        assert store.claim() is None
    samples=sorted([ms for _,ms in submissions]+reads)
    report={"passed":True,"requests":len(samples),"errors":0,"p95_ms":round(samples[math.ceil(.95*len(samples))-1],3),"issuance_complete":True,"scans_completed":len(ids),"files_per_scan":40,"total_scanned_file_instances":40*len(ids),"workers":4,"scan_wall_seconds":round(scan_seconds,6),"wall_seconds":round(perf_counter()-started,6),"scope":"In-process ASGI HTTP requests and real committed-source inventory on dedicated QA PostgreSQL; no network latency, production traffic or SLO claim."}
    final_rss=current_rss()
    duration=perf_counter()-started
    memory.append({"elapsed_seconds":duration,"rss_bytes":final_rss})
    aliases={tenant:"tenant-"+str(i+1) for i,tenant in enumerate(dict.fromkeys(item[0] for item in inputs))}
    request_samples=[]
    for i,(item,submission,read_ms) in enumerate(zip(inputs,submissions,reads)):
        alias=aliases[item[0]]
        for j,latency in enumerate((submission[1],read_ms)):
            request_samples.append({"id":"sample-"+str(i*2+j),"tenant":alias,"latency_ms":latency,"success":True})
    observations={"version":1,"workload_sha256":digest(workload),"duration_seconds":duration,"planned_by_tenant":dict.fromkeys(aliases.values(),8),"requests":request_samples,"memory_samples":memory,"memory_scope":"runner_process_rss"}
    report["workload"]=workload
    report["workload_sha256"]=observations["workload_sha256"]
    report["operational_observations"]=observations if all(type(row["rss_bytes"]) is int and row["rss_bytes"]>0 for row in memory) else None
    report["sample_capture_complete"]=report["operational_observations"] is not None
    report["by_tenant"]={alias:{"requests":sum(row["tenant"]==alias for row in request_samples),"errors":0,"p95_ms":max(row["latency_ms"] for row in request_samples if row["tenant"]==alias)} for alias in aliases.values()}
    assert all(row["requests"]==8 for row in report["by_tenant"].values())
    # For 8 observations per tenant nearest-rank p95 is the maximum.
    # Only a separately pinned policy may establish budget acceptance.
    assert len(request_samples)==report["requests"]==16
    assert len({row["id"] for row in request_samples})==16
    report["production_approved"]=False
    path=os.environ.get("VERIOPS_QA_SCAN_REPORT")
    if path:
        output=Path(path);output.parent.mkdir(parents=True,exist_ok=True)
        output.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")


def test_enterprise_role_import_and_access_lifecycle(tmp_path,monkeypatch):
    from fastapi.testclient import TestClient
    from veriops.enterprise import Store,create_app,work_once
    tenant,other=str(uuid4()),str(uuid4())
    store=Store(DSN,repository_root=tmp_path);store.initialize()
    tokens={role:secrets.token_urlsafe(40) for role in ("admin","qa","operator","viewer")}
    for role,token in tokens.items():store.provision(tenant,role,token)
    outside=secrets.token_urlsafe(40);store.provision(other,"admin",outside)
    root=tmp_path/tenant/"service";root.mkdir(parents=True)
    subprocess.run(["git","init","-q",str(root)],check=True)
    (root/"app.py").write_text("def answer():\n    return 42\n")
    subprocess.run(["git","-C",str(root),"add","."],check=True)
    subprocess.run(["git","-C",str(root),"-c","user.name=QA","-c","user.email=qa@example.invalid","commit","-qm","fixture"],check=True)
    ref=subprocess.check_output(["git","-C",str(root),"rev-parse","HEAD"],text=True).strip()
    (tmp_path/other).mkdir()
    (tmp_path/other/"linked").symlink_to(root,target_is_directory=True)
    headers=lambda token:{"Authorization":"Bearer "+token,"Idempotency-Key":"role-"+uuid4().hex}
    body={"name":"Role fixture","checkout":"service"}
    with TestClient(create_app(store)) as client:
        assert client.get("/v1/me",headers=headers("invalid")).status_code==401
        for role,token in tokens.items():
            me=client.get("/v1/me",headers=headers(token)).json()
            assert me["role"]==role and me["tenant_id"]==tenant
            assert ("manage_keys" in me["permissions"])==(role=="admin")
            assert ("scan" in me["permissions"])==(role!="viewer")
        for role in ("qa","operator","viewer"):
            assert client.post("/v1/projects/import",json=body,headers=headers(tokens[role])).status_code==403
            assert client.get("/v1/admin/keys",headers=headers(tokens[role])).status_code==403
        for path in ("../"+tenant+"/service","linked",str(root)):
            assert client.post("/v1/projects/import",json={"name":"Refused","checkout":path},headers=headers(outside)).status_code==400
        admin=headers(tokens["admin"])
        imported=client.post("/v1/projects/import",json=body,headers=admin)
        assert imported.status_code==201,imported.text
        project=imported.json()["id"]
        assert imported.json()["revision"]==ref and "root" not in imported.json()
        assert client.post("/v1/projects/import",json=body,headers=admin).status_code==409
        assert client.get("/v1/projects",headers=headers(outside)).json()==[]
        payload={"project_id":project,"revision":ref}
        assert client.post("/v1/runs",json=payload,headers=headers(tokens["viewer"])).status_code==403
        assert client.post("/v1/runs",json=payload,headers=headers(outside)).status_code==404
        qa=headers(tokens["qa"])
        scan=client.post("/v1/runs",json=payload,headers=qa);assert scan.status_code==202
        ident=scan.json()["id"]
        assert client.post("/v1/runs",json=payload,headers=qa).json()["id"]==ident
        assert work_once(store)
        assert client.get("/v1/runs/"+ident,headers=headers(tokens["viewer"])).json()["status"]=="scanned"
        # Real in-process HTTP exchanges against the disposable tenant fixture.
        import hashlib
        from veriops.adversarial_qa import evaluate_bola
        fixture_digest=lambda value:hashlib.sha256(value.encode()).hexdigest()
        owner=client.get("/v1/runs/"+ident,headers=headers(tokens["viewer"]))
        foreign=client.get("/v1/runs/"+ident,headers=headers(outside))
        assert owner.json()["id"]==ident
        observed=evaluate_bola({"owner_context_digest":fixture_digest(tenant+":viewer"),"foreign_context_digest":fixture_digest(other+":admin"),"resource_digest":fixture_digest(ident),"owner_status":owner.status_code,"foreign_status":foreign.status_code,"fixture_scope":"synthetic"})
        assert observed["verdict"]=="DENIAL_OBSERVED" and observed["production_certified"] is False
        privileged=client.get("/v1/admin/keys",headers=admin)
        restricted=client.get("/v1/admin/keys",headers=headers(tokens["viewer"]))
        assert privileged.status_code==200 and restricted.status_code==403
        assert client.get("/v1/runs/"+ident,headers=headers(outside)).status_code==404
        for role in ("admin","operator"):
            r=client.post("/v1/runs",json=payload,headers=headers(tokens[role]));assert r.status_code==202
            run=r.json()["id"]
            # Compare the actual owner-visible state before and after denied
            # horizontal and vertical requests, then execute the owner control.
            from veriops.adversarial_qa import evaluate_denial_replay
            control=client.get("/v1/runs/"+run,headers=qa)
            assert control.status_code==200
            baseline=control.json()
            for context,expected in ((headers(tokens["viewer"]),403),(headers(outside),404)):
                denied=client.post("/v1/runs/"+run+"/cancel",headers=context)
                current=client.get("/v1/runs/"+run,headers=qa).json()
                assert denied.status_code==expected
                result=evaluate_denial_replay({"fixture_scope":"synthetic","resource_digest":fixture_digest(run),"before_state_sha256":fixture_digest(baseline["status"]),"after_state_sha256":fixture_digest(current["status"]),"denied_status":denied.status_code,"control_status":control.status_code})
                assert result["verdict"]=="DENIAL_WITH_UNCHANGED_OBSERVED_STATE"
                assert current["status"]==baseline["status"]
            allowed=client.post("/v1/runs/"+run+"/cancel",headers=qa)
            assert allowed.status_code==200 and allowed.json()["status"]=="blocked"
            assert client.get("/v1/runs/"+run,headers=qa).json()["status"]=="blocked"
        assert client.get("/v1/projects/"+project+"/approval",params={"revision":ref},headers=headers(outside)).status_code==404
        assert not client.get("/v1/projects/"+project+"/approval",params={"revision":ref},headers=qa).json()["approved"]
        assert client.post("/v1/candidate-runs",json=payload,headers=qa).status_code==409
        assert client.post("/v1/admin/keys",json={"role":"admin"},headers=admin).status_code==400
        before=client.get("/v1/admin/keys",headers=admin).json()
        issued=client.post("/v1/admin/keys",json={"role":"qa"},headers=admin);assert issued.status_code==201
        new_token=issued.json()["token"]
        assert client.get("/v1/me",headers=headers(new_token)).json()["role"]=="qa"
        after=client.get("/v1/admin/keys",headers=admin).json()
        assert all(set(k)=={"key_id","role","created_at","expires_at"} for k in after)
        new_id=next(k["key_id"] for k in after if k["key_id"] not in {v["key_id"] for v in before})
        assert client.delete("/v1/admin/keys/"+new_id,headers=headers(outside)).status_code==404
        assert client.delete("/v1/admin/keys/"+new_id,headers=qa).status_code==403
        assert client.delete("/v1/admin/keys/"+new_id,headers=admin).status_code==200
        assert client.get("/v1/me",headers=headers(new_token)).status_code==401
        expired=client.post("/v1/admin/keys",json={"role":"viewer","ttl_days":1},headers=admin).json()["token"]
        from veriops.enterprise import digest
        with store.connect() as conn:
            conn.execute("UPDATE api_keys SET expires_at=now()-interval '1 second' WHERE digest=%s",(digest(expired),))
        assert client.get("/v1/me",headers=headers(expired)).status_code==401
        actor=store.authenticate("Bearer "+tokens["admin"])["actor"]
        assert actor.startswith("key:")
        assert any(ev["actor"]==actor and ev["action"]=="key.created" for ev in store.events(tenant))
        assert any(ev["actor"]==actor and ev["action"]=="project.registered" for ev in store.events(tenant))
        admin_id=next(k["key_id"] for k in before if k["role"]=="admin")
        assert client.delete("/v1/admin/keys/"+admin_id,headers=admin).status_code==404
        from veriops.enterprise_lab import OPERATIONS
        for operation in OPERATIONS:
            lab={**payload,"operation":operation}
            if operation in ("impact-analysis","contract-diff","perimeter-recheck","lineage-recheck","rollout-compatibility","scan-comparison","exact-rule-replay"):lab["base"]=ref
            if operation=="exact-rule-replay":
                lab["spec"]=json.dumps({"finding_id":"0"*64,"patch_sha256":"1"*64})
            if operation=="jira-verify":lab["spec"]="AC-1: verify answer"
            if operation=="incident-guard":lab["spec"]="app.py:1"
            result=client.post("/v1/qa-lab",json=lab,headers=qa)
            assert result.status_code==200,(operation,result.status_code,result.text[:1000])
            assert result.json()["operation"]==operation and result.json()["revision"]==ref
            assert "result" in result.json()
            from veriops.qa_results import verify
            checked=result.json()
            assert verify({"result":checked["result"],"qa_validation":checked["qa_validation"]},operation=operation,revision=ref,project_id=project)
            assert checked["qa_validation"]["production_approved"] is False
            if operation=="scan-comparison":
                assert result.json()["result"]["resolved_findings"]==0
                assert result.json()["result"]["base"]==ref
                assert client.post("/v1/qa-lab",json={**lab,"base":None},headers=qa).status_code==400
            if operation=="exact-rule-replay":
                assert result.json()["result"]["status"]=="ORIGINAL_EVIDENCE_UNAVAILABLE"
                assert result.json()["result"]["production_approved"] is False
                assert client.post("/v1/qa-lab",json={**lab,"spec":"{}"},headers=qa).status_code==400
            # Exercise every operation with every authorized role through the
            # real synchronous API, in addition to the durable worker below.
            for role in ("admin","operator"):
                allowed=client.post("/v1/qa-lab",json=lab,headers=headers(tokens[role]))
                assert allowed.status_code==200,(operation,role,allowed.text[:500])
                body=allowed.json()
                assert verify({"result":body["result"],"qa_validation":body["qa_validation"]},operation=operation,revision=ref,project_id=project)
            assert client.post("/v1/qa-lab",json=lab,headers=headers(tokens["viewer"])).status_code==403
            # The browser submits durable QA jobs, not the synchronous API.
            # Exercise every operation via the actual worker and all role boundaries.
            submitter=("admin","qa","operator")[OPERATIONS.index(operation)%3]
            qheaders=headers(tokens[submitter])
            # Invalid input must not reserve the idempotency key or create a job.
            before_ids={r["id"] for r in client.get("/v1/runs",headers=qa).json()}
            assert client.post("/v1/qa-runs",json={**lab,"base":"g"*40},headers=qheaders).status_code==400
            assert client.post("/v1/qa-runs",json={**lab,"unexpected":True},headers=qheaders).status_code==422
            assert {r["id"] for r in client.get("/v1/runs",headers=qa).json()}==before_ids
            queued=client.post("/v1/qa-runs",json=lab,headers=qheaders)
            assert queued.status_code==202,(operation,queued.text)
            job=queued.json();qid=job["id"]
            assert job["kind"]=="qa" and job["revision"]==ref and job["operation"]==operation
            assert client.post("/v1/qa-runs",json=lab,headers=qheaders).json()["id"]==qid
            assert client.post("/v1/qa-runs",json=lab,headers=headers(tokens["viewer"])).status_code==403
            assert client.post("/v1/qa-runs",json=lab,headers=headers(outside)).status_code==404
            assert client.get("/v1/runs/"+qid,headers=headers(outside)).status_code==404
            assert work_once(store),operation
            for read_role in tokens:
                done=client.get("/v1/runs/"+qid,headers=headers(tokens[read_role]))
                assert done.status_code==200,(operation,read_role,done.text)
                evidence=done.json()
                assert evidence["status"]=="scanned",(operation,evidence.get("error"))
                assert evidence["kind"]=="qa" and evidence["revision"]==ref and evidence["operation"]==operation
                assert "result" in evidence and "qa_input" not in evidence
                assert verify({"result":evidence["result"],"qa_validation":evidence["qa_validation"]},operation=operation,revision=ref,project_id=project)
        queued_input={**payload,"operation":"defects"}
        qh=headers(tokens["qa"])
        queued=client.post("/v1/qa-runs",json=queued_input,headers=qh)
        assert queued.status_code==202,queued.text
        qid=queued.json()["id"]
        assert queued.json()["kind"]=="qa" and "qa_input" not in queued.json()
        assert client.post("/v1/qa-runs",json=queued_input,headers=qh).json()["id"]==qid
        assert client.post("/v1/qa-runs",json={**queued_input,"operation":"compliance"},headers=qh).status_code==409
        assert client.get("/v1/runs/"+qid,headers=headers(outside)).status_code==404
        assert work_once(store)
        qr=client.get("/v1/runs/"+qid,headers=headers(tokens["viewer"])).json()
        assert qr["status"]=="scanned" and qr["operation"]=="defects" and "result" in qr and "qa_input" not in qr
        assert client.post("/v1/qa-runs",json=queued_input,headers=headers(tokens["viewer"])).status_code==403
        cancel=client.post("/v1/qa-runs",json=queued_input,headers=headers(tokens["qa"])).json()["id"]
        assert client.post("/v1/runs/"+cancel+"/cancel",headers=qa).json()["status"]=="blocked"
        lab={**payload,"operation":"defects"}
        assert client.post("/v1/qa-lab",json=lab,headers=headers(tokens["viewer"])).status_code==403
        assert client.post("/v1/qa-lab",json=lab,headers=headers(outside)).status_code==404
        assert client.post("/v1/qa-lab",json={**lab,"revision":"0"*40},headers=qa).status_code==400
        assert client.post("/v1/qa-lab",json={**lab,"operation":"load-test"},headers=qa).status_code==400
        remote={"name":"Remote fixture","url":"https://github.com/example/fixture","branch":"main"}
        monkeypatch.delenv("VERIOPS_ENTERPRISE_REMOTE_IMPORT",raising=False)
        assert client.post("/v1/projects/import-remote",json=remote,headers=admin).status_code==409
        assert client.post("/v1/projects/import-remote",json=remote,headers=qa).status_code==403
        monkeypatch.setenv("VERIOPS_ENTERPRISE_REMOTE_IMPORT","1")
        assert client.post("/v1/projects/import-remote",json={**remote,"url":"http://127.0.0.1/x"},headers=admin).status_code==400
        invalid_token="synthetic-secret-"+("x"*4100)
        rejected=client.post("/v1/projects/import-remote",json={**remote,"access_token":invalid_token},headers=admin)
        assert rejected.status_code==422 and "synthetic-secret-" not in rejected.text
        # Simulate only the outbound transport with a real synthetic Git checkout;
        # actual public TLS/DNS/credential behavior is covered by connector tests,
        # not by this enterprise registration regression.
        from veriops import git_connector
        def resolve(url):
            assert url==remote["url"]
            return git_connector.Remote(url,"github.com",443,"https","github",("8.8.8.8",))
        def checkout(origin,target,kind,branch,mode,token,username):
            assert origin.url==remote["url"] and kind=="branch" and branch=="main" and mode=="shallow"
            assert token=="synthetic-read-token"
            subprocess.run(["git","clone","--no-local","--depth","1","-q",str(root),str(target)],check=True,timeout=30)
            return branch,ref,"shallow"
        monkeypatch.setattr(git_connector,"validate_remote",resolve)
        monkeypatch.setattr(git_connector,"checkout_ref",checkout)
        result=client.post("/v1/projects/import-remote",json={**remote,"access_token":"synthetic-read-token"},headers=admin)
        assert result.status_code==201,result.text
        assert result.json()["revision"]==ref and "root" not in result.json()
        assert "synthetic-read-token" not in result.text
        assert client.get("/v1/projects",headers=headers(outside)).json()==[]
        assert any(p["id"]==result.json()["id"] for p in client.get("/v1/projects",headers=qa).json())
        # Project lifecycle is metadata-only; history stays visible.
        assert client.patch("/v1/projects/"+project,json={"name":"Renamed"},headers=qa).status_code==403
        assert client.patch("/v1/projects/"+project,json={"archived":True},headers=headers(outside)).status_code==404
        updated=client.patch("/v1/projects/"+project,json={"name":"Renamed","refresh":True},headers=admin)
        assert updated.status_code==200 and updated.json()["revision"]==ref
        active=client.post("/v1/runs",json=payload,headers=headers(tokens["qa"])).json()["id"]
        assert client.patch("/v1/projects/"+project,json={"archived":True},headers=admin).status_code==409
        assert client.post("/v1/runs/"+active+"/cancel",headers=qa).status_code==200
        archived=client.patch("/v1/projects/"+project,json={"archived":True},headers=admin)
        assert archived.status_code==200 and archived.json()["archived_at"]
        assert client.post("/v1/runs",json=payload,headers=headers(tokens["qa"])).status_code==409
        assert client.get("/v1/runs/"+ident,headers=qa).json()["status"]=="scanned"
        assert client.patch("/v1/projects/"+project,json={"archived":False},headers=admin).json()["archived_at"] is None
        page1=client.get("/v1/runs/page",params={"limit":2},headers=qa).json()
        assert len(page1["items"])==2 and page1["next_cursor"]
        page2=client.get("/v1/runs/page",params={"limit":2,"before":page1["next_cursor"]},headers=qa).json()
        assert not {r["id"] for r in page1["items"]}&{r["id"] for r in page2["items"]}
        assert client.get("/v1/runs/page",params={"before":page1["next_cursor"]},headers=headers(outside)).status_code==404
        assert all(r["project_id"]==project for r in client.get("/v1/runs/page",params={"query":"Renamed"},headers=qa).json()["items"])
        ev=client.get("/v1/events/page",params={"limit":2},headers=qa).json()
        assert ev["next_cursor"] and len(ev["items"])==2
        ev2=client.get("/v1/events/page",params={"limit":2,"before":ev["next_cursor"]},headers=qa).json()
        assert max(r["id"] for r in ev2["items"])<min(r["id"] for r in ev["items"])
        # Bind a disposition to a real completed run. A synthetic fixture
        # finding is inserted through the normal fenced completion API.
        review_job=store.enqueue(tenant,project,ref,"review-"+uuid4().hex,"qa")
        claimed=store.claim()
        assert claimed["id"]==review_job["id"]
        assert store.finish(claimed,result={"revision":ref,"findings":[{"rule":"QA","file":"app.py","line":1,"summary":"Synthetic review lead"}]})
        path="/v1/runs/"+review_job["id"]+"/findings/0/review"
        view=headers(tokens["viewer"])
        first=client.get(path,headers=view).json()
        assert first["state"]=="open" and first["version"]==0
        assert client.get(path,headers=headers(outside)).status_code==404
        review={"state":"remediation_planned","note":"Follow-up in QA","expected_version":0}
        assert client.put(path,json=review,headers=view).status_code==403
        saved=client.put(path,json=review,headers=qa)
        assert saved.status_code==200 and saved.json()["version"]==1
        assert client.put(path,json=review,headers=qa).status_code==409
        risk={"state":"accepted_risk","note":"Synthetic review only","expected_version":1}
        assert client.put(path,json=risk,headers=qa).status_code==403
        assert client.put(path,json=risk,headers=admin).status_code==200
        final=client.get(path,headers=view).json()
        assert final["version"]==2 and final["state"]=="accepted_risk" and final["evidence_digest"]==first["evidence_digest"]
        members={"name":"Application group","project_ids":[project,result.json()["id"]]}
        assert client.post("/v1/workspaces",json=members,headers=qa).status_code==403
        created=client.post("/v1/workspaces",json=members,headers=admin)
        assert created.status_code==201,created.text
        group=created.json();gid=group["id"]
        assert set(group["project_ids"])==set(members["project_ids"])
        assert client.get("/v1/workspaces",headers=view).json()[0]["id"]==gid
        assert client.get("/v1/workspaces",headers=headers(outside)).json()==[]
        assert client.put("/v1/workspaces/"+gid,json={**members,"version":1},headers=headers(outside)).status_code==404
        assert client.post("/v1/workspaces",json=members,headers=headers(outside)).status_code==404
        updated=client.put("/v1/workspaces/"+gid,json={"name":"Edited group","project_ids":[project],"version":1},headers=admin)
        assert updated.status_code==200 and updated.json()["version"]==2
        assert client.put("/v1/workspaces/"+gid,json={**members,"version":1},headers=admin).status_code==409
        assert client.delete("/v1/workspaces/"+gid,params={"version":2},headers=qa).status_code==403
        assert client.delete("/v1/workspaces/"+gid,params={"version":2},headers=admin).status_code==200
        assert client.get("/v1/runs/"+ident,headers=qa).json()["status"]=="scanned"

        assert client.get(path.replace("/0/","/1/"),headers=view).status_code==404





def test_production_mode_requires_tenant_dsn_and_actual_rls(tmp_path,monkeypatch):
    from veriops.enterprise import Store
    from psycopg import sql
    from psycopg.conninfo import make_conninfo
    monkeypatch.setenv("VERIOPS_PRODUCTION_MODE","1")
    store=Store(DSN,repository_root=tmp_path);store.initialize()
    with pytest.raises(RuntimeError,match="restricted tenant DSN"):
        store.validate_production()
    tenant,other=str(uuid4()),str(uuid4())
    token=secrets.token_urlsafe(40)
    store.provision(tenant,"admin",token)
    store.provision(other,"admin",secrets.token_urlsafe(40))
    role="production_probe_"+uuid4().hex[:10];password=secrets.token_urlsafe(32)
    auth_role="auth_probe_"+uuid4().hex[:10];auth_password=secrets.token_urlsafe(32)
    with store.connect() as conn:
        conn.execute(sql.SQL("CREATE ROLE {} LOGIN PASSWORD {}").format(sql.Identifier(role),sql.Literal(password)))
        conn.execute(sql.SQL("CREATE ROLE {} LOGIN PASSWORD {}").format(sql.Identifier(auth_role),sql.Literal(auth_password)))
    try:
        store.initialize_rls(role)
        store.initialize_auth_role(auth_role)
        restricted=Store(DSN,repository_root=tmp_path,tenant_dsn=make_conninfo(DSN,user=role,password=password))
        with pytest.raises(RuntimeError,match="authentication DSN"):
            restricted.validate_production()
        restricted.auth_dsn=make_conninfo(DSN,user=auth_role,password=auth_password)
        restricted.validate_production()
        assert restricted.authenticate("Bearer "+token)["tenant_id"]==tenant
        import psycopg
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            with restricted.auth_connection() as conn:
                conn.execute("SELECT id FROM projects")
        with pytest.raises(psycopg.errors.ReadOnlySqlTransaction):
            with restricted.auth_connection() as conn:
                conn.execute("UPDATE api_keys SET role='admin'")
        with store.connect() as conn:
            conn.execute(sql.SQL("GRANT SELECT ON projects TO {}").format(sql.Identifier(auth_role)))
        with pytest.raises(RuntimeError,match="lookup scope"):
            restricted.validate_production()
        with store.connect() as conn:
            conn.execute(sql.SQL("REVOKE SELECT ON projects FROM {}").format(sql.Identifier(auth_role)))
        restricted.validate_production()
        # An apparently restricted login must not have a SET ROLE escape.
        with store.connect() as conn:
            conn.execute(sql.SQL("GRANT {} TO {}").format(sql.Identifier(role),sql.Identifier(auth_role)))
        try:
            with pytest.raises(RuntimeError,match="without role memberships"):
                restricted.validate_production()
        finally:
            with store.connect() as conn:
                conn.execute(sql.SQL("REVOKE {} FROM {}").format(sql.Identifier(role),sql.Identifier(auth_role)))
        with store.connect() as conn:
            conn.execute(sql.SQL("GRANT SELECT (digest) ON api_keys TO {}").format(sql.Identifier(role)))
        try:
            with pytest.raises(RuntimeError,match="must not access authentication tables"):
                restricted.validate_production()
        finally:
            with store.connect() as conn:
                conn.execute(sql.SQL("REVOKE SELECT (digest) ON api_keys FROM {}").format(sql.Identifier(role)))
        restricted.validate_production()
        with store.connect() as conn:
            conn.execute("INSERT INTO audit_events(tenant_id,actor,action,subject) VALUES (%s,'qa','test','a'),(%s,'qa','test','b')",(tenant,other))
        with restricted.tenant_connection(tenant) as conn:
            assert {r["tenant_id"] for r in conn.execute("SELECT tenant_id FROM audit_events").fetchall()}=={tenant}
        with pytest.raises(RuntimeError,match="row-level security"):
            Store(DSN,repository_root=tmp_path,tenant_dsn=DSN).validate_production()
    finally:
        with store.connect() as conn:
            for table in ("projects","runs","audit_events","candidate_approvals","finding_reviews","workspaces","workspace_projects"):
                for policy in ("veriops_tenant_scope","veriops_tenant_guard"):
                    conn.execute(sql.SQL("DROP POLICY IF EXISTS {} ON {}").format(sql.Identifier(policy),sql.Identifier(table)))
                conn.execute(sql.SQL("ALTER TABLE {} DISABLE ROW LEVEL SECURITY").format(sql.Identifier(table)))
            conn.execute(sql.SQL("DROP OWNED BY {}").format(sql.Identifier(role)))
            conn.execute(sql.SQL("DROP ROLE {}").format(sql.Identifier(role)))
            conn.execute(sql.SQL("DROP OWNED BY {}").format(sql.Identifier(auth_role)))
            conn.execute(sql.SQL("DROP ROLE {}").format(sql.Identifier(auth_role)))


def test_production_checkout_cannot_cross_tenant_directory(tmp_path,monkeypatch):
    from veriops.enterprise import Store
    tenant,other=str(uuid4()),str(uuid4())
    for t in (tenant,other):
        root=tmp_path/t/"repo";root.mkdir(parents=True)
        subprocess.run(["git","init","-q",str(root)],check=True)
    monkeypatch.setenv("VERIOPS_PRODUCTION_MODE","1")
    store=Store(DSN,repository_root=tmp_path)
    assert store.checked_root(tmp_path/tenant/"repo",tenant)==tmp_path/tenant/"repo"
    with pytest.raises(ValueError):store.checked_root(tmp_path/other/"repo",tenant)
    (tmp_path/tenant/"linked").symlink_to(tmp_path/other/"repo",target_is_directory=True)
    with pytest.raises(ValueError):store.checked_root(tmp_path/tenant/"linked",tenant)
    alt=tmp_path/tenant/"repo/.git/objects/info/alternates"
    alt.write_text(str(tmp_path/other/"repo/.git/objects")+"\n")
    with pytest.raises(ValueError):store.checked_root(tmp_path/tenant/"repo",tenant)


def test_production_checkout_rejects_linked_git_object_directory(tmp_path,monkeypatch):
    from veriops.enterprise import Store
    tenant,other=str(uuid4()),str(uuid4())
    for t in (tenant,other):
        root=tmp_path/t/"repo";root.mkdir(parents=True)
        subprocess.run(["git","init","-q",str(root)],check=True)
    monkeypatch.setenv("VERIOPS_PRODUCTION_MODE","1")
    store=Store(DSN,repository_root=tmp_path)
    objects=tmp_path/tenant/"repo/.git/objects"
    objects.rename(objects.with_name("original-objects"))
    objects.symlink_to(tmp_path/other/"repo/.git/objects",target_is_directory=True)
    with pytest.raises(ValueError,match="Linked Git metadata"):
        store.checked_root(tmp_path/tenant/"repo",tenant)


def test_run_history_cursor_is_consistent_for_equal_timestamps(tmp_path):
    from veriops.enterprise import Store
    store=Store(DSN);store.initialize()
    tenant=str(uuid4());store.provision(tenant,"operator",secrets.token_urlsafe(40))
    root=tmp_path/"cursor-repo";root.mkdir()
    subprocess.run(["git","init","-q",str(root)],check=True)
    (root/"app.py").write_text("x=1\n")
    subprocess.run(["git","-C",str(root),"add","."],check=True)
    subprocess.run(["git","-C",str(root),"-c","user.name=QA","-c","user.email=qa@example.invalid","commit","-qm","fixture"],check=True)
    ref=subprocess.check_output(["git","-C",str(root),"rev-parse","HEAD"],text=True).strip()
    project=store.register(tenant,"Cursor fixture",root)
    ids=[store.enqueue(tenant,project,ref,"cursor-"+uuid4().hex,"qa")["id"] for _ in range(5)]
    with store.connect() as conn:
        conn.execute("UPDATE runs SET created_at='2026-01-01T00:00:00Z' WHERE tenant_id=%s",(tenant,))
    expected=sorted(ids,reverse=True)
    assert [r["id"] for r in store.runs(tenant)]==expected
    found=[];cursor=None
    for _ in range(3):
        page=store.runs_page(tenant,limit=2,before=cursor)
        found.extend(r["id"] for r in page["items"])
        cursor=page["next_cursor"]
    assert found==expected and cursor is None
    for ident in ids:
        store.cancel_queued(tenant,ident,"qa")


def test_postgres_expand_contract_synthetic_version_skew():
    """Exercise actual PostgreSQL using only a session-local temporary table.

    Two reviewed query shapes stand in for N and N-1 application adapters.
    This is not a concurrent production deployment or a lock-load benchmark.
    """
    import psycopg
    from psycopg import errors
    from veriops.rollout_compatibility_gate import sql_changes
    expand="ALTER TABLE veriops_skew_fixture ADD COLUMN note TEXT;"
    contract="ALTER TABLE veriops_skew_fixture DROP COLUMN legacy;"
    assert sql_changes("db/migrations/V2__expand.sql",expand)==([],False)
    assert sql_changes("db/migrations/V3__contract.sql",contract)[0][0]["policy_block"]
    with psycopg.connect(DSN) as conn:
        conn.execute("SET LOCAL statement_timeout = '5s'")
        conn.execute("SET LOCAL lock_timeout = '2s'")
        conn.execute("CREATE TEMP TABLE veriops_skew_fixture (id INTEGER PRIMARY KEY, legacy TEXT NOT NULL) ON COMMIT DROP")
        conn.execute("INSERT INTO pg_temp.veriops_skew_fixture (id,legacy) VALUES (%s,%s)",(1,"old"))
        conn.execute("ALTER TABLE pg_temp.veriops_skew_fixture ADD COLUMN note TEXT")
        # Old writer -> new reader: newly added nullable field remains compatible.
        conn.execute("INSERT INTO pg_temp.veriops_skew_fixture (id,legacy) VALUES (%s,%s)",(2,"old writer"))
        assert conn.execute("SELECT legacy,note FROM pg_temp.veriops_skew_fixture WHERE id=2").fetchone()==("old writer",None)
        # New writer -> old reader: dual-write preserves the old contract.
        conn.execute("INSERT INTO pg_temp.veriops_skew_fixture (id,legacy,note) VALUES (%s,%s,%s)",(3,"old representation","new representation"))
        assert conn.execute("SELECT legacy FROM pg_temp.veriops_skew_fixture WHERE id=3").fetchone()==("old representation",)
        assert conn.execute("SELECT legacy,note FROM pg_temp.veriops_skew_fixture WHERE id=1").fetchone()==("old",None)
        # Negative control: premature contract breaks old readers. Roll back
        # the nested transaction even if the test fails.
        with pytest.raises(errors.UndefinedColumn):
            with conn.transaction():
                conn.execute("ALTER TABLE pg_temp.veriops_skew_fixture DROP COLUMN legacy")
                conn.execute("SELECT legacy FROM pg_temp.veriops_skew_fixture WHERE id=1")
        assert conn.execute("SELECT legacy FROM pg_temp.veriops_skew_fixture WHERE id=1").fetchone()==("old",)
        assert conn.execute("SELECT count(*) FROM pg_temp.veriops_skew_fixture").fetchone()==(3,)


def test_postgres_expand_lock_timeout_backfill_and_recovery():
    """Separate QA connections, real PostgreSQL locks, isolated random schema.

    No production DSN or user tables. Reviewed query shapes model version skew;
    this is not a deployed N/N-1 service or capacity benchmark.
    """
    import psycopg
    from psycopg import errors,sql
    schema="veriops_rollout_"+uuid4().hex
    namespace=sql.Identifier(schema)
    table=sql.Identifier(schema,"orders")
    def statement(template):
        return sql.SQL(template).format(table)
    with psycopg.connect(DSN,autocommit=True) as owner:
        owner.execute(sql.SQL("CREATE SCHEMA {}").format(namespace))
        try:
            owner.execute(statement("CREATE TABLE {} (id integer PRIMARY KEY, legacy text NOT NULL)"))
            owner.execute(statement("INSERT INTO {} (id,legacy) VALUES (%s,%s)"),(1,"original"))
            with psycopg.connect(DSN) as old, psycopg.connect(DSN) as migrator:
                old.execute("SET LOCAL statement_timeout='5s'")
                old.execute(statement("SELECT legacy FROM {} WHERE id=1")).fetchone()
                # AccessShare held by the old transaction conflicts with DDL.
                with pytest.raises(errors.LockNotAvailable):
                    with migrator.transaction():
                        migrator.execute("SET LOCAL statement_timeout='5s'")
                        migrator.execute("SET LOCAL lock_timeout='250ms'")
                        migrator.execute(statement("ALTER TABLE {} ADD COLUMN note text"))
                # The blocked attempt must not leave half-applied DDL.
                assert owner.execute("SELECT count(*) FROM information_schema.columns WHERE table_schema=%s AND table_name='orders' AND column_name='note'",(schema,)).fetchone()==(0,)
                old.rollback()
                with migrator.transaction():
                    migrator.execute("SET LOCAL statement_timeout='5s'")
                    migrator.execute("SET LOCAL lock_timeout='2s'")
                    migrator.execute(statement("ALTER TABLE {} ADD COLUMN note text"))
                # Old and new writer shapes continue to work after expansion.
                old.execute(statement("INSERT INTO {} (id,legacy) VALUES (%s,%s)"),(2,"legacy-only"))
                old.commit()
                with migrator.transaction():
                    migrator.execute(statement("INSERT INTO {} (id,legacy,note) VALUES (%s,%s,%s)"),(3,"dual","new"))
                    migrator.execute(statement("UPDATE {} SET note=legacy WHERE note IS NULL"))
                assert old.execute(statement("SELECT id,legacy FROM {} ORDER BY id")).fetchall()==[(1,"original"),(2,"legacy-only"),(3,"dual")]
                old.commit()
                assert owner.execute(statement("SELECT id,note FROM {} ORDER BY id")).fetchall()==[(1,"original"),(2,"legacy-only"),(3,"new")]
                # An interrupted backfill transaction must preserve prior state.
                with pytest.raises(RuntimeError,match="synthetic interruption"):
                    with migrator.transaction():
                        migrator.execute(statement("UPDATE {} SET note='interrupted' WHERE id=1"))
                        raise RuntimeError("synthetic interruption")
                assert owner.execute(statement("SELECT note FROM {} WHERE id=1")).fetchone()==("original",)
                # Idempotent retry changes zero rows, preserving dual-write.
                assert owner.execute(statement("UPDATE {} SET note=legacy WHERE note IS NULL")).rowcount==0
        finally:
            owner.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(namespace))


def test_postgres_concurrent_version_skew_backfill_disconnect_recovery():
    """Concurrent transactions against the explicit disposable localhost QA DB.

    The adapters are synthetic SQL query shapes, not deployed application
    binaries. All writes are confined to a unique schema and bounded by
    connection, statement, lock and idle-transaction timeouts.
    """
    import psycopg
    from psycopg import errors, sql
    from psycopg.conninfo import conninfo_to_dict
    settings=conninfo_to_dict(DSN)
    # This fixture is deliberately narrower than the ordinary QA suite.
    if settings.get("host") not in {"127.0.0.1","::1"} or settings.get("dbname")!="veriops_qa" or settings.get("hostaddr") not in {None,settings.get("host")} or "service" in settings:
        pytest.fail("Concurrent migration fixture requires the disposable local veriops_qa database.")
    schema="veriops_skew_"+uuid4().hex
    namespace=sql.Identifier(schema)
    table=sql.Identifier(schema,"orders")
    def query(template):
        return sql.SQL(template).format(table)
    def connect():
        return psycopg.connect(DSN,connect_timeout=5,options="-c statement_timeout=5000 -c lock_timeout=500 -c idle_in_transaction_session_timeout=10000")
    def rows(conn):
        return conn.execute(query("SELECT id,legacy,note FROM {} ORDER BY id")).fetchall()
    def batch(conn):
        return conn.execute(sql.SQL(
            "WITH picked AS (SELECT id FROM {table} WHERE note IS NULL ORDER BY id "
            "FOR UPDATE SKIP LOCKED LIMIT 2) "
            "UPDATE {table} AS target SET note=target.legacy FROM picked "
            "WHERE target.id=picked.id AND target.note IS NULL RETURNING target.id"
        ).format(table=table)).fetchall()
    with connect() as owner:
        owner.autocommit=True
        assert owner.execute("SELECT current_database()").fetchone()==("veriops_qa",)
        owner.execute(sql.SQL("CREATE SCHEMA {}").format(namespace))
        try:
            owner.execute(query("CREATE TABLE {} (id integer PRIMARY KEY, legacy text NOT NULL)"))
            owner.execute(query("INSERT INTO {} (id,legacy) SELECT i,'legacy-'||i FROM generate_series(1,6) AS i"))
            # A real old-reader lock must block the expand DDL, not partially apply it.
            with connect() as old,connect() as migration:
                assert old.execute(query("SELECT legacy FROM {} WHERE id=1")).fetchone()==("legacy-1",)
                with pytest.raises(errors.LockNotAvailable):
                    with migration.transaction():
                        migration.execute(query("ALTER TABLE {} ADD COLUMN note text"))
                assert owner.execute("SELECT count(*) FROM information_schema.columns WHERE table_schema=%s AND table_name='orders' AND column_name='note'",(schema,)).fetchone()==(0,)
                old.rollback()
                with migration.transaction():
                    migration.execute(query("ALTER TABLE {} ADD COLUMN note text"))

                # Old update remains uncommitted; the new writer commits a dual
                # representation concurrently. Backfill must skip the old lock.
                old.execute(query("UPDATE {} SET legacy='old-updated' WHERE id=1"))
                with connect() as newer:
                    with newer.transaction():
                        newer.execute(query("INSERT INTO {} (id,legacy,note) VALUES (7,'new-legacy','new-note')"))
                        assert newer.execute(query("SELECT legacy FROM {} WHERE id=1")).fetchone()==("legacy-1",)
                    with migration.transaction():
                        assert sorted(batch(migration))==[(2,),(3,)]
                    assert owner.execute(query("SELECT note FROM {} WHERE id=1")).fetchone()==(None,)
                    old.commit()
                    assert owner.execute(query("SELECT legacy FROM {} WHERE id=1")).fetchone()==("old-updated",)
                    # Old adapter can still write without knowing the new field.
                    with old.transaction():
                        old.execute(query("INSERT INTO {} (id,legacy) VALUES (8,'late-old')"))
                    assert newer.execute(query("SELECT legacy,note FROM {} WHERE id=8")).fetchone()==("late-old",None)
                    newer.rollback()

                # Separate workers hold disjoint row locks at the same time.
                # Closing the first worker before commit simulates connection
                # loss; its uncommitted batch must be reclaimed by a retry.
                abandoned=connect()
                try:
                    first=sorted(batch(abandoned))
                    assert first==[(1,),(4,)]
                    with connect() as second:
                        with second.transaction():
                            next_batch=sorted(batch(second))
                            assert next_batch==[(5,),(6,)]
                            assert set(first).isdisjoint(next_batch)
                    assert owner.execute(query("SELECT note FROM {} WHERE id=1")).fetchone()==(None,)
                finally:
                    abandoned.close()
                # Retry until the bounded workload is drained. No silent
                # success on an incomplete batch or a skipped locked row.
                # The server may process disconnect asynchronously, so a
                # bounded polling loop allows the abandoned transaction to end.
                from time import monotonic,sleep
                deadline=monotonic()+5
                recovered=[]
                with connect() as retry:
                    while monotonic()<deadline:
                        with retry.transaction():
                            recovered.extend(batch(retry))
                            remaining=retry.execute(query("SELECT count(*) FROM {} WHERE note IS NULL")).fetchone()[0]
                        if remaining==0:break
                        sleep(.05)
                    else:pytest.fail("Abandoned backfill rows were not recovered.")
                    assert sorted(recovered)==[(1,),(4,),(8,)]
                    with retry.transaction():
                        assert batch(retry)==[]
                expected=[(1,"old-updated","old-updated"),(2,"legacy-2","legacy-2"),(3,"legacy-3","legacy-3"),(4,"legacy-4","legacy-4"),(5,"legacy-5","legacy-5"),(6,"legacy-6","legacy-6"),(7,"new-legacy","new-note"),(8,"late-old","late-old")]
                assert rows(owner)==expected

                # Contracting while the old adapter is supported is unsafe.
                # The negative control observes the real undefined-column
                # failure, then rolls back both DDL and the failed statement.
                with pytest.raises(errors.UndefinedColumn):
                    with migration.transaction():
                        migration.execute(query("ALTER TABLE {} DROP COLUMN legacy"))
                        migration.execute(query("SELECT legacy FROM {} WHERE id=1"))
                assert rows(owner)==expected
                # Repeated backfill does not overwrite deliberate dual-write
                # values or create additional rows.
                with migration.transaction():
                    assert batch(migration)==[]
                assert rows(owner)==expected
        finally:
            owner.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(namespace))


def test_enterprise_exact_selected_candidate_role_and_worker_binding(tmp_path,monkeypatch):
    """Real tenant database, API and queue; mock only isolated execution boundary."""
    from fastapi.testclient import TestClient
    from veriops.enterprise import Store,create_app,work_once
    from veriops import autonomous_healer
    from veriops.closed_loop import replay_scoped
    store=Store(DSN);store.initialize()
    tenant,other=str(uuid4()),str(uuid4())
    tokens={role:secrets.token_urlsafe(40) for role in ("admin","qa","operator","viewer")}
    for role,token in tokens.items():store.provision(tenant,role,token)
    foreign=secrets.token_urlsafe(40);store.provision(other,"admin",foreign)
    root=tmp_path/"repo";root.mkdir();(root/"src").mkdir()
    first="def first(items=[]):\n    items.append(1)\n    return items\n"
    second="def second(items=[]):\n    items.append(2)\n    return items\n"
    (root/"src/a.py").write_text(first);(root/"src/b.py").write_text(second)
    def git(*args):return subprocess.check_output(["git","-C",str(root),*args],text=True).strip()
    git("init","-q");git("add",".");git("-c","user.name=QA","-c","user.email=qa@example.invalid","commit","-qm","fixture")
    ref=git("rev-parse","HEAD")
    project=store.register(tenant,"Scoped fixture",root)
    other_root=tmp_path/"other-repo"
    subprocess.run(["git","clone","-q","--no-hardlinks",str(root),str(other_root)],check=True)
    other_project=store.register(other,"Other synthetic fixture",other_root)
    monkeypatch.setenv("VERIOPS_ENABLE_DISTRIBUTED_CANDIDATES","1")
    monkeypatch.setenv("VERIOPS_HEAL_SANDBOX_IMAGE","sha256:"+"a"*64)
    store.candidate_approval(other,other_project,ref)
    def headers(token,key=None):return {"Authorization":"Bearer "+token,"Idempotency-Key":key or "scope-"+uuid4().hex}
    with TestClient(create_app(store)) as client:
        lab={"project_id":project,"revision":ref,"operation":"deep-system"}
        qa=client.post("/v1/qa-runs",json=lab,headers=headers(tokens["admin"]))
        assert qa.status_code==202,qa.text
        source=qa.json()["id"];assert work_once(store)
        evidence=client.get("/v1/runs/"+source,headers=headers(tokens["qa"])).json()
        assert evidence["status"]=="scanned",evidence.get("error")
        rows=[f for f in evidence["result"]["findings"] if f.get("remediation_handoff")]
        assert {f["location"]["file"] for f in rows}=={"src/a.py","src/b.py"}
        a,b=(next(f for f in rows if f["location"]["file"]==path) for path in ("src/a.py","src/b.py"))
        payload={"project_id":project,"revision":ref,"source_run_id":source,"finding_id":b["finding_id"],"confirm_isolated":True}
        def submit(role,body=payload,key=None):
            return client.post("/v1/candidate-runs",json=body,headers=headers(tokens[role],key))
        assert submit("admin").status_code==409
        assert submit("viewer").status_code==403
        store.candidate_approval(tenant,project,ref)
        assert submit("admin",{**payload,"confirm_isolated":False}).status_code==400
        assert submit("admin",{**payload,"finding_id":"0"*64}).status_code==409
        assert submit("admin",{**payload,"source_run_id":"0"*32}).status_code==404
        assert client.post("/v1/candidate-runs",json={**payload,"project_id":other_project},headers=headers(foreign)).status_code==404
        assert client.post("/v1/candidate-runs",json=payload,headers=headers(foreign)).status_code==404
        target=b["remediation_handoff"]["target"]
        option=autonomous_healer.candidates([("src/a.py",first),("src/b.py",second)],ref=ref,target=target)[0]
        patch_sha=hashlib.sha256(option["diff"].encode()).hexdigest()
        after="_veriops_missing = object()\n\ndef second(items=_veriops_missing):\n    if items is _veriops_missing:\n        items = []\n    items.append(2)\n    return items\n"
        replay=replay_scoped("src/b.py",second,after,ref,patch_sha)
        assert replay["passed"]
        calls=[]
        def fake(root_arg,consent,ref=None,*,target=None):
            calls.append(target)
            assert root_arg==root and consent is True and target==b["remediation_handoff"]["target"]
            return {"status":"verified_scoped","revision":ref,"remediation_target":target,"patch_sha256":patch_sha,"original_probe_replay":replay,"coverage":"synthetic execution boundary","patch":"not published"}
        monkeypatch.setattr(autonomous_healer,"auto_heal",fake)
        for role in ("admin","qa","operator"):
            key="scope-"+uuid4().hex
            queued=submit(role,key=key);assert queued.status_code==202,queued.text
            job=queued.json();assert job["candidate_scope"]["finding_id"]==b["finding_id"]
            assert job["candidate_scope"]["file"]=="src/b.py" and "qa_input" not in job
            assert submit(role,key=key).json()["id"]==job["id"]
            assert submit(role,{**payload,"finding_id":a["finding_id"]},key).status_code==409
            assert work_once(store)
            done=client.get("/v1/runs/"+job["id"],headers=headers(tokens["viewer"])).json()
            assert done["status"]=="scanned" and done["result"]["winner_verified"] is True
            assert done["candidate_scope"]["finding_id"]==b["finding_id"] and "patch" not in done["result"]
        assert calls==[target]*3
        # Change only a disposable queued job claim to simulate stale candidate
        # evidence. The worker must refuse before entering the executor.
        queued=submit("admin").json();claim=store.claim()
        assert claim["id"]==queued["id"]
        claim["qa_input"]={**claim["qa_input"],"candidate_patch_sha256":["0"*64]}
        from veriops.enterprise import _execute_claimed
        assert _execute_claimed(store,claim,1800)
        assert store.run(tenant,queued["id"])["status"]=="blocked"
        assert calls==[target]*3
        # A returned proof for a different target must never be published as verified.
        def wrong(*args,**kwargs):
            return {**fake(*args,**kwargs),"remediation_target":"0"*64}
        monkeypatch.setattr(autonomous_healer,"auto_heal",wrong)
        q=submit("admin").json();assert work_once(store)
        blocked=store.run(tenant,q["id"])
        assert blocked["status"]=="blocked" and blocked["result"]["winner_verified"] is False
        store.candidate_approval(tenant,project,ref,approve=False)
        assert submit("admin").status_code==409
    assert git("status","--porcelain")==""


def test_tenant_workspace_deep_queue_pinned_revisions_roles_and_membership(tmp_path):
    from veriops.enterprise import Store,create_app,work_once
    from veriops.qa_results import verify
    from fastapi.testclient import TestClient
    store=Store(DSN);store.initialize()
    tenant,other=str(uuid4()),str(uuid4())
    tokens={r:secrets.token_urlsafe(40) for r in ("admin","qa","operator","viewer")}
    for r,v in tokens.items():store.provision(tenant,r,v)
    foreign=secrets.token_urlsafe(40);store.provision(other,"admin",foreign)
    def repo(name,filename,source,owner):
        root=tmp_path/name;root.mkdir();(root/filename).write_text(source)
        def git(*args):return subprocess.check_output(["git","-C",str(root),*args],text=True).strip()
        git("init","-q");git("add",".");git("-c","user.name=QA","-c","user.email=qa@example.invalid","commit","-qm","fixture")
        return store.register(owner,name,root),git("rev-parse","HEAD")
    client,cref=repo("client","client.py","import requests\nrequests.post('https://orders.example/orders',json={'quantity':'bad'},timeout=1)\n",tenant)
    api={"openapi":"3.0.3","servers":[{"url":"https://orders.example"}],"paths":{"/orders":{"post":{"requestBody":{"required":True,"content":{"application/json":{"schema":{"type":"object","required":["quantity"],"properties":{"quantity":{"type":"integer"}}}}}}}}}}
    provider,pref=repo("provider","openapi.json",json.dumps(api),tenant)
    excluded,xref=repo("other","openapi.json",json.dumps(api),other)
    refs={client:cref,provider:pref}
    group=store.save_workspace(tenant,"admin","pair",[client,provider])
    payload={"version":group["version"],"revisions":refs}
    path="/v1/workspaces/"+group["id"]+"/deep-runs"
    def headers(token,key=None):return {"Authorization":"Bearer "+token,"Idempotency-Key":key or uuid4().hex}
    with TestClient(create_app(store)) as http:
        assert http.post(path,json=payload,headers=headers(tokens["viewer"])).status_code==403
        assert http.post(path,json=payload,headers=headers(foreign)).status_code==404
        # Both sides of the sorted internal anchor boundary must return the
        # same group-level denial. Do not depend on random UUID order.
        for invalid in ({client:cref,excluded:xref},{"0"*32:xref,client:cref},{"f"*32:xref,provider:pref}):
            assert http.post(path,json={**payload,"revisions":invalid},headers=headers(tokens["qa"])).status_code==409
        assert http.post(path,json={**payload,"version":group["version"]+1},headers=headers(tokens["qa"])).status_code==409
        for role in ("admin","qa","operator"):
            key=uuid4().hex
            response=http.post(path,json=payload,headers=headers(tokens[role],key))
            assert response.status_code==202,response.text
            job=response.json()
            assert job["workspace_scope"]["revisions"]==refs
            assert http.post(path,json=payload,headers=headers(tokens[role],key)).json()["id"]==job["id"]
            assert work_once(store)
            done=http.get("/v1/runs/"+job["id"],headers=headers(tokens["viewer"])).json()
            assert done["status"]=="scanned",done.get("error")
            assert verify({"result":done["result"],"qa_validation":done["qa_validation"]},operation="deep-workspace",project_id=min(refs))
            assert done["result"]["revisions"]==refs
            assert {f["rule_id"] for f in done["result"]["findings"]}=={"DSA_FIELD_TYPE"}
            assert http.get("/v1/runs/"+job["id"],headers=headers(foreign)).status_code==404
        pending=http.post(path,json=payload,headers=headers(tokens["admin"])).json()
        store.save_workspace(tenant,"admin","changed",[client],ident=group["id"],version=group["version"])
        assert work_once(store)
        assert store.run(tenant,pending["id"])["status"]=="blocked"


def test_enterprise_reviewed_runtime_queue_roles_and_revocation(tmp_path,monkeypatch):
    from veriops.enterprise import Store,create_app,work_once
    from veriops.projects import revision
    from veriops.qa_results import verify
    from fastapi.testclient import TestClient
    store=Store(DSN);store.initialize()
    tenant,foreign=str(uuid4()),str(uuid4())
    tokens={r:secrets.token_urlsafe(40) for r in ("admin","qa","operator","viewer")}
    for r,v in tokens.items():store.provision(tenant,r,v)
    outsider=secrets.token_urlsafe(40);store.provision(foreign,"admin",outsider)
    root=tmp_path/"runtime-repo";root.mkdir();(root/"app.py").write_text("value=1\n")
    def git(*args):return subprocess.check_output(["git","-C",str(root),*args],text=True).strip()
    git("init","-q");git("add",".");git("-c","user.name=QA","-c","user.email=qa@example.invalid","commit","-qm","fixture")
    project=store.register(tenant,"Runtime fixture",root);ref=revision(root)
    provision=reviewed_runtime_fixture(tmp_path,monkeypatch,project,tenant)
    plan,path=provision(ref)
    body={"project_id":project,"revision":ref,"plan_id":plan,"confirm_isolated":True}
    def headers(token,key=None):return {"Authorization":"Bearer "+token,"Idempotency-Key":key or uuid4().hex}
    with TestClient(create_app(store)) as http:
        endpoint="/v1/projects/"+project+"/runtime-plans?revision="+ref
        assert http.get(endpoint,headers=headers(outsider)).status_code==404
        assert http.get(endpoint,headers=headers(tokens["viewer"])).json()["can_execute"] is False
        assert http.post("/v1/runtime-runs",json=body,headers=headers(tokens["viewer"])).status_code==403
        for role in ("admin","qa","operator"):
            key=uuid4().hex
            response=http.post("/v1/runtime-runs",json=body,headers=headers(tokens[role],key))
            assert response.status_code==202,response.text
            job=response.json()
            assert http.post("/v1/runtime-runs",json=body,headers=headers(tokens[role],key)).json()["id"]==job["id"]
            assert work_once(store)
            done=http.get("/v1/runs/"+job["id"],headers=headers(tokens["viewer"])).json()
            assert done["status"]=="scanned",done.get("error")
            assert verify({"result":done["result"],"qa_validation":done["qa_validation"]},operation="deep-runtime",revision=ref,project_id=project)
        pending=http.post("/v1/runtime-runs",json=body,headers=headers(tokens["admin"])).json()
        path.unlink();assert work_once(store)
        assert store.run(tenant,pending["id"])["status"]=="blocked"
        assert http.post("/v1/runtime-runs",json=body,headers=headers(tokens["admin"])).status_code==409

def reviewed_runtime_fixture(tmp_path,monkeypatch,project,tenant=None):
    """Synthetic host-provisioned plan and deterministic execution evidence."""
    from veriops.deep_system import digest
    from veriops.projects import revision
    from veriops import deep_runtime_evidence
    from veriops.runtime_plans import directory
    root=tmp_path/"runtime-approvals";root.mkdir()
    monkeypatch.setenv("VERIOPS_RUNTIME_PLAN_DIR",str(root))
    image="sha256:"+"a"*64
    monkeypatch.setenv("VERIOPS_TEST_SANDBOX_IMAGE",image)
    ref="b"*40
    plan={"revision":ref,"source_report_sha256":"c"*64,"adapter":"pytest","image":image,"expected_test_ids":["tests.test_flow::test_flow"],"test_paths":["tests/"],"finding_ids":[]}
    def provision(ref):
        plan["revision"]=ref
        raw=json.dumps(plan).encode();ident=hashlib.sha256(raw).hexdigest()
        folder=directory(project,tenant);folder.mkdir(parents=True,exist_ok=True)
        path=folder/(ident+".json");path.write_bytes(raw)
        return ident,path
    def fake(root,path,plan_id,confirm):
        assert confirm is True
        current=json.loads(path.read_bytes())
        assert hashlib.sha256(path.read_bytes()).hexdigest()==plan_id
        ev={"exit_code":0,"tests":1,"test_ids":current["expected_test_ids"],"failures":[],"errors":[],"skipped":[]}
        report={k:current[k] for k in ("revision","source_report_sha256","image","adapter","finding_ids","expected_test_ids")}
        report.update(plan_sha256=plan_id,runtime_status="PASSED_REVIEWED_SUITE",evidence=ev,scope="Synthetic execution boundary only.",full_integration_verified=False,production_approved=False)
        return {**report,"evidence_sha256":digest(report)}
    monkeypatch.setattr(deep_runtime_evidence,"run",fake)
    return provision


def test_reviewed_command_enterprise_queue_scope_and_roles(tmp_path,monkeypatch):
    from veriops.enterprise import Store,create_app,work_once
    from veriops.projects import revision
    from veriops.qa_results import verify
    from fastapi.testclient import TestClient
    store=Store(DSN);store.initialize()
    tenant,foreign=str(uuid4()),str(uuid4())
    tokens={r:secrets.token_urlsafe(40) for r in ("admin","qa","operator","viewer")}
    for role,token in tokens.items():store.provision(tenant,role,token)
    outsider=secrets.token_urlsafe(40);store.provision(foreign,"admin",outsider)
    root=tmp_path/"command-repo";root.mkdir();(root/"a.py").write_text("x=1\n")
    def git(*args):return subprocess.check_output(["git","-C",str(root),*args],text=True).strip()
    git("init","-q");git("add",".");git("-c","user.name=QA","-c","user.email=qa@example.invalid","commit","-qm","fixture")
    project=store.register(tenant,"Command fixture",root);ref=revision(root)
    ident,path,_=provision_command_plan(tmp_path,monkeypatch,project,ref,tenant)
    body={"project_id":project,"revision":ref,"plan_id":ident,"confirm_reviewed":True}
    def headers(token,key=None):return {"Authorization":"Bearer "+token,"Idempotency-Key":key or uuid4().hex}
    with TestClient(create_app(store)) as http:
        url="/v1/projects/"+project+"/command-plans?revision="+ref
        assert http.get(url,headers=headers(outsider)).status_code==404
        assert http.get(url,headers=headers(tokens["viewer"])).json()["can_execute"] is False
        assert http.post("/v1/command-runs",json=body,headers=headers(tokens["viewer"])).status_code==403
        for role in ("admin","qa","operator"):
            key=uuid4().hex
            reply=http.post("/v1/command-runs",json=body,headers=headers(tokens[role],key))
            assert reply.status_code==202,reply.text
            job=reply.json()
            assert http.post("/v1/command-runs",json=body,headers=headers(tokens[role],key)).json()["id"]==job["id"]
            assert work_once(store)
            result=http.get("/v1/runs/"+job["id"],headers=headers(tokens["viewer"])).json()
            assert result["status"]=="scanned",result
            assert verify({"result":result["result"],"qa_validation":result["qa_validation"]},operation="reviewed-command",revision=ref,project_id=project)
        pending=http.post("/v1/command-runs",json=body,headers=headers(tokens["admin"])).json()
        path.unlink();assert work_once(store)
        assert store.run(tenant,pending["id"])["status"]=="blocked"

def provision_command_plan(tmp_path,monkeypatch,project,ref,tenant=None,command="init-guardrails",inputs=None,parameters=None):
    import hashlib
    from veriops.reviewed_commands import directory
    root=tmp_path/"command-plans";root.mkdir(exist_ok=True)
    monkeypatch.setenv("VERIOPS_COMMAND_PLAN_DIR",str(root))
    folder=directory(project,tenant);folder.mkdir(parents=True,exist_ok=True)
    (folder/"inputs").mkdir(exist_ok=True)
    hashes={}
    for slot,raw in (inputs or {}).items():
        sha=hashlib.sha256(raw).hexdigest();(folder/"inputs"/sha).write_bytes(raw);hashes[slot]=sha
    plan={"command":command,"revision":ref,"inputs":hashes,"parameters":parameters or {}}
    raw=json.dumps(plan).encode();ident=hashlib.sha256(raw).hexdigest()
    path=folder/(ident+".json");path.write_bytes(raw)
    return ident,path,hashes
