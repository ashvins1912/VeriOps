import json
import hashlib
import threading
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

from veriops.server import AuditStore, make_server
from veriops.projects import ProjectRegistry
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]

def registry_for(tmp_path):
    registry=ProjectRegistry(tmp_path/'projects.json')
    registry.add('fixture',ROOT,ROOT/'tests/fixtures/replay/demo.json',trusted=True)
    return registry


@pytest.fixture
def api(tmp_path):
    def runner(root, recipe, output):
        (output / "system-map.before.json").write_text('{"findings":[{"rule":"TENANT_SCOPE"}]}')
        (output / "system-map.json").write_text('{"findings":[]}')
        (output / "verified.patch").write_text("demo diff")
        return {"status":"verified","patch_sha256":hashlib.sha256(b"demo diff").hexdigest(),"red":{"exit_code":1,"tests":6,"failures":["a"]},"green":{"exit_code":0,"tests":10}}
    store = AuditStore(tmp_path, tmp_path / "runs", runner=runner,registry=registry_for(tmp_path))
    server = make_server(store, port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_port}"
    yield base, store
    server.shutdown()
    server.server_close()
    thread.join(timeout=5)

def request(base, path, body=None, headers=None):
    data = None if body is None else json.dumps(body).encode()
    req = Request(base + path, data=data, headers={"Content-Type":"application/json", **(headers or {})})
    with urlopen(req, timeout=5) as res:
        return res.status, json.load(res)

def test_run_lifecycle_and_persistence(api):
    base, store = api
    assert request(base, "/api/health")[1]["status"] == "ok"
    status, run = request(base, "/api/runs", {"project_id":"fixture","mode":"heal"})
    assert status == 202
    for _ in range(100):
        _, detail = request(base, "/api/runs/" + run["id"])
        if detail["status"] == "verified":
            break
        time.sleep(.02)
    assert detail["status"] == "verified"
    assert detail["before"]["findings"][0]["rule"] == "TENANT_SCOPE"
    assert detail["after"]["findings"] == []
    assert detail["patch"] == "demo diff"
    assert AuditStore(store.root, store.directory).list()[0]["id"] == run["id"]
    (store.directory/run["id"]/"verified.patch").write_text("tampered")
    detail=request(base, "/api/runs/" + run["id"])[1]
    assert detail["patch"] is None and detail["status"]=="blocked"

def test_rejects_untrusted_recipe_origin_and_path(api):
    base, _ = api
    for path, body, headers, expected in [
        ("/api/runs", {"recipe":"../../anything"}, {}, 400),
        ("/api/runs", {"project_id":"fixture","mode":"heal"}, {"Origin":"https://evil.example"}, 403),
        ("/api/runs/not-a-run", None, {}, 404),
        ("/api/health", None, {"Host":"evil.example"}, 403),
    ]:
        with pytest.raises(HTTPError) as err:
            request(base, path, body, headers)
        assert err.value.code == expected

def test_worker_failure_is_sanitized(tmp_path):
    def broken(*args):
        raise RuntimeError("secret-token")
    store = AuditStore(tmp_path, tmp_path / "runs", runner=broken,registry=registry_for(tmp_path))
    run = store.start('fixture')
    for _ in range(100):
        detail = store.detail(run["id"])
        if detail["status"] == "blocked":
            break
        time.sleep(.02)
    assert detail["status"] == "blocked"
    assert "secret-token" not in json.dumps(detail)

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


def test_reviewed_runtime_api_queue_and_evidence(api,tmp_path,monkeypatch):
    from veriops.projects import revision
    from veriops.qa_results import verify
    base,store=api
    ref=revision(store.registry.get("fixture")["root"])
    provision=reviewed_runtime_fixture(tmp_path,monkeypatch,"fixture")
    plan,path=provision(ref)
    assert request(base,"/api/runtime-plans?project=fixture")[1]["plans"][0]["id"]==plan
    body={"project_id":"fixture","revision":ref,"plan_id":plan,"confirm_isolated":True}
    for invalid in ({**body,"confirm_isolated":False},{**body,"plan_id":"0"*64},{**body,"path":str(path)}):
        with pytest.raises(HTTPError) as exc:request(base,"/api/runtime-runs",invalid)
        assert exc.value.code==400
    status,job=request(base,"/api/runtime-runs",body)
    assert status==202
    for _ in range(100):
        detail=request(base,"/api/runs/"+job["id"])[1]
        if detail["status"]!="running":break
        time.sleep(.02)
    assert detail["status"]=="scanned",detail
    assert verify(detail["runtime_evidence"],operation="deep-runtime",revision=ref,project_id="fixture")
    path.unlink()
    with pytest.raises(HTTPError) as exc:request(base,"/api/runtime-runs",body)
    assert exc.value.code==400


def test_reviewed_command_queue_durable_evidence_and_consent(api,tmp_path,monkeypatch):
    from veriops.projects import revision
    from veriops.qa_results import verify
    base,store=api;ref=revision(store.registry.get("fixture")["root"])
    ident,path,_=provision_command_plan(tmp_path,monkeypatch,"fixture",ref)
    body={"project_id":"fixture","revision":ref,"plan_id":ident,"confirm_reviewed":True}
    assert request(base,"/api/command-plans?project=fixture")[1]["plans"][0]["id"]==ident
    with pytest.raises(HTTPError) as exc:request(base,"/api/command-runs",{**body,"confirm_reviewed":False})
    assert exc.value.code==400
    status,job=request(base,"/api/command-runs",body);assert status==202
    for _ in range(100):
        detail=request(base,"/api/runs/"+job["id"])[1]
        if detail["status"]!="running":break
        time.sleep(.02)
    assert detail["status"]=="scanned",detail
    assert verify(detail["command_evidence"],operation="reviewed-command",revision=ref,project_id="fixture")
    assert detail["command_evidence"]["result"]["result"]["files_written"] is False
    path.unlink()
    with pytest.raises(HTTPError) as exc:request(base,"/api/command-runs",body)
    assert exc.value.code==400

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


def test_local_scan_queue_ui_api_and_reviewed_private_backup(api,tmp_path,monkeypatch):
    from veriops.projects import revision
    from veriops.qa_results import verify
    base,store=api;ref=revision(store.registry.get("fixture")["root"])
    body={"action":"enqueue","project_id":"fixture","revision":ref,"request_key":"fixture-ui-queue"}
    status,job=request(base,"/api/local-scan-queue",body);assert status==202
    assert request(base,"/api/local-scan-queue",body)[1]["id"]==job["id"]
    assert request(base,"/api/local-scan-queue")[1][0]["id"]==job["id"]
    assert request(base,"/api/local-scan-queue",{"action":"cancel","job":job["id"]})[1]["status"]=="blocked"
    assert request(base,"/api/local-scan-queue?job="+job["id"])[1]["cancel_requested"] is True
    assert request(base,"/api/local-scan-queue",{"action":"work-once","confirm":True})[1]["status"]=="idle"
    backup=tmp_path/"private-backups";backup.mkdir(mode=0o700)
    monkeypatch.setenv("VERIOPS_STATE_BACKUP_DIR",str(backup))
    ident,_,_=provision_command_plan(tmp_path,monkeypatch,"fixture",ref,command="state-backup")
    status,run=request(base,"/api/command-runs",{"project_id":"fixture","revision":ref,"plan_id":ident,"confirm_reviewed":True})
    assert status==202
    for _ in range(200):
        detail=request(base,"/api/runs/"+run["id"])[1]
        if detail["status"]!="running":break
        time.sleep(.02)
    assert detail["status"]=="scanned",detail
    assert verify(detail["command_evidence"])
    result=detail["command_evidence"]["result"]["result"]
    assert result["valid"] and (backup/result["backup_id"]).is_file()
    assert len(list(backup.iterdir()))==1
