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
