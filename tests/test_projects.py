import json
from pathlib import Path
import subprocess
import threading
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

from veriops.projects import ProjectRegistry
from veriops.server import AuditStore, make_server


def git(root, *args):
    return subprocess.check_output(["git", "-C", str(root), *args], text=True).strip()


def commit(root, message):
    git(root, "add", ".")
    git(root, "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-m", message)
    return git(root, "rev-parse", "HEAD")


@pytest.fixture
def checkout(tmp_path):
    root = tmp_path / "real-checkout"
    root.mkdir()
    git(root, "init", "-q")
    (root / "src").mkdir()
    (root / "src/service.py").write_text("def status():\n    return 'bad'\n")
    (root / "tests/veriops_audit").mkdir(parents=True)
    (root / "tests/veriops_audit/test_status.py").write_text("from service import status\n\ndef test_status():\n    assert status() == 'ok'\n")
    (root / "tests/test_existing.py").write_text("def test_existing():\n    assert 2 + 2 == 4\n")
    (root / ".gitignore").write_text("__pycache__/\n.pytest_cache/\n")
    (root / "pyproject.toml").write_text("[tool.pytest.ini_options]\npythonpath = ['src']\ntestpaths = ['tests']\n")
    ref = commit(root, "RED")
    (root / "src/service.py").write_text("def status():\n    return 'ok'\n")
    patch = git(root, "diff", "--", "src")
    git(root, "restore", "src/service.py")
    recipes = tmp_path / "recipes"
    recipes.mkdir()
    (recipes / "fix.patch").write_text(patch + "\n")
    (recipes / "fix.json").write_text(json.dumps({"baseline_ref":ref,"patch":"fix.patch","expected_failures":["tests.veriops_audit.test_status::test_status"]}))
    return root, recipes / "fix.json", ref


def test_real_repository_registration_and_verification(tmp_path, checkout):
    root, recipe, ref = checkout
    registry = ProjectRegistry(tmp_path / "registry.json", demo_root=Path.cwd())
    registry.add("actual", root)
    assert registry.public("actual")["can_heal"] is False
    assert registry.inventory("actual")["revision"] == ref
    assert registry.inventory("actual")["services"][0]["file"] == "src/service.py"
    with pytest.raises(ValueError):
        registry.add("unsafe", root, recipe=recipe)
    registry.add("actual", root, recipe=recipe, trusted=True)
    registry = ProjectRegistry(tmp_path / "registry.json", demo_root=Path.cwd())
    store = AuditStore(Path.cwd(), tmp_path / "runs", registry=registry)
    run = store.start("actual", "heal")
    for _ in range(300):
        result = store.detail(run["id"])
        if result["status"] != "running":
            break
        time.sleep(.1)
    assert result["status"] == "verified", result
    assert result["project_id"] == "actual"
    assert result["red"]["exit_code"] == 1
    assert result["green"]["exit_code"] == 0
    assert "return 'ok'" in result["patch"]
    assert git(root, "status", "--porcelain") == ""
    assert git(root, "rev-parse", "HEAD") == ref
    assert store.list("demo") == []
    assert store.list("actual")[0]["id"] == run["id"]


def test_multilanguage_scan_and_readonly_execution(tmp_path, checkout):
    root, _, _ = checkout
    (root / "api").mkdir()
    (root / "api/routes.js").write_text('router.get("/orders", handler);\n')
    (root / "api/Orders.java").write_text('@RestController\nclass Orders {\n@GetMapping("/items")\npublic String items() { return ""; }\n@KafkaListener(topics = "orders")\npublic void consume() {}\n}\n')
    (root / "api/model.sql").write_text("CREATE TABLE orders (id INT);\n")
    (root / "api/secret.env").write_text("SECRET=private-data")
    commit(root, "Add real sources")
    registry = ProjectRegistry(tmp_path / "registry.json", demo_root=Path.cwd())
    registry.add("external", root)
    result = registry.inventory("external")
    assert {r["path"] for r in result["routes"]} >= {"/orders", "/items"}
    assert any(c["topic"] == "orders" for c in result["consumers"])
    assert any(t["table"] == "orders" for t in result["database_models"])
    assert "private-data" not in json.dumps(result)
    store = AuditStore(Path.cwd(), tmp_path / "runs", registry=registry)
    with pytest.raises(ValueError):
        store.start("external", "heal")
    run = store.start("external", "scan")
    for _ in range(100):
        result = store.detail(run["id"])
        if result["status"] != "running":
            break
        time.sleep(.05)
    assert result["status"] == "scanned"
    assert result["after"]["revision"] == git(root, "rev-parse", "HEAD")
    assert result["patch"] is None


def test_project_api_rejects_arbitrary_path(tmp_path, checkout):
    root, _, _ = checkout
    registry = ProjectRegistry(tmp_path / "registry.json", demo_root=Path.cwd())
    registry.add("actual", root)
    store = AuditStore(Path.cwd(), tmp_path / "runs", registry=registry)
    with make_server(store, port=0) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{server.server_port}"
        try:
            with urlopen(base + "/api/projects") as res:
                projects = json.load(res)
            assert any(p["id"] == "actual" and not p["can_heal"] for p in projects)
            with urlopen(base + "/api/system-map?project=actual") as res:
                assert json.load(res)["services"][0]["file"] == "src/service.py"
            for body in [{"project_id":"actual","mode":"heal"},{"project_id":"../","mode":"scan"},{"project_id":"actual","mode":"scan","path":"/etc"}]:
                req = Request(base+"/api/runs", data=json.dumps(body).encode(), headers={"Content-Type":"application/json"})
                with pytest.raises(HTTPError) as err:
                    urlopen(req)
                assert err.value.code == 400
        finally:
            server.shutdown()
            thread.join(timeout=5)
