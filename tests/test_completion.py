import hashlib
import json
from pathlib import Path
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

from veriops.pipeline import heal, GateError
from veriops.projects import ProjectRegistry
from veriops.server import AuditStore, make_server
from veriops.access import AccessPolicy
from veriops.github_publish import publish

def git(root, *args):
    return subprocess.check_output(["git","-C",str(root),*args],text=True).strip()

def commit(root):
    git(root,"add",".")
    git(root,"-c","user.name=CI","-c","user.email=ci@example.invalid","commit","-qm","RED")
    return git(root,"rev-parse","HEAD")

@pytest.fixture
def target(tmp_path):
    root=tmp_path/"target"
    root.mkdir()
    git(root,"init","-q")
    git(root,"remote","add","origin","https://github.com/example/target.git")
    (root/"src").mkdir()
    (root/"tests/veriops_audit").mkdir(parents=True)
    (root/"src/service.py").write_text("def status():\n    return 'bad'\n")
    (root/"src/other.py").write_text("VALUE = 1\n")
    (root/".gitignore").write_text("__pycache__/\n.pytest_cache/\n")
    (root/"pyproject.toml").write_text("[tool.pytest.ini_options]\npythonpath=['src']\ntestpaths=['tests']\n")
    (root/"tests/veriops_audit/test_status.py").write_text("from service import status\n\ndef test_status():\n    assert status() == 'ok'\n")
    ref=commit(root)
    (root/"src/service.py").write_text("def status():\n    return 'ok'\n")
    patch=git(root,"diff","--","src/service.py")+"\n"
    git(root,"restore","src/service.py")
    recipe=tmp_path/"recipe.json"
    (tmp_path/"fix.patch").write_text(patch)
    recipe.write_text(json.dumps({"baseline_ref":ref,"patch":"fix.patch","expected_failures":["tests.veriops_audit.test_status::test_status"]}))
    return root,recipe,patch

def test_invalid_recipe_invalidates_old_evidence(tmp_path,target):
    root,recipe,_=target
    output=tmp_path/"out"
    output.mkdir()
    (output/"verified.patch").write_text("stale")
    recipe.write_text("{}")
    with pytest.raises(Exception):
        heal(root,recipe,output)
    assert not (output/"verified.patch").exists()
    assert json.loads((output/"summary.json").read_text())["status"]=="blocked"

def test_red_cannot_stage_unrelated_source(tmp_path,target):
    root,recipe,_=target
    (root/"tests/veriops_audit/test_status.py").write_text(
        "from service import status\nfrom pathlib import Path\nimport subprocess\n\n"
        "def test_status():\n"
        "    if status() == 'bad':\n"
        "        Path('src/other.py').write_text('VALUE = 2\\n')\n"
        "        subprocess.run(['git','add','src/other.py'], check=True)\n"
        "    assert status() == 'ok'\n")
    ref=commit(root)
    config=json.loads(recipe.read_text())
    config["baseline_ref"]=ref
    recipe.write_text(json.dumps(config))
    with pytest.raises(GateError,match="RED.*modified"):
        heal(root,recipe,tmp_path/"out")
    assert not (tmp_path/"out/verified.patch").exists()
    assert (root/"src/other.py").read_text()=="VALUE = 1\n"

def test_patch_hash_and_github_dry_run(tmp_path,target):
    root,recipe,_=target
    plan=publish(root,recipe,tmp_path/"publication","example/target","main")
    assert plan["status"]=="verified_not_published"
    output=tmp_path/"publication"
    summary=json.loads((output/"summary.json").read_text())
    assert summary["patch_sha256"]==hashlib.sha256((output/"verified.patch").read_bytes()).hexdigest()==plan["patch_sha256"]
    assert git(root,"status","--porcelain")==""

def test_real_http_provider_red_and_green(tmp_path,target,monkeypatch):
    from veriops.proposals import create_proposal
    root,recipe,patch=target
    seen=[]
    class Provider(BaseHTTPRequestHandler):
        def do_POST(self):
            body=json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            prompt=json.loads(body["messages"][-1]["content"])
            seen.append((self.path,self.headers.get("Authorization"),prompt))
            result={"patch":patch} if prompt["red_evidence"] else {"path":"tests/veriops_audit/test_new.py","content":"def test_new():\n    assert True\n"}
            data=json.dumps({"choices":[{"message":{"content":json.dumps(result)}}]}).encode()
            self.send_response(200)
            self.send_header("Content-Length",str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        def log_message(self,*args):
            pass
    with ThreadingHTTPServer(("127.0.0.1",0),Provider) as server:
        thread=threading.Thread(target=server.serve_forever,daemon=True)
        thread.start()
        monkeypatch.setenv("VERIOPS_AI_BASE_URL",f"http://127.0.0.1:{server.server_port}/v1")
        monkeypatch.setenv("VERIOPS_AI_MODEL","test-contract")
        monkeypatch.setenv("VERIOPS_AI_API_KEY","test-credential")
        try:
            test=create_proposal(root,tmp_path/"test-proposal","test",["src/service.py"],"Unexpected state")
            assert test["path"].endswith("test_new.py")
            assert not (root/test["path"]).exists()
            expected=json.loads(recipe.read_text())["expected_failures"]
            create_proposal(root,tmp_path/"patch-proposal","patch",["src/service.py"],"Unexpected state","pytest",expected)
            assert seen[0][0]=="/v1/chat/completions"
            assert seen[0][1]=="Bearer test-credential"
            assert "return 'bad'" in seen[0][2]["source"]["src/service.py"]
            assert seen[1][2]["red_evidence"]["exit_code"]==1
            assert seen[1][2]["red_evidence"]["failures"]==expected
            result=heal(root,tmp_path/"patch-proposal/recipe.json",tmp_path/"verified")
            assert result["status"]=="verified"
            assert result["green"]["exit_code"]==0
            registry=ProjectRegistry(tmp_path/"provider-projects.json",Path.cwd())
            registry.add("actual",root,trusted=True)
            store=AuditStore(Path.cwd(),tmp_path/"provider-runs",registry=registry)
            body={"project_id":"actual","kind":"test","files":["src/service.py"],"finding":"Unexpected state","adapter":"pytest","expected_failures":[],"send_source":True}
            job=store.start_proposal(body)
            for _ in range(100):
                detail=store.detail(job["id"])
                if detail["status"]!="running":
                    break
                time.sleep(.05)
            assert detail["status"]=="proposed", detail
            assert detail["proposal"]["path"].endswith("test_new.py")
            assert detail["patch"] is None
        finally:
            server.shutdown()
            thread.join(timeout=5)

def test_http_roles_and_proposal_boundary(tmp_path,target):
    root,_,_=target
    registry=ProjectRegistry(tmp_path/"projects.json",Path.cwd())
    registry.add("actual",root,trusted=True)
    assert registry.public("actual")["can_execute"] is True
    assert registry.public("actual")["can_heal"] is False
    store=AuditStore(Path.cwd(),tmp_path/"runs",registry=registry)
    policy=AccessPolicy({"viewer":"v"*40,"operator":"o"*40})
    with make_server(store,port=0,access=policy) as server:
        thread=threading.Thread(target=server.serve_forever,daemon=True)
        thread.start()
        base=f"http://127.0.0.1:{server.server_port}"
        def request(path,token=None,body=None):
            headers={"Content-Type":"application/json"}
            if token:
                headers["Authorization"]="Bearer "+token
            return urlopen(Request(base+path,headers=headers,data=None if body is None else json.dumps(body).encode()),timeout=5)
        try:
            with pytest.raises(HTTPError) as err:
                request("/api/projects")
            assert err.value.code==401
            with request("/api/projects","v"*40) as res:
                assert res.status==200
            with pytest.raises(HTTPError) as err:
                request("/api/runs","v"*40,{"project_id":"actual","mode":"scan"})
            assert err.value.code==403
            with pytest.raises(HTTPError) as err:
                request("/api/proposals","o"*40,{"project_id":"actual","kind":"test","files":["src/service.py"],"finding":"state","adapter":"pytest","expected_failures":[],"send_source":False})
            assert err.value.code==400
        finally:
            server.shutdown()
            thread.join(timeout=5)
