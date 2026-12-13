import socket
import pytest
from veriops.git_connector import validate_remote, validate_project_id, validate_branch, scrub

def public_dns(host,port,*args,**kwargs):
    return [(socket.AF_INET,socket.SOCK_STREAM,6,"",("93.184.216.34",port))]

@pytest.mark.parametrize("url",["file:///etc/passwd","http://127.0.0.1/a/b","https://169.254.169.254/a/b","https://10.0.0.1/a/b","ssh://git@https://github.com/a/b","https://github.com/a/b;id","https://github.com/a/$(id)","https://github.com/a/b|id","https://u:secret@github.com/a/b","https://github.com/a/b?token=secret","https://github.com/a/%2e%2e/b","https://github.com.evil.invalid/a/b"])
def test_reject_unsafe_url(url):
    with pytest.raises(ValueError):
        validate_remote(url,resolver=public_dns)

@pytest.mark.parametrize("address",["127.0.0.1","10.0.0.1","172.16.0.1","192.168.0.1","169.254.169.254","100.64.0.1","224.0.0.1","::1","::ffff:127.0.0.1","64:ff9b::a00:1","64:ff9b:1::a00:1"])
def test_mixed_dns_answers_fail_closed(address):
    def dns(host,port,*a,**kw):
        return public_dns(host,port)+[(socket.AF_INET6 if ":" in address else socket.AF_INET,socket.SOCK_STREAM,6,"",(address,port))]
    with pytest.raises(ValueError):
        validate_remote("https://github.com/a/b.git",resolver=dns)

@pytest.mark.parametrize("branch",["--upload-pack=evil","main;id","main|id","$(id)","a/../b","main\n","refs//heads/x","a.lock"])
def test_ref_injection(branch):
    with pytest.raises(ValueError):
        validate_branch(branch)

def test_provider_metadata_and_redaction(monkeypatch):
    monkeypatch.setenv("VERIOPS_ALLOWED_GIT_HOSTS","gitlab.example.org")
    result=validate_remote("https://gitlab.example.org/group/repo.git",provider="gitlab",resolver=public_dns)
    assert result.provider=="gitlab"
    assert result.url=="https://gitlab.example.org/group/repo.git"
    assert validate_project_id("My.Project-2")=="My.Project-2"
    for invalid in ("a","../repo","a/b","-repo","a;rm"):
        with pytest.raises(ValueError):
            validate_project_id(invalid)
    assert "secret-value" not in scrub("secret-value Authorization: Basic YTpi",["secret-value","YTpi"])


import base64
import json
from pathlib import Path
import threading
import time
from urllib.request import Request,urlopen
from urllib.error import HTTPError
from veriops.git_connector import GitConnector,GitFailure,GitConflict
from veriops.projects import ProjectRegistry
from veriops.server import AuditStore,make_server
from git_qa_fixture import fixture,install_override,git

def test_actual_https_clone_sync_and_removal(tmp_path,monkeypatch):
    with fixture(tmp_path/"remote") as data:
        install_override(monkeypatch,data)
        registry=ProjectRegistry(tmp_path/"state/projects.json")
        connector=GitConnector(registry)
        with pytest.raises(GitFailure) as error:
            connector.connect("Private",data["url"],auth_token="wrong-token")
        assert "wrong-token" not in str(error.value)
        assert registry.list()==[]
        assert not (connector.base/"Private").exists()
        project=connector.connect("Private",data["url"],auth_token=data["token"])
        assert project["clone_mode"]=="shallow" and not project["can_execute"]
        checkout=registry.get("Private")["root"]
        assert git(checkout,"rev-parse","--is-shallow-repository")=="true"
        assert any(v["rule_id"]=="PHI_LOG" for v in registry.inventory("Private")["policy_violations"])
        assert data["seen"]
        before=git(checkout,"rev-parse","HEAD")
        (data["source"]/"src/route.js").write_text('router.get("/updated", handler);\n')
        git(data["source"],"add",".")
        git(data["source"],"-c","user.name=QA","-c","user.email=qa@example.invalid","commit","-qm","update")
        git(data["source"],"push",str(data["remote"]),"main")
        with pytest.raises(GitFailure):
            connector.sync_repository("Private")
        assert git(checkout,"rev-parse","HEAD")==before
        project=connector.sync_repository("Private",auth_token=data["token"])
        assert project["clone_mode"]=="shallow"
        assert git(checkout,"rev-parse","HEAD")!=before
        project=connector.sync_repository("Private",auth_token=data["token"],upgrade_to_full_history=True)
        assert project["clone_mode"]=="full" and not project["can_execute"]
        assert git(checkout,"rev-list","--count","HEAD")=="3"
        assert any(r["path"]=="/updated" for r in registry.inventory("Private")["routes"])
        config=(checkout/".git/config").read_text()
        serialized=json.dumps(registry._records())
        encoded=base64.b64encode(("git:"+data["token"]).encode()).decode()
        for value in (data["token"],encoded,"extraHeader","extraheader"):
            assert value not in config and value not in serialized
        assert git(checkout,"remote","get-url","origin")==data["url"]
        with pytest.raises(GitConflict):
            connector.connect("private",data["url"],auth_token=data["token"])
        git(checkout,"config","http.proxy","http://127.0.0.1:9")
        with pytest.raises(GitConflict,match="configuration"):
            connector.sync_repository("Private",auth_token=data["token"])
        git(checkout,"config","--unset","http.proxy")
        (checkout/"untracked.txt").write_text("keep")
        with pytest.raises(GitConflict):
            connector.sync_repository("Private",auth_token=data["token"])
        assert (checkout/"untracked.txt").exists()
        (checkout/"untracked.txt").unlink()
        current=git(checkout,"rev-parse","HEAD")
        tracking=git(checkout,"rev-parse","refs/remotes/origin/main")
        git(data["source"],"reset","--hard","HEAD~1")
        (data["source"]/"src/route.js").write_text('router.get("/rewritten", handler);\n')
        git(data["source"],"add",".")
        git(data["source"],"-c","user.name=QA","-c","user.email=qa@example.invalid","commit","-qm","rewritten")
        git(data["source"],"push","--force",str(data["remote"]),"main")
        with pytest.raises(GitConflict,match="fast-forward"):
            connector.sync_repository("Private",auth_token=data["token"])
        assert git(checkout,"rev-parse","HEAD")==current
        assert git(checkout,"rev-parse","refs/remotes/origin/main")==tracking
        connector.remove("Private",delete_checkout=True)
        assert not checkout.exists() and registry.list()==[]

def test_api_real_clone_scan_sync_delete_and_rbac(tmp_path,monkeypatch):
    with fixture(tmp_path/"remote") as data:
        install_override(monkeypatch,data)
        monkeypatch.setenv("VERIOPS_OPERATOR_TOKEN","o"*40)
        monkeypatch.setenv("VERIOPS_VIEWER_TOKEN","v"*40)
        registry=ProjectRegistry(tmp_path/"state/projects.json")
        store=AuditStore(tmp_path,tmp_path/"runs",registry=registry)
        with make_server(store,port=0) as server:
            thread=threading.Thread(target=server.serve_forever,daemon=True)
            thread.start()
            base=f"http://127.0.0.1:{server.server_port}"
            def call(path,body=None,method="GET",token="o"*40,extra=None):
                req=Request(base+path,method=method,data=json.dumps(body).encode() if body is not None else None,headers={"Authorization":"Bearer "+token,"Content-Type":"application/json",**(extra or {})})
                with urlopen(req,timeout=30) as response:
                    return response.status,json.load(response)
            try:
                body={"project_id":"web-qa","repo_url":data["url"],"auth_token":data["token"]}
                assert call("/api/git/providers",token="v"*40)[1]["providers"]
                for method,path,payload in [("POST","/api/projects/connect",body),("POST","/api/projects/web-qa/sync",{}),("DELETE","/api/projects/web-qa",{})]:
                    with pytest.raises(HTTPError) as exc:
                        call(path,payload,method,token="v"*40)
                    assert exc.value.code==403
                with pytest.raises(HTTPError) as exc:
                    call("/api/projects/connect",body,"POST",extra={"Origin":"https://evil.invalid"})
                assert exc.value.code==403
                status,result=call("/api/projects/connect",body,"POST")
                assert status==201
                run=result["run"]["id"]
                for _ in range(100):
                    detail=call("/api/runs/"+run)[1]
                    if detail["status"]!="running":
                        break
                    time.sleep(.05)
                assert detail["status"]=="scanned"
                assert detail["policy_violations"]
                assert call("/api/projects/web-qa/sync",{"auth_token":data["token"]},"POST")[0]==200
                assert call("/api/projects/web-qa",{"delete_checkout":True},"DELETE")[1]["removed"]
                assert registry.list()==[]
                assert data["token"] not in json.dumps(registry._records())
                assert call("/api/runs/"+run)[1]["status"]=="scanned"
                with pytest.raises(HTTPError) as exc:
                    call("/api/projects/connect",body,"POST")
                assert exc.value.code==409
            finally:
                server.shutdown()
                thread.join(timeout=5)

def test_proxy_denies_other_authorities():
    from veriops.git_connector import Remote,proxy_for
    from urllib.parse import urlsplit
    remote=Remote("https://github.com/a/b","github.com",443,"https","github",("93.184.216.34",))
    with proxy_for(remote) as proxy:
        port=urlsplit(proxy).port
        with socket.create_connection(("127.0.0.1",port),timeout=5) as sock:
            sock.sendall(b"CONNECT 169.254.169.254:80 HTTP/1.1\r\nHost: 169.254.169.254\r\n\r\n")
            assert b"403" in sock.recv(4096)

def test_managed_path_containment_and_local_delete_refusal(tmp_path):
    registry=ProjectRegistry(tmp_path/"state/projects.json")
    connector=GitConnector(registry)
    outside=tmp_path/"outside"
    outside.mkdir()
    connector.base.mkdir(parents=True)
    (connector.base/"unsafe").symlink_to(outside,target_is_directory=True)
    with pytest.raises(ValueError):
        connector.managed_path("unsafe")
    assert outside.exists()
    git(outside,"init","-q","-b","main")
    (outside/"source.txt").write_text("keep")
    git(outside,"add",".")
    git(outside,"-c","user.name=QA","-c","user.email=qa@example.invalid","commit","-qm","local")
    registry.add("local",outside)
    with pytest.raises(ValueError):
        connector.remove("local",delete_checkout=True)
    assert (outside/"source.txt").read_text()=="keep"
