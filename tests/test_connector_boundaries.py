import json
import socket
import pytest
from veriops.git_connector import validate_remote,normalize_ref,GitConnector,GitFailure,test_remote_connection as preflight
from veriops.projects import ProjectRegistry
from git_qa_fixture import fixture,install_override,git

def dns(*ips):
    return lambda host,port,**kw:[(socket.AF_INET6 if ":" in ip else socket.AF_INET,socket.SOCK_STREAM,6,"",(ip,port)) for ip in ips]

def test_private_network_requires_both_explicit_scopes(monkeypatch):
    url="https://gitlab.corp.example/team/repo.git"
    monkeypatch.setenv("VERIOPS_ALLOWED_GIT_HOSTS","gitlab.corp.example")
    with pytest.raises(ValueError):
        validate_remote(url,resolver=dns("10.24.0.2"))
    monkeypatch.setenv("VERIOPS_PRIVATE_GIT_CIDRS","10.24.0.0/16")
    assert validate_remote(url,resolver=dns("10.24.0.2","10.24.1.3")).addresses==("10.24.0.2","10.24.1.3")
    for answers in [("10.25.0.1",),("10.24.0.2","93.184.216.34"),("169.254.169.254",),("127.0.0.1",),("::ffff:10.24.0.2",)]:
        with pytest.raises(ValueError):
            validate_remote(url,resolver=dns(*answers))
    monkeypatch.setenv("VERIOPS_ALLOW_LOOPBACK_GIT","1")
    assert validate_remote(url,resolver=dns("127.0.0.1")).addresses==("127.0.0.1",)
    with pytest.raises(ValueError):
        validate_remote("https://github.com/a/b",resolver=dns("127.0.0.1"))
    monkeypatch.setenv("VERIOPS_PRIVATE_GIT_CIDRS","0.0.0.0/0")
    with pytest.raises(ValueError):
        validate_remote(url,resolver=dns("10.24.0.2"))

def test_actual_preflight_tag_sha_and_trust(tmp_path,monkeypatch):
    with fixture(tmp_path/"remote") as data:
        install_override(monkeypatch,data)
        source=data["source"];head=git(source,"rev-parse","HEAD");old=git(source,"rev-parse","HEAD~1")
        git(source,"tag","light",old)
        git(source,"-c","user.name=QA","-c","user.email=qa@example.invalid","tag","-a","annotated",old,"-m","tag")
        git(source,"push",str(data["remote"]),"--tags")
        info=preflight(data["url"],auth_token=data["token"])
        assert info["reachable"] and info["auth_status"]=="authenticated"
        assert info["default_branch"]=="main" and {"light","annotated"}<=set(info["available_tags"])
        assert not preflight(data["url"],auth_token="incorrect-token")["reachable"]
        registry=ProjectRegistry(tmp_path/"state/projects.json");connector=GitConnector(registry)
        for ident,ref,kind in [("tag-qa","annotated","tag"),("light-qa","refs/tags/light","auto"),("sha-qa",old,"commit"),("short-qa",old[:12],"commit")]:
            result=connector.connect(ident,data["url"],auth_token=data["token"],ref=ref,ref_type=kind)
            assert result["pinned_immutable_ref"] and result["head_sha"]==old and not result["can_execute"]
            assert connector.sync_repository(ident)["head_sha"]==old
        with pytest.raises(ValueError):
            connector.connect("unsafe",data["url"],auth_token=data["token"],clone_mode="full",trust_execution=True)
        p=connector.connect("full-qa",data["url"],auth_token=data["token"],clone_mode="full")
        with pytest.raises(ValueError):
            registry.scaffold_recipe("full-qa")
        with pytest.raises(ValueError,match="Reviewed revision has changed"):
            registry.authorize_execution("full-qa",True,"Reviewed exact source",expected_head_sha=old)
        receipt=registry.authorize_execution("full-qa",True,"Reviewed exact source",expected_head_sha=head)
        assert receipt["receipt"]["head_sha"]==head and receipt["project"]["can_execute"]
        starter=registry.scaffold_recipe("full-qa")
        assert starter["recipe"]["expected_failures"]==[] and not starter["project"]["can_heal"]
        assert registry.state.audit_integrity()["valid"]
        switched=connector.sync_repository("full-qa",auth_token=data["token"],new_ref="light",ref_type="tag")
        assert switched["head_sha"]==old and not switched["can_execute"]
        assert data["token"] not in json.dumps(registry._records())
