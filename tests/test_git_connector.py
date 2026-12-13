import socket
import pytest
from veriops.git_connector import validate_remote, validate_project_id, validate_branch, scrub

def public_dns(host,port,*args,**kwargs):
    return [(socket.AF_INET,socket.SOCK_STREAM,6,"",("93.184.216.34",port))]

@pytest.mark.parametrize("url",["file:///etc/passwd","http://127.0.0.1/a/b","https://169.254.169.254/a/b","https://10.0.0.1/a/b","ssh://git@https://github.com/a/b","https://github.com/a/b;id","https://github.com/a/$(id)","https://github.com/a/b|id","https://u:secret@github.com/a/b","https://github.com/a/b?token=secret","https://github.com/a/%2e%2e/b","https://github.com.evil.invalid/a/b"])
def test_reject_unsafe_url(url):
    with pytest.raises(ValueError):
        validate_remote(url,resolver=public_dns)

@pytest.mark.parametrize("address",["127.0.0.1","10.0.0.1","172.16.0.1","192.168.0.1","169.254.169.254","100.64.0.1","224.0.0.1","::1","::ffff:127.0.0.1"])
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
