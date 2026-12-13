"""Opt-in live provider tests. Supply read-only credentials outside the repo."""
import os
import pytest
from veriops.git_connector import GitConnector,test_remote_connection as preflight
from veriops.projects import ProjectRegistry

@pytest.mark.live_git
@pytest.mark.parametrize("provider",["github","gitlab","bitbucket"])
def test_live_provider(provider,tmp_path):
    if os.environ.get("VERIOPS_RUN_LIVE_GIT")!="1":
        pytest.skip("Live provider tests require explicit opt-in.")
    prefix="VERIOPS_TEST_"+provider.upper()
    url=os.environ.get(prefix+"_URL");token=os.environ.get(prefix+"_TOKEN")
    user=os.environ.get(prefix+"_USERNAME")
    if not url or not token:
        pytest.skip("Provider-specific URL and token required.")
    info=preflight(url,provider,token,user)
    assert info["reachable"] and info["auth_status"]=="authenticated","Private repository connection could not be verified."
    registry=ProjectRegistry(tmp_path/"projects.json");connector=GitConnector(registry)
    branch=info["default_branch"]
    assert branch,"Default branch required."
    project=connector.connect("branch-qa",url,provider=provider,auth_token=token,username=user,ref=branch,ref_type="branch")
    sha=project["head_sha"]
    pinned=connector.connect("commit-qa",url,provider=provider,auth_token=token,username=user,ref=sha,ref_type="commit")
    assert pinned["head_sha"]==sha
    if info["available_tags"]:
        tag=connector.connect("tag-qa",url,provider=provider,auth_token=token,username=user,ref=info["available_tags"][0],ref_type="tag")
        assert tag["pinned_immutable_ref"]
    for p in registry.list():
        assert token not in str(p)
        assert token not in (registry.get(p["id"])["root"]/".git/config").read_text()
