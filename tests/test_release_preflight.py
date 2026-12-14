import subprocess
import pytest
from veriops.assurance_models import digest
from veriops.release_preflight import prepare_release


def test_release_preflight_does_not_mutate(tmp_path):
    def git(*args):
        return subprocess.check_output(["git","-C",str(tmp_path),*args],text=True).strip()
    def commit(text):
        (tmp_path/"fixture.txt").write_text(text,encoding="utf-8")
        git("add","fixture.txt")
        git("-c","user.name=Fixture","-c","user.email=fixture@example.invalid","commit","-qm","fixture")
        return git("rev-parse","HEAD")
    git("init","-q","-b","main")
    base=commit("base\n")
    git("checkout","-b","candidate")
    candidate=commit("candidate\n")
    result=prepare_release(tmp_path,expected_main=base,candidate=candidate)
    assert result["structural_preflight_passed"]
    assert not result["merge_authorized"] and not result["deployment_authorized"]
    assert result["artifact_sha256"]==digest({k:v for k,v in result.items() if k!="artifact_sha256"})
    assert git("rev-parse","HEAD")==candidate
    assert git("rev-parse","main")==base
    git("checkout","main")
    advanced=commit("advanced\n")
    assert "MAIN_MOVED" in prepare_release(tmp_path,expected_main=base,candidate=candidate)["blockers"]
    assert "DIVERGED" in prepare_release(tmp_path,expected_main=advanced,candidate=candidate)["blockers"]
    assert "NO_NEW_CANDIDATE" in prepare_release(tmp_path,expected_main=advanced,candidate=advanced)["blockers"]
    git("checkout","-b","bad")
    bad=commit("<<<<<<< HEAD\n=======\n>>>>>>> candidate\n")
    assert "DIFF_CHECK_FAILED" in prepare_release(tmp_path,expected_main=advanced,candidate=bad)["blockers"]
    with pytest.raises(ValueError):
        prepare_release(tmp_path,expected_main="main",candidate=candidate)
