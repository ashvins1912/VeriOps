"""Real disposable Git histories for integration ancestry checks."""
import subprocess
import pytest
from veriops.assurance_models import digest
from veriops.integration_preflight import inspect_integration, REQUIRED_TRACKS


def test_immutable_integration_preflight(tmp_path):
    def git(*args):
        return subprocess.check_output(["git", "-C", str(tmp_path), *args], text=True).strip()
    def commit(text):
        (tmp_path / "fixture.txt").write_text(text, encoding="utf-8")
        git("add", "fixture.txt")
        git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
            "commit", "-qm", text)
        return git("rev-parse", "HEAD")
    git("init", "-q")
    base = commit("base")
    integrated = commit("candidate")
    git("checkout", "--detach", base)
    divergent = commit("divergent")
    before = git("rev-parse", "HEAD")
    result = inspect_integration(tmp_path, integrated, {
        "T-01": base, "T-02": divergent, "T-03": "a" * 40,
    })
    assert result["tracks"]["T-01"]["status"] == "ANCESTOR_PRESENT"
    assert result["tracks"]["T-02"]["status"] == "NOT_ANCESTOR"
    assert result["tracks"]["T-03"]["status"] == "COMMIT_UNAVAILABLE"
    assert result["tracks"]["T-04"]["status"] == "MISSING_PIN"
    assert not result["all_track_ancestors_present"]
    assert result["artifact_sha256"] == digest({k: v for k, v in result.items() if k != "artifact_sha256"})
    all_present = inspect_integration(tmp_path, integrated, dict.fromkeys(REQUIRED_TRACKS, base))
    assert all_present["all_track_ancestors_present"]
    assert all_present["tracks"]["T-31"]["status"] == "ANCESTOR_PRESENT"
    pins = dict.fromkeys(REQUIRED_TRACKS, base)
    del pins["T-31"]
    missing_latency = inspect_integration(tmp_path, integrated, pins)
    assert missing_latency["tracks"]["T-31"]["status"] == "MISSING_PIN"
    assert not missing_latency["all_track_ancestors_present"]
    assert not any(all_present[k] for k in ("ci_verified", "e2e_verified", "security_verified", "production_approved"))
    assert git("rev-parse", "HEAD") == before
    with pytest.raises(ValueError):
        inspect_integration(tmp_path, "HEAD", {})
    with pytest.raises(ValueError):
        inspect_integration(tmp_path, integrated, {"T-01": "HEAD"})
    with pytest.raises(ValueError):
        inspect_integration(tmp_path, integrated, {"T-99": base})
