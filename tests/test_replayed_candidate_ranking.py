"""Real synthetic Git commits; no execution of candidate source."""
import hashlib
import subprocess

import pytest

from veriops.assurance_models import digest
from veriops.defect_analyzer import analyze_sources
from veriops.replayed_candidate_ranking import rank_exact_replays

PATH = "src/a.py"
OLD = "def f(items=[]):\n    items.append(7)\n    return items\n"
NEW = "_veriops_missing = object()\ndef f(items=_veriops_missing):\n    if items is _veriops_missing:\n        items = []\n    items.append(7)\n    return items\n"


def test_exact_replay_tournament(tmp_path):
    def git(*args):
        return subprocess.check_output(["git", "-C", str(tmp_path), *args])
    def write(source):
        p = tmp_path / PATH
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(source, encoding="utf-8")
    def commit(message):
        git("add", ".")
        git("-c", "user.name=QA", "-c", "user.email=qa@example.invalid", "commit", "-qm", message)
        return git("rev-parse", "HEAD").decode().strip()
    git("init", "-q")
    write(OLD)
    base = commit("base")
    write(NEW)
    good = commit("good")
    git("reset", "--hard", base)
    write(NEW)
    duplicate = commit("same patch different commit")
    git("reset", "--hard", base)
    write(NEW.replace("append(7)", "append(8)"))
    bad = commit("behavior changed")
    git("reset", "--hard", base)
    write(NEW)
    (tmp_path / "unrelated.txt").write_text("unrelated")
    broad = commit("out of scope")
    def row(head):
        patch = git("diff", "--binary", "--no-ext-diff", "--no-textconv", base, head, "--", PATH)
        return {"head": head, "patch_sha256": hashlib.sha256(patch).hexdigest()}
    finding = digest(analyze_sources([(PATH, OLD)])[0])
    args = {"path": PATH, "expected_finding_sha256": finding}
    rows = [row(good), row(duplicate), row(bad), row(broad)]
    result = rank_exact_replays(tmp_path, base, rows, **args)
    assert result == rank_exact_replays(tmp_path, base, list(reversed(rows)), **args)
    assert len(result["ranked"]) == 1
    assert result["ranked"][0]["head"] == min(good, duplicate)
    assert result["ranked"][0]["lines_changed"] > 0
    assert {x["reason"] for x in result["rejected"]} == {
        "DUPLICATE_VERIFIED_PATCH", "EXACT_REPLAY_NOT_VERIFIED"}
    assert result["production_winner"] is None
    assert result["production_approved"] is False
    assert result["artifact_sha256"] == digest({k: v for k, v in result.items() if k != "artifact_sha256"})
    wrong = rank_exact_replays(tmp_path, base, [{**row(good), "patch_sha256": "0"*64}], **args)
    assert wrong["static_preferred_candidate"] is None
    assert wrong["rejected"][0]["reason"] == "EXACT_REPLAY_NOT_VERIFIED"
    with pytest.raises(ValueError):
        rank_exact_replays(tmp_path, base, [{**row(good), "lines_changed": 1}], **args)
    with pytest.raises(ValueError):
        rank_exact_replays(tmp_path, base, [row(good), row(good)], **args)
    with pytest.raises(ValueError):
        rank_exact_replays(tmp_path, "HEAD", rows, **args)
