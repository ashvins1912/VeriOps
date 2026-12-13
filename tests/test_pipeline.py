import json
from pathlib import Path
import subprocess
import pytest
from veriops.discovery import scan
from veriops.pipeline import heal, GateError
from veriops.progress import observe,HEAL

ROOT = Path(__file__).resolve().parents[1]

def test_discovery_inventory():
    result = scan(ROOT / 'tests/fixtures/legacy')
    assert len(result["routes"]) == 2
    assert len(result["consumers"]) == 1
    assert len(result["database_models"]) == 3
    assert not result["findings"] and not result["parse_errors"]
    assert any("principal.tenant_id" in f["ingress_names"] for f in result["sensitive_flow_candidates"])

@pytest.fixture
def demo_recipe(tmp_path):
    recipe = json.loads((ROOT / "tests/fixtures/replay/demo.json").read_text())
    (tmp_path / "demo.patch").write_bytes((ROOT / "tests/fixtures/replay/demo.patch").read_bytes())
    path = tmp_path / "demo.json"
    path.write_text(json.dumps(recipe))
    return path

def test_verified_replay(demo_recipe, tmp_path):
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT)
    milestones=[]
    with observe(milestones.append):
        result = heal(ROOT, demo_recipe, tmp_path / "output")
    assert tuple(milestones)==HEAL
    assert result["red"]["exit_code"] == 1
    assert result["green"]["exit_code"] == 0
    assert result["status"] == "verified"
    assert (tmp_path / "output/verified.patch").is_file()
    assert head == subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT)

def test_wrong_red_expectation_blocks(demo_recipe, tmp_path):
    config = json.loads(demo_recipe.read_text())
    config["expected_failures"].pop()
    demo_recipe.write_text(json.dumps(config))
    output = tmp_path / "output"
    output.mkdir()
    (output / "verified.patch").write_text("stale")
    milestones=[]
    with observe(milestones.append),pytest.raises(GateError, match="RED gate"):
        heal(ROOT, demo_recipe, output)
    assert milestones==["prepare","discovery","red"]
    assert not (output / "verified.patch").exists()
    assert json.loads((output / "summary.json").read_text())["status"] == "blocked"

def test_patch_cannot_modify_tests(demo_recipe, tmp_path):
    demo_recipe.with_name("demo.patch").write_text("diff --git a/tests/injected.py b/tests/injected.py\nnew file mode 100644\n--- /dev/null\n+++ b/tests/injected.py\n@@ -0,0 +1 @@\n+pass\n")
    with pytest.raises(GateError, match="src/ only"):
        heal(ROOT, demo_recipe, tmp_path / "output")
    assert not (tmp_path / "output/verified.patch").exists()
