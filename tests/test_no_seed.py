from pathlib import Path
import pytest
from veriops.projects import ProjectRegistry

def test_clean_install_has_no_seed_projects(tmp_path):
    registry=ProjectRegistry(tmp_path/"projects.json", Path.cwd())
    assert registry.list()==[]
    with pytest.raises(ValueError):
        registry.get("demo")

def test_no_runtime_fixture_services():
    assert not (Path(__file__).resolve().parents[1]/"src/services").exists()
