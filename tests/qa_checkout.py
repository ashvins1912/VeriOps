"""QA-only fixture creation. Never installed or loaded by the application."""
import json
from pathlib import Path
import subprocess
import sys

def git(root,*args):
    return subprocess.check_output(["git","-C",str(root),*args],text=True).strip()

def create(root):
    root=Path(root).resolve()
    root.mkdir(parents=True,exist_ok=True)
    git(root,"init","-q")
    (root/"src").mkdir()
    (root/"tests/veriops_audit").mkdir(parents=True)
    source=root/"src/service.py"
    source.write_text("def status():\n    return 'bad'\n",encoding="utf-8")
    (root/"tests/veriops_audit/test_status.py").write_text("from service import status\n\ndef test_status():\n    assert status() == 'ok'\n",encoding="utf-8")
    (root/"pyproject.toml").write_text("[tool.pytest.ini_options]\npythonpath=['src']\ntestpaths=['tests']\n",encoding="utf-8")
    (root/".gitignore").write_text("__pycache__/\n.pytest_cache/\n",encoding="utf-8")
    git(root,"add",".")
    git(root,"-c","user.name=QA","-c","user.email=qa@example.invalid","commit","-qm","reproduction")
    ref=git(root,"rev-parse","HEAD")
    source.write_text("def status():\n    return 'ok'\n",encoding="utf-8")
    recipe=root.parent/(root.name+"-recipe")
    recipe.mkdir()
    (recipe/"fix.patch").write_text(git(root,"diff","--","src/service.py")+"\n",encoding="utf-8")
    git(root,"restore","src/service.py")
    path=recipe/"recipe.json"
    path.write_text(json.dumps({"baseline_ref":ref,"patch":"fix.patch","expected_failures":["tests.veriops_audit.test_status::test_status"]}),encoding="utf-8")
    return path

if __name__=="__main__":
    print(create(sys.argv[1]))
