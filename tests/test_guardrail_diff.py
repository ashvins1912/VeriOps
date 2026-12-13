import subprocess
import pytest
from veriops.guardrails import audit_diff

def git(root,*args):
    return subprocess.check_output(["git","-C",str(root),*args],text=True).strip()

def test_new_phi_blocked_without_live_mutation(tmp_path):
    git(tmp_path,"init","-q")
    (tmp_path/"src").mkdir()
    file=tmp_path/"src/api.py"
    file.write_text("def handler(ssn):\n    return True\n")
    git(tmp_path,"add",".")
    git(tmp_path,"-c","user.name=QA","-c","user.email=qa@example.invalid","commit","-qm","baseline")
    file.write_text("def handler(ssn):\n    print(ssn)\n    return True\n")
    patch=git(tmp_path,"diff")+"\n"
    original=file.read_bytes()
    result=audit_diff(tmp_path,patch)
    assert not result["allowed"]
    assert any(v["rule_id"]=="PHI_LOG" for v in result["new_policy_violations"])
    assert file.read_bytes()==original
    assert not audit_diff(tmp_path,patch,max_lines_changed=0)["allowed"]
