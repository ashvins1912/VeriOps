import hashlib
import subprocess
import pytest
from veriops.exact_replay import verify
from veriops.assurance_models import digest
from veriops.defect_analyzer import analyze_sources

OLD="def f(items=[]):\n    items.append(7)\n    return items\n"
NEW="_veriops_missing = object()\ndef f(items=_veriops_missing):\n    if items is _veriops_missing:\n        items = []\n    items.append(7)\n    return items\n"
PATH="src/a.py"

def test_exact_static_red_green_and_scope(tmp_path):
    def git(*args):
        return subprocess.check_output(["git","-C",str(tmp_path),*args])
    def write(path,text):
        p=tmp_path/path;p.parent.mkdir(parents=True,exist_ok=True);p.write_text(text,encoding="utf-8")
    def commit():
        git("add",".");git("-c","user.name=QA","-c","user.email=qa@example.invalid","commit","-qm","fixture");return git("rev-parse","HEAD").decode().strip()
    git("init","-q");write(PATH,OLD);write("tests/test_a.py","def test_example():\n    assert True\n");base=commit()
    write(PATH,NEW);head=commit()
    finding=digest(analyze_sources([(PATH,OLD)])[0])
    def run(revision,**patch):
        checksum=hashlib.sha256(git("diff","--binary","--no-ext-diff","--no-textconv",base,revision,"--",PATH)).hexdigest()
        return verify(tmp_path,base,revision,**{"path":PATH,"expected_finding_sha256":finding,"expected_patch_sha256":checksum,**patch})
    r=run(head)
    assert r["status"]=="STATIC_RED_GREEN_VERIFIED" and r["red_verified"] and r["green_verified"]
    assert r["runtime_verified"] is False and r["production_approved"] is False
    assert r["artifact_sha256"]==digest({k:v for k,v in r.items() if k!="artifact_sha256"})
    assert run(head,expected_finding_sha256="0"*64)["status"]=="ORIGINAL_FINDING_MISMATCH"
    assert run(head,expected_patch_sha256="0"*64)["status"]=="PATCH_IDENTITY_REJECTED"
    write("tests/test_a.py","def test_example():\n    assert False\n");bad=commit()
    assert run(bad)["status"]=="PATCH_SCOPE_REJECTED"
    git("reset","--hard",head)
    write(PATH,NEW.replace("append(7)","append(8)"));bad=commit()
    assert run(bad)["status"]=="ORIGINAL_PROBE_NOT_CLEARED"
    with pytest.raises(ValueError):verify(tmp_path,"HEAD",head,path=PATH,expected_finding_sha256=finding,expected_patch_sha256="a"*64)
