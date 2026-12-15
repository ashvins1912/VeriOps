import hashlib
import subprocess
import pytest
from veriops.projects import inventory
from veriops.multirule_replay import replay

@pytest.mark.parametrize("name,old,new,rule",[
    ("a.py","value = None.foo\n","value = 'x'.upper()\n","DEF-002"),
    ("a.ts","const broken = null.member;\n","const fixed = 'ok';\n","DEF-002"),
    ("a.py","open('file.txt')\n","with open('file.txt') as f:\n    f.read()\n","DEF-003"),
])
def test_exact_rule_replay(tmp_path,name,old,new,rule):
    def git(*args):return subprocess.check_output(["git","-C",str(tmp_path),*args])
    def commit():
        git("add",".");git("-c","user.name=QA","-c","user.email=qa@example.invalid","commit","-qm","fixture")
        return git("rev-parse","HEAD").decode().strip()
    git("init","-q");(tmp_path/"src").mkdir()
    path=tmp_path/"src"/name;path.write_text(old);base=commit()
    row=next(r for r in inventory(tmp_path,base)["unified_scan"]["findings"] if r["rule_id"]==rule)
    path.write_text(new);head=commit()
    sha=hashlib.sha256(git("diff","--binary","--no-ext-diff","--no-textconv",base,head,"--","src/"+name)).hexdigest()
    args={"finding_id":row["finding_id"],"patch_sha256":sha}
    result=replay(tmp_path,base,head,**args)
    assert result["status"]=="STATIC_RULE_REPLAY_VERIFIED"
    assert result["red_verified"] and result["green_verified"]
    assert not result["runtime_verified"] and not result["production_approved"]
    assert replay(tmp_path,base,head,**{**args,"patch_sha256":"0"*64})["status"]=="PATCH_IDENTITY_REJECTED"
    assert replay(tmp_path,base,head,**{**args,"finding_id":"0"*64})["status"]=="ORIGINAL_EVIDENCE_UNAVAILABLE"
    (tmp_path/"extra.txt").write_text("not in scope");other=commit()
    assert replay(tmp_path,base,other,**args)["status"]=="PATCH_SCOPE_REJECTED"

def test_inventory_ignores_commented_and_literal_routes(tmp_path):
    def git(*args):return subprocess.check_output(["git","-C",str(tmp_path),*args])
    git("init","-q");(tmp_path/"src").mkdir()
    (tmp_path/"src/routes.ts").write_text('// app.get("/fake", handler)\nconst text = \'app.get("/fake2", handler)\';\napp.get("/real", handler);\n/* logger.info(patient_id) */\n')
    (tmp_path/"src/Controller.java").write_text('// @GetMapping("/fake")\n@GetMapping("/real-java")\nclass Controller {}\n')
    git("add",".");git("-c","user.name=QA","-c","user.email=qa@example.invalid","commit","-qm","fixture")
    report=inventory(tmp_path)
    assert {r["path"] for r in report["routes"]}=={"/real","/real-java"}
    assert not report["findings"]
