import hashlib
import json
import runpy
from pathlib import Path

import pytest

module=runpy.run_path(str(Path(__file__).resolve().parents[1]/"scripts"/"architecture_acceptance.py"))
validate=module["validate"]
GATES=module["GATES"]
REV="a"*40


def bundle(root):
    gates={}
    for name in GATES:
        filename=name+".json"
        data=json.dumps({"synthetic_fixture":name}).encode()
        (root/filename).write_bytes(data)
        gates[name]={"status":"passed","reviewer":"fixture reviewer","artifact":filename,
                     "sha256":hashlib.sha256(data).hexdigest()}
    manifest={"revision":REV,"gates":gates}
    (root/"manifest.json").write_text(json.dumps(manifest))
    return manifest


def test_integrity_never_claims_certification(tmp_path):
    bundle(tmp_path)
    result=validate(tmp_path,REV)
    assert result["structural_gates"]==10
    assert result["production_certified"] is False
    with pytest.raises(ValueError):
        validate(tmp_path,"b"*40)
    (tmp_path/"ci.json").write_text("changed")
    with pytest.raises(ValueError):
        validate(tmp_path,REV)


@pytest.mark.parametrize("failure",["missing","blocked","traversal","reuse"])
def test_incomplete_bundle_fails_closed(tmp_path,failure):
    m=bundle(tmp_path)
    if failure=="missing":
        del m["gates"]["security"]
    elif failure=="blocked":
        m["gates"]["security"]["status"]="pending"
    elif failure=="traversal":
        m["gates"]["security"]["artifact"]="../security.json"
    else:
        m["gates"]["security"]=m["gates"]["ci"].copy()
    (tmp_path/"manifest.json").write_text(json.dumps(m))
    with pytest.raises(ValueError):
        validate(tmp_path,REV)
