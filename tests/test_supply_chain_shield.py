import base64
import copy
import hashlib
import json
import subprocess

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from veriops.assurance_models import digest
from veriops.production_acceptance import canonical
from veriops.supply_chain_shield import (
    audit, npm_inventory, python_inventory, python_setup_hooks,
    verify_artifact_bytes, verify_reviewed_provenance,
)

ARTIFACT=b"approved inert synthetic fixture bytes"
SHA=hashlib.sha256(ARTIFACT).hexdigest()
SRI="sha512-"+base64.b64encode(hashlib.sha512(ARTIFACT).digest()).decode()
MANIFEST={"name":"fixture","version":"1.0.0","dependencies":{"example":"1.0.0"}}
LOCK={"lockfileVersion":3,"packages":{"":MANIFEST,
      "node_modules/example":{"version":"1.0.0","resolved":"https://registry.npmjs.org/example/-/example-1.0.0.tgz","integrity":SRI}}}

def npm(m=MANIFEST,l=LOCK):
    return npm_inventory(json.dumps(m),json.dumps(l))

def test_npm_lock_and_verified_artifact():
    rows,hooks=npm()
    assert len(rows)==1 and hooks==[]
    row=rows[0]
    assert row["name"]=="example" and row["location"]=="frontend/node_modules/example"
    assert row["hashes"]==[hashlib.sha512(ARTIFACT).hexdigest()]
    receipt=verify_artifact_bytes(row,ARTIFACT)
    assert receipt["integrity_verified"] and receipt["publisher_verified"] is False
    assert receipt["evidence_sha256"]==digest({k:v for k,v in receipt.items() if k!="evidence_sha256"})
    assert not verify_artifact_bytes(row,b"changed bytes")["integrity_verified"]

@pytest.mark.parametrize("patch",[
    {"resolved":"https://registry.npmjs.org/other/-/other-1.0.0.tgz"},
    {"resolved":"https://registry.npmjs.org@example.invalid/example/-/example-1.0.0.tgz"},
    {"resolved":"https://registry.npmjs.org/example/-/example-1.0.0.tgz?query=1"},
    {"integrity":"sha512-invalid"},{"version":"2.0.0"},{"name":"alias"},{"link":True},
    {"hasInstallScript":1},
])
def test_npm_negative_controls(patch):
    lock=copy.deepcopy(LOCK)
    lock["packages"]["node_modules/example"].update(patch)
    with pytest.raises(ValueError):npm(l=lock)

def test_root_drift_duplicate_json_and_missing_dependency():
    changed={**MANIFEST,"dependencies":{"example":"2.0.0"}}
    with pytest.raises(ValueError,match="manifest_lock_drift"):npm(m=changed)
    with pytest.raises(ValueError):npm_inventory('{"name":"a","name":"b"}',json.dumps(LOCK))
    lock=copy.deepcopy(LOCK);lock["packages"].pop("node_modules/example")
    with pytest.raises(ValueError,match="missing_direct"):npm(l=lock)

def test_hooks_are_structural_not_executed():
    manifest={**MANIFEST,"scripts":{"postinstall":"synthetic marker","test":"ordinary test"}}
    lock=copy.deepcopy(LOCK);lock["packages"]["node_modules/example"]["hasInstallScript"]=True
    rows,hooks=npm(m=manifest,l=lock)
    assert rows[0]["install_script_declared"] is True
    assert [x["hook"] for x in hooks]==["postinstall"] and "synthetic marker" not in json.dumps(hooks)
    setup=python_setup_hooks("raise RuntimeError('must not execute')\nsetup(cmdclass=hooks)\n")
    assert len(setup)==1 and setup[0]["coordinate"]["line"]==2

def test_python_hash_lock_and_normalization():
    source=f"Example_Pkg==1.0.0 --hash=sha256:{SHA}\n"
    row=python_inventory(source)[0]
    assert row["name"]=="example-pkg" and row["coordinate"]["line"]==1
    assert verify_artifact_bytes(row,ARTIFACT)["integrity_verified"]
    for text in ("example>=1\n","example==1.0.0\n","--index-url https://example.invalid\n",source+source,source.replace(SHA,"a"),source.replace("--hash","--other")):
        with pytest.raises(ValueError):python_inventory(text)

def test_signed_review_provenance_and_tampering():
    row=python_inventory(f"example==1.0.0 --hash=sha256:{SHA}")[0]
    private=Ed25519PrivateKey.generate()
    pub=private.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
    statement={"schema_version":1,"revision":"a"*40,"issuer":"qa-review","ecosystem":"pypi",
        "name":"example","version":"1.0.0","algorithm":"sha256","artifact_digest":SHA}
    signature=private.sign(b"VeriOps/dependency-review/v1\x00"+canonical(statement))
    kwargs={"expected_revision":"a"*40,"expected_issuer":"qa-review","entry":row,"artifact":ARTIFACT}
    receipt=verify_reviewed_provenance(statement,signature,pub,**kwargs)
    assert receipt["review_signature_verified"] and receipt["publisher_verified"] is False
    for patch in ({"expected_revision":"b"*40},{"expected_issuer":"other"},{"artifact":b"altered"}):
        with pytest.raises(ValueError):verify_reviewed_provenance(statement,signature,pub,**{**kwargs,**patch})
    with pytest.raises(ValueError):verify_reviewed_provenance(statement,b"0"*64,pub,**kwargs)
    with pytest.raises(ValueError):verify_reviewed_provenance({**statement,"schema_version":True},signature,pub,**kwargs)

def test_committed_diff_and_scope(tmp_path):
    def git(*args):
        return subprocess.check_output(["git","-C",str(tmp_path),*args],text=True).strip()
    def write(path,content):
        target=tmp_path/path;target.parent.mkdir(parents=True,exist_ok=True);target.write_text(content)
    def commit():
        git("add",".");git("-c","user.name=QA","-c","user.email=qa@example.invalid","commit","-qm","fixture")
        return git("rev-parse","HEAD")
    git("init","-q")
    write("frontend/package.json",json.dumps(MANIFEST));write("frontend/package-lock.json",json.dumps(LOCK))
    write("requirements.txt",f"example==1.0.0 --hash=sha256:{SHA}\n")
    base=commit()
    lock=copy.deepcopy(LOCK);lock["packages"]["node_modules/example"]["integrity"]="sha512-"+base64.b64encode(b"x"*64).decode()
    write("frontend/package-lock.json",json.dumps(lock))
    write("requirements.txt",f"example==2.0.0 --hash=sha256:{SHA}\n")
    write("setup.py","raise AssertionError('not executed')\nsetup(cmdclass=hooks)\n")
    ref=commit()
    result=audit(tmp_path,base,ref,python_locks=("requirements.txt",))
    assert result["complete_for_supported_scope"] and result["production_approved"] is False
    assert {x["kind"] for x in result["changes"]}=={"ARTIFACT_DRIFT","CHANGED"}
    assert result["new_or_changed_hooks"][0]["hook"]=="cmdclass"
    assert result["artifact_sha256"]==digest({k:v for k,v in result.items() if k!="artifact_sha256"})
    write("requirements.txt","dirty tree")
    assert audit(tmp_path,base,ref,python_locks=("requirements.txt",))==result
    write("go.mod","module synthetic\n")
    result=audit(tmp_path,base,commit(),python_locks=("requirements.txt",))
    assert not result["complete_for_supported_scope"]
    assert any(x["reason"]=="unsupported_ecosystem" for x in result["unresolved"])
