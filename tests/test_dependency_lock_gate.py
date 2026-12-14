import json
import sys
from pathlib import Path
import pytest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
try:
    from dependency_lock_gate import verify, versions
finally:
    sys.path.pop(0)

def prepare(root):
    (root/"constraints").mkdir()
    (root/"frontend").mkdir()
    (root/"constraints"/"ci-linux-test.txt").write_text("Example_Package==1.2.3\n")
    manifest={"name":"fixture","version":"1.0.0","dependencies":{"example":"^2.0.0"}}
    (root/"frontend"/"package.json").write_text(json.dumps(manifest))
    lock={"lockfileVersion":3,"packages":{"":manifest,"node_modules/example":{"version":"2.3.4","resolved":"https://registry.npmjs.org/example/-/example-2.3.4.tgz","integrity":"sha512-"+"A"*86+"=="}}}
    (root/"frontend"/"package-lock.json").write_text(json.dumps(lock))
    observed=root/"observed.txt"
    observed.write_text("example-package==1.2.3\n")
    return observed

def test_lock_and_observed_drift(tmp_path):
    observed=prepare(tmp_path)
    assert verify(tmp_path,observed)["installed_python_verified"]
    assert not verify(tmp_path)["installed_python_verified"]
    for data in ("example-package==2.0.0\n","example-package==1.2.3\nnew==1.0.0\n","other==1.0.0\n"):
        observed.write_text(data)
        with pytest.raises(ValueError,match="drift"):
            verify(tmp_path,observed)

def test_manifest_drift_and_duplicate_versions(tmp_path):
    prepare(tmp_path)
    manifest=tmp_path/"frontend"/"package.json"
    value=json.loads(manifest.read_text())
    value["dependencies"]["example"]="^3.0.0"
    manifest.write_text(json.dumps(value))
    with pytest.raises(ValueError,match="manifest/lock drift"):
        verify(tmp_path)
    with pytest.raises(ValueError,match="Duplicate"):
        versions(b"example_package==1.0.0\nexample-package==1.0.0\n")
