import hashlib
import runpy
import zipfile
from pathlib import Path
import pytest
build=runpy.run_path(str(Path(__file__).resolve().parents[1]/"scripts"/"wheel_hash_evidence.py"))["build"]

def test_wheel_hash_evidence_rejects_drift_and_missing(tmp_path):
    pins=tmp_path/"pins.txt";pins.write_text("example==1.2.3\n")
    wheels=tmp_path/"wheels";wheels.mkdir()
    with pytest.raises(ValueError,match="wheel set"):build(pins,wheels)
    path=wheels/"example-1.2.3-py3-none-any.whl"
    with zipfile.ZipFile(path,"w") as z:
        z.writestr("example-1.2.3.dist-info/METADATA","Name: example\nVersion: 1.2.3\n")
    lock,found=build(pins,wheels)
    assert lock=="example==1.2.3 --hash=sha256:"+hashlib.sha256(path.read_bytes()).hexdigest()+"\n"
    assert found["example"]["wheel"]==path.name
    pins.write_text("example==2.0.0\n")
    with pytest.raises(ValueError,match="identity/version"):build(pins,wheels)
