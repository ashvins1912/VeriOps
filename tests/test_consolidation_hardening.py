import hashlib
import runpy
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from veriops.blob_reader import read_batch
from veriops.policy_cache import PolicyCache
from veriops.policy_engine import evaluate,load_packs


def test_concurrent_cache_accounting_and_scope():
    cache=PolicyCache(max_entries=4,max_bytes=4096)
    rules=load_packs("hipaa_phi")
    def work(i):
        sources=[("src/a.py",f"x={i%8}\n"),("src/b.py","def f(patient_id):\n    print(patient_id)\n")]
        result,stats=cache.evaluate(("project",str(i%3)),sources,rules)
        assert result==evaluate(sources,rules)
        assert stats["policy_files_reused"]+stats["policy_files_evaluated"]==2
    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(work,range(48)))
    assert len(cache.entries)<=4
    assert cache.bytes==sum(map(len,cache.entries.values()))<=cache.max_bytes


def test_unscoped_blob_corruption_rejected(tmp_path,monkeypatch):
    data=b"hello"
    sha=hashlib.sha1(b"blob 5\0"+data).hexdigest()
    def fake(*args,**kwargs):
        return subprocess.CompletedProcess(args,0,stdout=f"{sha} blob 5\n".encode()+b"world\n")
    monkeypatch.setattr(subprocess,"run",fake)
    with pytest.raises(ValueError,match="digest mismatch"):
        read_batch(tmp_path,[("a.py",sha,5)])


def test_workflow_pin_policy_rejects_mutable_refs(tmp_path):
    check=runpy.run_path(str(Path(__file__).resolve().parents[1]/"scripts"/"workflow_source_policy.py"))["check"]
    directory=tmp_path/".github"/"workflows";directory.mkdir(parents=True)
    file=directory/"ci.yml"
    def write(ref,persist):
        file.write_text("permissions: {contents: read}\njobs:\n  test:\n    steps:\n      - uses: actions/checkout@"+ref+"\n        with: {persist-credentials: "+persist+"}\n")
    write("v4","false")
    with pytest.raises(ValueError,match="Unpinned"):
        check(tmp_path)
    write("a"*40,"true")
    with pytest.raises(ValueError,match="credentials"):
        check(tmp_path)
    write("a"*40,"false")
    assert check(tmp_path)==1
