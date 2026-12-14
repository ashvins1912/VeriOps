import json
import runpy
from pathlib import Path
import pytest

module=runpy.run_path(str(Path(__file__).resolve().parents[1]/"scripts"/"dependency_advisory_qa.py"))
evaluate=module["evaluate"]

def fixture(tmp_path):
    py=tmp_path/"constraints.txt";py.write_text("Example_Package==1.2.3\n")
    lock=tmp_path/"package-lock.json"
    value={"lockfileVersion":3,"packages":{"":{},"node_modules/example":{"version":"2.3.4","resolved":"https://registry.npmjs.org/example/-/example-2.3.4.tgz","integrity":"sha512-"+"A"*86+"=="}}}
    lock.write_text(json.dumps(value))
    return py,lock,value

def test_advisory_lookup_fails_closed(tmp_path):
    py,lock,_=fixture(tmp_path)
    clean=evaluate(py,lock,lambda batch:{"results":[{} for _ in batch]})
    assert clean["passed"] and clean["packages_checked"]==2
    report=evaluate(py,lock,lambda batch:{"results":[{"vulns":[{"id":"TEST-1"}]},{}]})
    assert not report["passed"] and report["findings"][0]["name"]=="example-package"
    for response in ({"results":[]},{"results":[{"next_page_token":"unknown"},{}]},{"results":[{"vulns":[{}]},{}]}):
        with pytest.raises(ValueError):
            evaluate(py,lock,lambda batch:response)

def test_advisory_lookup_rejects_unreviewed_sources(tmp_path):
    py,lock,value=fixture(tmp_path)
    value["packages"]["node_modules/example"]["resolved"]="https://unapproved.invalid/example.tgz"
    lock.write_text(json.dumps(value))
    with pytest.raises(ValueError,match="origin"):
        evaluate(py,lock,lambda batch:pytest.fail("unexpected network lookup"))
    py.write_text("example>=1\n")
    with pytest.raises(ValueError,match="Exact"):
        evaluate(py,lock,lambda batch:pytest.fail("unexpected network lookup"))
