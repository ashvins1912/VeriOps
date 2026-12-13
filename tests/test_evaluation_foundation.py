import json
import pytest
from veriops.accuracy_benchmark import external_benchmark
from veriops.performance_profile import scale_profile

def test_external_labels_preserve_abstention_and_source_privacy(tmp_path):
    path=tmp_path/"cases.json"
    cases=[{"language":"py","source":"value=None.foo\n","rule_id":"DEF-002","expected":True},{"language":"py","source":"value=7\n","rule_id":"DEF-002","expected":False},{"language":"py","source":"def malformed(","rule_id":"DEF-002","expected":True}]
    path.write_text(json.dumps(cases))
    result=external_benchmark(path)
    assert result["metrics"]["tp"]==1 and result["metrics"]["tn"]==1
    assert result["abstained"]==1 and result["evaluated"]==2
    assert "malformed" not in json.dumps(result)
    path.write_text(json.dumps(cases+[cases[0]]))
    with pytest.raises(ValueError,match="Duplicate"):external_benchmark(path)

def test_scale_fixture_equivalence_and_reuse():
    result=scale_profile(25)
    assert result["full_scan_equivalent"]
    assert result["cold"]["policy_files_evaluated"]==25
    assert result["incremental"]["policy_files_evaluated"]==1
    assert result["incremental"]["policy_files_reused"]==24
