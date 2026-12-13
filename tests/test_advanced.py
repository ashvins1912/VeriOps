from pathlib import Path
import pytest
from veriops.adapters import source_allowed, parse_reports
from veriops.proposals import validate_proposal
from veriops.access import AccessPolicy

def test_source_only_policy():
    for path in ("src/main/java/Order.java","service/src/main/java/Order.java","src/app.js","src/core.py"):
        assert source_allowed(path,"maven" if path.endswith(".java") else "node" if path.endswith(".js") else "pytest")
    for path in ("src/test/java/OrderTest.java","src/tests/a.py","src/package.json","src/../secret.py","src/app.test.js"):
        assert not source_allowed(path,"node")
    assert not source_allowed("src/test/java/OrderTest.java","maven")

def test_junit_no_empty_or_duplicate_evidence(tmp_path):
    xml=tmp_path/"test.xml"
    xml.write_text('<testsuite><testcase classname="A" name="test"><failure/></testcase></testsuite>')
    result=parse_reports([xml],1)
    assert result["failures"]==["A::test"]
    assert result["tests"]==1
    xml.write_text('<testsuite/>')
    with pytest.raises(ValueError):
        parse_reports([xml],0)
    xml.write_text('<testsuite><testcase classname="A" name="test"/><testcase classname="A" name="test"/></testsuite>')
    with pytest.raises(ValueError):
        parse_reports([xml],0)

def test_generated_proposal_is_not_trusted():
    result=validate_proposal({"path":"tests/veriops_audit/test_order.py","content":"def test_order():\n    assert False\n"},"test")
    assert result["path"].startswith("tests/veriops_audit/")
    with pytest.raises(ValueError):
        validate_proposal({"path":"src/service.py","content":"pass"},"test")
    with pytest.raises(ValueError):
        validate_proposal({"path":"tests/veriops_audit/../../src/service.py","content":"pass"},"test")
    with pytest.raises(ValueError):
        validate_proposal({"patch":"not a unified diff"},"patch")

def test_roles_fail_closed():
    policy=AccessPolicy({"viewer":"v"*40,"operator":"o"*40})
    assert policy.role(None) is None
    assert policy.role("Bearer "+"v"*40)=="viewer"
    assert policy.permits("viewer","read")
    assert not policy.permits("viewer","run")
    assert policy.permits("operator","run")
    assert not policy.permits(None,"read")
