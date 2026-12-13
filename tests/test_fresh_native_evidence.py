from pathlib import Path
import pytest
from veriops.adapters import fresh_reports

def test_remove_stale_native_report_only_in_fixture(tmp_path):
    root=tmp_path/"repo";root.mkdir()
    stale=root/"TEST-old.xml";stale.write_text("<testsuite/>")
    fresh_reports(root,[stale])
    assert not stale.exists()
    outside=tmp_path/"outside.xml";outside.write_text("<testsuite/>")
    with pytest.raises(ValueError):fresh_reports(root,[outside])
    assert outside.exists()
