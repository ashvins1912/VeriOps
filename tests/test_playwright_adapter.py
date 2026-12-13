import pytest
from veriops.adapters import ADAPTERS, source_allowed
from veriops.playwright_adapter import validate_config

def test_adapter_contract():
    assert "playwright" in ADAPTERS
    assert source_allowed("frontend/src/App.jsx","playwright")
    assert not source_allowed("frontend/src/App.spec.jsx","playwright")
    with pytest.raises(ValueError):
        validate_config({"base_url":"https://example.com","playwright_cmd":["npx","playwright","test"]})
    with pytest.raises(ValueError):
        validate_config({"base_url":"http://127.0.0.1:12345","playwright_cmd":"npx playwright test"})
