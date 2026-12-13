import pytest
from veriops.client import Client

def test_api_client_rejects_unsafe_endpoints():
    for endpoint in ("http://example.com","https://user:password@example.com","https://example.com?token=bad","file:///tmp/a"):
        with pytest.raises(ValueError):
            Client(endpoint,"a"*40)
