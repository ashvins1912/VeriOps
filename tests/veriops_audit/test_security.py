import logging
from services.contracts import Principal
from services.orders import get_order
from services.gateway import audit_session

def test_cross_tenant_order(db):
    assert get_order(db, Principal("alpha", "alice"), "o2") is None

def test_sensitive_logging(caplog):
    with caplog.at_level(logging.INFO):
        audit_session(Principal("tenant-secret", "user-secret"), {"token": "token-secret", "health": {"diagnosis": "health-secret"}, "financial": {"card": "card-secret"}})
    for secret in ("tenant-secret", "user-secret", "token-secret", "health-secret", "card-secret"):
        assert secret not in caplog.text
    assert "session audit accepted" in caplog.text
