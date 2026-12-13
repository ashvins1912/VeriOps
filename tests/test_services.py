import pytest
from services.contracts import Principal
from services.orders import get_order
from services.inventory import reserve
from services.gateway import audit_session

def test_own_order(db):
    assert get_order(db, Principal("alpha", "user"), "o1") == ("o1", "paid")

def test_reserve(db):
    assert reserve(db, "alpha", "e1", "sku", 2) == "applied"

def test_insufficient_stock(db):
    with pytest.raises(ValueError):
        reserve(db, "alpha", "e1", "sku", 12)

def test_audit_session():
    assert audit_session(Principal("alpha", "user"), {}) == {"accepted": True}
