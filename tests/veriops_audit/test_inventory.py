from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
import pytest
from services.inventory import reserve
from services.db import connect

def stock(db, tenant="alpha"):
    with connect(db) as conn:
        return conn.execute("SELECT quantity FROM inventory WHERE tenant_id=? AND sku='sku'", (tenant,)).fetchone()[0]

def test_duplicate_delivery(db):
    reserve(db, "alpha", "e1", "sku", 2)
    reserve(db, "alpha", "e1", "sku", 2)
    assert stock(db) == 8

def test_concurrent_duplicate(db):
    barrier = Barrier(2)
    def deliver():
        barrier.wait(timeout=5)
        return reserve(db, "alpha", "e1", "sku", 2)
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = [pool.submit(deliver) for _ in range(2)]
        for result in results:
            result.result(timeout=15)
    assert stock(db) == 8

def test_tenant_scoped_event_id(db):
    reserve(db, "alpha", "e1", "sku", 2)
    reserve(db, "beta", "e1", "sku", 2)
    assert stock(db) == stock(db, "beta") == 8

def test_failed_event_can_retry(db):
    with pytest.raises(ValueError):
        reserve(db, "alpha", "e1", "sku", 11)
    assert reserve(db, "alpha", "e1", "sku", 2) == "applied"
    assert stock(db) == 8
