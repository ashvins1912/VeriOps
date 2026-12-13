import sqlite3
from contextlib import contextmanager

SCHEMA = """
CREATE TABLE IF NOT EXISTS orders (tenant_id TEXT NOT NULL, order_id TEXT NOT NULL, status TEXT NOT NULL, PRIMARY KEY(tenant_id, order_id));
CREATE TABLE IF NOT EXISTS inventory (tenant_id TEXT NOT NULL, sku TEXT NOT NULL, quantity INTEGER NOT NULL CHECK(quantity >= 0), PRIMARY KEY(tenant_id, sku));
CREATE TABLE IF NOT EXISTS processed_events (tenant_id TEXT NOT NULL, event_id TEXT NOT NULL, PRIMARY KEY(tenant_id, event_id));
"""

@contextmanager
def connect(path):
    db = sqlite3.connect(path, timeout=10)
    try:
        with db:
            yield db
    finally:
        db.close()

def initialize(path):
    with connect(path) as db:
        db.executescript(SCHEMA)
