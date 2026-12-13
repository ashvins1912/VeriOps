import pytest
from services.db import initialize, connect

@pytest.fixture
def db(tmp_path):
    path = tmp_path / "test.db"
    initialize(path)
    with connect(path) as conn:
        conn.executemany("INSERT INTO orders VALUES (?, ?, ?)", [("alpha", "o1", "paid"), ("beta", "o2", "pending")])
        conn.executemany("INSERT INTO inventory VALUES (?, ?, ?)", [("alpha", "sku", 10), ("beta", "sku", 10)])
    return path
