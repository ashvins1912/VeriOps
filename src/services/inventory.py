from .contracts import consumer
from .db import connect

@consumer("inventory.reserve")
def reserve(path, tenant_id, event_id, sku, quantity):
    if type(quantity) is not int or quantity <= 0:
        raise ValueError("positive integer quantity required")
    with connect(path) as db:
        changed = db.execute("UPDATE inventory SET quantity = quantity - ? WHERE tenant_id = ? AND sku = ? AND quantity >= ?", (quantity, tenant_id, sku, quantity)).rowcount
        if changed != 1:
            raise ValueError("insufficient stock")
        return "applied"
