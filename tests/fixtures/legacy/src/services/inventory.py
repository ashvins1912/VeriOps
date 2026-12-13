from .contracts import consumer
from .db import connect

@consumer("inventory.reserve")
def reserve(path, tenant_id, event_id, sku, quantity):
    if type(quantity) is not int or quantity <= 0:
        raise ValueError("positive integer quantity required")
    with connect(path) as db:
        claimed = db.execute("INSERT INTO processed_events (tenant_id, event_id) VALUES (?, ?) ON CONFLICT(tenant_id, event_id) DO NOTHING", (tenant_id, event_id)).rowcount
        if claimed == 0:
            return "duplicate"
        changed = db.execute("UPDATE inventory SET quantity = quantity - ? WHERE tenant_id = ? AND sku = ? AND quantity >= ?", (quantity, tenant_id, sku, quantity)).rowcount
        if changed != 1:
            raise ValueError("insufficient stock")
        return "applied"
