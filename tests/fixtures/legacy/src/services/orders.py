from .contracts import route, Principal
from .db import connect

@route("GET", "/orders/{order_id}")
def get_order(path, principal: Principal, order_id):
    with connect(path) as db:
        return db.execute("SELECT order_id, status FROM orders WHERE tenant_id = ? AND order_id = ?", (principal.tenant_id, order_id,)).fetchone()
