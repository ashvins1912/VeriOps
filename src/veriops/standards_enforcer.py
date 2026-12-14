"""Narrow reliability review leads tied to declared contract and handler nodes."""
import ast
import re
from .lineage_parsers import source_ref

def inspect(api,db,path,source,handler,emit):
    for node in [*api.values(),*db.values()]:
        name=re.sub(r"[^a-z0-9]","",node["field"].lower())
        if name in {"price","amount","balance","total","subtotal","tax","paymentamount","unitprice"} and node["type"]=="number":
            emit("APPROXIMATE_MONEY","HIGH","Monetary-named field uses approximate numeric type; validate currency representation.",[node],node["field"])
    for node in ast.walk(handler):
        if isinstance(node,ast.ExceptHandler) and len(node.body)==1 and isinstance(node.body[0],ast.Pass):
            emit("SWALLOWED_EXCEPTION","MEDIUM","Empty exception handler; review transaction and failure handling.",[source_ref("API",path,source,node.lineno)],None)
        if isinstance(node,ast.Call) and isinstance(node.func,ast.Attribute) and node.func.attr in {"findAll","find_all"} and not node.args and not node.keywords:
            emit("UNBOUNDED_COLLECTION","MEDIUM","Collection query lacks explicit pagination arguments; review actual repository defaults.",[source_ref("API",path,source,node.lineno)],None)
