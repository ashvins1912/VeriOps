"""Evidence-bound review of supported declared graph contracts and Python service leads."""
import ast
import re
from hashlib import sha256
from .assurance_models import digest
from .lineage_graph_engine import audit as graph_audit
from .tracked import tracked
from .analysis_context import analysis_scope
from .security import redact_data

def audit(root,revision):
    graph=graph_audit(root,revision)
    nodes={n["node_id"]:n for n in graph["nodes"]}
    findings=[];gaps=list(graph["unresolved"])
    def emit(rule,coords,link=None):
        if len(findings)>=500:
            if {"reason":"finding_budget"} not in gaps:gaps.append({"reason":"finding_budget"})
            return
        body={"revision":revision,"rule_id":rule,"link_id":link,"coordinates":coords,
              "confidence":"HEURISTIC_UNVERIFIED","automatic_candidate":False}
        if redact_data(body)!=body:raise ValueError("Sensitive metadata refused.")
        row={**body,"evidence_sha256":digest(body)}
        if row not in findings:findings.append(row)
    flow={"UI_API_REQUEST","API_UI_RESPONSE","API_ORM_FIELD","ORM_DB_COLUMN","EVENT_FIELD"}
    for e in graph["edges"]:
        a,b=nodes[e["from"]],nodes[e["to"]]
        if e["kind"] not in flow:continue
        x,y=a["properties"],b["properties"];kind=e["kind"]
        def add(rule):emit(kind+"_"+rule,e["coordinates"],e["link_id"])
        if x.get("type")!=y.get("type") and (x.get("type"),y.get("type"))!=("integer","number"):
            add("PRECISION" if (x.get("type"),y.get("type"))==("decimal","number") else "TYPE")
        if x.get("nullable") is True and y.get("nullable") is False:add("NULLABLE")
        if x.get("required") is False and y.get("required") is True:add("OPTIONAL")
        if kind=="ORM_DB_COLUMN":
            if x.get("nullable") is False and y.get("nullable") is True:add("DB_NULLABILITY")
            if (x.get("unique") or x.get("primary_key")) and y.get("unique") is not True:add("DB_UNIQUENESS")
    for n in nodes.values():
        if n["kind"] in {"orm_field","db_column","request_field"} and re.search(r"(?:amount|balance|price|money|cost|refund|salary)$",n["symbol"],re.I) and n["properties"].get("type")=="number":
            emit("APPROXIMATE_MONEY",[n["coordinate"]])
    services={n["coordinate"]["file"] for n in nodes.values() if n["kind"]=="service_function"}
    if services:
        with analysis_scope(root,revision):
            _,items,skip=tracked(root,revision,lambda p:p in services)
        if skip or {p for p,_ in items}!=services:gaps.append({"reason":"service_source_unavailable"})
        for path,source in sorted(items):
            try:
                tree=ast.parse(source)
                if sum(1 for _ in ast.walk(tree))>20000:raise ValueError("AST budget")
            except (SyntaxError,ValueError,RecursionError):gaps.append({"reason":"unsupported_service_ast","file":path});continue
            for n in ast.walk(tree):
                rule=None
                if isinstance(n,ast.AugAssign) and isinstance(n.target,ast.Attribute) and n.target.attr in {"balance","inventory","stock","quantity"}:rule="NONATOMIC_UPDATE_REVIEW"
                if isinstance(n,ast.ExceptHandler) and len(n.body)==1 and isinstance(n.body[0],ast.Pass):rule="EMPTY_EXCEPTION_HANDLER"
                if isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute):
                    if n.func.attr in {"findAll","find_all"} and not n.args and not n.keywords:rule="UNBOUNDED_QUERY_REVIEW"
                    if isinstance(n.func.value,ast.Name) and n.func.value.id in {"requests","httpx"} and n.func.attr in {"get","post","put","patch","delete","request"} and not any(k.arg=="timeout" for k in n.keywords):rule="HTTP_TIMEOUT_NOT_DECLARED"
                if rule:emit(rule,[{"file":path,"line":n.lineno,"source_text_sha256":sha256(source.encode()).hexdigest()}])
    body={"revision":revision,"graph_sha256":graph["artifact_sha256"],"findings":findings,"unresolved":gaps,
          "complete_for_supported_scope":graph["complete_for_supported_scope"] and not gaps,"production_approved":False,
          "coverage":"Declared matched flat contract fields and lexical Python service review only. No proof of effective DB schema, locks, external call binding, foreign-key indexes, delivery idempotency or runtime concurrency."}
    return {**body,"artifact_sha256":digest(body)}
