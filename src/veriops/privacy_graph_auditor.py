"""Review-only privacy lineage and declared residency/erasure evidence."""
import ast
from hashlib import sha256
from .lineage_graph_engine import audit as graph_audit
from .privacy_leak_guard import classification
from .compliance_verifier import audit as compliance_audit
from .reachability_triage import annotate_lineage
from .assurance_models import digest
from .tracked import tracked
from .analysis_context import analysis_scope

def audit(root,revision,*,expected_compliance_policy_sha256=None):
    graph=graph_audit(root,revision)
    nodes={n["node_id"]:n for n in graph["nodes"]}
    findings=[];gaps=list(graph["unresolved"])
    def emit(rule,node,tag,coords=None):
        if len(findings)>=500:
            if {"reason":"finding_budget"} not in gaps:gaps.append({"reason":"finding_budget"})
            return
        c=node["coordinate"]
        row={"revision":revision,"rule_id":rule,"severity":"HIGH","classification":tag,
             "file":c["file"],"line":c["line"],"source_text_sha256":c["source_text_sha256"],
             "coordinates":coords or [c],"confidence":"HEURISTIC_UNVERIFIED","automatic_candidate":False}
        findings.append({**row,"evidence_sha256":digest(row)})
    displayed={(e["link_id"],e["from"]) for e in graph["edges"] if e["kind"]=="API_UI_RESPONSE"}
    response_scopes={}
    for e in graph["edges"]:
        if e["kind"]=="DECLARES_FIELD" and nodes[e["to"]]["layer"]=="API" and nodes[e["to"]]["kind"]=="response_field":
            response_scopes.setdefault(e["to"],set()).add(e["link_id"])
    for n in nodes.values():
        name=n["symbol"].split(".")[-1]
        tag=classification(name)
        if n["layer"]=="API" and n["kind"]=="response_field" and tag in {"PII","PCI","AUTH_SECRET"} and (any((link,n["node_id"]) not in displayed for link in response_scopes.get(n["node_id"],())) or tag in {"PCI","AUTH_SECRET"}):
            emit("DECLARED_SENSITIVE_OVERFETCH",n,tag)
        if n["layer"]=="DB" and n["kind"]=="db_column" and name.lower() in {"cvv","cvc"}:
            emit("DECLARED_CARD_VERIFICATION_STORAGE",n,"PCI")
    # Only associate an ID-only repository call with a tenant column in the
    # same explicit link. Do not infer tenant scoping from unrelated tables.
    links={}
    for e in graph["edges"]:
        links.setdefault(e["link_id"],set()).update((e["from"],e["to"]))
    for link,ids in sorted(links.items()):
        scoped=[nodes[i] for i in sorted(ids) if nodes[i]["kind"]=="db_column" and nodes[i]["symbol"].split(".")[-1].replace("_","").lower()=="tenantid"]
        services=[nodes[i] for i in sorted(ids) if nodes[i]["kind"]=="service_function"]
        if not scoped or not services:continue
        paths={n["coordinate"]["file"] for n in services}
        with analysis_scope(root,revision):
            _,items,skip=tracked(root,revision,lambda p:p in paths)
        if skip or {p for p,_ in items}!=paths:gaps.append({"link_id":link,"reason":"source_unavailable"});continue
        for path,source in items:
            try:
                tree=ast.parse(source)
                if sum(1 for _ in ast.walk(tree))>20000:raise ValueError("AST budget")
            except (SyntaxError,ValueError,RecursionError):gaps.append({"link_id":link,"reason":"unsupported_service"});continue
            for service in services:
                if service["coordinate"]["file"]!=path:continue
                matches=[n for n in tree.body if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef)) and n.name==service["symbol"] and n.lineno==service["coordinate"]["line"]]
                if len(matches)!=1:gaps.append({"link_id":link,"reason":"ambiguous_service"});continue
                for n in ast.walk(matches[0]):
                    if isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute) and n.func.attr in {"find_by_id","findById","get_by_id"} and len(n.args)==1 and not n.keywords:
                        c={"file":path,"line":n.lineno,"source_text_sha256":sha256(source.encode()).hexdigest()}
                        emit("ID_ONLY_TENANT_QUERY_REVIEW",{"coordinate":c},"PII",[c,scoped[0]["coordinate"]])
    compliance=compliance_audit(root,revision)
    # A repository-supplied policy is not itself independent approval.
    with analysis_scope(root,revision):
        _,policies,policy_skip=tracked(root,revision,lambda p:p=="veriops-compliance.json")
    pinned=(type(expected_compliance_policy_sha256) is str and not policy_skip and len(policies)==1 and sha256(policies[0][1].encode()).hexdigest()==expected_compliance_policy_sha256)
    if not pinned:gaps.append({"reason":"independent_compliance_policy_pin_missing_or_mismatch"})
    if compliance.get("unresolved"):gaps.append({"reason":"erasure_or_residency_unresolved"})
    reach=annotate_lineage(graph,findings,expected_revision=revision)
    body={"revision":revision,"graph_sha256":graph["artifact_sha256"],"findings":findings,"unresolved":gaps,
          "reachability":reach,"declared_compliance":compliance,"reviewed_policy_digest_matches":pinned,"runtime_erasure_verified":False,"runtime_residency_verified":False,
          "production_approved":False,"complete_for_supported_scope":graph["complete_for_supported_scope"] and not gaps,
          "coverage":"Identifier and declared contract review, linked lexical ID-only call, existing reviewed storage/erasure policy. No personal data access, legal certification, runtime deletion or residency proof."}
    return {**body,"artifact_sha256":digest(body)}
