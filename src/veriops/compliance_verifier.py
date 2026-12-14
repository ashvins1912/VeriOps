"""Executable organization-defined erasure inventory checks, not legal certification."""
import ast
import re
from .assurance_models import VeriOpsAnalyzer,digest,bind_findings
from .analysis_context import analysis_scope
from .production_acceptance import _decode
from .tracked import tracked
from .lineage_parsers import IDENT,safe_path,source_ref,sql_table
from .privacy_leak_guard import classification
from .security import redact_data

MANIFEST="veriops-compliance.json"
VERSION="1"
def parse_policy(source):
    data=_decode(source)
    if not isinstance(data,dict) or set(data)!={"version","orchestrator","stores"} or type(data["version"]) is not int or data["version"]!=1:raise ValueError("Invalid compliance policy.")
    orchestrator=data["orchestrator"]
    if not isinstance(orchestrator,dict) or set(orchestrator)!={"file","function","subject_parameter"} or not safe_path(orchestrator["file"]) or not orchestrator["file"].endswith(".py") or any(not isinstance(orchestrator[k],str) or not re.fullmatch(IDENT,orchestrator[k]) for k in ("function","subject_parameter")):raise ValueError("Invalid erasure orchestrator.")
    stores=data["stores"]
    if not isinstance(stores,list) or not 1<=len(stores)<=40:raise ValueError("Bounded storage inventory required.")
    ids=set();calls=set()
    for row in stores:
        if not isinstance(row,dict) or set(row)!={"file","table","purge_call"} or not safe_path(row["file"]) or not row["file"].endswith(".sql") or not isinstance(row["table"],str) or not re.fullmatch(IDENT,row["table"]) or not isinstance(row["purge_call"],str) or not re.fullmatch(IDENT+r"\."+IDENT,row["purge_call"]):raise ValueError("Invalid store declaration.")
        key=(row["file"],row["table"])
        if key in ids or row["purge_call"] in calls:raise ValueError("Ambiguous inventory entry.")
        ids.add(key);calls.add(row["purge_call"])
    return data

def direct_calls(fn,parameter):
    result={}
    for stmt in fn.body:
        expr=stmt.value if isinstance(stmt,ast.Expr) else None
        if isinstance(expr,ast.Await):expr=expr.value
        if not isinstance(expr,ast.Call) or not isinstance(expr.func,ast.Attribute) or not isinstance(expr.func.value,ast.Name):continue
        if len(expr.args)!=1 or expr.keywords or not isinstance(expr.args[0],ast.Name) or expr.args[0].id!=parameter:continue
        result[expr.func.value.id+"."+expr.func.attr]=expr.lineno
    return result

def audit(root,ref):
    def incomplete(reason):
        return {"revision":ref,"analyzer":"compliance_verifier","analyzer_version":VERSION,"schema_version":1,"kind":"ComplianceProof","findings":[],"unresolved":[reason],"production_approved":False,"certification":False}
    with analysis_scope(root,ref):
        _,items,skip=tracked(root,ref,lambda p:p==MANIFEST)
        if len(items)!=1 or skip:return incomplete("explicit_policy_missing")
        policy_source=items[0][1]
        try:policy=parse_policy(policy_source)
        except (ValueError,TypeError,RecursionError):return incomplete("invalid_policy")
        config=policy["orchestrator"];paths={config["file"]}|{s["file"] for s in policy["stores"]}
        _,items,skip=tracked(root,ref,lambda p:p in paths);sources=dict(items)
        if skip or set(sources)!=paths:return incomplete("declared_source_missing")
        try:
            source=sources[config["file"]];tree=ast.parse(source)
            if sum(1 for _ in ast.walk(tree))>20000:return incomplete("ast_budget")
            handlers=[n for n in tree.body if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef)) and n.name==config["function"]]
            if len(handlers)!=1:return incomplete("ambiguous_orchestrator")
            fn=handlers[0];parameter=config["subject_parameter"]
            if parameter not in {a.arg for a in (*fn.args.posonlyargs,*fn.args.args,*fn.args.kwonlyargs)}:return incomplete("subject_parameter_missing")
            calls=direct_calls(fn,parameter)
            findings=[];observations=[]
            for store in policy["stores"]:
                columns=sql_table(store["file"],sources[store["file"]],store["table"])
                sensitive=[n for name,n in columns.items() if classification(name) in {"PII","PCI","AUTH_SECRET"}]
                if not sensitive:continue
                call=store["purge_call"];seen=call in calls
                evidence={"kind":"LineageTrace","probe_id":"compliance_verifier:1:ERASURE_DECLARED_COVERAGE","coordinates":[source_ref("SERVICE",config["file"],source,calls.get(call,fn.lineno)),*sensitive],"table":store["table"],"declared_purge_call":call,"direct_call_observed":seen,"policy_text_sha256":source_ref("POLICY",MANIFEST,policy_source,1)["source_text_sha256"]}
                evidence=redact_data(evidence)
                proof={**evidence,"artifact_sha256":digest(evidence)}
                observations.append(proof)
                if not seen:
                    findings.append({"rule_id":"ERASURE_DECLARED_COVERAGE_GAP","severity":"HIGH","confidence":"HEURISTIC_UNVERIFIED","status":"DETECTED","automatic_candidate":False,"file":config["file"],"line":fn.lineno,"description":"Selected sensitive storage has no matching direct subject-scoped purge call in the declared orchestrator. Indirect flows, retention duties and actual deletion require review.","evidence":[proof]})
            return {"revision":ref,"analyzer":"compliance_verifier","analyzer_version":VERSION,"schema_version":1,"kind":"ComplianceProof","findings":bind_findings(findings,ref,"compliance_verifier",VERSION),"observations":observations,"unresolved":[],"production_approved":False,"certification":False,"coverage":"Organization-declared SQL inventory and direct Python call references only. No proof of complete storage discovery, erasure execution, retention exceptions, residency, encryption or legal compliance."}
        except (KeyError,ValueError,TypeError,SyntaxError,RecursionError):return incomplete("unsupported_or_unavailable_source")

class ComplianceAnalyzer(VeriOpsAnalyzer):
    name="compliance_verifier"
    version=VERSION
    targets=(MANIFEST,"*.sql","*.py")
    def analyze(self,root,revision):return audit(root,revision)
