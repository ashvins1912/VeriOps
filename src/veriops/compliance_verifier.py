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
VERSION="2"
def parse_policy(source):
    data=_decode(source)
    if not isinstance(data,dict) or (not {"version","orchestrator","stores"}<=set(data) or set(data)-{"version","orchestrator","stores","storage_configs"}) or type(data["version"]) is not int or data["version"]!=1:raise ValueError("Invalid compliance policy.")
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
    configs=data.get("storage_configs",[])
    if not isinstance(configs,list) or len(configs)>20:raise ValueError("Bounded storage configuration inventory required.")
    seen=set()
    for row in configs:
        if not isinstance(row,dict) or set(row)!={"file","allowed_regions"} or not safe_path(row["file"]) or not row["file"].endswith(".json") or row["file"] in seen:raise ValueError("Invalid storage configuration entry.")
        regions=row["allowed_regions"]
        if not isinstance(regions,list) or not 1<=len(regions)<=20 or any(not isinstance(v,str) or not re.fullmatch(r"[a-z0-9-]{2,50}",v) for v in regions) or len(set(regions))!=len(regions):raise ValueError("Invalid region allowlist.")
        seen.add(row["file"])
    return data

def storage_review(config,source,policy_hash):
    """Review a flat, explicitly selected deployment config, not cloud state."""
    value=_decode(source)
    if not isinstance(value,dict) or set(value)!={"region","encrypted","algorithm"} or not isinstance(value["region"],str) or not re.fullmatch(r"[a-z0-9-]{2,50}",value["region"]) or type(value["encrypted"]) is not bool or not isinstance(value["algorithm"],str) or not re.fullmatch(r"[A-Za-z0-9:_-]{1,40}",value["algorithm"]):
        raise ValueError("Unsupported storage metadata.")
    findings=[];observations=[]
    checks=(("STORAGE_REGION_DECLARATION",value["region"] in config["allowed_regions"],"region","Declared region is outside the reviewed allowlist."),
            ("STORAGE_ENCRYPTION_DECLARATION",value["encrypted"] is True and value["algorithm"].lower() in {"aes256","aes-256","aws:kms","kms"},"encrypted","Declared encryption is disabled or does not name a supported algorithm."))
    for rule,passed,key,message in checks:
        matches=list(re.finditer(r'(?m)^[ \t]*"'+key+r'"\s*:',source))
        if len(matches)!=1:raise ValueError("Unambiguous storage coordinate required.")
        location=source_ref("CONFIG",config["file"],source,source.count("\n",0,matches[0].start())+1)
        proof=redact_data({"kind":"LineageTrace","probe_id":"compliance_verifier:2:"+rule,"coordinates":[location],"policy_text_sha256":policy_hash,"declared_check_passed":passed})
        evidence={**proof,"artifact_sha256":digest(proof)}
        observations.append(evidence)
        if not passed:
            findings.append({"rule_id":rule,"severity":"HIGH","confidence":"HEURISTIC_UNVERIFIED","automatic_candidate":False,"status":"DETECTED","file":location["file"],"line":location["line"],"description":message+" Verify actual deployed configuration and independent policy.","evidence":[evidence]})
    return findings,observations

def direct_calls(fn,parameter):
    """Only count unconditional direct call references before uncertain flow.

    Never count dead statements after return, conditional calls, or calls after
    the subject may have been reassigned. This is syntax evidence, not proof
    that any call actually completed or deleted data.
    """
    result={}
    for stmt in fn.body:
        if isinstance(stmt,ast.Expr) and isinstance(stmt.value,ast.Constant) and isinstance(stmt.value.value,str):continue
        expr=stmt.value if isinstance(stmt,ast.Expr) else None
        if isinstance(expr,ast.Await):expr=expr.value
        if not isinstance(expr,ast.Call) or not isinstance(expr.func,ast.Attribute) or not isinstance(expr.func.value,ast.Name):break
        if len(expr.args)!=1 or expr.keywords or not isinstance(expr.args[0],ast.Name) or expr.args[0].id!=parameter:break
        result.setdefault(expr.func.value.id+"."+expr.func.attr,expr.lineno)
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
        config=policy["orchestrator"];paths={config["file"]}|{s["file"] for s in policy["stores"]}|{s["file"] for s in policy.get("storage_configs",[])}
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
                evidence={"kind":"LineageTrace","probe_id":"compliance_verifier:2:ERASURE_DECLARED_COVERAGE","coordinates":[source_ref("SERVICE",config["file"],source,calls.get(call,fn.lineno)),*sensitive],"table":store["table"],"declared_purge_call":call,"direct_call_observed":seen,"policy_text_sha256":source_ref("POLICY",MANIFEST,policy_source,1)["source_text_sha256"]}
                evidence=redact_data(evidence)
                proof={**evidence,"artifact_sha256":digest(evidence)}
                observations.append(proof)
                if not seen:
                    findings.append({"rule_id":"ERASURE_DECLARED_COVERAGE_GAP","severity":"HIGH","confidence":"HEURISTIC_UNVERIFIED","status":"DETECTED","automatic_candidate":False,"file":config["file"],"line":fn.lineno,"description":"Selected sensitive storage has no matching direct subject-scoped purge call in the declared orchestrator. Indirect flows, retention duties and actual deletion require review.","evidence":[proof]})
            policy_hash=source_ref("POLICY",MANIFEST,policy_source,1)["source_text_sha256"]
            for entry in policy.get("storage_configs",[]):
                hits,proofs=storage_review(entry,sources[entry["file"]],policy_hash)
                findings.extend(hits);observations.extend(proofs)
            return {"revision":ref,"analyzer":"compliance_verifier","analyzer_version":VERSION,"schema_version":1,"kind":"ComplianceProof","findings":bind_findings(findings,ref,"compliance_verifier",VERSION),"observations":observations,"unresolved":[],"production_approved":False,"certification":False,"coverage":"Organization-declared SQL inventory, direct Python call references and optional flat storage region/encryption configuration checks. No proof of complete discovery, actual erasure, retention exceptions, deployed residency/encryption or legal compliance."}
        except (KeyError,ValueError,TypeError,SyntaxError,RecursionError):return incomplete("unsupported_or_unavailable_source")

class ComplianceAnalyzer(VeriOpsAnalyzer):
    name="compliance_verifier"
    version=VERSION
    targets=(MANIFEST,"*.sql","*.py","*.json")
    def analyze(self,root,revision):return audit(root,revision)


def recheck(root,base,ref):
    """Re-run the same declared inventory against two immutable revisions.

    Require an identical policy and identical observation identities. Removing
    a sensitive column, store declaration, or supported parser input is not
    evidence that data was erased.
    """
    before=audit(root,base);after=audit(root,ref)
    _,old_policy,old_skip=tracked(root,base,lambda p:p==MANIFEST)
    _,new_policy,new_skip=tracked(root,ref,lambda p:p==MANIFEST)
    def observations(report):
        result={}
        for row in report.get("observations",[]):
            probe=row["probe_id"]
            if "table" in row:
                fields=tuple(sorted((n["file"],n["field"]) for n in row["coordinates"] if n["layer"]=="DB"))
                key=(probe,row["table"],row["declared_purge_call"],fields)
                passed=row["direct_call_observed"]
            else:
                key=(probe,row["coordinates"][0]["file"])
                passed=row["declared_check_passed"]
            if key in result:raise ValueError("Ambiguous observation identity.")
            result[key]=(passed,row["artifact_sha256"])
        return result
    complete=(not before.get("unresolved") and not after.get("unresolved") and not old_skip and not new_skip and len(old_policy)==1 and old_policy==new_policy)
    try:
        old=observations(before);new=observations(after)
    except (KeyError,TypeError,ValueError):
        old={};new={};complete=False
    complete=bool(complete and old and old.keys()==new.keys())
    rows=[]
    if complete:
        for key in sorted(old):
            prior,prior_digest=old[key];current,current_digest=new[key]
            rows.append({"observation_key":digest(key),"before_artifact_sha256":prior_digest,"after_artifact_sha256":current_digest,"status":"MATCH_CLEARED" if prior is False and current is True else "STILL_PRESENT" if current is False else "UNCHANGED_PASS"})
    payload={"revision":ref,"base":base,"analyzer":"compliance_verifier","analyzer_version":VERSION,"before_report_sha256":digest(before),"after_report_sha256":digest(after),"complete_for_supported_scope":complete,"rechecks":rows,"status":"STATIC_RULES_CLEARED" if complete and any(row["status"]=="MATCH_CLEARED" for row in rows) and all(row["status"]!="STILL_PRESENT" for row in rows) else "REVIEW_REQUIRED","certification":False,"production_approved":False}
    return {**payload,"artifact_sha256":digest(payload)}
