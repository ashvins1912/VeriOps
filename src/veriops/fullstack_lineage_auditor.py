"""Explicit, committed-source full-stack lineage and privacy review.

A manifest is a declaration of intended links, never proof of runtime dataflow.
Unsupported or ambiguous contracts remain incomplete. No source execution.
"""
import ast
from collections import Counter
import re
from .assurance_models import VeriOpsAnalyzer,digest
from .analysis_context import analysis_scope
from .production_acceptance import _decode,canonical
from .security import redact_data
from .tracked import tracked
from .lineage_parsers import IDENT,safe_path,source_ref,ts_interface,ui_route,api_models,sql_table,event_schema
from . import contract_drift,privacy_leak_guard,standards_enforcer

MANIFEST="veriops-lineage.json"
VERSION="1"
MAX_LINKS=24
MAX_REPORT_BYTES=1024*1024

def _manifest(source):
    data=_decode(source)
    if not isinstance(data,dict) or set(data)!={"version","links"} or type(data["version"]) is not int or data["version"]!=1:raise ValueError("Unsupported lineage manifest.")
    links=data["links"]
    if not isinstance(links,list) or not 1<=len(links)<=MAX_LINKS:raise ValueError("Bounded lineage links required.")
    ids=set()
    for link in links:
        required={"id","method","route","ui","api","db"}
        if not isinstance(link,dict) or not required<=set(link) or set(link)-required-{"event"}:raise ValueError("Invalid lineage link.")
        ident=link["id"];method=link["method"];route=link["route"]
        if not isinstance(ident,str) or not re.fullmatch(IDENT,ident) or ident in ids:raise ValueError("Unique lineage id required.")
        ids.add(ident)
        if method not in {"GET","POST","PUT","PATCH","DELETE"} or not isinstance(route,str) or not re.fullmatch(r"/[A-Za-z0-9_/{}/.-]{0,199}",route):raise ValueError("Explicit route and method required.")
        for section,keys,names in (("ui",{"file","request","response"},{"request","response"}),("api",{"file","handler","request","response"},{"handler","request","response"}),("db",{"file","table","fields"},{"table"})):
            value=link[section]
            if not isinstance(value,dict) or set(value)!=keys or not safe_path(value["file"]) or any(not isinstance(value[k],str) or not re.fullmatch(IDENT,value[k]) for k in names):raise ValueError("Invalid lineage section.")
        if not link["ui"]["file"].endswith((".ts",".tsx")) or not link["api"]["file"].endswith(".py") or not link["db"]["file"].endswith(".sql"):raise ValueError("Unsupported parser target.")
        mapping=link["db"]["fields"]
        if not isinstance(mapping,dict) or not 1<=len(mapping)<=100 or any(not re.fullmatch(IDENT,k) or not isinstance(v,str) or not re.fullmatch(IDENT,v) for k,v in mapping.items()) or len(set(mapping.values()))!=len(mapping):raise ValueError("Unambiguous DB mapping required.")
        if "event" in link:
            event=link["event"]
            if not isinstance(event,dict) or set(event)!={"producer","consumer"} or not all(safe_path(v) and v.endswith(".json") for v in event.values()) or event["producer"]==event["consumer"]:raise ValueError("Distinct explicit event schemas required.")
    return links

def _paths(links):
    return {v["file"] for row in links for v in (row["ui"],row["api"],row["db"])}|{v for row in links for v in row.get("event",{}).values()}

def analyze_sources(revision,links,sources,skipped=0):
    if not isinstance(revision,str) or not re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}",revision):raise ValueError("Immutable revision required.")
    findings=[];graph=[];unresolved=[];size=0;truncated=False
    for link in links:
        ident=link["id"]
        try:
            ui,api,db=(link[k] for k in ("ui","api","db"))
            u,a,d=(sources[x["file"]] for x in (ui,api,db))
            ur=ui_route(ui["file"],u,link["route"],link["method"])
            uq=ts_interface(ui["file"],u,ui["request"]);us=ts_interface(ui["file"],u,ui["response"])
            ar,aq,as_,handler=api_models(api["file"],a,api["handler"],link["route"],link["method"],api["request"],api["response"])
            columns=sql_table(db["file"],d,db["table"])
            mapping=db["fields"]
            if any(k not in aq or v not in columns for k,v in mapping.items()):raise ValueError("Declared field mapping unavailable.")
            event={}
            if "event" in link:
                event={k:event_schema(v,sources[v]) for k,v in link["event"].items()}
            db_anchor=next(iter(columns.values()),None)
            if db_anchor is None:raise ValueError("Empty table declaration.")
            anchors=[ur,ar,db_anchor]
            graph_row=redact_data({"link_id":ident,"method":link["method"],"route":link["route"],"anchors":anchors,"request_links":[{"ui":uq.get(k),"api":v,"db":columns[mapping[k]] if k in mapping else None} for k,v in sorted(aq.items())],"response_links":[{"api":v,"ui":us.get(k)} for k,v in sorted(as_.items())],"event_links":[{"producer":event["producer"].get(k),"consumer":v} for k,v in sorted(event["consumer"].items())] if event else [],"relationship":"DECLARED_NOT_RUNTIME_PROVEN"})
            cost=len(canonical(graph_row))
            if size+cost>MAX_REPORT_BYTES:
                truncated=True;break
            size+=cost;graph.append(graph_row)
            def emit(rule,severity,message,coordinates,field,**tags):
                nonlocal size,truncated
                evidence=redact_data({"kind":"CrossLayerLink","probe_id":"fullstack_lineage_auditor:"+VERSION+":"+rule,"link_id":ident,"coordinates":coordinates,"anchors":anchors,"field":field,"classification":tags.get("classification"),"sink":tags.get("sink")})
                fingerprint=digest({"link_id":ident,"rule_id":rule,"field":field,"locations":[{"layer":x["layer"],"file":x["file"],"field":x.get("field")} for x in evidence["coordinates"]]})
                primary=evidence["coordinates"][0]
                row={"schema_version":1,"finding_id":digest({"revision":revision,"evidence":evidence}),"comparison_key":fingerprint,"revision":revision,"analyzer":"fullstack_lineage_auditor","analyzer_version":VERSION,"rule_id":rule,"severity":severity,"description":message,"file":primary["file"],"line":primary["line"],"confidence":"HEURISTIC_UNVERIFIED","status":"DETECTED","automatic_candidate":False,"evidence":[{**evidence,"artifact_sha256":digest(evidence)}]}
                cost=len(canonical(row))
                if len(findings)>=500 or size+cost>MAX_REPORT_BYTES:
                    truncated=True;return
                size+=cost;findings.append(row)
            contract_drift.compare_request(uq,aq,emit)
            contract_drift.compare_response(as_,us,emit)
            contract_drift.compare_database(aq,columns,mapping,emit)
            if event:contract_drift.compare_event(event["producer"],event["consumer"],emit)
            privacy_leak_guard.inspect_response(as_,us,emit)
            privacy_leak_guard.inspect_handler(api["file"],a,handler,columns,emit)
            standards_enforcer.inspect(aq,columns,api["file"],a,handler,emit)
        except (KeyError,ValueError,TypeError,SyntaxError,RecursionError):
            unresolved.append({"link_id":ident,"reason":"missing_ambiguous_or_unsupported_source"})
    return {"revision":revision,"schema_version":1,"analyzer":"fullstack_lineage_auditor","analyzer_version":VERSION,"entity_lineage_graph":graph,"findings":findings,"unresolved":unresolved,"skipped":skipped,"truncated":truncated,"complete_for_supported_scope":not (skipped or unresolved or truncated),"production_approved":False,"coverage":"Explicit declared flat TS interface, literal fetch, FastAPI BaseModel, selected SQL CREATE TABLE and optional JSON event schemas. Not whole-program taint analysis, effective migration schema or actual runtime linkage."}

def audit(root,ref):
    with analysis_scope(root,ref):
        _,manifest,skip=tracked(root,ref,lambda p:p==MANIFEST)
        if len(manifest)!=1:
            return {"revision":ref,"schema_version":1,"analyzer":"fullstack_lineage_auditor","analyzer_version":VERSION,"entity_lineage_graph":[],"findings":[],"unresolved":[{"reason":"manifest_missing_or_unavailable"}],"skipped":skip,"truncated":False,"complete_for_supported_scope":False,"production_approved":False}
        try:links=_manifest(manifest[0][1])
        except (ValueError,TypeError,RecursionError):
            return {"revision":ref,"schema_version":1,"analyzer":"fullstack_lineage_auditor","analyzer_version":VERSION,"entity_lineage_graph":[],"findings":[],"unresolved":[{"reason":"invalid_manifest"}],"skipped":skip,"truncated":False,"complete_for_supported_scope":False,"production_approved":False}
        paths=_paths(links)
        _,items,skipped=tracked(root,ref,lambda p:p in paths)
        return analyze_sources(ref,links,dict(items),skip+skipped)

class FullstackLineageAnalyzer(VeriOpsAnalyzer):
    name="fullstack_lineage_auditor"
    version=VERSION
    targets=(MANIFEST,"*.ts","*.tsx","*.py","*.sql","*.json")
    def analyze(self,root,revision):
        return audit(root,revision)

def recheck(root,base,ref):
    before=audit(root,base);after=audit(root,ref)
    old=Counter(x["comparison_key"] for x in before["findings"])
    new=Counter(x["comparison_key"] for x in after["findings"])
    old_links={x["link_id"] for x in before["entity_lineage_graph"]}
    new_links={x["link_id"] for x in after["entity_lineage_graph"]}
    complete=before["complete_for_supported_scope"] and after["complete_for_supported_scope"] and bool(old_links) and old_links==new_links
    # Require identical explicit link declarations; never clear findings by
    # deleting a mapping, renaming a link or removing a selected source path.
    _,prior,prior_skip=tracked(root,base,lambda p:p==MANIFEST)
    _,current,current_skip=tracked(root,ref,lambda p:p==MANIFEST)
    complete=complete and not prior_skip and not current_skip and prior==current
    remaining=sum((old&new).values());introduced=sum((new-old).values())
    cleared=sum((old-new).values()) if complete else 0
    result={"revision":ref,"base":base,"complete_for_supported_scope":bool(complete),"before_report_sha256":digest(before),"after_report_sha256":digest(after),"before_findings":sum(old.values()),"after_findings":sum(new.values()),"remaining_matches":remaining,"new_matches":introduced,"cleared_matches":cleared,"status":"STATIC_RULES_CLEARED" if complete and old and not new else "REVIEW_REQUIRED","production_approved":False}
    return {**result,"artifact_sha256":digest(result)}
