"""Literal HTTP/event contract leads. No claim of runtime/schema coverage."""
import re
from bisect import bisect_right
from collections import defaultdict
from urllib.parse import urlsplit
from pathlib import PurePosixPath
from .tracked import tracked
from .projects import inventory,revision
from .analysis_context import analysis_scope
from .security import redact_data

HTTP=re.compile(r'\b(fetch|axios(?:\.(?:get|post|put|delete|patch))?|(?:requests|httpx|client|HttpClient)\.(?:get|post|put|delete|patch))\s*\(\s*["\x27]([^"\x27\n]{1,500})["\x27]')
EVENT=re.compile(r'\.(send|publish|produce|emit|subscribe|consume)\s*\(\s*["\x27]([A-Za-z0-9._-]{1,128})["\x27]')
def route_path(value):
    path=urlsplit(value).path
    return re.sub(r"/(?::[A-Za-z_]\w*|\{[^/{}]+\}|<[^/<>]+>)","/{}",path).rstrip("/") or "/"
def matches(pattern,path):
    return bool(re.fullmatch(re.escape(pattern).replace(r"\{\}",r"[^/]+"),path))
# Fail closed instead of returning a misleading complete result after truncation.
MAX_RECORDS=10000
MAX_COMPARISONS=250000

class IntegrationBudgetExceeded(ValueError):
    """Analysis cannot safely complete within its configured evidence budget."""

def _bounded_append(items,value):
    if len(items)>=MAX_RECORDS:
        raise IntegrationBudgetExceeded("Integration analysis evidence budget exceeded; narrow the workspace.")
    items.append(value)

def analyze(registry,ids,snapshots=None):
    calls=[];routes=[];events=[];findings=[];edges=[];coverage={};revisions={}
    def hit(rule,severity,item,reason):
        _bounded_append(findings,{"rule_id":rule,"severity":severity,"project":item["project"],"file":item["file"],"line":item["line"],"remediation_principle":reason,"status":"review_required"})
    for ident in ids:
        root=registry.get(ident)["root"]
        ref=snapshots[ident]["revision"] if snapshots is not None else revision(root)
        with analysis_scope(root,ref):
            snap=snapshots[ident] if snapshots is not None else inventory(root,ref)
            ref,items,skipped=tracked(root,ref,lambda p:PurePosixPath(p).suffix in {".py",".js",".jsx",".ts",".tsx",".java",".kt",".proto",".graphql"})
        revisions[ident]=ref;coverage[ident]={"scanned":len(items),"skipped":skipped,"inventory_skipped":snap.get("skipped_files",0)}
        for r in snap["routes"]:
            _bounded_append(routes,{"project":ident,"file":r["file"],"line":r["line"],"path":route_path(r["path"]),"method":r["method"]})
        for r in snap["consumers"]:
            _bounded_append(events,{"project":ident,"file":r["file"],"line":r["line"],"topic":r["topic"],"direction":"consume"})
        for path,source in items:
            line_breaks=[i for i,ch in enumerate(source) if ch=="\n"]
            for m in HTTP.finditer(source):
                try:
                    u=urlsplit(m[2])
                    if u.scheme and u.scheme not in {"http","https"}: continue
                    if not u.path.startswith("/") or u.username or u.password or u.query or u.fragment: continue
                    if u.netloc: continue # absolute upstream ownership is not inferred
                    if not re.fullmatch(r"/[A-Za-z0-9_./{}:-]*",u.path): continue
                    method=m[1].split(".")[-1].upper()
                    if method in {"FETCH","AXIOS"}: method="GET" if not re.search(r"method\s*:",source[m.end():m.end()+150]) else "ANY"
                    _bounded_append(calls,{"project":ident,"file":path,"line":bisect_right(line_breaks,m.start())+1,"path":route_path(m[2]),"method":method})
                except IntegrationBudgetExceeded:raise
                except ValueError:continue
            for m in EVENT.finditer(source):
                _bounded_append(events,{"project":ident,"file":path,"line":bisect_right(line_breaks,m.start())+1,"topic":m[2],"direction":"consume" if m[1] in {"subscribe","consume"} else "produce"})
            if re.search(r"(?:^|/)(?:controllers?|routes?)/",path,re.I):
                for m in re.finditer(r"\b(?:from|import)\s+[\w.]*\b(?:repository|repositories|database|db)\b",source,re.I):
                    hit("INT-004","MEDIUM",{"project":ident,"file":path,"line":bisect_right(line_breaks,m.start())+1},"Review controller-to-persistence dependency against the intended service boundary.")
    exact_routes=defaultdict(list);dynamic_routes=defaultdict(list)
    for r in routes:
        if "{}" in r["path"]:
            dynamic_routes[r["path"].count("/")].append(r)
        else:
            exact_routes[r["path"]].append(r)
    comparisons=0
    for call in calls:
        targets=[]
        for group in (exact_routes.get(call["path"],()),dynamic_routes.get(call["path"].count("/"),())):
            for route in group:
                comparisons+=1
                if comparisons>MAX_COMPARISONS:
                    raise IntegrationBudgetExceeded("Integration analysis comparison budget exceeded; narrow the workspace.")
                if (route["method"] in {call["method"],"ANY"} or call["method"]=="ANY") and matches(route["path"],call["path"]):
                    _bounded_append(targets,route)
        if not targets:
            hit("INT-001","MEDIUM",call,"No matching literal route in selected workspace; verify prefixes, dynamic routing and external ownership.")
        for target in targets:
            _bounded_append(edges,{"from":call["project"],"to":target["project"],"protocol":"HTTP","contract":call["path"],"confidence":"literal_candidate"})
    consumers=defaultdict(list)
    for event in events:
        if event["direction"]=="consume":
            consumers[event["topic"]].append(event)
    for event in events:
        if event["direction"]!="produce":continue
        targets=consumers.get(event["topic"],())
        if not targets:hit("INT-001","MEDIUM",event,"No matching literal consumer; verify broker, external subscribers and topic configuration.")
        for target in targets:
            _bounded_append(edges,{"from":event["project"],"to":target["project"],"protocol":"event","contract":event["topic"],"confidence":"literal_candidate"})
    return redact_data({"revisions":revisions,"coverage":coverage,"routes":routes,"calls":calls,"events":events,"edges":edges,"findings":findings,"limitations":"Literal relative HTTP and generic producer/consumer leads only. No inferred external ownership, schema/auth proof, gRPC/GraphQL contract coverage or proven ghost endpoints."})
