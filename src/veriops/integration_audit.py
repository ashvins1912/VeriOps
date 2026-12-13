"""Literal HTTP/event contract leads. No claim of runtime/schema coverage."""
import re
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
def analyze(registry,ids,snapshots=None):
    calls=[];routes=[];events=[];findings=[];edges=[];coverage={};revisions={}
    def hit(rule,severity,item,reason):
        findings.append({"rule_id":rule,"severity":severity,"project":item["project"],"file":item["file"],"line":item["line"],"remediation_principle":reason,"status":"review_required"})
    for ident in ids:
        root=registry.get(ident)["root"]
        ref=snapshots[ident]["revision"] if snapshots is not None else revision(root)
        with analysis_scope(root,ref):
            snap=snapshots[ident] if snapshots is not None else inventory(root,ref)
            ref,items,skipped=tracked(root,ref,lambda p:PurePosixPath(p).suffix in {".py",".js",".jsx",".ts",".tsx",".java",".kt",".proto",".graphql"})
        revisions[ident]=ref;coverage[ident]={"scanned":len(items),"skipped":skipped,"inventory_skipped":snap.get("skipped_files",0)}
        routes.extend({"project":ident,"file":r["file"],"line":r["line"],"path":route_path(r["path"]),"method":r["method"]} for r in snap["routes"])
        events.extend({"project":ident,"file":r["file"],"line":r["line"],"topic":r["topic"],"direction":"consume"} for r in snap["consumers"])
        for path,source in items:
            for m in HTTP.finditer(source):
                try:
                    u=urlsplit(m[2])
                    if u.scheme and u.scheme not in {"http","https"}: continue
                    if not u.path.startswith("/") or u.username or u.password or u.query or u.fragment: continue
                    if u.netloc: continue # absolute upstream ownership is not inferred
                    if not re.fullmatch(r"/[A-Za-z0-9_./{}:-]*",u.path): continue
                    method=m[1].split(".")[-1].upper()
                    if method in {"FETCH","AXIOS"}: method="GET" if not re.search(r"method\s*:",source[m.end():m.end()+150]) else "ANY"
                    calls.append({"project":ident,"file":path,"line":source.count("\n",0,m.start())+1,"path":route_path(m[2]),"method":method})
                except ValueError: continue
            for m in EVENT.finditer(source):
                events.append({"project":ident,"file":path,"line":source.count("\n",0,m.start())+1,"topic":m[2],"direction":"consume" if m[1] in {"subscribe","consume"} else "produce"})
            if re.search(r"(?:^|/)(?:controllers?|routes?)/",path,re.I):
                for m in re.finditer(r"\b(?:from|import)\s+[\w.]*\b(?:repository|repositories|database|db)\b",source,re.I):
                    hit("INT-004","MEDIUM",{"project":ident,"file":path,"line":source.count("\n",0,m.start())+1},"Review controller-to-persistence dependency against the intended service boundary.")
    used=set()
    for c in calls:
        targets=[r for r in routes if (r["method"] in {c["method"],"ANY"} or c["method"]=="ANY") and matches(r["path"],c["path"])]
        if not targets:
            hit("INT-001","MEDIUM",c,"No matching literal route in selected workspace; verify prefixes, dynamic routing and external ownership.")
        for target in targets:
            used.add((target["project"],target["file"],target["line"]))
            edges.append({"from":c["project"],"to":target["project"],"protocol":"HTTP","contract":c["path"],"confidence":"literal_candidate"})
    for e in events:
        if e["direction"]!="produce": continue
        targets=[x for x in events if x["direction"]=="consume" and x["topic"]==e["topic"]]
        if not targets: hit("INT-001","MEDIUM",e,"No matching literal consumer; verify broker, external subscribers and topic configuration.")
        for target in targets: edges.append({"from":e["project"],"to":target["project"],"protocol":"event","contract":e["topic"],"confidence":"literal_candidate"})
    return redact_data({"revisions":revisions,"coverage":coverage,"routes":routes,"calls":calls,"events":events,"edges":edges,"findings":findings,"limitations":"Literal relative HTTP and generic producer/consumer leads only. No inferred external ownership, schema/auth proof, gRPC/GraphQL contract coverage or proven ghost endpoints."})
