"""Bounded, source-only supplementary passes for DeepSystemAnalyzer.

Declared edges are not runtime flows. No project import, execution or network.
"""
import ast
import re
from collections import defaultdict
from .production_acceptance import _decode
from .security import redact_data

def where(b,path,n=None):
    return {"project":b.project,"revision":b.revision,"file":path,
            "line":getattr(n,"lineno",None),"column":getattr(n,"col_offset",-1)+1 if n is not None else None}

def call_name(node):
    if isinstance(node,ast.Name):return node.id
    if isinstance(node,ast.Attribute):
        root=call_name(node.value)
        if root:return root+"."+node.attr
    return ""

def own_nodes(fn):
    stack=list(reversed(fn.body))
    while stack:
        n=stack.pop()
        if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef,ast.Lambda)):continue
        yield n
        stack.extend(reversed(list(ast.iter_child_nodes(n))))

def python_pass(b,path,source,env):
    try:tree=b.parse_session.parse(source)
    except (ValueError,SyntaxError,RecursionError):return
    from .semantic_index import _module_bindings
    counts,_,wildcard=_module_bindings(tree)
    os_imported=not wildcard and counts["os"]==1 and any(isinstance(n,ast.Import) and any(a.name=="os" and a.asname is None for a in n.names) for n in tree.body)
    if any((isinstance(n,ast.arg) and n.arg=="os") or (isinstance(n,ast.Name) and n.id=="os" and isinstance(n.ctx,(ast.Store,ast.Del))) for n in ast.walk(tree)):os_imported=False
    for n in ast.walk(tree):
        if isinstance(n,ast.ExceptHandler) and len(n.body)==1 and isinstance(n.body[0],ast.Pass):
            b.finding("DSA_SWALLOWED_EXCEPTION",where(b,path,n),"Exception handler discards the exception; review intended recovery or propagation.")
        if isinstance(n,ast.Subscript) and isinstance(n.value,(ast.List,ast.Tuple)) and not n.value.elts and isinstance(n.slice,ast.Constant) and type(n.slice.value) is int:
            b.finding("DSA_EMPTY_SEQUENCE_INDEX",where(b,path,n),"Indexing a literal empty sequence raises IndexError if evaluated.")
        if isinstance(n,ast.Expr) and isinstance(n.value,ast.Call) and call_name(n.value.func)=="open":
            b.finding("DSA_DISCARDED_FILE_HANDLE",where(b,path,n),"Discarded file handle; review resource lifetime and use a context manager.")
        if os_imported and isinstance(n,ast.Call) and call_name(n.func)=="os.getenv" and n.args and isinstance(n.args[0],ast.Constant):
            key=n.args[0].value
            if type(key) is str and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,127}",key):
                env.append((path,n,key))
    # Existing binding-aware async call and per-iteration DB review.
    from .deep_abstract import inspect
    inspect(b,path,tree)
    local_taint(b,path,tree,counts,wildcard)
    from .deep_runtime import resource_review
    resource_review(b,path,tree)
    from .defect_analyzer import _discarded_async_calls,_loop_body_nodes
    for n in _discarded_async_calls(tree):
        b.finding("DSA_DISCARDED_COROUTINE",where(b,path,n),"Discarded same-module coroutine candidate; review await or scheduling.")
    for loop in (n for n in ast.walk(tree) if isinstance(n,(ast.For,ast.AsyncFor,ast.While))):
        for n in _loop_body_nodes(loop):
            if isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute) and n.func.attr in {"execute","executemany","query","fetchone","fetchall"}:
                b.finding("DSA_LOOP_DATABASE_IO",where(b,path,n),"Database-like call inside loop; review batching and N+1 behavior.",steps=[where(b,path,loop),where(b,path,n)])
    # Fingerprint only stable, unique top-level ordinary functions. A method
    # name is a syntactic effect candidate, not proof of an actual DB write.
    from .semantic_index import _module_bindings
    _,safe,_=_module_bindings(tree)
    for fn in tree.body:
        if not isinstance(fn,(ast.FunctionDef,ast.AsyncFunctionDef)) or fn.name not in safe:continue
        effects=set()
        for n in own_nodes(fn):
            if isinstance(n,ast.Call):
                name=call_name(n.func)
                if name.split(".")[-1] in {"insert","update","delete","save","commit","post","put","patch","send","publish","execute"}:effects.add("mutation_like_call")
            if isinstance(n,ast.Await):effects.add("await")
            if isinstance(n,ast.Raise):effects.add("raise")
        from .deep_system import digest
        b.function_summaries.append({"file":path,"name":fn.name,"line":fn.lineno,
            "signature_sha256":digest({"args":ast.dump(fn.args,include_attributes=False),"returns":ast.dump(fn.returns,include_attributes=False) if fn.returns else None,"async":isinstance(fn,ast.AsyncFunctionDef)}),
            "body_sha256":digest(ast.dump(fn,include_attributes=False)),"effects":sorted(effects)})
        if len(b.function_summaries)>=2000:b.omitted+=1;break

def lineage(b,items,file_nodes):
    from .fullstack_lineage_auditor import _manifest,analyze_sources,MANIFEST
    if MANIFEST not in items:
        b.gap(MANIFEST,"lineage","explicit_lineage_manifest_missing");return
    try:report=analyze_sources(b.revision,_manifest(items[MANIFEST]),items)
    except (ValueError,TypeError,KeyError,RecursionError,SyntaxError):
        b.gap(MANIFEST,"lineage","invalid_lineage_manifest");return
    def coordinate(row):
        return {"project":b.project,"revision":b.revision,"file":row["file"],"line":row.get("line"),"column":row.get("column")}
    for graph in report["entity_lineage_graph"]:
        for category in ("request_links","response_links","event_links"):
            for link in graph[category]:
                ids=[]
                for layer,field in link.items():
                    if not isinstance(field,dict) or field.get("file") not in file_nodes:continue
                    n=b.node("declared_schema_field",field["file"],field.get("line"),field.get("column"),layer=layer,link=graph["link_id"],field=field.get("field"))
                    b.edge(file_nodes[field["file"]],n,"DECLARES");ids.append(n)
                for x,y in zip(ids,ids[1:]):b.edge(x,y,"DECLARED_LINEAGE_CANDIDATE")
    for row in report["findings"]:
        ev=row["evidence"][0]
        coords=[coordinate(c) for c in ev["coordinates"]]
        if coords:b.finding("DSA_LINEAGE_"+row["rule_id"],coords[0],row["description"],steps=coords)
    for _ in report["unresolved"]:b.gap(MANIFEST,"lineage","unresolved_declared_link")
    if report["truncated"]:b.gap(MANIFEST,"lineage","lineage_budget_exceeded")

def declared_contracts(b,items,file_nodes):
    path="veriops-contracts.json"
    if path not in items:return
    try:
        rows=_decode(items[path])
        from .service_contracts import PROTOCOLS
        if not isinstance(rows,list) or len(rows)>100:raise ValueError()
        validated=[];seen=set()
        for row in rows:
            if type(row) is not dict or set(row)!={"protocol","name","role","fields","required"}:raise ValueError()
            protocol,name,role,fields,required=(row[k] for k in ("protocol","name","role","fields","required"))
            if protocol not in PROTOCOLS or role not in {"producer","consumer"} or type(name) is not str or not re.fullmatch(r"[A-Za-z0-9._:/-]{1,200}",name):raise ValueError()
            if (protocol,name,role) in seen:raise ValueError()
            seen.add((protocol,name,role))
            if type(fields) is not dict or len(fields)>100 or any(not re.fullmatch(r"[A-Za-z0-9_]{1,100}",k) or v not in {"string","integer","number","boolean","object","array"} for k,v in fields.items()):raise ValueError()
            if type(required) is not list or not all(type(k) is str and k in fields for k in required) or len(set(required))!=len(required):raise ValueError()
            validated.append(row)
        for row in validated:
            n=b.node("declared_service_contract",path,protocol=row["protocol"],name=row["name"],role=row["role"])
            if n:
                b.edge(file_nodes[path],n,"DECLARES")
                b.service_contracts.append(redact_data({**row,"node":n,"location":where(b,path)}))
    except (ValueError,TypeError,KeyError,RecursionError):
        b.gap(path,"integration","invalid_service_contract_manifest")

def run(b,items,file_nodes,source_kind,skipped):
    env=[]
    # Use only already selected and redacted-path sources.
    items={p:s for p,s in items if p in file_nodes}
    declared=set()
    for path,source in items.items():
        if path.endswith(".py"):python_pass(b,path,source,env)
        if path.lower().endswith(".sql"):
            from .sql_defects import review
            rows,gaps=review(path,source)
            from .deep_system import loc
            for row in rows:b.finding(row["rule_id"],loc(b.project,b.revision,path,row["line"],row["column"]),row["remediation_principle"],severity=row["severity"])
            for gap in gaps:b.gap(path,"sql_defects",gap["reason"])
        if path.rsplit("/",1)[-1] in {".env.example",".env.sample",".env.template"}:
            for line in source.splitlines():
                m=re.match(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=",line)
                if m:declared.add(m[1])
    from .deep_runtime import deployment_review
    bindings=deployment_review(b,items,file_nodes)
    for path,n,key in env:
        if key in bindings:
            use=b.node("environment_reference",path,n.lineno,n.col_offset+1,binding_name=key)
            b.edge(file_nodes[path],use,"DECLARES")
            for _,target,_ in bindings[key]:b.edge(use,target,"DECLARED_ENV_BINDING_CANDIDATE")
        if key not in declared and key not in bindings:
            b.finding("DSA_ENV_SCHEMA_UNDECLARED",where(b,path,n),"Literal environment reference absent from selected dotenv examples and supported deployment declarations; runtime injection remains unresolved.",expected={"declaration":"dotenv example or deployment manifest"},actual={"name":key})
    if env:b.gap(".env.example","environment","effective_service_ci_and_runtime_bindings_not_verified")
    lineage(b,items,file_nodes)
    declared_contracts(b,items,file_nodes)
    if source_kind=="git" and not skipped:repair_handoff(b,items)

def compare_declared(snapshots):
    rows=[row for s in snapshots for row in s.get("service_contracts",[])]
    providers=defaultdict(list)
    for r in rows:
        if r["role"]=="producer":providers[(r["protocol"],r["name"])].append(r)
    checks=[];links=[];leads=[]
    for consumer in rows:
        if consumer["role"]!="consumer":continue
        choices=providers[(consumer["protocol"],consumer["name"])]
        if len(choices)!=1:
            checks.append({"call":consumer["node"],"status":"UNRESOLVED","reason":"no_unique_declared_producer","matches":len(choices)});continue
        p=choices[0]
        links.append({"from":consumer["node"],"to":p["node"],"kind":"DECLARED_SERVICE_CONTRACT_CANDIDATE"})
        issues=[]
        for name in sorted(set(consumer["required"])-set(p["required"])):
            issues.append(("DSA_SERVICE_REQUIRED",{"required":name},{"guaranteed":False},"Consumer requires a field not guaranteed by declared producer."))
        for name in sorted(consumer["fields"].keys()&p["fields"].keys()):
            actual=p["fields"][name];expected=consumer["fields"][name]
            if actual!=expected and not (actual=="integer" and expected=="number"):
                issues.append(("DSA_SERVICE_TYPE",{"name":name,"type":expected},{"type":actual},"Declared producer and consumer field types differ."))
        for rule,expected,actual,message in issues:leads.append((consumer,p,rule,expected,actual,message))
        checks.append({"call":consumer["node"],"contract":p["node"],"status":"REVIEW_LEADS" if issues else "CHECKED_DECLARATION_SUBSET","runtime_verified":False,"unsupported_constraints":True})
    return links,checks,leads

def compare_functions(old,new):
    a={(r["file"],r["name"]):r for r in old.get("function_summaries",[])}
    b={(r["file"],r["name"]):r for r in new.get("function_summaries",[])}
    changes=[]
    for key in sorted(a.keys()&b.keys()):
        left,right=a[key],b[key]
        if left["body_sha256"]==right["body_sha256"]:continue
        introduced=sorted(set(right["effects"])-set(left["effects"]))
        if introduced or left["signature_sha256"]!=right["signature_sha256"]:
            changes.append({"file":key[0],"function":key[1],"line":right["line"],"signature_changed":left["signature_sha256"]!=right["signature_sha256"],"introduced_effect_candidates":introduced,"runtime_verified":False})
    return changes


def repair_handoff(b,items):
    """Reuse the existing exact detector and AST candidate generator. Never run code."""
    from .defect_analyzer import analyze_sources
    from .unified_findings import defect_target
    from .autonomous_healer import candidates
    import hashlib
    # The downstream trusted execution pipeline enforces existing test-suite,
    # image, approval, guardrail and sandbox gates. This is only a handoff.
    count=0
    for path,source in sorted(items.items()):
        if not path.startswith("src/") or not path.endswith(".py"):continue
        for row in analyze_sources([(path,source)]):
            if row["rule_id"]!="DEF-005" or row["automatic_candidate"] is not True:continue
            target=defect_target(b.revision,row,source)
            options=candidates([(path,source)],ref=b.revision,target=target)
            if not options:continue
            location={"project":b.project,"revision":b.revision,"file":path,"line":row["line"],"column":row.get("column")}
            handoff={"target":target,"revision":b.revision,"family":"python_mutable_list_default",
                     "candidate_patch_sha256":[hashlib.sha256(o["diff"].encode()).hexdigest() for o in options],
                     "status":"UNVERIFIED_CANDIDATE_HANDOFF","execution_authorized":False,
                     "verification_required":"existing approved isolated RED/PATCH/GREEN pipeline"}
            b.finding("DSA_MUTABLE_LIST_DEFAULT",location,row["remediation_principle"],remediation=handoff)
            count+=1
            if count>=100:b.gap(path,"remediation","handoff_budget_reached");return


def local_taint(b,path,tree,counts,wildcard):
    """Restricted Flask request-source, straight-line string propagation.

    Findings are review leads; no sanitization/whole-program reachability claim.
    Never treats positional bound SQL parameters as interpolated query text.
    """
    if wildcard:return
    from .semantic_index import _BindingWrites
    flask_request=any(isinstance(n,ast.ImportFrom) and n.level==0 and n.module=="flask" and
        any(a.name=="request" and a.asname is None for a in n.names) for n in tree.body)
    if not flask_request or counts["request"]!=1:return
    modules={a.name for n in tree.body if isinstance(n,ast.Import) for a in n.names
             if a.asname is None and a.name in {"os","subprocess","requests","httpx"} and counts[a.name]==1}
    for fn in tree.body:
        if not isinstance(fn,(ast.FunctionDef,ast.AsyncFunctionDef)):continue
        writes=_BindingWrites()
        for stmt in fn.body:writes.visit(stmt)
        shadow=set(writes.counts)|{a.arg for a in ast.walk(fn.args) if isinstance(a,ast.arg)}
        if "request" in shadow:continue
        bindings={}
        def flow(n):
            if isinstance(n,ast.Name):return bindings.get(n.id)
            if isinstance(n,ast.Call) and call_name(n.func) in {"request.args.get","request.form.get","request.cookies.get","request.headers.get"}:
                return [where(b,path,n)]
            if isinstance(n,ast.Subscript) and call_name(n.value) in {"request.args","request.form","request.cookies","request.headers"}:
                return [where(b,path,n)]
            parts=[]
            if isinstance(n,ast.BinOp) and isinstance(n.op,ast.Add):parts=[n.left,n.right]
            elif isinstance(n,ast.JoinedStr):parts=[v.value for v in n.values if isinstance(v,ast.FormattedValue)]
            for v in parts:
                result=flow(v)
                if result:return result+[where(b,path,n)]
            return None
        # Stop on any control flow, unknown assignment or side-effectful call
        # rather than propagate through unmodeled state.
        for stmt in fn.body:
            if isinstance(stmt,ast.Assign) and len(stmt.targets)==1 and isinstance(stmt.targets[0],ast.Name):
                value=stmt.value
                result=flow(value)
                if result:bindings[stmt.targets[0].id]=result+[where(b,path,stmt)]
                else:bindings.pop(stmt.targets[0].id,None)
                # Unknown calls may have side effects or change bindings.
                if not result and any(isinstance(n,ast.Call) for n in ast.walk(value)):break
                continue
            if isinstance(stmt,(ast.Expr,ast.Return)) and isinstance(stmt.value,ast.Call):
                call=stmt.value;name=call_name(call.func);root=name.split(".")[0]
                if call.args:
                    chain=flow(call.args[0])
                    rule=None;cwe=None;message=None
                    if root in modules and root not in shadow and name=="os.system":
                        rule,cwe,message="DSA_TAINT_COMMAND","CWE-78","Request-derived command argument reaches a shell execution candidate."
                    elif root in modules and root not in shadow and name in {"subprocess.run","subprocess.Popen","subprocess.call"} and any(k.arg=="shell" and isinstance(k.value,ast.Constant) and k.value.value is True for k in call.keywords):
                        rule,cwe,message="DSA_TAINT_COMMAND","CWE-78","Request-derived command argument reaches an explicit shell execution candidate."
                    elif root in modules and root not in shadow and name in {"requests.get","requests.post","httpx.get","httpx.post"}:
                        rule,cwe,message="DSA_TAINT_URL","CWE-918","Request-derived URL reaches an outbound HTTP candidate; review destination validation."
                    elif isinstance(call.func,ast.Attribute) and call.func.attr=="execute":
                        rule,cwe,message="DSA_TAINT_QUERY_TEXT","CWE-89","Request-derived query text reaches an execute call; verify parameter binding."
                    if chain and rule:
                        b.finding(rule,where(b,path,call),message,cwe=cwe,steps=chain+[where(b,path,call)])
                break
            if isinstance(stmt,ast.Pass):continue
            break
