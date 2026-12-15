"""DeepSystemAnalyzer v1: bounded source graph and conservative integration leads.

No target execution, automatic network access, source edits or production approval.
Only supported syntax and explicit contracts are checked. Unknown is not pass.
"""
import ast
import hashlib
import importlib
import json
import re
from collections import defaultdict,deque
from pathlib import PurePosixPath
from urllib.parse import urlsplit,quote
from .deep_ingest import PROJECT, SHA, language, checked_path, snapshot_identity
from .production_acceptance import canonical
from .security import redact_data
from .contract_compatibility import parse as parse_contract, METHODS

VERSION="deep-system-v4"
MAX_NODES=20000
MAX_EDGES=40000
MAX_FINDINGS=2000
MAX_CONTRACTS=1000
MAX_REPORT=16*1024*1024
from .deep_native import parser_for,ParserUnavailable
def digest(obj):return hashlib.sha256(canonical(obj)).hexdigest()
def ident(value):
    if type(value) is not str or not PROJECT.fullmatch(value):raise ValueError("Invalid project identity.")
    return value
def _public(value):
    # Best-effort redaction is not DLP. Graphs must stay in private storage.
    return redact_data(value)
def loc(project,revision,path,line=None,column=None):
    return {"project":project,"revision":revision,"file":path,"line":line,"column":column}
def literal(node):
    if isinstance(node,ast.Constant) and type(node.value) in {str,int,float,bool,type(None)}:
        v=node.value
        if v is None:return {"type":"null"}
        if type(v) is str:return {"type":"string","length":len(v)}
        if type(v) is bool:return {"type":"boolean"}
        if type(v) is int:return {"type":"integer"}
        return {"type":"number"}
    if isinstance(node,(ast.List,ast.Tuple)):return {"type":"array","length":len(node.elts)}
    if isinstance(node,ast.Dict):return {"type":"object"}
    return {"type":"unknown"}
def fields(node):
    if not isinstance(node,ast.Dict):return None
    out={}
    for key,value in zip(node.keys,node.values):
        if not isinstance(key,ast.Constant) or type(key.value) is not str or len(key.value)>128 or key.value in out:return None
        out[key.value]=literal(value)
    return out
def endpoint(url):
    if type(url) is not str or len(url)>2048:return None
    try:
        u=urlsplit(url)
        if u.scheme not in {"http","https"} or not u.hostname or u.username or u.password or u.query or u.fragment:return None
        if not re.fullmatch(r"[A-Za-z0-9.-]+",u.hostname):return None
        return u.scheme+"://"+u.hostname.lower()+((":"+str(u.port)) if u.port else ""),u.path or "/"
    except ValueError:return None
def resolve_local(value,doc,section):
    """Resolve only same-document component references. No remote reads."""
    seen=set()
    for _ in range(8):
        if type(value) is not dict:return None
        if "$ref" not in value:return value
        # Sibling semantics differ across OpenAPI versions. Abstain.
        if set(value)!={"$ref"}:return None
        ref=value["$ref"]
        if type(ref) is not str or not ref.startswith("#/components/"+section+"/") or ref in seen:return None
        seen.add(ref)
        name=ref.removeprefix("#/components/"+section+"/")
        if not name or "/" in name or not re.fullmatch(r"[A-Za-z0-9._-]{1,128}",name):return None
        components=doc.get("components")
        group=components.get(section) if type(components) is dict else None
        if type(group) is not dict:return None
        value=group.get(name)
    return None

def schema_summary(s,doc):
    s=resolve_local(s,doc,"schemas")
    if not isinstance(s,dict) or any(k in s for k in ("oneOf","anyOf","allOf","not","$dynamicRef","if","then","else")):
        return {"type":"unknown","complex":True}
    t=s.get("type","unknown");nullable=str(doc.get("openapi","")).startswith("3.0.") and s.get("nullable") is True and "type" in s
    if str(doc.get("openapi","")).startswith("3.1.") and type(t) is list and len(t)==2 and all(type(v) is str for v in t) and "null" in t:
        t=next(v for v in t if v!="null") if t.count("null")==1 else "unknown";nullable=True
    if type(t) is not str or t not in {"string","integer","number","boolean","array","object","null"}:t="unknown"
    out={"type":t,"nullable":nullable}
    allowed={"type","nullable","title","description","example","examples","default","deprecated","readOnly","writeOnly"}
    # Only constraints with explicit evaluators are declared supported.
    for k in ("minLength","maxLength","minItems","maxItems"):
        if k in s and type(s[k]) is int and 0<=s[k]<=1000000:
            out[k]=s[k];allowed.add(k)
    out["unverified_constraints"]=sorted(set(s)-allowed)
    # readOnly/writeOnly affect request/response semantics; do not imply verification.
    if s.get("readOnly") is True or s.get("writeOnly") is True:out["unverified_constraints"].append("directionality")
    if "nullable" in s and str(doc.get("openapi","")).startswith("3.1."):out["unverified_constraints"].append("legacy_nullable")
    return out

def object_schema(s,doc):
    s=resolve_local(s,doc,"schemas")
    if not isinstance(s,dict) or s.get("type")!="object" or any(k in s for k in ("oneOf","anyOf","allOf","not","if","then","else","patternProperties")):return None
    required=s.get("required",[]);props=s.get("properties",{})
    if not isinstance(required,list) or not isinstance(props,dict) or len(props)>200 or not all(type(k) is str for k in required) or not set(required)<=set(props) or not all(type(k) is str for k in props):return None
    allowed={"type","required","properties","additionalProperties","title","description","example","examples"}
    unknown=sorted(set(s)-allowed)
    if type(s.get("additionalProperties",True)) is not bool:unknown.append("additionalProperties")
    summaries={k:schema_summary(v,doc) for k,v in sorted(props.items())}
    request_required=[]
    for name in required:
        resolved=resolve_local(props[name],doc,"schemas")
        if resolved is None:unknown.append("required_property_schema");continue
        if resolved.get("readOnly") is True:
            unknown.append("request_read_only_property");continue
        request_required.append(name)
    return {"required":sorted(set(request_required)),"properties":summaries,"strict":s.get("additionalProperties") is False,"unverified_constraints":sorted(set(unknown))}
def ts_text(node,data):
    if node is None:return None
    return data[node.start_byte:node.end_byte].decode("utf-8")
def ts_string(node,data):
    if node is None or node.type!="string":return None
    raw=ts_text(node,data)
    if raw.startswith('"'):
        try:
            value=json.loads(raw)
            return value if type(value) is str else None
        except ValueError:return None
    if re.fullmatch(r"'[^'\\\r\n]*'",raw):return raw[1:-1]
    return None
def ts_object(node,data):
    if node is None or node.type!="object":return None
    out={}
    for p in node.named_children:
        if p.type=="comment":continue
        if p.type!="pair":return None
        key=p.child_by_field_name("key");value=p.child_by_field_name("value")
        if key is None or value is None:return None
        name=ts_text(key,data) if key.type in {"property_identifier","identifier"} else ts_string(key,data)
        if name is None or len(name)>128 or name in out:return None
        out[name]=value
    return out
def ts_literal(node,data):
    text=ts_string(node,data)
    if text is not None:return {"type":"string","length":len(text)}
    if node.type=="null":return {"type":"null"}
    if node.type in {"true","false"}:return {"type":"boolean"}
    if node.type=="number":
        raw=ts_text(node,data)
        if re.fullmatch(r"[0-9]+",raw):return {"type":"integer"}
        if re.fullmatch(r"[0-9]+\.[0-9]+",raw):return {"type":"number"}
    if node.type=="object":return {"type":"object"}
    if node.type=="array":return {"type":"array"}
    return {"type":"unknown"}
def ts_fields(node,data):
    values=ts_object(node,data)
    return {k:ts_literal(v,data) for k,v in values.items()} if values is not None else None
def ts_args(node):
    return [n for n in node.named_children if n.type!="comment"] if node is not None else []
class ParseSession:
    """Bounded in-memory Python AST reuse for one authorized analysis session.

    Not a persistent/shared cache. Only exact source hashes are reused.
    Rebuild all revision-bound graph nodes, edges and rule evidence.
    """
    def __init__(self):
        self._trees={};self._nodes=0;self.parses=0;self.reuses=0
    def parse(self,source):
        key=hashlib.sha256(source.encode("utf-8")).hexdigest()
        if key in self._trees:
            self.reuses+=1
            return self._trees[key]
        tree=ast.parse(source);self.parses+=1
        count=sum(1 for _ in ast.walk(tree))
        if count<=20000 and len(self._trees)<1500 and self._nodes+count<=100000:
            self._trees[key]=tree;self._nodes+=count
        return tree

class Builder:
    def __init__(self,project,revision,parse_session=None):
        self.project=ident(project);self.revision=revision
        self.parse_session=parse_session if parse_session is not None else ParseSession()
        if type(revision) is not str or not SHA.fullmatch(revision):raise ValueError("Invalid source revision.")
        self.nodes={};self.edges=set();self.calls=[];self.contracts=[];self.findings=[];self.coverage=[];self.files={};self.omitted=0;self.service_contracts=[];self.function_summaries=[];self.file_nodes={};self.python_modules=defaultdict(list);self.python_symbols={};self.pending_calls=[]
    def node(self,kind,path,line=None,column=None,**attrs):
        where=loc(self.project,self.revision,path,line,column)
        body=_public({"kind":kind,"location":where,"attributes":attrs})
        key=digest(body)
        if key not in self.nodes:
            if len(self.nodes)>=MAX_NODES:self.omitted+=1;return None
            self.nodes[key]={"id":key,**body}
        return key
    def edge(self,a,b,kind):
        if a is None or b is None:return
        if len(self.edges)>=MAX_EDGES:self.omitted+=1;return
        self.edges.add((a,b,kind))
    def finding(self,rule,where,message,*,cwe=None,expected=None,actual=None,steps=None,remediation=None,severity="MEDIUM"):
        if len(self.findings)>=MAX_FINDINGS:self.omitted+=1;return
        row=_public({"rule_id":rule,"severity":severity,"confidence":"STATIC_REVIEW_LEAD","location":where,
            "message":message,"cwe":cwe,"expected":expected,"actual":actual,"steps":steps or [where],
            "runtime_verified":False,"patch":None,**({"remediation_handoff":remediation} if remediation is not None else {})})
        self.findings.append({"finding_id":digest(row),**row})
    def gap(self,path,layer,reason):
        row=_public({"file":path,"layer":layer,"reason":reason})
        if row in self.coverage:return
        if len(self.coverage)<5000:self.coverage.append(row)
        else:self.omitted+=1
    def syntax(self,path,source,lang,file_id):
        if lang=="configuration":
            self.gap(path,"semantic","specialized_configuration_review_only");return
        try:parser=parser_for(lang)
        except ParserUnavailable as exc:
            self.gap(path,"parser",str(exc));return
        try:tree=parser.parse(source.encode("utf-8"))
        except (ValueError,TypeError,OSError,RuntimeError):
            self.gap(path,"parser","tree_sitter_parse_failed");return
        if tree.root_node.has_error:
            self.gap(path,"parser","syntax_errors")
            # Record bounded coordinates without exposing source text.
            pending=[tree.root_node];visited=0;reported=0
            while pending and visited<10000 and reported<20:
                bad=pending.pop();visited+=1
                if bad.is_error or bad.is_missing:
                    row,col=bad.start_point
                    self.gap(path,"parser",f"syntax_diagnostic:{row+1}:{col+1}:"+("missing" if bad.is_missing else "error"))
                    reported+=1
                pending.extend(c for c in reversed(bad.children) if c.has_error or c.is_missing or c.is_error)
            # Do not spend the shared graph budget on invalid syntax trees.
            return
        data=source.encode("utf-8")
        stack=[(tree.root_node,file_id)];parsed=[]
        while stack:
            if len(self.nodes)>=MAX_NODES:self.omitted+=1;break
            node,parent=stack.pop()
            row,col=node.start_point
            key=self.node("syntax",path,row+1,col+1,syntax_kind=node.type,language=lang,end_byte=node.end_byte,start_byte=node.start_byte)
            self.edge(parent,key,"AST_CHILD")
            if key:parsed.append((node,key))
            stack.extend((child,key) for child in reversed(node.named_children))
        # No semantic extraction from an erroneous or truncated syntax tree.
        if not tree.root_node.has_error and not stack:
            if lang in {"javascript","typescript","tsx"}:
                self.javascript(path,data,parsed)
                from .deep_layout import analyze_jsx
                analyze_jsx(self,path,data,parsed)
            if lang=="css":self.css(path,data,parsed)
        self.gap(path,"semantic","syntax_and_bounded_rules_no_framework_dataflow")
    def javascript(self,path,data,parsed):
        # Only an unqualified literal fetch candidate. If the identifier has
        # any other occurrence, including a binding, abstain for this file.
        call_nodes=[]
        for n,key in parsed:
            if n.type!="call_expression":continue
            f=n.child_by_field_name("function")
            if f is not None and f.type=="identifier" and ts_text(f,data)=="fetch":
                call_nodes.append((n,key,f.start_byte))
        call_positions={pos for _,_,pos in call_nodes}
        if any(n.type in {"identifier","shorthand_property_identifier","shorthand_property_identifier_pattern"} and ts_text(n,data)=="fetch" and n.start_byte not in call_positions for n,_ in parsed):
            if call_nodes:self.gap(path,"integration","fetch_binding_or_noncall_reference")
            return
        for n,key,_ in call_nodes:
            if len(self.calls)>=MAX_CONTRACTS:self.omitted+=1;break
            args=ts_args(n.child_by_field_name("arguments"))
            ep=endpoint(ts_string(args[0],data)) if args else None
            options=ts_object(args[1],data) if len(args)==2 else {} if len(args)==1 else None
            if ep is None or options is None or len(args)>2:
                self.gap(path,"integration","dynamic_fetch_target_or_options");continue
            method=ts_string(options["method"],data) if "method" in options else "GET"
            if method is None or method.lower() not in METHODS:
                self.gap(path,"integration","dynamic_fetch_method");continue
            body={}
            if "body" in options:
                value=options["body"]
                body=None
                if value.type=="call_expression":
                    f=value.child_by_field_name("function")
                    arguments=ts_args(value.child_by_field_name("arguments"))
                    if f is not None and ts_text(f,data)=="JSON.stringify" and len(arguments)==1:
                        body=ts_fields(arguments[0],data)
            row,col=n.start_point
            where=loc(self.project,self.revision,path,row+1,col+1)
            call=_public({"node":key,"method":method.upper(),"origin":ep[0],"path":ep[1],"location":where,
                         "body":body,"body_supplied":"body" in options,
                         "headers":ts_fields(options["headers"],data) if "headers" in options else {},
                         "query":{},"auth_unknown":"credentials" in options,
                         "timeout_declared":"signal" in options,"unchecked_json_decode":None})
            self.calls.append(call)
            if "signal" not in options:
                self.finding("DSA_FETCH_ABORT_UNDECLARED",where,"Literal fetch call has no explicit abort signal; wrapper or runtime cancellation remains unverified.",cwe="CWE-400")
    def css(self,path,data,parsed):
        # Only local declarations in a successfully parsed block. No global
        # cascade or computed-layout claim. Responsive overrides may exist.
        for n,key in parsed:
            if n.type!="block":continue
            declarations=[c for c in n.named_children if c.type=="declaration"]
            texts=[ts_text(d,data).strip().rstrip(";").strip() for d in declarations]
            if not texts:continue
            has_max=any(re.fullmatch(r"max-width\s*:\s*100%",v,re.I) for v in texts)
            has_dvh=any(re.fullmatch(r"height\s*:\s*100dvh",v,re.I) for v in texts)
            for d,value in zip(declarations,texts):
                width=re.fullmatch(r"width\s*:\s*([0-9]{1,6})px",value,re.I)
                row,col=d.start_point;where=loc(self.project,self.revision,path,row+1,col+1)
                if width and int(width[1])>360 and not has_max:
                    self.finding("DSA_CSS_FIXED_WIDTH",where,"Fixed width above 360px without a local max-width:100% declaration; computed responsive layout remains unverified.",expected={"review":"responsive constraint"},actual={"width_px":int(width[1])})
                if re.fullmatch(r"height\s*:\s*100vh",value,re.I) and not has_dvh:
                    self.finding("DSA_CSS_VIEWPORT_HEIGHT",where,"100vh without a local 100dvh declaration; mobile viewport behavior requires browser verification.")
    def python(self,path,source,file_id):
        try:tree=self.parse_session.parse(source)
        except (SyntaxError,ValueError,RecursionError):self.gap(path,"parser","syntax_errors");return
        stack=[(tree,file_id,())]; mapping={}
        # Bounded AST; never serialize literal values or arbitrary source.
        while stack:
            if len(self.nodes)>=MAX_NODES:self.omitted+=1;break
            n,parent,guards=stack.pop()
            line=getattr(n,"lineno",None);col=getattr(n,"col_offset",None)
            key=self.node("python_ast",path,line,col+1 if col is not None else None,syntax_kind=type(n).__name__,end_line=getattr(n,"end_lineno",None),end_column=getattr(n,"end_col_offset",None))
            mapping[id(n)]=key;self.edge(parent,key,"AST_CHILD")
            # Only sequential siblings in an uncomplicated statement list.
            # No claim that exceptional control flow is represented.
            if isinstance(n,ast.If) and isinstance(n.test,ast.Constant) and type(n.test.value) is bool:
                stack.extend((c,key,guards+(not n.test.value,)) for c in reversed(n.orelse))
                stack.extend((c,key,guards+(n.test.value,)) for c in reversed(n.body))
                stack.append((n.test,key,guards))
            else:
                stack.extend((c,key,guards) for c in reversed(list(ast.iter_child_nodes(n))))
            if isinstance(n,ast.BinOp) and isinstance(n.op,(ast.Div,ast.FloorDiv,ast.Mod)) and isinstance(n.right,ast.Constant) and type(n.right.value) in {int,float} and n.right.value==0:
                # No inferred guards, overloaded arithmetic, or dynamic values
                # are used to suppress a lead. Optional SMT only literal paths.
                if False in guards:
                    try:
                        import z3
                        solver=z3.Solver();solver.set(timeout=100)
                        solver.add(*[z3.BoolVal(v) for v in guards])
                        if solver.check()==z3.unsat:
                            self.gap(path,"smt","literal_unreachable_branch_pruned");continue
                    except (ImportError,AttributeError,RuntimeError):pass
                    self.gap(path,"smt","unreachable_literal_guard_not_smt_verified")
                    continue
                if isinstance(n.left,ast.Constant) and type(n.left.value) in {int,float}:
                    self.finding("DSA_LITERAL_ZERO_DIVISOR",loc(self.project,self.revision,path,line,col+1),"Literal numeric division or modulo by zero if this expression executes.",cwe="CWE-369")
        # Conservative direct module-level import binding. Refuse aliases,
        # rebinding, dynamic receivers and unsupported request arguments.
        from .semantic_index import _module_bindings
        counts,safe_functions,wildcard=_module_bindings(tree)
        self.python_links(path,tree,mapping,counts,safe_functions,wildcard)
        imports={a.name for n in tree.body if isinstance(n,ast.Import) for a in n.names if a.name in {"requests","httpx"} and a.asname is None and counts[a.name]==1}
        shadow={a.arg for a in ast.walk(tree) if isinstance(a,ast.arg)}|{n.id for n in ast.walk(tree) if isinstance(n,ast.Name) and isinstance(n.ctx,(ast.Store,ast.Del))}
        imports-=shadow
        if wildcard:imports.clear()
        response_decodes={}
        # Adjacent assignment then return response.json(): no intervening status
        # check. Complex response lifetimes are intentionally not inferred.
        for fn in tree.body:
            if not isinstance(fn,(ast.FunctionDef,ast.AsyncFunctionDef)):continue
            for left,right in zip(fn.body,fn.body[1:]):
                if not isinstance(left,ast.Assign) or len(left.targets)!=1 or not isinstance(left.targets[0],ast.Name) or not isinstance(left.value,ast.Call):continue
                if not isinstance(right,ast.Return) or not isinstance(right.value,ast.Call):continue
                dec=right.value;receiver=dec.func
                if isinstance(receiver,ast.Attribute) and receiver.attr=="json" and isinstance(receiver.value,ast.Name) and receiver.value.id==left.targets[0].id and not dec.args and not dec.keywords:
                    response_decodes[id(left.value)]=loc(self.project,self.revision,path,dec.lineno,dec.col_offset+1)
        for n in ast.walk(tree):
            if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef)):
                seq=n.body
                for left,right in zip(seq,seq[1:]):
                    if isinstance(left,(ast.Assign,ast.AnnAssign,ast.Expr,ast.Pass)):
                        self.edge(mapping.get(id(left)),mapping.get(id(right)),"CFG_POSSIBLE_NEXT")
            if not isinstance(n,ast.Call) or not isinstance(n.func,ast.Attribute) or not isinstance(n.func.value,ast.Name):continue
            if n.func.value.id not in imports or n.func.attr.lower() not in METHODS:continue
            if len(self.calls)>=MAX_CONTRACTS:self.omitted+=1;continue
            kw={k.arg:k.value for k in n.keywords}
            target=n.args[0] if len(n.args)==1 else kw.get("url") if not n.args else None
            ep=endpoint(target.value) if isinstance(target,ast.Constant) else None
            if ep is None or None in kw or len(n.args)>1:
                self.gap(path,"integration","dynamic_or_unsupported_http_call");continue
            key=mapping.get(id(n))
            if key is None:continue
            call=_public({"node":key,"method":n.func.attr.upper(),"origin":ep[0],"path":ep[1],
                 "location":loc(self.project,self.revision,path,n.lineno,n.col_offset+1),
                 "body":fields(kw["json"]) if "json" in kw and not ({"data","files"}&set(kw)) else {} if not ({"json","data","files"}&set(kw)) else None,
                 "body_supplied":bool({"json","data","files"}&set(kw)),
                 "headers":fields(kw["headers"]) if "headers" in kw else {},
                 "query":fields(kw["params"]) if "params" in kw else {},
                 "auth_unknown":"auth" in kw or "cookies" in kw,
                 "timeout_declared":"timeout" in kw,"unchecked_json_decode":response_decodes.get(id(n))})
            self.calls.append(call)
            if not call["timeout_declared"]:self.finding("DSA_HTTP_TIMEOUT_UNDECLARED",call["location"],"Direct HTTP call has no explicit timeout argument; library and runtime defaults require review.",cwe="CWE-400")
            elif isinstance(kw["timeout"],ast.Constant) and kw["timeout"].value is None:
                self.finding("DSA_HTTP_TIMEOUT_DISABLED",call["location"],"Direct HTTP call explicitly disables the timeout; review bounded resource usage.",cwe="CWE-400")
            if isinstance(kw.get("verify"),ast.Constant) and kw["verify"].value is False:
                self.finding("DSA_HTTP_TLS_VERIFICATION_DISABLED",call["location"],"Direct HTTP call explicitly disables TLS certificate verification; review transport security.",cwe="CWE-295")
        self.gap(path,"semantic","partial_ast_cfg_no_general_dfg_or_exception_propagation")
    def python_links(self,path,tree,mapping,counts,safe_functions,wildcard):
        """Bounded conservative direct calls and straight-line local def/use."""
        from .semantic_index import module_name,_BindingWrites
        module=module_name(path)
        self.python_modules[module].append(path)
        bindings={}
        for n in tree.body:
            if isinstance(n,ast.FunctionDef) or isinstance(n,ast.AsyncFunctionDef):
                if n.name in safe_functions and mapping.get(id(n)):
                    self.python_symbols[(path,n.name)]=mapping[id(n)]
            elif isinstance(n,ast.ImportFrom) and n.level==0 and n.module:
                for alias in n.names:
                    name=alias.asname or alias.name
                    if alias.name!="*" and counts[name]==1 and not wildcard:
                        bindings[name]=(n.module,alias.name)
            elif isinstance(n,ast.Import):
                for alias in n.names:
                    if alias.asname or "." not in alias.name:
                        name=alias.asname or alias.name
                        if counts[name]==1 and not wildcard:bindings[name]=(alias.name,None)
        for fn in tree.body:
            if not isinstance(fn,(ast.FunctionDef,ast.AsyncFunctionDef)):continue
            writes=_BindingWrites()
            for stmt in fn.body:writes.visit(stmt)
            shadow=set(writes.counts)|{a.arg for a in ast.walk(fn.args) if isinstance(a,ast.arg)}
            shadow|={name for name,count in counts.items() if count!=1}
            if wildcard or writes.wildcard:shadow|=set(counts)
            stack=list(fn.body)
            while stack:
                n=stack.pop()
                if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef,ast.Lambda)):continue
                stack.extend(ast.iter_child_nodes(n))
                if not isinstance(n,ast.Call):continue
                target=None
                if isinstance(n.func,ast.Name) and n.func.id not in shadow:
                    if n.func.id in safe_functions:target=(module,n.func.id)
                    elif n.func.id in bindings:target=bindings[n.func.id]
                elif isinstance(n.func,ast.Attribute) and isinstance(n.func.value,ast.Name) and n.func.value.id not in shadow:
                    bound=bindings.get(n.func.value.id)
                    if bound and bound[1] is None:target=(bound[0],n.func.attr)
                if target and target[1] and mapping.get(id(n)):
                    if len(self.pending_calls)<MAX_EDGES:self.pending_calls.append((mapping[id(n)],target))
                    else:self.omitted+=1
            # Restrict def/use to functions with a simple sequence of literal
            # or name assignments and returns. Any other control flow abstains.
            def simple(n):
                return isinstance(n,(ast.Constant,ast.Name)) or n is None
            if not all(
                (isinstance(s,ast.Assign) and len(s.targets)==1 and isinstance(s.targets[0],ast.Name) and simple(s.value))
                or (isinstance(s,ast.Return) and simple(s.value))
                or isinstance(s,ast.Pass)
                for s in fn.body
            ):continue
            definitions={a.arg:mapping.get(id(a)) for a in ast.walk(fn.args) if isinstance(a,ast.arg)}
            for s in fn.body:
                if isinstance(s,(ast.Assign,ast.Return)) and isinstance(s.value,ast.Name):
                    self.edge(definitions.get(s.value.id),mapping.get(id(s.value)),"LOCAL_DEF_USE_CANDIDATE")
                if isinstance(s,ast.Assign):definitions[s.targets[0].id]=mapping.get(id(s.targets[0]))
                elif isinstance(s,ast.Return):break
    def resolve_python_links(self):
        for caller,(module,symbol) in self.pending_calls:
            paths=self.python_modules.get(module,[])
            if len(paths)==1:
                target=self.python_symbols.get((paths[0],symbol))
                if target:self.edge(caller,target,"DIRECT_CALL_CANDIDATE")
    def openapi(self,path,source,file_id):
        try:doc=parse_contract(source)
        except (ValueError,TypeError,RecursionError):
            self.gap(path,"contract","invalid_or_unsupported_contract");return
        except Exception as exc:
            # PyYAML parser/scanner errors, not arbitrary target execution.
            import yaml
            if not isinstance(exc,yaml.YAMLError):raise
            self.gap(path,"contract","invalid_yaml");return
        if "openapi" not in doc:return
        if type(doc["openapi"]) is not str or not re.fullmatch(r"3\.[01]\.\d+",doc["openapi"]):self.gap(path,"contract","unsupported_openapi_version");return
        if not isinstance(doc.get("paths"),dict):self.gap(path,"contract","paths_unavailable");return
        for route,methods in sorted(doc["paths"].items(),key=lambda p:str(p[0])):
            if type(route) is not str or not route.startswith("/") or not isinstance(methods,dict):continue
            for method,op in sorted(methods.items(),key=lambda p:str(p[0])):
                if method not in METHODS or not isinstance(op,dict):continue
                if len(self.contracts)>=MAX_CONTRACTS:self.omitted+=1;return
                servers=op.get("servers",methods.get("servers",doc.get("servers",[])))
                if not isinstance(servers,list):self.gap(path,"contract","invalid_servers");continue
                for server in servers[:20]:
                    ep=endpoint(server.get("url")) if isinstance(server,dict) else None
                    if ep is None or "{" in ep[1] or "{" in ep[0]:self.gap(path,"contract","relative_or_dynamic_server");continue
                    if len(self.contracts)>=MAX_CONTRACTS:self.omitted+=1;return
                    target=ep[1].rstrip("/")+route
                    where=loc(self.project,self.revision,path) # no invented line
                    key=self.node("http_contract",path,method=method.upper(),origin=ep[0],path_template=target)
                    if key is None:continue
                    self.edge(file_id,key,"DECLARES")
                    params={};unknown=False
                    for group in (methods.get("parameters",[]),op.get("parameters",[])):
                        if not isinstance(group,list) or len(group)>200:unknown=True;continue
                        for raw_parameter in group:
                            p=resolve_local(raw_parameter,doc,"parameters")
                            if not isinstance(p,dict) or "$ref" in p or type(p.get("name")) is not str or p.get("in") not in {"header","query","path","cookie"}:unknown=True;continue
                            params[(p["in"],p["name"])]=p.get("required") is True
                            # Parameter type/format/style and dynamic serialization are not verified.
                            if "schema" in p or "content" in p or "style" in p:unknown=True
                    required={k:sorted(n for (place,n),v in params.items() if place==k and v) for k in ("header","query","path","cookie")}
                    raw_request=op.get("requestBody")
                    request=resolve_local(raw_request,doc,"requestBodies")
                    body=None;body_required=False
                    if raw_request is not None:
                        if isinstance(request,dict):
                            body_required=request.get("required") is True
                            content=request.get("content")
                            if isinstance(content,dict) and isinstance(content.get("application/json"),dict):body=object_schema(content["application/json"].get("schema"),doc)
                        if body is None or body["unverified_constraints"]:unknown=True
                    security=op.get("security",doc.get("security",[]))
                    # No inference of token values or validity. Recognize only
                    # unambiguous single HTTP bearer or header API-key scheme.
                    auth=None
                    if security:
                        schemes=doc.get("components",{});schemes=schemes.get("securitySchemes",{}) if isinstance(schemes,dict) else {}
                        if isinstance(security,list) and len(security)==1 and isinstance(security[0],dict) and len(security[0])==1 and isinstance(schemes,dict):
                            s=schemes.get(next(iter(security[0])),{})
                            if isinstance(s,dict):
                                if s.get("type")=="http" and str(s.get("scheme")).lower()=="bearer":auth="authorization"
                                elif s.get("type")=="apiKey" and s.get("in")=="header" and type(s.get("name")) is str:auth=s["name"].lower()
                        if auth is None:unknown=True
                    responses=op.get("responses",{})
                    statuses=sorted(str(code) for code in responses if re.fullmatch(r"[1-5][0-9]{2}",str(code))) if isinstance(responses,dict) else []
                    self.contracts.append(_public({"response_statuses":statuses,"node":key,"location":where,"method":method.upper(),"origin":ep[0],"path":target,"required":required,"body":body,"body_required":body_required,"auth_header":auth,"unresolved_schema":unknown}))
    def build(self,items,skipped,source_kind):
        for path,source in items:
            checked_path(path);lang=language(path)
            if not lang:continue
            # Refuse exporting path names matching configured secret patterns.
            if _public(path)!=path:self.gap("[REDACTED]","ingest","sensitive_path");continue
            self.files[path]=hashlib.sha256(source.encode("utf-8")).hexdigest()
            f=self.node("file",path,language=lang,content_sha256=self.files[path])
            if f:self.file_nodes[path]=f
            if lang=="python":self.python(path,source,f)
            elif lang=="env-schema":
                # Names only, never values.
                for n,line in enumerate(source.splitlines(),1):
                    m=re.match(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=",line)
                    if m:self.edge(f,self.node("env_declaration",path,n,1,name=m[1]),"DECLARES")
            else:self.syntax(path,source,lang,f)
            if lang in {"json","yaml"} and re.search(r'(?m)(?:^\s*openapi\s*:|"openapi"\s*:)',source):
                self.openapi(path,source,f)
        self.resolve_python_links()
        from .deep_passes import run
        run(self,items,self.file_nodes,source_kind,skipped)
        body={"version":VERSION,"project":self.project,"revision":self.revision,"source_kind":source_kind,
             "files":self.files,"nodes":sorted(self.nodes.values(),key=lambda v:v["id"]),
             "edges":[{"from":a,"to":b,"kind":k} for a,b,k in sorted(self.edges)],
             "http_calls":self.calls,"http_contracts":self.contracts,"service_contracts":self.service_contracts,"function_summaries":self.function_summaries,
             "findings":sorted({r["finding_id"]:r for r in self.findings}.values(),key=lambda v:v["finding_id"]),
             "coverage":self.coverage,"skipped_sources":skipped,"omitted_graph_records":self.omitted,
             "complete_for_all_integrations":False,"production_approved":False}
        body=_public(body)
        if len(canonical(body))>MAX_REPORT:raise ValueError("Graph exceeds serialized size budget.")
        return {**body,"snapshot_sha256":digest(body)}

def build_snapshot(project,items,skipped,source_kind,revision=None,*,parse_session=None):
    if source_kind not in {"git","archive","directory"}:raise ValueError("Invalid source kind.")
    if source_kind=="git" and revision is None:raise ValueError("Commit required.")
    from .deep_ingest import MAX_FILES,MAX_FILE,MAX_BYTES
    if type(skipped) is not int or skipped<0 or not isinstance(items,(list,tuple)) or len(items)>MAX_FILES:raise ValueError("Invalid bounded source input.")
    seen=set();total=0;validated=[]
    for path,source in items:
        checked_path(path)
        if path.casefold() in seen or type(source) is not str or language(path) is None:raise ValueError("Invalid or duplicate graph source.")
        seen.add(path.casefold())
        size=len(source.encode("utf-8"));total+=size
        if size>MAX_FILE or total>MAX_BYTES or "\x00" in source:raise ValueError("Graph source exceeds input bounds.")
        validated.append((path,source))
    validated.sort()
    return Builder(project,revision or snapshot_identity(validated,skipped),parse_session).build(validated,skipped,source_kind)

def verify_snapshot(snapshot):
    """Check internal identity and graph invariants, not independent truth."""
    def need(ok):
        if not ok:raise ValueError("Invalid graph evidence.")
    def hex64(v):return type(v) is str and re.fullmatch(r"[a-f0-9]{64}",v) is not None
    try:
        required={"version","project","revision","source_kind","files","nodes","edges","http_calls","http_contracts","service_contracts","function_summaries","findings","coverage","skipped_sources","omitted_graph_records","complete_for_all_integrations","production_approved","snapshot_sha256"}
        need(type(snapshot) is dict and set(snapshot)==required)
        need(snapshot["version"]==VERSION and snapshot["source_kind"] in {"git","archive","directory"} and snapshot["production_approved"] is False and snapshot["complete_for_all_integrations"] is False)
        stack=[(snapshot,0)];visited=0
        while stack:
            value,depth=stack.pop();visited+=1
            need(visited<=1000000 and depth<=32)
            if type(value) is dict:
                need(len(value)<=40000 and all(type(k) is str for k in value));stack.extend((v,depth+1) for v in value.values())
            elif type(value) is list:
                need(len(value)<=40000);stack.extend((v,depth+1) for v in value)
            else:need(type(value) in {str,int,float,bool,type(None)})
        body={k:v for k,v in snapshot.items() if k!="snapshot_sha256"}
        need(len(canonical(body))<=MAX_REPORT and snapshot["snapshot_sha256"]==digest(body) and _public(body)==body)
        ident(snapshot["project"])
        need(type(snapshot["revision"]) is str and SHA.fullmatch(snapshot["revision"]) is not None)
        need(all(type(snapshot[k]) is int and snapshot[k]>=0 for k in ("skipped_sources","omitted_graph_records")))
        files=snapshot["files"]
        need(type(files) is dict and len(files)<=1500 and len({p.casefold() for p in files})==len(files))
        for p,h in files.items():checked_path(p);need(hex64(h))
        def coord(w):
            need(type(w) is dict and set(w)=={"project","revision","file","line","column"})
            need(w["project"]==snapshot["project"] and w["revision"]==snapshot["revision"] and w["file"] in files)
            need(all(w[k] is None or type(w[k]) is int and w[k]>=1 for k in ("line","column")))
        limits={"nodes":MAX_NODES,"edges":MAX_EDGES,"http_calls":MAX_CONTRACTS,"http_contracts":MAX_CONTRACTS,"service_contracts":100,"function_summaries":2000,"findings":MAX_FINDINGS,"coverage":5000}
        for k,limit in limits.items():need(type(snapshot[k]) is list and len(snapshot[k])<=limit)
        nodes={}
        for n in snapshot["nodes"]:
            need(type(n) is dict and set(n)=={"id","kind","location","attributes"})
            need(hex64(n["id"]) and n["id"] not in nodes and type(n["kind"]) is str and type(n["attributes"]) is dict)
            need(n["id"]==digest({k:v for k,v in n.items() if k!="id"}));coord(n["location"]);nodes[n["id"]]=n
        edges=set()
        for e in snapshot["edges"]:
            need(type(e) is dict and set(e)=={"from","to","kind"} and e["from"] in nodes and e["to"] in nodes)
            need(e["kind"] in {"AST_CHILD","DECLARES","CFG_POSSIBLE_NEXT","DIRECT_CALL_CANDIDATE","LOCAL_DEF_USE_CANDIDATE","DECLARED_LINEAGE_CANDIDATE","DECLARED_ENV_BINDING_CANDIDATE"})
            key=(e["from"],e["to"],e["kind"]);need(key not in edges);edges.add(key)
        seen=set()
        for row in snapshot["findings"]:
            need(type(row) is dict and row.get("runtime_verified") is False and row.get("patch") is None)
            from .sql_defects import RULES as SQL_RULES
            need(type(row.get("rule_id")) is str and (row["rule_id"].startswith("DSA_") or row["rule_id"] in SQL_RULES) and type(row.get("message")) is str)
            if row["rule_id"] in SQL_RULES:need(row.get("severity")==SQL_RULES[row["rule_id"]][0])
            fid=row.get("finding_id");need(hex64(fid) and fid not in seen and fid==digest({k:v for k,v in row.items() if k!="finding_id"}));seen.add(fid)
            coord(row["location"]);need(type(row["steps"]) is list and 1<=len(row["steps"])<=1000)
            for step in row["steps"]:coord(step)
            if "remediation_handoff" in row:
                h=row["remediation_handoff"];need(type(h) is dict and h.get("execution_authorized") is False and h.get("revision")==snapshot["revision"] and h.get("status")=="UNVERIFIED_CANDIDATE_HANDOFF" and hex64(h.get("target")))
                need(type(h.get("candidate_patch_sha256")) is list and 1<=len(h["candidate_patch_sha256"])<=3 and all(hex64(v) for v in h["candidate_patch_sha256"]))
        for group in ("http_calls","http_contracts","service_contracts"):
            for row in snapshot[group]:
                need(type(row) is dict and row["node"] in nodes);coord(row["location"])
                need(row["location"]==nodes[row["node"]]["location"])
                if group=="http_calls":
                    need(row["method"].lower() in METHODS and type(row["origin"]) is str and type(row["path"]) is str)
                    need(all(row[k] is None or type(row[k]) is dict for k in ("body","headers","query")))
                    need(all(type(row[k]) is bool for k in ("body_supplied","auth_unknown","timeout_declared")))
                    if row.get("unchecked_json_decode") is not None:coord(row["unchecked_json_decode"])
                elif group=="http_contracts":
                    need(nodes[row["node"]]["kind"]=="http_contract" and row["method"].lower() in METHODS and type(row["path"]) is str and type(row["origin"]) is str)
                    need(type(row["required"]) is dict and set(row["required"])=={"header","query","path","cookie"} and all(type(v) is list and all(type(n) is str for n in v) for v in row["required"].values()))
                    need(row["body"] is None or type(row["body"]) is dict)
                    need(all(type(row[k]) is bool for k in ("body_required","unresolved_schema")))
                    codes=row["response_statuses"];need(type(codes) is list and len(codes)<=500 and all(type(c) is str and re.fullmatch(r"[1-5][0-9]{2}",c) for c in codes) and len(codes)==len(set(codes)))
                else:
                    from .service_contracts import PROTOCOLS
                    need(nodes[row["node"]]["kind"]=="declared_service_contract" and row["protocol"] in PROTOCOLS and row["role"] in {"producer","consumer"} and type(row["name"]) is str)
                    need(type(row["fields"]) is dict and type(row["required"]) is list and all(type(v) is str and v in row["fields"] for v in row["required"]))
        return True
    except (KeyError,TypeError,AttributeError,RecursionError,OverflowError,UnicodeError) as exc:
        raise ValueError("Invalid graph evidence shape.") from exc

def match_path(template,path):
    # Whole segment placeholders only. No arbitrary regex supplied by target.
    a=template.split("/");b=path.split("/")
    return len(a)==len(b) and all(x==y or (bool(y) and re.fullmatch(r"\{[A-Za-z_][A-Za-z0-9_]*\}",x)) for x,y in zip(a,b))

def analyze(snapshots):
    if not 1<=len(snapshots)<=16:raise ValueError("Select 1–16 snapshots.")
    for s in snapshots:verify_snapshot(s)
    projects=[s["project"] for s in snapshots]
    if len(projects)!=len(set(projects)):raise ValueError("Select one revision per project.")
    contracts=[x for s in snapshots for x in s["http_contracts"]]
    calls=[x for s in snapshots for x in s["http_calls"]]
    if len(contracts)>4000 or len(calls)>4000:raise ValueError("Cross-project integration budget exceeded.")
    links=[];findings=[f for s in snapshots for f in s["findings"]];checks=[]
    def lead(call,contract,rule,expected,actual,message,*,sink=None):
        row={"rule_id":rule,"severity":"MEDIUM","confidence":"STATIC_REVIEW_LEAD","location":call["location"],"message":message,
             "expected":expected,"actual":actual,"cwe":None,"steps":[call["location"],contract["location"]]+([sink] if sink else []),"runtime_verified":False,"patch":None}
        row=_public(row);findings.append({"finding_id":digest(row),**row})
    by_origin=defaultdict(list)
    for c in contracts:by_origin[(c["origin"],c["method"])].append(c)
    for call in calls:
        targets=[c for c in by_origin[(call["origin"],call["method"])] if match_path(c["path"],call["path"])]
        if len(targets)!=1:
            checks.append({"call":call["node"],"status":"UNRESOLVED","reason":"no_unique_explicit_contract","matches":len(targets)});continue
        c=targets[0];links.append({"from":call["node"],"to":c["node"],"kind":"HTTP_CONTRACT_CANDIDATE"})
        before=len(findings);unknown=c["unresolved_schema"] or call["auth_unknown"] or bool(c["auth_header"] or c["required"]["cookie"] or c["required"]["path"])
        if any(s["skipped_sources"] or s["omitted_graph_records"] for s in snapshots):unknown=True
        for field in ("headers","query"):
            supplied=call[field]
            if supplied is None:unknown=True;continue
            names={k.lower() if field=="headers" else k:v for k,v in supplied.items()}
            if len(names)!=len(supplied):unknown=True;continue
            required=c["required"]["header" if field=="headers" else "query"]
            if field=="headers" and c["auth_header"]:required=required+[c["auth_header"]]
            for name in sorted(set(n.lower() if field=="headers" else n for n in required)):
                if field=="headers" and name==c["auth_header"] and call["auth_unknown"] and name not in names:unknown=True;continue
                if name not in names or (type(names[name]) is dict and names[name].get("type")=="null"):
                    lead(call,c,"DSA_REQUIRED_PARAMETER",{"location":field,"name":name},{"presence":"absent_or_null"},"Required declared parameter not supplied in literal call; runtime injection remains unverified.")
                elif type(names[name]) is not dict or names[name].get("type")=="unknown":unknown=True
        decode=call.get("unchecked_json_decode")
        if decode:
            statuses=c.get("response_statuses",[])
            if "204" in statuses:
                lead(call,c,"DSA_HTTP_JSON_NO_CONTENT",{"declared_status":"204","review":"handle empty response"},{"decode":"immediate json()"},"Contract declares HTTP 204 while the adjacent response path unconditionally decodes JSON; review no-content handling.",sink=decode)
            errors=sorted(code for code in statuses if code=="429" or code.startswith("5"))
            if errors:
                lead(call,c,"DSA_HTTP_UNCHECKED_ERROR_STATUS",{"declared_statuses":errors,"review":"handle status before decoding"},{"decode":"immediate json()"},"Declared rate-limit or server error responses reach an adjacent unchecked JSON decode; review status-specific handling.",sink=decode)
        if c["body_required"] and not call["body_supplied"]:
            lead(call,c,"DSA_REQUIRED_BODY",{"required":True},{"supplied":False},"Required request body is absent.")
        body=c["body"];actual=call["body"]
        if body is not None:
            if body.get("unverified_constraints"):unknown=True
            if actual is None:unknown=True
            elif call["body_supplied"] or c["body_required"]:
                for name in body["required"]:
                    if name not in actual:
                        lead(call,c,"DSA_REQUIRED_FIELD",{"name":name},{"presence":"absent"},"Required JSON body property is absent.")
                for name,v in actual.items():
                    target=body["properties"].get(name)
                    if target is None:
                        if body["strict"]:lead(call,c,"DSA_EXTRA_FIELD",{"additionalProperties":False},{"name":name},"Extra literal JSON property rejected by declared strict schema.")
                        continue
                    if type(v) is not dict or type(target) is not dict:unknown=True;continue
                    if "directionality" in target.get("unverified_constraints",[]):unknown=True;continue
                    t=v["type"];et=target["type"]
                    if t=="unknown" or et=="unknown" or target.get("unverified_constraints"):unknown=True
                    if t!="unknown" and et!="unknown" and "legacy_nullable" not in target.get("unverified_constraints",[]) and not (t==et or t=="integer" and et=="number" or t=="null" and target.get("nullable")):
                        lead(call,c,"DSA_FIELD_TYPE",{"name":name,"type":et},{"type":t},"Literal JSON property type differs from declared schema.")
                    if t=="array":
                        for bound,violates in (("maxItems",lambda n:v["length"]>n),("minItems",lambda n:v["length"]<n)):
                            if bound in target:
                                if type(v.get("length")) is not int:unknown=True
                                elif violates(target[bound]):lead(call,c,"DSA_FIELD_ARRAY_SIZE",{"name":name,bound:target[bound]},{"length":v["length"]},"Literal array size violates declared bound.")
                    if t=="string":
                        for bound,violates in (("maxLength",lambda n:v["length"]>n),("minLength",lambda n:v["length"]<n)):
                            if bound in target and type(v.get("length")) is int and violates(target[bound]):
                                lead(call,c,"DSA_FIELD_LENGTH",{"name":name,bound:target[bound]},{"length":v["length"]},"Literal JSON string violates declared length bound.")
        status="REVIEW_LEADS" if len(findings)>before else "UNRESOLVED" if unknown else "CHECKED_LITERAL_SUBSET"
        checks.append({"call":call["node"],"contract":c["node"],"status":status,"runtime_verified":False,"unsupported_constraints":bool(unknown)})
        if len(findings)>MAX_FINDINGS:raise ValueError("Finding budget exceeded.")
    from .deep_passes import compare_declared
    extra_links,extra_checks,extra_leads=compare_declared(snapshots)
    links.extend(extra_links);checks.extend(extra_checks)
    for args in extra_leads:lead(*args)
    if len(findings)>MAX_FINDINGS:raise ValueError("Finding budget exceeded.")
    result={"version":VERSION,"snapshots":[{"project":s["project"],"revision":s["revision"],"snapshot_sha256":s["snapshot_sha256"]} for s in snapshots],
            "integration_links":links,"integration_checks":checks,
            "findings":sorted({r["finding_id"]:r for r in findings}.values(),key=lambda v:v["finding_id"]),
            "coverage":[{"project":s["project"],"skipped_sources":s["skipped_sources"],"omitted_graph_records":s["omitted_graph_records"],"unresolved":s["coverage"]} for s in snapshots],
            "complete_for_all_integrations":False,"production_approved":False,"scope":"Literal Python HTTP and optional JavaScript fetch calls, explicit absolute OpenAPI contracts; static review only. Unknown targets and unsupported constraints are not passing checks."}
    if len(canonical(result))>MAX_REPORT:raise ValueError("Analysis report exceeds budget.")
    return {**result,"report_sha256":digest(result)}

def sarif(report):
    rules={};results=[]
    def physical(where):
        artifact={"uri":quote(where["project"]+"/"+where["file"],safe="/")}
        p={"artifactLocation":artifact}
        if where["line"] is not None:
            p["region"]={"startLine":where["line"]}
            if where["column"] is not None:p["region"]["startColumn"]=where["column"]
        return {"physicalLocation":p}
    for f in report["findings"]:
        rules[f["rule_id"]]={"id":f["rule_id"],"shortDescription":{"text":f["rule_id"]}}
        row={"ruleId":f["rule_id"],"level":"warning","message":{"text":f["message"]},"locations":[physical(f["location"])],
             "partialFingerprints":{"deepSystem/v1":f["finding_id"]},"properties":{"confidence":f["confidence"],"runtimeVerified":False,"expected":f["expected"],"actual":f["actual"]}}
        if len(f["steps"])>1:row["codeFlows"]=[{"threadFlows":[{"locations":[{"location":physical(s)} for s in f["steps"]]}]}]
        results.append(row)
    return {"version":"2.1.0","$schema":"https://json.schemastore.org/sarif-2.1.0.json","runs":[{"tool":{"driver":{"name":"DeepSystemAnalyzer","rules":list(rules.values())}},"results":results,"properties":{"reportSha256":report["report_sha256"],"productionApproved":False}}]}

def impact(old,new,peers=()):
    """File-level change comparison and reverse closure of explicit HTTP links."""
    verify_snapshot(old);verify_snapshot(new)
    if old["project"]!=new["project"]:raise ValueError("Compare revisions of the same project.")
    changed=sorted(p for p in old["files"].keys()|new["files"].keys() if old["files"].get(p)!=new["files"].get(p))
    affected=set();distances={}
    for version in (old,new):
        graphs=[version,*peers];report=analyze(graphs)
        nodes={n["id"]:n for g in graphs for n in g["nodes"]}
        reverse=defaultdict(set)
        # Affected contract -> caller, and caller -> lexical parents.
        for e in report["integration_links"]:reverse[e["to"]].add(e["from"])
        for g in graphs:
            for e in g["edges"]:
                if e["kind"] in {"AST_CHILD","DECLARES","DIRECT_CALL_CANDIDATE"}:reverse[e["to"]].add(e["from"])
        todo=deque((n["id"],0) for n in version["nodes"] if n["location"]["file"] in changed)
        queued={key for key,_ in todo};seen=set()
        while todo:
            key,depth=todo.popleft()
            if key in seen:continue
            seen.add(key)
            n=nodes[key];where=n["location"]
            if where["project"]!=version["project"] or where["file"] not in changed:
                identity=(where["project"],where["file"]);affected.add(identity)
                distances[identity]=min(depth,distances.get(identity,depth))
            for v in sorted(reverse[key]):
                if v not in queued:queued.add(v);todo.append((v,depth+1))
    from .deep_passes import compare_functions
    ranked=[{"project":p,"file":f,"graph_distance":distances[(p,f)],"cross_project":p!=new["project"],"rank":i+1} for i,(p,f) in enumerate(sorted(affected,key=lambda k:(k[0]==new["project"],distances[k],k)))]
    return {"ranked_impact_candidates":ranked,"ranking_scope":"Cross-project candidates first, then shortest observed reverse graph distance. Not a calibrated risk score.","function_changes":compare_functions(old,new),"project":new["project"],"base":old["revision"],"revision":new["revision"],"changed_files":changed,"affected_local_files":[f for p,f in sorted(affected) if p==new["project"]],"affected_peer_files":[{"project":p,"file":f} for p,f in sorted(affected) if p!=new["project"]],"full_regression_required":True,"complete":False}


def committed_report(root,ref):
    """Single authorized checkout; no persistent cross-tenant registry access."""
    from .deep_ingest import committed
    actual,items,skipped=committed(root,ref)
    snapshot=build_snapshot("selected",items,skipped,"git",actual)
    report=analyze([snapshot])
    report={k:v for k,v in report.items() if k!="report_sha256"}
    report["revision"]=actual
    report["graph_counts"]={"files":len(snapshot["files"]),"nodes":len(snapshot["nodes"]),"edges":len(snapshot["edges"])}
    from .deep_native import readiness
    report["native_toolchain"]=readiness()
    report["verification_mode"]={"static_contract_review":True,"application_runtime_executed":False,"full_integration_verified":False}
    by_id={n["id"]:n["location"] for n in snapshot["nodes"]}
    report["integration_evidence"]=[{"call":c["call"],"source":by_id.get(c["call"]),"target":by_id.get(c.get("contract"))} for c in report["integration_checks"]]
    report["coverage_details"]={"all_selected_sources_evaluated":False,"skipped_files":skipped,
        "parser_gaps":sum(c["layer"]=="parser" for c in snapshot["coverage"])}
    return {**report,"report_sha256":digest(report)}
