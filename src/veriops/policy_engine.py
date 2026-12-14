"""Declarative static policy leads. No repository code is executed; not a HIPAA certification."""
import ast
from .analysis_context import parse_source
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import subprocess
from contextvars import ContextVar
from contextlib import contextmanager

import yaml

DEFAULT_PACKS=("hipaa_phi","tenant_isolation","change_guardrails","ai_security")
KINDS={"phi_sink","tenant_query","tenant_route","frontend_import","hardcoded_secret","internal_url","ai_prompt","ai_output","ai_tool","ai_secret","ai_rag","crypto_review"}
SEVERITIES={"BLOCKER","HIGH","MEDIUM"}
EXT={".py",".js",".jsx",".mjs",".cjs",".ts",".tsx",".java",".sql"}
EXCLUDE={".git",".veriops",".venv","venv","node_modules","vendor","target","build","dist","__pycache__","tests","test","e2e","integration","fixtures"}
MAX_FILES=1500
MAX_FILE=262144
MAX_BYTES=20*1024*1024

_scope=ContextVar("veriops_policy_scope",default=None)

def gate_packs(selection=None):
    if selection is not None and (not isinstance(selection,(tuple,list)) or any(not isinstance(p,str) or p not in (*DEFAULT_PACKS,*OPTIONAL_PACKS) for p in selection)):
        raise ValueError("Select installed policy packs.")
    return list(dict.fromkeys([*DEFAULT_PACKS,*(selection or [])]))

@contextmanager
def policy_scope(selection):
    token=_scope.set(gate_packs(selection))
    try:
        yield
    finally:
        _scope.reset(token)

def load_packs(selection=None, directory=None):
    names=(_scope.get() or DEFAULT_PACKS) if selection is None else (selection.split(",") if isinstance(selection,str) else selection)
    directory=Path(directory) if directory else Path(__file__).parent/"policies"
    result=[]
    ids=set()
    for name in names:
        if not isinstance(name,str) or not re.fullmatch(r"[a-z][a-z0-9_]{0,63}",name):
            raise ValueError("Invalid policy pack name.")
        path=directory/(name+".yaml")
        if path.stat().st_size>65536:
            raise ValueError("Policy pack too large.")
        data=yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(data,dict) or data.get("version")!=1 or data.get("name")!=name or not isinstance(data.get("rules"),list):
            raise ValueError("Invalid policy schema.")
        for rule in data["rules"]:
            if not isinstance(rule,dict) or set(rule)-{"id","kind","severity","identifiers","sinks","safeguards","principle"}:
                raise ValueError("Unknown policy fields.")
            if not isinstance(rule.get("id"),str) or not re.fullmatch(r"[A-Z][A-Z0-9_-]{1,63}",rule["id"]) or rule["id"] in ids or rule.get("kind") not in KINDS or rule.get("severity") not in SEVERITIES or not isinstance(rule.get("principle"),str) or not rule["principle"].strip():
                raise ValueError("Invalid or duplicate policy rule.")
            for field in ("identifiers","sinks","safeguards"):
                values=rule.get(field,[])
                if not isinstance(values,list) or len(values)>100 or any(not isinstance(v,str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*",v) for v in values):
                    raise ValueError("Policy identifiers must be bounded tokens.")
            if rule["kind"] in {"phi_sink","tenant_query","tenant_route","hardcoded_secret"} and not rule.get("identifiers"):
                raise ValueError("Rule requires identifiers.")
            if rule["kind"]=="phi_sink" and not rule.get("sinks"):
                raise ValueError("PHI rule requires sinks.")
            ids.add(rule["id"])
            result.append({**rule,"pack":name})
    return result

OPTIONAL_PACKS=("dpdp_india","gdpr_privacy","pci_dss","fintech_integrity","owasp_llm_2026","pqc_and_zero_trust")

def pack_catalog():
    return [{"name":name,"rule_count":len(load_packs(name))} for name in (*DEFAULT_PACKS,*OPTIONAL_PACKS)]

def eligible(path):
    p=Path(path)
    return p.suffix.lower() in EXT and not set(p.parts)&EXCLUDE and not p.name.startswith("test_") and not re.search(r"\.(?:test|spec)\.",p.name)

def token_pattern(values):
    return re.compile(r"(?<![A-Za-z0-9_])(?:"+ "|".join(re.escape(v) for v in values)+r")(?![A-Za-z0-9_])",re.I) if values else re.compile(r"(?!)")

def call_name(node):
    return node.id if isinstance(node,ast.Name) else node.attr if isinstance(node,ast.Attribute) else ""

def phi_python(tree,rule,emit):
    ident=token_pattern(rule["identifiers"])
    safeguards=set(rule.get("safeguards",[]))
    sinks=set(rule["sinks"])
    def refs(node,tainted):
        if isinstance(node,ast.Call) and call_name(node.func) in safeguards:
            return False
        if isinstance(node,ast.Name):
            return node.id in tainted or bool(ident.search(node.id))
        if isinstance(node,ast.Attribute) and ident.search(node.attr):
            return True
        if isinstance(node,ast.Subscript) and isinstance(node.slice,ast.Constant) and isinstance(node.slice.value,str) and ident.search(node.slice.value):
            return True
        return any(refs(c,tainted) for c in ast.iter_child_nodes(node))
    # Inspect module and each function independently, excluding nested definitions.
    scopes=[tree]+[n for n in ast.walk(tree) if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef))]
    def nodes(scope):
        stack=list(reversed(list(ast.iter_child_nodes(scope))))
        while stack:
            n=stack.pop()
            if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef,ast.Lambda)):
                continue
            yield n
            stack.extend(reversed(list(ast.iter_child_nodes(n))))
    for scope in scopes:
        items=list(nodes(scope))
        tainted=set()
        for _ in range(8):
            prev=len(tainted)
            for n in items:
                if isinstance(n,(ast.Assign,ast.AnnAssign,ast.NamedExpr)) and n.value is not None and refs(n.value,tainted):
                    targets=n.targets if isinstance(n,ast.Assign) else [n.target]
                    tainted.update(t.id for x in targets for t in ast.walk(x) if isinstance(t,ast.Name) and isinstance(t.ctx,ast.Store))
            if len(tainted)==prev:
                break
        for n in items:
            if isinstance(n,ast.Call) and call_name(n.func) in sinks and any(refs(a,tainted) for a in [*n.args,*(k.value for k in n.keywords)]):
                if rule["id"]=="PHI_STORAGE" and call_name(n.func) in {"execute","executemany","query"} and n.args and isinstance(n.args[0],ast.Constant) and isinstance(n.args[0].value,str) and not re.match(r"\s*(?:insert|update|replace)\b",n.args[0].value,re.I):
                    continue
                emit(n.lineno,call_name(n.func)+"(<sensitive identifier>)",ast.dump(n,include_attributes=False))

def sql_unscoped(sql,scope):
    # Scope must be a predicate, not a comment, SELECT column, or ORDER BY token.
    sql=re.sub(r"/\*[\s\S]*?\*/|--[^\n]*"," ",sql)
    sql=re.sub(r"'(?:''|[^'])*'","''",sql)
    if not re.match(r"\s*(?:select|update|delete)\b",sql,re.I):
        return False
    if re.match(r"\s*select\b",sql,re.I) and not re.search(r"\bfrom\b",sql,re.I):
        return False
    where=re.search(r"\bwhere\b(.*)",sql,re.I|re.S)
    if not where:
        return True
    predicate=re.split(r"\b(?:order\s+by|group\s+by|limit|offset|returning|having|union)\b",where[1],maxsplit=1,flags=re.I)[0]
    return not re.search(r"(?:"+scope.pattern+r")\s*[\x22\x60]?\s*(?:=(?!=)|in\s*\()",predicate,re.I)

def masked_code(source):
    """Preserve offsets, code identifiers and bracket keys; mask comments/literal text."""
    pattern=re.compile(r"//[^\n]*|/\*[\s\S]*?\*/|'(?:\\.|[^'\\])*'|\x22(?:\\.|[^\x22\\])*\x22|\x60(?:\\.|[^\x60\\])*\x60")
    def blank(value):
        return "".join("\n" if c=="\n" else " " for c in value)
    def replacement(m):
        raw=m[0]
        if raw[0] in {"'",'"'} and source[:m.start()].rstrip().endswith("[") and source[m.end():].lstrip().startswith("]"):
            return raw
        if raw.startswith(chr(96)):
            result=list(blank(raw))
            for expr in re.finditer(r"\$\{([^{}]*)\}",raw):
                result[expr.start(1):expr.end(1)]=list(expr[1])
            return "".join(result)
        return blank(raw)
    return pattern.sub(replacement,source)

def phi_nonpython(source,rule,emit):
    code=masked_code(source)
    ident=token_pattern(rule["identifiers"])
    safeguards=rule.get("safeguards",[])
    def unsafe(args):
        if safeguards:
            args=re.sub(r"\b(?:"+"|".join(re.escape(s) for s in safeguards)+r")\s*\([^()]*\)","",args)
        return bool(ident.search(args) or token_pattern(aliases).search(args))
    aliases=set()
    assignments=list(re.finditer(r"\b([A-Za-z_$][\w$]*)\s*=(?!=)\s*([^\n;]+)",code))
    for _ in range(8):
        previous=len(aliases)
        for assignment in assignments:
            if unsafe(assignment[2]):
                aliases.add(assignment[1])
        if len(aliases)==previous:
            break
    sinks="|".join(re.escape(s) for s in rule["sinks"])
    for match in re.finditer(r"(?<![\w$])("+sinks+r")\s*\(",code):
        end=match.end();depth=1
        while end<len(code) and end-match.end()<8192 and depth:
            depth+=(code[end]=="(")-(code[end]==")")
            end+=1
        if depth:
            continue
        if rule["id"]=="PHI_STORAGE" and match[1] in {"execute","executemany","query"} and not re.search(r"\b(?:insert|update|replace)\b",source[match.end():end],re.I):
            continue
        if unsafe(code[match.end():end-1]):
            emit(code.count("\n",0,match.start())+1,match[1]+"(<sensitive identifier>)",code[match.start():end].strip())

def evaluate(sources,rules):
    hits=[]
    for path,source in sources:
        if not eligible(path):
            continue
        suffix=Path(path).suffix.lower()
        tree=None
        if suffix==".py":
            try:
                tree=parse_source(source)
            except (SyntaxError,ValueError,RecursionError):
                continue
        frontend=bool(set(Path(path).parts)&{"frontend","client","web","ui"})
        # Preserve line numbers while removing comments (heuristic for non-Python).
        lines=source.splitlines()
        if suffix!=".py":
            cleaned=re.sub(r"/\*[\s\S]*?\*/",lambda m:"\n"*m[0].count("\n"),source)
            lines=cleaned.splitlines()
        for rule in rules:
            seen=set()
            def emit(line,description,signature,chain=None):
                key=(line,signature)
                if key in seen:
                    return
                seen.add(key)
                # Evidence is a generated structural description; never copy literal values.
                fingerprint=hashlib.sha256(json.dumps([path,rule["id"],signature],ensure_ascii=True).encode()).hexdigest()
                hits.append({"rule_id":rule["id"],"severity":rule["severity"],"file":path,"line":line,"evidence_snippet":description,"remediation_principle":rule["principle"],"fingerprint":fingerprint,**({"taint_chain":chain} if chain else {})})
            kind=rule["kind"]
            ident=token_pattern(rule.get("identifiers",[]))
            if kind=="crypto_review":
                from .crypto_policy import evaluate_crypto
                evaluate_crypto(source,tree,emit)
                continue
            if kind.startswith("ai_"):
                from .ai_policy import evaluate_ai
                evaluate_ai(source,tree,rule,emit,phi_python,phi_nonpython,masked_code)
                continue
            if kind=="phi_sink":
                if tree is not None:
                    phi_python(tree,rule,emit)
                    if rule["id"]=="PHI_LOG":
                        from .taint import trace_phi
                        for flow in trace_phi(tree,path,ident,set(rule["sinks"]),set(rule.get("safeguards",[]))):
                            existing=next((h for h in hits if h["file"]==path and h["rule_id"]==rule["id"] and h["line"]==flow["line"]),None)
                            if existing:
                                existing.setdefault("taint_chain",flow["taint_chain"])
                            else:
                                emit(flow["line"],flow["description"],flow["signature"],flow["taint_chain"])
                elif suffix!=".sql":
                    phi_nonpython(source,rule,emit)
                continue
            if tree is not None and kind=="tenant_query":
                for n in ast.walk(tree):
                    if isinstance(n,ast.Call):
                        name=call_name(n.func)
                        if name in {"execute","executemany"} and n.args and isinstance(n.args[0],ast.Constant) and isinstance(n.args[0].value,str) and sql_unscoped(n.args[0].value,ident):
                            emit(n.lineno,"SQL data access without recognized scope predicate",ast.dump(n,include_attributes=False))
                        if name in {"filter","filter_by","find","find_one"} and not ident.search(ast.unparse(n)):
                            emit(n.lineno,"ORM access without recognized scope predicate",ast.dump(n,include_attributes=False))
                continue
            if tree is not None and kind=="tenant_route":
                for n in ast.walk(tree):
                    if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef)) and any(isinstance(d,ast.Call) and call_name(d.func) in {"route","get","post","put","delete","patch"} for d in n.decorator_list) and not ident.search(ast.unparse(n)):
                        emit(n.lineno,"Route without recognized principal/scope",ast.dump(n,include_attributes=False))
                continue
            aliases=set()
            for no,line in enumerate(lines,1):
                s=line.strip()
                if not s or s.startswith(("#","//","--","*")):
                    continue
                if kind=="tenant_query":
                    sql=re.search(r"\b(?:SELECT|UPDATE|DELETE)\b.*",s,re.I)
                    if sql and (suffix==".sql" or re.search(r"\b(?:execute|query|@Query)\s*\(",s)) and sql_unscoped(sql[0],ident):
                        emit(no,"SQL data access without recognized scope predicate",s)
                    orm=re.search(r"\.(?:filter|filterBy|find|findOne|findById)\s*\((.*)",s)
                    if orm and not ident.search(orm[1]):
                        emit(no,"ORM access without recognized scope predicate",s)
                elif kind=="tenant_route":
                    if re.search(r"(?:\b(?:app|router|server)\.(?:get|post|put|delete|patch)\s*\(|@(?:Get|Post|Put|Delete|Patch)Mapping)",s) and not ident.search(" ".join(lines[no-1:no+5])):
                        emit(no,"Route without recognized principal/scope",s)
                elif kind=="frontend_import" and frontend:
                    if re.search(r"\b(?:import|from|require)\b",s) and re.search(r"(?:^|[/'\".])(?:backend|server|database|db)(?:[/'\".]|$)",s,re.I):
                        emit(no,"Frontend imports a backend/database module",s)
                elif kind=="hardcoded_secret":
                    m=re.search(r"\b([A-Za-z_][\w]*)\s*[:=]\s*(['\"])([^'\"]+)\2",s)
                    if m and ident.fullmatch(m[1]):
                        emit(no,"Credential-like identifier assigned a literal [redacted]",s)
                elif kind=="internal_url" and frontend:
                    if re.search(r"https?://(?:localhost|127\.0\.0\.1|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|[a-z0-9.-]+\.(?:internal|local|svc|cluster\.local))(?=[:/'\"\s]|$)",s,re.I):
                        emit(no,"Internal endpoint literal [redacted]",s)
    # The cross-module pass is independent of individual file parsing.
    # Keep its bounded static review leads separate from runtime claims.
    for rule in rules:
        if rule["id"]!="PHI_LOG" or rule["kind"]!="phi_sink":continue
        from .taint import trace_cross_module_phi
        report=trace_cross_module_phi([(p,s) for p,s in sources if eligible(p)],token_pattern(rule["identifiers"]),set(rule["sinks"]))
        existing={(h["file"],h["line"]):h for h in hits if h["rule_id"]==rule["id"]}
        for flow in report["findings"]:
            key=(flow["file"],flow["line"])
            if key in existing:
                existing[key].setdefault("taint_chain",flow["taint_chain"])
                continue
            fingerprint=hashlib.sha256(json.dumps([flow["file"],rule["id"],flow["signature"]],ensure_ascii=True).encode()).hexdigest()
            row={"rule_id":rule["id"],"severity":rule["severity"],"file":flow["file"],"line":flow["line"],"evidence_snippet":flow["description"],"remediation_principle":rule["principle"],"fingerprint":fingerprint,"taint_chain":flow["taint_chain"]}
            hits.append(row);existing[key]=row
    return sorted(hits,key=lambda h:(h["file"],h["line"],h["rule_id"]))

def new_high(before,after):
    old=Counter(v["fingerprint"] for v in before if v["severity"] in {"HIGH","BLOCKER"})
    result=[]
    for v in after:
        if v["severity"] not in {"HIGH","BLOCKER"}:
            continue
        if old[v["fingerprint"]]:
            old[v["fingerprint"]]-=1
        else:
            result.append(v)
    return result

def tracked_sources(root):
    """Read tracked index paths in a trusted checkout, including staged candidate files."""
    root=Path(root).resolve()
    output=subprocess.check_output(["git","-C",str(root),"ls-files","-z","--stage"],timeout=30)
    sources=[]; total=skipped=0
    for entry in output.split(b"\0"):
        if not entry:
            continue
        meta,raw=entry.split(b"\t",1)
        mode,_,stage=meta.split()
        name=raw.decode("utf-8",errors="strict")
        if mode not in {b"100644",b"100755"} or stage!=b"0" or not eligible(name):
            continue
        path=root/name
        if not path.resolve().is_relative_to(root) or path.is_symlink() or not path.is_file():
            skipped+=1
            continue
        size=path.stat().st_size
        if size>MAX_FILE or len(sources)>=MAX_FILES or total+size>MAX_BYTES:
            skipped+=1
            continue
        data=path.read_bytes()
        if b"\0" in data:
            skipped+=1
            continue
        total+=len(data)
        sources.append((name,data.decode("utf-8",errors="replace")))
    return sources,skipped

def inspect_checkout(root,rules=None):
    sources,skipped=tracked_sources(root)
    errors=[]
    for path,src in sources:
        if Path(path).suffix==".py":
            try:
                ast.parse(src)
            except (SyntaxError,ValueError,RecursionError):
                errors.append(path)
    return {"policy_violations":evaluate(sources,rules if rules is not None else load_packs()),"policy_skipped_files":skipped,"policy_parse_errors":errors}
