"""Conservative static defect leads. Only a narrow deterministic fix is automatic."""
import ast
from .analysis_context import parse_source
import re
from .tracked import tracked
from .security import redact_data

def list_default(node):
    # Deliberately limited to one ordinary positional parameter, empty list
    # default, literal append, and return of the same list.
    if not isinstance(node,ast.FunctionDef) or node.decorator_list or node.args.posonlyargs or node.args.kwonlyargs or node.args.vararg or node.args.kwarg or len(node.args.args)!=1 or len(node.args.defaults)!=1:
        return None
    default=node.args.defaults[0];name=node.args.args[0].arg
    if not isinstance(default,ast.List) or default.elts or len(node.body)!=2:return None
    first,last=node.body
    if not isinstance(first,ast.Expr) or not isinstance(first.value,ast.Call) or not isinstance(last,ast.Return) or not isinstance(last.value,ast.Name) or last.value.id!=name:return None
    call=first.value
    if not isinstance(call.func,ast.Attribute) or call.func.attr!="append" or not isinstance(call.func.value,ast.Name) or call.func.value.id!=name or len(call.args)!=1 or call.keywords or not isinstance(call.args[0],ast.Constant) or type(call.args[0].value) not in {int,bool,type(None)}:return None
    if default.lineno!=node.lineno or first.lineno<=node.lineno or node.col_offset!=0:return None
    return name,default,first,call.args[0].value

def _lexical_code(source):
    # Preserve source coordinates. A lexical review is not a parser; mask
    # comments and quoted literals before matching executable-looking tokens.
    pattern = re.compile(r"""//[^\n]*|/\*[\s\S]*?(?:\*/|\Z)|\x22\x22\x22[\s\S]*?(?:\x22\x22\x22|\Z)|'(?:\\.|[^'\\])*'|\x22(?:\\.|[^\x22\\])*\x22|\x60(?:\\.|[^\x60\\])*\x60""")
    return pattern.sub(lambda m: "".join("\n" if c=="\n" else " " for c in m[0]), source)

def _loop_body_nodes(loop):
    # Exclude separately executed nested function/class/lambda bodies.
    stack=list(ast.iter_child_nodes(loop))
    while stack:
        node=stack.pop()
        if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef,ast.Lambda)):
            continue
        yield node
        stack.extend(ast.iter_child_nodes(node))

def _discarded_async_calls(tree):
    # Reuse the semantic index binding inventory. Abstain from shadowed,
    # decorated, rebound and dynamically imported function names.
    from .semantic_index import _module_bindings, _BindingWrites
    _,safe,wildcard=_module_bindings(tree)
    if wildcard:return
    names={n.name:n.lineno for n in tree.body if isinstance(n,ast.AsyncFunctionDef) and n.name in safe}
    global_writes={name for n in ast.walk(tree) if isinstance(n,ast.Global) for name in n.names}
    names={name:line for name,line in names.items() if name not in global_writes}
    def call_name(node):
        if isinstance(node,ast.Expr) and isinstance(node.value,ast.Call) and isinstance(node.value.func,ast.Name):
            return node.value.func.id
    for node in tree.body:
        name=call_name(node)
        if name in names and names[name]<node.lineno:yield node
        if not isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef)):continue
        writes=_BindingWrites()
        for child in node.body:writes.visit(child)
        shadow=set(writes.counts)|{a.arg for a in ast.walk(node.args) if isinstance(a,ast.arg)}
        # Only the current executable scope; comprehensions and nested
        # definitions can have different binding rules.
        stack=list(node.body)
        while stack:
            child=stack.pop()
            if isinstance(child,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef,ast.Lambda,ast.ListComp,ast.SetComp,ast.DictComp,ast.GeneratorExp)):continue
            name=call_name(child)
            if name in names and name not in shadow:yield child
            stack.extend(ast.iter_child_nodes(child))

def analyze_sources(items):
    hits=[]
    seen=set()
    def add(path,line,rule,description,auto=False,column=None):
        key=(path,line,column,rule,description,auto)
        if key in seen:return
        seen.add(key)
        hits.append({"file":path,"line":line,"rule_id":rule,"severity":"MEDIUM","remediation_principle":description,"automatic_candidate":auto,"column":column})
    for path,source in items:
        if path.lower().endswith(".sql"):
            from .sql_defects import review
            rows,_=review(path,source);hits.extend(rows)
        elif path.lower().endswith(".py"):
            try:tree=parse_source(source)
            except (SyntaxError,ValueError,RecursionError):continue
            for node in _discarded_async_calls(tree):
                add(path,node.lineno,"DEF-001","Discarded result of a same-module async function call; review missing await or task scheduling.",column=node.col_offset+1)
            for node in ast.walk(tree):
                if isinstance(node,ast.ExceptHandler) and len(node.body)==1 and isinstance(node.body[0],ast.Pass):
                    add(path,node.lineno,"DEF-001","Review swallowed exception and expected failure handling.")
                if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef)):
                    for default in (*node.args.defaults,*node.args.kw_defaults):
                        if isinstance(default,(ast.List,ast.Dict,ast.Set)):
                            add(path,default.lineno,"DEF-005","Mutable default persists across calls; establish intended isolation.",list_default(node) is not None)
                if isinstance(node,(ast.For,ast.AsyncFor,ast.While)):
                    for call in _loop_body_nodes(node):
                        if isinstance(call,ast.Call) and isinstance(call.func,ast.Attribute) and call.func.attr in {"execute","executemany","query","fetchone","fetchall"}:
                            add(path,call.lineno,"DEF-004","Review per-iteration database I/O and batching.",column=call.col_offset+1)
                if isinstance(node,ast.Expr) and isinstance(node.value,ast.Call) and isinstance(node.value.func,ast.Name) and node.value.func.id=="open":
                    add(path,node.lineno,"DEF-003","Discarded file handle; use a context manager.")
                if isinstance(node,ast.AsyncFunctionDef):
                    awaits=any(isinstance(n,ast.Await) for n in ast.walk(node))
                    globals_={name for n in ast.walk(node) if isinstance(n,ast.Global) for name in n.names}
                    if awaits and globals_ and any(isinstance(n,(ast.Assign,ast.AugAssign)) and any(isinstance(t,ast.Name) and t.id in globals_ for t in (n.targets if isinstance(n,ast.Assign) else [n.target])) for n in ast.walk(node)):
                        add(path,node.lineno,"DEF-005","Async function mutates global state and suspends; review synchronization and reentrancy.")
                if isinstance(node,ast.Attribute) and isinstance(node.value,ast.Constant) and node.value.value is None:
                    add(path,node.lineno,"DEF-002","Attribute access on a literal None.")
        elif path.lower().endswith((".js",".ts",".jsx",".tsx",".java",".mjs",".cjs")):
            code=_lexical_code(source)
            for pattern,rule,message in [(r"\bcatch\s*\([^)]*\)\s*\{\s*\}","DEF-001","Review empty catch block."),(r"\bnull\s*\.\s*[A-Za-z_]","DEF-002","Review literal null dereference.")]:
                for match in re.finditer(pattern,code):add(path,source.count("\n",0,match.start())+1,rule,message,column=match.start()-source.rfind("\n",0,match.start()))
    return redact_data(sorted(hits,key=lambda f:(f['file'],f['line'],f['column'] or 0,f['rule_id'],f['remediation_principle'])))

def defect_audit(root,ref=None):
    ref,items,skipped=tracked(root,ref,lambda p:p.lower().endswith((".py",".js",".ts",".jsx",".tsx",".java",".mjs",".cjs",".sql")))
    parse_errors=[]
    evaluated=[]
    unsupported=[];sql_gaps=[];sql_files=0
    for path,source in items:
        if path.lower().endswith(".sql"):
            from .sql_defects import review
            _,gaps=review(path,source);sql_gaps.extend(gaps);sql_files+=1
        if path.endswith(".py"):
            try:parse_source(source)
            except (SyntaxError,ValueError,RecursionError):
                parse_errors.append({"file":path,"reason":"Python source could not be parsed"})
                continue
        evaluated.append((path,source))
    from .unified_findings import defect_target
    findings=analyze_sources(evaluated)
    from .sql_defects import RULES as SQL_RULES
    by_path=dict(evaluated)
    for row in findings:
        if row["automatic_candidate"] and row["file"] in by_path:
            row["remediation_target"]=defect_target(ref,row,by_path[row["file"]])
    return {"revision":ref,"findings":findings,"skipped":skipped,
            "coverage_details":{"evaluated_files":len(evaluated),"parse_errors":parse_errors,
                "unsupported_files":unsupported,"sql_unresolved_statements":sql_gaps,"sql_files_reviewed":sql_files,"sql_rule_ids":sorted(SQL_RULES),"skipped_files":skipped,
                "all_selected_sources_evaluated":not bool(skipped or parse_errors or unsupported or sql_gaps)},
            "coverage":"Bounded AST and lexical review leads including SQL statement rules; no dialect-wide parser or whole-program control-flow proof. Automatic repair limited to a specific Python mutable-list-default pattern."}
