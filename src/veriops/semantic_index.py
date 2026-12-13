"""Revision-bound structural index with conservative Python import resolution."""
import ast
from collections import defaultdict,deque
import hashlib
import re
from pathlib import PurePosixPath
from .tracked import tracked
from .projects import git,revision
from .analysis_context import analysis_scope,parse_source
from .security import redact_data

VERSION="semantic-v1"
def module_name(path):
    parts=list(PurePosixPath(path).with_suffix("").parts)
    if parts and parts[0]=="src":parts.pop(0)
    if parts and parts[-1]=="__init__":parts.pop()
    return ".".join(parts)

def index(root,ref=None,compiler_cache=None):
    ref=ref or revision(root)
    if re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}",ref):
        with analysis_scope(root,ref):
            return _index(root,ref,compiler_cache)
    return _index(root,ref,compiler_cache)

def _index(root,ref,compiler_cache=None):
    ref,items,skipped=tracked(root,ref,lambda p:p.endswith((".py",".java",".js",".jsx",".ts",".tsx")))
    modules=defaultdict(list);trees={};symbols=[];edges=set();calls=[];errors=[];hints=[];unresolved=0
    for path,source in items:
        if path.endswith(".py"):
            try:tree=parse_source(source)
            except (SyntaxError,ValueError,RecursionError):errors.append(path);continue
            if sum(1 for _ in ast.walk(tree))>20000:errors.append(path);continue
            trees[path]=tree;modules[module_name(path)].append(path)
        else:
            # Explicitly lexical, not Java/TypeScript compiler semantics.
            for m in re.finditer(r"\b(?:class|interface|record|function)\s+([A-Za-z_$][\w$]*)",source):
                if len(hints)<3000:hints.append({"file":path,"line":source.count("\n",0,m.start())+1,"name":m[1],"evidence":"lexical"})
    def resolve(name):
        matches=modules.get(name,[])
        return matches[0] if len(matches)==1 else None
    for path,tree in trees.items():
        bindings={};local={}
        rebound={x.id for n in tree.body if isinstance(n,(ast.Assign,ast.AnnAssign,ast.AugAssign)) for x in ast.walk(n) if isinstance(x,ast.Name) and isinstance(x.ctx,ast.Store)}
        for n in tree.body:
            if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef)):
                local.setdefault(n.name,[]).append(n)
                symbols.append({"file":path,"name":n.name,"line":n.lineno,"kind":"async_function" if isinstance(n,ast.AsyncFunctionDef) else "function"})
            elif isinstance(n,ast.ClassDef):
                symbols.append({"file":path,"name":n.name,"line":n.lineno,"kind":"class"})
            elif isinstance(n,ast.Import):
                for alias in n.names:
                    target=resolve(alias.name)
                    if target:
                        edges.add((path,target))
                        if alias.asname or "." not in alias.name:bindings[alias.asname or alias.name]=(target,None)
            elif isinstance(n,ast.ImportFrom):
                pkg=module_name(path).split(".")
                if not path.endswith("/__init__.py") and path!="__init__.py":pkg=pkg[:-1]
                if n.level and n.level>len(pkg)+1:continue
                prefix=".".join(pkg[:len(pkg)-n.level+1]) if n.level else ""
                mod=".".join(x for x in (prefix,n.module or "") if x)
                for alias in n.names:
                    target=resolve(mod)
                    if target and alias.name!="*":
                        edges.add((path,target));bindings[alias.asname or alias.name]=(target,alias.name)
                    sub=resolve(".".join(x for x in (mod,alias.name) if x))
                    if sub:edges.add((path,sub));bindings[alias.asname or alias.name]=(sub,None)
        for name,defs in local.items():
            if len(defs)!=1:continue
            fn=defs[0]
            # Ignore nested scopes, and shadowed names. Still not a full CFG.
            shadow={a.arg for a in ast.walk(fn.args) if isinstance(a,ast.arg)}
            shadow|={n.id for n in ast.walk(fn) if isinstance(n,ast.Name) and isinstance(n.ctx,ast.Store)}
            shadow|={a.asname or a.name.split(".")[0] for n in ast.walk(fn) if isinstance(n,(ast.Import,ast.ImportFrom)) for a in n.names}
            shadow|=rebound
            shadow|={n.name for n in ast.walk(fn) if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef)) and n is not fn}
            nodes=list(fn.body)
            while nodes:
                n=nodes.pop()
                if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef,ast.Lambda)):continue
                nodes.extend(ast.iter_child_nodes(n))
                if not isinstance(n,ast.Call):continue
                target=None
                if isinstance(n.func,ast.Name) and n.func.id not in shadow:
                    if n.func.id in local and len(local[n.func.id])==1:target=(path,n.func.id)
                    elif n.func.id in bindings:target=bindings[n.func.id]
                elif isinstance(n.func,ast.Attribute) and isinstance(n.func.value,ast.Name) and n.func.value.id not in shadow:
                    bound=bindings.get(n.func.value.id)
                    if bound and bound[1] is None:target=(bound[0],n.func.attr)
                if target and target[1] and any(isinstance(t,(ast.FunctionDef,ast.AsyncFunctionDef)) and t.name==target[1] for t in trees[target[0]].body) and sum(isinstance(t,(ast.FunctionDef,ast.AsyncFunctionDef)) and t.name==target[1] for t in trees[target[0]].body)==1:
                    if len(calls)<10000:calls.append({"file":path,"line":n.lineno,"caller":name,"target_file":target[0],"target_symbol":target[1],"evidence":"direct_static_candidate"})
                    else:unresolved+=1
                else:unresolved+=1
    from .compiler_index import compiler_index
    compiled=compiler_index(items,compiler_cache,str(root))
    edges.update((edge["from"],edge["to"]) for edge in compiled["dependencies"])
    return redact_data({"revision":ref,"version":VERSION,"compiler_index":compiled,"files":sorted(trees),"symbols":symbols[:10000],"lexical_symbols":hints,"imports":[{"from":a,"to":b} for a,b in sorted(edges)],"calls":calls,"unresolved_calls":unresolved,"parse_errors":errors,"skipped":skipped,"coverage":"Python direct top-level functions and imports plus optional explicit compiler-derived Java/TS imports; dynamic dispatch, runtime binding and full CFG/dataflow are not resolved."})

def affected(root,base,ref=None,indexer=None):
    if not isinstance(base,str) or not re.fullmatch(r"[a-f0-9]{40}",base):raise ValueError("Full base commit SHA required.")
    indexer=indexer or index
    current=indexer(root,ref);old=indexer(root,base)
    changed=set(git(root,"diff","--no-renames","--name-only","-z",base,current["revision"],"--").decode("utf-8",errors="replace").split("\0"))-{""}
    reverse=defaultdict(set)
    for edge in old["imports"]+current["imports"]:reverse[edge["to"]].add(edge["from"])
    closure=set(changed);queue=deque(sorted(changed))
    while queue:
        for dependent in sorted(reverse[queue.popleft()]-closure):
            closure.add(dependent);queue.append(dependent)
    tests=[p for p in sorted(closure) if re.search(r"(^|/)(?:tests?|e2e)/|(^|/)test_|\.spec\.|\.test\.",p)]
    return redact_data({"revision":current["revision"],"base":base,"changed":sorted(changed),"affected":sorted(closure),"suggested_tests":tests,"full_regression_required":True,"coverage":"Union of old and new conservative Python and optional compiler-derived import graphs; unresolved dependencies require full verification."})
