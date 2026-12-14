"""Bounded same-module Python direct-call PHI analysis.

Conservative static review leads, not runtime exploitability or cross-service proof.
No arbitrary code execution. Dynamic dispatch, methods, imports and recursion are
outside the initial interprocedural coverage.
"""
import ast
from collections import deque

def trace_phi(tree,path,ident,sinks,safeguards):
    # Use the same conservative module binding inventory as semantic-index.
    # A rebound/decorated/wildcard-imported function is not a resolved callee.
    from .semantic_index import _module_bindings,_BindingWrites
    from collections import Counter
    candidates=[n for n in tree.body if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef))]
    counts=Counter(n.name for n in candidates)
    # Decorated endpoints can still seed a review lead. Only resolved targets
    # must satisfy the stricter binding inventory.
    functions={n.name:n for n in candidates if counts[n.name]==1}
    _,resolved_names,_=_module_bindings(tree)
    resolved_functions={name:functions[name] for name in resolved_names if name in functions}
    if len(functions)>250:
        return []
    shadows={}
    for name,fn in functions.items():
        writes=_BindingWrites()
        for stmt in fn.body:writes.visit(stmt)
        shadows[name]=set(writes.counts)|{a.arg for a in ast.walk(fn.args) if isinstance(a,ast.arg)}|{n for node in ast.walk(fn) if isinstance(node,(ast.Global,ast.Nonlocal)) for n in node.names}
    def names(fn):
        return [a.arg for a in fn.args.posonlyargs+fn.args.args+fn.args.kwonlyargs]
    def call_name(node):
        return node.id if isinstance(node,ast.Name) else node.attr if isinstance(node,ast.Attribute) else ""
    def local_nodes(fn):
        stack=list(reversed(fn.body))
        while stack:
            node=stack.pop()
            if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef,ast.Lambda)):
                continue
            yield node
            stack.extend(reversed(list(ast.iter_child_nodes(node))))
    def origin(line,message):
        return {"file":path,"line":line,"message":message}
    queue=deque()
    for fn in functions.values():
        for name in names(fn):
            if ident.search(name):
                queue.append((fn,{name:[origin(fn.lineno,"Sensitive-named function input")]},(fn.name,)))
    results={};visited=set();states=0
    while queue and states<500:
        fn,env,stack=queue.popleft();states+=1
        state=(fn.name,tuple(sorted(env)),stack)
        if state in visited:
            continue
        visited.add(state)
        def taint(node):
            if isinstance(node,ast.Call) and call_name(node.func) in safeguards:
                return None
            if isinstance(node,ast.Name):
                return env.get(node.id)
            for child in ast.iter_child_nodes(node):
                chain=taint(child)
                if chain:
                    return chain
            return None
        nodes=list(local_nodes(fn))
        # Bounded, path-insensitive local alias propagation.
        for _ in range(4):
            changed=False
            for node in nodes:
                if isinstance(node,(ast.Assign,ast.AnnAssign,ast.NamedExpr)) and node.value is not None:
                    chain=taint(node.value)
                    if chain:
                        targets=node.targets if isinstance(node,ast.Assign) else [node.target]
                        for target in targets:
                            if isinstance(target,ast.Name) and target.id not in env:
                                env[target.id]=chain
                                changed=True
            if not changed:
                break
        for node in nodes:
            if not isinstance(node,ast.Call):
                continue
            name=call_name(node.func)
            if name in sinks:
                chain=next((chain for arg in [*node.args,*(kw.value for kw in node.keywords)] if (chain:=taint(arg))),None)
                if chain and len(stack)>1:
                    signature=ast.dump(node,include_attributes=False)
                    results.setdefault((node.lineno,signature),{"line":node.lineno,"signature":signature,"description":name+"(<sensitive identifier via direct call>)","taint_chain":[*chain,origin(node.lineno,"Potential logging sink")]})
            if isinstance(node.func,ast.Name) and name in resolved_functions and name not in shadows[fn.name] and name not in stack and len(stack)<5:
                # Unsupported unpacking or ambiguous argument binding must
                # never generate a purported direct-call evidence chain.
                if any(isinstance(arg,ast.Starred) for arg in node.args) or any(kw.arg is None for kw in node.keywords):continue
                target=resolved_functions[name]
                positional=[a.arg for a in target.args.posonlyargs+target.args.args]
                keyword_names={a.arg for a in target.args.args+target.args.kwonlyargs}
                kwargs=[kw.arg for kw in node.keywords]
                if len(node.args)>len(positional) or len(set(kwargs))!=len(kwargs) or not set(kwargs)<=keyword_names or set(positional[:len(node.args)])&set(kwargs):continue
                supplied=set(positional[:len(node.args)])|set(kwargs)
                required=set(positional[:len(positional)-len(target.args.defaults)])|{a.arg for a,d in zip(target.args.kwonlyargs,target.args.kw_defaults) if d is None}
                if not required<=supplied:continue
                mapped={}
                for argument,parameter in zip(node.args,positional):
                    chain=taint(argument)
                    if chain:
                        mapped[parameter]=[*chain,origin(node.lineno,"Sensitive argument passed to "+name)]
                for kw in node.keywords:
                    if kw.arg in names(target):
                        chain=taint(kw.value)
                        if chain:
                            mapped[kw.arg]=[*chain,origin(node.lineno,"Sensitive argument passed to "+name)]
                if mapped:
                    queue.append((target,mapped,(*stack,name)))
    return list(results.values())


def trace_cross_module_phi(sources, ident, sinks):
    """Bounded straight-line direct-call review across uniquely named modules.

    Only explicitly imported top-level synchronous functions, simple positional
    and keyword bindings, plain aliases and named inputs are modeled. Dynamic
    dispatch, package initialization, return values and arbitrary expressions
    remain unsupported. A lexical sink is a review lead, not runtime proof.
    """
    from collections import defaultdict
    from .semantic_index import module_name, _module_bindings, _BindingWrites
    from .analysis_context import parse_source
    from .security import redact_data

    result={"findings":[],"complete_for_supported_scope":True,"unresolved":0}
    items=[(p,s) for p,s in sources if p.endswith(".py")]
    if len(items)<2:return result
    if len(items)>128 or sum(len(s.encode("utf-8")) for _,s in items)>2*1024*1024:
        return {**result,"complete_for_supported_scope":False,"unresolved":1}
    modules=defaultdict(list);trees={};bindings={};functions={};imports={}
    def unresolved():
        result["complete_for_supported_scope"]=False
        result["unresolved"]+=1
    for path,source in items:
        if path in trees:
            return {**result,"complete_for_supported_scope":False,"unresolved":1}
        try:
            tree=parse_source(source)
            if sum(1 for _ in ast.walk(tree))>5000:raise ValueError("AST budget")
        except (SyntaxError,ValueError,RecursionError):
            unresolved();continue
        trees[path]=tree;modules[module_name(path)].append(path)
        writes,safe,wildcard=_module_bindings(tree)
        bindings[path]=(writes,safe,wildcard)
        for fn in tree.body:
            if isinstance(fn,ast.FunctionDef) and writes[fn.name]==1 and not wildcard:
                functions[(path,fn.name)]=fn
    if len(functions)>500:
        return {**result,"complete_for_supported_scope":False,"unresolved":1}
    for path,tree in trees.items():
        writes,safe,wildcard=bindings[path]
        names={}
        if not wildcard:
            for node in tree.body:
                if not isinstance(node,ast.ImportFrom) or node.level or not node.module:continue
                candidates=modules.get(node.module,[])
                if len(candidates)!=1:continue
                target=candidates[0]
                for alias in node.names:
                    name=alias.asname or alias.name
                    if writes[name]!=1 or alias.name not in bindings[target][1]:continue
                    if modules.get(node.module+"."+alias.name):continue
                    if (target,alias.name) in functions:names[name]=(target,alias.name)
        imports[path]=names
    shadows={}
    for key,fn in functions.items():
        writes=_BindingWrites()
        for stmt in fn.body:writes.visit(stmt)
        shadows[key]=set(writes.counts)|{a.arg for a in ast.walk(fn.args) if isinstance(a,ast.arg)}
        shadows[key]|={name for n in ast.walk(fn) if isinstance(n,(ast.Global,ast.Nonlocal)) for name in n.names}
    def mark(path,line,message):
        return {"file":path,"line":line,"message":message}
    def arguments(fn):
        return fn.args.posonlyargs+fn.args.args+fn.args.kwonlyargs
    queue=deque()
    for key,fn in sorted(functions.items()):
        env={a.arg:[mark(key[0],fn.lineno,"Sensitive-named function input")] for a in arguments(fn) if ident.search(a.arg)}
        if env:queue.append((key,env,(key,)))
    seen=set();findings={};states=0
    while queue:
        if states>=500:
            unresolved();break
        key,env,stack=queue.popleft();states+=1
        path,name=key;fn=functions[key]
        state=(key,tuple(sorted(env)),stack)
        if state in seen:continue
        seen.add(state)
        env=dict(env)
        for stmt in fn.body:
            # Only straight-line statements; never assume branches execute or
            # carry taint through an unsupported transformation.
            if isinstance(stmt,ast.Expr) and isinstance(stmt.value,ast.Constant) and isinstance(stmt.value.value,str):continue
            if isinstance(stmt,ast.Return):break
            if isinstance(stmt,(ast.Assign,ast.AnnAssign)):
                targets=stmt.targets if isinstance(stmt,ast.Assign) else [stmt.target]
                if not all(isinstance(t,ast.Name) for t in targets):
                    unresolved();break
                if stmt.value is None:continue
                if not isinstance(stmt.value,(ast.Name,ast.Constant)):
                    unresolved();break
                chain=env.get(stmt.value.id) if isinstance(stmt.value,ast.Name) else None
                for target in targets:
                    if chain:env[target.id]=chain
                    else:env.pop(target.id,None)
                continue
            if not isinstance(stmt,ast.Expr) or not isinstance(stmt.value,ast.Call):
                unresolved();break
            call=stmt.value
            if any(not isinstance(a,(ast.Name,ast.Constant)) for a in [*call.args,*(kw.value for kw in call.keywords)]) or any(kw.arg is None for kw in call.keywords):
                unresolved();break
            if not isinstance(call.func,(ast.Name,ast.Attribute)):
                unresolved();break
            called=call.func.id if isinstance(call.func,ast.Name) else call.func.attr
            if called in sinks and any(frame[0]!=path for frame in stack):
                chain=next((env[a.id] for a in [*call.args,*(kw.value for kw in call.keywords)] if isinstance(a,ast.Name) and a.id in env),None)
                if chain:
                    signature=ast.dump(call,include_attributes=False)
                    findings.setdefault((path,call.lineno,signature),{"file":path,"line":call.lineno,"signature":signature,"description":called+"(<sensitive identifier via cross-module direct call>)","taint_chain":[*chain,mark(path,call.lineno,"Potential logging sink")]})
            if not isinstance(call.func,ast.Name) or called in shadows[key]:
                if called not in sinks:unresolved()
                continue
            target=imports[path].get(called)
            if target is None and called in bindings[path][1]:
                target=(path,called)
            if target is None or target not in functions:
                if called not in sinks:unresolved()
                continue
            if target in stack or len(stack)>=5:
                unresolved();continue
            callee=functions[target];args=callee.args
            positional=[a.arg for a in args.posonlyargs+args.args]
            keywords={a.arg for a in args.args+args.kwonlyargs}
            supplied_keywords=[kw.arg for kw in call.keywords]
            if args.vararg or args.kwarg or len(call.args)>len(positional) or len(set(supplied_keywords))!=len(supplied_keywords) or not set(supplied_keywords)<=keywords or set(positional[:len(call.args)])&set(supplied_keywords):
                unresolved();continue
            required=set(positional[:len(positional)-len(args.defaults)])|{a.arg for a,d in zip(args.kwonlyargs,args.kw_defaults) if d is None}
            if not required<=(set(positional[:len(call.args)])|set(supplied_keywords)):
                unresolved();continue
            mapped={}
            for parameter,value in [*zip(positional,call.args),*((kw.arg,kw.value) for kw in call.keywords)]:
                if isinstance(value,ast.Name) and value.id in env:
                    mapped[parameter]=[*env[value.id],mark(path,call.lineno,"Sensitive argument passed to "+called)]
            if mapped:queue.append((target,mapped,(*stack,target)))
    result["findings"]=redact_data(list(findings.values()))
    # Even a completed bounded traversal does not prove absence of arbitrary
    # cross-module paths or real runtime module bindings.
    return result
