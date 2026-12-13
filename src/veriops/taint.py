"""Bounded same-module Python direct-call PHI analysis.

Conservative static review leads, not runtime exploitability or cross-service proof.
No arbitrary code execution. Dynamic dispatch, methods, imports and recursion are
outside the initial interprocedural coverage.
"""
import ast
from collections import deque

def trace_phi(tree,path,ident,sinks,safeguards):
    candidates=[n for n in tree.body if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef))]
    functions={n.name:n for n in candidates if sum(other.name==n.name for other in candidates)==1}
    if len(functions)>250:
        return []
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
            if isinstance(node.func,ast.Name) and name in functions and name not in stack and len(stack)<5:
                target=functions[name]
                positional=[a.arg for a in target.args.posonlyargs+target.args.args]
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
