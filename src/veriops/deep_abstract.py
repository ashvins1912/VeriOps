"""Small bounded abstract interpreter for literal Python local domains.

Only unambiguous ordinary local assignments and simple integer comparisons.
No evaluation/import of target code, dynamic binding or unmodeled guard proof.
"""
import ast

def inspect(b,path,tree):
    from .deep_system import loc
    def location(n):return loc(b.project,b.revision,path,n.lineno,n.col_offset+1)
    def domain(n,env):
        if isinstance(n,ast.Name):return env.get(n.id)
        if isinstance(n,ast.Constant):
            if n.value is None:return ("Null",None,n)
            if type(n.value) is int and abs(n.value)<=10**12:return ("Integer",n.value,n)
        if isinstance(n,(ast.List,ast.Tuple)) and not n.elts:return ("EmptyArray",None,n)
        return None
    def predicate(n,env):
        if not isinstance(n,ast.Compare) or len(n.ops)!=1 or len(n.comparators)!=1:return None
        l,r=domain(n.left,env),domain(n.comparators[0],env)
        if not l or not r or l[0]!="Integer" or r[0]!="Integer":return None
        op=type(n.ops[0])
        if op not in {ast.Eq,ast.NotEq,ast.Lt,ast.LtE,ast.Gt,ast.GtE}:return None
        return l[1],r[1],op
    budget=1000
    def visit_expr(n,env):
        # Inspect only a small expression shape without arbitrary call effects.
        if isinstance(n,ast.BinOp) and isinstance(n.op,(ast.Div,ast.FloorDiv,ast.Mod)) and isinstance(n.right,ast.Name):
            l,r=domain(n.left,env),domain(n.right,env)
            if l and r and l[0]==r[0]=="Integer" and r[1]==0:
                b.finding("DSA_LOCAL_ZERO_DIVISOR",location(n),"Tracked integer local divisor is zero on this modeled straight-line path.",cwe="CWE-369",steps=[location(r[2]),location(n)])
        elif isinstance(n,ast.Subscript) and isinstance(n.value,ast.Name) and isinstance(n.slice,ast.Constant) and type(n.slice.value) is int:
            v=domain(n.value,env)
            if v and v[0]=="EmptyArray":
                b.finding("DSA_LOCAL_EMPTY_INDEX",location(n),"Tracked empty sequence is indexed on this modeled path.",steps=[location(v[2]),location(n)])
        elif isinstance(n,ast.Attribute) and isinstance(n.value,ast.Name):
            v=domain(n.value,env)
            if v and v[0]=="Null":
                b.finding("DSA_LOCAL_NULL_DEREFERENCE",location(n),"Tracked local is None at attribute access on this modeled path.",cwe="CWE-476",steps=[location(v[2]),location(n)])
    def block(stmts,env,depth=0):
        nonlocal budget
        if depth>8:return
        for s in stmts:
            budget-=1
            if budget<0:return
            if isinstance(s,ast.Assign) and len(s.targets)==1 and isinstance(s.targets[0],ast.Name):
                visit_expr(s.value,env)
                val=domain(s.value,env)
                if val:env[s.targets[0].id]=val
                elif isinstance(s.value,ast.Constant):env.pop(s.targets[0].id,None)
                else:return # unmodeled call, alias or possible exception
            elif isinstance(s,ast.If):
                pred=predicate(s.test,env)
                if pred is None:return
                try:
                    import z3
                    l,r,op=pred
                    lhs,rhs=z3.IntVal(l),z3.IntVal(r)
                    cond={ast.Eq:lambda:lhs==rhs,ast.NotEq:lambda:lhs!=rhs,ast.Lt:lambda:lhs<rhs,ast.LtE:lambda:lhs<=rhs,ast.Gt:lambda:lhs>rhs,ast.GtE:lambda:lhs>=rhs}[op]()
                    for expr,body in ((cond,s.body),(z3.Not(cond),s.orelse)):
                        solver=z3.Solver();solver.set(timeout=50);solver.add(expr)
                        result=solver.check()
                        if result==z3.sat:block(body,dict(env),depth+1)
                        elif result==z3.unsat and body:b.gap(path,"smt","local_integer_branch_unsat")
                        elif result==z3.unknown:b.gap(path,"smt","local_integer_branch_unknown")
                except (ImportError,AttributeError,RuntimeError):b.gap(path,"smt","local_integer_solver_unavailable")
                # No post-branch merge or fall-through assumptions.
                return
            elif isinstance(s,ast.Return):
                if s.value is not None:visit_expr(s.value,env)
                return
            elif isinstance(s,ast.Expr):
                visit_expr(s.value,env)
                if not isinstance(s.value,ast.Constant):return
            elif not isinstance(s,ast.Pass):return
    for fn in tree.body:
        if budget<=0:break
        if isinstance(fn,(ast.FunctionDef,ast.AsyncFunctionDef)) and not fn.decorator_list and not any(isinstance(n,(ast.Global,ast.Nonlocal)) for n in ast.walk(fn)):
            block(fn.body,{})
    if budget<=0:b.gap(path,"semantic","abstract_statement_budget_exceeded")
