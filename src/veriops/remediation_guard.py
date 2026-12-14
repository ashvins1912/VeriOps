"""Independent structural gate for the currently supported scoped Python repair."""
import ast
import hashlib
import io
import tokenize
from .defect_analyzer import list_default
from .security import redact_secrets

def verify_scoped(before,after):
    def reject(reason):
        return {"allowed":False,"reason":reason,"coverage":"Scoped mutable-list default repair only."}
    if not isinstance(before,str) or not isinstance(after,str) or max(len(before),len(after))>262144:
        return reject("source_budget")
    if redact_secrets(after)!=after:return reject("sensitive_source")
    try:
        if any(token.type==tokenize.COMMENT for source in (before,after) for token in tokenize.generate_tokens(io.StringIO(source).readline)):
            return reject("comments_outside_scoped_recipe")
        old=ast.parse(before);new=ast.parse(after)
        if len(old.body)!=1:return reject("unsupported_scope")
        fn=old.body[0];pattern=list_default(fn)
        if not pattern:return reject("unsupported_scope")
        name,_,_,_=pattern
        sentinel="_veriops_missing"
        if sentinel in {name,fn.name} or fn.name=="object":return reject("ambiguous_binding")
        actual=ast.dump(new,include_attributes=False)
        for statement in (f"if {name} is {sentinel}:\n    {name} = []",f"{name} = [] if {name} is {sentinel} else {name}"):
            expected=ast.parse(before);target=expected.body[0]
            target.args.defaults[0]=ast.Name(id=sentinel,ctx=ast.Load())
            target.body.insert(0,ast.parse(statement).body[0])
            expected.body.insert(0,ast.parse(sentinel+" = object()").body[0])
            if ast.dump(expected,include_attributes=False)==actual:
                return {"allowed":True,"reason":"exact_scoped_ast_change","before_sha256":hashlib.sha256(before.encode()).hexdigest(),"after_sha256":hashlib.sha256(after.encode()).hexdigest(),"coverage":"Exact permitted AST transformation; runtime characterization and independent approval still required."}
        return reject("unexpected_ast_change")
    except (SyntaxError,ValueError,TypeError,RecursionError,tokenize.TokenError):return reject("invalid_or_unsupported_source")
