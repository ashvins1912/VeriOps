"""Explicit security invariant preservation for local MCP and patch pipelines.

This is a conservative syntactic policy, not proof that authentication works.
No repository code executes; only the staged isolated candidate is inspected.
"""
import ast
from collections import Counter
import hashlib
import io
import re
import subprocess
import tokenize
from .assurance_models import VeriOpsAnalyzer,digest
from .security import redact_data
from .tracked import tracked

VERSION="1"
MAX_SOURCE=262144
AUTH={"authorize","authenticate","require_auth","require_role","require_permission","require_admin","require_tenant","check_permission","check_access","check_tenant","verify_token","login_required","permission_required","roles_required","pre_authorize","Depends","Security"}
AUTH_ANNOTATION=re.compile(r"(?m)^[ \t]*@(PreAuthorize|PostAuthorize|Secured|RolesAllowed|PermitAll|DenyAll)\b[^\r\n]*")
UNSAFE_DIRECTIVE=re.compile(r"(?i)(?:\bnoqa\b|\bnosec\b|\bNOSONAR\b|@SuppressWarnings\b|\btype:\s*ignore\b)")
def _name(node):
    return node.id if isinstance(node,ast.Name) else node.attr if isinstance(node,ast.Attribute) else ""

def _guard_nodes(source):
    tree=ast.parse(source)
    if sum(1 for _ in ast.walk(tree))>20000:raise ValueError("AST budget exceeded.")
    guards=[];unsafe=[]
    def auth(node):
        return any(_name(n) in AUTH for n in ast.walk(node) if isinstance(n,(ast.Name,ast.Attribute)))
    def add(target,scope,node):
        target.append((scope,ast.dump(node,include_attributes=False),node.lineno))
    def visit(node,scope):
        if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef)):
            scope=scope+"."+node.name
            for decorator in node.decorator_list:
                if auth(decorator):add(guards,scope,decorator)
        if isinstance(node,ast.If) and auth(node.test):add(guards,scope,node.test)
        if isinstance(node,ast.Assert) and auth(node.test):add(guards,scope,node)
        if isinstance(node,ast.Call):
            if _name(node.func) in AUTH:add(guards,scope,node)
            if _name(node.func) in {"_create_unverified_context","disable_warnings"} or any(k.arg in {"verify","check_hostname"} and isinstance(k.value,ast.Constant) and k.value.value is False for k in node.keywords):add(unsafe,scope,node)
        if isinstance(node,(ast.Assign,ast.AnnAssign)):
            targets=node.targets if isinstance(node,ast.Assign) else [node.target]
            if any(_name(x) in {"check_hostname","verify_ssl"} for x in targets) and isinstance(node.value,ast.Constant) and node.value.value is False:add(unsafe,scope,node)
        for child in ast.iter_child_nodes(node):visit(child,scope)
    visit(tree,"module")
    for token in tokenize.generate_tokens(io.StringIO(source).readline):
        if token.type==tokenize.COMMENT and UNSAFE_DIRECTIVE.search(token.string):unsafe.append(("comment",token.string,token.start[0]))
    return guards,unsafe

def compare_file(path,before,after):
    """Exact protected syntax preservation. Lexical non-Python leads are advisory."""
    if max(len(before.encode()),len(after.encode()))>MAX_SOURCE:raise ValueError("Source budget exceeded.")
    if path.endswith(".py"):
        old,old_bad=_guard_nodes(before);new,new_bad=_guard_nodes(after)
    else:
        old=[("annotation",m[0].strip(),before.count("\n",0,m.start())+1) for m in AUTH_ANNOTATION.finditer(before)]
        new=[("annotation",m[0].strip(),after.count("\n",0,m.start())+1) for m in AUTH_ANNOTATION.finditer(after)]
        old_bad=[];new_bad=[]
    rows=[]
    def missing(a,b,rule):
        remaining=Counter((scope,node) for scope,node,_ in b)
        for scope,node,line in a:
            key=(scope,node)
            if remaining[key]:
                remaining[key]-=1;continue
            proof={"kind":"ASTNodeRef" if path.endswith(".py") else "ConfigurationReviewLead","probe_id":"mcp_guardrail_server:"+VERSION+":"+rule,"file":path,"line":line,"scope":scope,"node_sha256":hashlib.sha256(node.encode()).hexdigest(),"before_text_sha256":hashlib.sha256(before.encode()).hexdigest(),"after_text_sha256":hashlib.sha256(after.encode()).hexdigest()}
            proof=redact_data(proof)
            rows.append({"rule_id":rule,"severity":"HIGH","confidence":"DETERMINISTIC" if path.endswith(".py") else "HEURISTIC_UNVERIFIED","policy_block":path.endswith(".py"),"status":"DETECTED","automatic_candidate":False,"evidence":{**proof,"artifact_sha256":digest(proof)}})
    missing(old,new,"PROTECTED_GUARD_CHANGED")
    missing(new_bad,old_bad,"UNSAFE_DIRECTIVE_ADDED")
    return rows

def _blob(root,spec):
    # Paths are already validated by the patch footprint. Missing objects are
    # handled by explicit existence checks; read neither worktree nor symlinks.
    from .projects import git
    try:size=int(git(root,"cat-file","-s",spec).strip())
    except subprocess.CalledProcessError:return ""
    if size>MAX_SOURCE:raise ValueError("Source exceeds guard budget.")
    raw=git(root,"show",spec)
    if len(raw)!=size:raise ValueError("Unexpected blob length.")
    return raw.decode("utf-8",errors="strict")

def audit_staged(root,paths):
    findings=[];incomplete=False
    for path in paths:
        try:findings.extend(compare_file(path,_blob(root,"HEAD:"+path),_blob(root,":"+path)))
        except (ValueError,SyntaxError,RecursionError,tokenize.TokenError,subprocess.SubprocessError):incomplete=True
        if len(findings)>500:
            incomplete=True;findings=findings[:500];break
    return {"allowed":not incomplete and not any(row["policy_block"] for row in findings),"findings":findings,"complete_for_supported_scope":not incomplete,"coverage":"Exact protected Python AST syntax preservation and new unsafe directives. Non-Python annotations are lexical review leads. Does not establish runtime authorization."}

def get_file_invariants(root,file_path,rules=None):
    from .guardrails import file_guardrails
    report=file_guardrails(root,file_path,rules)
    return {**report,"schema_version":1,"kind":"FileInvariantSpec","required_checks":["static_policy","protected_syntax","declared_contract_review","full_regression"],"runtime_proven":False}

def verify_proposed_diff(root,diff_patch,rules=None):
    from .guardrails import audit_diff
    result=audit_diff(root,diff_patch,rules=rules)
    return {**result,"schema_version":1,"kind":"ProposedDiffVerdict","patch_sha256":hashlib.sha256(diff_patch.encode()).hexdigest(),"production_approved":False}

class GuardrailAnalyzer(VeriOpsAnalyzer):
    name="mcp_guardrail_server"
    version=VERSION
    targets=("*.py","*.java","*.kt","*.ts","*.js")
    def analyze(self,root,revision):
        _,items,skipped=tracked(root,revision,lambda p:p.endswith(".py"))
        return {"revision":revision,"analyzer":self.name,"analyzer_version":VERSION,"findings":[],"skipped":skipped,"complete_for_supported_scope":False,"coverage":"Guardrail enforcement requires a proposed diff; use the local MCP tool.","production_approved":False}
