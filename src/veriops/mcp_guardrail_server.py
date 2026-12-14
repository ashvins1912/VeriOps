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
from .assurance_models import VeriOpsAnalyzer,digest,bind_findings
from .security import redact_data
from .tracked import tracked

VERSION="2"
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
    def flow_context(node,field):
        # Preserve the conditional/loop/exception branch containing a guard.
        if isinstance(node,(ast.If,ast.IfExp,ast.While)):
            return (type(node).__name__,field,ast.dump(node.test,include_attributes=False))
        if isinstance(node,(ast.For,ast.AsyncFor)):
            return (type(node).__name__,field,ast.dump(node.target,include_attributes=False),ast.dump(node.iter,include_attributes=False))
        if isinstance(node,(ast.With,ast.AsyncWith)):
            return (type(node).__name__,field,[ast.dump(x,include_attributes=False) for x in node.items])
        if isinstance(node,(ast.Try,ast.TryStar,ast.ExceptHandler,ast.Match,ast.match_case,ast.BoolOp,ast.Lambda,ast.comprehension)):
            return (type(node).__name__,field,ast.dump(node,include_attributes=False))
        return None
    def visit(node,lexical,context=()):
        if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef)):
            lexical=lexical+"."+node.name
        scope=lexical+("#flow:"+digest(context) if context else "")
        if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef)):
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
        for field,value in ast.iter_fields(node):
            part=flow_context(node,field)
            child_context=context+((part,) if part else ())
            if isinstance(value,ast.AST):
                visit(value,lexical,child_context)
            elif isinstance(value,list):
                # Any preceding syntactic exit in a statement list is relevant.
                # Preserve its structure to detect new early-return bypasses.
                prefix=[]
                for child in value:
                    if not isinstance(child,ast.AST):continue
                    visit(child,lexical,child_context+(("prior_exit",tuple(prefix)),) if prefix else child_context)
                    if isinstance(child,ast.stmt) and not isinstance(child,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef)) and any(isinstance(x,(ast.Return,ast.Raise,ast.Break,ast.Continue)) for x in ast.walk(child)):
                        prefix.append(digest(ast.dump(child,include_attributes=False)))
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

def _blob(root,path,staged=False):
    """Resolve an exact regular blob, refusing corrupt or ambiguous objects."""
    from .projects import git
    listing=git(root,"ls-files","--stage","-z","--",path) if staged else git(root,"ls-tree","-z","HEAD","--",path)
    entries=[x for x in listing.split(b"\0") if x]
    if not entries:return ""
    if len(entries)!=1:raise ValueError("Ambiguous source entry.")
    metadata,actual=entries[0].split(b"\t",1)
    parts=metadata.split()
    if actual.decode("utf-8")!=path or len(parts)!=3 or parts[0] not in {b"100644",b"100755"} or (parts[2]!=b"0" if staged else parts[1]!=b"blob"):
        raise ValueError("Non-regular source entry.")
    sha=(parts[1] if staged else parts[2]).decode("ascii")
    if not re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}",sha):raise ValueError("Invalid source object.")
    size=int(git(root,"cat-file","-s",sha).strip())
    if size>MAX_SOURCE:raise ValueError("Source exceeds guard budget.")
    raw=git(root,"cat-file","blob",sha)
    if len(raw)!=size:raise ValueError("Unexpected blob length.")
    return raw.decode("utf-8",errors="strict")

def audit_staged(root,paths):
    findings=[];incomplete=False
    for path in paths:
        try:findings.extend(compare_file(path,_blob(root,path),_blob(root,path,True)))
        except (ValueError,SyntaxError,RecursionError,tokenize.TokenError,subprocess.SubprocessError):incomplete=True
        if len(findings)>500:
            incomplete=True;findings=findings[:500];break
    from .projects import revision
    findings=bind_findings(findings,revision(root),"mcp_guardrail_server",VERSION)
    from .mcp_lineage_guard import review_staged
    lineage=review_staged(root,paths)
    return {"lineage_review":lineage,"allowed":lineage["allowed"] and not incomplete and not any(row["policy_block"] for row in findings),"findings":findings,"complete_for_supported_scope":not incomplete,"coverage":"Exact protected Python AST syntax and conservative enclosing control-context preservation, plus new unsafe directives. Non-Python annotations are lexical review leads. Does not establish runtime authorization."}

def get_file_invariants(root,file_path,rules=None):
    from .guardrails import file_guardrails
    report=file_guardrails(root,file_path,rules)
    protected=[];incomplete=False
    if file_path.endswith(".py"):
        _,items,skipped=tracked(root,report["revision"],lambda p:p==file_path)
        try:
            if skipped or len(items)!=1:raise ValueError("Source unavailable.")
            guards,_=_guard_nodes(items[0][1])
            for scope,node,line in guards[:200]:
                body={"kind":"ASTNodeRef","file":file_path,"line":line,"scope":scope,"node_sha256":hashlib.sha256(node.encode()).hexdigest()}
                body=redact_data(body);protected.append({**body,"artifact_sha256":digest(body)})
            incomplete=len(guards)>200
        except (ValueError,SyntaxError,RecursionError,tokenize.TokenError):incomplete=True
    else:incomplete=True
    from .mcp_lineage_guard import file_context
    lineage=file_context(root,report["revision"],file_path)
    return {**report,"entity_lineage":lineage,"protected_nodes":protected,"protected_nodes_incomplete":incomplete,"schema_version":1,"kind":"FileInvariantSpec","required_checks":["static_policy","protected_syntax","declared_contract_review","full_regression"],"runtime_proven":False}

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
        findings=[];incomplete=bool(skipped);protected_count=0
        for path,source in items:
            try:guards,unsafe=_guard_nodes(source)
            except (ValueError,SyntaxError,RecursionError,tokenize.TokenError):
                incomplete=True;continue
            protected_count+=len(guards)
            for scope,node,line in unsafe:
                if len(findings)>=200:incomplete=True;break
                body={"kind":"ASTNodeRef","file":path,"line":line,"scope":scope,"node_sha256":hashlib.sha256(node.encode()).hexdigest(),"probe_id":"mcp_guardrail_server:2:EXISTING_UNSAFE_DIRECTIVE"}
                findings.append({"rule_id":"EXISTING_UNSAFE_DIRECTIVE","severity":"HIGH","file":path,"line":line,"status":"DETECTED","confidence":"HEURISTIC_UNVERIFIED","automatic_candidate":False,"evidence":[body]})
        return {"revision":revision,"analyzer":self.name,"analyzer_version":VERSION,"findings":bind_findings(findings,revision,self.name,VERSION),"protected_node_count":protected_count,"skipped":skipped,"complete_for_supported_scope":not incomplete,"coverage":"Python AST syntax inventory only. Guardrail enforcement requires a proposed diff; use the local MCP tool.","production_approved":False}
