"""Bounded resource and deployment declaration checks; never execute project code."""
import ast
import re
from pathlib import PurePosixPath
from .contract_compatibility import parse
from .security_perimeter import analyze_sources
import yaml

def resource_review(b,path,tree):
    from .deep_passes import where,call_name
    from .semantic_index import _module_bindings
    counts,_,wildcard=_module_bindings(tree)
    # A local file handle from builtin open(), not arbitrary receiver.close().
    if wildcard or counts["open"]:return
    for fn in tree.body:
        if not isinstance(fn,(ast.FunctionDef,ast.AsyncFunctionDef)):continue
        if any(isinstance(n,ast.arg) and n.arg=="open" or isinstance(n,ast.Name) and n.id=="open" and isinstance(n.ctx,(ast.Store,ast.Del)) for n in ast.walk(fn)):continue
        if any(isinstance(n,(ast.Global,ast.Nonlocal,ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef,ast.Lambda)) for s in fn.body for n in ast.walk(s)):continue
        for i,s in enumerate(fn.body):
            if not isinstance(s,ast.Assign) or len(s.targets)!=1 or not isinstance(s.targets[0],ast.Name) or not isinstance(s.value,ast.Call) or call_name(s.value.func)!="open":continue
            name=s.targets[0].id
            tail=fn.body[i+1:]
            def close(n):
                return isinstance(n,ast.Expr) and isinstance(n.value,ast.Call) and call_name(n.value.func)==name+".close" and not n.value.args and not n.value.keywords
            # Only a single acquisition and uncomplicated tail, or one try/finally.
            # Escape/alias, reassignment, nested control flow: abstain.
            def permitted(stmts):
                for stmt in stmts:
                    if isinstance(stmt,ast.Pass):continue
                    if isinstance(stmt,ast.Expr) and isinstance(stmt.value,ast.Call) and call_name(stmt.value.func) in {name+".read",name+".write",name+".flush",name+".close"} and not any(isinstance(n,ast.Name) and n.id==name for a in stmt.value.args for n in ast.walk(a)):continue
                    if isinstance(stmt,ast.Return) and (stmt.value is None or isinstance(stmt.value,ast.Constant)):continue
                    return False
                return True
            if len(tail)==1 and isinstance(tail[0],ast.Try):
                t=tail[0]
                if not t.handlers and not t.orelse and permitted(t.body) and len(t.finalbody)==1 and close(t.finalbody[0]):continue
                if not t.handlers and not t.orelse and permitted(t.body) and not t.finalbody:continue
                b.gap(path,"resource","unmodeled_try_release_path");continue
            if not permitted(tail):
                b.gap(path,"resource","file_handle_escape_or_unmodeled_lifetime");continue
            for s2 in tail:
                if close(s2):break
                if isinstance(s2,ast.Return):
                    b.finding("DSA_FILE_HANDLE_RETURN_WITHOUT_CLOSE",where(b,path,s2),"Locally acquired file handle reaches a return without an explicit close or context manager on the modeled path.",cwe="CWE-772",steps=[where(b,path,s),where(b,path,s2)])
                    break
                if isinstance(s2,ast.Expr) and any(close(v) for v in tail[tail.index(s2)+1:]):
                    b.finding("DSA_FILE_CLOSE_NOT_EXCEPTION_SAFE",where(b,path,s2),"File operation precedes an ordinary close; an exception may bypass release. Review context-manager or finally ownership.",cwe="CWE-772",steps=[where(b,path,s),where(b,path,s2)])
                    break
            else:
                b.finding("DSA_FILE_HANDLE_FALLTHROUGH",where(b,path,s),"Locally acquired file handle has no explicit close before function fallthrough in the modeled sequence.",cwe="CWE-772")

def deployment_review(b,items,file_nodes):
    """Extract names only; never read real dotenv files or export values."""
    declarations={}
    def add(path,key,kind):
        if type(key) is not str or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,127}",key):return
        node=b.node("environment_binding",path,binding_name=key,declaration_kind=kind)
        if node:
            b.edge(file_nodes[path],node,"DECLARES")
            declarations.setdefault(key,[]).append((path,node,kind))
    for path,source in sorted(items.items()):
        name=PurePosixPath(path).name.lower()
        if name not in {"compose.yml","compose.yaml","docker-compose.yml","docker-compose.yaml"} and not path.endswith((".yaml",".yml")):continue
        try:doc=parse(source)
        except (ValueError,TypeError,RecursionError,yaml.YAMLError):
            if name.startswith(("compose","docker-compose")):b.gap(path,"environment","unsupported_deployment_document")
            continue
        if name in {"compose.yml","compose.yaml","docker-compose.yml","docker-compose.yaml"}:
            services=doc.get("services")
            if not isinstance(services,dict):b.gap(path,"environment","compose_services_unresolved");continue
            for service in services.values():
                if not isinstance(service,dict):continue
                env=service.get("environment",{})
                if isinstance(env,dict):
                    for key in env:add(path,key,"compose_environment")
                elif isinstance(env,list):
                    for value in env:
                        if type(value) is str:add(path,value.split("=",1)[0],"compose_environment")
                if service.get("env_file"):b.gap(path,"environment","compose_env_file_not_read")
        # Restricted single-resource Kubernetes pod/deployment specs.
        elif doc.get("apiVersion") and doc.get("kind") in {"Pod","Deployment","StatefulSet","DaemonSet","Job"}:
            spec=doc.get("spec",{})
            if doc["kind"]!="Pod":
                template=spec.get("template",{}) if isinstance(spec,dict) else {}
                spec=template.get("spec",{}) if isinstance(template,dict) else {}
            if not isinstance(spec,dict):continue
            for container in spec.get("containers",[]) if isinstance(spec.get("containers"),list) else []:
                if not isinstance(container,dict):continue
                for env in container.get("env",[]) if isinstance(container.get("env"),list) else []:
                    if isinstance(env,dict):add(path,env.get("name"),"kubernetes_environment")
                if container.get("envFrom"):b.gap(path,"environment","kubernetes_envfrom_not_resolved")
    # Reuse existing bounded config detector. No raw matched strings.
    rows,truncated=analyze_sources(sorted(items.items()))
    for row in rows:
        from .deep_system import loc
        b.finding("DSA_CONFIG_"+row["rule_id"],loc(b.project,b.revision,row["file"],row["line"]),row["description"])
    if truncated:b.gap("[configuration]","security","configuration_review_budget_exceeded")
    return declarations
