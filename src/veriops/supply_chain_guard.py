"""Declared dependency delta and exact normalized Python duplicate-body leads."""
import ast
import json
import re
import hashlib
import tomllib
from pathlib import PurePosixPath
from .tracked import tracked
from .projects import revision,git

def dependencies(items):
    result=set()
    for path,source in items:
        name=PurePosixPath(path).name
        try:
            if name=="package.json":
                data=json.loads(source)
                for key in ("dependencies","devDependencies","optionalDependencies"):
                    result.update(("npm",x) for x in data.get(key,{}))
            elif name=="pyproject.toml":
                for entry in tomllib.loads(source).get("project",{}).get("dependencies",[]):
                    m=re.match(r"[A-Za-z0-9_.-]+",entry)
                    if m: result.add(("pypi",m[0]))
            elif name.startswith("requirements") and name.endswith(".txt"):
                for line in source.splitlines():
                    m=re.match(r"[A-Za-z0-9_.-]+",line)
                    if m: result.add(("pypi",m[0]))
        except (ValueError,TypeError,AttributeError): continue
    return result

def duplicate_functions(items):
    bodies={}
    for path,source in items:
        if not path.endswith(".py"): continue
        try: tree=ast.parse(source)
        except SyntaxError:continue
        for node in ast.walk(tree):
            if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef)) and len(node.body)>1:
                signature=hashlib.sha256(ast.dump(ast.Module(body=node.body,type_ignores=[]),include_attributes=False).encode()).hexdigest()
                bodies.setdefault(signature,[]).append({"file":path,"line":node.lineno,"symbol":node.name})
    return [v for v in bodies.values() if len(v)>1]

def supply_chain(root,base=None):
    ref,items,skipped=tracked(root,select=lambda p:PurePosixPath(p).suffix in {".py",".json",".toml",".txt"})
    if base:
        if not re.fullmatch(r"[0-9a-f]{40}",base): raise ValueError("Use a full base commit SHA.")
        _,old,_=tracked(root,base,lambda p:PurePosixPath(p).suffix in {".json",".toml",".txt"})
    else: old=[]
    additions=dependencies(items)-dependencies(old)
    findings=[]
    for ecosystem,name in sorted(additions):
        valid=bool(re.fullmatch(r"(?:@[a-z0-9._-]+/)?[a-z0-9._-]+",name,re.I))
        findings.append({"ecosystem":ecosystem,"name":name,"status":"unverified_registry" if valid else "invalid_name","recommendation":"Confirm exact registry identity, provenance and lockfile before installation."})
    return {"revision":ref,"base":base,"dependencies":findings,"duplicates":duplicate_functions(items),"skipped":skipped,"registry_verified":False}
