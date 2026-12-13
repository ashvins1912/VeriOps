"""Conservative static inventory and review leads; not a proof of exploitability."""
import ast
from .analysis_context import parse_source
import json
import re
from pathlib import Path

SENSITIVE = re.compile(r'tenant|user|token|secret|password|health|diagnos|financial|card|payload|principal', re.I)

SCOPE = re.compile(r'\b(?:tenant_id|tenantid|organization_id|org_id|workspace_id|account_id)\b', re.I)
SCOPE_CONTEXT = re.compile(r'tenant|organization|workspace|principal|auth_context', re.I)

def flow_names(fn):
    """Bounded, path-insensitive local assignment propagation (not full taint analysis)."""
    fields = {a.arg for a in fn.args.posonlyargs + fn.args.args + fn.args.kwonlyargs if SENSITIVE.search(a.arg)}
    origins = {name:{name} for name in fields}
    def references(node):
        return set().union(*(origins.get(n.id,set()) for n in ast.walk(node) if isinstance(n,ast.Name)))
    assignments = [n for n in ast.walk(fn) if isinstance(n,(ast.Assign,ast.AnnAssign,ast.NamedExpr))]
    for _ in range(8):
        changed = False
        for assignment in assignments:
            if assignment.value is None:
                continue
            inherited = references(assignment.value)
            targets = assignment.targets if isinstance(assignment,ast.Assign) else [assignment.target]
            for target in targets:
                for name in (n.id for n in ast.walk(target) if isinstance(n,ast.Name) and isinstance(n.ctx,ast.Store)):
                    prior = origins.setdefault(name,set())
                    if inherited-prior:
                        prior.update(inherited)
                        changed = True
        if not changed:
            break
    return fields, origins, references

def scan(root, sources=None):
    root = Path(root).resolve()
    out = {"schema_version": 1, "services": [], "routes": [], "consumers": [], "database_models": [], "sensitive_flow_candidates": [], "findings": [], "parse_errors": []}
    if sources is None:
        sources = ((p.relative_to(root).as_posix(), p.read_text(encoding="utf-8", errors="replace")) for p in sorted((root / "src").rglob("*.py")) if not p.is_symlink())
    for rel, source in sources:
        try:
            tree = parse_source(source)
        except (SyntaxError, UnicodeError) as exc:
            out["parse_errors"].append({"file": rel, "error": type(exc).__name__})
            continue
        functions = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
        out["services"].append({"file": rel, "entry_points": [n.name for n in functions if not n.name.startswith("_")]})
        def finding(rule, node, summary):
            out["findings"].append({"rule": rule, "file": rel, "line": node.lineno, "status": "review_required", "summary": summary})
        for fn in functions:
            for d in fn.decorator_list:
                if not isinstance(d, ast.Call):
                    continue
                name = ast.unparse(d.func).split(".")[-1]
                args = [a.value for a in d.args if isinstance(a, ast.Constant) and isinstance(a.value, str)]
                item = {"file": rel, "line": fn.lineno, "handler": fn.name}
                if name == "route" and len(args) == 2:
                    out["routes"].append({**item, "method": args[0], "path": args[1]})
                elif name in {"get", "post", "put", "patch", "delete"} and args:
                    out["routes"].append({**item, "method": name.upper(), "path": args[0]})
                elif name == "consumer" and args:
                    out["consumers"].append({**item, "topic": args[0]})
            fields, origins, references = flow_names(fn)
            scope_context = any(SCOPE_CONTEXT.search(a.arg) for a in fn.args.posonlyargs + fn.args.args + fn.args.kwonlyargs)
            for call in (n for n in ast.walk(fn) if isinstance(n, ast.Call)):
                name = ast.unparse(call.func)
                tail = name.split(".")[-1]
                if tail in {"info", "debug", "warning", "error", "exception", "critical", "execute", "executemany", "set", "setex", "put"}:
                    refs = sorted(references(call) | {ast.unparse(n) for n in ast.walk(call) if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id in fields})
                    if refs:
                        out["sensitive_flow_candidates"].append({"file": rel, "line": call.lineno, "handler": fn.name, "ingress_names": refs, "sink": tail})
                    if refs and tail in {"info", "debug", "warning", "error", "exception", "critical"}:
                        finding("LOG_SENSITIVE", call, "Sensitive-named input or locally propagated alias reaches a log call; review redaction.")
                if tail == "execute" and call.args and isinstance(call.args[0], ast.Constant) and isinstance(call.args[0].value, str):
                    sql = call.args[0].value.lower()
                    if scope_context and re.match(r'\s*(?:select|update|delete)\b',sql) and not SCOPE.search(sql.partition("where")[2]):
                        finding("TENANT_SCOPE", call, "SQL operation in a scope-bearing handler has no recognized scope predicate; verify authorization or database RLS.")
            if any(isinstance(d, ast.Call) and ast.unparse(d.func).split(".")[-1] == "consumer" for d in fn.decorator_list):
                strings = [n.value.lower() for n in ast.walk(fn) if isinstance(n, ast.Constant) and isinstance(n.value, str)]
                mutation = any(re.match(r'\s*(?:update|delete|insert)\b',s) for s in strings)
                claim = any(re.search(r'\binsert\s+(?:or\s+ignore\s+)?into\b',s) and re.search(r'\b(?:event_id|message_id|idempotency_key|delivery_id)\b',s) and ("on conflict" in s or "or ignore" in s) for s in strings)
                if mutation and not claim:
                    finding("IDEMPOTENCY", fn, "Consumer changes state without a recognized atomic event claim; verify deduplication and transaction boundaries.")
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                for table in re.findall(r'CREATE TABLE(?: IF NOT EXISTS)?\s+(\w+)', node.value, re.I):
                    out["database_models"].append({"file": rel, "line": node.lineno, "table": table})
    return out

def write_map(root, output, policy_rules=None):
    from .policy_engine import tracked_sources
    from .projects import inventory
    result = inventory(root,policy_rules=policy_rules,snapshot=tracked_sources(root))
    result["snapshot"]="tracked_worktree"
    result["policy_parse_errors"]=[p["file"] for p in result["parse_errors"]]
    output = Path(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    from .security import redact_data
    output.write_text(json.dumps(redact_data(result), indent=2) + "\n", encoding="utf-8")
    return result
