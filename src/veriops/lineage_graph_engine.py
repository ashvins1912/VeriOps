"""Bounded, revision-bound entity lineage for explicitly declared contracts.

This analyzer reads committed Git blobs only. Edges describe declared contract
relationships or conservative direct-call candidates, never runtime reachability.
It neither imports nor executes repository code, and never authorizes remediation.
"""
from __future__ import annotations

import ast
import json
import re
import subprocess
from collections import defaultdict
from hashlib import sha256
from pathlib import Path
from typing import Any

from .analysis_context import analysis_scope, parse_source
from .assurance_models import VeriOpsAnalyzer, digest
from .blob_reader import scoped_batch, tree_entries
from .fullstack_lineage_auditor import _manifest
from .lineage_parsers import (
    IDENT, _py_type, api_models, event_schema, safe_path, sql_table, ts_interface,
    ui_route,
)
from .production_acceptance import _decode, canonical
from .projects import git
from .security import redact_data
from .semantic_index import _BindingWrites, _module_bindings, module_name

MANIFEST = "veriops-entity-lineage.json"
VERSION = "1"
MAX_LINKS = 24
MAX_FILES = 128
MAX_SOURCE_BYTES = 2 * 1024 * 1024
MAX_FILE_BYTES = 262144
MAX_TREE_ENTRIES = 20000
MAX_AST_NODES = 20000
MAX_NODES = 2000
MAX_EDGES = 3000
MAX_REPORT_BYTES = 2 * 1024 * 1024
REVISION = re.compile(r"[a-f0-9]{40}|[a-f0-9]{64}")


class GraphInputError(ValueError):
    """Unsupported, ambiguous or oversized declared graph input."""


def _require(condition: bool, reason: str) -> None:
    if not condition:
        raise GraphInputError(reason)


def _identity(value: Any) -> bool:
    return isinstance(value, str) and re.fullmatch(IDENT, value) is not None


def _parse_manifest(source: str) -> list[dict]:
    data = _decode(source)
    _require(type(data) is dict and set(data) == {"version", "links"}
             and type(data["version"]) is int and data["version"] == 1,
             "invalid_manifest")
    links = data["links"]
    _require(type(links) is list and 1 <= len(links) <= MAX_LINKS, "link_budget")
    legacy = []
    for row in links:
        _require(type(row) is dict and {"service", "orm"} <= set(row), "missing_service_or_orm")
        service, orm = row["service"], row["orm"]
        _require(type(service) is dict and set(service) == {"file", "function"}
                 and safe_path(service["file"]) and service["file"].endswith(".py")
                 and _identity(service["function"]), "invalid_service")
        _require(type(orm) is dict and set(orm) == {"file", "model", "fields"}
                 and safe_path(orm["file"]) and orm["file"].endswith(".py")
                 and _identity(orm["model"]), "invalid_orm")
        mapping = orm["fields"]
        _require(type(mapping) is dict and 1 <= len(mapping) <= 100
                 and all(_identity(k) and _identity(v) for k, v in mapping.items())
                 and len(set(mapping.values())) == len(mapping), "invalid_orm_mapping")
        legacy.append({k: v for k, v in row.items() if k not in {"service", "orm"}})
    # Keep the existing manifest constraints and parsers; do not change their
    # wire format. The new explicit service/ORM mapping is a separate manifest.
    _manifest(json.dumps({"version": 1, "links": legacy}))
    for row in links:
        _require(redact_data(row["id"]) == row["id"], "sensitive_graph_metadata")
        _require(set(row["orm"]["fields"]) == set(row["db"]["fields"]), "mapping_scope_mismatch")
    return links


def _paths(links: list[dict]) -> set[str]:
    return {MANIFEST} | {
        row[layer]["file"] for row in links for layer in ("ui", "api", "service", "orm", "db")
    } | {path for row in links for path in row.get("event", {}).values()}


def _tree(root: Path | str, revision: str) -> tuple[dict, dict]:
    """Index metadata once, without importing target code or decoding blobs."""
    entries: dict[str, tuple] = {}
    modules: dict[str, list[str]] = defaultdict(list)
    for count, (mode, kind, oid, size, raw) in enumerate(tree_entries(root, revision), 1):
        _require(count <= MAX_TREE_ENTRIES, "tree_entry_budget")
        try:
            path = raw.decode("utf-8", errors="strict")
        except UnicodeError:
            # An unknown Python path could otherwise conceal a binding collision.
            raise GraphInputError("unsupported_tree_path") from None
        if path.endswith(".py"):
            modules[module_name(path)].append(path)
        if safe_path(path):
            _require(path not in entries, "duplicate_tree_path")
            entries[path] = (mode, kind, oid, size)
    return entries, modules


def _read(root: Path | str, revision: str, entries: dict, paths: set[str]) -> dict[str, str]:
    _require(len(paths) <= MAX_FILES, "source_file_budget")
    selected = []
    total = 0
    for path in sorted(paths):
        if path not in entries:
            continue
        mode, kind, oid, size = entries[path]
        # Refuse symlinks/submodules, not even reading their payload.
        if mode not in {b"100644", b"100755"} or kind != b"blob":
            continue
        length = int(size)
        _require(0 <= length <= MAX_FILE_BYTES, "source_size_budget")
        total += length
        _require(total <= MAX_SOURCE_BYTES, "source_byte_budget")
        selected.append((path, oid.decode("ascii"), length))
    sources = {}
    for start in range(0, len(selected), 64):
        for path, raw in scoped_batch(root, revision, selected[start:start + 64]):
            try:
                if b"\x00" in raw:
                    continue
                decoded = raw.decode("utf-8", errors="strict")
                # Existing lexical parsers count LF lines; reject other line
                # separator conventions rather than invent coordinates.
                if any(ch in decoded for ch in ("\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\x85", "\u2028", "\u2029")) or "\r" in decoded.replace("\r\n", ""):
                    continue
                sources[path] = decoded
            except UnicodeError:
                continue
    return sources


def _python(source: str) -> ast.Module:
    tree = parse_source(source)
    _require(sum(1 for _ in ast.walk(tree)) <= MAX_AST_NODES, "ast_budget")
    return tree


def _definition(tree: ast.Module, name: str, kinds: tuple[type, ...], *, decorated: bool = False):
    writes, _, wildcard = _module_bindings(tree)
    matches = [n for n in tree.body if isinstance(n, kinds) and n.name == name]
    _require(len(matches) == 1 and writes[name] == 1 and not wildcard,
             "ambiguous_python_definition")
    _require(decorated or not matches[0].decorator_list, "decorated_definition")
    return matches[0]


def _call_site(tree: ast.Module, caller, caller_path: str, target_path: str,
               target_name: str, modules: dict, target_fn=None) -> int:
    """Unique direct, top-level statement call candidate, not dynamic dispatch."""
    writes, _, wildcard = _module_bindings(tree)
    _require(not wildcard, "wildcard_binding")
    if caller_path == target_path:
        names = {target_name} if writes[target_name] == 1 else set()
    else:
        module = module_name(target_path)
        _require(modules.get(module) == [target_path] and not modules.get(module + "." + target_name),
                 "ambiguous_target_module")
        names = {
            alias.asname or alias.name
            for node in tree.body
            if isinstance(node, ast.ImportFrom) and not node.level and node.module == module
            for alias in node.names if alias.name == target_name
            and writes[alias.asname or alias.name] == 1
        }
    local = _BindingWrites()
    for stmt in caller.body:
        local.visit(stmt)
    shadows = set(local.counts) | {a.arg for a in ast.walk(caller.args) if isinstance(a, ast.arg)}
    shadows |= {n for item in ast.walk(caller) if isinstance(item, (ast.Global, ast.Nonlocal)) for n in item.names}
    names -= shadows
    _require(bool(names), "unresolved_direct_binding")
    calls = []
    for stmt in caller.body:
        if isinstance(stmt, (ast.Expr, ast.Assign, ast.AnnAssign, ast.Return)):
            value = stmt.value
            awaited = isinstance(value, ast.Await)
            if awaited:
                value = value.value
            if isinstance(value, ast.Call) and isinstance(value.func, ast.Name) and value.func.id in names:
                _require(not any(isinstance(a, ast.Starred) for a in value.args)
                         and all(kw.arg is not None for kw in value.keywords)
                         and len({kw.arg for kw in value.keywords}) == len(value.keywords),
                         "ambiguous_call_arguments")
                if target_fn is not None:
                    _require(awaited == isinstance(target_fn, ast.AsyncFunctionDef), "ambiguous_async_call")
                    args = target_fn.args
                else:
                    _require(not awaited, "ambiguous_async_call")
                if target_fn is not None:
                    positional = [a.arg for a in args.posonlyargs + args.args]
                    keywords = {a.arg for a in args.args + args.kwonlyargs}
                    supplied = {kw.arg for kw in value.keywords}
                    required = set(positional[:len(positional)-len(args.defaults)]) | {
                        a.arg for a, default in zip(args.kwonlyargs, args.kw_defaults) if default is None}
                    _require(not args.vararg and not args.kwarg and len(value.args) <= len(positional)
                             and supplied <= keywords and not supplied.intersection(positional[:len(value.args)])
                             and required <= supplied.union(positional[:len(value.args)]),
                             "ambiguous_call_arguments")
                calls.append(value.lineno)
        if isinstance(stmt, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
            break
    _require(len(calls) == 1, "missing_or_ambiguous_direct_call")
    return calls[0]


def _orm(tree: ast.Module, model: str, table: str) -> tuple[ast.ClassDef, dict]:
    cls = _definition(tree, model, (ast.ClassDef,))
    _require(len(cls.bases) == 1 and isinstance(cls.bases[0], ast.Name)
             and cls.bases[0].id == "Base" and not cls.keywords, "unsupported_orm_base")
    fields = {}
    tables = []
    for member in cls.body:
        if isinstance(member, ast.Expr) and isinstance(member.value, ast.Constant) and isinstance(member.value.value, str):
            continue
        if isinstance(member, ast.Assign) and len(member.targets) == 1 and isinstance(member.targets[0], ast.Name) and member.targets[0].id == "__tablename__":
            _require(isinstance(member.value, ast.Constant) and member.value.value == table,
                     "orm_table_mismatch")
            tables.append(member.lineno)
            continue
        _require(isinstance(member, ast.AnnAssign) and member.simple
                 and isinstance(member.target, ast.Name), "unsupported_orm_member")
        name = member.target.id
        _require(_identity(name) and name not in fields and len(fields) < 100, "ambiguous_orm_field")
        ann, value = member.annotation, member.value
        _require(isinstance(ann, ast.Subscript) and isinstance(ann.value, ast.Name)
                 and ann.value.id == "Mapped" and isinstance(value, ast.Call)
                 and isinstance(value.func, ast.Name) and value.func.id == "mapped_column",
                 "unsupported_orm_annotation")
        kind, nullable = _py_type(ann.slice)
        column = name
        if value.args:
            _require(len(value.args) == 1 and isinstance(value.args[0], ast.Constant)
                     and _identity(value.args[0].value), "unsupported_orm_column")
            column = value.args[0].value
        flags = {}
        for kw in value.keywords:
            _require(kw.arg in {"nullable", "primary_key", "unique"} and kw.arg not in flags
                     and isinstance(kw.value, ast.Constant) and type(kw.value.value) is bool,
                     "unsupported_orm_constraint")
            flags[kw.arg] = kw.value.value
        nullable = flags.get("nullable", nullable)
        _require(not (flags.get("primary_key") and nullable), "ambiguous_orm_nullability")
        fields[name] = {"line": member.lineno, "column": column, "type": kind,
                        "nullable": nullable, "primary_key": flags.get("primary_key", False),
                        "unique": flags.get("unique", False)}
    _require(len(tables) == 1 and bool(fields)
             and len({row["column"] for row in fields.values()}) == len(fields), "ambiguous_orm_table")
    return cls, fields


def _link_graph(revision: str, link: dict, sources: dict[str, str], modules: dict) -> tuple[list, list, list]:
    ui, api, service, orm, db = (link[key] for key in ("ui", "api", "service", "orm", "db"))
    paths = [row["file"] for row in (ui, api, service, orm, db)] + list(link.get("event", {}).values())
    _require(all(path in sources for path in paths), "missing_or_unreadable_source")
    nodes: dict[str, dict] = {}
    edges: dict[str, dict] = {}
    unresolved = []
    hashes = {path: sha256(sources[path].encode("utf-8")).hexdigest() for path in set(paths)}
    line_counts = {path: len(sources[path].splitlines()) for path in set(paths)}

    def coordinate(path, line):
        _require(path in hashes and type(line) is int and 1 <= line <= line_counts[path],
                 "invalid_source_coordinate")
        return {"file": path, "line": line, "source_text_sha256": hashes[path]}

    def node(layer, kind, symbol, path, line, **properties):
        body = {"revision": revision, "layer": layer, "kind": kind, "symbol": symbol,
                "coordinate": coordinate(path, line), "properties": properties}
        _require(redact_data(body) == body, "sensitive_graph_metadata")
        identity = digest(body)
        nodes[identity] = {"node_id": identity, **body, "evidence_sha256": digest(body["coordinate"])}
        return identity

    def edge(kind, start, end, *, call=None):
        body = {"revision": revision, "link_id": link["id"], "kind": kind,
                "from": start, "to": end, "confidence": "HEURISTIC_UNVERIFIED",
                "relationship": "DIRECT_STATIC_CANDIDATE" if call else "DECLARED_NOT_RUNTIME_PROVEN",
                "coordinates": [nodes[start]["coordinate"], *([call] if call else []),
                                nodes[end]["coordinate"]]}
        _require(redact_data(body) == body, "sensitive_graph_metadata")
        identity = digest(body)
        edges[identity] = {"edge_id": identity, **body, "evidence_sha256": digest(body)}
        return identity

    def fields(layer, kind, owner, path, rows):
        return {name: node(layer, kind, owner + "." + name, path, row["line"],
                           **{k: row[k] for k in ("type", "required", "nullable", "unique",
                                                 "precision", "scale", "column", "primary_key") if k in row})
                for name, row in sorted(rows.items())}

    u, a, d = (sources[row["file"]] for row in (ui, api, db))
    ur = ui_route(ui["file"], u, link["route"], link["method"])
    uq = ts_interface(ui["file"], u, ui["request"])
    us = ts_interface(ui["file"], u, ui["response"])
    ar, aq, response, _ = api_models(api["file"], a, api["handler"], link["route"],
                                     link["method"], api["request"], api["response"])
    api_tree = _python(a)
    handler = _definition(api_tree, api["handler"], (ast.FunctionDef, ast.AsyncFunctionDef), decorated=True)
    for name in (api["request"], api["response"]):
        _definition(api_tree, name, (ast.ClassDef,))
    service_tree = _python(sources[service["file"]])
    service_fn = _definition(service_tree, service["function"], (ast.FunctionDef, ast.AsyncFunctionDef))
    orm_tree = _python(sources[orm["file"]])
    orm_cls, orm_fields = _orm(orm_tree, orm["model"], db["table"])
    service_call = _call_site(api_tree, handler, api["file"], service["file"], service["function"], modules, service_fn)
    orm_call = _call_site(service_tree, service_fn, service["file"], orm["file"], orm["model"], modules)
    columns = sql_table(db["file"], d, db["table"])
    _require(bool(columns), "empty_database_contract")
    tables = list(re.finditer(r"(?im)^[ \t]*CREATE[ \t]+TABLE[ \t]+" + re.escape(db["table"]) + r"[ \t]*\([ \t]*\r?\n", d))
    _require(len(tables) == 1, "ambiguous_database_table")
    table_line = d.count("\n", 0, tables[0].start()) + 1

    ui_route_id = node("UI", "frontend_route", link["route"], ui["file"], ur["line"], method=link["method"])
    api_route_id = node("API", "api_handler", api["handler"], api["file"], ar["line"], method=link["method"], route=link["route"])
    service_id = node("SERVICE", "service_function", service["function"], service["file"], service_fn.lineno)
    orm_id = node("ORM", "orm_model", orm["model"], orm["file"], orm_cls.lineno, table=db["table"])
    db_id = node("DB", "db_table", db["table"], db["file"], table_line)
    edge("UI_API_ROUTE", ui_route_id, api_route_id)
    edge("API_SERVICE_CALL", api_route_id, service_id, call=coordinate(api["file"], service_call))
    edge("SERVICE_ORM_CALL", service_id, orm_id, call=coordinate(service["file"], orm_call))
    edge("ORM_DB_TABLE", orm_id, db_id)

    ureq = fields("UI", "request_field", ui["request"], ui["file"], uq)
    ures = fields("UI", "response_field", ui["response"], ui["file"], us)
    areq = fields("API", "request_field", api["request"], api["file"], aq)
    ares = fields("API", "response_field", api["response"], api["file"], response)
    om = fields("ORM", "orm_field", orm["model"], orm["file"], orm_fields)
    dc = fields("DB", "db_column", db["table"], db["file"], columns)
    for group, parent in ((ureq, ui_route_id), (ures, ui_route_id), (areq, api_route_id),
                          (ares, api_route_id), (om, orm_id), (dc, db_id)):
        for field_id in group.values():
            edge("DECLARES_FIELD", parent, field_id)
    for name in sorted(ureq.keys() & areq.keys()):
        edge("UI_API_REQUEST", ureq[name], areq[name])
    for name in sorted(ares.keys() & ures.keys()):
        edge("API_UI_RESPONSE", ares[name], ures[name])
    for name in sorted(ureq.keys() ^ areq.keys()):
        unresolved.append({"link_id": link["id"], "reason": "unmatched_request_field", "field": name})
    for name in sorted(ures.keys() - ares.keys()):
        unresolved.append({"link_id": link["id"], "reason": "unmatched_response_field", "field": name})
    for name, column in sorted(db["fields"].items()):
        attr = orm["fields"][name]
        _require(name in areq and attr in om and column in dc, "missing_declared_field_mapping")
        _require(orm_fields[attr]["column"] == column, "orm_column_mapping_mismatch")
        edge("API_ORM_FIELD", areq[name], om[attr])
        edge("ORM_DB_COLUMN", om[attr], dc[column])

    if "event" in link:
        producer, consumer = (link["event"][key] for key in ("producer", "consumer"))
        p = event_schema(producer, sources[producer])
        c = event_schema(consumer, sources[consumer])
        _require(bool(p) and bool(c), "empty_event_contract")
        roots = []
        for path, side, rows in ((producer, "producer", p), (consumer, "consumer", c)):
            # Locate opening object brace on its actual line, not line 1.
            first = next(i for i, line in enumerate(sources[path].splitlines(), 1) if line.strip())
            roots.append(node("EVENT", "event_" + side, link["id"], path, first))
        edge("DECLARED_SERVICE_EVENT", service_id, roots[0])
        edge("EVENT_CONTRACT", roots[0], roots[1])
        pf = fields("EVENT", "producer_field", link["id"], producer, p)
        cf = fields("EVENT", "consumer_field", link["id"], consumer, c)
        for group, parent in ((pf, roots[0]), (cf, roots[1])):
            for field_id in group.values():
                edge("DECLARES_FIELD", parent, field_id)
        for name in sorted(pf.keys() & cf.keys()):
            edge("EVENT_FIELD", pf[name], cf[name])
        for name in sorted(cf.keys() - pf.keys()):
            unresolved.append({"link_id": link["id"], "reason": "unmatched_event_field", "field": name})
    _require(redact_data(unresolved) == unresolved, "sensitive_graph_metadata")
    return list(nodes.values()), list(edges.values()), unresolved


def _report(revision: str, nodes: dict, edges: dict, unresolved: list, links: list, manifest_hash: str | None,
            truncated: bool = False) -> dict:
    body = {"schema_version": 1, "analyzer": "lineage_graph_engine", "analyzer_version": VERSION,
            "revision": revision, "manifest_sha256": manifest_hash,
            "nodes": [nodes[key] for key in sorted(nodes)], "edges": [edges[key] for key in sorted(edges)],
            "links": links, "unresolved": unresolved, "truncated": truncated,
            "complete_for_supported_scope": bool(links) and not unresolved and not truncated,
            "production_approved": False,
            "coverage": "Explicit flat TypeScript/fetch, FastAPI BaseModel, direct Python calls, simple SQLAlchemy Mapped/mapped_column declarations, selected CREATE TABLE and flat event schemas. No target execution, runtime binding, effective migrations or whole-program dataflow proof."}
    return {**body, "artifact_sha256": digest(body)}


def audit(root: Path | str, revision: str) -> dict:
    """Build the graph from one immutable Git revision; dirty files are ignored."""
    _require(isinstance(revision, str) and REVISION.fullmatch(revision) is not None, "immutable_revision_required")
    nodes: dict = {}
    edges: dict = {}
    links: list = []
    unresolved: list = []
    manifest_hash = None
    truncated = False
    with analysis_scope(root, revision):
        try:
            _require(git(root, "rev-parse", "--verify", revision + "^{commit}").decode("ascii").strip() == revision,
                     "immutable_commit_required")
            entries, modules = _tree(root, revision)
            manifest = _read(root, revision, entries, {MANIFEST})
            _require(MANIFEST in manifest, "manifest_missing_or_unreadable")
            manifest_hash = sha256(manifest[MANIFEST].encode("utf-8")).hexdigest()
            declared = _parse_manifest(manifest[MANIFEST])
            # Read the selected sources in bounded batches; the manifest is
            # already read and reused by AnalysisContext, never from the worktree.
            sources = _read(root, revision, entries, _paths(declared) - {MANIFEST})
        except (GraphInputError, ValueError, TypeError, KeyError, SyntaxError, RecursionError, OSError, subprocess.SubprocessError) as exc:
            reason = str(exc) if isinstance(exc, GraphInputError) else "invalid_or_unavailable_input"
            return _report(revision, nodes, edges, [{"reason": reason}], links, manifest_hash)
        for link in sorted(declared, key=lambda row: row["id"]):
            try:
                new_nodes, new_edges, gaps = _link_graph(revision, link, sources, modules)
                candidate_nodes = {**nodes, **{row["node_id"]: row for row in new_nodes}}
                candidate_edges = {**edges, **{row["edge_id"]: row for row in new_edges}}
                status = {"link_id": link["id"], "status": "PARTIAL" if gaps else "DECLARED_GRAPH",
                          "event_scope": "declared" if "event" in link else "not_configured"}
                candidate = _report(revision, candidate_nodes, candidate_edges,
                                    unresolved + gaps, links + [status], manifest_hash)
                # Reserve space for bounded unresolved-link summaries.
                if (len(candidate_nodes) > MAX_NODES or len(candidate_edges) > MAX_EDGES
                        or len(canonical(candidate)) > MAX_REPORT_BYTES - 16384):
                    truncated = True
                    unresolved.append({"link_id": link["id"], "reason": "graph_budget"})
                    break
                nodes, edges = candidate_nodes, candidate_edges
                links.append(status)
                unresolved.extend(gaps)
            except (GraphInputError, ValueError, TypeError, KeyError, SyntaxError, RecursionError) as exc:
                reason = str(exc) if isinstance(exc, GraphInputError) else "missing_ambiguous_or_unsupported_source"
                unresolved.append({"link_id": link["id"], "reason": reason})
        if truncated:
            # Explicitly account for unprocessed links; do not imply their absence.
            accounted = {row["link_id"] for row in links + unresolved}
            unresolved.extend({"link_id": row["id"], "reason": "not_processed_after_budget"}
                              for row in declared if row["id"] not in accounted)
    return _report(revision, nodes, edges, unresolved, links, manifest_hash, truncated)


class LineageGraphAnalyzer(VeriOpsAnalyzer):
    name = "lineage_graph_engine"
    version = VERSION
    targets = (MANIFEST, "*.ts", "*.tsx", "*.py", "*.sql", "*.json")

    def analyze(self, root: Path | str, revision: str) -> dict:
        return audit(root, revision)


def main() -> int:
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True)
    parser.add_argument("--revision", required=True)
    args = parser.parse_args()
    report = audit(args.root, args.revision)
    print(json.dumps(report, sort_keys=True, indent=2))
    return 0 if report["complete_for_supported_scope"] else 3


if __name__ == "__main__":
    raise SystemExit(main())
