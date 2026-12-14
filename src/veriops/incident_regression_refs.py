"""Map synthetic trace metadata to committed AST nodes and reviewed fixture references."""
import ast
import re
from hashlib import sha256
from .lineage_graph_engine import audit as graph_audit
from .lineage_parsers import safe_path
from .projects import git
from .tracked import tracked
from .analysis_context import analysis_scope
from .assurance_models import digest
from .security import redact_data

def map_trace(root,revision,frames,*,fixture_path,expected_fixture_sha256):
    if type(revision) is not str or not re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}",revision) or git(root,"rev-parse","--verify",revision+"^{commit}").decode().strip()!=revision:raise ValueError("Immutable revision required.")
    if not safe_path(fixture_path) or not fixture_path.startswith("tests/") or type(expected_fixture_sha256) is not str or not re.fullmatch(r"[a-f0-9]{64}",expected_fixture_sha256):raise ValueError("Reviewed fixture reference required.")
    if type(frames) is not list or not 1<=len(frames)<=64:raise ValueError("Frame budget.")
    clean=[]
    fields={"fixture_scope","revision","file","line","source_text_sha256","exception"}
    for f in frames:
        if type(f) is not dict or set(f)!=fields or f["fixture_scope"]!="synthetic" or f["revision"]!=revision or not safe_path(f["file"]) or not f["file"].endswith(".py") or type(f["line"]) is not int or not 1<=f["line"]<=262144 or type(f["source_text_sha256"]) is not str or not re.fullmatch(r"[a-f0-9]{64}",f["source_text_sha256"]) or type(f["exception"]) is not str or f["exception"] not in {"KeyError","ValueError","TypeError","IndexError","AttributeError","TimeoutError"} or redact_data(f)!=f:
            raise ValueError("Only sanitized synthetic frame metadata accepted.")
        clean.append(dict(f))
    if len({digest(f) for f in clean})!=len(clean):raise ValueError("Duplicate frame.")
    paths={f["file"] for f in clean}|{fixture_path}
    with analysis_scope(root,revision):
        _,items,skip=tracked(root,revision,lambda p:p in paths)
    sources=dict(items)
    if skip or set(sources)!=paths or sum(len(s.encode()) for s in sources.values())>2*1024*1024:raise ValueError("Source evidence unavailable.")
    fixture=sources[fixture_path]
    if sha256(fixture.encode()).hexdigest()!=expected_fixture_sha256:raise ValueError("Fixture digest mismatch.")
    graph=graph_audit(root,revision)
    mapped=[];gaps=[]
    for f in clean:
        source=sources[f["file"]]
        if sha256(source.encode()).hexdigest()!=f["source_text_sha256"]:raise ValueError("Frame source digest mismatch.")
        try:
            tree=ast.parse(source)
            if sum(1 for _ in ast.walk(tree))>20000:raise ValueError("AST budget.")
        except (ValueError,SyntaxError,RecursionError):gaps.append({"frame_sha256":digest(f),"reason":"unsupported_ast"});continue
        # Exact statement start, not a guessed enclosing function. Multiple
        # same-line statements are ambiguous and remain unbound.
        hits=[n for n in ast.walk(tree) if isinstance(n,ast.stmt) and n.lineno==f["line"]]
        if len(hits)!=1:gaps.append({"frame_sha256":digest(f),"reason":"ambiguous_or_missing_statement"});continue
        node=hits[0]
        refs=[n["node_id"] for n in graph["nodes"] if n["coordinate"]["file"]==f["file"] and n["coordinate"]["line"]==f["line"] and n["coordinate"]["source_text_sha256"]==f["source_text_sha256"]]
        body={"frame_sha256":digest(f),"file":f["file"],"line":f["line"],"source_text_sha256":f["source_text_sha256"],
              "ast_sha256":sha256(ast.dump(node,include_attributes=False).encode()).hexdigest(),"graph_node_ids":sorted(refs),
              "fixture_path":fixture_path,"fixture_sha256":expected_fixture_sha256,
              "status":"REVIEWED_FIXTURE_REFERENCE","red_verified":False,"green_verified":False}
        mapped.append({**body,"evidence_sha256":digest(body)})
    body={"revision":revision,"trace_sha256":digest(clean),"graph_sha256":graph["artifact_sha256"],"mapped":mapped,"unresolved":gaps,
          "graph_complete_for_supported_scope":graph["complete_for_supported_scope"],"complete_for_supported_scope":not gaps,
          "production_approved":False,"coverage":"Exact committed Python statement and reviewed fixture reference only. No raw traces, generated code execution, root-cause proof or runtime recovery."}
    return {**body,"artifact_sha256":digest(body)}
