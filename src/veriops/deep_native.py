"""Native toolchain diagnostics. No network, install or target execution."""
import argparse
import importlib
from importlib.metadata import version,PackageNotFoundError
import json

GRAMMARS={
 "javascript":("tree_sitter_javascript","language","const value = 1;"),
 "typescript":("tree_sitter_typescript","language_typescript","const value: number = 1;"),
 "tsx":("tree_sitter_typescript","language_tsx","const A = () => <div/>;"),
 "go":("tree_sitter_go","language","package main\nfunc main() {}"),
 "java":("tree_sitter_java","language","class A { int n = 1; }"),
 "html":("tree_sitter_html","language","<div>fixture</div>"),
 "css":("tree_sitter_css","language",".fixture { width: 100px; }"),
 "json":("tree_sitter_json","language",'{"value":1}'),
 "yaml":("tree_sitter_yaml","language","value: 1\n"),
}
from .deep_ingest import LANGUAGES
NOT_BUNDLED=set(LANGUAGES.values())-set(GRAMMARS)-{"python"}

class ParserUnavailable(ValueError):
    pass

def parser_for(lang):
    if lang not in GRAMMARS:raise ParserUnavailable("grammar_not_bundled")
    module_name,entry,_=GRAMMARS[lang]
    try:ts=importlib.import_module("tree_sitter")
    except (ImportError,OSError):raise ParserUnavailable("tree_sitter_core_missing_or_unloadable") from None
    try:module=importlib.import_module(module_name)
    except (ImportError,OSError):raise ParserUnavailable("tree_sitter_grammar_missing_or_unloadable") from None
    try:return ts.Parser(ts.Language(getattr(module,entry)()))
    except (AttributeError,TypeError,ValueError,RuntimeError,OSError):raise ParserUnavailable("tree_sitter_grammar_incompatible") from None

def installed_version(name):
    try:return version(name)
    except PackageNotFoundError:return None

def readiness():
    rows=[]
    for lang,(module,_,sample) in sorted(GRAMMARS.items()):
        try:
            parsed=parser_for(lang).parse(sample.encode("utf-8"))
            status="READY" if not parsed.root_node.has_error else "SMOKE_FAILED"
            reason=None if status=="READY" else "synthetic_parse_error"
        except ParserUnavailable as e:status="UNAVAILABLE";reason=str(e)
        except (AttributeError,TypeError,ValueError,OSError,RuntimeError):status="SMOKE_FAILED";reason="synthetic_parse_failed"
        rows.append({"language":lang,"status":status,"reason":reason,"version":installed_version(module.replace("_","-"))})
    try:
        import z3
        solver=z3.Solver();solver.set(timeout=100);x=z3.Int("veriops_fixture");solver.add(x==1,x==2)
        solver_ready=solver.check()==z3.unsat
    except (ImportError,AttributeError,TypeError,ValueError,OSError,RuntimeError):solver_ready=False
    return {"bundled_ready":all(r["status"]=="READY" for r in rows) and solver_ready,
            "tree_sitter_version":installed_version("tree-sitter"),"parsers":rows,
            "solver":{"status":"READY" if solver_ready else "UNAVAILABLE","version":installed_version("z3-solver")},
            "not_bundled":sorted(NOT_BUNDLED),"scope":"Synthetic parser/solver readiness only; no application runtime or integration execution."}

if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--require-ready",action="store_true");args=p.parse_args()
    report=readiness();print(json.dumps(report,indent=2))
    raise SystemExit(1 if args.require_ready and not report["bundled_ready"] else 0)
