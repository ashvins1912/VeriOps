"""Conservative path evidence; absence of a resolved path never proves dead code."""
import ast
from collections import defaultdict,deque
from .tracked import tracked
from .semantic_index import index
from .defect_analyzer import analyze_sources
from .analysis_context import parse_source
from .security import redact_data
from .assurance_models import VeriOpsAnalyzer,normalize_report

ROUTE_METHODS={"get","post","put","patch","delete","head","options","api_route","route"}
def annotate(graph,items,findings):
    symbols=defaultdict(list);entrypoints=set()
    for path,source in items:
        if not path.endswith(".py"):continue
        try:tree=parse_source(source)
        except (SyntaxError,ValueError,RecursionError):continue
        for fn in tree.body:
            if not isinstance(fn,(ast.FunctionDef,ast.AsyncFunctionDef)):continue
            key=(path,fn.name)
            symbols[path].append((fn.lineno,fn.end_lineno,key))
            for decorator in fn.decorator_list:
                if isinstance(decorator,ast.Call) and isinstance(decorator.func,ast.Attribute) and decorator.func.attr in ROUTE_METHODS and isinstance(decorator.func.value,ast.Name) and decorator.func.value.id in {"app","router","bp","blueprint"}:
                    entrypoints.add(key)
    edges=defaultdict(set)
    for call in graph.get("calls",[]):
        if call.get("evidence")=="direct_static_candidate":
            edges[(call["file"],call["caller"])].add((call["target_file"],call["target_symbol"]))
    predecessor={key:None for key in entrypoints}
    queue=deque(sorted(entrypoints))
    while queue:
        start=queue.popleft()
        for target in sorted(edges[start]):
            if target not in predecessor:
                predecessor[target]=start;queue.append(target)
    result=[]
    for finding in findings:
        row=dict(finding);path=row.get("file");line=row.get("line")
        matches=[key for start,end,key in symbols.get(path,[]) if type(line) is int and start<=line<=end]
        chain=[]
        if len(matches)==1 and matches[0] in predecessor:
            key=matches[0]
            while key is not None and len(chain)<128:
                chain.append({"file":key[0],"symbol":key[1]});key=predecessor[key]
            if key is None:chain.reverse()
            else:chain=[]
        row["reachability"]={"tag":"REACHABLE_FROM_ENTRYPOINT" if chain else "UNKNOWN","evidence_kind":"static_candidate_path" if chain else "unresolved","path":chain}
        result.append(row)
    return result

def audit(root,ref=None):
    revision,items,skipped=tracked(root,ref,lambda p:p.endswith((".py",".java",".js",".jsx",".ts",".tsx")))
    graph=index(root,ref=revision)
    report={"revision":revision,"findings":annotate(graph,items,analyze_sources(items)),"skipped":skipped+graph.get("skipped",0),"unresolved_calls":graph.get("unresolved_calls"),"parse_errors":graph.get("parse_errors",[]),"truncated":bool(graph.get("parse_errors") or graph.get("unresolved_calls")),"coverage":"Python lexical route entrypoints and conservative resolved direct calls only; not exploitability, full dataflow or CVE-to-symbol proof. Unknown paths never downgrade severity."}
    return normalize_report(report,items,"reachability_triage","2","CallPathProof")

class ReachabilityAnalyzer(VeriOpsAnalyzer):
    name="reachability_triage"
    version="2"
    targets=("*.py","*.java","*.js","*.jsx","*.ts","*.tsx")
    def analyze(self,root,revision):
        return audit(root,revision)

