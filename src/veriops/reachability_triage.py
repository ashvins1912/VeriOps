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



def annotate_lineage(graph, findings, *, expected_revision):
    """Score exact graph coordinates, not arbitrary caller-supplied reachability.

    A declared route is not proof of public exposure or authentication. Only
    direct static candidate edges are traversed. Missing paths remain UNKNOWN;
    unknown exposure receives the conservative maximum exposure weight.
    """
    import re
    from .assurance_models import digest
    from .production_acceptance import canonical
    from .lineage_graph_engine import MAX_NODES, MAX_EDGES, MAX_REPORT_BYTES
    if (not isinstance(expected_revision,str) or not re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}",expected_revision)
            or type(graph) is not dict or graph.get("revision")!=expected_revision
            or graph.get("analyzer")!="lineage_graph_engine" or graph.get("schema_version")!=1
            or graph.get("production_approved") is not False or len(canonical(graph))>MAX_REPORT_BYTES
            or graph.get("artifact_sha256")!=digest({k:v for k,v in graph.items() if k!="artifact_sha256"})):
        raise ValueError("Invalid lineage graph identity.")
    nodes,edges=graph.get("nodes"),graph.get("edges")
    if type(nodes) is not list or type(edges) is not list or len(nodes)>MAX_NODES or len(edges)>MAX_EDGES:
        raise ValueError("Invalid graph budget.")
    by_id={};coordinates=defaultdict(list);adjacency=defaultdict(list)
    for n in nodes:
        if type(n) is not dict or n.get("revision")!=expected_revision or n.get("node_id")!=digest({k:v for k,v in n.items() if k not in {"node_id","evidence_sha256"}}) or n["node_id"] in by_id:
            raise ValueError("Invalid node identity.")
        c=n["coordinate"]
        if (type(c) is not dict or type(c.get("file")) is not str or type(c.get("line")) is not int or c["line"]<1
                or not re.fullmatch(r"[a-f0-9]{64}",c.get("source_text_sha256","")) or n.get("evidence_sha256")!=digest(c)):
            raise ValueError("Invalid node coordinate.")
        by_id[n["node_id"]]=n
        coordinates[(c["file"],c["line"])].append(n["node_id"])
    seen=set()
    for e in edges:
        if type(e) is not dict or e.get("revision")!=expected_revision or e.get("edge_id")!=digest({k:v for k,v in e.items() if k not in {"edge_id","evidence_sha256"}}) or e.get("evidence_sha256")!=e["edge_id"] or e["edge_id"] in seen or e.get("from") not in by_id or e.get("to") not in by_id:
            raise ValueError("Invalid edge identity.")
        seen.add(e["edge_id"])
        if (e.get("relationship")=="DIRECT_STATIC_CANDIDATE" and e.get("kind") in {"API_SERVICE_CALL","SERVICE_ORM_CALL"}):
            adjacency[(e["link_id"],e["from"])].append(e)
    predecessors={};queue=deque()
    for key in sorted(adjacency):
        link,node=key
        if by_id[node]["kind"]=="api_handler":
            predecessors[key]=None;queue.append(key)
    # Also recognize an API anchor with no outgoing call. Never classify its
    # authentication or internet exposure from a decorator alone.
    paths=defaultdict(list)
    for n in nodes:
        if n["kind"]=="api_handler":paths[n["node_id"]].append([])
    while queue:
        key=queue.popleft()
        for e in sorted(adjacency[key],key=lambda x:x["edge_id"]):
            nxt=(key[0],e["to"])
            if nxt not in predecessors:
                predecessors[nxt]=(key,e["edge_id"]);queue.append(nxt)
    for key,prev in predecessors.items():
        if prev is None:continue
        chain=[];cursor=key
        while predecessors[cursor] is not None and len(chain)<128:
            cursor,edge=predecessors[cursor];chain.append(edge)
        if predecessors[cursor] is None:paths[key[1]].append(list(reversed(chain)))
    if type(findings) is not list or len(findings)>500:raise ValueError("Finding budget.")
    rows=[]
    severity_weight={"CRITICAL":100,"HIGH":80,"MEDIUM":50,"LOW":25,"INFO":10}
    sensitivity_weight={"PII":100,"PCI":100,"PHI":100,"AUTH_SECRET":100,"PUBLIC":50,"UNKNOWN":100}
    for f in findings:
        if type(f) is not dict or f.get("revision")!=expected_revision or f.get("severity") not in severity_weight or type(f.get("file")) is not str or type(f.get("line")) is not int or f["line"]<1:
            raise ValueError("Invalid revision-bound finding.")
        classification=f.get("classification","UNKNOWN")
        if classification not in sensitivity_weight:raise ValueError("Invalid classification.")
        matches=coordinates.get((f["file"],f["line"]),[])
        if "source_text_sha256" in f:
            matches=[nid for nid in matches if by_id[nid]["coordinate"]["source_text_sha256"]==f["source_text_sha256"]]
        candidates=[(nid,chain) for nid in matches for chain in paths[nid]]
        # Ambiguous anchors do not resolve a finding. Unknown is never dead code.
        resolved=len(matches)==1 and bool(candidates)
        chosen=min((chain for _,chain in candidates),key=lambda p:(len(p),p)) if resolved else []
        confidence=f.get("confidence","HEURISTIC_UNVERIFIED")
        if confidence not in {"DETERMINISTIC","HEURISTIC_UNVERIFIED"}:raise ValueError("Invalid finding confidence.")
        # Prioritization, not exploitability. Unknown never discounts severity.
        weight=100 if confidence=="DETERMINISTIC" else 75
        score=(severity_weight[f["severity"]]*sensitivity_weight[classification]*weight+9999)//10000
        body={"revision":expected_revision,"finding_sha256":digest(f),
              "graph_sha256":graph["artifact_sha256"],"reachability":"REACHABLE_FROM_ENTRYPOINT_CANDIDATE" if resolved else "UNKNOWN",
              "network_exposure":"UNKNOWN","authentication":"UNKNOWN","path_edge_ids":chosen,
              "risk_score":score,"weights":{"severity":severity_weight[f["severity"]],"exposure":100,"reachability":100,"sensitivity":sensitivity_weight[classification],"confidence":weight},
              "source_confidence":confidence,"confidence":"HEURISTIC_UNVERIFIED","production_approved":False}
        rows.append({**body,"evidence_sha256":digest(body)})
    result={"revision":expected_revision,"graph_sha256":graph["artifact_sha256"],"rows":rows,
            "complete_for_supported_scope":graph.get("complete_for_supported_scope") is True,
            "unknown_findings":sum(row["reachability"]=="UNKNOWN" for row in rows),
            "production_approved":False,"coverage":"Exact node coordinates and bounded direct static paths only; unknown exposure and authentication, no dead-code or exploitability proof."}
    return {**result,"artifact_sha256":digest(result)}
