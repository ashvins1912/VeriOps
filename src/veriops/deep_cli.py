"""CLI orchestration. Reuses registered Git checkouts; never fetches implicitly."""
from pathlib import Path
from .deep_ingest import archive,directory,committed
from .deep_system import build_snapshot,analyze,impact,sarif,ParseSession
from .deep_registry import KnowledgeRegistry

def workspace_report(registry,workspace_id):
    """Analyze only explicitly registered local members, pinning every revision first."""
    from .projects import revision
    from .deep_system import ident,digest
    from .production_acceptance import canonical
    ident(workspace_id)
    workspace=registry.workspace(workspace_id)
    members=workspace["projects"]
    if type(members) is not list or not 1<=len(members)<=16 or len(set(members))!=len(members):raise ValueError("Workspace exceeds bounded analysis scope.")
    selected=[]
    for member in sorted(members):
        ident(member)
        root=Path(registry.get(member)["root"]).resolve()
        selected.append((member,root,revision(root)))
    return pinned_workspace_report(workspace_id,selected)

def pinned_workspace_report(workspace_id,selected):
    from .deep_system import ident,digest
    from .production_acceptance import canonical
    ident(workspace_id)
    if not 1<=len(selected)<=16 or len({member for member,_,_ in selected})!=len(selected):raise ValueError("Invalid workspace source selection.")
    if len({root for _,root,_ in selected})!=len(selected):raise ValueError("Workspace contains duplicate repository roots.")
    snapshots=[];total_nodes=total_edges=total_bytes=0
    for member,root,ref in selected:
        actual,items,skipped=committed(root,ref)
        snapshot=build_snapshot(member,items,skipped,"git",actual)
        total_nodes+=len(snapshot["nodes"]);total_edges+=len(snapshot["edges"]);total_bytes+=len(canonical(snapshot))
        if total_nodes>80000 or total_edges>160000 or total_bytes>32*1024*1024:raise ValueError("Workspace graph budget exceeded.")
        snapshots.append(snapshot)
    report=analyze(snapshots)
    report={k:v for k,v in report.items() if k!="report_sha256"}
    from .deep_native import readiness
    report["native_toolchain"]=readiness()
    report["verification_mode"]={"static_contract_review":True,"application_runtime_executed":False,"full_integration_verified":False}
    report["graph_counts"]={"files":sum(len(s["files"]) for s in snapshots),"nodes":total_nodes,"edges":total_edges}
    by_id={n["id"]:n["location"] for s in snapshots for n in s["nodes"]}
    report["integration_evidence"]=[{"call":c["call"],"source":by_id.get(c["call"]),"target":by_id.get(c.get("contract"))} for c in report["integration_checks"]]
    report["coverage_details"]={"all_selected_sources_evaluated":False,"skipped_files":sum(s["skipped_sources"] for s in snapshots)}
    report["workspace_id"]=workspace_id
    report["revisions"]={member:ref for member,_,ref in selected}
    report["workspace_scope"]="Explicit local registry members pinned before processing; no remote discovery or execution."
    return {**report,"report_sha256":digest(report)}

def run(args):
    if getattr(args,"workspace",None):
        if args.revision or args.base or args.peer or args.knowledge_registry or args.format=="graph":
            raise ValueError("Workspace analysis uses its pinned members only; select JSON or SARIF.")
        from .projects import ProjectRegistry
        report=workspace_report(ProjectRegistry(args.registry),args.workspace)
        return sarif(report) if args.format=="sarif" else report
    if args.project:
        from .projects import ProjectRegistry
        project=ProjectRegistry(args.registry).get(args.project)
        root=project["root"];ref,items,skipped=committed(root,args.revision);kind="git"
    elif args.root:
        root=Path(args.root);ref,items,skipped=committed(root,args.revision);kind="git"
    elif args.archive:
        items,skipped=archive(args.archive);root=None;ref=None;kind="archive"
    else:
        items,skipped=directory(args.directory);root=None;ref=None;kind="directory"
    if kind!="git" and (args.revision or args.base):raise ValueError("Revision and base require a committed Git checkout.")
    session=ParseSession()
    snapshot=build_snapshot(args.project or args.name,items,skipped,kind,ref,parse_session=session)
    if args.knowledge_registry and (root is not None or args.directory):
        source_root=Path(root if root is not None else args.directory).resolve()
        if Path(args.knowledge_registry).resolve().is_relative_to(source_root):raise ValueError("Knowledge registry must be outside analyzed source.")
    registry=KnowledgeRegistry(args.knowledge_registry) if args.knowledge_registry else None
    peers=[]
    if args.peer and registry is None:raise ValueError("Peer snapshots require a knowledge registry.")
    if len(args.peer or [])>15:raise ValueError("Peer budget exceeded.")
    for peer in args.peer or []:
        project,sep,rev=peer.partition(":")
        if not sep:raise ValueError("Peer must be PROJECT:REVISION.")
        peers.append(registry.get(project,rev))
    report=analyze([snapshot,*peers])
    if args.base:
        old_ref,old_items,old_skipped=committed(root,args.base)
        old=build_snapshot(snapshot["project"],old_items,old_skipped,"git",old_ref,parse_session=session)
        report={"analysis":report,"impact":impact(old,snapshot,peers),"parse_reuse":{"python_parses":session.parses,"python_reuses":session.reuses,"scope":"request_local_exact_content_only"}}
    if registry:registry.put(snapshot)
    if args.format=="sarif":
        if args.base:raise ValueError("Use JSON for combined diff impact and analysis.")
        return sarif(report)
    if args.format=="graph":return snapshot
    return report
