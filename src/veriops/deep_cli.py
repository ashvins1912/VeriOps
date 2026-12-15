"""CLI orchestration. Reuses registered Git checkouts; never fetches implicitly."""
from pathlib import Path
from .deep_ingest import archive,directory,committed
from .deep_system import build_snapshot,analyze,impact,sarif,ParseSession
from .deep_registry import KnowledgeRegistry

def run(args):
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
