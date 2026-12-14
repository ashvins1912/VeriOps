"""Static lineage invariants for the existing isolated staged-diff guard."""
from collections import Counter
import subprocess
from .analysis_context import analysis_scope
from .assurance_models import digest
from .lineage_graph_engine import MANIFEST, _tree, _read, _parse_manifest, _paths, _link_graph, audit
from .projects import revision
from .production_acceptance import canonical
from .semantic_index import module_name

def file_context(root,ref,path):
    graph=audit(root,ref)
    selected={n["node_id"] for n in graph["nodes"] if n["coordinate"]["file"]==path}
    edges=[e for e in graph["edges"] if e["from"] in selected or e["to"] in selected]
    return {"graph_sha256":graph["artifact_sha256"],"nodes":[n for n in graph["nodes"] if n["node_id"] in selected],
            "edges":edges,"unresolved":graph["unresolved"],"complete_for_supported_scope":graph["complete_for_supported_scope"],
            "production_approved":False}

def _semantic(nodes,edges):
    def key(n):
        return (n["layer"],n["kind"],n["symbol"],n["coordinate"]["file"])
    identities={n["node_id"]:key(n) for n in nodes}
    if len(set(identities.values()))!=len(identities):raise ValueError("Ambiguous semantic node identity.")
    properties={key(n):canonical(n["properties"]) for n in nodes}
    relations=Counter((e["kind"],e["relationship"],identities[e["from"]],identities[e["to"]]) for e in edges)
    return properties,relations

def review_staged(root,paths):
    """Compare declared links against the staged regular blobs, not live source.

    A removed relationship, changed field contract, or newly introduced required
    request field requires human review. This is an explicit preservation
    policy, not a semantic guarantee that a proposed change is unsafe.
    """
    from .mcp_guardrail_server import _blob
    ref=revision(root)
    body={"revision":ref,"configured":False,"allowed":True,"complete_for_supported_scope":False,
          "issues":[],"reviewed_links":[],"production_approved":False}
    def finish():
        return {**body,"artifact_sha256":digest(body)}
    try:
        with analysis_scope(root,ref):
            entries,modules=_tree(root,ref)
            if MANIFEST not in entries:
                body["coverage"]="No committed entity lineage manifest; existing guards remain in force."
                if MANIFEST in paths:body["allowed"]=False;body["issues"].append({"reason":"manifest_change_requires_review"})
                return finish()
            body["configured"]=True
            if MANIFEST in paths:raise ValueError("manifest_change_requires_review")
            sources=_read(root,ref,entries,{MANIFEST})
            links=_parse_manifest(sources[MANIFEST])
            selected=_paths(links)-{MANIFEST}
            old=_read(root,ref,entries,selected)
            new=dict(old)
            # An added Python file can introduce a colliding module name even
            # when not selected by the manifest.
            collision=any(p.endswith(".py") and p not in entries and module_name(p) in modules for p in paths)
            if collision:raise ValueError("new_module_collision")
            affected=[row for row in links if set(paths)&(_paths([row])-{MANIFEST})]
            for path in sorted(set(paths)&selected):
                new[path]=_blob(root,path,True)
            for row in affected:
                bn,be,bg=_link_graph(ref,row,old,modules)
                an,ae,ag=_link_graph(ref,row,new,modules)
                bp,br=_semantic(bn,be);ap,ar=_semantic(an,ae)
                issues=[]
                if bg or ag:issues.append("unresolved_contract_coverage")
                if set(bp)-set(ap):issues.append("removed_contract_entity")
                if any(bp[k]!=ap[k] for k in bp.keys()&ap.keys()):issues.append("changed_contract_properties")
                if br-ar:issues.append("removed_contract_relationship")
                if any(n["kind"]=="request_field" and n["properties"].get("required") is True and (n["layer"],n["kind"],n["symbol"],n["coordinate"]["file"]) not in bp for n in an):issues.append("new_required_request_field")
                body["reviewed_links"].append({"link_id":row["id"],"before_sha256":digest({"nodes":bn,"edges":be,"unresolved":bg}),"after_sha256":digest({"nodes":an,"edges":ae,"unresolved":ag})})
                body["issues"].extend({"link_id":row["id"],"reason":issue} for issue in issues)
            body["complete_for_supported_scope"]=bool(affected) and not body["issues"]
            body["unreviewed_declared_links"]=len(links)-len(affected)
            body["allowed"]=not body["issues"]
            body["coverage"]="Affected declared links only; structural preservation, not runtime security."
    except (ValueError,KeyError,TypeError,SyntaxError,RecursionError,OSError,subprocess.SubprocessError) as exc:
        body["allowed"]=False
        body["issues"].append({"reason":"lineage_review_incomplete"})
        body["coverage"]="Invalid, ambiguous or unavailable declared contract; review required."
    return finish()
