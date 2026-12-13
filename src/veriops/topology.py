"""Workspace metadata and conservative, revision-bound service graph."""
import re
from pathlib import PurePosixPath
from .tracked import tracked
from .projects import inventory
from .policy_engine import load_packs,DEFAULT_PACKS,OPTIONAL_PACKS

PROFILES={"monolith","modular_monolith","microservices","fullstack_pair"}
ID=re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,62}")

def validate_workspace(registry,body):
    if not isinstance(body,dict) or set(body)-{"id","projects","topology","policy_packs","ai_profile"}:
        raise ValueError("Invalid workspace.")
    ident=body.get("id");projects=body.get("projects");kind=body.get("topology","microservices")
    if not isinstance(ident,str) or not ID.fullmatch(ident) or not isinstance(projects,list) or not 1<=len(projects)<=20 or any(not isinstance(p,str) for p in projects) or len(set(projects))!=len(projects) or kind not in PROFILES:
        raise ValueError("Invalid workspace definition.")
    if (kind in {"monolith","modular_monolith"} and len(projects)!=1) or (kind=="fullstack_pair" and len(projects)!=2) or (kind=="microservices" and len(projects)<2):
        raise ValueError("Topology and project count do not match.")
    for p in projects: registry.get(p)
    packs=body.get("policy_packs")
    if packs is not None:
        if not isinstance(packs,list) or not packs or any(p not in (*DEFAULT_PACKS,*OPTIONAL_PACKS) for p in packs) or len(set(packs))!=len(packs):
            raise ValueError("Invalid policy pack selection.")
        load_packs(packs)
    profile=body.get("ai_profile")
    if profile is not None:
        from .ai_providers import DRIVERS
        if not isinstance(profile,dict) or set(profile)!={"driver","model"} or profile["driver"] not in DRIVERS or not isinstance(profile["model"],str) or not re.fullmatch(r"[A-Za-z0-9._:/-]{1,300}",profile["model"]):
            raise ValueError("AI profile permits driver/model only; credentials are operator environment configuration.")
    return {"id":ident,"projects":projects,"topology":kind,"policy_packs":packs,"ai_profile":profile}

def detect_topology(paths):
    names=set(paths)
    modules={tuple(PurePosixPath(p).parts[:2]) for p in names if len(PurePosixPath(p).parts)>2 and PurePosixPath(p).parts[0] in {"apps","packages","services","modules"}}
    return "modular_monolith" if len(modules)>1 or names&{"nx.json","turbo.json","pnpm-workspace.yaml","settings.gradle","settings.gradle.kts"} else "monolith"

def workspace_map(registry,workspace):
    rules=load_packs(workspace.get("policy_packs"))
    snapshots={}
    for ident in workspace["projects"]:
        item=registry.get(ident)
        snapshots[ident]=inventory(item["root"],policy_rules=rules)
    from .integration_audit import analyze
    result=analyze(registry,workspace["projects"],snapshots)
    return {"workspace":workspace,"projects":{p:{"revision":s["revision"],"coverage":s["coverage"],"scanned_files":s["scanned_files"],"policy_violations":s["policy_violations"]} for p,s in snapshots.items()},**result}
