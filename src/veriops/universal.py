"""Shared application service for universal audit CLI and local REST."""
from .security import redact_data

def audit(registry,kind,body):
    if not isinstance(body,dict):raise ValueError("Object required.")
    if kind in {"pentest","load-test","chaos-test"}:
        fields={"target","confirm_authorized_target"}
        if kind=="pentest":
            from .security_pentest import pentest as fn
            fields|={"protected"}
        elif kind=="load-test":
            from .load_tester import run_load as fn
            fields|={"vus","duration_sec","ramp_up_sec","max_p95_ms","max_error_rate"}
        else:
            from .chaos_runner import chaos_test as fn
            fields|={"latency_ms","error_rate_pct","fault_status","malformed_json"}
        if set(body)-fields or not {"target","confirm_authorized_target"}<=set(body):
            raise ValueError("Invalid active QA parameters.")
        return fn(**body)
    if kind=="project-profile":
        if set(body)!={"project_id","policy_packs","ai_profile"}:raise ValueError("Invalid project profile.")
        return registry.save_profile(body["project_id"],{"policy_packs":body["policy_packs"],"ai_profile":body["ai_profile"]})
    if kind=="remove-workspace":
        if set(body)!={"workspace_id"} or not isinstance(body["workspace_id"],str):raise ValueError("Select one workspace.")
        registry.delete_workspace(body["workspace_id"])
        return {"removed":True}
    if kind=="integration-gaps":
        from .integration_audit import analyze
        from .topology import workspace_map
        if set(body)=={"workspace_id"}:
            return workspace_map(registry,registry.workspace(body["workspace_id"]))
        if set(body)=={"project_id"}:
            return analyze(registry,[body["project_id"]])
        raise ValueError("Select one project or workspace.")
    fields={"project_id"}
    if kind=="jira-verify":fields|={"spec","issue"}
    if kind=="incident-guard":fields|={"incident"}
    if kind=="supply-chain":fields|={"base","verify_registries"}
    if kind=="aibom":fields|={"approved"}
    if kind=="compliance":fields|={"policy_packs"}
    if kind not in {"jira-verify","incident-guard","supply-chain","aibom","migrations","topology","compliance"} or set(body)-fields or "project_id" not in body:
        raise ValueError("Invalid audit parameters.")
    root=registry.get(body["project_id"])["root"]
    if kind=="compliance":
        from .projects import inventory
        from .policy_engine import load_packs,DEFAULT_PACKS,OPTIONAL_PACKS
        packs=body.get("policy_packs")
        if not isinstance(packs,list) or not packs or any(p not in (*DEFAULT_PACKS,*OPTIONAL_PACKS) for p in packs) or len(set(packs))!=len(packs):raise ValueError("Select installed policy packs.")
        return inventory(root,policy_rules=load_packs(packs))
    if kind=="jira-verify":
        from .jira_verifier import jira_spec,verify_requirements
        if ("spec" in body)==("issue" in body):raise ValueError("Choose one requirements source.")
        return verify_requirements(root,body["spec"] if "spec" in body else jira_spec(body["issue"]))
    if kind=="incident-guard":
        from .incident_guard import incident_guard
        return incident_guard(root,body["incident"])
    if kind=="supply-chain":
        from .supply_chain_guard import supply_chain
        return supply_chain(root,body.get("base"),body.get("verify_registries",False))
    if kind=="aibom":
        from .aibom import aibom
        return aibom(root,body.get("approved"))
    if kind=="migrations":
        from .migration_guard import migration_audit
        return migration_audit(root)
    from .topology import detect_topology
    from .tracked import tracked
    ref,items,skipped=tracked(root)
    return {"revision":ref,"topology":detect_topology([p for p,_ in items]),"skipped":skipped,"confidence":"heuristic"}

KINDS=("project-profile","remove-workspace","integration-gaps","jira-verify","pentest","load-test","chaos-test","aibom","supply-chain","migrations","incident-guard","topology","compliance")
