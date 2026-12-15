"""Shared application service for universal audit CLI and local REST."""
from .security import redact_data

def audit(registry,kind,body,*,pinned_revision=None):
    from .qa_inputs import validate_local
    validate_local(kind,body)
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
    if kind=="deep-workspace":
        if set(body)!={"workspace_id"}:raise ValueError("Select one registered workspace.")
        from .deep_cli import workspace_report
        return workspace_report(registry,body["workspace_id"])
    if kind=="declared-contracts":
        from .service_contracts import compare_workspace
        if set(body)=={"workspace_id"}:return compare_workspace(registry,registry.workspace(body["workspace_id"])["projects"])
        if set(body)=={"project_id"}:return compare_workspace(registry,[body["project_id"]])
        raise ValueError("Select project or workspace.")
    if kind=="integration-gaps":
        from .integration_audit import analyze
        from .topology import workspace_map
        if set(body)=={"workspace_id"}:
            return workspace_map(registry,registry.workspace(body["workspace_id"]))
        if set(body)=={"project_id"}:
            return analyze(registry,[body["project_id"]])
        raise ValueError("Select one project or workspace.")
    fields={"project_id"}
    if kind in {"impact-analysis","contract-diff","scan-comparison"}:fields|={"base"}
    if kind=="performance-profile":fields|={"iterations"}
    if kind=="exact-rule-replay":fields|={"base","spec"}
    if kind=="auto-heal":fields|={"confirm_trusted_code","expected_revision","remediation_target"}
    if kind=="jira-verify":fields|={"spec","issue"}
    if kind=="incident-guard":fields|={"incident"}
    if kind=="supply-chain":fields|={"base","verify_registries"}
    if kind=="aibom":fields|={"approved"}
    if kind=="compliance":fields|={"policy_packs"}
    if kind not in {"deep-system","jira-verify","incident-guard","supply-chain","aibom","migrations","topology","compliance","defects","scan-comparison","extended-scan","exact-rule-replay","remediation-history","runtime-shield","auto-heal","semantic-index","impact-analysis","contract-diff","performance-profile"} or set(body)-fields or "project_id" not in body:
        raise ValueError("Invalid audit parameters.")
    project=registry.get(body["project_id"])
    root=project["root"]
    if kind=="deep-system":
        from .deep_system import committed_report
        return committed_report(root,pinned_revision)
    if kind=="semantic-index":
        from .semantic_index import index
        return index(root,ref=pinned_revision)
    if kind=="impact-analysis":
        from .semantic_index import affected
        return affected(root,body.get("base"),ref=pinned_revision)
    if kind=="contract-diff":
        from .contract_compatibility import audit as diff
        return diff(root,body.get("base"),ref=pinned_revision)
    if kind=="performance-profile":
        from .performance_profile import profile
        return profile(root,body.get("iterations",3),ref=pinned_revision)
    if kind=="remediation-history":
        return {"receipts":registry.state.remediation_history(registry.namespace,body["project_id"]),"production_approved":False}
    if kind=="exact-rule-replay":
        from .multirule_replay import replay,replay_spec
        from .projects import revision
        return replay(root,body.get("base"),pinned_revision or revision(root),**replay_spec(body.get("spec")))
    if kind=="extended-scan":
        from .extended_scan import scan
        from .projects import revision
        return scan(root,pinned_revision or revision(root))
    if kind=="scan-comparison":
        from .projects import inventory,revision,git
        from .unified_findings import compare
        import re
        old=body.get("base");head=pinned_revision or revision(root)
        if type(old) is not str or not re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}",old) or git(root,"cat-file","-t",old).strip()!=b"commit":raise ValueError("Immutable base required.")
        return compare(inventory(root,old)["unified_scan"],inventory(root,head)["unified_scan"])
    if kind=="defects":
        from .defect_analyzer import defect_audit
        return defect_audit(root,ref=pinned_revision)
    if kind=="runtime-shield":
        from .runtime_shield import generate_shield
        return generate_shield(root,ref=pinned_revision)
    if kind=="auto-heal":
        if not project["trusted"] or body.get("confirm_trusted_code") is not True:
            raise ValueError("Authorize trusted execution and confirm the current revision.")
        from .autonomous_healer import auto_heal
        from .projects import revision
        import re
        ref=revision(root)
        if pinned_revision is not None and pinned_revision!=ref:raise ValueError("Repository changed before repair.")
        target=body.get("remediation_target")
        expected=body.get("expected_revision")
        if "remediation_target" in body or "expected_revision" in body:
            if type(target) is not str or not re.fullmatch(r"[a-f0-9]{64}",target) or expected!=ref:
                raise ValueError("Selected finding or revision is stale or invalid; rescan.")
        proof=auto_heal(root,True,project.get("policy_packs"),ref=ref,target=target)
        from .remediation_receipts import receipt
        record=receipt(body["project_id"],proof,ref,target)
        registry.state.save_remediation_receipt(registry.namespace,body["project_id"],record)
        return {**proof,"remediation_receipt_sha256":record["receipt_sha256"]}
    if kind=="compliance":
        from .projects import inventory
        from .policy_engine import load_packs,DEFAULT_PACKS,OPTIONAL_PACKS
        packs=body.get("policy_packs")
        if not isinstance(packs,list) or not packs or any(p not in (*DEFAULT_PACKS,*OPTIONAL_PACKS) for p in packs) or len(set(packs))!=len(packs):raise ValueError("Select installed policy packs.")
        return inventory(root,ref=pinned_revision,policy_rules=load_packs(packs))
    if kind=="jira-verify":
        from .jira_verifier import jira_spec,verify_requirements
        if ("spec" in body)==("issue" in body):raise ValueError("Choose one requirements source.")
        return verify_requirements(root,body["spec"] if "spec" in body else jira_spec(body["issue"]),ref=pinned_revision)
    if kind=="incident-guard":
        from .incident_guard import incident_guard
        return incident_guard(root,body["incident"],ref=pinned_revision)
    if kind=="supply-chain":
        from .supply_chain_guard import supply_chain
        return supply_chain(root,body.get("base"),body.get("verify_registries",False),ref=pinned_revision)
    if kind=="aibom":
        from .aibom import aibom
        return aibom(root,body.get("approved"),ref=pinned_revision)
    if kind=="migrations":
        from .migration_guard import migration_audit
        return migration_audit(root,ref=pinned_revision)
    from .topology import detect_topology
    from .tracked import tracked
    ref,items,skipped=tracked(root,ref=pinned_revision)
    return {"revision":ref,"topology":detect_topology([p for p,_ in items]),"skipped":skipped,"confidence":"heuristic"}

KINDS=("deep-workspace","deep-system","project-profile","remove-workspace","integration-gaps","jira-verify","pentest","load-test","chaos-test","aibom","supply-chain","migrations","incident-guard","topology","compliance","defects","scan-comparison","extended-scan","exact-rule-replay","remediation-history","runtime-shield","auto-heal","semantic-index","impact-analysis","contract-diff","performance-profile","declared-contracts")

def checked_audit(registry,kind,body):
    from .qa_results import seal,CATALOG,MULTI,ACTIVE,UNBOUND
    from .projects import revision
    if kind not in CATALOG:raise ValueError("Not a QA analysis operation.")
    from .qa_inputs import validate_local
    validate_local(kind,body)
    ref=None
    project=body.get("project_id")
    if kind not in MULTI|ACTIVE|UNBOUND:
        ref=revision(registry.get(project)["root"])
    data=audit(registry,kind,body,pinned_revision=ref)
    return seal(kind,data,expected_revision=ref,project_id=project)
