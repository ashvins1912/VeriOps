"""Tenant-scoped committed-source QA operations. No arbitrary network or execution."""
import re
from .projects import git,inventory
from .analysis_context import analysis_scope

OPERATIONS=("deep-system","compliance","defects","scan-comparison","extended-scan","exact-rule-replay","semantic-index","impact-analysis","contract-diff","supply-chain","aibom","migrations","topology","benchmark","integration-gaps","declared-contracts","performance-profile","runtime-shield","jira-verify","incident-guard","security-perimeter","reachability-triage","perimeter-recheck","assurance-report","fullstack-lineage","lineage-recheck","compliance-verifier","incident-synthesizer","rollout-compatibility")
def validate_inputs(operation,base=None,spec=None):
    if type(operation) is not str or operation not in OPERATIONS:raise ValueError("Unsupported enterprise QA operation.")
    if base is not None and (not isinstance(base,str) or not re.fullmatch(r"[a-f0-9]{40}",base)):raise ValueError("Full immutable base commit required.")
    if operation in {"exact-rule-replay","scan-comparison","impact-analysis","contract-diff","perimeter-recheck","lineage-recheck","rollout-compatibility"} and not base:raise ValueError("Base commit required.")
    if base is not None and operation not in {"exact-rule-replay","scan-comparison","impact-analysis","contract-diff","supply-chain","perimeter-recheck","lineage-recheck","rollout-compatibility","assurance-report"}:raise ValueError("Base commit is not supported for this operation.")
    if operation=="exact-rule-replay":
        from .multirule_replay import replay_spec
        replay_spec(spec)
    elif operation in {"jira-verify","incident-guard"}:
        from .qa_inputs import text
        if not text(spec):raise ValueError("Bounded nonempty offline requirements or incident text required.")
    elif spec is not None:raise ValueError("Unexpected analysis text.")
def run(root,ref,operation,base=None,spec=None):
    validate_inputs(operation,base,spec)
    for value in (ref,base) if base is not None else (ref,):
        if not isinstance(value,str) or not re.fullmatch(r"[a-f0-9]{40}",value):raise ValueError("Full immutable commit required.")
        try:
            if git(root,"cat-file","-t",value).strip()!=b"commit":raise ValueError("Commit unavailable.")
        except Exception:raise ValueError("Commit unavailable.") from None
    if operation=="performance-profile":
        from .performance_profile import profile
        data=profile(root,3,ref=ref)
        data.pop("process_lifetime_peak_rss_bytes",None)
        for sample in data["samples"]:sample.pop("process_cpu_ms",None)
        data["coverage"]="Observed static analysis timings in shared QA process; not a production SLA."
        return data
    with analysis_scope(root,ref):
        if operation=="deep-system":
            from .deep_system import committed_report
            return committed_report(root,ref)
        if operation=="security-perimeter":
            from .security_perimeter import PerimeterAnalyzer
            return PerimeterAnalyzer().analyze(root,ref)
        if operation=="reachability-triage":
            from .reachability_triage import ReachabilityAnalyzer
            return ReachabilityAnalyzer().analyze(root,ref)
        if operation=="perimeter-recheck":
            from .security_perimeter import recheck
            return recheck(root,base,ref)
        if operation=="fullstack-lineage":
            from .fullstack_lineage_auditor import FullstackLineageAnalyzer
            return FullstackLineageAnalyzer().analyze(root,ref)
        if operation=="lineage-recheck":
            from .fullstack_lineage_auditor import recheck
            return recheck(root,base,ref)
        if operation=="compliance-verifier":
            from .compliance_verifier import ComplianceAnalyzer
            return ComplianceAnalyzer().analyze(root,ref)
        if operation=="incident-synthesizer":
            from .incident_synthesizer import IncidentAnalyzer
            return IncidentAnalyzer().analyze(root,ref)
        if operation=="rollout-compatibility":
            from .rollout_compatibility_gate import RolloutAnalyzer
            return RolloutAnalyzer(base).analyze(root,ref)
        if operation=="assurance-report":
            from datetime import datetime,timezone
            from .security_perimeter import PerimeterAnalyzer
            from .reachability_triage import ReachabilityAnalyzer
            from .release_attestation import build
            from .fullstack_lineage_auditor import FullstackLineageAnalyzer
            from .compliance_verifier import ComplianceAnalyzer
            analyzers=(PerimeterAnalyzer(),ReachabilityAnalyzer(),FullstackLineageAnalyzer(),ComplianceAnalyzer())
            reports={analyzer.name:analyzer.analyze(root,ref) for analyzer in analyzers}
            if base is not None:
                from .closed_loop import replay_assurance
                from .rollout_compatibility_gate import RolloutAnalyzer
                reports["closed_loop"]=replay_assurance(root,base,ref)
                reports["rollout_compatibility_gate"]=RolloutAnalyzer(base).analyze(root,ref)
            stamp=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            return {"revision":ref,"reports":reports,**build(ref,stamp,reports),"production_approved":False}
        if operation=="compliance":return inventory(root,ref)
        if operation=="exact-rule-replay":
            from .multirule_replay import replay,replay_spec
            return replay(root,base,ref,**replay_spec(spec))
        if operation=="extended-scan":
            from .extended_scan import scan
            return scan(root,ref)
        if operation=="scan-comparison":
            from .unified_findings import compare
            return compare(inventory(root,base)["unified_scan"],inventory(root,ref)["unified_scan"])
        if operation=="defects":
            from .defect_analyzer import defect_audit
            return defect_audit(root,ref=ref)
        if operation=="semantic-index":
            from .semantic_index import index
            return index(root,ref=ref)
        if operation=="impact-analysis":
            from .semantic_index import affected
            return affected(root,base,ref=ref)
        if operation=="contract-diff":
            from .contract_compatibility import audit
            return audit(root,base,ref=ref)
        if operation=="supply-chain":
            from .supply_chain_guard import supply_chain
            return supply_chain(root,base,verify_registries=False,ref=ref)
        if operation=="aibom":
            from .aibom import aibom
            return aibom(root,ref=ref)
        if operation=="migrations":
            from .migration_guard import migration_audit
            return migration_audit(root,ref=ref)
        if operation=="topology":
            from .topology import detect_topology
            from .tracked import tracked
            revision,items,skipped=tracked(root,ref=ref)
            return {"revision":revision,"topology":detect_topology([p for p,_ in items]),"skipped":skipped,"confidence":"heuristic"}
        if operation=="runtime-shield":
            from .runtime_shield import generate_shield
            return generate_shield(root,ref=ref)
        if operation=="jira-verify":
            from .jira_verifier import verify_requirements
            return verify_requirements(root,spec,ref=ref)
        if operation=="incident-guard":
            from .incident_guard import incident_guard
            return incident_guard(root,spec,ref=ref)
        if operation in {"integration-gaps","declared-contracts"}:
            class Registry:
                def get(self,ident):
                    if ident!="selected":raise ValueError("Unknown selected repository.")
                    return {"root":root}
            if operation=="integration-gaps":
                from .integration_audit import analyze
                return analyze(Registry(),["selected"],{"selected":inventory(root,ref)})
            from .service_contracts import compare_workspace
            return compare_workspace(Registry(),["selected"],{"selected":ref})
        from .accuracy_benchmark import benchmark
        return benchmark()
