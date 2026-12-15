import argparse
import json
from pathlib import Path
from .discovery import write_map
from .pipeline import heal
from .projects import inventory
from .policy_engine import load_packs

def main():
    parser = argparse.ArgumentParser(prog="veriops")
    commands = parser.add_subparsers(dest="command", required=True)
    audit = commands.add_parser("discover", help="inventory Python services and static review leads")
    audit.add_argument("--root", default=".")
    audit.add_argument("--workspace",help="Registered workspace ID")
    audit.add_argument("--policy-pack",default=None,help="Comma-separated installed policy packs")
    audit.add_argument("--policy-directory",help="Explicit locally trusted directory for custom declarative policy packs")
    audit.add_argument("--output", default="docs/system-map.json")
    run = commands.add_parser("heal", help="verify a trusted patch recipe in a temporary Git worktree")
    run.add_argument("--root", default=".")
    run.add_argument("--recipe", required=True)
    run.add_argument("--output", default=".veriops/run")
    guard=commands.add_parser("init-guardrails",help="Print or explicitly write agent guardrail instructions")
    guard.add_argument("--root",default=".")
    guard.add_argument("--write",action="store_true",help="Create AGENTS.md and .cursorrules only if absent")
    export=commands.add_parser("export",help="Export static findings to SARIF 2.1.0")
    export.add_argument("--format",choices=["sarif","md","json","xlsx"],required=True)
    export.add_argument("--root",default=".")
    export.add_argument("--output")
    check=commands.add_parser("ci-check",help="Gate changed committed files on policy findings")
    check.add_argument("--root",default=".")
    check.add_argument("--base",help="Base commit or ref; defaults to CI merge request base or first parent")
    check.add_argument("--fail-on",default="BLOCKER,HIGH")
    check.add_argument("--sarif-out",default="veriops.sarif")
    doctor=commands.add_parser("doctor",help="Check environment prerequisites")
    doctor.add_argument("--root",default=".")
    doctor.add_argument("--json",action="store_true")
    doctor.add_argument("--probe-provider",action="store_true")
    parser.add_argument("--registry",default=".veriops/projects.json",help="Local project registry namespace")
    ws=commands.add_parser("workspace")
    ws.add_argument("action",choices=["list","add","show","remove"])
    ws.add_argument("--id")
    ws.add_argument("--projects",nargs="+")
    ws.add_argument("--topology",default="microservices")
    ws.add_argument("--policy-pack",help="Comma-separated policy pack names")
    for name in ("integration-audit","verify-jira","incident-guard","aibom","supply-chain","migration-audit","pentest","load-test","chaos-test"):
        cmd=commands.add_parser(name)
        cmd.add_argument("--output")
        if name in ("pentest","load-test","chaos-test"):
            cmd.add_argument("--target",required=True)
            cmd.add_argument("--confirm-authorized",action="store_true")
            if name=="pentest":cmd.add_argument("--protected",action="store_true")
            if name=="load-test":
                cmd.add_argument("--vus",type=int,default=2)
                cmd.add_argument("--duration-sec",type=int,default=5)
                cmd.add_argument("--ramp-up-sec",type=int,default=0)
                cmd.add_argument("--max-p95-ms",type=float,default=1000)
                cmd.add_argument("--max-error-rate",type=float,default=.05)
            if name=="chaos-test":
                cmd.add_argument("--latency-ms",type=int,default=0)
                cmd.add_argument("--error-rate",type=int,default=0)
                cmd.add_argument("--fault-status",type=int,default=503)
                cmd.add_argument("--malformed-json",action="store_true")
        elif name=="integration-audit":
            scope=cmd.add_mutually_exclusive_group(required=True)
            scope.add_argument("--project")
            scope.add_argument("--workspace")
        elif name in ("aibom","migration-audit","supply-chain"):
            cmd.add_argument("--root",default=".")
            if name=="supply-chain":
                cmd.add_argument("--base")
                cmd.add_argument("--verify-registries",action="store_true",help="Explicitly disclose up to ten package names to public registries")
        else:
            cmd.add_argument("--project",required=True)
            if name=="verify-jira":
                scope=cmd.add_mutually_exclusive_group(required=True)
                scope.add_argument("--issue")
                scope.add_argument("--spec-file")
            else:cmd.add_argument("--incident-file",required=True)
    for name in ("defect-audit","generate-shield","auto-heal","verify-provenance"):
        cmd=commands.add_parser(name)
        cmd.add_argument("--root",default=".")
        cmd.add_argument("--output")
        if name=="auto-heal":
            cmd.add_argument("--confirm-trusted-code",action="store_true")
        if name=="verify-provenance":
            cmd.add_argument("--manifest",required=True)
            cmd.add_argument("--patch")
    bench=commands.add_parser("benchmark",help="Run labeled synthetic accuracy smoke benchmark")
    bench.add_argument("--output")
    bench.add_argument("--dataset",help="Locally labeled JSON benchmark cases")
    bench.add_argument("--acceptance",help="Explicit holdout acceptance policy JSON; requires --dataset")
    backup=commands.add_parser("state-backup",help="Create and verify a private local metadata backup without overwriting existing files")
    backup.add_argument("--database",required=True)
    backup.add_argument("--destination",required=True)
    drill=commands.add_parser("state-recovery-drill",help="Verify a backup and restore only into a temporary isolated database")
    drill.add_argument("--backup",required=True)
    drill.add_argument("--sha256",required=True)
    candidate_bench=commands.add_parser("candidate-benchmark",help="Evaluate ranking against independently labeled candidate tournaments")
    candidate_bench.add_argument("--dataset",required=True)
    candidate_bench.add_argument("--acceptance",required=True)
    candidate_bench.add_argument("--output")
    perf=commands.add_parser("performance-acceptance",help="Check a measured profile against a frozen operator policy")
    for field in ("report","policy","policy-sha256"):perf.add_argument("--"+field,required=True)
    perf.add_argument("--output")
    local_queue=commands.add_parser("local-scan-queue",help="Durable read-only local scan queue; worker executes at most one job")
    local_queue.add_argument("action",choices=["enqueue","work-once","status","cancel"])
    local_queue.add_argument("--project")
    local_queue.add_argument("--revision")
    local_queue.add_argument("--request-key")
    local_queue.add_argument("--job")
    local_queue.add_argument("--output")
    scale=commands.add_parser("scale-profile",help="Measure bounded synthetic repository scans")
    scale.add_argument("--files",type=int,default=1000)
    scale.add_argument("--output")
    for name in ("semantic-index","impact-analysis","contract-diff","performance-profile"):
        cmd=commands.add_parser(name)
        cmd.add_argument("--root",default=".")
        cmd.add_argument("--output")
        if name in ("impact-analysis","contract-diff"):cmd.add_argument("--base",required=True)
        if name=="performance-profile":cmd.add_argument("--iterations",type=int,default=3)
        if name in ("semantic-index","impact-analysis"):cmd.add_argument("--index-cache",help="Optional private directory outside the analyzed repository")
    declared=commands.add_parser("declared-contracts")
    declared.add_argument("--workspace",required=True)
    declared.add_argument("--output")
    deep=commands.add_parser("deep-system",help="Build bounded source graph and verify explicit integration contracts")
    scope=deep.add_mutually_exclusive_group(required=True)
    scope.add_argument("--root",help="Committed local Git checkout")
    scope.add_argument("--project",help="Existing registered Git project")
    scope.add_argument("--workspace",help="Existing local workspace; analyze pinned committed members")
    scope.add_argument("--archive",help="Local ZIP or tar archive; never extracted")
    scope.add_argument("--directory",help="Read-only non-Git local directory snapshot")
    deep.add_argument("--name",default="local")
    deep.add_argument("--revision")
    deep.add_argument("--base")
    deep.add_argument("--knowledge-registry",help="Explicit private directory for graph snapshots")
    deep.add_argument("--peer",action="append",help="Existing registry snapshot PROJECT:REVISION")
    deep.add_argument("--format",choices=["json","sarif","graph"],default="json")
    deep.add_argument("--output")
    commands.add_parser("deep-doctor",help="Check installed native parser and SMT readiness")
    runtime=commands.add_parser("deep-runtime",help="Run reviewed immutable revision tests in approved offline image")
    runtime.add_argument("--root",required=True)
    runtime.add_argument("--plan",required=True)
    runtime.add_argument("--plan-sha256",required=True)
    runtime.add_argument("--confirm-isolated",action="store_true")
    runtime.add_argument("--output")
    deep_bench=commands.add_parser("deep-benchmark",help="Evaluate digest-pinned DeepSystemAnalyzer fixtures")
    deep_bench.add_argument("--dataset",required=True)
    deep_bench.add_argument("--dataset-sha256",required=True)
    deep_bench.add_argument("--output")
    args = parser.parse_args()
    try:
        from .projects import ProjectRegistry
        from .security import redact_data
        def emit(result,output=None):
            text=json.dumps(redact_data(result),indent=2)+"\n"
            if output:
                destination=Path(output)
                destination.parent.mkdir(parents=True,exist_ok=True)
                destination.write_text(text,encoding="utf-8")
            else: print(text,end="")
        def read_spec(path):
            with open(path,encoding="utf-8") as stream:
                text=stream.read(100001)
            if len(text)>100000:raise ValueError("Spec exceeds limit.")
            return text
        if args.command=="deep-runtime":
            from .deep_runtime_evidence import run
            report=run(args.root,args.plan,args.plan_sha256,args.confirm_isolated);emit(report,args.output);return 0 if report["runtime_status"]=="PASSED_REVIEWED_SUITE" else 1
        if args.command=="deep-doctor":
            from .deep_native import readiness
            report=readiness();emit(report);return 0 if report["bundled_ready"] else 1
        if args.command=="deep-benchmark":
            from .deep_benchmark import evaluate
            report=evaluate(args.dataset,args.dataset_sha256)
            emit(report,args.output);return 0 if report["observed_thresholds_met"] else 1
        if args.command=="deep-system":
            from .deep_cli import run
            emit(run(args),args.output);return 0
        if args.command=="candidate-benchmark":
            from .candidate_acceptance import evaluate_candidates
            result=evaluate_candidates(args.dataset,args.acceptance)
            emit(result,args.output);return 0 if result["passed"] else 1
        if args.command=="performance-acceptance":
            from .performance_acceptance import evaluate
            result=evaluate(args.report,args.policy,args.policy_sha256)
            emit(result,args.output);return 0 if result["passed"] else 1
        if args.command=="local-scan-queue":
            from .local_scan_queue import LocalScanQueue
            queue=LocalScanQueue(ProjectRegistry(args.registry))
            if args.action=="enqueue":
                result=queue.enqueue(args.project,args.revision,args.request_key)
            elif args.action=="work-once":
                result=queue.work_once()
            elif args.action=="status":
                result=queue.status(args.job)
            else:result=queue.cancel(args.job)
            emit(result,args.output);return 0
        if args.command=="state-backup":
            from .state_backup import backup_state
            emit(backup_state(args.database,args.destination));return 0
        if args.command=="state-recovery-drill":
            from .state_backup import recovery_drill
            emit(recovery_drill(args.backup,args.sha256));return 0
        if args.command=="semantic-index":
            from .semantic_index import index
            if args.index_cache:
                from .semantic_cache import SemanticCache
                index=SemanticCache(args.index_cache).index
            emit(index(Path(args.root)),args.output);return 0
        if args.command=="impact-analysis":
            from .semantic_index import affected
            indexer=None
            if args.index_cache:
                from .semantic_cache import SemanticCache
                indexer=SemanticCache(args.index_cache).index
            emit(affected(Path(args.root),args.base,indexer=indexer),args.output);return 0
        if args.command=="contract-diff":
            from .contract_compatibility import audit
            emit(audit(Path(args.root),args.base),args.output);return 0
        if args.command=="performance-profile":
            from .performance_profile import profile
            emit(profile(Path(args.root),args.iterations),args.output);return 0
        if args.command=="declared-contracts":
            from .service_contracts import compare_workspace
            registry=ProjectRegistry(args.registry)
            emit(compare_workspace(registry,registry.workspace(args.workspace)["projects"]),args.output);return 0
        if args.command=="benchmark":
            from .accuracy_benchmark import benchmark,external_benchmark
            if args.acceptance:
                if not args.dataset:raise ValueError("Holdout acceptance requires --dataset.")
                from .holdout_acceptance import evaluate_holdout
                result=evaluate_holdout(args.dataset,args.acceptance)
                emit(result,args.output)
                return 0 if result["passed"] else 1
            emit(external_benchmark(args.dataset) if args.dataset else benchmark(),args.output)
            return 0
        if args.command=="scale-profile":
            from .performance_profile import scale_profile
            result=scale_profile(args.files)
            emit(result,args.output)
            return 0 if result["full_scan_equivalent"] else 1
        if args.command=="defect-audit":
            from .defect_analyzer import defect_audit
            emit(defect_audit(Path(args.root)),args.output)
            return 0
        if args.command=="auto-heal":
            from .autonomous_healer import auto_heal
            result=auto_heal(Path(args.root),args.confirm_trusted_code)
            emit(result,args.output)
            return 0 if result["status"]=="verified_scoped" else 1
        if args.command=="generate-shield":
            from .runtime_shield import generate_shield
            import yaml
            result=generate_shield(Path(args.root))
            if args.output:
                directory=Path(args.output)
                directory.mkdir(parents=True,exist_ok=True)
                for name,content in {
                    "network-policy.yaml":yaml.safe_dump(result["network_policy"]),
                    "seccomp-profile.json":json.dumps(result["seccomp_profile"],indent=2),
                    "SECURITY_HARDENING_CHECKLIST.md":"# Review required\n\n"+"\n".join("- "+v for v in result["checklist"])+"\n"
                }.items():
                    with (directory/name).open("x",encoding="utf-8") as out:out.write(content)
            else:emit(result)
            return 0
        if args.command=="verify-provenance":
            from .provenance import verify
            claimed=json.loads(read_spec(args.manifest))
            patch=Path(args.patch).read_bytes() if args.patch else None
            if isinstance(claimed,dict) and "provenance" in claimed:
                claimed=claimed["provenance"]
            valid=verify(Path(args.root),claimed,patch)
            emit({"valid":valid,"coverage_complete":bool(claimed.get("complete")) if valid else False},args.output)
            return 0 if valid else 1
        if args.command=="export" and args.format!="sarif":
            from .exporters.report_exporter import build_report,render
            report=build_report(Path(args.root))
            data,_=render(report,args.format)
            destination=Path(args.output or ("veriops-report."+args.format))
            destination.parent.mkdir(parents=True,exist_ok=True)
            destination.write_bytes(data)
            print(json.dumps({"revision":report["revision"],"output":str(destination)}))
            return 0
        if args.command=="workspace":
            registry=ProjectRegistry(args.registry)
            if args.action=="add":
                emit(registry.save_workspace({"id":args.id,"projects":args.projects,"topology":args.topology,"policy_packs":args.policy_pack.split(",") if args.policy_pack else None}))
            elif args.action=="show":emit(registry.workspace(args.id))
            elif args.action=="remove":
                registry.delete_workspace(args.id)
                emit({"removed":True})
            else:emit(registry.workspaces())
            return 0
        if args.command=="discover" and args.workspace:
            from .topology import workspace_map
            registry=ProjectRegistry(args.registry)
            emit(workspace_map(registry,registry.workspace(args.workspace)),args.output)
            return 0
        if args.command in {"aibom","migration-audit","supply-chain"}:
            if args.command=="aibom":
                from .aibom import aibom
                result=aibom(Path(args.root))
            elif args.command=="migration-audit":
                from .migration_guard import migration_audit
                result=migration_audit(Path(args.root))
            else:
                from .supply_chain_guard import supply_chain
                result=supply_chain(Path(args.root),args.base,args.verify_registries)
            emit(result,args.output)
            return 0
        if args.command in {"integration-audit","verify-jira","incident-guard","pentest","load-test","chaos-test"}:
            from .universal import audit as run_audit
            registry=ProjectRegistry(args.registry)
            name={"integration-audit":"integration-gaps","verify-jira":"jira-verify"}.get(args.command,args.command)
            if name=="integration-gaps":
                body={"workspace_id":args.workspace} if args.workspace else {"project_id":args.project}
            elif name=="jira-verify":
                body={"project_id":args.project,**({"issue":args.issue} if args.issue else {"spec":read_spec(args.spec_file)})}
            elif name=="incident-guard":
                body={"project_id":args.project,"incident":read_spec(args.incident_file)}
            else:
                body={"target":args.target,"confirm_authorized_target":args.confirm_authorized}
                if name=="pentest":body["protected"]=args.protected
                elif name=="load-test":body.update(vus=args.vus,duration_sec=args.duration_sec,ramp_up_sec=args.ramp_up_sec,max_p95_ms=args.max_p95_ms,max_error_rate=args.max_error_rate)
                else:body.update(latency_ms=args.latency_ms,error_rate_pct=args.error_rate,fault_status=args.fault_status,malformed_json=args.malformed_json)
            result=run_audit(registry,name,body)
            emit(result,args.output)
            return 1 if name=="load-test" and not result["sla_passed"] else 0
        if args.command=="doctor":
            from .doctor import main as doctor_main
            return doctor_main(["--root",args.root]+(["--json"] if args.json else [])+(["--probe-provider"] if args.probe_provider else []))
        if args.command in {"export","ci-check"}:
            from .exporters.sarif import export_sarif
            from .security import redact_data
            if args.command=="ci-check":
                from .ci_check import ci_check
                snapshot,result=ci_check(args.root,args.base,args.fail_on)
                destination=Path(args.sarif_out)
            else:
                snapshot=inventory(Path(args.root))
                result={"passed":True,"revision":snapshot["revision"]}
                destination=Path(args.output or "veriops.sarif")
            destination.parent.mkdir(parents=True,exist_ok=True)
            destination.write_text(json.dumps(redact_data(export_sarif(snapshot)),indent=2)+"\n",encoding="utf-8")
            print(json.dumps(result,indent=2))
            return 0 if result["passed"] else 1
        if args.command == "init-guardrails":
            from .guardrails import agent_instructions
            print(agent_instructions(args.root,args.write))
            return 0
        if args.command == "discover":
            result = inventory(Path(args.root),policy_rules=load_packs(args.policy_pack,args.policy_directory))
            output=Path(args.output)
            output.parent.mkdir(parents=True,exist_ok=True)
            output.write_text(json.dumps(result,indent=2)+"\n",encoding="utf-8")
            print(json.dumps({k: len(v) for k, v in result.items() if isinstance(v, list)}, indent=2))
            return 1 if result["parse_errors"] else 0
        result = heal(args.root, args.recipe, args.output)
        print(json.dumps(result, indent=2))
        return 0
    except Exception as exc:
        print(f"VeriOps blocked: {type(exc).__name__}. See evidence directory for gate result.")
        return 1

if __name__ == "__main__":
    raise SystemExit(main())
