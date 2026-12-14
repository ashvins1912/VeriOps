"""Explicit extended committed-source scan; no target execution or network probes."""
from .analysis_context import analysis_scope
from .assurance_models import digest
from .assurance_contracts import validate_analyzer_report
from .projects import inventory,git
from .production_acceptance import canonical
from .security import redact_data
import re
import subprocess

MAX_BYTES=2*1024*1024
MAX_ROWS=400

def scan(root,ref):
    from .security_perimeter import PerimeterAnalyzer
    from .reachability_triage import ReachabilityAnalyzer
    from .fullstack_lineage_auditor import FullstackLineageAnalyzer
    from .compliance_verifier import ComplianceAnalyzer
    from .semantic_index import index
    if type(ref) is not str or not re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}",ref) or git(root,"cat-file","-t",ref).strip()!=b"commit":
        raise ValueError("Immutable commit required.")
    with analysis_scope(root,ref) as ctx:
        core=inventory(root,ref)["unified_scan"]
        sections=[]
        graph=None
        try:
            graph=index(root,ref)
            if graph.get("revision")!=ref or redact_data(graph)!=graph:
                raise ValueError("Invalid semantic identity.")
            compiler=graph["compiler_index"]
            statuses={k:{"status":compiler[k]["status"],"files":compiler[k]["files"],"skipped":compiler[k]["skipped"],"parse_errors":len(compiler[k]["parse_errors"])}
                      for k in ("java","typescript")}
            unresolved=graph.get("unresolved_calls",0)+compiler.get("unresolved_imports",0)
            complete=not (unresolved or graph.get("parse_errors") or graph.get("skipped") or any(x["skipped"] or x["parse_errors"] for x in statuses.values()))
            sections.append({"analyzer":"semantic_index","status":"SUPPORTED_SCOPE_ONLY" if complete else "PARTIAL","report_sha256":digest(graph),
                             "complete":complete,"compiler":statuses,"unresolved":unresolved,
                             "semantic_checks_sha256":digest(compiler.get("semantic_checks",{}))})
        except (ValueError,TypeError,KeyError,OSError,subprocess.SubprocessError,RecursionError):
            sections.append({"analyzer":"semantic_index","status":"UNAVAILABLE","complete":False})
        rows=[];size=0;omitted=0;seen=set()
        for analyzer in (PerimeterAnalyzer(),ReachabilityAnalyzer(),FullstackLineageAnalyzer(),ComplianceAnalyzer()):
            try:
                report=analyzer.analyze(root,ref)
                contract=validate_analyzer_report(report,revision=ref,analyzer=analyzer.name,version=analyzer.version)
                complete=report.get("complete_for_supported_scope") is True and not any(report.get(k) for k in ("skipped","unresolved","truncated","parse_errors"))
                sections.append({"analyzer":analyzer.name,"version":analyzer.version,
                                 "status":"SUPPORTED_SCOPE_ONLY" if complete else "PARTIAL",
                                 "complete":complete,"report_sha256":contract["report_sha256"],"finding_count":len(report["findings"])})
                for row in report["findings"]:
                    if row["finding_id"] in seen:
                        omitted+=1;continue
                    seen.add(row["finding_id"])
                    # Retain the exact validated finding envelope and evidence.
                    cost=len(canonical(row))
                    if len(rows)>=MAX_ROWS or size+cost>MAX_BYTES:
                        omitted+=1;continue
                    rows.append(row);size+=cost
            except (ValueError,TypeError,KeyError,OSError,subprocess.SubprocessError,RecursionError):
                sections.append({"analyzer":analyzer.name,"status":"UNAVAILABLE_OR_INVALID_EVIDENCE","complete":False})
        body={"schema_version":1,"revision":ref,"core":core,"specialized_findings":rows,
              "sections":sections,"omitted_specialized_findings":omitted,"analysis_work":dict(ctx.stats),
              "complete_for_selected_static_scope":core["complete_for_core_scope"] and not omitted and all(s["complete"] for s in sections),
              "not_run":["runtime_verification","active_network_checks","online_dependency_advisories","independent_accuracy_evaluation"],
              "production_approved":False,"coverage":"Revision-bound static core and specialized reports; no certification or runtime exploitability claim. Unavailable and partial reports remain visible."}
        return {**body,"artifact_sha256":digest(body)}
