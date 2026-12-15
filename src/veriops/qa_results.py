"""QA delivery contract. Integrity and coverage are not proof of correctness.

Keep native report bytes separate from the validation envelope (including
CycloneDX and signed/digested reports). A digest is not an independent signature.
"""
import json
import re
import math
from datetime import datetime,timezone
from .assurance_contracts import _json, validate_analyzer_report, MAX_REPORT_BYTES
from .assurance_models import digest
from .security import redact_data

REV=re.compile(r"[a-f0-9]{40}|[a-f0-9]{64}")
# Required native fields and the actual limits of each supported operation.
CATALOG={
 "reviewed-command":(("revision","plan_sha256","command","input_sha256","parameters","gate_passed","result","evidence_sha256"),"Host-reviewed typed operation; no independent production certification."),
 "deep-runtime":(("revision","source_report_sha256","plan_sha256","image","adapter","finding_ids","expected_test_ids","runtime_status","evidence","evidence_sha256","full_integration_verified"),"Reviewed offline execution only; no production approval or proof of all integrations."),
 "deep-workspace":(("findings","integration_checks","integration_links","graph_counts","snapshots","revisions","workspace_id","report_sha256"),"Bounded cross-project static graph; no application runtime execution."),
 "deep-system":(("findings","integration_checks","integration_links","graph_counts","snapshots","report_sha256"),"Bounded static graph and declared contract checks; no full integration or runtime verification."),
 "compliance":(("findings","policy_violations","scanned_files"),"Static inventory and policy leads; not regulatory certification."),
 "defects":(("findings","coverage_details"),"AST and lexical defect leads; no general runtime reproduction."),
 "scan-comparison":(("comparisons","comparable","resolved_findings"),"Observation comparison; absent findings are not proven resolved."),
 "extended-scan":(("core","sections","specialized_findings"),"Bounded static core and specialized evidence; no runtime or online advisory validation."),
 "exact-rule-replay":(("status","red_verified","green_verified","runtime_verified"),"Exact committed static replay, not behavioral correctness."),
 "semantic-index":(("files","symbols","calls","unresolved_calls","compiler_index"),"Conservative symbol and import graph; incomplete dynamic dispatch and whole-program dataflow."),
 "impact-analysis":(("changed","affected","suggested_tests","full_regression_required"),"Conservative dependency impact; full regression remains mandatory."),
 "contract-diff":(("contracts","compatibility_proven","skipped"),"Declared OpenAPI compatibility leads; runtime compatibility is not proven."),
 "supply-chain":(("dependencies","duplicates","registry_verified"),"Dependency inventory and optional bounded registry identity checks; no safety certification."),
 "aibom":(("bomFormat","metadata","components"),"Declared AI components and review leads; no runtime inventory or trust certification."),
 "migrations":(("findings","skipped"),"Static migration risk leads; no database execution or rollback proof."),
 "topology":(("topology","skipped","confidence"),"Heuristic topology, not deployed network discovery."),
 "benchmark":(("cases","metrics","outcomes","dataset_sha256"),"Authored smoke cases only; no independent or production accuracy estimate."),
 "integration-gaps":(("revisions","findings","edges"),"Literal integration leads, no complete protocol or runtime verification."),
 "declared-contracts":(("revisions","findings","manifest_coverage"),"Declared contracts; no runtime schema verification."),
 "performance-profile":(("samples","cold_ms","warm_p95_ms"),"Small-sample static profiling, not a production SLA."),
 "runtime-shield":(("status","network_policy","seccomp_profile","checklist"),"Restrictive review templates, not validated workload policies."),
 "jira-verify":(("criteria","satisfied","skipped"),"Traceability leads, not evidence of requirement satisfaction."),
 "incident-guard":(("candidate_files","steps","red_test","verified_patch"),"Reproduction plan only, not an incident fix."),
 "security-perimeter":(("findings","analyzer","analyzer_version"),"Bounded static perimeter leads, not active exploit validation."),
 "reachability-triage":(("findings","analyzer","analyzer_version"),"Static reachability evidence, not runtime exploitability."),
 "perimeter-recheck":(("rechecks","complete_for_supported_scope"),"Original static perimeter replay, no runtime resolution."),
 "assurance-report":(("reports","manifest","sha256"),"Evidence manifest, no independent signed acceptance."),
 "fullstack-lineage":(("findings","analyzer","analyzer_version"),"Declared/static cross-layer lineage, not deployed behavior."),
 "lineage-recheck":(("complete_for_supported_scope","after_findings"),"Static lineage replay, not runtime equivalence."),
 "compliance-verifier":(("findings","analyzer","analyzer_version"),"Static declared controls; no legal certification."),
 "incident-synthesizer":(("findings","analyzer","analyzer_version"),"Bounded incident regression synthesis; no automatic execution approval."),
 "rollout-compatibility":(("findings","analyzer","analyzer_version"),"Static rollout analysis, not mixed-version production execution."),
 "remediation-history":(("receipts",),"Metadata-only history; no approval or applied patch."),
 "auto-heal":(("status","revision"),"Scoped candidate checks only; no live application, full regression or release approval."),
 "pentest":(("http_status","findings","checks"),"Authorized read-only HTTP posture, not comprehensive penetration testing."),
 "load-test":(("requests","errors","error_rate","measurement_complete","samples","thresholds","target_sha256"),"Bounded client-observed load, not production capacity."),
 "chaos-test":(("before_status","after_status","load","behavior_verified"),"Bounded proxy fault probes, not validated recovery behavior."),
}
ARRAYS={"findings","policy_violations","comparisons","sections","specialized_findings","files","symbols","calls","changed","affected","suggested_tests","contracts","dependencies","duplicates","components","outcomes","edges","samples","checklist","criteria","candidate_files","steps","rechecks","receipts"}
SYNTHETIC={"benchmark"}
ACTIVE={"pentest","load-test","chaos-test"}
MULTI={"integration-gaps","declared-contracts","deep-workspace"}
UNBOUND={"remediation-history"}
SPECIALIZED={"security-perimeter","reachability-triage","fullstack-lineage","compliance-verifier","incident-synthesizer","rollout-compatibility"}
COUNT_KEYS=("sql_unresolved_statements","skipped","skipped_files","policy_skipped_files","parse_errors","policy_parse_errors","unresolved","unresolved_calls","truncated","omitted_findings","omitted_specialized_findings","invalid_observations","unsupported_files","defect_unsupported_files")
FLAGS=("complete_for_supported_scope","complete_for_core_scope","complete_for_selected_static_scope","all_selected_sources_evaluated","measurement_complete","comparable")
def need(condition,message):
    if not condition:raise ValueError(message)
def immutable(value):
    return type(value) is str and REV.fullmatch(value) is not None

def native_revision(op,data,expected):
    if op in SYNTHETIC|ACTIVE|UNBOUND:return None
    if op=="aibom":
        need(type(data["metadata"]) is dict and type(data["metadata"].get("properties")) is list,"Invalid AIBOM metadata.")
        properties=data["metadata"]["properties"]
        need(all(type(v) is dict and type(v.get("name")) is str and type(v.get("value")) is str for v in properties),"Invalid AIBOM properties.")
        refs=[v["value"] for v in properties if v.get("name")=="veriops:revision"]
        need(len(refs)==1,"Missing AIBOM revision.")
        actual=refs[0]
    elif op in MULTI:
        refs=data["revisions"]
        need(type(refs) is dict and bool(refs) and all(immutable(v) for v in refs.values()),"Workspace revisions invalid.")
        if expected is not None:need(set(refs.values())=={expected},"Workspace revision mismatch.")
        return None
    else:actual=data.get("revision")
    need(immutable(actual) and (expected is None or actual==expected),"QA revision mismatch.")
    return actual

def metrics(op,data):
    if op=="reviewed-command":
        from .deep_system import digest as graph_digest
        from .reviewed_commands import SCHEMAS,HASH
        need(data["evidence_sha256"]==graph_digest({k:v for k,v in data.items() if k!="evidence_sha256"}),"Reviewed command evidence digest mismatch.")
        need(data.get("production_approved") is False and type(data["command"]) is str and data["command"] in SCHEMAS and type(data["result"]) is dict and (data["gate_passed"] is None or type(data["gate_passed"]) is bool),"Invalid reviewed command claims.")
        need(type(data["plan_sha256"]) is str and HASH.fullmatch(data["plan_sha256"]) and type(data["input_sha256"]) is dict and all(type(v) is str and HASH.fullmatch(v) for v in data["input_sha256"].values()),"Invalid input digest binding.")
        key={"ci-check":"passed","verify-provenance":"valid","benchmark":"passed","candidate-benchmark":"passed","performance-acceptance":"passed","deep-benchmark":"observed_thresholds_met","deep-doctor":"bundled_ready","scale-profile":"full_scan_equivalent","state-recovery-drill":"valid","state-backup":"valid"}.get(data["command"])
        need((type(data["result"].get(key)) is bool and data["gate_passed"] is data["result"][key]) if key else data["gate_passed"] is None,"Reviewed command gate mismatch.")

    if op=="deep-runtime":
        from .deep_system import digest as graph_digest
        need(data.get("evidence_sha256")==graph_digest({k:v for k,v in data.items() if k!="evidence_sha256"}),"Runtime evidence digest mismatch.")
        need(data["full_integration_verified"] is False and data.get("production_approved") is False,"Unsupported runtime claim.")
        status=data["runtime_status"];ev=data["evidence"];expected=data["expected_test_ids"]
        need(type(expected) is list and bool(expected) and all(type(x) is str for x in expected) and expected==sorted(set(expected)),"Invalid expected test set.")
        need(status in {"UNAVAILABLE","FAILED_OR_INCOMPLETE_SUITE","PASSED_REVIEWED_SUITE"},"Invalid runtime status.")
        if status=="UNAVAILABLE":need(ev is None,"Unavailable runtime contains test claims.")
        else:
            need(type(ev) is dict and set(ev)=={"exit_code","tests","test_ids","failures","errors","skipped"} and type(ev["exit_code"]) is int and type(ev["tests"]) is int,"Invalid runtime counts.")
            ids=ev["test_ids"]
            need(type(ids) is list and all(type(x) is str for x in ids) and len(ids)==ev["tests"] and ids==sorted(set(ids)),"Invalid runtime test identities.")
            need(all(type(ev[k]) is list and all(type(x) is str and x in ids for x in ev[k]) for k in ("failures","errors","skipped")),"Invalid runtime test outcomes.")
            passed=ev["exit_code"]==0 and ids==expected and not any(ev[k] for k in ("failures","errors","skipped"))
            need(passed==(status=="PASSED_REVIEWED_SUITE"),"Runtime pass claim inconsistent.")

    if op in {"deep-system","deep-workspace"}:
        need(data.get("report_sha256")==digest({k:v for k,v in data.items() if k!="report_sha256"}),"Deep system report digest mismatch.")
        need(data.get("complete_for_all_integrations") is False and type(data["integration_checks"]) is list and type(data["integration_links"]) is list,"Invalid deep system claims.")
        need(type(data["graph_counts"]) is dict and set(data["graph_counts"])=={"files","nodes","edges"} and all(type(v) is int and v>=0 for v in data["graph_counts"].values()),"Invalid graph counts.")
        from .deep_system import VERSION,MAX_NODES,MAX_EDGES,MAX_FINDINGS
        limits=(1500,MAX_NODES,MAX_EDGES) if op=="deep-system" else (24000,80000,160000)
        need(data.get("version")==VERSION and all(data["graph_counts"][k]<=limit for k,limit in zip(("files","nodes","edges"),limits)),"Graph count exceeds bounds.")
        if op=="deep-workspace":
            refs=data["revisions"]
            need(type(data["snapshots"]) is list and 1<=len(data["snapshots"])<=16 and all(type(s) is dict and type(s.get("project")) is str and immutable(s.get("revision")) for s in data["snapshots"]),"Invalid workspace snapshots.")
            need(len(refs)==len(data["snapshots"]) and {s["project"]:s["revision"] for s in data["snapshots"]}==refs,"Workspace snapshot revision mismatch.")
        seen=set()
        need(len(data["findings"])<=MAX_FINDINGS,"Finding count exceeds bounds.")
        for row in data["findings"]:
            need(type(row) is dict and row.get("runtime_verified") is False and row.get("patch") is None,"Unsupported runtime or patch claim.")
            fid=row.get("finding_id")
            need(type(fid) is str and fid not in seen and fid==digest({k:v for k,v in row.items() if k!="finding_id"}),"Invalid or duplicate deep system finding.")
            seen.add(fid)
            if "remediation_handoff" in row:
                h=row["remediation_handoff"]
                need(type(h) is dict and h.get("execution_authorized") is False and h.get("revision")==(data["revision"] if op=="deep-system" else data["revisions"].get(row.get("location",{}).get("project"))) and h.get("status")=="UNVERIFIED_CANDIDATE_HANDOFF","Invalid remediation authorization claim.")
        if op=="deep-system":need(type(data["snapshots"]) is list and len(data["snapshots"])==1 and data["snapshots"][0].get("revision")==data["revision"],"Graph snapshot revision mismatch.")
    if op=="assurance-report":
        from .release_attestation import verify_bundle
        verify_bundle(data["manifest"],data["sha256"],data["reports"])
        need(data["manifest"]["revision"]==data["revision"],"Assurance manifest revision mismatch.")
    if op=="aibom":
        need(data["bomFormat"]=="CycloneDX","Invalid AI inventory format.")
        refs=[]
        for component in data["components"]:
            need(type(component) is dict and type(component.get("bom-ref")) is str and bool(component["bom-ref"]) and type(component.get("name")) is str and bool(component["name"]),"Invalid AI component identity.")
            refs.append(component["bom-ref"])
        need(len(refs)==len(set(refs)),"Duplicate AI component identity.")
    if op=="compliance":need(type(data["scanned_files"]) is int and data["scanned_files"]>=0,"Invalid scanned file count.")
    if op=="benchmark":
        from .accuracy_benchmark import summarize
        outcomes=data["outcomes"]
        need(all(type(v) is dict and type(v.get("expected")) is bool and type(v.get("detected")) is bool and type(v.get("case_id")) is str for v in outcomes),"Invalid benchmark outcomes.")
        need(type(data["cases"]) is int and data["cases"]==len(outcomes)==len({v["case_id"] for v in outcomes}),"Benchmark sample conservation failed.")
        need(data["metrics"]==summarize(outcomes),"Benchmark metric mismatch.")
        if "by_rule" in data:
            need(data["by_rule"]=={rule:summarize([v for v in outcomes if v["rule_id"]==rule]) for rule in {v["rule_id"] for v in outcomes}},"Benchmark rule metrics mismatch.")
    if op=="load-test":
        need(type(data.get("measurement_complete")) is bool,"Load completeness flag invalid.")
        n,e=data["requests"],data["errors"]
        need(type(n) is int and type(e) is int and 0<=e<=n<=2000,"Load counts invalid.")
        rate=data["error_rate"]
        if n:need(type(rate) in (int,float) and abs(rate-e/n)<=0.0001,"Load error rate mismatch.")
        else:need(rate is None,"Undefined load error rate must be null.")
        from .load_tester import percentile
        samples=data.get("samples");thresholds=data.get("thresholds")
        need(type(samples) is list and len(samples)==n,"Missing measured request samples.")
        need(type(thresholds) is dict and set(thresholds)=={"max_p95_ms","max_error_rate"} and all(type(v) in (int,float) and math.isfinite(v) for v in thresholds.values()) and 1<=thresholds["max_p95_ms"]<=60000 and 0<=thresholds["max_error_rate"]<=1,"Invalid load threshold evidence.")
        need(type(data.get("target_sha256")) is str and re.fullmatch(r"[a-f0-9]{64}",data["target_sha256"]) is not None,"Missing target identity.")
        ids=[];latencies=[];failed=0
        for row in samples:
            need(type(row) is dict and set(row)=={"id","latency_ms","http_status","outcome"},"Invalid request sample.")
            ident,t,status,outcome=(row[k] for k in ("id","latency_ms","http_status","outcome"))
            need(type(ident) is int and type(t) in (int,float) and math.isfinite(t) and t>=0,"Invalid sample identity or latency.")
            need(type(outcome) is str and outcome in {"success","http_error","timeout","transport_error"},"Invalid request outcome.")
            if outcome in {"success","http_error"}:
                need(type(status) is int and 100<=status<=599 and (200<=status<300)==(outcome=="success"),"HTTP outcome mismatch.")
            else:need(status is None,"Transport outcome cannot have HTTP status.")
            ids.append(ident);latencies.append(t);failed+=outcome!="success"
        need(sorted(ids)==list(range(1,n+1)) and failed==e,"Request sample conservation failed.")
        for p in (50,95,99):
            need(data.get("p"+str(p)+"_ms")==percentile(latencies,p/100),"Load percentile mismatch.")
        issued=data.get("issued_requests")
        need(type(issued) is int and n<=issued<=2000,"Invalid issuance count.")
        need(data.get("request_cap_reached") is (issued==2000),"Request cap mismatch.")
        need(data["measurement_complete"] is (issued==n and issued<2000),"Load completeness mismatch.")
        passed=bool(data["measurement_complete"] and n and data["p95_ms"]<=thresholds["max_p95_ms"] and rate<=thresholds["max_error_rate"])
        need(data.get("sla_passed") is passed,"Load SLA verdict mismatch.")
    if op=="chaos-test":
        metrics("load-test",data["load"])
        need(data["behavior_verified"] is False,"Unverified recovery claim.")
    if op=="scan-comparison":need(type(data["resolved_findings"]) is int and data["resolved_findings"]==0,"Unsupported resolution claim.")
    if op=="exact-rule-replay":
        need(data["runtime_verified"] is False and type(data["red_verified"]) is bool and type(data["green_verified"]) is bool and (not data["green_verified"] or data["red_verified"]),"Unsupported replay claim.")
    if op=="jira-verify":
        need(type(data["satisfied"]) is int and data["satisfied"]==0,"Unsupported requirements claim.")
        rows=data["criteria"]
        need(1<=len(rows)<=100 and all(type(v) is dict and type(v.get("id")) is str and re.fullmatch(r"AC-[1-9][0-9]{0,4}",v["id"]) is not None and type(v.get("requirement")) is str and bool(v["requirement"].strip()) for v in rows) and len({v["id"] for v in rows})==len(rows),"Invalid or duplicate requirement identity.")
        for row in rows:
            totals=[]
            omitted=0
            for category in ("implementation","test"):
                count=row.get(category+"_reference_count")
                refs=row.get(category+"_references")
                need(type(count) is int and count>=0 and type(refs) is list and len(refs)==min(count,100),"Requirement reference conservation failed.")
                need(all(type(v) is dict and set(v)=={"file","line"} and type(v["file"]) is str and bool(v["file"]) and type(v["line"]) is int and v["line"]>=1 for v in refs),"Invalid requirement source coordinates.")
                need(len({(v["file"],v["line"]) for v in refs})==len(refs),"Duplicate requirement references.")
                totals.append(count)
                omitted+=count-len(refs)
            need(type(row.get("omitted_references")) is int and row["omitted_references"]==omitted,"Requirement omitted reference mismatch.")
            expected="MISSING_IMPLEMENTATION" if not totals[0] else "MISSING_TEST" if not totals[1] else "PARTIAL"
            need(row.get("status")==expected,"Requirement verification state mismatch.")
    if op=="incident-guard":need(data["verified_patch"] is None and data["red_test"] is None,"Unsupported incident fix claim.")
    if op=="contract-diff":need(data["compatibility_proven"] is False,"Unsupported compatibility claim.")

def coverage(op,data):
    if op=="reviewed-command":return [],"BOUNDED_REVIEW_ONLY"
    if op=="deep-runtime":return [{"field":"full_integration_verified","value":False,"incomplete":True}],"PARTIAL"
    observations=[]
    scopes=[("",data)]
    for name in ("coverage_details","semantic_coverage","core"):
        if type(data.get(name)) is dict:scopes.append((name+".",data[name]))
    if type(data.get("core")) is dict and type(data["core"].get("coverage_details")) is dict:scopes.append(("core.coverage_details.",data["core"]["coverage_details"]))
    for prefix,source in scopes:
        for k in COUNT_KEYS:
            v=source.get(k)
            if type(v) is bool:
                observations.append({"field":prefix+k,"value":v,"incomplete":v})
            elif type(v) in (int,list,dict):
                n=v if type(v) is int else len(v)
                need(n>=0,"Negative coverage count.")
                observations.append({"field":prefix+k,"count":n,"incomplete":n>0})
        for k in FLAGS:
            if k in source:
                need(type(source[k]) is bool,"Invalid completeness flag.")
                observations.append({"field":prefix+k,"value":source[k],"incomplete":not source[k]})
    if op=="contract-diff":
        for i,row in enumerate(data["contracts"]):
            need(type(row) is dict and type(row.get("findings")) is list and type(row.get("unresolved")) is list,"Invalid contract result.")
            observations.append({"field":"contracts["+str(i)+"].unresolved","count":len(row["unresolved"]),"incomplete":bool(row["unresolved"])})
    if op=="extended-scan":
        for i,row in enumerate(data["sections"]):
            need(type(row) is dict,"Invalid specialized coverage section.")
            if "complete" in row:
                need(type(row["complete"]) is bool,"Invalid analyzer completeness.")
                observations.append({"field":"sections["+str(i)+"].complete","value":row["complete"],"incomplete":not row["complete"]})
    if op=="aibom":
        for row in data["metadata"]["properties"]:
            if row.get("name") in {"veriops:skipped","veriops:parse-errors","veriops:omitted-locations"}:
                value=row.get("value")
                need(type(value) is str and value.isdecimal(),"Invalid AIBOM skipped count.")
                observations.append({"field":"aibom."+row["name"].split(":")[1],"count":int(value),"incomplete":int(value)>0})
    # Empty result arrays do not establish a complete detector scope.
    incomplete=any(v["incomplete"] for v in observations)
    return observations,"PARTIAL" if incomplete else "BOUNDED_REVIEW_ONLY"

def finding_collections(data):
    """Only review observations, never deduplicate runtime samples or history."""
    scopes=[("",data)]
    if type(data.get("core")) is dict:scopes.append(("core.",data["core"]))
    if type(data.get("reports")) is dict:
        scopes.extend(("reports."+key+".",v) for key,v in sorted(data["reports"].items()) if type(v) is dict)
    if type(data.get("contracts")) is list:
        scopes.extend(("contracts["+str(i)+"].",v) for i,v in enumerate(data["contracts"]) if type(v) is dict)
    for prefix,scope in scopes:
        for name in ("findings","policy_violations","specialized_findings"):
            if type(scope.get(name)) is list:
                yield prefix+name,scope[name]

def result_quality(data):
    totals={"input_observations":0,"unique_observations":0,"duplicate_observations":0}
    for _,rows in finding_collections(data):
        count=len({digest(row) for row in rows})
        totals["input_observations"]+=len(rows)
        totals["unique_observations"]+=count
        totals["duplicate_observations"]+=len(rows)-count
    return totals

def seal(operation,raw,*,expected_revision=None,project_id=None):
    need(type(operation) is str and operation in CATALOG,"Unsupported QA result contract.")
    need(expected_revision is None or immutable(expected_revision),"Invalid requested revision.")
    need(type(raw) is dict,"QA result object required.")
    # JSON roundtrip supports legacy tuple arrays without accepting default=str.
    data=redact_data(json.loads(json.dumps(raw,allow_nan=False)))
    _json(data,MAX_REPORT_BYTES-32768)
    fields,limit=CATALOG[operation]
    need(all(k in data for k in fields),"Missing required QA result fields.")
    for k in set(fields)&ARRAYS:need(type(data[k]) is list,"Invalid QA evidence array: "+k)
    need(data.get("production_approved",False) is False,"QA report cannot approve production.")
    actual=native_revision(operation,data,expected_revision)
    if operation in SPECIALIZED:
        expected_analyzer={"security-perimeter":"security_perimeter","reachability-triage":"reachability_triage","fullstack-lineage":"fullstack_lineage_auditor","compliance-verifier":"compliance_verifier","incident-synthesizer":"incident_synthesizer","rollout-compatibility":"rollout_compatibility_gate"}[operation]
        validate_analyzer_report(data,revision=actual,analyzer=expected_analyzer,version=data["analyzer_version"],allow_legacy_envelope=True)
    if operation in {"scan-comparison","extended-scan","exact-rule-replay"}:
        need(data.get("artifact_sha256")==digest({k:v for k,v in data.items() if k!="artifact_sha256"}),"Native report digest mismatch.")
    metrics(operation,data)
    observations,status=coverage(operation,data)
    summary={k:len(data[k]) for k in sorted(ARRAYS) if type(data.get(k)) is list}
    body={"schema_version":1,"operation":operation,"project_id":project_id,
          "requested_revision":expected_revision,"observed_revision":actual,
          "observed_at":datetime.now(timezone.utc).isoformat(),
          "scope":"REVIEWED_TYPED_OPERATION" if operation=="reviewed-command" else "REVIEWED_OFFLINE_RUNTIME" if operation=="deep-runtime" else "SYNTHETIC" if operation in SYNTHETIC else "AUTHORIZED_HTTP" if operation in ACTIVE else "HISTORY" if operation in UNBOUND else "WORKSPACE" if operation in MULTI else "COMMITTED_SOURCE",
          "validation_status":"CONTRACT_VALIDATED","coverage_status":status,"required_fields":list(fields),
          "coverage_observations":observations,"record_counts":summary,"result_quality":result_quality(data),"limitations":limit,
          "report_sha256":digest(data),"production_approved":False,"independently_verified":False}
    need(redact_data(body)==body,"Sensitive result metadata.")
    return {"result":data,"qa_validation":{**body,"validation_sha256":digest(body)}}

def verify(envelope,*,operation=None,revision=None,project_id=None):
    need(type(envelope) is dict and set(envelope)=={"result","qa_validation"},"Invalid QA envelope.")
    v=envelope["qa_validation"]
    need(type(v) is dict and v.get("validation_sha256")==digest({k:x for k,x in v.items() if k!="validation_sha256"}),"QA validation digest mismatch.")
    need(v.get("report_sha256")==digest(envelope["result"]),"QA payload digest mismatch.")
    need(operation is None or v["operation"]==operation,"QA operation mismatch.")
    need(revision is None or v["requested_revision"]==revision,"QA request revision mismatch.")
    need(project_id is None or v["project_id"]==project_id,"QA project mismatch.")
    fresh=seal(v["operation"],envelope["result"],expected_revision=v["requested_revision"],project_id=v["project_id"])["qa_validation"]
    # Timestamp records observation time, not validity of the report.
    need({k:x for k,x in v.items() if k not in {"observed_at","validation_sha256"}}=={k:x for k,x in fresh.items() if k not in {"observed_at","validation_sha256"}},"QA validation claims mismatch.")
    return True
