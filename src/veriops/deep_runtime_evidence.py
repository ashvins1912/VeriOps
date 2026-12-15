"""Host-approved, immutable revision runtime evidence; no network or native fallback."""
import hashlib
import re
import tempfile
import subprocess
from xml.etree.ElementTree import ParseError
from pathlib import Path
from .production_acceptance import _read,_decode
from .deep_system import committed_report,digest
from .security import redact_data

def validate_plan(raw):
    plan=_decode(raw)
    fields={"revision","source_report_sha256","adapter","image","expected_test_ids","test_paths","finding_ids"}
    if type(plan) is not dict or set(plan)!=fields or redact_data(plan)!=plan:raise ValueError("Invalid or sensitive runtime plan.")
    def hexid(value,n):return type(value) is str and re.fullmatch(r"[a-f0-9]{"+str(n)+r"}",value) is not None
    ref=plan["revision"];adapter=plan["adapter"];image=plan["image"]
    if not hexid(ref,40) or not hexid(plan["source_report_sha256"],64) or adapter not in {"pytest","node","maven","gradle"} or type(image) is not str or not re.fullmatch(r"sha256:[a-f0-9]{64}",image):raise ValueError("Invalid runtime plan binding.")
    import os
    if os.environ.get("VERIOPS_JVM_SANDBOX_IMAGE" if adapter in {"maven","gradle"} else "VERIOPS_TEST_SANDBOX_IMAGE")!=image:raise ValueError("Approved runtime image unavailable or changed.")
    expected=plan["expected_test_ids"];paths=plan["test_paths"];findings=plan["finding_ids"]
    if type(expected) is not list or not 1<=len(expected)<=20000 or not all(type(x) is str and 1<=len(x)<=4096 for x in expected) or len(set(expected))!=len(expected):raise ValueError("Exact unique expected test identifiers required.")
    if type(paths) is not list or len(paths)>100 or not all(type(x) is str and re.fullmatch(r"[A-Za-z0-9_./-]{1,256}",x) and not x.startswith(("/","-")) and ".." not in Path(x).parts for x in paths) or (adapter!="pytest" and paths):raise ValueError("Invalid reviewed test paths.")
    if type(findings) is not list or len(findings)>1000 or not all(hexid(x,64) for x in findings) or len(set(findings))!=len(findings):raise ValueError("Invalid finding references.")
    return plan

def run(root,plan_path,plan_sha256,confirm):
    if confirm is not True:raise ValueError("Explicit isolated runtime consent required.")
    if not isinstance(plan_sha256,str) or not re.fullmatch(r"[a-f0-9]{64}",plan_sha256):raise ValueError("Reviewed plan digest required.")
    raw=_read(plan_path,256*1024)
    if hashlib.sha256(raw).hexdigest()!=plan_sha256:raise ValueError("Reviewed plan digest mismatch.")
    plan=validate_plan(raw)
    ref,adapter,image=plan["revision"],plan["adapter"],plan["image"]
    expected,paths,findings=plan["expected_test_ids"],plan["test_paths"],plan["finding_ids"]
    static=committed_report(root,ref)
    if static["report_sha256"]!=plan["source_report_sha256"] or not set(findings)<={f["finding_id"] for f in static["findings"]}:raise ValueError("Static evidence changed; review exact revision and regenerate plan.")
    from .isolated_tests import run_isolated
    from .adapters import parse_reports
    report={"revision":ref,"source_report_sha256":static["report_sha256"],"plan_sha256":plan_sha256,"image":image,"adapter":adapter,"finding_ids":findings,"expected_test_ids":sorted(expected),"runtime_status":"UNAVAILABLE","evidence":None,"scope":"Reviewed offline test execution; associated findings are not proven fixed. External dependencies and production remain unverified.","full_integration_verified":False,"production_approved":False}
    try:
        with tempfile.TemporaryDirectory(prefix="veriops-runtime-evidence-") as tmp:
            xml=Path(tmp)/"junit.xml"
            result=run_isolated(root,adapter,xml,paths,committed_ref=ref)
            evidence=parse_reports([xml],result.returncode)
            report["evidence"]=evidence
            report["runtime_status"]="PASSED_REVIEWED_SUITE" if evidence["exit_code"]==0 and evidence["test_ids"]==sorted(expected) and not any(evidence[x] for x in ("failures","errors","skipped")) else "FAILED_OR_INCOMPLETE_SUITE"
    except (ValueError,OSError,RuntimeError,TimeoutError,ParseError,subprocess.SubprocessError):pass
    return {**report,"evidence_sha256":digest(report)}
