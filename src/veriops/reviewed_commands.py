"""Typed reviewed command dispatcher. No arbitrary paths, arguments or shell."""
import hashlib
import os
import re
import tempfile
from pathlib import Path
from itertools import islice
from .production_acceptance import _read,_decode
from .security import redact_data
from .deep_system import digest

HASH=re.compile(r"[a-f0-9]{64}")
REV=re.compile(r"[a-f0-9]{40}")
# Fixed input slots and byte budgets. All input bytes are copied to private
# temporary files after hash checking; no analyzer reopens caller paths.
SCHEMAS={
    "init-guardrails":{},
    "ci-check":{},
    "deep-doctor":{},
    "doctor":{},
    "verify-provenance":{"manifest":100000,"patch":2*1024*1024},
    "benchmark":{"dataset":4*1024*1024,"policy":16384},
    "candidate-benchmark":{"dataset":4*1024*1024,"policy":16384},
    "performance-acceptance":{"report":4*1024*1024,"policy":16384},
    "deep-benchmark":{"dataset":64*1024*1024},
    "deep-archive":{"archive":64*1024*1024},
    "scale-profile":{},
    "state-recovery-drill":{"backup":64*1024*1024},
    "state-backup":{},
}
LOCAL_ONLY={"state-recovery-drill","state-backup","doctor"}
def directory(project,tenant=None):
    for value in ([project] if tenant is None else [tenant,project]):
        if type(value) is not str or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,62}",value):raise ValueError("Invalid reviewed command scope.")
    configured=os.environ.get("VERIOPS_COMMAND_PLAN_DIR")
    if not configured:return None
    folder=Path(configured)
    if not folder.is_absolute() or folder.is_symlink() or not folder.is_dir():raise ValueError("Reviewed command catalog unavailable.")
    for part in (("local",project) if tenant is None else ("enterprise",tenant,project)):
        folder=folder/part
        if folder.is_symlink():raise ValueError("Unsafe approval directory.")
    return folder

def approved(project,plan_id,ref,tenant=None):
    if type(plan_id) is not str or not HASH.fullmatch(plan_id) or type(ref) is not str or not REV.fullmatch(ref):raise ValueError("Exact plan and revision required.")
    folder=directory(project,tenant)
    if folder is None:raise ValueError("Reviewed command catalog not configured.")
    raw=_read(folder/(plan_id+".json"),16384)
    if hashlib.sha256(raw).hexdigest()!=plan_id:raise ValueError("Command plan digest mismatch.")
    p=_decode(raw)
    if type(p) is not dict or set(p)!={"command","revision","inputs","parameters"} or p["revision"]!=ref:raise ValueError("Invalid command plan.")
    command=p["command"];inputs=p["inputs"];params=p["parameters"]
    if type(command) is not str or command not in SCHEMAS or tenant is not None and command in LOCAL_ONLY or type(inputs) is not dict or type(params) is not dict:raise ValueError("Command not available in this scope.")
    expected=set(SCHEMAS[command])
    if command=="verify-provenance":expected={"manifest"} if "patch" not in inputs else expected
    if set(inputs)!=expected or not all(type(v) is str and HASH.fullmatch(v) for v in inputs.values()):raise ValueError("Invalid input digest slots.")
    if command=="ci-check":
        if set(params)!={"base","fail_on"} or type(params["base"]) is not str or not REV.fullmatch(params["base"]) or params["fail_on"] not in ("BLOCKER","BLOCKER,HIGH","BLOCKER,HIGH,MEDIUM"):raise ValueError("Explicit CI base and severity required.")
    elif command=="scale-profile":
        if set(params)!={"files"} or type(params["files"]) is not int or not 10<=params["files"]<=1500:raise ValueError("Invalid scale fixture size.")
    elif params:raise ValueError("Unexpected command parameters.")
    return folder,p

def listing(project,ref,tenant=None):
    folder=directory(project,tenant)
    if folder is None or not folder.is_dir():return {"enabled":False,"plans":[]}
    rows=[]
    for path in islice(folder.iterdir(),200):
        if len(rows)>=100:break
        if not re.fullmatch(r"[a-f0-9]{64}\.json",path.name):continue
        try:_,p=approved(project,path.stem,ref,tenant)
        except (ValueError,OSError,TypeError):continue
        rows.append({"id":path.stem,"command":p["command"],"revision":ref,"inputs":p["inputs"],"parameters":p["parameters"]})
    return {"enabled":True,"plans":sorted(rows,key=lambda v:(v["command"],v["id"]))}

def execute(root,project,ref,plan_id,tenant=None,*,state_database=None):
    folder,p=approved(project,plan_id,ref,tenant)
    from .projects import git
    if git(root,"cat-file","-t",ref).strip()!=b"commit":raise ValueError("Committed revision unavailable.")
    command=p["command"];params=p["parameters"]
    with tempfile.TemporaryDirectory(prefix="veriops-reviewed-command-") as tmp:
        files={}
        source=folder/"inputs"
        if source.is_symlink():raise ValueError("Unsafe input directory.")
        for slot,expected in p["inputs"].items():
            raw=_read(source/expected,SCHEMAS[command][slot])
            if hashlib.sha256(raw).hexdigest()!=expected:raise ValueError("Reviewed input digest mismatch.")
            target=Path(tmp)/slot;target.write_bytes(raw);files[slot]=target
        if command=="init-guardrails":
            from .guardrails import agent_instructions
            result={"instructions":agent_instructions(root,False),"files_written":False};passed=None
        elif command=="ci-check":
            from .ci_check import ci_check
            from .exporters.sarif import export_sarif
            snapshot,result=ci_check(root,params["base"],params["fail_on"],ref=ref)
            result={**result,"sarif":export_sarif(snapshot)};passed=result["passed"]
        elif command=="deep-doctor":
            from .deep_native import readiness
            result=readiness();passed=result["bundled_ready"]
        elif command=="doctor":
            from .doctor import diagnose
            result=diagnose(root,False);passed=None
        elif command=="verify-provenance":
            from .provenance import verify
            claimed=_decode(files["manifest"].read_bytes())
            if type(claimed) is dict and "provenance" in claimed:claimed=claimed["provenance"]
            if type(claimed) is not dict or claimed.get("revision")!=ref:raise ValueError("Manifest revision differs from approval.")
            valid=verify(root,claimed,files["patch"].read_bytes() if "patch" in files else None)
            result={"valid":valid,"coverage_complete":valid and claimed.get("complete") is True};passed=valid
        elif command=="benchmark":
            from .holdout_acceptance import evaluate_holdout
            result=evaluate_holdout(files["dataset"],files["policy"]);passed=result["passed"]
        elif command=="candidate-benchmark":
            from .candidate_acceptance import evaluate_candidates
            result=evaluate_candidates(files["dataset"],files["policy"]);passed=result["passed"]
        elif command=="performance-acceptance":
            from .performance_acceptance import evaluate
            result=evaluate(files["report"],files["policy"],p["inputs"]["policy"]);passed=result["passed"]
        elif command=="deep-benchmark":
            from .deep_benchmark import evaluate
            result=evaluate(files["dataset"],p["inputs"]["dataset"]);passed=result["observed_thresholds_met"]
        elif command=="deep-archive":
            from .deep_ingest import archive
            from .deep_system import build_snapshot,analyze
            items,skipped=archive(files["archive"])
            snapshot=build_snapshot("approved-archive",items,skipped,"archive")
            result=analyze([snapshot]);passed=None
        elif command=="scale-profile":
            from .performance_profile import scale_profile
            result=scale_profile(params["files"]);passed=result["full_scan_equivalent"]
        elif command=="state-backup":
            from .state_backup import backup_state
            from uuid import uuid4
            configured=os.environ.get("VERIOPS_STATE_BACKUP_DIR")
            if tenant is not None or not configured or state_database is None:raise ValueError("Host-enabled local backup directory required.")
            dest=Path(configured)
            if not dest.is_absolute() or dest.is_symlink():raise ValueError("Private absolute backup directory required.")
            backup_id=uuid4().hex+".sqlite"
            result=backup_state(state_database,dest/backup_id)
            result={**result,"backup_id":backup_id};passed=result["valid"]
        elif command=="state-recovery-drill":
            from .state_backup import recovery_drill
            result=recovery_drill(files["backup"],p["inputs"]["backup"]);passed=result["valid"]
        else:raise ValueError("Unknown reviewed operation.")
    # Never turn an evaluator's threshold pass into production approval.
    approved(project,plan_id,ref,tenant)
    report=redact_data({"revision":ref,"plan_sha256":plan_id,"command":command,"input_sha256":p["inputs"],"parameters":params,"gate_passed":passed,"result":result,"production_approved":False,"scope":"Host-reviewed typed operation. Threshold or integrity results are not independent production certification."})
    import json
    if len(json.dumps(report,allow_nan=False).encode())>3*1024*1024:raise ValueError("Reviewed command evidence exceeds export budget.")
    return {**report,"evidence_sha256":digest(report)}
