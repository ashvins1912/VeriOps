"""Host-provisioned read-only runtime approvals. Browser submits digest IDs only."""
import hashlib
import os
import re
from pathlib import Path
from .production_acceptance import _read

def directory(project,tenant=None):
    for value in ([project] if tenant is None else [tenant,project]):
        if type(value) is not str or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,62}",value):raise ValueError("Invalid approval scope.")
    configured=os.environ.get("VERIOPS_RUNTIME_PLAN_DIR")
    if not configured:return None
    root=Path(configured)
    if not root.is_absolute() or root.is_symlink() or not root.is_dir():raise ValueError("Approved runtime plan directory unavailable.")
    folder=root
    for part in (("local",project) if tenant is None else ("enterprise",tenant,project)):
        folder=folder/part
        if folder.is_symlink():raise ValueError("Unsafe runtime approval directory.")
    return folder

def approved(project,plan_id,ref,tenant=None):
    if type(plan_id) is not str or not re.fullmatch(r"[a-f0-9]{64}",plan_id):raise ValueError("Select a reviewed plan digest.")
    folder=directory(project,tenant)
    if folder is None:raise ValueError("Runtime plan catalog not configured.")
    path=folder/(plan_id+".json")
    raw=_read(path,256*1024)
    if hashlib.sha256(raw).hexdigest()!=plan_id:raise ValueError("Reviewed plan changed.")
    from .deep_runtime_evidence import validate_plan
    plan=validate_plan(raw)
    if plan["revision"]!=ref:raise ValueError("Reviewed plan revision mismatch.")
    return path,plan

def listing(project,ref,tenant=None):
    folder=directory(project,tenant)
    if folder is None or not folder.is_dir():return {"enabled":False,"plans":[]}
    plans=[]
    from itertools import islice
    for path in islice(folder.iterdir(),101):
        if len(plans)>=100:break
        if not re.fullmatch(r"[a-f0-9]{64}\.json",path.name):continue
        try:_,plan=approved(project,path.stem,ref,tenant)
        except (ValueError,OSError,TypeError):continue
        plans.append({"id":path.stem,"revision":ref,"adapter":plan["adapter"],"image":plan["image"],"source_report_sha256":plan["source_report_sha256"],"expected_tests":len(plan["expected_test_ids"]),"finding_ids":plan["finding_ids"]})
    return {"enabled":True,"plans":sorted(plans,key=lambda p:p["id"])}

def execute(root,project,ref,plan_id,tenant=None):
    path,_=approved(project,plan_id,ref,tenant)
    from .deep_runtime_evidence import run
    result=run(root,path,plan_id,True)
    approved(project,plan_id,ref,tenant)
    return result
