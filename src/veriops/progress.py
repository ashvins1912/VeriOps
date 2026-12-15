"""Persisted milestone progress. No guessed percentages or time estimates."""
from collections import defaultdict
from contextvars import ContextVar
from contextlib import contextmanager
from datetime import datetime,timezone

HEAL=("prepare","discovery","red","patch","policy","green","export")
PLANS={"reviewed-command":("prepare","command_suite","report"),"runtime":("prepare","runtime_suite","report"),"scan":("discovery","report"),"heal":HEAL,
       "propose_test":("context","generate","proposal"),
       "propose_patch":("context","reproduce","generate","proposal"),
       "propose_qa-plan":("context","reproduce","generate","candidate_check",*HEAL,"proposal")}
LABELS={"command_suite":"Evaluate reviewed command inputs","runtime_suite":"Execute approved offline test suite","prepare":"Prepare isolated worktree","discovery":"Discover committed source","red":"RED gate","patch":"Candidate patch","policy":"Compliance gate","green":"GREEN gate","export":"Verify and export evidence","report":"Save scan report","context":"Prepare selected source context","reproduce":"Reproduce declared failure","generate":"Request AI proposal","candidate_check":"Static candidate guardrail","proposal":"Save proposal"}
_listener=ContextVar("veriops_progress",default=None)
def timestamp():
    return datetime.now(timezone.utc).isoformat()
def initial(mode):
    return {"stages":[{"id":k,"label":LABELS[k],"status":"pending"} for k in PLANS[mode]],"updated_at":timestamp()}
def advance(progress,key):
    stages=[dict(s) for s in progress["stages"]]
    current=next((i for i,s in enumerate(stages) if s["status"]=="running"),-1)
    index=next(i for i,s in enumerate(stages) if s["id"]==key)
    if index==current:
        return progress
    if index!=current+1:
        raise ValueError("Unexpected stage transition.")
    now=timestamp()
    if current>=0:
        stages[current].update(status="complete",finished_at=now)
    stages[index].update(status="running",started_at=now)
    return {"stages":stages,"updated_at":now}
def finish(progress,status):
    now=timestamp()
    stages=[dict(s) for s in progress["stages"]]
    successful=status in {"scanned","verified","proposed"}
    for stage in stages:
        if stage["status"]=="running":
            stage.update(status="complete" if successful else "blocked",finished_at=now)
        elif stage["status"]=="pending":
            stage.update(status="not_run")
    return {"stages":stages,"updated_at":now}
@contextmanager
def observe(listener):
    token=_listener.set(listener)
    try:
        yield
    finally:
        _listener.reset(token)
def stage(key):
    listener=_listener.get()
    if listener:
        listener(key)

def repository_status(projects,runs,counts=None):
    """Run history is newest-first; active work wins over an older selected run."""
    result=[]
    grouped=defaultdict(list)
    for run in runs:grouped[run.get("project_id")].append(run)
    for project in projects:
        history=grouped[project["id"]]
        latest=next((r for r in history if r["status"]=="running"),None) or next(iter(history),None)
        scan=next((r for r in history if r["status"]=="scanned" and r.get("mode") not in {"runtime","reviewed-command"}),None)
        readiness="verification_ready" if project["can_heal"] else "recipe_required" if project["can_execute"] else "read_only"
        if latest and latest["status"]=="running":
            next_action="Audit running; follow live stages."
        elif latest and latest["status"]=="blocked":
            next_action="Inspect blocked run evidence before retrying."
        elif not scan and not latest:
            next_action="Run a read-only discovery and compliance scan."
        elif readiness=="read_only":
            next_action="Authorize trusted execution and register a reviewed recipe to verify fixes."
        elif readiness=="recipe_required":
            next_action="Register a reviewed recipe with exact RED failures and a candidate patch."
        else:
            next_action="Run verification or inspect existing evidence."
        keys=("id","mode","status","created_at","finished_at","baseline_ref","progress","error")
        result.append({"id":project["id"],"readiness":readiness,"latest_run":{k:latest[k] for k in keys if k in latest} if latest else None,"last_scan_at":scan.get("finished_at") if scan else None,"last_scan_revision":scan.get("baseline_ref") if scan else None,"run_count":counts.get(project["id"],0) if counts is not None else len(history),"next_action":next_action})
    return result
