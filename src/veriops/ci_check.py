"""Revision-pinned policy gate for changed committed files."""
import os
from pathlib import Path
import re
from .projects import git,inventory,revision

def ci_check(root,base=None,fail_on="BLOCKER,HIGH",*,ref=None):
    root=Path(root).resolve()
    levels=set(fail_on.split(","))
    if not levels or levels-{"BLOCKER","HIGH","MEDIUM"}:
        raise ValueError("Invalid severity threshold.")
    head=ref or revision(root)
    if ref is not None and (type(ref) is not str or not re.fullmatch(r"[a-f0-9]{40}",ref) or git(root,"cat-file","-t",ref).strip()!=b"commit"):raise ValueError("Immutable revision required.")
    configured=base or os.environ.get("CI_MERGE_REQUEST_DIFF_BASE_SHA")
    if not configured and os.environ.get("GITHUB_BASE_REF"):
        configured="refs/remotes/origin/"+os.environ["GITHUB_BASE_REF"]
    if configured:
        if not re.fullmatch(r"[A-Za-z0-9._/-]{1,200}",configured) or configured.startswith("-") or ".." in configured:
            raise ValueError("Invalid base revision.")
        base_sha=git(root,"rev-parse","--verify","--end-of-options",configured+"^{commit}").decode().strip()
        base_sha=git(root,"merge-base",base_sha,head).decode().strip()
    else:
        parents=git(root,"rev-list","--parents","-n","1",head).decode().split()
        base_sha=parents[1] if len(parents)>1 else None
    changed=None if base_sha is None else set(git(root,"diff","--name-only","-z","--diff-filter=ACMR",base_sha,head,"--").decode("utf-8",errors="strict").split("\0"))-{""}
    snapshot=inventory(root,head)
    from .migration_guard import migration_audit
    migrations=migration_audit(root,head)
    snapshot['policy_violations'].extend(migrations['findings'])
    snapshot['migration_skipped_files']=migrations['skipped']
    if changed is not None:
        for key in ("findings","policy_violations","sensitive_flow_candidates"):
            snapshot[key]=[v for v in snapshot[key] if v.get("file") in changed]
    hits=[v for v in snapshot["policy_violations"] if v["severity"] in levels]
    incomplete=bool(snapshot.get("skipped_files") or snapshot.get("parse_errors") or snapshot.get("migration_skipped_files"))
    return snapshot,{"revision":head,"base":base_sha,"changed_files":len(changed) if changed is not None else None,"blocking_violations":len(hits),"incomplete":incomplete,"passed":not hits and not incomplete}
