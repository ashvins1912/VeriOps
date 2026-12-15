"""Read-only, revision-pinned guardrails; test execution requires explicit local trust."""
import json
from pathlib import Path
import re
import tempfile
from contextlib import contextmanager
from collections import Counter
import subprocess

from .adapters import ADAPTERS, source_allowed, native_run
from .pipeline import git, pytest_run, heal
from .policy_engine import load_packs, inspect_checkout, new_high
from .projects import inventory, revision

MAX_DIFF=256*1024
PROTECTED={".github",".git","policies","tests","test","e2e","integration","fixtures","node_modules","resources"}
INVARIANTS=["Never edit the live checkout automatically.","Preserve authentication, tenant scope, routes, queue contracts and existing tests.","Do not modify tests, policies, CI, secrets or build configuration to make a fix pass.","Require deterministic RED, minimal source patch, full GREEN and SHA-256 evidence before exporting a verified fix."]

def path_allowed(path):
    if not isinstance(path,str) or not re.fullmatch(r"[A-Za-z0-9_./-]+",path) or any(p in {"",".",".."} or p.lower() in PROTECTED for p in path.split("/")):
        return False
    return any(source_allowed(path,a) for a in ADAPTERS) or ("src" in path.split("/") and Path(path).suffix==".sql")

def valid_file(root,path):
    if not isinstance(path,str) or not re.fullmatch(r"[A-Za-z0-9_./-]+",path) or any(p in {"",".",".."} for p in path.split("/")):
        raise ValueError("Use a repository-relative tracked file path.")
    ref=revision(root)
    data=git(root,"ls-tree",ref,"--",path)
    if not data.startswith(("100644 blob ","100755 blob ")):
        raise ValueError("File is not a regular tracked blob.")
    return path

@contextmanager
def worktree(root,ref):
    with tempfile.TemporaryDirectory(prefix="veriops-guard-") as temp:
        checkout=Path(temp)/"checkout"
        git(root,"-c","core.hooksPath=/dev/null","worktree","add","--detach",str(checkout),ref)
        try:
            yield checkout,Path(temp)
        finally:
            git(root,"worktree","remove","--force",str(checkout))

def footprint(checkout,patch,max_files,max_lines):
    if type(max_files) is not int or type(max_lines) is not int or not 1<=max_files<=50 or not 1<=max_lines<=2000:
        raise ValueError("Invalid diff budget.")
    stats=git(checkout,"apply","--numstat","--",str(patch)).splitlines()
    changed=[]; added=deleted=0
    for row in stats:
        cols=row.split("\t")
        if len(cols)!=3 or not cols[0].isdigit() or not cols[1].isdigit() or not path_allowed(cols[2]):
            raise ValueError("Protected, binary or unsupported change path.")
        added+=int(cols[0]);deleted+=int(cols[1]);changed.append(cols[2])
    if not changed or len(set(changed))!=len(changed):
        raise ValueError("Empty or ambiguous diff.")
    return {"changed_files":changed,"files":len(changed),"lines_added":added,"lines_deleted":deleted,"lines_changed":added+deleted,"within_budget":len(changed)<=max_files and added+deleted<=max_lines}

def prepare(checkout,temp,diff,rules,max_files,max_lines):
    if not isinstance(diff,str) or not diff.startswith("diff --git ") or len(diff.encode())>MAX_DIFF or "\0" in diff:
        raise ValueError("Expected bounded unified Git diff.")
    patch=temp/"candidate.patch"
    patch.write_text(diff.rstrip("\n")+"\n",encoding="utf-8")
    stats=footprint(checkout,patch,max_files,max_lines)
    if not stats["within_budget"]:
        return {"allowed":False,"reason":"Minimal-diff budget exceeded.","blast_radius":stats,"new_policy_violations":[]}
    from .policy_engine import tracked_sources
    from .supply_chain_guard import duplicate_functions
    def duplicate_keys(groups):
        return {tuple(sorted((i['file'],i['symbol']) for i in group)) for group in groups}
    prior_duplicates=duplicate_keys(duplicate_functions(tracked_sources(checkout)[0]))
    before=inspect_checkout(checkout,rules)
    git(checkout,"apply","--check",str(patch))
    git(checkout,"apply","--index",str(patch))
    actual=git(checkout,"diff","--cached","--name-only","--no-renames").splitlines()
    if set(actual)!=set(stats["changed_files"]) or any(not path_allowed(p) for p in actual):
        raise ValueError("Unexpected diff paths.")
    for row in git(checkout,"diff","--cached","--raw","--no-renames").splitlines():
        old,new=row.split()[:2]
        if old not in {":000000",":100644",":100755"} or new not in {"000000","100644","100755"} or (new=="100755" and old!=":100755"):
            raise ValueError("Unexpected file mode.")
    from .mcp_guardrail_server import audit_staged
    protected=audit_staged(checkout,actual)
    after=inspect_checkout(checkout,rules)
    violations=new_high(before["policy_violations"],after["policy_violations"])
    duplicates=[group for group in duplicate_functions(tracked_sources(checkout)[0]) if tuple(sorted((i["file"],i["symbol"]) for i in group)) not in prior_duplicates]
    duplicates=[group for group in duplicates if any(i["file"] in actual for i in group)]
    incomplete=any(m["policy_skipped_files"] or m["policy_parse_errors"] for m in (before,after))
    return {"allowed":not violations and not incomplete and protected["allowed"],"protected_syntax":protected,"reason":"Policy regression or incomplete coverage." if violations or incomplete or not protected["allowed"] else "Static guardrail passed.","blast_radius":stats,"new_policy_violations":violations,"policy_violations":after["policy_violations"],"coverage_complete":not incomplete,"new_duplicate_function_leads":duplicates}

def audit_diff(root,diff,max_files=5,max_lines_changed=250,rules=None,expected_revision=None):
    root=Path(root).resolve()
    rules=load_packs() if rules is None else rules
    try:
        ref=revision(root)
        if expected_revision is not None and (type(expected_revision) is not str or ref!=expected_revision):
            return {"allowed":False,"reason":"Candidate revision is stale; rescan and select evidence for the current commit.","revision":ref,"new_policy_violations":[]}
        with worktree(root,ref) as (checkout,temp):
            return {**prepare(checkout,temp,diff,rules,max_files,max_lines_changed),"revision":ref}
    except (ValueError,OSError,subprocess.SubprocessError):
        return {"allowed":False,"reason":"Invalid, protected or nonapplicable diff; inspect the committed baseline and budget.","new_policy_violations":[]}

def file_guardrails(root,file_path,rules=None):
    root=Path(root).resolve()
    path=valid_file(root,file_path)
    rules=load_packs() if rules is None else rules
    graph=inventory(root,policy_rules=rules)
    name=Path(path).stem
    # Conservative filename-based candidate tests; not a proven dependency graph.
    names=git(root,"ls-tree","-r","--name-only",graph["revision"]).splitlines()
    tests=[p for p in names if re.search(r"(^|/)(?:tests?|e2e)(/|$)",p) and name.lower() in Path(p).stem.lower()][:100]
    return {"file":path,"revision":graph["revision"],"rules":rules,"routes":[x for x in graph["routes"] if x["file"]==path],"consumers":[x for x in graph["consumers"] if x["file"]==path],"policy_violations":[v for v in graph["policy_violations"] if v["file"]==path],"dependent_test_candidates":tests,"invariants":INVARIANTS,"coverage":graph["coverage"]}

def plan_change(root,goal,target_files,rules=None):
    if not isinstance(goal,str) or not 1<=len(goal.strip())<=4000 or not isinstance(target_files,list) or not 1<=len(target_files)<=5:
        raise ValueError("Provide a bounded goal and one to five files.")
    context=[file_guardrails(root,p,rules) for p in target_files]
    return {"goal":goal,"revision":context[0]["revision"],"files":context,"checklist":["Inspect listed routes, consumers and candidate tests; reuse existing helpers.","Commit a deterministic reproduction before requesting a bug-fix patch.","Limit edits to the selected production source paths.","Run static diff guardrails, then the complete regression suite.","Export only a RED/GREEN verified patch; obtain review before applying it."],"invariants":INVARIANTS}

def verify_diff(root,diff,test_selector=None,rules=None,trust=False,config=None):
    if not trust:
        return {"status":"blocked","reason":"Start MCP with explicit --trust-execution to run repository code."}
    if test_selector is not None and (not isinstance(test_selector,str) or not re.fullmatch(r"[A-Za-z0-9_./:\[\]-]{1,300}",test_selector) or test_selector.startswith("-") or ".." in test_selector):
        return {"status":"blocked","reason":"Invalid test selector."}
    root=Path(root).resolve()
    static=audit_diff(root,diff,rules=rules)
    if not static["allowed"]:
        return {"status":"blocked","static":static}
    ref=static["revision"]
    config=dict(config or {})
    adapter=config.get("adapter","pytest")
    if adapter not in ADAPTERS:
        return {"status":"blocked","reason":"Unsupported test adapter."}
    try:
        with tempfile.TemporaryDirectory(prefix="veriops-verify-") as directory:
            out=Path(directory)
            if config.get("expected_failures"):
                # Only a locally approved recipe supplies RED expectations.
                patch=out/"candidate.patch"
                patch.write_text(diff.rstrip("\n")+"\n")
                recipe=out/"recipe.json"
                recipe.write_text(json.dumps({**config,"baseline_ref":ref,"patch":"candidate.patch"}))
                result=heal(root,recipe,out/"evidence")
                return {**result,"verified_patch":(out/"evidence/verified.patch").read_text(),"selector_note":"Complete suite executed; selector cannot narrow verification."}
            def run(checkout,name):
                return pytest_run(checkout,out,name,[]) if adapter=="pytest" else native_run(checkout,out,name,adapter,config)
            def passed(result):
                return result["exit_code"]==0 and not any(result[k] for k in ("errors","failures","skipped"))
            with worktree(root,ref) as (checkout,temp):
                baseline=run(checkout,"baseline")
                if not passed(baseline) or git(checkout,"status","--porcelain","--untracked-files=all") or git(checkout,"rev-parse","HEAD")!=ref:
                    return {"status":"blocked","baseline":baseline,"reason":"Baseline must pass and remain unchanged; bug fixes require an explicit RED recipe."}
                check=prepare(checkout,temp,diff,load_packs() if rules is None else rules,5,250)
                if not check["allowed"]:
                    return {"status":"blocked","static":check}
                staged=git(checkout,"diff","--cached","--binary")
                candidate=run(checkout,"candidate")
                ok=passed(candidate) and set(baseline["test_ids"]).issubset(candidate["test_ids"]) and git(checkout,"rev-parse","HEAD")==ref and git(checkout,"diff","--cached","--binary")==staged and not git(checkout,"diff","--name-only") and not git(checkout,"ls-files","--others","--exclude-standard")
                return {"status":"regression_passed" if ok else "blocked","baseline":baseline,"candidate":candidate,"revision":ref,"selector_note":"Complete suite executed; no verified fix or patch export without an exact RED recipe."}
    except Exception:
        return {"status":"blocked","reason":"Verification failed a gate or toolchain execution was unavailable."}

def agent_instructions(root,write=False):
    text="# VeriOps coding guardrails\n\nBefore editing call veriops_get_file_guardrails, then veriops_plan_minimal_change. Before finalizing call veriops_audit_diff and veriops_verify_diff_in_worktree. Do not apply a patch unless the user authorizes it. A static or regression-only pass is not a verified fix. Preserve existing tests, policies and CI. Never send source to a provider or execute untrusted repository code without explicit consent.\n"
    if write:
        root=Path(root).resolve(strict=True)
        paths=[root/"AGENTS.md",root/".cursorrules"]
        if any(p.exists() or p.is_symlink() for p in paths):
            raise ValueError("Existing instructions will not be overwritten; merge the printed snippet manually.")
        for path in paths:
            with path.open("x",encoding="utf-8") as handle:
                handle.write(text)
    return text
