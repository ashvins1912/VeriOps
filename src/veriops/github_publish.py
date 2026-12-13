"""Publish a freshly verified patch as a GitHub pull request, never auto-merge."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from uuid import uuid4

from .pipeline import heal, git
from .projects import revision

REPO=re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9][A-Za-z0-9_.-]*")

def remote_matches(remote, repo):
    if not REPO.fullmatch(repo):
        return False
    return remote.removesuffix(".git") in {f"https://github.com/{repo}",f"git@github.com:{repo}",f"ssh://git@github.com/{repo}"}

def publish(root,recipe,output,repo,base,approve=False):
    root,recipe,output=map(lambda p:Path(p).resolve(),(root,recipe,output))
    if output.is_relative_to(root):
        raise ValueError("Use a fresh output directory outside the target repository.")
    if not REPO.fullmatch(repo) or base.startswith("-") or not base:
        raise ValueError("Specify a valid GitHub owner/repository and branch.")
    git(root,"check-ref-format","--branch",base)
    remote=git(root,"remote","get-url","origin")
    push_remote=git(root,"remote","get-url","--push","origin")
    if not remote_matches(remote,repo) or not remote_matches(push_remote,repo):
        raise ValueError("Both fetch and push origin must match the specified GitHub repository.")
    ref=json.loads(recipe.read_text(encoding="utf-8"))["baseline_ref"]
    if revision(root)!=ref:
        raise ValueError("Current target HEAD must match the RED baseline; refresh the recipe otherwise.")
    output.mkdir(parents=True,exist_ok=False)
    evidence=heal(root,recipe,output)
    patch=output/"verified.patch"
    digest=hashlib.sha256(patch.read_bytes()).hexdigest()
    if evidence["status"]!="verified" or evidence["green"]["exit_code"]!=0:
        raise ValueError("Verification did not pass.")
    plan={"status":"verified_not_published","repo":repo,"base":base,"baseline_ref":ref,"patch_sha256":digest}
    if not approve:
        return plan
    if not shutil.which("gh"):
        raise ValueError("Install GitHub CLI and authenticate with gh auth login --hostname github.com.")
    # The authenticated gh CLI handles the user's GitHub OAuth flow and credentials.
    subprocess.run(["gh","auth","status","--hostname","github.com"],check=True,capture_output=True,timeout=20)
    lines=git(root,"ls-remote","--heads","origin","refs/heads/"+base).splitlines()
    if len(lines)!=1 or lines[0].split()[0]!=ref:
        raise ValueError("Remote base moved or does not match verified baseline; rebase and reverify.")
    branch="veriops/fix-"+uuid4().hex[:12]
    with tempfile.TemporaryDirectory(prefix="veriops-publish-") as d:
        checkout=Path(d)/"checkout"
        hooks=Path(d)/"empty-hooks"
        hooks.mkdir()
        git(root,"worktree","add","--detach",str(checkout),ref)
        try:
            if hashlib.sha256(patch.read_bytes()).hexdigest()!=digest:
                raise ValueError("Verified patch changed.")
            git(checkout,"apply","--index",str(patch))
            git(checkout,"-c","core.hooksPath="+str(hooks),"-c","commit.gpgsign=false","commit","-m","VeriOps: verified remediation")
            git(checkout,"-c","core.hooksPath="+str(hooks),"push","origin","HEAD:refs/heads/"+branch)
            body=f"Verification-first remediation against {ref}.\n\nRED: {len(evidence['red']['failures'])} expected failures reproduced.\nGREEN: {evidence['green']['tests']} tests passed, exit code 0.\nPatch SHA-256: {digest}\n\nHuman review required; no automatic merge."
            result=subprocess.run(["gh","pr","create","--repo",repo,"--base",base,"--head",branch,"--title","VeriOps: verified remediation","--body",body],cwd=checkout,check=True,capture_output=True,text=True,timeout=120)
            plan.update(status="pr_created",branch=branch,pull_request=result.stdout.strip())
        finally:
            git(root,"worktree","remove","--force",str(checkout))
    return plan

def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root",required=True)
    parser.add_argument("--recipe",required=True)
    parser.add_argument("--output",required=True)
    parser.add_argument("--repo",required=True)
    parser.add_argument("--base",default="main")
    parser.add_argument("--publish",action="store_true",help="Approve branch push and PR creation.")
    parser.add_argument("--trust-execution",action="store_true",help="Approve execution of target tests.")
    args=parser.parse_args(argv)
    if not args.trust_execution:
        parser.error("Review the repository and recipe before enabling --trust-execution.")
    try:
        print(json.dumps(publish(args.root,args.recipe,args.output,args.repo,args.base,args.publish),indent=2))
        return 0
    except Exception as exc:
        print("Publication blocked: "+(str(exc) if isinstance(exc,ValueError) else type(exc).__name__))
        return 1

if __name__=="__main__":
    raise SystemExit(main())
