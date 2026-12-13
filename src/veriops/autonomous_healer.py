"""Fail-closed, zero-test proof for a narrowly characterized Python defect.

No arbitrary generated tests or repository dependencies execute on the host.
A locally approved Docker image is required; no implicit image pulls.
"""
import ast
import difflib
import hashlib
import os
from pathlib import Path
import re
import subprocess
import tempfile
import tokenize
import io
import uuid
from .defect_analyzer import list_default
from .guardrails import worktree,prepare
from .policy_engine import load_packs,gate_packs
from .projects import git,revision
from .tracked import tracked
from .security import redact_secrets
from .candidate_ranker import rank_candidates,GATES

def candidates(items):
    results=[]
    for path,source in sorted(items):
        if not path.startswith("src/") or not re.fullmatch(r"[A-Za-z0-9_./-]+\.py",path) or redact_secrets(source)!=source:continue
        try:tree=ast.parse(source)
        except (SyntaxError,ValueError):continue
        # No imports, other functions, decorators, annotations or module side effects.
        body=tree.body
        if any(t.type==tokenize.COMMENT for t in tokenize.generate_tokens(io.StringIO(source).readline)):continue
        if len(body)!=1:continue
        fn=body[0];pattern=list_default(fn)
        if not pattern or fn.returns or fn.args.args[0].annotation or getattr(fn,"type_params",[]):continue
        name,default,first,value=pattern
        if type(value) is int and abs(value)>100:continue
        if not source.isascii() or "\t" in source or not source.endswith("\n") or first.col_offset!=4:continue
        lines=source.splitlines(keepends=True)
        line=lines[default.lineno-1]
        if line[default.col_offset:default.end_col_offset]!="[]":continue
        # Use a unique sentinel, not None: preserve explicit None failure.
        sentinel="_veriops_missing"
        if sentinel in {name,fn.name} or fn.name=="object":continue
        lines[default.lineno-1]=line[:default.col_offset]+sentinel+line[default.end_col_offset:]
        defect_id=hashlib.sha256((path+"\0"+fn.name+"\0DEF-005").encode()).hexdigest()
        for style,replacement in (
            ("branch",f"    if {name} is {sentinel}:\n        {name} = []\n"),
            ("conditional",f"    {name} = [] if {name} is {sentinel} else {name}\n")):
            edited=lines.copy()
            edited.insert(first.lineno-1,replacement)
            edited.insert(0,f"{sentinel} = object()\n\n")
            changed="".join(edited)
            diff=f"diff --git a/{path} b/{path}\n"+"".join(difflib.unified_diff(source.splitlines(keepends=True),changed.splitlines(keepends=True),fromfile="a/"+path,tofile="b/"+path))
            results.append({"file":path,"function":fn.name,"parameter":name,"literal":value,"defect_id":defect_id,"candidate_id":style,"diff":diff,"before_sha":hashlib.sha256(source.encode()).hexdigest(),"after_sha":hashlib.sha256(changed.encode()).hexdigest()})
        # One tournament is one defect. Do not compare unrelated fixes.
        return results
    return results

def sandbox_test(image,source,candidate):
    """One fixed harness; never accept arbitrary commands or test text."""
    with tempfile.TemporaryDirectory(prefix="veriops-sandbox-") as tmp:
        root=Path(tmp);root.chmod(0o755)
        (root/"target.py").write_text(source,encoding="utf-8")
        harness="""import runpy,sys
ns=runpy.run_path('/case/target.py')
fn=ns[%r]
value=%r
# Characterization: caller-provided list identity and existing data are preserved.
original=[1234567]
assert fn(original) is original and original==[1234567,value]
assert fn(original) is original and original==[1234567,value,value]
keyword=[]
assert fn(**{%r:keyword}) is keyword and keyword==[value]
try:
    fn(None)
except AttributeError:
    pass
else:
    raise AssertionError("Explicit None contract changed")
# Reproduction: separate calls with omitted argument must not share state.
first=fn()
second=fn()
sys.exit(0 if first is not second and first==[value] and second==[value] else 17)
"""%(candidate["function"],candidate["literal"],candidate["parameter"])
        (root/"harness.py").write_text(harness,encoding="utf-8")
        for path in root.iterdir():path.chmod(0o644)
        name="veriops-heal-"+uuid.uuid4().hex
        env={k:v for k,v in os.environ.items() if k in {"PATH","HOME","USERPROFILE","SYSTEMROOT","WINDIR","TEMP","TMP","TMPDIR","LANG"}}
        endpoint=subprocess.run(["docker","context","inspect","--format","{{.Endpoints.docker.Host}}"],env=env,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,timeout=10,check=True).stdout.strip()
        if not (endpoint.startswith("unix:///") or endpoint.startswith("npipe:////./pipe/")) or any(c.isspace() for c in endpoint):
            raise ValueError("Only a local Docker socket is accepted.")
        docker=["docker","--host",endpoint]
        args=[*docker,"run","--rm","--name",name,"--pull","never","--network","none","--read-only","--cap-drop","ALL","--security-opt","no-new-privileges","--pids-limit","64","--memory","256m","--cpus","1","--user","65534:65534","--tmpfs","/tmp:rw,noexec,nosuid,size=16m","--mount",f"type=bind,source={root},target=/case,readonly","--entrypoint","python",image,"-I","-B","/case/harness.py"]
        # Do not forward provider credentials, Docker remote context or user env.
        try:
            proc=subprocess.run(args,env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30)
            return proc.returncode
        finally:
            subprocess.run([*docker,"rm","-f",name],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=15,check=False)

def auto_heal(root,confirm_trusted_code=False,packs=None):
    if confirm_trusted_code is not True:raise ValueError("Explicit trusted execution consent required.")
    root=Path(root).resolve();ref=revision(root)
    paths=git(root,"ls-tree","-r","--name-only","-z",ref).decode().split("\0")
    if any(re.search(r"(^|/)(?:tests?|e2e|__tests__)/|(?:^|/)test_|_test\.py$|\.test\.|\.spec\.",p,re.I) for p in paths):
        return {"status":"blocked","revision":ref,"reason":"Existing test suite detected; use the full reviewed RED/GREEN recipe."}
    _,items,skipped=tracked(root,ref,lambda p:p.endswith(".py"))
    options=candidates(items)
    if skipped or not options:return {"status":"blocked","revision":ref,"reason":"No supported complete zero-test reproduction pattern."}
    image=os.environ.get("VERIOPS_HEAL_SANDBOX_IMAGE","")
    if not re.fullmatch(r"sha256:[0-9a-f]{64}",image):
        return {"status":"blocked","revision":ref,"reason":"Configure a locally reviewed Docker image ID (sha256 digest); no host execution fallback."}
    evidence=[];verified=[];records=[]
    rules=load_packs(gate_packs(packs))
    for option in options:
        record={"revision":ref,"defect_id":option["defect_id"],"candidate_id":option["candidate_id"],"patch_sha256":hashlib.sha256(option["diff"].encode()).hexdigest(),"gates":{}}
        records.append(record)
        try:
            with worktree(root,ref) as (checkout,temp):
                source=(checkout/option["file"]).read_bytes()
                if hashlib.sha256(source).hexdigest()!=option["before_sha"]:
                    evidence.append({"file":option["file"],"status":"source_mismatch"});continue
                if sandbox_test(image,source.decode("utf-8"),option)!=17:
                    evidence.append({"file":option["file"],"status":"red_not_reproduced"});continue
                record["gates"]["exact_red"]=True
                static=prepare(checkout,temp,option["diff"],rules,5,250)
                if not static["allowed"]:
                    evidence.append({"file":option["file"],"status":"policy_blocked"});continue
                record["gates"]["policy"]=True
                record["gates"]["coverage"]=static.get("coverage_complete") is True
                record["lines_changed"]=static["blast_radius"]["lines_changed"]
                record["duplicate_leads"]=len(static["new_duplicate_function_leads"])
                changed=(checkout/option["file"]).read_bytes()
                if hashlib.sha256(changed).hexdigest()!=option["after_sha"]:
                    evidence.append({"file":option["file"],"status":"candidate_mismatch"});continue
                if sandbox_test(image,changed.decode("utf-8"),option)!=0:
                    evidence.append({"file":option["file"],"status":"green_failed"});continue
                record["gates"].update(green=True,characterization=True)
                diff=option["diff"]
                if redact_secrets(diff)!=diff:
                    evidence.append({"file":option["file"],"status":"sensitive_patch_blocked"});continue
                digest=hashlib.sha256(diff.encode()).hexdigest()
                record["gates"]["integrity"]=True
                evidence.append({"file":option["file"],"candidate_id":option["candidate_id"],"status":"verified_scoped","red_exit":17,"green_exit":0,"patch_sha256":digest})
                verified.append((option["file"],diff,digest))
        except (OSError,ValueError,subprocess.SubprocessError):
            evidence.append({"file":option["file"],"status":"sandbox_or_gate_unavailable"})
    ranking=rank_candidates(records)
    if not ranking["winner"]:return {"status":"blocked","revision":ref,"candidates":evidence,"ranking":ranking,"reason":"No candidate passed the isolated scoped checks."}
    file,diff,digest=next(v for v in verified if v[2]==ranking["winner"]["patch_sha256"])
    from .provenance import manifest
    return {"status":"verified_scoped","revision":ref,"file":file,"provenance":manifest(root,ref,packs,diff.encode()),"patch":diff,"patch_sha256":digest,"candidates":evidence,"ranking":ranking,"coverage":"Fixed characterization and reproduction for one simple Python function; not a full application regression or semantic approval. Review manually before applying."}
