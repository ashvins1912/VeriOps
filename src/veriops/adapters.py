"""Native test runners using actual JUnit evidence, never synthesized pass counts."""
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import stat
import subprocess
import xml.etree.ElementTree as ET
from .security import redact_secrets
from .process_tree import run_owned
from .isolated_tests import enabled as isolated_enabled,run_isolated

ADAPTERS = {"pytest","node","maven","gradle","playwright"}
EXT = {"pytest":{".py"},"node":{".js",".mjs",".cjs",".ts",".tsx",".jsx"},"maven":{".java",".kt"},"gradle":{".java",".kt"},"playwright":{".py",".js",".mjs",".cjs",".ts",".tsx",".jsx",".html",".css",".java",".kt"}}

def source_allowed(path, adapter):
    if not isinstance(path,str) or "\\" in path or path.startswith("/") or any(c in path for c in ("\n","\t","\r")):
        return False
    parts=path.split("/")
    if any(p in {"",".",".."} for p in parts) or "src" not in parts:
        return False
    if any(p.lower() in {"test","tests","__tests__","testfixtures","fixtures","node_modules",".git","resources",".github","policies","e2e","integration"} for p in parts):
        return False
    p=PurePosixPath(path)
    name=p.name.lower()
    if name.startswith("test_") or name.endswith(("_test.py","test.java","test.kt")) or ".test." in name or ".spec." in name:
        return False
    if name in {"conftest.py","setup.py","sitecustomize.py","usercustomize.py"}:
        return False
    return p.suffix.lower() in EXT.get(adapter,set()) and (adapter not in {"maven","gradle"} or "main" in parts)

def parse_reports(paths, exit_code):
    cases=[];total=0
    for path in paths:
        if path.is_symlink() or not stat.S_ISREG(path.stat().st_mode) or path.stat().st_size>8*1024*1024:
            raise ValueError("Unsafe or oversized test report.")
        with path.open("rb") as stream:
            raw=stream.read(8*1024*1024+1)
        total+=len(raw)
        if total>16*1024*1024 or len(raw)>8*1024*1024:raise ValueError("Test evidence exceeds aggregate budget.")
        # JUnit evidence has no need for DTDs or entities. Reject before parsing,
        # including UTF-16/32 encodings, rather than expanding attacker data.
        if b"\0" in raw or b"<!DOCTYPE" in raw.upper() or b"<!ENTITY" in raw.upper():raise ValueError("Unsupported JUnit XML declaration.")
        root=ET.fromstring(raw)
        if root.tag not in {"testsuite","testsuites"}:raise ValueError("Invalid JUnit root.")
        cases.extend(root.iter("testcase"))
        if len(cases)>20000:raise ValueError("Test case count exceeds budget.")
    names=[f"{c.get('classname','')}::{c.get('name','')}" for c in cases]
    if any(redact_secrets(n)!=n for n in names):
        raise ValueError("Sensitive test identifier; evidence refused.")
    if not cases or any(n.endswith("::") for n in names) or len(names)!=len(set(names)):
        raise ValueError("Missing or ambiguous test identifiers.")
    def marked(tag):
        return sorted(name for name,c in zip(names,cases) if c.find(tag) is not None)
    return {"exit_code":exit_code,"tests":len(cases),"test_ids":sorted(names),"failures":marked("failure"),"errors":marked("error"),"skipped":marked("skipped")}

def fresh_reports(root,paths):
    """Reject symlink/out-of-root report paths before removing stale evidence."""
    root=Path(root).resolve()
    for path in paths:
        path=Path(path)
        if path.is_symlink() or not path.resolve().is_relative_to(root) or any(p.is_symlink() for p in path.parents if p!=root and p.is_relative_to(root)) or not path.is_file():
            raise ValueError("Unsafe native report path.")
        path.unlink()

def native_run(root, output, name, adapter, config=None):
    if isolated_enabled():
        if adapter not in {"node","maven","gradle","playwright"}:raise ValueError("Selected adapter is unavailable in offline Docker execution mode; no native fallback.")
        root,output=Path(root).resolve(),Path(output).resolve()
        output.mkdir(parents=True,exist_ok=True)
        xml=output/f"{name}.xml"
        xml.unlink(missing_ok=True)
        try:
            result=run_isolated(root,adapter,xml,config=config)
            evidence=parse_reports([xml],result.returncode)
        finally:
            xml.unlink(missing_ok=True)
        (output/f"{name}.json").write_text(json.dumps(evidence,indent=2)+"\n")
        return evidence
    if adapter=="playwright":
        from .playwright_adapter import playwright_run
        return playwright_run(root,output,name,config or {})
    root,output=Path(root).resolve(),Path(output).resolve()
    output.mkdir(parents=True,exist_ok=True)
    if adapter=="node":
        exe=shutil.which("node")
        xml=output/f"{name}.xml"
        xml.unlink(missing_ok=True)
        args=[exe,"--test","--test-reporter=junit",f"--test-reporter-destination={xml}"]
        paths=lambda:[xml] if xml.is_file() else []
    elif adapter=="maven":
        exe=shutil.which("mvn.cmd" if os.name=="nt" else "mvn")
        args=[exe,"--batch-mode","--no-transfer-progress","clean","verify","-DfailIfNoTests=false"]
        paths=lambda:sorted({*root.glob("**/target/surefire-reports/TEST-*.xml"),*root.glob("**/target/failsafe-reports/TEST-*.xml")})
    elif adapter=="gradle":
        exe=shutil.which("gradle.bat" if os.name=="nt" else "gradle")
        args=[exe,"--no-daemon","--console=plain","clean","test"]
        paths=lambda:sorted(root.glob("**/build/test-results/test/TEST-*.xml"))
    else:
        raise ValueError("Unsupported native adapter.")
    if not exe:
        raise RuntimeError(f"Install the {adapter} toolchain before verification.")
    # Avoid passing API keys and CI tokens to test code. Trusted code still has
    # access to the local filesystem/network; a worktree is not a sandbox.
    allow={"PATH","HOME","USERPROFILE","SYSTEMROOT","WINDIR","TEMP","TMP","TMPDIR","JAVA_HOME","LANG","LC_ALL","MAVEN_HOME","GRADLE_HOME"}
    env={k:v for k,v in os.environ.items() if k.upper() in allow}
    # Node projects with package dependencies must be installed in the isolated
    # checkout from a reviewed lockfile. No automatic lifecycle scripts.
    if adapter=="node" and (root/"package.json").is_file():
        if not (root/"package-lock.json").is_file():
            raise ValueError("Node package dependencies require a committed package-lock.json.")
        npm=shutil.which("npm.cmd" if os.name=="nt" else "npm")
        if not npm:
            raise RuntimeError("npm is required.")
        subprocess.run([npm,"ci","--ignore-scripts","--no-audit","--no-fund"],cwd=root,env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True,timeout=300)
    # Windows batch wrappers still need a dedicated launcher integration.
    if adapter in {"maven","gradle"}:fresh_reports(root,paths())
    runner=subprocess.run if os.name=="nt" and str(args[0]).lower().endswith((".cmd",".bat")) else run_owned
    try:
        result=runner(args,cwd=root,env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=600)
    except BaseException:
        if adapter=="node":xml.unlink(missing_ok=True)
        raise
    reports=paths()
    if not reports:
        raise ValueError(f"{adapter} exited without fresh JUnit evidence (exit {result.returncode}); check reviewed toolchain/dependencies. No test outcome inferred.")
    if adapter in {"maven","gradle"} and any(p.is_symlink() or not p.resolve().is_relative_to(root) or any(q.is_symlink() for q in p.parents if q!=root and q.is_relative_to(root)) for p in reports):
        raise ValueError("Unsafe native report path.")
    try:
        evidence=parse_reports(reports,result.returncode)
    finally:
        # Raw reports can contain secret values and must not be exported.
        if adapter=="node":
            xml.unlink(missing_ok=True)
    (output/f"{name}.json").write_text(json.dumps(evidence,indent=2)+"\n",encoding="utf-8")
    return evidence
