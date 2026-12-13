"""Fixed offline container entrypoint; only installed, reviewed dependencies."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import time
import urllib.request
import xml.etree.ElementTree as ET

WORK=Path("/tmp/work")
EVIDENCE=Path("/evidence.xml")
MAX_XML=8*1024*1024

def copy_cache(source,target):
    source=Path(source)
    if not source.is_dir():raise ValueError("Approved offline cache is missing.")
    shutil.copytree(source,target)

def node_dependencies(browser=False):
    package=WORK/"package.json"
    if package.is_file():
        lock=WORK/"package-lock.json"
        manifest=Path("/opt/veriops/node-lock.sha256")
        deps=Path("/opt/veriops/node_modules")
        if not lock.is_file() or not manifest.is_file() or not deps.is_dir() or hashlib.sha256(lock.read_bytes()).hexdigest()!=manifest.read_text().strip():
            raise ValueError("Offline image dependencies do not match the reviewed lockfile.")
    elif browser:
        deps=Path("/app/frontend/node_modules")
        if not deps.is_dir():raise ValueError("Approved browser dependencies are missing.")
    else:return
    (WORK/"node_modules").symlink_to(deps,target_is_directory=True)

def report_paths(adapter):
    patterns=("**/target/surefire-reports/TEST-*.xml","**/target/failsafe-reports/TEST-*.xml") if adapter=="maven" else ("**/build/test-results/test/TEST-*.xml",)
    return sorted({p for pattern in patterns for p in WORK.glob(pattern)})

def check_path(path):
    if path.is_symlink() or not path.is_file() or not path.resolve().is_relative_to(WORK):
        raise ValueError("Unsafe test report.")

def aggregate(adapter):
    output=ET.Element("testsuites")
    total=count=0
    reports=report_paths(adapter)
    if not reports:raise ValueError("No native reports.")
    for path in reports:
        check_path(path)
        with path.open("rb") as stream:raw=stream.read(MAX_XML+1)
        total+=len(raw)
        if total>16*1024*1024 or len(raw)>MAX_XML or b"\0" in raw or b"<!DOCTYPE" in raw.upper() or b"<!ENTITY" in raw.upper():
            raise ValueError("Unsafe or oversized report.")
        tree=ET.fromstring(raw)
        if tree.tag not in {"testsuite","testsuites"}:raise ValueError("Invalid report root.")
        suite=ET.SubElement(output,"testsuite")
        for case in tree.iter("testcase"):
            count+=1
            if count>20000:raise ValueError("Report count exceeded.")
            attrs={k:case.get(k,"") for k in ("classname","name")}
            if any(len(v)>4096 for v in attrs.values()):raise ValueError("Test identifier too large.")
            item=ET.SubElement(suite,"testcase",attrs)
            for tag in ("failure","error","skipped"):
                if case.find(tag) is not None:ET.SubElement(item,tag)
    raw=ET.tostring(output,encoding="utf-8",xml_declaration=True)
    if not count or len(raw)>MAX_XML:raise ValueError("Missing or oversized evidence.")
    EVIDENCE.write_bytes(raw)

def jvm(adapter):
    # Stale tracked evidence must not be consumed as results.
    for path in report_paths(adapter):
        check_path(path);path.unlink()
    if adapter=="maven":
        copy_cache("/opt/veriops/m2","/tmp/m2")
        os.environ["MAVEN_OPTS"]="-Xmx384m -Duser.home=/tmp/home"
        args=["mvn","--offline","--batch-mode","--no-transfer-progress","-Dmaven.repo.local=/tmp/m2","clean","verify","-DfailIfNoTests=false"]
    else:
        copy_cache("/opt/veriops/gradle-cache","/tmp/gradle-cache")
        os.environ.update(GRADLE_USER_HOME="/tmp/gradle-cache",GRADLE_OPTS="-Duser.home=/tmp/home")
        args=["gradle","--offline","--no-daemon","--console=plain","--max-workers=2","-Dorg.gradle.jvmargs=-Xmx384m","clean","test"]
    code=subprocess.call(args)
    aggregate(adapter)
    return code

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):return None

def browser():
    cfg=json.loads(Path("/settings.json").read_text())
    node_dependencies(browser=True)
    os.environ.update(VERIOPS_BASE_URL=cfg["base_url"],PLAYWRIGHT_JUNIT_OUTPUT_NAME=str(EVIDENCE),CI="1")
    if cfg.get("prepare_cmd") and subprocess.call(cfg["prepare_cmd"],timeout=300)!=0:
        raise RuntimeError("Offline browser preparation failed.")
    app=None
    try:
        if cfg.get("app_start_cmd"):
            app=subprocess.Popen(cfg["app_start_cmd"],start_new_session=True)
            end=time.monotonic()+cfg.get("health_timeout",30)
            opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
            while time.monotonic()<end:
                if app.poll() is not None:raise RuntimeError("Application exited before readiness.")
                try:
                    with opener.open(cfg["base_url"],timeout=1) as response:
                        if 200<=response.status<300:break
                except OSError:pass
                time.sleep(.15)
            else:raise TimeoutError("Offline browser readiness deadline.")
        return subprocess.call([*cfg["playwright_cmd"],"--reporter=junit","--output","/tmp/browser-artifacts"],timeout=cfg.get("test_timeout",120))
    finally:
        if app is not None:
            try:os.killpg(app.pid,signal.SIGKILL)
            except ProcessLookupError:pass
            app.wait(timeout=5)

def main():
    shutil.copytree("/input",WORK)
    os.chdir(WORK)
    Path("/tmp/home").mkdir()
    os.environ.update(HOME="/tmp/home",PYTHONPATH=str(WORK/"src"),PYTHONDONTWRITEBYTECODE="1")
    adapter=sys.argv[1]
    if adapter=="pytest":
        return subprocess.call([sys.executable,"-m","pytest","-q",*sys.argv[2:],"--junitxml="+str(EVIDENCE)])
    if adapter=="node":
        node_dependencies()
        return subprocess.call(["node","--test","--test-reporter=junit","--test-reporter-destination="+str(EVIDENCE)])
    if adapter in {"maven","gradle"}:return jvm(adapter)
    if adapter=="playwright":return browser()
    raise ValueError("Unsupported adapter.")

if __name__=="__main__":
    sys.exit(main())
