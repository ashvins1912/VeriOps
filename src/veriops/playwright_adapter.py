"""Trusted local Playwright adapter. Git worktrees are not security sandboxes."""
import json
import os
from pathlib import Path
import signal
import subprocess
import tempfile
import time
import urllib.request
from urllib.parse import urlsplit
import socket
import xml.etree.ElementTree as ET

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        return None

def validate_config(config):
    url=config.get("base_url")
    if not isinstance(url,str):
        raise ValueError("Playwright recipe requires base_url.")
    parsed=urlsplit(url)
    if parsed.scheme!="http" or parsed.hostname!="127.0.0.1" or not parsed.port or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("Playwright base_url must be HTTP on explicit 127.0.0.1 port.")
    for key in ("prepare_cmd","app_start_cmd","playwright_cmd"):
        cmd=config.get(key)
        if cmd is None and key in {"prepare_cmd","app_start_cmd"}:
            continue
        if not isinstance(cmd,list) or not 1<=len(cmd)<=40 or any(not isinstance(v,str) or not 1<=len(v)<=4096 or "\0" in v for v in cmd):
            raise ValueError("Commands must be explicit argv arrays, never shell strings.")
    for key,default,maximum in (("health_timeout",30,120),("test_timeout",120,600)):
        value=config.get(key,default)
        if type(value) is not int or not 1<=value<=maximum:
            raise ValueError("Invalid Playwright timeout.")
    return parsed

def terminate(proc):
    if proc is None:
        return
    # POSIX process group includes browser descendants and app subprocesses.
    try:
        os.killpg(proc.pid,signal.SIGTERM)
    except ProcessLookupError:
        pass
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        pass
    try:
        os.killpg(proc.pid,signal.SIGKILL)
    except ProcessLookupError:
        pass
    proc.wait(timeout=5)

def wait_ready(url,app,timeout):
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
    end=time.monotonic()+timeout
    while time.monotonic()<end:
        if app is not None and app.poll() is not None:
            raise RuntimeError("Application exited before readiness.")
        try:
            with opener.open(url,timeout=1) as response:
                if 200<=response.status<300:
                    return
        except (OSError,ValueError):
            pass
        time.sleep(.15)
    raise TimeoutError("Local application readiness timeout.")

def playwright_run(root,output,name,config):
    from .adapters import parse_reports
    if os.name!="posix":
        raise RuntimeError("Playwright process-tree isolation currently requires POSIX.")
    root,output=Path(root).resolve(),Path(output).resolve()
    parsed=validate_config(config)
    output.mkdir(parents=True,exist_ok=True)
    allow={"PATH","HOME","USERPROFILE","SYSTEMROOT","WINDIR","TEMP","TMP","TMPDIR","LANG","LC_ALL","VIRTUAL_ENV","PLAYWRIGHT_BROWSERS_PATH"}
    env={k:v for k,v in os.environ.items() if k.upper() in allow}
    env["VERIOPS_BASE_URL"]=config["base_url"]
    env["CI"]="1"
    app=test=prepare=None
    with tempfile.TemporaryDirectory(prefix="veriops-browser-") as tmp:
        tmp=Path(tmp)
        xml=tmp/"report.xml"
        env["PLAYWRIGHT_JUNIT_OUTPUT_NAME"]=str(xml)
        diagnostics=tmp/"diagnostics"
        diagnostics.mkdir()
        env["VERIOPS_QA_DIAGNOSTICS_DIR"]=str(diagnostics)
        env["VERIOPS_PLAYWRIGHT_DIAGNOSTICS"]=str(Path(__file__).parent/"playwright_support"/"diagnostics.cjs")
        try:
            if config.get("prepare_cmd"):
                prepare=subprocess.Popen(config["prepare_cmd"],cwd=root,env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)
                if prepare.wait(timeout=300)!=0:
                    raise RuntimeError("Reviewed QA dependency preparation failed.")
            if config.get("app_start_cmd"):
                # Fail if an unrelated service already owns the requested port.
                with socket.socket() as probe:
                    probe.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
                    probe.bind(("127.0.0.1",parsed.port))
                app=subprocess.Popen(config["app_start_cmd"],cwd=root,env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)
                wait_ready(config["base_url"],app,config.get("health_timeout",30))
            else:
                # No implicit external application: allow a Playwright config's own webServer.
                # A caller must explicitly configure app_start_cmd to use our readiness polling.
                pass
            cmd=[*config["playwright_cmd"],"--reporter=junit","--output",str(tmp/"artifacts")]
            test=subprocess.Popen(cmd,cwd=root,env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)
            code=test.wait(timeout=config.get("test_timeout",120))
            if not xml.is_file():
                raise RuntimeError("Playwright did not produce JUnit evidence.")
            evidence=parse_reports([xml],code)
            # Categorize failures only; raw console, URLs, screenshots and network payloads are not exported.
            counts={"console_related":0,"network_related":0,"timeout_related":0}
            for item in ET.parse(xml).getroot().iter("failure"):
                message=(item.get("message","")+(item.text or "")).lower()
                for category,tokens in {"console_related":("console error","pageerror","console.error"),"network_related":("net::","requestfailed","network error","response status"),"timeout_related":("timeout","timed out")}.items():
                    if any(token in message for token in tokens):
                        counts[category]+=1
            event_keys={"console_errors","page_errors","failed_requests","http_errors"}
            captured={k:0 for k in event_keys}
            samples=0
            for path in diagnostics.glob("*.json"):
                if samples>=10000 or path.is_symlink() or path.stat().st_size>1024:
                    raise ValueError("Invalid or oversized browser diagnostics.")
                data=json.loads(path.read_text(encoding="utf-8"))
                if not isinstance(data,dict) or set(data)!=event_keys or any(type(v) is not int or not 0<=v<=100000 for v in data.values()):
                    raise ValueError("Invalid browser diagnostics schema.")
                samples+=1
                for k,v in data.items():
                    captured[k]+=v
            evidence["browser_failure_summary"]={**counts,"browser_events":captured if samples else None,"diagnostic_samples":samples,"coverage":"Opt-in Playwright fixture event counts plus JUnit failure categories" if samples else "JUnit failure categories; browser event fixture not enabled"}
            (output/f"{name}.json").write_text(json.dumps(evidence,indent=2)+"\n",encoding="utf-8")
            return evidence
        finally:
            try:
                terminate(test)
            finally:
                try:
                    terminate(app)
                finally:
                    terminate(prepare)
