#!/usr/bin/env python3
"""Docker acceptance: clean launch, real scan, boundaries, restart and RBAC."""
import json
import os
import secrets
import socket
import subprocess
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

IMAGE=sys.argv[1] if len(sys.argv)>1 else "veriops:local"
NAME="veriops-smoke-"+secrets.token_hex(5)
VOLUME=NAME+"-state"

def docker(*args, capture=False, check=True, env=None):
    return subprocess.run(["docker",*args],check=check,text=True,stdout=subprocess.PIPE if capture else None,env=env)

def port_number():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0))
        return sock.getsockname()[1]

PORT=port_number()
BASE=f"http://127.0.0.1:{PORT}"

def call(path,body=None,headers=None):
    data=None if body is None else json.dumps(body).encode()
    request=Request(BASE+path,data=data,headers={"Content-Type":"application/json",**(headers or {})})
    with urlopen(request,timeout=10) as response:
        return response.status,response.read()

def wait_ready(headers=None):
    end=time.monotonic()+90
    while time.monotonic()<end:
        try:
            status,data=call("/api/health",headers=headers)
            if status==200 and json.loads(data)["status"]=="ok":
                return
        except (OSError,URLError,ValueError):
            time.sleep(.5)
    raise RuntimeError("Container did not become ready.")

def start(token=None):
    env=dict(os.environ)
    args=["run","-d","--init","--name",NAME,"--cap-drop","ALL","--security-opt","no-new-privileges",
          "-e",f"VERIOPS_LOCAL_PORT={PORT}","-p",f"127.0.0.1:{PORT}:8080",
          "--mount",f"type=volume,source={VOLUME},target=/app/.veriops"]
    if token:
        env["VERIOPS_OPERATOR_TOKEN"]=token
        args.extend(["-e","VERIOPS_OPERATOR_TOKEN"])
    docker(*args,IMAGE,env=env)

def reject(path,code,headers=None):
    try:
        call(path,headers=headers)
    except HTTPError as error:
        assert error.code==code,(path,error.code,code)
    else:
        raise AssertionError("Unsafe request accepted")

try:
    docker("volume","create",VOLUME)
    start()
    wait_ready()
    assert b"<html" in call("/")[1].lower()
    assert json.loads(call("/api/projects")[1])==[]
    reject("/api/health",403,{"Host":"evil.example"})
    reject("/api/health",403,{"Origin":"https://evil.example"})
    assert docker("exec",NAME,"id","-u",capture=True).stdout.strip()=="10001"
    docker("exec",NAME,"python","-c","import yaml,pytest,mcp")
    # The experimental x86_64 local runtime uses the reviewed uv installer.
    if docker("exec",NAME,"uname","-m",capture=True).stdout.strip()=="x86_64":
        docker("exec",NAME,"python","-c","from importlib.metadata import version; assert version('uv') == '0.13.15'")
        assert docker("exec",NAME,"uv","--version",capture=True).stdout.strip().split()[:2]==["uv","0.13.15"]
        docker("exec",NAME,"uv","--no-config","pip","check","--offline","--python","/opt/veriops-venv/bin/python")
        docker("exec",NAME,"python","-c","import importlib.util; assert importlib.util.find_spec('pip') is None")
        # Prove actual package installation as the unprivileged runtime user,
        # in a separate disposable container with no network or writable image.
        docker("run","--rm","--pull","never","--network","none","--read-only",
               "--cap-drop","ALL","--security-opt","no-new-privileges",
               "--tmpfs","/tmp:rw,nosuid,nodev,size=128m","--user","10001:10001",
               "--entrypoint","python",IMAGE,"-c",'''
import base64, hashlib, os, subprocess, sys, tempfile, zipfile
from pathlib import Path
with tempfile.TemporaryDirectory() as folder:
    root=Path(folder)
    wheel=root/"veriops_uv_fixture-1.0.0-py3-none-any.whl"
    dist="veriops_uv_fixture-1.0.0.dist-info/"
    files={"veriops_uv_fixture.py":b"VALUE = 42\\n",
           dist+"METADATA":b"Metadata-Version: 2.1\\nName: veriops-uv-fixture\\nVersion: 1.0.0\\n",
           dist+"WHEEL":b"Wheel-Version: 1.0\\nRoot-Is-Purelib: true\\nTag: py3-none-any\\n"}
    rows=[]
    for name,data in files.items():
        h=base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
        rows.append(f"{name},sha256={h},{len(data)}")
    record=dist+"RECORD"
    files[record]=("\\n".join(rows+[record+",,"])+"\\n").encode()
    with zipfile.ZipFile(wheel,"w") as archive:
        for name,data in files.items():
            archive.writestr(name,data)
    subprocess.run([sys.executable,"-m","venv","--without-pip",str(root/"venv")],check=True,timeout=30)
    target=str(root/"venv/bin/python")
    env={**os.environ,"UV_CACHE_DIR":str(root/"cache"),"UV_NO_CONFIG":"1","UV_OFFLINE":"1"}
    subprocess.run(["uv","--no-config","pip","install","--offline","--no-index","--no-deps",
                    "--python",target,str(wheel)],env=env,check=True,timeout=30)
    subprocess.run([target,"-c","import veriops_uv_fixture, importlib.util; assert veriops_uv_fixture.VALUE == 42; assert importlib.util.find_spec('pip') is None"],check=True,timeout=15)
''')
    docker("exec",NAME,"node","--version")
    assert docker("exec",NAME,"npm","--version",capture=True).stdout.strip()=="11.21.3"
    docker("exec",NAME,"node","-e","if(require(\'/usr/local/lib/node_modules/npm/node_modules/tar/package.json\').version!==\'7.5.24\')process.exit(1)")
    assert docker("exec",NAME,"npx","--version",capture=True).stdout.strip()=="11.21.3"
    # Exercise the actual bundled npm tar implementation, not just --version.
    # Only disposable, dependency-free synthetic packages; no registry access.
    docker("exec",NAME,"sh","-ec",'''d=$(mktemp -d); trap 'rm -rf "$d"' EXIT
mkdir "$d/package" "$d/consumer"
cd "$d/package"
printf '%s\\n' '{"name":"veriops-smoke-package","version":"1.0.0","main":"index.js"}' > package.json
printf '%s\\n' 'module.exports = 42;' > index.js
npm pack --offline --ignore-scripts --pack-destination "$d" >/dev/null
cd "$d/consumer"
printf '%s\\n' '{"name":"veriops-smoke-consumer","version":"1.0.0","private":true}' > package.json
npm install --offline --ignore-scripts --no-audit --no-fund "$d/veriops-smoke-package-1.0.0.tgz"
node -e "if(require('veriops-smoke-package')!==42)process.exit(1)"
npm ci --offline --ignore-scripts --no-audit --no-fund
node -e "if(require('veriops-smoke-package')!==42)process.exit(1)"
''')
    docker("exec",NAME,"node","-e","const {chromium}=require('/app/frontend/node_modules/playwright'); (async()=>{const b=await chromium.launch({headless:true}); const p=await b.newPage(); await p.setContent('<h1>ready</h1>'); if(await p.locator('h1').textContent()!=='ready')throw Error('browser'); await b.close()})().catch(e=>{console.error(e);process.exit(1)})")
    # Real disposable committed source, only for QA. No seed data is shipped.
    path="/app/.veriops/smoke-repository"
    docker("exec",NAME,"python","-c",f"from pathlib import Path; p=Path('{path}'); p.mkdir(); (p/'src').mkdir(); (p/'src/service.py').write_text('def handler(patient_id):\\n    print(patient_id)\\n')")
    docker("exec",NAME,"git","-C",path,"init","-b","main")
    docker("exec",NAME,"git","-C",path,"add",".")
    docker("exec",NAME,"git","-C",path,"-c","user.name=QA","-c","user.email=qa@example.invalid","commit","-m","QA fixture")
    docker("exec",NAME,"python","-m","veriops.projects","add","docker-qa",path)
    projects=json.loads(call("/api/projects")[1])
    assert projects[0]["id"]=="docker-qa" and not projects[0]["can_execute"]
    status,data=call("/api/runs",{"project_id":"docker-qa","mode":"scan"})
    assert status==202
    run=json.loads(data)["id"]
    end=time.monotonic()+45
    while time.monotonic()<end:
        detail=json.loads(call("/api/runs/"+run)[1])
        if detail["status"]!="running":
            break
        time.sleep(.2)
    assert detail["status"]=="scanned",detail["status"]
    assert detail["policy_violations"]
    docker("stop",NAME)
    docker("rm",NAME)
    token=secrets.token_urlsafe(40)
    start(token)
    headers={"Authorization":"Bearer "+token}
    wait_ready(headers)
    reject("/api/projects",401)
    assert json.loads(call("/api/projects",headers=headers)[1])[0]["id"]=="docker-qa"
    assert json.loads(call("/api/runs/"+run,headers=headers)[1])["status"]=="scanned"
    assert b"<html" in call("/")[1].lower()
    print("Docker local smoke: UI, Python, Node, Chromium, actual scan, persistence and security passed.")
finally:
    docker("logs",NAME,check=False)
    docker("rm","-f",NAME,check=False)
    docker("volume","rm",VOLUME,check=False)
