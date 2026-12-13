import pytest
from veriops.adapters import ADAPTERS, source_allowed
from veriops.playwright_adapter import validate_config

def test_adapter_contract():
    assert "playwright" in ADAPTERS
    assert source_allowed("frontend/src/App.jsx","playwright")
    assert not source_allowed("frontend/src/App.spec.jsx","playwright")
    with pytest.raises(ValueError):
        validate_config({"base_url":"https://example.com","playwright_cmd":["npx","playwright","test"]})
    with pytest.raises(ValueError):
        validate_config({"base_url":"http://127.0.0.1:12345","playwright_cmd":"npx playwright test"})

import json
import socket
import subprocess
import sys
from pathlib import Path
from veriops.pipeline import heal
from veriops.playwright_adapter import playwright_run

def git(root,*args):
    return subprocess.check_output(["git","-C",str(root),*args],text=True).strip()

def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0))
        return sock.getsockname()[1]

def make_target(tmp_path):
    root=tmp_path/"target"
    root.mkdir()
    git(root,"init","-q")
    git(root,"config","core.autocrlf","false")
    (root/"src").mkdir()
    (root/"src/index.html").write_text("<html><title>bad</title><body>bad</body></html>\n",newline="\n")
    (root/".gitignore").write_text("__pycache__/\n")
    return root

def run_replay(tmp_path,root,cmd):
    git(root,"add",".")
    git(root,"-c","user.name=QA","-c","user.email=qa@example.invalid","commit","-qm","RED web QA")
    ref=git(root,"rev-parse","HEAD")
    port=free_port()
    config={"baseline_ref":ref,"adapter":"playwright","base_url":f"http://127.0.0.1:{port}","app_start_cmd":[sys.executable,"-m","http.server",str(port),"--bind","127.0.0.1","--directory","src"],"playwright_cmd":cmd,"health_timeout":45,"test_timeout":60}
    red=playwright_run(root,tmp_path/"initial","red",config)
    assert red["exit_code"]==1 and len(red["failures"])==1
    assert red["browser_failure_summary"]["coverage"]
    config["expected_failures"]=red["failures"]
    config["patch"]="candidate.patch"
    file=root/"src/index.html"
    file.write_text("<html><title>ok</title><body>ok</body></html>\n",newline="\n")
    (tmp_path/"candidate.patch").write_bytes(subprocess.check_output(["git","-C",str(root),"diff","--binary"]))
    git(root,"restore","src/index.html")
    recipe=tmp_path/"recipe.json"
    recipe.write_text(json.dumps(config))
    result=heal(root,recipe,tmp_path/"verification")
    assert result["status"]=="verified",result
    assert result["green"]["exit_code"]==0
    assert result["patch_sha256"]
    assert file.read_text().startswith("<html><title>bad")
    assert git(root,"status","--porcelain")==""
    with socket.socket() as sock:
        sock.settimeout(1)
        assert sock.connect_ex(("127.0.0.1",port))!=0

def test_local_http_runner_lifecycle(tmp_path):
    root=make_target(tmp_path)
    # Test-only reporter contract; the separate browser integration uses real Playwright.
    (root/"reporter.py").write_text("""
import os,sys,urllib.request,xml.etree.ElementTree as ET
with urllib.request.urlopen(os.environ['VERIOPS_BASE_URL'],timeout=5) as res:
    body=res.read()
passed=b'<title>ok</title>' in body
suite=ET.Element('testsuite')
case=ET.SubElement(suite,'testcase',classname='web',name='title')
if not passed:
    ET.SubElement(case,'failure',message='title did not match')
ET.ElementTree(suite).write(os.environ['PLAYWRIGHT_JUNIT_OUTPUT_NAME'])
sys.exit(0 if passed else 1)
""")
    run_replay(tmp_path,root,[sys.executable,"reporter.py"])
