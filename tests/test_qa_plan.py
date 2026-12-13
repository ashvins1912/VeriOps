"""Actual RED/GREEN evidence and local HTTP provider/API contracts."""
import hashlib
import json
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

from veriops.access import AccessPolicy
from veriops.pipeline import heal, GateError
from veriops.projects import ProjectRegistry
from veriops.proposals import create_qa_plan
from veriops.server import AuditStore, make_server

def git(root,*args):
    return subprocess.check_output(["git","-C",str(root),*args],text=True).strip()

@pytest.fixture
def red_target(tmp_path):
    root=tmp_path/"target"
    root.mkdir()
    git(root,"init","-q")
    (root/"src").mkdir()
    (root/"tests/veriops_audit").mkdir(parents=True)
    (root/".gitignore").write_text("__pycache__/\n.pytest_cache/\n")
    (root/"pyproject.toml").write_text("[tool.pytest.ini_options]\npythonpath=['src']\ntestpaths=['tests']\n")
    source=root/"src/service.py"
    source.write_text("def status(ssn=None):\n    return 'bad'\n")
    (root/"tests/veriops_audit/test_service.py").write_text("from service import status\n\ndef test_service():\n    assert status() == 'ok'\n")
    git(root,"add",".")
    git(root,"-c","user.name=QA","-c","user.email=qa@example.invalid","commit","-qm","RED")
    ref=git(root,"rev-parse","HEAD")
    source.write_text("def status(ssn=None):\n    return 'ok'\n")
    safe=git(root,"diff")+"\n"
    source.write_text("def status(ssn=None):\n    print(ssn)\n    return 'ok'\n")
    unsafe=git(root,"diff")+"\n"
    git(root,"restore","src/service.py")
    return root,ref,safe,unsafe

EXPECTED=["tests.veriops_audit.test_service::test_service"]

def test_heal_blocks_new_high_even_if_candidate_fixes_red(tmp_path,red_target):
    root,ref,_,unsafe=red_target
    (tmp_path/"candidate.patch").write_text(unsafe)
    recipe=tmp_path/"recipe.json"
    recipe.write_text(json.dumps({"baseline_ref":ref,"patch":"candidate.patch","expected_failures":EXPECTED}))
    out=tmp_path/"result"
    with pytest.raises(GateError,match="GREEN policy gate"):
        heal(root,recipe,out)
    summary=json.loads((out/"summary.json").read_text())
    assert summary["status"]=="blocked"
    assert summary["red"]["exit_code"]==1
    assert any(v["rule_id"]=="PHI_LOG" for v in summary["new_policy_violations"])
    assert not (out/"verified.patch").exists()
    assert git(root,"status","--porcelain")==""

def test_qa_plan_actual_provider_contract_and_verification(tmp_path,red_target,monkeypatch):
    root,ref,safe,unsafe=red_target
    calls=[]
    class Provider(BaseHTTPRequestHandler):
        def log_message(self,*args):
            pass
        def do_POST(self):
            body=json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            context=json.loads(body["messages"][-1]["content"])
            calls.append(context)
            patch=safe if len(calls)==1 else unsafe
            plan={"root_cause":"The service returns an incorrect status.","remediation_steps":[{"step_number":1,"target_file":"src/service.py","action":"Return the expected status.","verification_hint":"Run the committed regression."}],"candidate_patch":patch}
            response=json.dumps({"choices":[{"message":{"content":json.dumps(plan)}}]}).encode()
            self.send_response(200)
            self.send_header("Content-Length",str(len(response)))
            self.end_headers()
            self.wfile.write(response)
    with ThreadingHTTPServer(("127.0.0.1",0),Provider) as provider:
        worker=threading.Thread(target=provider.serve_forever,daemon=True)
        worker.start()
        monkeypatch.setenv("VERIOPS_AI_BASE_URL",f"http://127.0.0.1:{provider.server_port}/v1")
        monkeypatch.setenv("VERIOPS_AI_MODEL","qa-contract")
        try:
            plan=create_qa_plan(root,tmp_path/"plan",["src/service.py"],"Wrong status","pytest",EXPECTED)
            assert plan["status"]=="VERIFIED",plan
            assert plan["remediation_steps"][0]["step_number"]==1
            assert calls[0]["red_evidence"]["exit_code"]==1
            assert calls[0]["red_evidence"]["failures"]==EXPECTED
            data=(tmp_path/"plan/verification/verified.patch").read_bytes()
            assert hashlib.sha256(data).hexdigest()==plan["patch_sha256"]
            blocked=create_qa_plan(root,tmp_path/"unsafe-plan",["src/service.py"],"Wrong status","pytest",EXPECTED)
            assert blocked["status"]=="BLOCKED"
            assert not (tmp_path/"unsafe-plan/verification/verified.patch").exists()
            assert git(root,"status","--porcelain")==""
            assert git(root,"rev-parse","HEAD")==ref
        finally:
            provider.shutdown()
            worker.join(timeout=5)

def test_local_policy_and_diff_api_preserve_rbac(tmp_path,red_target):
    root,_,safe,unsafe=red_target
    registry=ProjectRegistry(tmp_path/"registry.json")
    registry.add("actual",root)
    store=AuditStore(Path.cwd(),tmp_path/"runs",registry=registry)
    access=AccessPolicy({"viewer":"v"*40,"operator":"o"*40})
    with make_server(store,port=0,access=access) as server:
        thread=threading.Thread(target=server.serve_forever,daemon=True)
        thread.start()
        base=f"http://127.0.0.1:{server.server_port}"
        def call(path,token,body=None,extra=None):
            headers={"Authorization":"Bearer "+token,"Content-Type":"application/json",**(extra or {})}
            req=Request(base+path,data=json.dumps(body).encode() if body is not None else None,headers=headers)
            with urlopen(req,timeout=30) as response:
                return json.load(response)
        try:
            assert {p["name"] for p in call("/api/policies","v"*40)}=={"hipaa_phi","tenant_isolation","change_guardrails","ai_security","dpdp_india","gdpr_privacy","pci_dss","fintech_integrity","owasp_llm_2026","pqc_and_zero_trust"}
            assert "policy_violations" in call("/api/system-map?project=actual","v"*40)
            path="/api/guardrail/audit-diff"
            for token,extra in (("v"*40,{}),("o"*40,{"Origin":"https://evil.invalid"})):
                with pytest.raises(HTTPError) as exc:
                    call(path,token,{"project_id":"actual","diff":safe},extra)
                assert exc.value.code==403
            assert call(path,"o"*40,{"project_id":"actual","diff":safe})["allowed"]
            blocked=call(path,"o"*40,{"project_id":"actual","diff":unsafe})
            assert not blocked["allowed"]
            assert blocked["new_policy_violations"]
        finally:
            server.shutdown()
            thread.join(timeout=5)
