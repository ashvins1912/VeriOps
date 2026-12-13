import hashlib
import io
import json
import os
import subprocess
import threading
from urllib.request import Request,urlopen
from urllib.error import HTTPError
import pytest
from openpyxl import load_workbook
from test_universal import fixture,git
from veriops.defect_analyzer import defect_audit
from veriops.autonomous_healer import candidates,auto_heal
from veriops.policy_engine import evaluate,load_packs
from veriops.provenance import manifest,verify
from veriops.exporters.report_exporter import build_report,render
from veriops.runtime_shield import generate_shield

SOURCE="def collect(items=[]):\n    items.append(7)\n    return items\n"

def test_defect_and_fail_closed_auto_heal(tmp_path,monkeypatch):
    root=fixture(tmp_path/"repo",{"src/collect.py":SOURCE})
    assert defect_audit(root)["findings"][0]["rule_id"]=="DEF-005"
    proposal=candidates([("src/collect.py",SOURCE)])[0]
    assert proposal["before_sha"]==hashlib.sha256(SOURCE.encode()).hexdigest()
    assert proposal["after_sha"]!=proposal["before_sha"]
    assert not candidates([("src/collect.py","import os\n"+SOURCE)])
    with pytest.raises(ValueError):auto_heal(root)
    monkeypatch.delenv("VERIOPS_HEAL_SANDBOX_IMAGE",raising=False)
    assert auto_heal(root,True)["status"]=="blocked"
    assert git(root,"status","--porcelain")==""

def test_actual_docker_scoped_reproduction(tmp_path):
    if not os.environ.get("VERIOPS_HEAL_SANDBOX_IMAGE"):
        pytest.skip("Actual approved sandbox image is supplied by Docker CI only.")
    root=fixture(tmp_path/"repo",{"src/collect.py":SOURCE})
    result=auto_heal(root,True)
    assert result["status"]=="verified_scoped",result
    assert hashlib.sha256(result["patch"].encode()).hexdigest()==result["patch_sha256"]
    assert result["candidates"][0]["red_exit"]==17 and result["candidates"][0]["green_exit"]==0
    assert len(result["ranking"]["ranked"])==2
    assert result["ranking"]["winner"]["patch_sha256"]==result["patch_sha256"]
    assert git(root,"status","--porcelain")=="" and (root/"src/collect.py").read_text()==SOURCE

def test_crypto_provenance_and_exports(tmp_path,monkeypatch):
    root=fixture(tmp_path/"repo",{"src/collect.py":SOURCE,"src/crypto.py":"import hashlib\nhashlib.md5(b'x')\n","src/log.py":"def log(patient_id):\n    print(patient_id)\n"})
    hits=evaluate([("src/crypto.py","requests.get(url,verify=False)\nhashlib.md5(b'x')")],load_packs("pqc_and_zero_trust"))
    assert len(hits)==2 and all(h["severity"]=="HIGH" for h in hits)
    monkeypatch.setenv("VERIOPS_PROVENANCE_HMAC_KEY","a"*40)
    claim=manifest(root,packs=["pqc_and_zero_trust"],patch=b"candidate")
    assert claim["complete"] and verify(root,claim,b"candidate")
    assert not verify(root,claim,b"changed")
    assert not verify(root,{**claim,"tree_merkle_sha256":"0"*64},b"candidate")
    report=build_report(root,["pqc_and_zero_trust"])
    assert {"DEF-005","CRYPTO_LEGACY","PHI_LOG"}<={f["rule_id"] for f in report["findings"]}
    assert "a"*40 not in json.dumps(report)
    data,_=render(report,"json")
    assert json.loads(data)["revision"]==git(root,"rev-parse","HEAD")
    assert b"DEF-005" in render(report,"md")[0]
    data,_=render(report,"xlsx")
    wb=load_workbook(io.BytesIO(data))
    assert wb.sheetnames==["Executive Summary","Defects & Findings","Remediation & Fix Steps","Compliance & AIBOM"]
    assert wb["Defects & Findings"].freeze_panes=="A2"
    wb.close()
    shield=generate_shield(root)
    assert shield["status"]=="REVIEW_REQUIRED" and shield["network_policy"]["spec"]["egress"]==[]

def test_export_api_and_autonomous_authorization(tmp_path):
    from veriops.projects import ProjectRegistry
    from veriops.server import AuditStore,make_server
    from veriops.access import AccessPolicy
    root=fixture(tmp_path/"repo",{"src/collect.py":SOURCE})
    registry=ProjectRegistry(tmp_path/"state/projects.json");registry.add("actual",root)
    store=AuditStore(tmp_path,tmp_path/"state/runs",registry=registry)
    with make_server(store,port=0,access=AccessPolicy({"viewer":"v"*40,"operator":"o"*40})) as server:
        worker=threading.Thread(target=server.serve_forever,daemon=True);worker.start()
        base=f"http://127.0.0.1:{server.server_port}"
        def request(path,token,body=None):
            return urlopen(Request(base+path,data=json.dumps(body).encode() if body is not None else None,headers={"Content-Type":"application/json","Authorization":"Bearer "+token}),timeout=30)
        try:
            with request("/api/projects/actual/export?format=xlsx","v"*40) as res:
                assert res.read().startswith(b"PK")
            with request("/api/projects/actual/runtime-shield","o"*40,{}) as res:
                assert json.load(res)["status"]=="REVIEW_REQUIRED"
            with pytest.raises(HTTPError) as err:
                request("/api/projects/actual/auto-heal","v"*40,{"confirm_trusted_code":True})
            assert err.value.code==403
            with pytest.raises(HTTPError) as err:
                request("/api/projects/actual/auto-heal","o"*40,{"confirm_trusted_code":True})
            assert err.value.code==400
        finally:server.shutdown();worker.join(timeout=5)

def test_structural_async_defect_leads():
    from veriops.defect_analyzer import analyze_sources
    source="async def fetch():\n    return 1\nasync def caller():\n    fetch()\n    global count\n    count += 1\n    await fetch()\n"
    rules={x["rule_id"] for x in analyze_sources([("src/async_service.py",source)])}
    assert {"DEF-001","DEF-005"}<=rules
