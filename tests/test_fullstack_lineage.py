"""Synthetic multi-layer source fixtures; no target code or network executes."""
import json
import subprocess
import pytest
from veriops.enterprise_lab import run
from veriops.assurance_models import digest

MANIFEST={"version":1,"links":[{
    "id":"orders","method":"POST","route":"/orders",
    "ui":{"file":"frontend/order.ts","request":"OrderRequest","response":"OrderView"},
    "api":{"file":"backend/order.py","handler":"create_order","request":"OrderRequest","response":"OrderResponse"},
    "db":{"file":"db/V1__orders.sql","table":"orders","fields":{"name":"name"}},
    "event":{"producer":"events/producer.json","consumer":"events/consumer.json"}
}]}
UI="""export interface OrderRequest {
  name: number;
}
export interface OrderView {
  id: string;
}
export function submit(payload: OrderRequest) {
  return fetch('/orders', {method: 'POST', body: JSON.stringify(payload)});
}
"""
API="""from pydantic import BaseModel
class OrderRequest(BaseModel):
    name: str
class OrderResponse(BaseModel):
    id: str
    email: str
@app.post("/orders", response_model=OrderResponse)
def create_order(payload: OrderRequest):
    return repo.find_by_id(payload.name)
"""
DB="""CREATE TABLE orders (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    tenant_id TEXT NOT NULL
);
"""
def event(kind):
    return json.dumps({"type":"object","properties":{"name":{"type":kind}},"required":["name"]},indent=2)+"\n"

@pytest.fixture
def repo(tmp_path):
    def git(*args):
        return subprocess.check_output(["git","-C",str(tmp_path),*args],text=True).strip()
    def write(path,text):
        p=tmp_path/path;p.parent.mkdir(parents=True,exist_ok=True);p.write_text(text,encoding="utf-8")
    def commit():
        git("add",".")
        git("-c","user.name=QA","-c","user.email=qa@example.invalid","commit","-qm","fixture")
        return git("rev-parse","HEAD")
    git("init","-q")
    for path,source in {"veriops-lineage.json":json.dumps(MANIFEST),"frontend/order.ts":UI,"backend/order.py":API,"db/V1__orders.sql":DB,"events/producer.json":event("integer"),"events/consumer.json":event("string")}.items():write(path,source)
    return tmp_path,write,commit

def test_cross_layer_findings_and_replay(repo):
    root,write,commit=repo;before=commit()
    report=run(root,before,"fullstack-lineage")
    assert report["complete_for_supported_scope"],report["unresolved"]
    rows={x["rule_id"]:x for x in report["findings"]}
    assert set(rows)=={"UI_API_TYPE","API_OVERFETCH","UNSCOPED_QUERY","EVENT_TYPE"}
    assert len(report["entity_lineage_graph"])==1
    for row in rows.values():
        assert row["confidence"]=="HEURISTIC_UNVERIFIED" and row["automatic_candidate"] is False
        evidence=row["evidence"][0]
        assert {n["layer"] for n in evidence["anchors"]}=={"UI","API","DB"}
        assert evidence["artifact_sha256"]==digest({k:v for k,v in evidence.items() if k!="artifact_sha256"})
        assert all(n["line"]>0 and len(n["source_text_sha256"])==64 for n in evidence["coordinates"])
    assert rows["API_OVERFETCH"]["evidence"][0]["classification"]=="PII"
    assert rows["API_OVERFETCH"]["line"]==6
    # Explicit human fixture edits, not generated patches or executed source.
    write("frontend/order.ts",UI.replace("name: number","name: string"))
    write("backend/order.py",API.replace("    email: str\n","").replace("repo.find_by_id(payload.name)","repo.find_by_id_and_tenant(payload.name, tenant.id)"))
    write("events/producer.json",event("string"))
    after=commit()
    replay=run(root,after,"lineage-recheck",before)
    assert replay["status"]=="STATIC_RULES_CLEARED"
    assert replay["before_findings"]==4 and replay["after_findings"]==0
    assert replay["cleared_matches"]==4 and replay["production_approved"] is False
    # Dirty worktree cannot change committed results.
    write("backend/order.py",API)
    assert run(root,after,"fullstack-lineage")["findings"]==[]

def test_missing_contract_and_manifest_changes_never_clear(repo):
    root,write,commit=repo;before=commit()
    write("frontend/order.ts","export interface Unsupported extends Other {}")
    after=commit()
    report=run(root,after,"fullstack-lineage")
    assert not report["complete_for_supported_scope"] and report["unresolved"]
    replay=run(root,after,"lineage-recheck",before)
    assert replay["status"]=="REVIEW_REQUIRED" and replay["cleared_matches"]==0
    write("veriops-lineage.json",'{"version":1,"version":1,"links":[]}')
    bad=commit()
    assert not run(root,bad,"fullstack-lineage")["complete_for_supported_scope"]

def test_lineage_requires_base(repo):
    root,_,commit=repo;ref=commit()
    with pytest.raises(ValueError,match="Base commit required"):
        run(root,ref,"lineage-recheck")


def test_local_privacy_alias_chain_and_overwrite():
    import ast
    from veriops.privacy_leak_guard import inspect_handler
    from veriops.assurance_models import digest
    def scan(body):
        source="def handler(payload):\n"+body
        rows=[]
        def emit(rule,severity,message,coordinates,field,**tags):
            rows.append((rule,coordinates,tags))
        inspect_handler("backend/service.py",source,ast.parse(source).body[0],{},emit)
        return rows
    rows=scan("    value = payload.email\n    alias = value\n    logger.info(alias)\n")
    assert len(rows)==1 and rows[0][0]=="LOG_ALIAS_EXPOSURE"
    assert rows[0][2]=={"classification":"PII","sink":"LOG_EXPOSURE"}
    assert [node["line"] for node in rows[0][1]]==[4,2,2,3]
    assert all(node["file"]=="backend/service.py" and len(node["source_text_sha256"])==64 for node in rows[0][1])
    assert scan("    value = payload.email\n    value = 'public fixture'\n    logger.info(value)\n")==[]
    assert scan("    value = payload.email\n    if payload.flag:\n        value = 'public fixture'\n    logger.info(value)\n")==[]
    assert scan("    value = payload.email\n    value = mask(value)\n    logger.info(value)\n")==[]
    assert scan("    value = payload.email\n    unknown()\n    logger.info(value)\n")==[]
