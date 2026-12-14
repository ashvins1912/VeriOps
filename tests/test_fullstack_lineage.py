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


def test_combined_original_rule_replay_and_missing_coverage(repo):
    from veriops.release_attestation import verify_bundle
    root,write,commit=repo
    write("nginx.conf","ssl_protocols TLSv1.0 TLSv1.2;\n")
    write("src/fixture.py","def f(items=[]):\n    items.append(1)\n    return items\n")
    write("db/users.sql","CREATE TABLE users (\n    id TEXT PRIMARY KEY,\n    email TEXT NOT NULL\n);\n")
    write("db/analytics.sql","CREATE TABLE analytics (\n    id TEXT PRIMARY KEY,\n    phone TEXT\n);\n")
    policy={"version":1,"orchestrator":{"file":"src/purge.py","function":"purge","subject_parameter":"user_id"},"stores":[{"file":"db/users.sql","table":"users","purge_call":"users.delete_by_user"},{"file":"db/analytics.sql","table":"analytics","purge_call":"analytics.delete_by_user"}]}
    write("veriops-compliance.json",json.dumps(policy))
    write("src/purge.py","def purge(user_id):\n    users.delete_by_user(user_id)\n    return\n    analytics.delete_by_user(user_id)\n")
    before=commit()
    baseline=run(root,before,"compliance-verifier")
    assert len(baseline["findings"])==1 and baseline["findings"][0]["evidence"][0]["table"]=="analytics"
    write("nginx.conf","ssl_protocols TLSv1.2 TLSv1.3;\n")
    write("src/fixture.py","def f(items=None):\n    if items is None:\n        items=[]\n    items.append(1)\n    return items\n")
    write("src/purge.py","def purge(user_id):\n    users.delete_by_user(user_id)\n    analytics.delete_by_user(user_id)\n")
    write("frontend/order.ts",UI.replace("name: number","name: string"))
    write("backend/order.py",API.replace("    email: str\n","").replace("repo.find_by_id(payload.name)","repo.find_by_id_and_tenant(payload.name, tenant.id)"))
    write("events/producer.json",event("string"))
    after=commit()
    bundle=run(root,after,"assurance-report",before)
    replay=bundle["reports"]["closed_loop"]
    assert replay["status"]=="STATIC_REPLAY_CLEARED",replay["summaries"]
    assert {k:v["cleared"] for k,v in replay["summaries"].items()}=={"python_defects":1,"perimeter":1,"lineage":4,"compliance":1}
    assert all(v["remaining"]==0 for v in replay["summaries"].values())
    assert replay["production_approved"] is False and bundle["production_approved"] is False
    assert verify_bundle(bundle["manifest"],bundle["sha256"],bundle["reports"])["integrity_verified"]
    for key,report in replay["reports"].items():
        assert replay["report_sha256"][key]==digest(report)
    # A removed sensitive schema cannot be counted as successful erasure.
    write("db/analytics.sql","CREATE TABLE analytics (\n    id TEXT PRIMARY KEY,\n    public_label TEXT\n);\n")
    invalid=commit()
    replay=run(root,invalid,"assurance-report",before)["reports"]["closed_loop"]
    assert replay["status"]=="INCOMPLETE_EVIDENCE" and not replay["summaries"]["compliance"]["complete"]
    # A newly introduced weak configuration blocks a clean static verdict.
    write("db/analytics.sql","CREATE TABLE analytics (\n    id TEXT PRIMARY KEY,\n    phone TEXT\n);\n")
    write("extra.conf","ssl_protocols TLSv1.0;\n")
    residual=commit()
    replay=run(root,residual,"assurance-report",before)["reports"]["closed_loop"]
    assert replay["status"]=="REVIEW_REQUIRED" and replay["summaries"]["perimeter"]["remaining"]==1
    # A syntax error cannot masquerade as a detector pass.
    write("src/fixture.py","def broken(:\n")
    broken=commit()
    replay=run(root,broken,"assurance-report",before)["reports"]["closed_loop"]
    assert replay["status"]=="INCOMPLETE_EVIDENCE" and not replay["summaries"]["python_defects"]["complete"]

def test_erasure_subject_reassignment_and_conditional_calls_not_counted():
    import ast
    from veriops.compliance_verifier import direct_calls
    def scan(body):
        return direct_calls(ast.parse("def purge(user_id):\n"+body).body[0],"user_id")
    assert scan("    users.delete_by_user(user_id)\n    return\n    analytics.delete_by_user(user_id)\n")=={"users.delete_by_user":2}
    assert scan("    user_id = 'other'\n    users.delete_by_user(user_id)\n")=={}
    assert scan("    if flag:\n        users.delete_by_user(user_id)\n    analytics.delete_by_user(user_id)\n")=={}


def test_event_nullable_drift_preserves_coordinates_and_checked_contract(repo):
    from veriops.fullstack_lineage_auditor import FullstackLineageAnalyzer
    root,write,commit=repo
    write("events/producer.json",event(["string","null"]))
    before=commit()
    analyzer=FullstackLineageAnalyzer()
    report=analyzer.analyze_checked(root,before)
    rows=[row for row in report["findings"] if row["rule_id"]=="EVENT_NULLABLE"]
    assert len(rows)==1 and rows[0]["severity"]=="HIGH"
    coordinates=rows[0]["evidence"][0]["coordinates"]
    assert coordinates[0]["nullable"] is True and coordinates[1]["nullable"] is False
    assert coordinates[0]["file"]=="events/producer.json"
    write("events/producer.json",event("string"))
    after=commit()
    assert not any(row["rule_id"]=="EVENT_NULLABLE" for row in analyzer.analyze_checked(root,after)["findings"])
    write("events/producer.json",event(["string","integer"]))
    bad=analyzer.analyze_checked(root,commit())
    assert not bad["complete_for_supported_scope"] and bad["unresolved"]
    write("events/producer.json",json.dumps({"type":"object","properties":{"name":{"type":"string"}},"required":["name","name"]},indent=2))
    bad=analyzer.analyze_checked(root,commit())
    assert not bad["complete_for_supported_scope"] and bad["unresolved"]
