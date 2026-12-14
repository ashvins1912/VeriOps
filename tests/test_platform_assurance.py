"""Disposable committed fixtures. No production services or credentials."""
import hashlib
import json
import os
import subprocess
import sys
import xml.etree.ElementTree as ET
import pytest

from veriops.enterprise_lab import run
from veriops.mcp_guardrail_server import compare_file,verify_proposed_diff,get_file_invariants
from veriops.incident_synthesizer import sanitize_frame
from veriops.rollout_compatibility_gate import sql_changes

@pytest.fixture
def repository(tmp_path):
    root=tmp_path/"repo";root.mkdir()
    def git(*args):
        return subprocess.check_output(["git","-C",str(root),*args],text=True).strip()
    def write(path,text):
        file=root/path;file.parent.mkdir(parents=True,exist_ok=True);file.write_text(text,encoding="utf-8")
    def commit():
        git("add",".");git("-c","user.name=QA","-c","user.email=qa@example.invalid","commit","-qm","synthetic fixture")
        return git("rev-parse","HEAD")
    git("init","-q")
    return root,git,write,commit

def test_mcp_rejects_removed_auth_guard(repository):
    root,git,write,commit=repository
    before="def guarded(user):\n    require_auth(user)\n    return 1\n"
    after=before.replace("    require_auth(user)\n","")
    write("src/service.py",before);ref=commit()
    invariants=get_file_invariants(root,"src/service.py")
    assert invariants["revision"]==ref and invariants["kind"]=="FileInvariantSpec"
    rows=compare_file("src/service.py",before,after)
    assert any(x["rule_id"]=="PROTECTED_GUARD_CHANGED" and x["policy_block"] for x in rows)
    write("src/service.py",after)
    patch=git("diff","--no-ext-diff")+"\n"
    git("checkout","--","src/service.py")
    verdict=verify_proposed_diff(root,patch)
    assert not verdict["allowed"],verdict
    assert any(x["rule_id"]=="PROTECTED_GUARD_CHANGED" for x in verdict["protected_syntax"]["findings"])
    assert (root/"src/service.py").read_text()==before
    assert git("status","--porcelain")=="" and git("rev-parse","HEAD")==ref

def test_protected_syntax_and_tls_suppression():
    before="def send(client):\n    return client.get('/fixture', verify=True)\n"
    after=before.replace("verify=True","verify=False")
    rows=compare_file("src/send.py",before,after)
    assert any(x["rule_id"]=="UNSAFE_DIRECTIVE_ADDED" and x["policy_block"] for x in rows)
    assert any(x["policy_block"] for x in compare_file("src/send.py",before,before+"# noqa\n"))
    assert not compare_file("src/send.py",before,before.replace("'/fixture'","'/other'"))

def test_erasure_inventory_secondary_store(repository):
    root,git,write,commit=repository
    write("db/users.sql","CREATE TABLE users (\n    id TEXT PRIMARY KEY,\n    email TEXT NOT NULL\n);\n")
    write("db/analytics.sql","CREATE TABLE analytics (\n    id TEXT PRIMARY KEY,\n    phone TEXT\n);\n")
    source="def purge(user_id):\n    users.delete_by_user(user_id)\n"
    write("src/purge.py",source)
    policy={"version":1,"orchestrator":{"file":"src/purge.py","function":"purge","subject_parameter":"user_id"},"stores":[{"file":"db/users.sql","table":"users","purge_call":"users.delete_by_user"},{"file":"db/analytics.sql","table":"analytics","purge_call":"analytics.delete_by_user"}]}
    write("veriops-compliance.json",json.dumps(policy));ref=commit()
    report=run(root,ref,"compliance-verifier")
    assert report["unresolved"]==[]
    assert len(report["findings"])==1
    proof=report["findings"][0]["evidence"][0]
    assert proof["table"]=="analytics" and proof["direct_call_observed"] is False
    assert {x["layer"] for x in proof["coordinates"]}=={"SERVICE","DB"}
    write("src/purge.py",source+"    analytics.delete_by_user(user_id)\n")
    after=commit();result=run(root,after,"compliance-verifier")
    assert result["findings"]==[] and len(result["observations"])==2
    assert result["certification"] is False

def test_sanitized_incident_synthesis_red_green_and_sibling(repository,tmp_path):
    root,git,write,commit=repository
    before="def lookup(payload):\n    return payload['label']\n"
    write("src/incident_fixture.py",before)
    write("src/sibling_fixture.py","def other(data):\n    return data['name']\n")
    deployed=commit()
    raw={"revision":deployed,"file":"src/incident_fixture.py","line":2,"exception":"KeyError","payload":{"email":"fixture@example.invalid","token":"synthetic-secret-value"},"message":"raw trace discarded"}
    clean=sanitize_frame(raw)
    assert set(clean)=={"revision","file","line","exception"}
    assert "fixture@example.invalid" not in str(clean) and "synthetic-secret-value" not in str(clean)
    write("veriops-incident.json",json.dumps({"frame":clean,"reviewed_contract":"missing_optional_key_returns_none"}));selected=commit()
    report=run(root,selected,"incident-synthesizer")
    assert report["incident_source_revision"]==deployed
    assert report["red_verified"] is False and report["green_verified"] is False
    assert any(x["file"]=="src/sibling_fixture.py" for x in report["findings"])
    test_file=tmp_path/"test_generated.py";test_file.write_text(report["test_source"],encoding="utf-8")
    assert hashlib.sha256(test_file.read_bytes()).hexdigest()==report["evidence"]["test_sha256"]
    # Run only the known disposable synthetic source, not a user repository.
    env={**os.environ,"PYTHONPATH":str(root/"src"),"PYTHONDONTWRITEBYTECODE":"1","PYTEST_DISABLE_PLUGIN_AUTOLOAD":"1"}
    def execute(name):
        output=tmp_path/(name+".xml")
        result=subprocess.run([sys.executable,"-m","pytest","-q","-p","no:cacheprovider",str(test_file),"--junitxml="+str(output)],cwd=tmp_path,env=env,capture_output=True,text=True,timeout=30)
        cases={c.attrib["name"]:c for c in ET.parse(output).iter("testcase")}
        return result.returncode,cases
    code,red=execute("red")
    assert code==1 and red["test_incident_missing_optional_key"].find("failure") is not None
    assert red["test_incident_existing_value_preserved"].find("failure") is None
    write("src/incident_fixture.py",before.replace("payload['label']","payload.get('label')"))
    fixed=commit()
    code,green=execute("green")
    assert code==0 and set(red)==set(green)
    assert all(c.find("failure") is None and c.find("error") is None and c.find("skipped") is None for c in green.values())
    # The original trace cannot be relabeled as evidence from changed source.
    assert run(root,fixed,"incident-synthesizer")["status"]=="REPRODUCTION_REQUIRED"

def test_rollout_drop_column_policy_and_safe_comments(repository):
    root,git,write,commit=repository
    write("db/migrations/V1__create.sql","CREATE TABLE orders (id INTEGER, legacy TEXT);\n")
    base=commit()
    write("db/migrations/V2__drop.sql","-- reviewed fixture only\nALTER TABLE orders DROP COLUMN legacy;\n")
    head=commit()
    report=run(root,head,"rollout-compatibility",base)
    assert report["status"]=="BLOCKED_EXPAND_ONLY_POLICY"
    row=next(r for r in report["findings"] if r["rule_id"]=="ROLLOUT_DROP_COLUMN")
    assert row["line"]==2 and row["policy_block"] and row["confidence"]=="DETERMINISTIC"
    assert report["compatibility_proven"] is False
    rows,unknown=sql_changes("db/migrations/V3.sql","-- DROP COLUMN fake;\nSELECT 'DROP COLUMN fake';\n")
    assert not rows and unknown
    rows,unknown=sql_changes("db/migrations/V3.sql","ALTER TABLE orders ADD COLUMN note TEXT;\n")
    assert not rows and not unknown
    rows,_=sql_changes("db/migrations/V3.sql","ALTER TABLE orders ADD COLUMN note TEXT NOT NULL;\n")
    assert rows[0]["rule_id"]=="ROLLOUT_REQUIRED_COLUMN"


def test_declared_storage_region_and_encryption():
    from veriops.compliance_verifier import storage_review
    policy={"file":"infra/storage.json","allowed_regions":["ap-south-1"]}
    source=json.dumps({"region":"eu-west-1","encrypted":False,"algorithm":"none"},indent=2)
    findings,observations=storage_review(policy,source,"a"*64)
    assert {x["rule_id"] for x in findings}=={"STORAGE_REGION_DECLARATION","STORAGE_ENCRYPTION_DECLARATION"}
    assert all(x["confidence"]=="HEURISTIC_UNVERIFIED" for x in findings)
    fixed=json.dumps({"region":"ap-south-1","encrypted":True,"algorithm":"aws:kms"},indent=2)
    findings,observations=storage_review(policy,fixed,"a"*64)
    assert findings==[] and all(x["declared_check_passed"] is True for x in observations)


def test_unchanged_unsupported_openapi_contract_is_not_complete():
    from veriops.contract_compatibility import compare
    spec={"openapi":"3.0.3","paths":{"/orders":{"get":{"responses":{"200":{"content":{"application/json":{"schema":{"$ref":"#/components/schemas/Order"}}}}},"parameters":[{"name":"limit","in":"query","schema":{"type":"integer"}}]}}},"components":{"schemas":{"Order":{"type":"object"}}}}
    report=compare(spec,spec)
    assert not report["findings"]
    assert "components" in report["unresolved"]
    assert "GET /orders/parameters" in report["unresolved"]
    assert "GET /orders/response/200/application/json" in report["unresolved"]
    assert report["compatibility_proven"] is False


def test_compound_migration_actions_and_ambiguous_sql():
    path="db/migrations/V4__compound.sql"
    rows,unknown=sql_changes(path,"ALTER TABLE orders\n  ADD COLUMN total NUMERIC(12,2),\n  DROP COLUMN legacy,\n  ALTER COLUMN note SET NOT NULL;\n")
    assert not unknown
    assert [(row["rule_id"],row["line"]) for row in rows]==[("ROLLOUT_DROP_COLUMN",3),("ROLLOUT_SET_NOT_NULL",4)]
    assert all(row["policy_block"] for row in rows)
    rows,unknown=sql_changes(path,"ALTER TABLE orders ADD COLUMN note TEXT, ADD COLUMN total NUMERIC(12,2);")
    assert not rows and not unknown
    rows,unknown=sql_changes(path,"ALTER TABLE orders ADD CONSTRAINT check_total CHECK (total > 0), DROP COLUMN legacy;")
    assert unknown and [row["rule_id"] for row in rows]==["ROLLOUT_DROP_COLUMN"]
    for invalid in ("ALTER TABLE orders ADD COLUMN total NUMERIC(12,2;", "ALTER TABLE orders DROP COLUMN legacy,;", "/* outer /* nested */ ALTER TABLE orders DROP COLUMN legacy; */"):
        with pytest.raises(ValueError):sql_changes(path,invalid)
