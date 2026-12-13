import json
from pathlib import Path
import subprocess
import pytest
from veriops.projects import ProjectRegistry,inventory
from veriops.policy_engine import evaluate,load_packs
from veriops.topology import workspace_map,detect_topology
from veriops.aibom import aibom
from veriops.supply_chain_guard import supply_chain
from veriops.migration_guard import migration_audit
from veriops.jira_verifier import verify_requirements
from veriops.incident_guard import incident_guard

def git(root,*args):
    return subprocess.check_output(["git","-C",str(root),*args],text=True).strip()

def fixture(root,files):
    root.mkdir()
    git(root,"init","-q")
    for name,body in files.items():
        path=root/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_text(body,encoding="utf-8")
    git(root,"add",".");git(root,"-c","user.name=QA","-c","user.email=qa@example.invalid","commit","-qm","actual fixture")
    return root

def test_workspaces_contract_edges_and_optional_policy(tmp_path):
    api=fixture(tmp_path/"api",{"src/service.py":'@app.get("/orders/{id}")\ndef order(tenant_id):\n    return True\n'})
    ui=fixture(tmp_path/"ui",{"src/view.js":'fetch("/orders/42");\nfetch("/missing");\n'})
    registry=ProjectRegistry(tmp_path/"state/projects.json")
    registry.add("api",api);registry.add("web",ui)
    ws=registry.save_workspace({"id":"commerce","projects":["api","web"],"topology":"fullstack_pair","policy_packs":["hipaa_phi","ai_security"]})
    assert ProjectRegistry(registry.path).workspace("commerce")==ws
    report=workspace_map(registry,ws)
    assert any(e["from"]=="web" and e["to"]=="api" for e in report["edges"])
    assert any(f["rule_id"]=="INT-001" for f in report["findings"])
    with pytest.raises(ValueError):registry.remove("api")
    registry.delete_workspace("commerce")
    registry.remove("api")
    assert api.exists() and registry.workspaces()==[]
    assert detect_topology(["packages/a/x.py","packages/b/y.py"])=="modular_monolith"

def test_ai_regulatory_rules():
    source='import openai\nllm.invoke(patient_id)\neval(agent_output)\nvectorstore.similarity_search(query)\n'
    result=evaluate([("src/agent.py",source)],load_packs("ai_security"))
    assert {"AI-001","AI-002","AI-005"}<={r["rule_id"] for r in result}
    for name,field,rule in [("dpdp_india","aadhaar","DPDP_LOG"),("gdpr_privacy","email","GDPR_LOG"),("pci_dss","card_number","PCI_CARD")]:
        hits=evaluate([("src/api.py",f"def log({field}):\n    print({field})\n")],load_packs(name))
        assert rule in {r["rule_id"] for r in hits}
    assert evaluate([("src/agent.py",source)],load_packs("owasp_llm_2026"))

def test_aibom_supply_chain_migrations_and_incident(tmp_path):
    root=fixture(tmp_path/"target",{
        "src/agent.py":'import openai\nmodel="gpt-example"\n# AC-1\n',
        ".cursor/mcp.json":'{"mcpServers":{"unapproved":{"command":"never-execute"}}}',
        "package.json":'{"dependencies":{"unverified-example":"1.0"}}',
        "src/utils.py":'def first(x):\n    y=x+1\n    return y\n\ndef second(x):\n    y=x+1\n    return y\n',
        "db/migrations/001.sql":"DROP TABLE old;\nALTER TABLE users ADD COLUMN status TEXT NOT NULL;\nCREATE INDEX idx ON users(status);\n",
        "tests/test_agent.py":"# AC-1\ndef test_example():\n    assert True\n"
    })
    bom=aibom(root,{"model":[],"mcp-server":[]})
    assert bom["bomFormat"]=="CycloneDX"
    assert any(x["name"]=="gpt-example" for x in bom["components"])
    assert "UNAPPROVED_MCP_SERVER" in json.dumps(bom)
    supply=supply_chain(root)
    assert supply["duplicates"] and not supply["registry_verified"]
    assert any(x["name"]=="unverified-example" for x in supply["dependencies"])
    report=migration_audit(root)
    assert {"MIG-001","MIG-002","MIG-003"}<={f["rule_id"] for f in report["findings"]}
    ac=verify_requirements(root,"AC-1: review agent\nAC-2: other behavior")
    assert [x["status"] for x in ac["criteria"]]==["PARTIAL","MISSING_IMPLEMENTATION"]
    incident=incident_guard(root,"Failure in src/agent.py:2")
    assert incident["candidate_files"]==["src/agent.py"] and incident["verified_patch"] is None

def test_provider_driver_and_response_with_controlled_transport(monkeypatch):
    from veriops import ai_providers as ai
    assert ai.resolve_driver("auto","https://api.anthropic.com/v1","claude-example")=="anthropic"
    assert ai.resolve_driver("auto","https://generativelanguage.googleapis.com/v1beta","gemini-example")=="gemini"
    class Response:
        def __enter__(self):return self
        def __exit__(self,*args):pass
        def read(self,n):return json.dumps({"content":[{"type":"text","text":"{\"ok\":true}"}]}).encode()
    class Opener:
        def open(self,request,timeout):
            assert request.full_url=="https://api.anthropic.com/v1/messages"
            assert request.get_header("X-api-key")=="test-only-secret"
            assert "test-only-secret" not in request.data.decode()
            return Response()
    monkeypatch.setattr(ai,"build_opener",lambda *a:Opener())
    assert ai.json_proposal('{"context":"test-only-secret"}',"https://api.anthropic.com/v1","claude-example","test-only-secret","anthropic")=={"ok":True}


def test_profiles_are_persisted_and_default_gates_preserved(tmp_path):
    from veriops.policy_engine import DEFAULT_PACKS,policy_scope
    from veriops.ai_providers import profile_scope,configuration
    root=fixture(tmp_path/"target",{"src/api.py":"def log(aadhaar):\n    print(aadhaar)\n"})
    registry=ProjectRegistry(tmp_path/"projects.json");registry.add("api",root)
    result=registry.save_profile("api",{"policy_packs":["dpdp_india"],"ai_profile":{"driver":"anthropic","model":"claude-example"}})
    assert set(DEFAULT_PACKS)<=set(result["policy_packs"])
    assert "dpdp_india" in registry.inventory("api")["policy_packs"]
    assert any(v["rule_id"]=="DPDP_LOG" for v in registry.inventory("api")["policy_violations"])
    with policy_scope(result["policy_packs"]):
        assert "DPDP_LOG" in {r["id"] for r in load_packs()}
    with profile_scope(result["ai_profile"]):
        assert configuration()["driver"]=="anthropic"
    assert registry.get("api")["ai_profile"]["model"]=="claude-example"
    with pytest.raises(ValueError):
        registry.save_profile("api",{"policy_packs":[],"ai_profile":{"driver":"auto","model":"model","api_key":"never-persist"}})


def test_registry_lookup_opt_in_and_alembic_risks(tmp_path,monkeypatch):
    from veriops import supply_chain_guard as supply
    root=fixture(tmp_path/"target",{
        "requirements.txt":"requestz==1.0\n",
        "alembic/versions/001.py":"def upgrade():\n    op.add_column('records', sa.Column('status', sa.String(), nullable=False))\n    op.create_index('idx','records',['status'])\n"
    })
    calls=[]
    monkeypatch.setattr(supply,"registry_metadata",lambda eco,name:(calls.append((eco,name)) or {"registry_status":"not_found"}))
    assert not supply.supply_chain(root)["registry_lookup_requested"] and not calls
    report=supply.supply_chain(root,verify_registries=True)
    assert calls==[("pypi","requestz")]
    assert report["dependencies"][0]["status"]=="missing_registry_package"
    assert report["dependencies"][0]["similar_known_packages"]==["requests"]
    assert {"MIG-002","MIG-003","MIG-004"}<={v["rule_id"] for v in migration_audit(root)["findings"]}
