from veriops.mcp_lineage_guard import file_context, review_staged
from veriops.mcp_guardrail_server import audit_staged
from test_lineage_graph_engine import fixture, UI, API

def test_file_context_and_safe_staged_change(fixture):
    root,write,_,commit,git=fixture
    ref=commit()
    ctx=file_context(root,ref,"backend/order.py")
    assert ctx["complete_for_supported_scope"] and ctx["nodes"] and ctx["edges"]
    write("frontend/order.ts","\n"+UI)
    git("add","frontend/order.ts")
    report=review_staged(root,["frontend/order.ts"])
    assert report["allowed"] and report["complete_for_supported_scope"] and report["reviewed_links"]
    assert git("rev-parse","HEAD")==ref

def test_contract_and_auth_regressions(fixture):
    root,write,_,commit,git=fixture
    protected=API.replace("    return save(payload)","    require_auth()\n    return save(payload)")
    write("backend/order.py",protected)
    ref=commit()
    write("frontend/order.ts",UI.replace("name: string","name: number"))
    git("add","frontend/order.ts")
    result=audit_staged(root,["frontend/order.ts"])
    assert not result["allowed"]
    assert any(x["reason"]=="changed_contract_properties" for x in result["lineage_review"]["issues"])
    git("reset","--hard",ref)
    write("backend/order.py",API);git("add","backend/order.py")
    result=audit_staged(root,["backend/order.py"])
    assert not result["allowed"] and any(x["rule_id"]=="PROTECTED_GUARD_CHANGED" for x in result["findings"])

def test_unresolved_link_and_missing_manifest(fixture):
    root,write,_,commit,git=fixture
    ref=commit()
    write("backend/service.py","def persist(payload):\n    return None\n")
    git("add","backend/service.py")
    assert not review_staged(root,["backend/service.py"])["allowed"]
    git("reset","--hard",ref)
    (root/"veriops-entity-lineage.json").unlink();commit()
    result=review_staged(root,["frontend/order.ts"])
    assert result["allowed"] and not result["configured"] and not result["complete_for_supported_scope"]
