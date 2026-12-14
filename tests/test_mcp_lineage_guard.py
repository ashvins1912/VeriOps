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


def test_public_mcp_diff_and_file_invariants(fixture):
    import copy
    from test_lineage_graph_engine import LINK
    from veriops.mcp_guardrail_server import get_file_invariants,verify_proposed_diff
    root,write,manifest,commit,git=fixture
    link=copy.deepcopy(LINK)
    link["ui"]["file"]="frontend/src/order.ts"
    write("frontend/src/order.ts",UI)
    (root/"frontend/order.ts").unlink()
    manifest([link])
    ref=commit()
    context=get_file_invariants(root,"frontend/src/order.ts",rules=[])
    assert context["entity_lineage"]["nodes"] and context["entity_lineage"]["complete_for_supported_scope"]
    write("frontend/src/order.ts",UI.replace("name: string","name: number"))
    patch=git("diff","--no-ext-diff")+"\n"
    git("checkout","--","frontend/src/order.ts")
    verdict=verify_proposed_diff(root,patch,rules=[])
    assert not verdict["allowed"],verdict
    assert any(x["reason"]=="changed_contract_properties" for x in verdict["protected_syntax"]["lineage_review"]["issues"])
    assert git("status","--porcelain")=="" and git("rev-parse","HEAD")==ref
