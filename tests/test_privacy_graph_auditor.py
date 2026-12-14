import json
from hashlib import sha256
from veriops.privacy_graph_auditor import audit
from veriops.assurance_models import digest
from test_lineage_graph_engine import fixture,API,DB,SERVICE

def test_declared_overfetch_tenant_and_residency_review(fixture):
    root,write,_,commit,_=fixture
    baseline=audit(root,commit())
    assert not baseline["findings"] and not baseline["complete_for_supported_scope"]
    write("backend/order.py",API.replace("    id: str","    id: str\n    email: str"))
    write("db/orders.sql",DB.replace("name TEXT NOT NULL","name TEXT NOT NULL,\n    tenant_id TEXT NOT NULL,\n    cvv TEXT,\n    email TEXT"))
    write("backend/service.py",SERVICE.replace("    return Order","    repo.find_by_id(payload.id)\n    return Order"))
    write("src/purge.py","def purge(user_id):\n    orders.delete_by_user(user_id)\n")
    write("storage.json",json.dumps({"region":"qa-outside","encrypted":False,"algorithm":"none"},indent=2))
    write("veriops-compliance.json",json.dumps({"version":1,"orchestrator":{"file":"src/purge.py","function":"purge","subject_parameter":"user_id"},
        "stores":[{"file":"db/orders.sql","table":"orders","purge_call":"orders.delete_by_user"}],
        "storage_configs":[{"file":"storage.json","allowed_regions":["qa-approved"]}]}))
    ref=commit();pin=sha256((root/"veriops-compliance.json").read_bytes()).hexdigest()
    r=audit(root,ref,expected_compliance_policy_sha256=pin)
    assert r["reviewed_policy_digest_matches"]
    assert not audit(root,ref,expected_compliance_policy_sha256="0"*64)["complete_for_supported_scope"]
    assert {x["rule_id"] for x in r["findings"]}>={"DECLARED_SENSITIVE_OVERFETCH","DECLARED_CARD_VERIFICATION_STORAGE","ID_ONLY_TENANT_QUERY_REVIEW"}
    assert {x["rule_id"] for x in r["declared_compliance"]["findings"]}>={"STORAGE_REGION_DECLARATION","STORAGE_ENCRYPTION_DECLARATION"}
    assert not r["runtime_erasure_verified"] and not r["runtime_residency_verified"]
    assert r["artifact_sha256"]==digest({k:v for k,v in r.items() if k!="artifact_sha256"})
    write("backend/service.py",SERVICE.replace("    return Order","    repo.find_by_id(payload.id,tenant_id=tenant)\n    return Order"))
    assert not any(x["rule_id"]=="ID_ONLY_TENANT_QUERY_REVIEW" for x in audit(root,commit())["findings"])
