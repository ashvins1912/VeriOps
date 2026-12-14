from veriops.contract_graph_auditor import audit
from veriops.assurance_models import digest
from test_lineage_graph_engine import fixture,UI,API,ORM,DB,SERVICE,EVENT
import json

def test_declared_contract_drift_and_service_leads(fixture):
    root,write,_,commit,_=fixture
    good=audit(root,commit())
    assert good["complete_for_supported_scope"] and not good["findings"]
    write("frontend/order.ts",UI.replace("name: string","name?: number | null"))
    write("db/orders.sql",DB.replace("name TEXT NOT NULL","name FLOAT"))
    write("backend/models.py",ORM.replace('"name", nullable=False','"name", nullable=False, unique=True'))
    write("backend/service.py",SERVICE.replace("    return Order","    requests.get(url)\n    repo.find_all()\n    row.balance += 1\n    return Order"))
    event=json.loads(EVENT);event["properties"]["name"]["type"]="integer"
    write("events/consumer.json",json.dumps(event,indent=2)+"\n")
    r=audit(root,commit())
    assert {x["rule_id"] for x in r["findings"]}>={"UI_API_REQUEST_TYPE","UI_API_REQUEST_OPTIONAL","UI_API_REQUEST_NULLABLE","ORM_DB_COLUMN_TYPE","ORM_DB_COLUMN_DB_NULLABILITY","ORM_DB_COLUMN_DB_UNIQUENESS","EVENT_FIELD_TYPE","HTTP_TIMEOUT_NOT_DECLARED","UNBOUNDED_QUERY_REVIEW","NONATOMIC_UPDATE_REVIEW"}
    assert all(x["coordinates"] and x["confidence"]=="HEURISTIC_UNVERIFIED" for x in r["findings"])
    assert r["artifact_sha256"]==digest({k:v for k,v in r.items() if k!="artifact_sha256"})
    write("frontend/order.ts",UI.replace("name: string","name: Unknown"))
    bad=audit(root,commit())
    assert not bad["complete_for_supported_scope"] and bad["unresolved"]
