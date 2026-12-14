import copy
import pytest
from veriops.assurance_models import digest
from veriops.reachability_triage import annotate_lineage, annotate
from veriops.lineage_graph_engine import audit
from test_lineage_graph_engine import fixture

def test_exact_lineage_path_and_unknown(fixture):
    root,_,_,commit,_=fixture
    rev=commit()
    g=audit(root,rev)
    assert g["complete_for_supported_scope"]
    f={"revision":rev,"file":"backend/service.py","line":2,"severity":"HIGH","classification":"PII","confidence":"DETERMINISTIC"}
    unknown={**f,"line":3}
    rows=annotate_lineage(g,[f,unknown],expected_revision=rev)["rows"]
    assert rows[0]["reachability"]=="REACHABLE_FROM_ENTRYPOINT_CANDIDATE"
    assert len(rows[0]["path_edge_ids"])==1
    assert rows[1]["reachability"]=="UNKNOWN" and rows[1]["path_edge_ids"]==[]
    assert rows[0]["risk_score"]==rows[1]["risk_score"]==80
    assert all(r["network_exposure"]==r["authentication"]=="UNKNOWN" for r in rows)
    assert all(r["evidence_sha256"]==digest({k:v for k,v in r.items() if k!="evidence_sha256"}) for r in rows)
    assert rows==annotate_lineage(g,[f,unknown],expected_revision=rev)["rows"]
    assert annotate_lineage(g,[{**f,"confidence":"HEURISTIC_UNVERIFIED"}],expected_revision=rev)["rows"][0]["risk_score"]==60
    for patch in ({"revision":"f"*40},{"line":True},{"severity":"OTHER"}):
        with pytest.raises(ValueError):annotate_lineage(g,[{**f,**patch}],expected_revision=rev)
    altered=copy.deepcopy(g);altered["edges"][0]["to"]="bad"
    with pytest.raises(ValueError):annotate_lineage(altered,[f],expected_revision=rev)
    altered["artifact_sha256"]=digest({k:v for k,v in altered.items() if k!="artifact_sha256"})
    with pytest.raises(ValueError):annotate_lineage(altered,[f],expected_revision=rev)

def test_partial_graph_never_proves_dead_code(fixture):
    root,write,_,commit,_=fixture
    write("backend/service.py","def persist(payload):\n    return None\n")
    ref=commit();g=audit(root,ref)
    f={"revision":ref,"file":"backend/service.py","line":1,"severity":"CRITICAL"}
    result=annotate_lineage(g,[f],expected_revision=ref)
    assert not result["complete_for_supported_scope"]
    assert result["rows"][0]["reachability"]=="UNKNOWN"
    assert result["rows"][0]["risk_score"]==75
    assert annotate({},[],[{"file":"other.py","line":1}])[0]["reachability"]["tag"]=="UNKNOWN"
