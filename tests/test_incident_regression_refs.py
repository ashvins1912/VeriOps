from hashlib import sha256
import pytest
from veriops.incident_regression_refs import map_trace
from veriops.assurance_models import digest
from test_lineage_graph_engine import fixture,SERVICE

def test_exact_synthetic_frame_and_fixture_reference(fixture):
    root,write,_,commit,_=fixture
    test="def test_fixture():\n    assert True\n"
    write("tests/test_fixture.py",test);ref=commit()
    f={"fixture_scope":"synthetic","revision":ref,"file":"backend/service.py","line":3,"source_text_sha256":sha256(SERVICE.encode()).hexdigest(),"exception":"KeyError"}
    kw={"fixture_path":"tests/test_fixture.py","expected_fixture_sha256":sha256(test.encode()).hexdigest()}
    r=map_trace(root,ref,[f],**kw)
    assert r["complete_for_supported_scope"] and len(r["mapped"])==1
    assert not r["mapped"][0]["red_verified"] and not r["mapped"][0]["green_verified"]
    assert r["artifact_sha256"]==digest({k:v for k,v in r.items() if k!="artifact_sha256"})
    for bad in ([{**f,"message":"synthetic-private-value"}],[{**f,"source_text_sha256":"b"*64}],[f,f],[f]*65):
        with pytest.raises(ValueError):map_trace(root,ref,bad,**kw)
    with pytest.raises(ValueError):map_trace(root,ref,[f],**{**kw,"expected_fixture_sha256":"b"*64})
    write("backend/service.py","raise RuntimeError('dirty source must not execute')\n")
    assert map_trace(root,ref,[f],**kw)==r
    source="from backend.models import Order\ndef persist(payload):\n    value=1; return Order(name=payload.name)\n"
    write("backend/service.py",source);rev=commit()
    changed={**f,"revision":rev,"source_text_sha256":sha256(source.encode()).hexdigest()}
    result=map_trace(root,rev,[changed],**kw)
    assert not result["complete_for_supported_scope"] and result["unresolved"][0]["reason"]=="ambiguous_or_missing_statement"
