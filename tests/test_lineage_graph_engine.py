"""Synthetic committed-source lineage tests; no target imports or execution."""
import copy
import hashlib
import json
import subprocess

import pytest

from veriops.assurance_models import digest
from veriops import lineage_graph_engine as graph

UI = """export interface OrderRequest {
  name: string;
}
export interface OrderView {
  id: string;
}
export function submit(payload: OrderRequest) {
  return fetch('/orders', {method: 'POST', body: JSON.stringify(payload)});
}
"""
API = """from pydantic import BaseModel
from backend.service import persist as save
class OrderRequest(BaseModel):
    name: str
class OrderResponse(BaseModel):
    id: str
@app.post("/orders", response_model=OrderResponse)
def create_order(payload: OrderRequest):
    return save(payload)
"""
SERVICE = """from backend.models import Order
def persist(payload):
    return Order(name=payload.name)
"""
ORM = """from sqlalchemy.orm import Mapped, mapped_column
class Order(Base):
    __tablename__ = "orders"
    id: Mapped[str] = mapped_column(primary_key=True)
    display_name: Mapped[str] = mapped_column("name", nullable=False)
"""
DB = """CREATE TABLE orders (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL
);
"""
EVENT = json.dumps({"type":"object","properties":{"name":{"type":"string"}},"required":["name"]}, indent=2)+"\n"
LINK = {"id":"orders","method":"POST","route":"/orders",
        "ui":{"file":"frontend/order.ts","request":"OrderRequest","response":"OrderView"},
        "api":{"file":"backend/order.py","handler":"create_order","request":"OrderRequest","response":"OrderResponse"},
        "service":{"file":"backend/service.py","function":"persist"},
        "orm":{"file":"backend/models.py","model":"Order","fields":{"name":"display_name"}},
        "db":{"file":"db/orders.sql","table":"orders","fields":{"name":"name"}},
        "event":{"producer":"events/producer.json","consumer":"events/consumer.json"}}
FILES = {"frontend/order.ts":UI,"backend/order.py":API,"backend/service.py":SERVICE,
         "backend/models.py":ORM,"db/orders.sql":DB,"events/producer.json":EVENT,
         "events/consumer.json":EVENT}

@pytest.fixture
def fixture(tmp_path):
    def git(*args):
        return subprocess.check_output(["git","-C",str(tmp_path),*args],text=True).strip()
    def write(path,content):
        target=tmp_path/path
        target.parent.mkdir(parents=True,exist_ok=True)
        target.write_bytes(content if isinstance(content,bytes) else content.encode("utf-8"))
    def manifest(links):
        write(graph.MANIFEST,json.dumps({"version":1,"links":links}))
    def commit():
        git("add",".")
        git("-c","user.name=QA","-c","user.email=qa@example.invalid","commit","--allow-empty","-qm","synthetic lineage")
        return git("rev-parse","HEAD")
    git("init","-q")
    for path,source in FILES.items():
        write(path,source)
    manifest([LINK])
    return tmp_path,write,manifest,commit,git


def test_full_graph_source_coordinates_and_integrity(fixture):
    root,write,_,commit,_=fixture
    rev=commit()
    report=graph.LineageGraphAnalyzer().analyze(root,rev)
    assert report["complete_for_supported_scope"],report["unresolved"]
    assert report["revision"]==rev and report["production_approved"] is False
    assert set(node["layer"] for node in report["nodes"])=={"UI","API","SERVICE","ORM","DB","EVENT"}
    by_id={node["node_id"]:node for node in report["nodes"]}
    assert len(by_id)==len(report["nodes"])
    assert len({edge["edge_id"] for edge in report["edges"]})==len(report["edges"])
    assert report["artifact_sha256"]==digest({k:v for k,v in report.items() if k!="artifact_sha256"})
    for node in report["nodes"]:
        coordinate=node["coordinate"]
        assert coordinate["source_text_sha256"]==hashlib.sha256(FILES[coordinate["file"]].encode()).hexdigest()
        assert 1<=coordinate["line"]<=len(FILES[coordinate["file"]].splitlines())
        assert node["node_id"]==digest({k:v for k,v in node.items() if k not in {"node_id","evidence_sha256"}})
        assert node["evidence_sha256"]==digest(coordinate)
    for edge in report["edges"]:
        body={k:v for k,v in edge.items() if k not in {"edge_id","evidence_sha256"}}
        assert edge["edge_id"]==edge["evidence_sha256"]==digest(body)
        assert edge["from"] in by_id and edge["to"] in by_id
        assert edge["confidence"]=="HEURISTIC_UNVERIFIED"
        assert edge["coordinates"][0]==by_id[edge["from"]]["coordinate"]
        assert edge["coordinates"][-1]==by_id[edge["to"]]["coordinate"]
    by_kind={edge["kind"]:edge for edge in report["edges"]}
    assert {"UI_API_ROUTE","API_SERVICE_CALL","SERVICE_ORM_CALL","ORM_DB_TABLE","UI_API_REQUEST",
            "API_UI_RESPONSE","API_ORM_FIELD","ORM_DB_COLUMN","DECLARED_SERVICE_EVENT",
            "EVENT_CONTRACT","EVENT_FIELD"}<=set(by_kind)
    assert by_kind["API_SERVICE_CALL"]["coordinates"][1]["line"]==9
    assert by_kind["SERVICE_ORM_CALL"]["coordinates"][1]["line"]==3
    assert by_kind["API_SERVICE_CALL"]["relationship"]=="DIRECT_STATIC_CANDIDATE"
    assert by_kind["DECLARED_SERVICE_EVENT"]["relationship"]=="DECLARED_NOT_RUNTIME_PROVEN"
    assert by_id[by_kind["API_ORM_FIELD"]["to"]]["symbol"]=="Order.display_name"
    assert by_id[by_kind["ORM_DB_COLUMN"]["to"]]["symbol"]=="orders.name"
    assert graph.audit(root,rev)==report
    write("backend/service.py","raise AssertionError('must not execute')\n")
    assert graph.audit(root,rev)==report


@pytest.mark.parametrize("path,replacement,reason",[
    ("backend/order.py",API.replace("    return save(payload)","    save = other\n    return save(payload)"),"unresolved_direct_binding"),
    ("backend/order.py",API.replace("return save(payload)","return save(*payload)"),"ambiguous_call_arguments"),
    ("backend/order.py",API.replace("return save(payload)","return save()"),"ambiguous_call_arguments"),
    ("backend/order.py",API.replace("return save(payload)","save(payload)\n    return save(payload)"),"missing_or_ambiguous_direct_call"),
    ("backend/service.py",SERVICE.replace("def persist","@decorator\ndef persist"),"decorated_definition"),
    ("backend/service.py",SERVICE.replace("def persist","async def persist"),"ambiguous_async_call"),
    ("backend/service.py",SERVICE.replace("return Order(name=payload.name)","return Other(name=payload.name)"),"missing_or_ambiguous_direct_call"),
    ("backend/models.py",ORM.replace('"orders"','"other"'),"orm_table_mismatch"),
    ("backend/models.py",ORM.replace('"name", nullable=False','"wrong", nullable=False'),"orm_column_mapping_mismatch"),
    ("backend/models.py",ORM.replace("nullable=False","default=secret()"),"unsupported_orm_constraint"),
])
def test_ambiguous_and_unsupported_link_is_not_published(fixture,path,replacement,reason):
    root,write,_,commit,_=fixture
    write(path,replacement)
    report=graph.audit(root,commit())
    assert not report["complete_for_supported_scope"]
    assert report["nodes"]==report["edges"]==[]
    assert report["unresolved"]==[{"link_id":"orders","reason":reason}]


def test_duplicate_module_missing_source_and_invalid_encoding(fixture):
    root,write,_,commit,_=fixture
    write("src/backend/service.py",SERVICE)
    report=graph.audit(root,commit())
    assert report["unresolved"]==[{"link_id":"orders","reason":"ambiguous_target_module"}]
    (root/"src/backend/service.py").unlink()
    (root/"backend/service.py").unlink()
    report=graph.audit(root,commit())
    assert report["unresolved"]==[{"link_id":"orders","reason":"missing_or_unreadable_source"}]
    write("backend/service.py",b"\xff")
    report=graph.audit(root,commit())
    assert not report["complete_for_supported_scope"] and not report["nodes"]


def test_unmatched_fields_and_optional_event_scope(fixture):
    root,write,manifest,commit,_=fixture
    write("frontend/order.ts",UI.replace("  name: string;","  other: string;"))
    link=copy.deepcopy(LINK);link.pop("event")
    manifest([link])
    report=graph.audit(root,commit())
    assert not report["complete_for_supported_scope"] and report["nodes"]
    assert report["links"]==[{"link_id":"orders","status":"PARTIAL","event_scope":"not_configured"}]
    assert {row["field"] for row in report["unresolved"]}=={"name","other"}
    assert all(node["layer"]!="EVENT" for node in report["nodes"])
    write("frontend/order.ts",UI)
    report=graph.audit(root,commit())
    assert report["complete_for_supported_scope"] and report["links"][0]["event_scope"]=="not_configured"


def test_manifest_scope_and_revision_controls(fixture):
    root,write,manifest,commit,git=fixture
    manifest([LINK,LINK])
    assert not graph.audit(root,commit())["complete_for_supported_scope"]
    write(graph.MANIFEST,'{"version":1,"version":1,"links":[]}')
    assert not graph.audit(root,commit())["complete_for_supported_scope"]
    manifest([LINK])
    ref=commit()
    with pytest.raises(ValueError,match="immutable_revision"):graph.audit(root,"HEAD")
    report=graph.audit(root,git("rev-parse",ref+"^{tree}"))
    assert not report["complete_for_supported_scope"]
    assert not graph.audit(root,"f"*40)["complete_for_supported_scope"]


def test_scale_deduplication_and_budget_preserve_completed_links(fixture,monkeypatch):
    root,write,manifest,commit,_=fixture
    links=[{**copy.deepcopy(LINK),"id":f"orders{i:02d}"} for i in range(24)]
    manifest(links)
    report=graph.audit(root,commit())
    assert report["complete_for_supported_scope"],report["unresolved"]
    assert len(report["links"])==24
    # Shared declarations reuse node identities; each link retains separate edges.
    assert len([n for n in report["nodes"] if n["kind"]=="service_function"])==1
    assert len([e for e in report["edges"] if e["kind"]=="API_SERVICE_CALL"])==24
    assert len(report["nodes"])<=graph.MAX_NODES and len(report["edges"])<=graph.MAX_EDGES
    assert len(graph.canonical(report))<=graph.MAX_REPORT_BYTES
    manifest(links[:2])
    ref=commit()
    monkeypatch.setattr(graph,"MAX_EDGES",len(report["edges"])//24)
    bounded=graph.audit(root,ref)
    assert bounded["truncated"] and not bounded["complete_for_supported_scope"]
    assert len(bounded["links"])==1 and bounded["links"][0]["link_id"]=="orders00"
    assert bounded["unresolved"]==[{"link_id":"orders01","reason":"graph_budget"}]
    monkeypatch.setattr(graph,"MAX_FILES",2)
    report=graph.audit(root,ref)
    assert report["unresolved"]==[{"reason":"source_file_budget"}]
    manifest(links+[{"id":"overflow"}])
    report=graph.audit(root,commit())
    assert report["unresolved"]==[{"reason":"link_budget"}]


def test_multiple_links_keep_good_evidence_on_bad_link(fixture):
    root,_,manifest,commit,_=fixture
    invalid=copy.deepcopy(LINK)
    invalid["id"]="missing"
    invalid["service"]["file"]="backend/missing.py"
    manifest([invalid,LINK])
    report=graph.audit(root,commit())
    assert not report["complete_for_supported_scope"]
    assert report["links"][0]["link_id"]=="orders" and report["nodes"] and report["edges"]
    assert report["unresolved"]==[{"link_id":"missing","reason":"missing_or_unreadable_source"}]
