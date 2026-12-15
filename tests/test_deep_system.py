"""Synthetic only: actual archives, graphs, contracts and committed diff evidence."""
import io
import json
import subprocess
import tarfile
import zipfile
from pathlib import Path
import pytest
from veriops.deep_ingest import archive,directory,committed
from veriops.deep_system import build_snapshot,analyze,impact,sarif,verify_snapshot
from veriops.deep_registry import KnowledgeRegistry

def consumer(body):
    return "import requests\n\ndef send():\n    return requests.post('https://orders.example/v1/orders', json="+body+", headers={'X-Trace': 'trace'}, timeout=5)\n"

def schema(length=5):
    body={"type":"object","required":["name","quantity"],"additionalProperties":False,
          "properties":{"name":{"type":"string","maxLength":length},"quantity":{"type":"integer"}}}
    operation={"parameters":[{"name":"X-Trace","in":"header","required":True}],
               "requestBody":{"required":True,"content":{"application/json":{"schema":body}}},
               "responses":{"201":{"description":"created"}}}
    return json.dumps({"openapi":"3.0.3","servers":[{"url":"https://orders.example/v1"}],
                       "paths":{"/orders":{"post":operation}}})

def snap(project,items):
    return build_snapshot(project,items,0,"directory")

def test_cross_project_contract_and_sarif():
    caller=snap("ui",[("client.py",consumer("{'name':'too-long', 'quantity':'two', 'extra':1}"))])
    server=snap("orders",[("openapi.json",schema())])
    assert verify_snapshot(caller) and verify_snapshot(server)
    result=analyze([caller,server])
    assert len(result["integration_links"])==1
    assert {f["rule_id"] for f in result["findings"]}=={"DSA_FIELD_LENGTH","DSA_FIELD_TYPE","DSA_EXTRA_FIELD"}
    assert all(f["location"]["line"]==4 and f["steps"][1]["project"]=="orders" for f in result["findings"])
    assert result["integration_checks"][0]["status"]=="REVIEW_LEADS"
    assert not result["production_approved"]
    rendered=sarif(result)
    assert rendered["version"]=="2.1.0"
    assert len(rendered["runs"][0]["results"])==3
    assert all(f["codeFlows"] for f in rendered["runs"][0]["results"])

def test_missing_field_positive_and_ambiguous_target():
    server=snap("orders",[("openapi.json",schema())])
    good=snap("caller",[("client.py",consumer("{'name':'ok', 'quantity':2}"))])
    assert analyze([good,server])["integration_checks"][0]["status"]=="CHECKED_LITERAL_SUBSET"
    assert analyze([good])["integration_checks"][0]["status"]=="UNRESOLVED"
    duplicate=snap("other",[("openapi.json",schema())])
    assert analyze([good,server,duplicate])["integration_checks"][0]["status"]=="UNRESOLVED"
    bad=snap("caller",[("client.py",consumer("{'name':'ok'}"))])
    assert {f["rule_id"] for f in analyze([bad,server])["findings"]}=={"DSA_REQUIRED_FIELD"}

def test_graph_integrity_and_registry(tmp_path):
    registry=KnowledgeRegistry(tmp_path/"private")
    a=snap("caller",[("client.py",consumer("{'name':'ok', 'quantity':2}"))])
    registry.put(a);registry.put(a)
    assert registry.get("caller",a["revision"])==a
    bad=json.loads(json.dumps(a));bad["nodes"][0]["kind"]="tampered"
    with pytest.raises(ValueError):verify_snapshot(bad)
    with pytest.raises(ValueError):registry.get("../bad",a["revision"])

def test_archive_and_directory_no_extraction(tmp_path):
    z=tmp_path/"fixture.zip"
    with zipfile.ZipFile(z,"w") as f:
        f.writestr("src/client.py","x=1\n")
        f.writestr(".env","SECRET=not-indexed")
        f.writestr(".env.example","TOKEN=example")
    items,skipped=archive(z)
    assert dict(items)=={".env.example":"TOKEN=example","src/client.py":"x=1\n"}
    assert skipped==1 and not (tmp_path/"src").exists()
    graph=snap("archive",items)
    assert "TOKEN=example" not in json.dumps(graph)
    root=tmp_path/"local";root.mkdir()
    (root/"x.py").write_text("x=1\n")
    (root/".env").write_text("SECRET=local")
    assert directory(root)[0]==[("x.py","x=1\n")]

@pytest.mark.parametrize("name",["../outside.py","/absolute.py","dir/../../escape.py","a\\b.py"])
def test_zip_unsafe_paths(tmp_path,name):
    z=tmp_path/"bad.zip"
    with zipfile.ZipFile(z,"w") as f:f.writestr(name,"x=1")
    with pytest.raises(ValueError):archive(z)

def test_tar_link_rejected(tmp_path):
    target=tmp_path/"bad.tar"
    with tarfile.open(target,"w") as f:
        t=tarfile.TarInfo("link.py");t.type=tarfile.SYMTYPE;t.linkname="../outside.py";f.addfile(t)
    with pytest.raises(ValueError):archive(target)

def test_literal_fault_and_unavailable_parser_are_explicit():
    graph=snap("demo",[("a.py","if False:\n    x=1/0\ny=1/0\n"),("view.tsx","export const A = () => <div/>;")])
    assert [x["location"]["line"] for x in graph["findings"]]==[3]
    assert any(row["layer"]=="smt" for row in graph["coverage"])
    assert any(row["file"]=="view.tsx" for row in graph["coverage"])
    assert graph["complete_for_all_integrations"] is False

def test_diff_reverse_http_impact():
    caller=snap("caller",[("client.py",consumer("{'name':'ok', 'quantity':2}"))])
    old=snap("orders",[("openapi.json",schema(5))])
    new=snap("orders",[("openapi.json",schema(2))])
    result=impact(old,new,[caller])
    assert result["changed_files"]==["openapi.json"]
    assert result["affected_peer_files"]==[{"project":"caller","file":"client.py"}]
    assert result["full_regression_required"]

def test_git_snapshot_reads_committed_not_worktree(tmp_path):
    subprocess.run(["git","init","-q",str(tmp_path)],check=True)
    p=tmp_path/"a.py";p.write_text("x=1\n")
    def git(*args):return subprocess.check_output(["git","-C",str(tmp_path),*args],text=True).strip()
    git("add",".");git("-c","user.name=QA","-c","user.email=qa@example.invalid","commit","-qm","fixture")
    ref=git("rev-parse","HEAD");p.write_text("x=2\n")
    got,items,skip=committed(tmp_path,ref)
    assert got==ref and dict(items)["a.py"]=="x=1\n"
    assert build_snapshot("test",items,skip,"git",ref)["revision"]==ref


def test_direct_call_and_local_def_use_graph():
    items=[("service.py","def service(x):\n    y=x\n    return y\n"),
           ("client.py","from service import service\n\ndef call():\n    return service(1)\n")]
    graph=snap("app",items)
    by_id={n["id"]:n for n in graph["nodes"]}
    links=[e for e in graph["edges"] if e["kind"]=="DIRECT_CALL_CANDIDATE"]
    assert len(links)==1
    assert by_id[links[0]["from"]]["location"]["file"]=="client.py"
    assert by_id[links[0]["to"]]["location"]["file"]=="service.py"
    assert len([e for e in graph["edges"] if e["kind"]=="LOCAL_DEF_USE_CANDIDATE"])==2
    old=graph
    new=snap("app",[(p,s.replace("y=x","y=2") if p=="service.py" else s) for p,s in items])
    assert impact(old,new)["affected_local_files"]==["client.py"]

def test_rebound_or_shadowed_calls_abstain():
    graph=snap("app",[("service.py","def service():\n    return 1\n"),
        ("client.py","from service import service\n\ndef call(service):\n    return service()\n")])
    assert not any(e["kind"]=="DIRECT_CALL_CANDIDATE" for e in graph["edges"])

def test_explicit_disabled_timeout_and_tls_review():
    graph=snap("app",[("a.py","import requests\nrequests.get('https://example.test/',timeout=None,verify=False)\n")])
    assert {f["rule_id"] for f in graph["findings"]}=={"DSA_HTTP_TIMEOUT_DISABLED","DSA_HTTP_TLS_VERIFICATION_DISABLED"}
    assert all(not f["runtime_verified"] for f in graph["findings"])

def test_cli_private_registry_and_sarif(tmp_path):
    from veriops.cli import main
    from unittest.mock import patch
    root=tmp_path/"source";root.mkdir()
    (root/"a.py").write_text("x=1/0\n")
    out=tmp_path/"result.sarif"
    with patch("sys.argv",["veriops","deep-system","--directory",str(root),"--name","test","--knowledge-registry",str(tmp_path/"graphs"),"--format","sarif","--output",str(out)]):
        assert main()==0
    report=json.loads(out.read_text())
    assert report["runs"][0]["results"][0]["ruleId"]=="DSA_LITERAL_ZERO_DIVISOR"
    assert len(list((tmp_path/"graphs").glob("*.json")))==1


def test_deep_declared_broker_contracts_and_ambiguity():
    producer={"protocol":"kafka","name":"orders","role":"producer","fields":{"quantity":"string"},"required":[]}
    consumer={"protocol":"kafka","name":"orders","role":"consumer","fields":{"quantity":"integer"},"required":["quantity"]}
    p=snap("producer",[("veriops-contracts.json",json.dumps([producer]))])
    c=snap("consumer",[("veriops-contracts.json",json.dumps([consumer]))])
    result=analyze([p,c])
    assert {f["rule_id"] for f in result["findings"]}=={"DSA_SERVICE_REQUIRED","DSA_SERVICE_TYPE"}
    assert result["integration_links"][0]["kind"]=="DECLARED_SERVICE_CONTRACT_CANDIDATE"
    duplicate=snap("other",[("veriops-contracts.json",json.dumps([producer]))])
    assert analyze([p,c,duplicate])["integration_checks"][0]["status"]=="UNRESOLVED"

def test_runtime_risks_env_and_effect_diff():
    old=snap("app",[("a.py","def work(x):\n    return x\n")])
    source="import os\n\ndef work(x):\n    x.save()\n    return x\n\ndef f():\n    try:\n        pass\n    except Exception:\n        pass\n    open('fixture')\n    x=[][0]\n    return os.getenv('SERVICE_URL')\n"
    new=snap("app",[("a.py",source)])
    assert {"DSA_SWALLOWED_EXCEPTION","DSA_DISCARDED_FILE_HANDLE","DSA_EMPTY_SEQUENCE_INDEX","DSA_ENV_SCHEMA_UNDECLARED"}<={f["rule_id"] for f in new["findings"]}
    assert impact(old,new)["function_changes"][0]["introduced_effect_candidates"]==["mutation_like_call"]
    declared=snap("app",[("a.py",source),(".env.example","SERVICE_URL=placeholder\n")])
    assert not any(f["rule_id"]=="DSA_ENV_SCHEMA_UNDECLARED" for f in declared["findings"])

def test_invalid_declared_manifest_never_creates_edges():
    row={"protocol":"grpc","name":"order","role":"producer","fields":{"q":"integer"},"required":["q","q"]}
    graph=snap("app",[("veriops-contracts.json",json.dumps([row]))])
    assert not graph["service_contracts"]
    assert any(x["reason"]=="invalid_service_contract_manifest" for x in graph["coverage"])


def test_declared_lineage_reuses_existing_cross_layer_analyzer():
    from test_fullstack_lineage import MANIFEST,UI,API,DB,event
    graph=snap("app",[("veriops-lineage.json",json.dumps(MANIFEST)),("frontend/order.ts",UI),
        ("backend/order.py",API),("db/V1__orders.sql",DB),("events/producer.json",event("integer")),
        ("events/consumer.json",event("string"))])
    assert {"DSA_LINEAGE_UI_API_TYPE","DSA_LINEAGE_API_OVERFETCH","DSA_LINEAGE_UNSCOPED_QUERY","DSA_LINEAGE_EVENT_TYPE"}<={f["rule_id"] for f in graph["findings"]}
    assert any(e["kind"]=="DECLARED_LINEAGE_CANDIDATE" for e in graph["edges"])
    assert all(f["patch"] is None for f in graph["findings"])

def test_remediation_handoff_requires_git_and_exact_detector():
    from veriops.autonomous_healer import candidates
    import hashlib
    items=[("src/a.py","def f(items=[]):\n    items.append(7)\n    return items\n")]
    assert not snap("app",items)["findings"]
    ref="a"*40
    graph=build_snapshot("app",items,0,"git",ref)
    assert verify_snapshot(graph)
    row=next(f for f in graph["findings"] if f["rule_id"]=="DSA_MUTABLE_LIST_DEFAULT")
    h=row["remediation_handoff"]
    assert h["execution_authorized"] is False and row["runtime_verified"] is False and row["patch"] is None
    options=candidates(items,ref=ref,target=h["target"])
    assert len(options)==2
    assert h["candidate_patch_sha256"]==[hashlib.sha256(o["diff"].encode()).hexdigest() for o in options]
    assert not build_snapshot("app",items,1,"git",ref)["findings"]


def test_frozen_deep_benchmark_reports_abstentions_and_no_certification(tmp_path):
    import hashlib
    from veriops.deep_benchmark import evaluate
    cases=[
        {"id":"positive","rule":"DSA_LITERAL_ZERO_DIVISOR","expected":True,"projects":{"app":{"a.py":"x=1/0\n"}}},
        {"id":"negative","rule":"DSA_LITERAL_ZERO_DIVISOR","expected":False,"projects":{"app":{"a.py":"x=1/2\n"}}},
        {"id":"unsupported","rule":"DSA_LITERAL_ZERO_DIVISOR","expected":True,"projects":{"app":{"a.py":"def broken(:\n"}}},
    ]
    raw=json.dumps(cases).encode()
    path=tmp_path/"holdout.json";path.write_bytes(raw)
    sha=hashlib.sha256(raw).hexdigest()
    report=evaluate(path,sha)
    assert report["overall"]["tp"]==1 and report["overall"]["tn"]==1
    assert report["overall"]["positive_abstentions"]==1
    assert report["overall"]["recall"]==.5
    assert report["by_rule_language"]["DSA_LITERAL_ZERO_DIVISOR/python"]["cases"]==3
    assert report["missing_rule_language_scopes"]
    renamed={**cases[0],"id":"renamed","projects":{"renamed":{"other.py":"x=1/0\n"}}}
    repeated=json.dumps([*cases,renamed]).encode();path.write_bytes(repeated)
    with pytest.raises(ValueError,match="Duplicate"):evaluate(path,hashlib.sha256(repeated).hexdigest())
    path.write_bytes(raw)
    assert not report["observed_thresholds_met"] and not report["independent_labels_verified"] and not report["production_approved"]
    with pytest.raises(ValueError):evaluate(path,"0"*64)


def test_straight_line_taint_and_parameterized_negative():
    source="""from flask import request
import subprocess
import requests
def command():
    raw=request.args.get('name')
    cmd='tool '+raw
    return subprocess.run(cmd,shell=True)
def sql(cursor):
    name=request.args['name']
    return cursor.execute('SELECT * FROM fixture WHERE name = ?', (name,))
def bad_sql(cursor):
    name=request.args['name']
    query='SELECT * FROM fixture WHERE name = '+name
    return cursor.execute(query)
def guarded():
    value=request.args.get('url')
    if valid(value):
        return requests.get(value)
"""
    graph=snap("app",[("a.py",source)])
    rows={f["rule_id"]:f for f in graph["findings"]}
    assert set(rows)=={"DSA_TAINT_COMMAND","DSA_TAINT_QUERY_TEXT"}
    assert all(len(f["steps"])>=3 and not f["runtime_verified"] for f in rows.values())
    assert rows["DSA_TAINT_QUERY_TEXT"]["location"]["line"]==14


def test_local_deep_system_handoff_envelope(tmp_path):
    from veriops.projects import ProjectRegistry
    from veriops.universal import checked_audit
    from veriops.qa_results import verify
    root=tmp_path/"repo";root.mkdir();(root/"src").mkdir()
    (root/"src/a.py").write_text("def f(items=[]):\n    items.append(7)\n    return items\n")
    def git(*args):return subprocess.check_output(["git","-C",str(root),*args],text=True).strip()
    git("init","-q");git("add",".");git("-c","user.name=QA","-c","user.email=qa@example.invalid","commit","-qm","fixture")
    ref=git("rev-parse","HEAD")
    registry=ProjectRegistry(tmp_path/"registry.json");registry.add("fixture",root)
    report=checked_audit(registry,"deep-system",{"project_id":"fixture"})
    assert verify(report,operation="deep-system",revision=ref,project_id="fixture")
    assert report["qa_validation"]["coverage_status"]=="PARTIAL"
    row=next(x for x in report["result"]["findings"] if x["rule_id"]=="DSA_MUTABLE_LIST_DEFAULT")
    assert row["remediation_handoff"]["execution_authorized"] is False


def test_local_abstract_domains_and_unknown_abstention():
    source="""def zero():
    x=0
    return 5/x
def empty():
    a=[]
    return a[0]
def null():
    v=None
    return v.name
def safe():
    x=2
    return 5/x
def unknown():
    x=call()
    return 5/x
"""
    graph=snap("app",[("a.py",source)])
    assert {f["rule_id"] for f in graph["findings"]}=={"DSA_LOCAL_ZERO_DIVISOR","DSA_LOCAL_EMPTY_INDEX","DSA_LOCAL_NULL_DEREFERENCE"}
    assert all(len(f["steps"])==2 for f in graph["findings"])

def test_snapshot_input_order_and_duplicate_rejected():
    a=[("b.py","b=2\n"),("a.py","a=1\n")]
    assert snap("app",a)==snap("app",list(reversed(a)))
    with pytest.raises(ValueError):snap("app",[("a.py","a=1"),("A.py","a=2")])


def test_rehashed_graph_and_report_claims_fail_closed():
    from veriops.deep_system import digest
    from veriops.qa_results import seal
    from copy import deepcopy
    graph=snap("app",[("a.py","x=1/0\n")])
    def rehash(g):
        g["snapshot_sha256"]=digest({k:v for k,v in g.items() if k!="snapshot_sha256"})
        return g
    bad=deepcopy(graph);bad["edges"].append({"from":"0"*64,"to":bad["nodes"][0]["id"],"kind":"AST_CHILD"})
    with pytest.raises(ValueError):verify_snapshot(rehash(bad))
    bad=deepcopy(graph);bad["findings"][0]["runtime_verified"]=True
    bad["findings"][0]["finding_id"]=digest({k:v for k,v in bad["findings"][0].items() if k!="finding_id"})
    with pytest.raises(ValueError):verify_snapshot(rehash(bad))
    bad=deepcopy(graph);bad["nodes"]=None
    with pytest.raises(ValueError):verify_snapshot(rehash(bad))
    report=analyze([graph])
    report.update(revision=graph["revision"],graph_counts={"files":1,"nodes":1,"edges":0},coverage_details={"all_selected_sources_evaluated":False})
    report["findings"][0]["runtime_verified"]=True
    report["report_sha256"]=digest({k:v for k,v in report.items() if k!="report_sha256"})
    with pytest.raises(ValueError,match="Unsupported runtime"):seal("deep-system",report,expected_revision=graph["revision"])


def test_module_acceptance_missing_native_evidence_is_not_completion(tmp_path):
    import importlib.util
    import xml.etree.ElementTree as ET
    root=Path(__file__).resolve().parents[1]
    spec=importlib.util.spec_from_file_location("deep_acceptance",root/"scripts/deep_acceptance.py")
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
    matrix=root/"docs/deep_system_acceptance.json"
    data=json.loads(matrix.read_text())
    assert len(data["tasks"])==21 and len(data["phases"])==12
    unit=ET.Element("testsuite");native=ET.Element("testsuite")
    ids=set(data["benchmark_tests"])|{test for row in data["tasks"] for test in row["tests"]}
    for ident in sorted(ids):
        module,name=ident.split("::")
        if module=="test_deep_system":ET.SubElement(unit,"testcase",classname=module,name=name)
    u=tmp_path/"unit.xml";n=tmp_path/"native.xml"
    ET.ElementTree(unit).write(u);ET.ElementTree(native).write(n)
    report=mod.evaluate(matrix,u,n,"a"*40)
    assert not report["bounded_regression_passed"] and report["tasks_closed"]==0 and report["phases_closed"]==0
    assert next(r for r in report["tasks"] if r["id"]=="D1")["checks"][0]["status"]=="MISSING"
    assert not report["production_approved"]


def test_bounded_file_release_and_exception_review():
    source="""def leaked():
    f=open('fixture')
    return 1
def risky():
    f=open('fixture')
    f.read()
    f.close()
def safe():
    f=open('fixture')
    try:
        f.read()
    finally:
        f.close()
def context():
    with open('fixture') as f:
        f.read()
def escaped():
    f=open('fixture')
    return f
"""
    graph=snap("app",[("a.py",source)])
    assert {f["rule_id"] for f in graph["findings"]}=={"DSA_FILE_HANDLE_RETURN_WITHOUT_CLOSE","DSA_FILE_CLOSE_NOT_EXCEPTION_SAFE"}
    assert any(r["reason"]=="file_handle_escape_or_unmodeled_lifetime" for r in graph["coverage"])
    assert verify_snapshot(graph)

def test_deployment_names_and_security_configuration():
    graph=snap("app",[("app.py","import os\nx=os.getenv('SERVICE_URL')\ny=os.getenv('MISSING_URL')\n"),
        ("compose.yaml","services:\n  api:\n    environment:\n      SERVICE_URL: private-value-not-exported\n"),
        ("nginx.conf","proxy_ssl_verify off;\n")])
    assert {f["rule_id"] for f in graph["findings"]}=={"DSA_ENV_SCHEMA_UNDECLARED","DSA_CONFIG_TLS_VERIFY_DISABLED"}
    assert any(e["kind"]=="DECLARED_ENV_BINDING_CANDIDATE" for e in graph["edges"])
    assert "private-value-not-exported" not in json.dumps(graph)
    assert verify_snapshot(graph)


def test_local_openapi_refs_and_array_bounds_with_unresolved_cycles():
    doc={"openapi":"3.1.0","servers":[{"url":"https://example.test"}],
         "paths":{"/items":{"post":{"requestBody":{"$ref":"#/components/requestBodies/Request"}}}},
         "components":{"requestBodies":{"Request":{"required":True,"content":{"application/json":{"schema":{"$ref":"#/components/schemas/Body"}}}}},
                       "schemas":{"Body":{"type":"object","required":["items","label"],"properties":{"items":{"$ref":"#/components/schemas/Items"},"label":{"type":["string","null"]}}},
                                  "Items":{"type":"array","minItems":2,"maxItems":3}}}}
    def caller(body):
        return snap("caller",[("a.py","import requests\nrequests.post('https://example.test/items',json="+body+",timeout=1)\n")])
    def provider():return snap("provider",[("openapi.json",json.dumps(doc))])
    result=analyze([caller("{'items':[1], 'label':None}"),provider()])
    assert {f["rule_id"] for f in result["findings"]}=={"DSA_FIELD_ARRAY_SIZE"}
    good=analyze([caller("{'items':[1,2], 'label':None}"),provider()])
    assert good["integration_checks"][0]["status"]=="CHECKED_LITERAL_SUBSET"
    doc["components"]["schemas"]["Items"]={"$ref":"#/components/schemas/Items"}
    cycle=analyze([caller("{'items':[1,2], 'label':None}"),provider()])
    assert cycle["integration_checks"][0]["status"]=="UNRESOLVED"
    doc["components"]["schemas"]["Items"]={"$ref":"https://untrusted.invalid/schema"}
    remote=analyze([caller("{'items':[1,2], 'label':None}"),provider()])
    assert remote["integration_checks"][0]["status"]=="UNRESOLVED"

def test_unsupported_schema_constraints_never_mark_literal_subset_checked():
    doc={"openapi":"3.0.3","servers":[{"url":"https://example.test"}],
         "paths":{"/items":{"post":{"requestBody":{"required":True,"content":{"application/json":{"schema":{"type":"object","properties":{"x":{"type":"string"}},"dependentRequired":{"x":["y"]}}}}}}}}}
    caller=snap("caller",[("a.py","import requests\nrequests.post('https://example.test/items',json={'x':'v'},timeout=1)\n")])
    result=analyze([caller,snap("provider",[("openapi.json",json.dumps(doc))])])
    assert result["integration_checks"][0]["status"]=="UNRESOLVED"


def test_request_local_python_parse_reuse_and_full_graph_parity():
    from veriops.deep_system import ParseSession
    before=[("a.py","def f():\n    return 1\n"),("b.py","from a import f\ndef call():\n    return f()\n")]
    after=[("a.py","def f():\n    return 2\n"),before[1]]
    session=ParseSession()
    old=build_snapshot("app",before,0,"git","a"*40,parse_session=session)
    new=build_snapshot("app",after,0,"git","b"*40,parse_session=session)
    assert session.parses==3 and session.reuses>=5
    assert old==build_snapshot("app",before,0,"git","a"*40)
    assert new==build_snapshot("app",after,0,"git","b"*40)
    result=impact(old,new)
    assert result["affected_local_files"]==["b.py"]
    assert result["ranked_impact_candidates"][0]["file"]=="b.py"
    assert result["ranked_impact_candidates"][0]["rank"]==1
    assert result["complete"] is False


def test_registered_workspace_pins_members_and_excludes_other_projects(tmp_path):
    from veriops.projects import ProjectRegistry
    from veriops.deep_cli import workspace_report
    registry=ProjectRegistry(tmp_path/"registry.json")
    refs={}
    def make_repo(name,files):
        root=tmp_path/name;root.mkdir()
        for file,source in files:
            p=root/file;p.parent.mkdir(parents=True,exist_ok=True);p.write_text(source)
        def git(*args):return subprocess.check_output(["git","-C",str(root),*args],text=True).strip()
        git("init","-q");git("add",".");git("-c","user.name=QA","-c","user.email=qa@example.invalid","commit","-qm","fixture")
        refs[name]=git("rev-parse","HEAD")
        registry.add(name,root)
        return root
    client=make_repo("client",[("client.py",consumer("{'name':'ok','quantity':'two'}"))])
    make_repo("orders",[("openapi.json",schema())])
    make_repo("excluded",[("openapi.json",schema())])
    registry.save_workspace({"id":"pair","projects":["client","orders"],"topology":"fullstack_pair"})
    (client/"client.py").write_text("uncommitted = True\n")
    report=workspace_report(registry,"pair")
    assert report["revisions"]=={k:refs[k] for k in ("client","orders")}
    assert len(report["integration_links"])==1
    assert {f["rule_id"] for f in report["findings"]}=={"DSA_FIELD_TYPE"}
    assert report["production_approved"] is False
    from veriops.universal import checked_audit
    from veriops.qa_results import verify
    sealed=checked_audit(registry,"deep-workspace",{"workspace_id":"pair"})
    assert verify(sealed,operation="deep-workspace")
    assert sealed["qa_validation"]["scope"]=="WORKSPACE"
    assert sealed["qa_validation"]["coverage_status"]=="PARTIAL"
    assert sealed["result"]["revisions"]==report["revisions"]
    assert sealed["result"]["integration_evidence"][0]["source"]["project"]=="client"
    assert sealed["result"]["integration_evidence"][0]["target"]["project"]=="orders"
    with pytest.raises(ValueError):checked_audit(registry,"deep-workspace",{"workspace_id":"pair","project_id":"excluded"})
    with pytest.raises(ValueError,match="Remove project from workspace"):
        registry.remove("orders")
    assert workspace_report(registry,"pair")["revisions"]==report["revisions"]
    registry.delete_workspace("pair")
    registry.remove("orders")
    with pytest.raises(ValueError):workspace_report(registry,"pair")


def test_http_ambiguous_headers_multipart_and_directionality_abstain():
    doc=json.loads(schema())
    op=doc["paths"]["/orders"]["post"]
    body=op["requestBody"]["content"]["application/json"]["schema"]
    body["required"].append("server_id")
    body["properties"]["server_id"]={"type":"integer","readOnly":True}
    server=snap("orders",[("openapi.json",json.dumps(doc))])
    caller=snap("ui",[("client.py",consumer("{'name':'ok','quantity':2}"))])
    report=analyze([caller,server])
    assert not report["findings"]
    assert report["integration_checks"][0]["status"]=="UNRESOLVED"
    standard=snap("orders",[("openapi.json",schema())])
    source=consumer("{'name':'ok','quantity':2}").replace("'X-Trace': 'trace'","'X-Trace': 'trace', 'x-trace': None")
    report=analyze([snap("ui",[("client.py",source)]),standard])
    assert not report["findings"] and report["integration_checks"][0]["status"]=="UNRESOLVED"
    multipart=consumer("{'name':'ok','quantity':2}").replace("json=","files=")
    report=analyze([snap("ui",[("client.py",multipart)]),standard])
    assert not report["findings"] and report["integration_checks"][0]["status"]=="UNRESOLVED"
    skipped=build_snapshot("ui",[("client.py",consumer("{'name':'ok','quantity':2}"))],1,"directory")
    assert analyze([skipped,standard])["integration_checks"][0]["status"]=="UNRESOLVED"


def test_declared_response_status_and_adjacent_unchecked_json():
    doc=json.loads(schema())
    doc["paths"]["/orders"]["post"]["responses"].update({"204":{"description":"empty"},"429":{"description":"limited"},"503":{"description":"unavailable"}})
    server=snap("orders",[("openapi.json",json.dumps(doc))])
    source=consumer("{'name':'ok','quantity':2}").replace("return requests.post","response = requests.post")+"    return response.json()\n"
    result=analyze([snap("client",[("a.py",source)]),server])
    assert {f["rule_id"] for f in result["findings"]}=={"DSA_HTTP_JSON_NO_CONTENT","DSA_HTTP_UNCHECKED_ERROR_STATUS"}
    assert all(f["steps"][-1]["line"]==5 and f["runtime_verified"] is False for f in result["findings"])
    guarded=source.replace("    return response.json()","    if response.status_code == 204:\n        return None\n    response.raise_for_status()\n    return response.json()")
    assert not analyze([snap("client",[("a.py",guarded)]),server])["findings"]


def test_all_supported_scoped_handoffs_and_exact_enterprise_selection(tmp_path):
    from veriops.candidate_selection import candidate_selection
    from veriops.qa_results import seal
    from veriops.autonomous_healer import candidates
    import hashlib
    items=[("src/a.py","def first(items=[]):\n    items.append(1)\n    return items\n"),
           ("src/b.py","def second(items=[]):\n    items.append(2)\n    return items\n")]
    ref="a"*40
    graph=build_snapshot("app",items,0,"git",ref)
    report=analyze([graph])
    report.update(revision=ref,graph_counts={"files":len(graph["files"]),"nodes":len(graph["nodes"]),"edges":len(graph["edges"])},coverage_details={"all_selected_sources_evaluated":False})
    from veriops.deep_system import digest
    report["report_sha256"]=digest({k:v for k,v in report.items() if k!="report_sha256"})
    sealed=seal("deep-system",report,expected_revision=ref,project_id="fixture")
    rows=[f for f in report["findings"] if f.get("remediation_handoff")]
    assert {f["location"]["file"] for f in rows}=={"src/a.py","src/b.py"}
    selected=next(f for f in rows if f["location"]["file"]=="src/b.py")
    scope=candidate_selection(sealed,"fixture",ref,selected["finding_id"])
    options=candidates(items,ref=ref,target=scope["target"])
    assert {o["file"] for o in options}=={"src/b.py"}
    assert scope["candidate_patch_sha256"]==[hashlib.sha256(o["diff"].encode()).hexdigest() for o in options]
    with pytest.raises(ValueError):candidate_selection(sealed,"other",ref,selected["finding_id"])
    with pytest.raises(ValueError):candidate_selection(sealed,"fixture","b"*40,selected["finding_id"])
    with pytest.raises(ValueError):candidate_selection(sealed,"fixture",ref,"0"*64)


def test_parser_unavailable_reasons_distinguish_core_grammar_and_unsupported(monkeypatch):
    from veriops import deep_native
    import importlib
    original=importlib.import_module
    def missing_core(name):
        if name=="tree_sitter":raise ImportError()
        return original(name)
    monkeypatch.setattr(deep_native.importlib,"import_module",missing_core)
    with pytest.raises(deep_native.ParserUnavailable,match="core_missing"):deep_native.parser_for("javascript")
    with pytest.raises(deep_native.ParserUnavailable,match="grammar_not_bundled"):deep_native.parser_for("sql")
    def missing_grammar(name):
        if name=="tree_sitter":return object()
        if name=="tree_sitter_javascript":raise ImportError()
        return original(name)
    monkeypatch.setattr(deep_native.importlib,"import_module",missing_grammar)
    with pytest.raises(deep_native.ParserUnavailable,match="grammar_missing"):deep_native.parser_for("javascript")
    graph=snap("app",[("a.js","const value=1;")])
    assert any(g["reason"]=="tree_sitter_grammar_missing_or_unloadable" for g in graph["coverage"])


def test_committed_runtime_materialization_ignores_dirty_source_and_rejects_links(tmp_path):
    from veriops.isolated_tests import committed_source
    root=tmp_path/"repo";root.mkdir()
    (root/"app.py").write_text("value=1\n")
    def git(*args):return subprocess.check_output(["git","-C",str(root),*args],text=True).strip()
    git("init","-q");git("add",".");git("-c","user.name=QA","-c","user.email=qa@example.invalid","commit","-qm","fixture")
    ref=git("rev-parse","HEAD");(root/"app.py").write_text("value=2\n")
    dest=tmp_path/"source";dest.mkdir()
    committed_source(root,ref,dest)
    assert (dest/"app.py").read_text()=="value=1\n"
    assert not (dest/".git").exists()
    # Use Git index directly for a portable symlink entry.
    blob=subprocess.check_output(["git","-C",str(root),"hash-object","-w","--stdin"],input=b"app.py").decode().strip()
    git("update-index","--add","--cacheinfo","120000,"+blob+",link.py")
    git("-c","user.name=QA","-c","user.email=qa@example.invalid","commit","-qm","link")
    with pytest.raises(ValueError,match="links/submodules"):committed_source(root,git("rev-parse","HEAD"),dest)


def test_runtime_evidence_rehashed_false_pass_rejected():
    from veriops.qa_results import seal
    from veriops.deep_system import digest
    report={"revision":"a"*40,"source_report_sha256":"b"*64,"plan_sha256":"c"*64,"image":"sha256:"+"d"*64,"adapter":"pytest","finding_ids":[],"expected_test_ids":["fixture::test"],"runtime_status":"PASSED_REVIEWED_SUITE","evidence":{"exit_code":0,"tests":1,"test_ids":["fixture::test"],"failures":[],"errors":[],"skipped":["fixture::test"]},"full_integration_verified":False,"production_approved":False,"scope":"Synthetic negative control"}
    report["evidence_sha256"]=digest(report)
    with pytest.raises(ValueError,match="pass claim inconsistent"):seal("deep-runtime",report,expected_revision="a"*40)


def test_command_catalog_covers_all_cli_parser_entries():
    import ast
    from pathlib import Path
    root=Path(__file__).resolve().parents[1]
    catalog=json.loads((root/"frontend/src/components/commandCatalog.json").read_text())
    names=[r["command"] for r in catalog]
    assert len(names)==len(set(names))
    expected=set()
    for file,prefix in (("cli.py",""),("enterprise.py","enterprise ")):
        tree=ast.parse((root/"src/veriops"/file).read_text())
        for node in ast.walk(tree):
            if isinstance(node,ast.Call) and isinstance(node.func,ast.Attribute) and node.func.attr=="add_parser" and node.args and isinstance(node.args[0],ast.Constant):expected.add(prefix+node.args[0].value)
            if isinstance(node,ast.For) and isinstance(node.iter,ast.Tuple) and any(isinstance(x,ast.Call) and isinstance(x.func,ast.Attribute) and x.func.attr=="add_parser" for x in ast.walk(node)):
                expected.update(prefix+v.value for v in node.iter.elts if isinstance(v,ast.Constant) and isinstance(v.value,str))
    assert set(names)==expected
    row=next(r for r in catalog if r["command"]=="deep-runtime")
    assert row["local"]=="runtime" and row["enterprise"]=="Projects"


def test_reviewed_commands_archive_and_provenance_input_binding(tmp_path,monkeypatch):
    from veriops.reviewed_commands import execute,approved,listing,directory
    from veriops.provenance import manifest
    from veriops.qa_results import seal,verify
    import io,zipfile
    root=tmp_path/"repo";root.mkdir();(root/"a.py").write_text("value=1\n")
    def git(*args):return subprocess.check_output(["git","-C",str(root),*args],text=True).strip()
    git("init","-q");git("add",".");git("-c","user.name=QA","-c","user.email=qa@example.invalid","commit","-qm","fixture")
    ref=git("rev-parse","HEAD")
    plan,path,hashes=provision_command_plan(tmp_path,monkeypatch,"app",ref,command="verify-provenance",inputs={"manifest":json.dumps(manifest(root,ref)).encode()})
    assert execute(root,"app",ref,plan)["gate_passed"] is True
    report=execute(root,"app",ref,plan)
    assert verify(seal("reviewed-command",report,expected_revision=ref,project_id="app"))
    (directory("app")/"inputs"/hashes["manifest"]).write_bytes(b"{}")
    with pytest.raises(ValueError,match="digest mismatch"):execute(root,"app",ref,plan)
    with pytest.raises((ValueError,OSError)):approved("other",plan,ref)
    buf=io.BytesIO()
    with zipfile.ZipFile(buf,"w") as z:z.writestr("a.py","x=1/0\n")
    ident,_,_=provision_command_plan(tmp_path,monkeypatch,"app",ref,command="deep-archive",inputs={"archive":buf.getvalue()})
    result=execute(root,"app",ref,ident)
    assert result["gate_passed"] is None
    assert any(f["rule_id"]=="DSA_LITERAL_ZERO_DIVISOR" for f in result["result"]["findings"])
    assert result["production_approved"] is False
    assert {v["command"] for v in listing("app",ref)["plans"]}=={"verify-provenance","deep-archive"}
    bad=io.BytesIO()
    with zipfile.ZipFile(bad,"w") as z:z.writestr("../bad.py","x=1\n")
    ident,_,_=provision_command_plan(tmp_path,monkeypatch,"app",ref,command="deep-archive",inputs={"archive":bad.getvalue()})
    with pytest.raises(ValueError):execute(root,"app",ref,ident)
    assert not (root/"bad.py").exists()

def provision_command_plan(tmp_path,monkeypatch,project,ref,tenant=None,command="init-guardrails",inputs=None,parameters=None):
    import hashlib
    from veriops.reviewed_commands import directory
    root=tmp_path/"command-plans";root.mkdir(exist_ok=True)
    monkeypatch.setenv("VERIOPS_COMMAND_PLAN_DIR",str(root))
    folder=directory(project,tenant);folder.mkdir(parents=True,exist_ok=True)
    (folder/"inputs").mkdir(exist_ok=True)
    hashes={}
    for slot,raw in (inputs or {}).items():
        sha=hashlib.sha256(raw).hexdigest();(folder/"inputs"/sha).write_bytes(raw);hashes[slot]=sha
    plan={"command":command,"revision":ref,"inputs":hashes,"parameters":parameters or {}}
    raw=json.dumps(plan).encode();ident=hashlib.sha256(raw).hexdigest()
    path=folder/(ident+".json");path.write_bytes(raw)
    return ident,path,hashes


def test_sql_defect_rules_comments_literals_dml_ddl_and_scope(tmp_path):
    from veriops.sql_defects import review
    from veriops.defect_analyzer import defect_audit
    from veriops.projects import inventory
    from veriops.qa_results import seal,verify
    sql="""-- UPDATE items SET x=1;
SELECT 'DELETE FROM items; WHERE x = NULL';
UPDATE items SET x = (SELECT x FROM other WHERE id=1);
DELETE FROM items WHERE 1=1;
SELECT * FROM items WHERE x = NULL;
SELECT * FROM items WHERE id NOT IN (1,NULL,2);
SELECT 8 / 0;
INSERT INTO items (a,b) VALUES (1),(1,2);
CREATE TABLE example (id integer, id integer);
UPDATE items SET x = NULL WHERE id=1;
DELETE FROM items WHERE id=1;
SELECT * FROM items WHERE x IS NULL;
"""
    rows,gaps=review("db/schema.sql",sql)
    assert not gaps
    assert {r["rule_id"]:r["line"] for r in rows}=={f"SQL-DEF-{i:03d}":i+2 for i in range(1,8)}
    assert all(not r["automatic_candidate"] for r in rows)
    assert not review("a.sql","SELECT 'x = NULL'; /* DELETE FROM table; */ SELECT 1 / 2;")[0]
    assert review("a.sql","WITH x AS (SELECT 1) SELECT * FROM x;")[1]
    assert review("a.sql","CREATE FUNCTION f() RETURNS void AS $$ BEGIN DELETE FROM x; END $$ LANGUAGE plpgsql;")[1]
    root=tmp_path/"sql-repo";root.mkdir();(root/"db").mkdir();(root/"db/schema.sql").write_text(sql)
    (root/"procedural.sql").write_text("WITH x AS (SELECT 1) SELECT * FROM x;")
    def git(*args):return subprocess.check_output(["git","-C",str(root),*args],text=True).strip()
    git("init","-q");git("add",".");git("-c","user.name=QA","-c","user.email=qa@example.invalid","commit","-qm","fixture")
    ref=git("rev-parse","HEAD");report=defect_audit(root,ref)
    assert len(report["findings"])==7
    assert report["coverage_details"]["sql_files_reviewed"]==2
    assert not report["coverage_details"]["all_selected_sources_evaluated"]
    assert not report["coverage_details"]["unsupported_files"]
    assert verify(seal("defects",report,expected_revision=ref))
    core=inventory(root,ref)["unified_scan"]
    assert {r["rule_id"] for r in core["findings"] if r["analyzer"]=="defect"}=={r["rule_id"] for r in rows}
    assert not core["complete_for_core_scope"]
    graph=build_snapshot("sql-app",[("db/schema.sql",sql)],0,"directory")
    verify_snapshot(graph)
    assert {r["rule_id"]:r["severity"] for r in analyze([graph])["findings"] if r["rule_id"].startswith("SQL-DEF-")}=={r["rule_id"]:r["severity"] for r in rows}
    from veriops.deep_system import committed_report
    assert verify(seal("deep-system",committed_report(root,ref),expected_revision=ref))


def test_sql_benchmark_positive_negative_and_complex_abstention(tmp_path):
    from veriops.deep_benchmark import evaluate,REQUIRED_SCOPES
    import hashlib
    rule="SQL-DEF-001"
    cases=[{"id":name,"rule":rule,"expected":expected,"projects":{"app":{"query.sql":source}}} for name,expected,source in (
        ("bad",True,"DELETE FROM orders;"),("good",False,"DELETE FROM orders WHERE id=1;"),("complex",False,"WITH x AS (SELECT 1) SELECT * FROM x;"))]
    raw=json.dumps(cases).encode();path=tmp_path/"holdout.json";path.write_bytes(raw)
    report=evaluate(path,hashlib.sha256(raw).hexdigest())
    scope=report["by_rule_language"][rule+"/sql"]
    assert scope["tp"]==1 and scope["tn"]==1 and scope["negative_abstentions"]==1
    assert len(REQUIRED_SCOPES)==38
    assert not report["observed_thresholds_met"]
