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
    return json.dumps({"openapi":"3.0.3","servers":[{"url":"https://orders.example/v1"}],
        "paths":{"/orders":{"post":{"parameters":[{"name":"X-Trace","in":"header","required":True}],
        "requestBody":{"required":True,"content":{"application/json":{"schema":{"type":"object",
            "required":["name","quantity"],"additionalProperties":False,
            "properties":{"name":{"type":"string","maxLength":length},"quantity":{"type":"integer"}}}}}},
        "responses":{"201":{"description":"created"}}}}}})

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
