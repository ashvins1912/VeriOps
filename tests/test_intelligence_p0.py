import json
from pathlib import Path
import subprocess
import pytest
from test_universal import fixture,git
from veriops.accuracy_benchmark import benchmark,summarize
from veriops.blob_reader import read_sources
from veriops.candidate_ranker import rank_candidates,GATES
from veriops.projects import ProjectRegistry,inventory
from veriops.policy_cache import PolicyCache
from veriops.policy_engine import load_packs,evaluate
from veriops.autonomous_healer import candidates

def record(ident,digest,lines,duplicates=0,**gates):
    return {"revision":"a"*40,"defect_id":"same","candidate_id":ident,"patch_sha256":digest*64,"lines_changed":lines,"duplicate_leads":duplicates,"gates":{**dict.fromkeys(GATES,True),**gates}}

def test_rank_gates_precede_size_and_deduplicate():
    rows=[record("unsafe","a",1,green=False),record("unknown","b",2,coverage=None),record("larger_clean","c",20),record("smaller_duplicate","d",5,1),record("clean_copy","c",20)]
    result=rank_candidates(rows)
    assert result["winner"]["candidate_id"]=="larger_clean"
    assert {r["candidate_id"] for r in result["rejected"]}=={"unsafe","unknown","clean_copy"}
    assert rank_candidates(rows[:2])["winner"] is None
    assert rank_candidates(list(reversed(rows[:4])))["winner"]==result["winner"]
    with pytest.raises(ValueError):
        rank_candidates([rows[0],{**rows[1],"defect_id":"different"}])

def test_tournament_same_defect_only():
    source="def collect(items=[]):\n    items.append(7)\n    return items\n"
    options=candidates([("src/z.py",source),("src/a.py",source)])
    assert len(options)==2 and {x["file"] for x in options}=={"src/a.py"}
    assert len({x["defect_id"] for x in options})==1
    assert len({x["after_sha"] for x in options})==2
    assert all("None" not in x["diff"] for x in options)

def test_synthetic_benchmark_is_labeled_and_reproducible():
    result=benchmark()
    assert result==benchmark()
    assert result["cases"]==18
    assert result["metrics"]["tp"]==9 and result["metrics"]["tn"]==9
    assert result["metrics"]["fp"]==result["metrics"]["fn"]==0
    assert summarize([])["precision"] is None

def test_batched_source_equivalence_and_launch_count(tmp_path,monkeypatch):
    root=fixture(tmp_path/"repo",{f"src/f{i:03}.py":f"x={i}\n" for i in range(130)})
    (root/"src/binary.py").write_bytes(b"\0not text")
    git(root,"add",".");git(root,"-c","user.name=QA","-c","user.email=qa@example.invalid","commit","-qm","binary")
    from veriops import blob_reader
    calls=[];original=blob_reader.read_batch
    def counted(root,entries):
        calls.append(len(entries))
        return original(root,entries)
    monkeypatch.setattr(blob_reader,"read_batch",counted)
    ref=git(root,"rev-parse","HEAD")
    items,skipped=read_sources(root,ref,lambda p:p.endswith(".py"),set())
    assert len(items)==130 and skipped==1
    assert len(calls)==3 and sum(calls)==131
    assert dict(items)=={f"src/f{i:03}.py":f"x={i}\n" for i in range(130)}

def test_incremental_policy_cache_scope_and_invalidation():
    rules=load_packs("hipaa_phi")
    sources=[("src/a.py","def f(patient_id):\n    print(patient_id)\n"),("src/b.py","x=1\n")]
    cache=PolicyCache(max_entries=10)
    first,work=cache.evaluate("project-a",sources,rules)
    assert work["policy_files_evaluated"]==2
    changed=[sources[0],("src/b.py","x=2\n")]
    second,work=cache.evaluate("project-a",changed,rules)
    assert work["policy_files_reused"]==1 and work["policy_files_evaluated"]==1
    assert second==evaluate(changed,rules)
    second[0]["severity"]="BAD"
    assert cache.evaluate("project-a",changed,rules)[0]==evaluate(changed,rules)
    altered=[{**rule,"principle":rule["principle"]+" Review."} for rule in rules]
    assert cache.evaluate("project-a",changed,altered)[1]["policy_files_reused"]==0
    assert cache.evaluate("project-b",changed,rules)[1]["policy_files_reused"]==0

def test_registry_incremental_matches_full_scan(tmp_path):
    root=fixture(tmp_path/"repo",{"src/a.py":"def f(patient_id):\n    print(patient_id)\n","src/b.py":"x=1\n"})
    registry=ProjectRegistry(tmp_path/"state/projects.json")
    registry.add("actual",root)
    first=registry.inventory("actual")
    assert first["analysis_work"]["policy_files_evaluated"]==2
    first["policy_violations"].clear()
    assert registry.inventory("actual")["policy_violations"]
    (root/"src/b.py").write_text("x=2\n")
    git(root,"add",".");git(root,"-c","user.name=QA","-c","user.email=qa@example.invalid","commit","-qm","change")
    current=registry.inventory("actual")
    assert current["analysis_work"]["policy_files_reused"]==1
    fresh=inventory(root)
    assert current["policy_violations"]==fresh["policy_violations"]
    assert current["revision"]==fresh["revision"]


def test_rank_rejects_inconsistent_mutation_evidence():
    for mutation in ({"complete":True,"score":True,"killed":3,"total":3},{"complete":True,"score":1,"killed":0,"total":0},{"complete":True,"score":1,"killed":1,"total":3},{"complete":True,"score":1}):
        row=record("invalid","a",3)
        row["mutation"]=mutation
        result=rank_candidates([row])
        assert result["winner"] is None
        assert "negative_controls" in result["rejected"][0]["reasons"]
    row=record("valid","b",3)
    row["mutation"]={"complete":True,"score":1.0,"killed":3,"total":3}
    assert rank_candidates([row])["winner"]["candidate_id"]=="valid"

def test_external_benchmark_abstains_for_unsupported_language_rule(tmp_path):
    from veriops.accuracy_benchmark import external_benchmark
    p=tmp_path/"cases.json"
    p.write_text(json.dumps([{"language":"java","source":"class A {}","rule_id":"DEF-005","expected":False}]))
    report=external_benchmark(p)
    assert report["evaluated"]==0 and report["abstained"]==1
    assert report["metrics"]["tn"]==0


def test_rank_rejects_malformed_and_conflicting_evidence():
    row=record("one","a",3)
    assert rank_candidates([{**row,"gates":[]}])["winner"] is None
    second=record("two","a",3,green=False)
    result=rank_candidates([row,second])
    assert result["winner"] is None
    assert all("conflicting_patch_evidence" in r["reasons"] for r in result["rejected"])
    with pytest.raises(ValueError):rank_candidates([row,row])
    with pytest.raises(ValueError):rank_candidates([{**row,"revision":[]}])


def test_duplicate_patch_evidence_distinguishes_booleans_and_integers():
    good=record("good","a",1)
    bad=record("bad","a",1,green=1)
    for rows in ([good,bad],[bad,good]):
        result=rank_candidates(rows)
        assert result["winner"] is None
        assert all("conflicting_patch_evidence" in row["reasons"] for row in result["rejected"])
    bad=record("bad","a",True)
    assert rank_candidates([good,bad])["winner"] is None
