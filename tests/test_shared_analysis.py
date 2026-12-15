import hashlib
from test_universal import fixture,git
from veriops.analysis_context import analysis_scope
from veriops.tracked import tracked
from veriops.exporters.report_exporter import build_report,_build_report
from veriops.provenance import manifest,merkle,digest
from veriops.projects import revision

def test_report_shared_reads_preserve_evidence(tmp_path):
    root=fixture(tmp_path/"repo",{"src/a.py":"def f():\n    return 1\n","src/b.py":"def g():\n    return 2\n","requirements.txt":"openai\n","migrations/001.sql":"CREATE TABLE sample (id int);\n"})
    ref=revision(root)
    baseline=_build_report(root,None,None,ref)
    result=build_report(root)
    from veriops.assurance_models import digest as report_digest
    checksum=result.pop("report_sha256")
    assert checksum==report_digest(result)
    work=result.pop("analysis_work")
    assert result==baseline
    assert work["tree_reads"]==1 and work["tree_reuses"]>=4
    assert work["blobs_reused"]>0

def test_scoped_read_does_not_change_selection_or_revision(tmp_path):
    root=fixture(tmp_path/"repo",{"src/a.py":"x=1\n","src/b.py":"x=2\n","README.md":"example\n"})
    ref=revision(root)
    baseline=tracked(root,ref,lambda p:p.endswith(".py"))
    with analysis_scope(root,ref) as ctx:
        assert tracked(root,ref,lambda p:p.endswith(".py"))==baseline
        assert tracked(root,ref,lambda p:p.endswith(".py"))==baseline
        assert ctx.stats["blobs_reused"]==2
        assert ctx.stats["tree_reads"]==1
    assert ctx.blobs=={} and ctx.tree is None

def test_batched_manifest_matches_original_leaf_order(tmp_path):
    root=fixture(tmp_path/"repo",{"src/a.py":"x=1\n","src/b.py":"x=2\n","README.md":"sample\n"})
    from veriops.projects import git as raw_git
    ref=revision(root);leaves=[]
    for row in raw_git(root,"ls-tree","-r","-l","-z",ref).split(b"\0"):
        if not row:continue
        meta,path=row.split(b"\t",1);mode,kind,sha,size=meta.split()
        if kind==b"blob":
            data=raw_git(root,"cat-file","blob",sha.decode())
            leaves.append(digest(b"\x00"+mode+b"\0"+path+b"\0"+hashlib.sha256(data).digest()))
    assert manifest(root,ref)["tree_merkle_sha256"]==merkle(leaves)


def test_identical_committed_blobs_read_once_per_batch(tmp_path):
    root=fixture(tmp_path/"repo",{"src/a.py":"x=1\n","src/b.py":"x=1\n"})
    ref=revision(root)
    baseline=tracked(root,ref,lambda p:p.endswith(".py"))
    with analysis_scope(root,ref) as ctx:
        assert tracked(root,ref,lambda p:p.endswith(".py"))==baseline
        assert ctx.stats["blobs_read"]==1
        assert len(ctx.blobs)==1
        assert ctx.payload_bytes==len(b"x=1\n")
        assert tracked(root,ref,lambda p:p.endswith(".py"))==baseline
        assert ctx.stats["blobs_read"]==1


def test_shared_tree_index_nested_scope_and_semantic_ast_reuse(tmp_path):
    from veriops.projects import inventory
    from veriops.semantic_index import index
    from veriops.analysis_context import current
    root=fixture(tmp_path/"repo",{"src/a.py":"def f():\n    return 1\n","src/b.py":"def g():\n    return 2\n"})
    ref=revision(root)
    expected=index(root,ref)
    with analysis_scope(root,ref) as ctx:
        inventory(root,ref)
        assert ctx.stats["ast_parses"]==2
        with analysis_scope(root,ref) as nested:
            assert nested is ctx
            assert index(root,ref)==expected
        manifest(root,ref)
        assert ctx.stats["tree_reads"]==1
        assert ctx.stats["tree_index_builds"]==1
        assert ctx.stats["tree_index_reuses"]>=2
        assert ctx.stats["ast_parses"]==2
        assert ctx.stats["ast_reuses"]>=2
        with analysis_scope(root,"a"*40) as other:
            assert other is not ctx and other.tree_index is None
        assert current(root,ref) is ctx
    assert ctx.tree_index is None and ctx.asts=={} and current(root,ref) is None
