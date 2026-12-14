import asyncio
import json
import os
from pathlib import Path
import subprocess
import sys

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

def git(root,*args):
    return subprocess.check_output(["git","-C",str(root),*args],text=True).strip()

def payload(result):
    assert not result.isError, result
    if result.structuredContent is not None:
        return result.structuredContent
    return json.loads(result.content[0].text)

def test_real_stdio_protocol_and_seven_tools(tmp_path):
    root=tmp_path/"target"
    root.mkdir()
    git(root,"init","-q")
    (root/"src").mkdir()
    (root/"tests").mkdir()
    (root/".gitignore").write_text("__pycache__/\n.pytest_cache/\n")
    (root/"pyproject.toml").write_text("[tool.pytest.ini_options]\npythonpath=['src']\ntestpaths=['tests']\n")
    f=root/"src/service.py"
    f.write_text("def status():\n    return 'ok'\n")
    (root/"tests/test_service.py").write_text("from service import status\n\ndef test_service():\n    assert status() == 'ok'\n")
    git(root,"add",".")
    git(root,"-c","user.name=QA","-c","user.email=qa@example.invalid","commit","-qm","baseline")
    ref=git(root,"rev-parse","HEAD")
    f.write_text("def status():\n    return 'broken'\n")
    bad=git(root,"diff")+"\n"
    git(root,"restore","src/service.py")
    f.write_text("def status():\n    value = 'ok'\n    return value\n")
    safe=git(root,"diff")+"\n"
    git(root,"restore","src/service.py")
    (root/"tests/test_service.py").write_text("def test_service():\n    assert True\n")
    protected=git(root,"diff")+"\n"
    git(root,"restore","tests/test_service.py")
    f.write_text("def status(ssn=None):\n    print(ssn)\n    return 'ok'\n")
    phi=git(root,"diff")+"\n"
    git(root,"restore","src/service.py")

    async def exercise():
        params=StdioServerParameters(command=sys.executable,args=["-m","veriops.mcp_server","--root",str(root),"--policy-pack","hipaa_phi,tenant_isolation","--trust-execution"],env=dict(os.environ))
        async with stdio_client(params) as (reader,writer):
            async with ClientSession(reader,writer) as session:
                await session.initialize()
                tools=await session.list_tools()
                names={t.name for t in tools.tools}
                assert names=={"veriops_get_file_guardrails","veriops_plan_minimal_change","veriops_audit_diff","veriops_verify_diff_in_worktree","veriops_recommend_fix","get_file_invariants","verify_proposed_diff"}
                async def call(name,args):
                    return payload(await session.call_tool(name,args))
                context=await call("veriops_get_file_guardrails",{"file_path":"src/service.py"})
                assert context["revision"]==ref
                assert "tests/test_service.py" in context["dependent_test_candidates"]
                assert context["rules"]
                invariants=await call("get_file_invariants",{"file_path":"src/service.py"})
                assert invariants["kind"]=="FileInvariantSpec" and invariants["revision"]==ref
                assert invariants["runtime_proven"] is False
                for patch in (protected,phi):
                    verdict=await call("verify_proposed_diff",{"diff_patch":patch})
                    assert not verdict["allowed"] and verdict["production_approved"] is False
                verdict=await call("verify_proposed_diff",{"diff_patch":safe})
                assert verdict["allowed"] and verdict["kind"]=="ProposedDiffVerdict"
                assert verdict["patch_sha256"]==__import__("hashlib").sha256(safe.encode()).hexdigest()
                plan=await call("veriops_plan_minimal_change",{"goal":"Preserve status contract","target_files":["src/service.py"]})
                assert plan["checklist"] and plan["revision"]==ref
                for diff in (protected,phi):
                    assert not (await call("veriops_audit_diff",{"unified_diff":diff}))["allowed"]
                assert not (await call("veriops_audit_diff",{"unified_diff":safe,"max_lines_changed":1}))["allowed"]
                assert (await call("veriops_audit_diff",{"unified_diff":safe}))["allowed"]
                result=await call("veriops_verify_diff_in_worktree",{"unified_diff":bad})
                assert result["status"]=="blocked"
                assert result["candidate"]["exit_code"]==1
                result=await call("veriops_verify_diff_in_worktree",{"unified_diff":safe})
                assert result["status"]=="regression_passed"
                assert "verified_patch" not in result
                recommendation=await call("veriops_recommend_fix",{"finding_or_failure":"status mismatch","file_path":"src/service.py"})
                assert recommendation["status"]=="requires_red_or_consent"
                assert recommendation["remediation_steps"] and "verified_patch" not in recommendation
    asyncio.run(exercise())
    assert git(root,"status","--porcelain")==""
    assert git(root,"rev-parse","HEAD")==ref
