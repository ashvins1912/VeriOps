"""Local stdio MCP bridge, using the official MCP Python SDK.

Remote calls use a tenant-scoped API token. No local source or shell access.
"""
import argparse
import json
from pathlib import Path
import tempfile
from mcp.server.fastmcp import FastMCP
from .guardrails import file_guardrails,plan_change,audit_diff,verify_diff
from .policy_engine import load_packs
from .proposals import create_qa_plan
from .client import Client

mcp=FastMCP("VeriOps")

@mcp.tool()
def list_projects() -> list[dict]:
    """List real repositories accessible to the authenticated tenant."""
    return Client().projects()

@mcp.tool()
def queue_scan(project_id:str,revision:str,idempotency_key:str) -> dict:
    """Submit a read-only source scan for an immutable Git commit; operator role required."""
    return Client().scan(project_id,revision,idempotency_key)

@mcp.tool()
def list_runs() -> list[dict]:
    """List the tenant's recent audit runs and their status."""
    return Client().runs()

@mcp.tool()
def get_evidence(run_id:str) -> dict:
    """Fetch actual audit evidence for an authorized run. Static review leads are not proven vulnerabilities."""
    return Client().run(run_id)

def local_server(root,selection=None,trust=False,send_source=False,config=None):
    root=Path(root).resolve(strict=True)
    # Selected packs add context; the built-in mandatory baseline cannot be disabled.
    from .policy_engine import DEFAULT_PACKS
    names=list(dict.fromkeys([*DEFAULT_PACKS,*((selection or "").split(",") if selection else [])]))
    rules=load_packs(names)
    config=config or {}
    server=FastMCP("VeriOps Guardrails")

    @server.tool()
    def veriops_get_file_guardrails(file_path:str)->dict:
        """Return revision-pinned policy rules, interfaces and candidate dependent tests before editing."""
        return file_guardrails(root,file_path,rules)

    @server.tool()
    def get_file_invariants(file_path:str)->dict:
        """Read file invariants before editing; no source execution."""
        from .mcp_guardrail_server import get_file_invariants as get
        return get(root,file_path,rules)

    @server.tool()
    def verify_proposed_diff(diff_patch:str)->dict:
        """Inspect proposed edits in an isolated worktree without executing tests."""
        from .mcp_guardrail_server import verify_proposed_diff as verify
        return verify(root,diff_patch,rules)

    @server.tool()
    def veriops_plan_minimal_change(goal:str,target_files:list[str])->dict:
        """Plan a bounded change using the actual committed source inventory."""
        return plan_change(root,goal,target_files,rules)

    @server.tool()
    def veriops_audit_diff(unified_diff:str,max_files:int=5,max_lines_changed:int=250)->dict:
        """Static policy and minimal-diff check in a detached worktree; does not execute repository tests."""
        return audit_diff(root,unified_diff,max_files,max_lines_changed,rules)

    @server.tool()
    def veriops_verify_diff_in_worktree(unified_diff:str,test_selector:str|None=None)->dict:
        """Run the complete regression suite with explicit local execution trust; exact RED recipe required for a verified fix."""
        return verify_diff(root,unified_diff,test_selector,rules,trust,config)

    @server.tool()
    def veriops_recommend_fix(finding_or_failure:str,file_path:str)->dict:
        """Return grounded steps, or a verified AI fix only with local consent and exact committed RED evidence."""
        context=plan_change(root,finding_or_failure,[file_path],rules)
        expected=config.get("expected_failures")
        if not (trust and send_source and expected):
            return {"status":"requires_red_or_consent","root_cause":"Not independently established.","remediation_steps":[{"step_number":i,"target_file":file_path,"action":step,"verification_hint":"Use the declared RED reproduction and complete GREEN suite."} for i,step in enumerate(context["checklist"],1)],"guardrails":context}
        try:
            with tempfile.TemporaryDirectory(prefix="veriops-mcp-plan-") as tmp:
                out=Path(tmp)/"proposal"
                result=create_qa_plan(root,out,[file_path],finding_or_failure,config.get("adapter","pytest"),expected,config)
                if result["status"]=="VERIFIED":
                    result["verified_patch"]=(out/"verification/verified.patch").read_text()
                else:
                    result.pop("candidate_patch",None)
                return result
        except Exception:
            return {"status":"BLOCKED","reason":"Provider, consent scope or verification gate unavailable."}
    return server

def main():
    parser=argparse.ArgumentParser(description="VeriOps MCP stdio guardrails or authenticated enterprise bridge.")
    parser.add_argument("--root")
    parser.add_argument("--policy-pack")
    parser.add_argument("--trust-execution",action="store_true")
    parser.add_argument("--send-source",action="store_true")
    parser.add_argument("--recipe",help="Locally reviewed JSON recipe containing adapter settings and exact RED failures.")
    args=parser.parse_args()
    if not args.root and any((args.policy_pack,args.trust_execution,args.send_source,args.recipe)):
        parser.error("Local guardrail options require --root.")
    config=json.loads(Path(args.recipe).read_text()) if args.recipe else {}
    active=local_server(args.root,args.policy_pack,args.trust_execution,args.send_source,config) if args.root else mcp
    active.run(transport="stdio")

if __name__=="__main__":
    main()
