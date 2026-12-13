"""Local stdio MCP bridge, using the official MCP Python SDK.

Remote calls use a tenant-scoped API token. No local source or shell access.
"""
from mcp.server.fastmcp import FastMCP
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

if __name__=="__main__":
    mcp.run(transport="stdio")
