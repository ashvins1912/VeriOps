"""Test-only ephemeral local dashboard instance, no global registry or fixed port."""
import json
from pathlib import Path
import sys
from veriops.server import AuditStore,make_server
from veriops.projects import ProjectRegistry
root=Path(sys.argv[1]).resolve()
workspace=Path(__file__).resolve().parents[1]
registry=ProjectRegistry(root/"projects.json")
store=AuditStore(root,root/"runs",registry=registry)
with make_server(store,port=0,dist=workspace/"frontend/dist") as server:
    print(json.dumps({"base":f"http://127.0.0.1:{server.server_port}","registry":str(registry.path)}),flush=True)
    server.serve_forever()
