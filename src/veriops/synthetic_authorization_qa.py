"""Fixed disposable ASGI application QA; no external targets, tokens or sockets."""
from .assurance_models import digest
from .adversarial_qa import evaluate_bola
import re

def run(revision):
    from fastapi import FastAPI,HTTPException,Header
    from fastapi.testclient import TestClient
    from pydantic import BaseModel,ConfigDict,Field
    if type(revision) is not str or not re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}",revision):raise ValueError("Immutable revision required.")
    app=FastAPI();state={"tenant":"qa-a","count":0}
    contexts={"owner":("qa-a","operator"),"foreign":("qa-b","operator"),"admin":("qa-a","admin")}
    class Change(BaseModel):
        model_config=ConfigDict(extra="forbid",strict=True)
        count:int=Field(ge=1,le=10)
    def authorize(context,admin=False):
        tenant,role=contexts.get(context,("",""))
        if tenant!=state["tenant"]:raise HTTPException(404)
        if admin and role!="admin":raise HTTPException(403)
    @app.get("/fixture/item")
    def read(x_fixture_context:str=Header()):
        authorize(x_fixture_context);return {"count":state["count"]}
    @app.post("/fixture/item")
    def mutate(change:Change,x_fixture_context:str=Header()):
        authorize(x_fixture_context,True);state["count"]=change.count;return {"count":state["count"]}
    # All requests are fixed and relative; the TestClient ASGI transport
    # dispatches in process, not via DNS, HTTP proxy or external socket.
    allow={("GET","/fixture/item"),("POST","/fixture/item")}
    observations=[]
    with TestClient(app,base_url="http://testserver",follow_redirects=False) as client:
        def request(method,path,who,body=None):
            if (method,path) not in allow or who not in contexts or len(observations)>=12:raise ValueError("Fixture allowlist or request budget.")
            before=digest(state)
            response=client.request(method,path,headers={"X-Fixture-Context":who},**({"json":body} if body is not None else {}))
            row={"method":method,"path":path,"context_digest":digest(contexts[who]),"status":response.status_code,
                 "before_state_sha256":before,"after_state_sha256":digest(state),"response_sha256":digest(response.json())}
            observations.append(row);return row
        owner=request("GET","/fixture/item","owner")
        foreign=request("GET","/fixture/item","foreign")
        horizontal=request("POST","/fixture/item","foreign",{"count":3})
        vertical=request("POST","/fixture/item","owner",{"count":3})
        invalid=request("POST","/fixture/item","admin",{"count":11})
        extra=request("POST","/fixture/item","admin",{"count":3,"unexpected":True})
        control=request("POST","/fixture/item","admin",{"count":3})
    bola=evaluate_bola({"fixture_scope":"synthetic","owner_context_digest":owner["context_digest"],"foreign_context_digest":foreign["context_digest"],"resource_digest":digest("fixture-item"),"owner_status":owner["status"],"foreign_status":foreign["status"]})
    unchanged=lambda row:row["before_state_sha256"]==row["after_state_sha256"]
    checks={"horizontal_read":bola["verdict"]=="DENIAL_OBSERVED","horizontal_write":horizontal["status"]==404 and unchanged(horizontal),
            "vertical_write":vertical["status"]==403 and unchanged(vertical),"input_bounds":invalid["status"]==422 and unchanged(invalid),
            "extra_field":extra["status"]==422 and unchanged(extra),"positive_mutation":control["status"]==200 and not unchanged(control)}
    body={"revision":revision,"fixture_scope":"synthetic","transport":"in_process_asgi","observations":observations,"checks":checks,
          "passed":all(checks.values()),"production_approved":False,"coverage":"Fixed synthetic app, status and selected in-memory state only; not target application assurance or external network isolation proof."}
    return {**body,"artifact_sha256":digest(body)}
