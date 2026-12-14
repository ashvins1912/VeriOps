"""Fixed disposable ASGI application QA; no external targets, tokens or sockets."""
from .assurance_models import digest
from .adversarial_qa import evaluate_bola
import re

def run(revision):
    from starlette.applications import Starlette
    from starlette.exceptions import HTTPException
    from starlette.responses import JSONResponse
    from starlette.routing import Route
    from starlette.testclient import TestClient
    if type(revision) is not str or not re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}",revision):raise ValueError("Immutable revision required.")
    state={"tenant":"qa-a","count":0}
    contexts={"owner":("qa-a","operator"),"foreign":("qa-b","operator"),"admin":("qa-a","admin")}
    def authorize(context,admin=False):
        tenant,role=contexts.get(context,("",""))
        if tenant!=state["tenant"]:raise HTTPException(404)
        if admin and role!="admin":raise HTTPException(403)
    async def read(request):
        authorize(request.headers.get("x-fixture-context",""))
        return JSONResponse({"count":state["count"]})
    async def mutate(request):
        authorize(request.headers.get("x-fixture-context",""),True)
        try:change=await request.json()
        except ValueError:raise HTTPException(422) from None
        if type(change) is not dict or set(change)!={"count"} or type(change["count"]) is not int or not 1<=change["count"]<=10:raise HTTPException(422)
        state["count"]=change["count"]
        return JSONResponse({"count":state["count"]})
    async def error(request,exc):
        return JSONResponse({"status":exc.status_code},status_code=exc.status_code)
    app=Starlette(routes=[Route("/fixture/item",read,methods=["GET"]),Route("/fixture/item",mutate,methods=["POST"])],exception_handlers={HTTPException:error})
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
