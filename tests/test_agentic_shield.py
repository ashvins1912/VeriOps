from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from hashlib import sha256
from time import perf_counter_ns
import json
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from veriops.agentic_shield import AgentFirewall,Principal,Request,request_digest
from veriops.runtime_contracts import AgentToolPolicy,ToolPermission,RuntimeScope,TrustedSigner,PolicyDocument,SignedPolicy,canonical,signing_bytes

@pytest.fixture
def setup():
    policy_key=Ed25519PrivateKey.generate();approval_key=Ed25519PrivateKey.generate()
    pub=lambda k:k.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
    scope=RuntimeScope(revision="a"*40,deployment_id="qa",service_id="orders",tenant_id="t1")
    signer=TrustedSigner(key_id="policy",public_key_hex=pub(policy_key).hex(),purpose="agent_tool_policy",deployment_id="qa",service_id="orders",tenant_id="t1")
    policy=AgentToolPolicy(permissions=(ToolPermission(role="qa",tool="refund",max_records=10,max_amount_minor=10000,approval_over_records=2,approval_over_amount_minor=1000),
        ToolPermission(role="qa",tool="search",max_records=20,max_amount_minor=0,approval_over_records=20,approval_over_amount_minor=0)))
    doc=PolicyDocument(key_id="policy",policy_id="tools",generation=1,issued_at=100,expires_at=1000,scope=scope,payload=policy)
    message=signing_bytes(doc)
    raw=SignedPolicy(document=doc,document_sha256=sha256(message).hexdigest(),signature_hex=policy_key.sign(message).hex()).model_dump_json().encode()
    fw=AgentFirewall(raw,signer=signer,scope=scope,policy_id="tools",minimum_generation=1,now=150,approval_key=pub(approval_key),approval_issuer="reviewer",rag_tools=("search",))
    p=Principal("t1","u1","qa")
    r=Request("r1","refund","t1","u1",1,500,"b"*64)
    def approval(request,**patch):
        body={"version":1,"issuer":"reviewer","approval_id":"a1","approver_id":"u2","policy_sha256":sha256(raw).hexdigest(),
              "request_sha256":request_digest(p,request),"issued_at":140,"expires_at":200,**patch}
        return body,approval_key.sign(b"VeriOps/agent-approval/v1\x00"+canonical(body))
    return fw,p,r,approval

def test_default_deny_scope_role_limits(setup):
    fw,p,r,_=setup
    assert fw.decide(p,r,now=150)["allowed"]
    assert fw.decide(p,r,now=150)["reason"]=="REPLAY"
    for patch,reason in [({"tenant_id":"t2"},"TENANT_OR_SUBJECT_MISMATCH"),({"user_id":"u2"},"TENANT_OR_SUBJECT_MISMATCH"),
        ({"records":11},"HARD_LIMIT"),({"amount_minor":10001},"HARD_LIMIT"),({"amount_minor":True},"INVALID_CONTEXT"),({"tool":"admin"},"TOOL_DENIED")]:
        result=fw.decide(p,replace(r,request_id="r2",**patch),now=150)
        assert not result["allowed"] and result["reason"]==reason
    assert not fw.decide(replace(p,role="viewer"),r,now=150)["allowed"]

def test_rag_exact_filters(setup):
    fw,p,r,_=setup
    r=replace(r,tool="search",kind="rag",amount_minor=0,filters=(("tenant_id","t1"),("user_id","u1")))
    assert fw.decide(p,r,now=150)["allowed"]
    assert fw.decide(p,replace(r,request_id="wrong-kind",kind="tool",filters=()),now=150)["reason"]=="TOOL_KIND_MISMATCH"
    for filters in ((),(("tenant_id","t1"),),(("tenant_id","t2"),("user_id","u1")),(("tenant_id","t1"),("tenant_id","t1"))):
        assert fw.decide(p,replace(r,request_id="next",filters=filters),now=150)["reason"]=="RAG_SCOPE_REQUIRED"

def test_approval_bound_and_single_use_under_concurrency(setup):
    fw,p,r,sign=setup
    r=replace(r,records=3)
    assert fw.decide(p,r,now=150)["reason"]=="APPROVAL_REQUIRED"
    for patch in ({"approver_id":"u1"},{"expires_at":150},{"request_sha256":"f"*64},{"issuer":"other"}):
        a,s=sign(r,**patch)
        assert not fw.decide(p,r,now=150,approval=a,signature=s)["allowed"]
    a,s=sign(r)
    assert not fw.decide(p,r,now=150,approval=a,signature=b"x"*64)["allowed"]
    with ThreadPoolExecutor(max_workers=8) as pool:
        decisions=list(pool.map(lambda _:fw.decide(p,r,now=150,approval=a,signature=s),range(32)))
    assert sum(x["allowed"] for x in decisions)==1
    assert all(x["reason"] in {"AUTHORIZED_DECISION","REPLAY"} for x in decisions)
    other=replace(r,request_id="r2")
    a,s=sign(other)
    assert fw.decide(p,other,now=150,approval=a,signature=s)["reason"]=="REPLAY"

def test_latency_measurement(setup,capsys):
    fw,p,r,_=setup
    def sample(i):
        request=replace(r,request_id="req-"+str(i))
        start=perf_counter_ns()
        result=fw.decide(p,request,now=150)
        return perf_counter_ns()-start,result["allowed"]
    with ThreadPoolExecutor(max_workers=4) as pool:rows=list(pool.map(sample,range(2000)))
    assert all(ok for _,ok in rows)
    times=sorted(t for t,_ in rows)
    p99=times[1979]/1e6
    with capsys.disabled():
        print("VERIOPS_AGENTIC_LATENCY "+json.dumps({"samples":2000,"workers":4,"p99_ms":p99,"max_ms":times[-1]/1e6,"scope":"in-process preverified policy, no external adapters"}))
    # Measure and report; the integrated T-31 latency gate is separate.
    assert p99>=0


def test_invalid_context_and_expiry(setup):
    fw,p,r,_=setup
    assert fw.decide(p,replace(r,kind=[]),now=150)["reason"]=="INVALID_CONTEXT"
    assert fw.decide(p,replace(r,filters=(("key","x"*97),)),now=150)["reason"]=="INVALID_FILTER"
    assert fw.decide(p,r,now=1000)["reason"]=="POLICY_EXPIRED"
    assert fw.decide(p,r,now=149)["reason"]=="CLOCK_ROLLBACK"

def test_signed_approval_latency(setup,capsys):
    fw,p,r,sign=setup
    cases=[]
    for i in range(500):
        request=replace(r,request_id="approved-"+str(i),records=3)
        a,s=sign(request,approval_id="approval-"+str(i))
        cases.append((request,a,s))
    def sample(case):
        request,a,s=case
        start=perf_counter_ns()
        result=fw.decide(p,request,now=150,approval=a,signature=s)
        return perf_counter_ns()-start,result["allowed"]
    with ThreadPoolExecutor(max_workers=4) as pool:rows=list(pool.map(sample,cases))
    assert all(ok for _,ok in rows)
    times=sorted(t for t,_ in rows)
    with capsys.disabled():
        print("VERIOPS_AGENTIC_APPROVAL_LATENCY "+json.dumps({"samples":500,"workers":4,"p99_ms":times[494]/1e6,"max_ms":times[-1]/1e6,"scope":"in-process decision including Ed25519 approval verification"}))


def test_observed_expiry_cannot_be_reopened_by_rollback(setup):
    fw,p,r,_=setup
    assert fw.decide(p,r,now=1000)["reason"]=="POLICY_EXPIRED"
    assert fw.decide(p,replace(r,request_id="after-expiry"),now=150)["reason"]=="CLOCK_ROLLBACK"

def test_denied_authenticated_limit_updates_clock(setup):
    fw,p,r,_=setup
    assert fw.decide(p,replace(r,records=11),now=180)["reason"]=="HARD_LIMIT"
    assert fw.decide(p,replace(r,request_id="older"),now=179)["reason"]=="CLOCK_ROLLBACK"
    assert fw.decide(p,replace(r,request_id="newer"),now=180)["allowed"]


def test_signed_receipt_reuses_exact_verified_digest(setup, monkeypatch):
    import veriops.agentic_shield as shield
    fw,p,r,sign=setup
    r=replace(r,records=3)
    approval,signature=sign(r)
    observed=[]
    original=shield.request_digest
    def counted(principal,request):
        value=original(principal,request)
        observed.append(value)
        return value
    monkeypatch.setattr(shield,"request_digest",counted)
    result=fw.decide(p,r,now=150,approval=approval,signature=signature)
    assert result["allowed"]
    assert observed==[approval["request_sha256"]]
    assert result["request_sha256"]==approval["request_sha256"]

def test_scoped_denied_tool_cannot_reopen_expired_policy(setup):
    fw,p,r,_=setup
    assert fw.decide(p,replace(r,tool="unknown"),now=1000)["reason"]=="TOOL_DENIED"
    assert fw.decide(p,replace(r,request_id="older"),now=150)["reason"]=="CLOCK_ROLLBACK"


def test_cooperative_approval_replay_and_signature(setup):
    import asyncio
    from veriops.approval_dispatch import ApprovalDispatcher
    fw,p,r,sign=setup
    r=replace(r,records=3)
    a,s=sign(r)
    async def check():
        dispatcher=ApprovalDispatcher(fw,lambda:150,max_pending=32)
        invalid=await dispatcher.decide(p,r,approval=a,signature=b"x"*64)
        assert invalid["reason"]=="APPROVAL_REQUIRED"
        decisions=await asyncio.gather(*(dispatcher.decide(p,r,approval=a,signature=s) for _ in range(32)))
        assert sum(x["allowed"] for x in decisions)==1
        assert all(x["reason"] in {"AUTHORIZED_DECISION","REPLAY"} for x in decisions)
        other=replace(r,request_id="other")
        b,t=sign(other)
        assert (await dispatcher.decide(p,other,approval=b,signature=t))["reason"]=="REPLAY"
    asyncio.run(check())

def test_cooperative_queue_overload_and_expiry(setup):
    import asyncio
    from veriops.approval_dispatch import ApprovalDispatcher,ApprovalDispatchBusy
    fw,p,r,sign=setup
    r=replace(r,records=3)
    a,s=sign(r)
    async def check():
        now=150
        dispatcher=ApprovalDispatcher(fw,lambda:now,max_pending=1)
        pending=asyncio.create_task(dispatcher.decide(p,r,approval=a,signature=s))
        await asyncio.sleep(0)
        with pytest.raises(ApprovalDispatchBusy):
            await dispatcher.decide(p,r,approval=a,signature=s)
        now=200
        assert (await pending)["reason"]=="APPROVAL_REQUIRED"
        now=199
        assert (await dispatcher.decide(p,r,approval=a,signature=s))["reason"]=="CLOCK_ROLLBACK"
    asyncio.run(check())

def test_cooperative_queue_cancel_before_execution_and_snapshot(setup):
    import asyncio
    from veriops.approval_dispatch import ApprovalDispatcher
    fw,p,r,sign=setup
    r=replace(r,records=3)
    a,s=sign(r)
    async def check():
        dispatcher=ApprovalDispatcher(fw,lambda:150,max_pending=2)
        task=asyncio.create_task(dispatcher.decide(p,r,approval=a,signature=s))
        await asyncio.sleep(0)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):await task
        fresh=dict(a)
        task=asyncio.create_task(dispatcher.decide(p,r,approval=fresh,signature=s))
        await asyncio.sleep(0)
        fresh["issuer"]="wrong"
        assert (await task)["allowed"]
    asyncio.run(check())

def test_dispatcher_never_normalizes_unexpected_approval(setup):
    import asyncio
    from veriops.approval_dispatch import ApprovalDispatcher
    fw,p,r,_=setup
    async def check():
        dispatcher=ApprovalDispatcher(fw,lambda:150)
        for invalid in ({},{str(i):i for i in range(9)}):
            assert (await dispatcher.decide(p,r,approval=invalid))["reason"]=="UNEXPECTED_APPROVAL"
        assert (await dispatcher.decide(p,r))["allowed"]
    asyncio.run(check())

@pytest.mark.parametrize("batch",[1,4])
def test_batched_dispatch_uses_fresh_clock_per_request(setup,batch):
    import asyncio
    from veriops.approval_dispatch import ApprovalDispatcher
    fw,p,r,sign=setup
    one=replace(r,records=3)
    two=replace(one,request_id="two")
    a,s=sign(one)
    b,t=sign(two,approval_id="a2")
    async def check():
        clock=iter([199,200])
        dispatcher=ApprovalDispatcher(fw,lambda:next(clock),max_batch=batch)
        first,second=await asyncio.gather(dispatcher.decide(p,one,approval=a,signature=s),
                                        dispatcher.decide(p,two,approval=b,signature=t))
        assert first["allowed"]
        assert second["reason"]=="APPROVAL_REQUIRED"
    asyncio.run(check())
