import pytest
from veriops.enterprise_ingress import Admission,IngressLimits

def test_bounded_admission_refill_and_identity_capacity():
    now=[0.]
    a=Admission(clock=lambda:now[0],global_read=100,actor_read=2,capacity=2)
    assert a.allow(b'a','read') and a.allow(b'a','read')
    assert not a.allow(b'a','read')
    assert a.allow(b'b','read')
    assert not a.allow(b'c','read')
    now[0]=121
    assert a.allow(b'c','read')
    assert len(a.actors)==1

def test_ingress_rejects_oversized_and_invalid_body():
    import asyncio
    async def inner(scope,receive,send):
        msg=await receive()
        await send({"type":"http.response.start","status":200,"headers":[]})
        await send({"type":"http.response.body","body":msg["body"]})
    async def request(headers,chunks):
        messages=iter({"type":"http.request","body":chunk,"more_body":i<len(chunks)-1} for i,chunk in enumerate(chunks))
        results=[]
        async def receive():return next(messages)
        async def send(msg):results.append(msg)
        await IngressLimits(inner,max_body=4)({"type":"http","path":"/v1/test","method":"POST","headers":headers},receive,send)
        return results[0]["status"],results[-1]["body"]
    assert asyncio.run(request([], [b'ab',b'cd']))==(200,b'abcd')
    assert asyncio.run(request([], [b'ab',b'cde']))[0]==413
    assert asyncio.run(request([(b'content-length',b'5')],[b'']))[0]==413
    assert asyncio.run(request([(b'content-length',b'2')],[b'a']))[0]==400
    assert asyncio.run(request([(b'authorization',b'a'),(b'authorization',b'b')],[b'a']))[0]==400

def test_body_timeout_and_concurrency_release():
    import asyncio
    async def scenario():
        async def inner(scope,receive,send):
            raise AssertionError("No incomplete body should reach the app.")
        app=IngressLimits(inner,body_seconds=.01,max_inflight=1)
        scope={"type":"http","path":"/v1/test","method":"POST","headers":[]}
        async def receive():
            await asyncio.sleep(1)
            return {"type":"http.request","body":b"x"}
        results=[]
        async def send(msg):results.append(msg)
        await app(scope,receive,send)
        assert results[0]["status"]==408 and app.inflight==0
    asyncio.run(scenario())


@pytest.mark.parametrize("method", ["GET", "HEAD", "OPTIONS", "POST"])
def test_all_methods_enforce_body_bounds_and_framing(method):
    import asyncio
    async def request(headers, chunks):
        calls=[]; results=[]
        async def inner(scope,receive,send):
            calls.append(await receive())
            await send({"type":"http.response.start","status":200,"headers":[]})
            await send({"type":"http.response.body","body":b""})
        messages=iter({"type":"http.request","body":chunk,"more_body":i<len(chunks)-1}
                      for i,chunk in enumerate(chunks))
        async def receive():return next(messages)
        async def send(msg):results.append(msg)
        app=IngressLimits(inner,max_body=4)
        await app({"type":"http","path":"/v1/test","method":method,"headers":headers},receive,send)
        assert app.inflight==0
        return results[0]["status"], calls
    assert asyncio.run(request([], [b""]))[0]==200
    assert asyncio.run(request([], [b"ab",b"cde"]))==(413,[])
    assert asyncio.run(request([(b"content-length",b"2")],[b"a"]))==(400,[])
    assert asyncio.run(request([(b"content-length",b"1"),(b"transfer-encoding",b"chunked")],[b"a"]))==(400,[])

@pytest.mark.parametrize("method", ["GET", "HEAD", "OPTIONS", "POST"])
def test_all_methods_enforce_body_deadline(method):
    import asyncio
    async def scenario():
        async def inner(*args):
            raise AssertionError("Incomplete body must not reach application")
        async def receive():
            await asyncio.sleep(1)
        responses=[]
        async def send(message):responses.append(message)
        app=IngressLimits(inner,body_seconds=.001)
        await app({"type":"http","path":"/v1/test","method":method,"headers":[]},receive,send)
        assert responses[0]["status"]==408
        assert app.inflight==0
    asyncio.run(scenario())
