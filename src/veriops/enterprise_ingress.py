"""Bounded per-process ingress protection, not a distributed gateway quota."""
from collections import OrderedDict
import asyncio
import hashlib
import threading
import time
from starlette.responses import JSONResponse

class Admission:
    def __init__(self,clock=time.monotonic,global_read=6000,global_write=600,actor_read=600,actor_write=120,capacity=4096):
        self.clock=clock;self.capacity=capacity
        self.global_limits={"read":global_read,"write":global_write}
        self.actor_limits={"read":actor_read,"write":actor_write}
        self.global_buckets={};self.actors=OrderedDict();self.lock=threading.Lock()

    @staticmethod
    def consume(bucket,kind,cap,now):
        tokens,last=bucket.get(kind,(cap,now))
        tokens=min(cap,tokens+max(0,now-last)*cap/60)
        allowed=tokens>=1
        bucket[kind]=(tokens-int(allowed),now)
        return allowed

    def allow(self,key,kind):
        now=self.clock()
        with self.lock:
            if not self.consume(self.global_buckets,kind,self.global_limits[kind],now):return False
            while self.actors and now-next(iter(self.actors.values()))[0]>=120:
                self.actors.popitem(last=False)
            entry=self.actors.get(key)
            if entry is None and len(self.actors)>=self.capacity:return False
            bucket=entry[1] if entry else {}
            self.actors[key]=(now,bucket);self.actors.move_to_end(key)
            return self.consume(bucket,kind,self.actor_limits[kind],now)

class IngressLimits:
    def __init__(self,app,max_body=1024*1024,admission=None,body_seconds=15,max_inflight=64):
        self.app=app;self.max_body=max_body;self.admission=admission or Admission()
        self.body_seconds=body_seconds;self.max_inflight=max_inflight;self.inflight=0

    async def __call__(self,scope,receive,send):
        if scope["type"]!="http" or not scope.get("path","").startswith("/v1/"):
            return await self.app(scope,receive,send)
        async def reject(code,detail):
            headers={"Cache-Control":"no-store","X-Content-Type-Options":"nosniff","X-Frame-Options":"DENY","Referrer-Policy":"no-referrer"}
            if code==429:headers["Retry-After"]="60"
            await JSONResponse({"detail":detail},status_code=code,headers=headers)(scope,receive,send)
        headers=scope.get("headers",[])
        auth=[v for k,v in headers if k.lower()==b"authorization"]
        if len(auth)>1 or any(len(v)>8200 for v in auth):return await reject(400,"Invalid authorization header.")
        kind="read" if scope["method"] in {"GET","HEAD","OPTIONS"} else "write"
        # Do not retain bearer values or allow unbounded per-credential state.
        key=hashlib.sha256(auth[0] if auth else b"anonymous").digest()
        if not self.admission.allow(key,kind):return await reject(429,"Request admission limit reached. Retry later.")
        # Per ASGI worker/event loop, no unbounded body buffers or queued waits.
        if self.inflight>=self.max_inflight:return await reject(429,"Concurrent request limit reached.")
        self.inflight+=1
        try:
            await self.handle(scope,receive,send,headers,reject)
        finally:self.inflight-=1

    async def handle(self,scope,receive,send,headers,reject):
        lengths=[v for k,v in headers if k.lower()==b"content-length"]
        if len(lengths)>1 or any(not v.isdigit() or len(v)>12 for v in lengths):
            return await reject(400,"Invalid content length.")
        if lengths and int(lengths[0])>self.max_body:return await reject(413,"Request body exceeds limit.")
        # Every HTTP method has a bounded body and deadline, including GET/HEAD/OPTIONS.
        # Reject ambiguous framing when the ASGI server exposes both headers.
        if lengths and any(k.lower()==b"transfer-encoding" for k,v in headers):
            return await reject(400,"Conflicting request framing.")
        body=bytearray()
        try:
            async with asyncio.timeout(self.body_seconds):
                while True:
                    message=await receive()
                    if message["type"]=="http.disconnect":return
                    if message["type"]!="http.request":return await reject(400,"Invalid request body.")
                    chunk=message.get("body",b"")
                    if len(body)+len(chunk)>self.max_body:return await reject(413,"Request body exceeds limit.")
                    body.extend(chunk)
                    if not message.get("more_body",False):break
        except TimeoutError:
            return await reject(408,"Request body deadline exceeded.")
        if lengths and int(lengths[0])!=len(body):return await reject(400,"Invalid content length.")
        consumed=False
        async def replay():
            nonlocal consumed
            if consumed:return await receive()
            consumed=True
            return {"type":"http.request","body":bytes(body),"more_body":False}
        await self.app(scope,replay,send)
