"""Bounded cooperative dispatcher for local, CPU-only authorization decisions.

No approval caching, external execution, or durable grant. Use one dispatcher
per trusted event loop; each decision still goes through AgentFirewall.decide.
The clock must be supplied by the authenticated server adapter. Queued time
counts towards approval expiry. Overload is an explicit unavailable result,
not an authorization. Never put network or blocking I/O in this queue.
"""
import asyncio
from collections import deque
from time import perf_counter_ns
from .agentic_shield import AgentFirewall

class ApprovalDispatchBusy(RuntimeError):
    pass

class ApprovalDispatcher:
    def __init__(self,firewall,clock,*,max_pending=32,max_batch=4):
        if type(firewall) is not AgentFirewall or not callable(clock):
            raise ValueError("Trusted firewall and clock required.")
        if type(max_pending) is not int or not 1<=max_pending<=128:
            raise ValueError("Invalid decision queue budget.")
        if type(max_batch) is not int or not 1<=max_batch<=4:
            raise ValueError("Invalid decision batch budget.")
        self._max_batch=max_batch
        self._firewall=firewall
        self._clock=clock
        self._max_pending=max_pending
        self._loop=asyncio.get_running_loop()
        self._pending=deque()
        self._scheduled=False

    async def decide(self,principal,request,*,approval=None,signature=None):
        if asyncio.get_running_loop() is not self._loop:
            raise RuntimeError("Dispatcher belongs to another event loop.")
        if len(self._pending)>=self._max_pending:
            raise ApprovalDispatchBusy("Local authorization queue full.")
        # A valid approval consists entirely of immutable scalar values. Copy
        # only its bounded envelope before enqueueing; malformed values fail
        # the same existing firewall validation without being normalized.
        if type(approval) is dict:
            approval=dict(approval) if len(approval)==8 else ()
        future=self._loop.create_future()
        self._pending.append((future,principal,request,approval,signature))
        if not self._scheduled:
            self._scheduled=True
            self._loop.call_soon(self._drain_batch)
        return await future

    def _drain_batch(self):
        # At most four decisions and a soft 500us CPU budget per callback.
        # A single verification may exceed the budget; never interrupt it.
        deadline=perf_counter_ns()+500_000
        try:
            for i in range(self._max_batch):
                if not self._pending or (i and perf_counter_ns()>=deadline):break
                future,p,r,a,s=self._pending.popleft()
                if not future.cancelled():
                    try:
                        result=self._firewall.decide(p,r,now=self._clock(),approval=a,signature=s)
                    except Exception as exc:
                        future.set_exception(exc)
                    else:
                        future.set_result(result)
        finally:
            if self._pending:
                self._loop.call_soon(self._drain_batch)
            else:
                self._scheduled=False
