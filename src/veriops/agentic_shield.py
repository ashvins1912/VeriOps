"""Offline agent authorization evaluator. No tool invocation or vector DB access.

Identity, normalized resource selectors and request cost must be supplied by
trusted adapters, not an LLM. The process-local replay ledger is not a durable
or distributed transactional execution grant.
"""
from __future__ import annotations
from dataclasses import dataclass
from hashlib import sha256
import re
from threading import Lock
from typing import Literal
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from .runtime_contracts import (
    AgentToolPolicy, RuntimeScope, TrustedSigner, canonical, verify_signed_policy,
)
IDENT=re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,95}")
HASH=re.compile(r"[a-f0-9]{64}")
MAX_INT=2**53-1
MAX_LEDGER=10000
APPROVAL_LIFETIME=300

def _id(x):return type(x) is str and IDENT.fullmatch(x) is not None
def _int(x):return type(x) is int and 0<=x<=MAX_INT

@dataclass(frozen=True)
class Principal:
    # Construct from authenticated server context only.
    tenant_id:str
    user_id:str
    role:str

@dataclass(frozen=True)
class Request:
    request_id:str
    tool:str
    tenant_id:str
    user_id:str
    records:int
    amount_minor:int
    arguments_sha256:str
    kind:Literal["tool","rag"]="tool"
    # Normalized exact equality predicates from a trusted query adapter.
    filters:tuple[tuple[str,str],...]=()

def request_digest(p:Principal,r:Request)->str:
    body={"principal":{"tenant_id":p.tenant_id,"user_id":p.user_id,"role":p.role},
          "request":{"request_id":r.request_id,"tool":r.tool,"tenant_id":r.tenant_id,"user_id":r.user_id,
                     "records":r.records,"amount_minor":r.amount_minor,"arguments_sha256":r.arguments_sha256,
                     "kind":r.kind,"filters":[list(pair) for pair in r.filters]}}
    return sha256(canonical(body)).hexdigest()

class AgentFirewall:
    def __init__(self,raw:bytes,*,signer:TrustedSigner,scope:RuntimeScope,policy_id:str,
                 minimum_generation:int,now:int,approval_key:bytes,approval_issuer:str,
                 rag_tools:tuple[str,...]=()):
        doc=verify_signed_policy(raw,signer=signer,expected_scope=scope,expected_policy_id=policy_id,
                                 expected_purpose="agent_tool_policy",minimum_generation=minimum_generation,now=now)
        if not isinstance(doc.payload,AgentToolPolicy) or type(approval_key) is not bytes or len(approval_key)!=32 or approval_key.hex()==signer.public_key_hex or not _id(approval_issuer):
            raise ValueError("Independent approval trust required.")
        self._doc=doc
        self._policy_hash=sha256(raw).hexdigest()
        self._permissions={(p.role,p.tool):p for p in doc.payload.permissions}
        if type(rag_tools) is not tuple or len(rag_tools)>256 or not all(_id(v) for v in rag_tools) or len(set(rag_tools))!=len(rag_tools) or not set(rag_tools)<={p.tool for p in doc.payload.permissions}:
            raise ValueError("Trusted RAG tool registry required.")
        self._rag_tools=frozenset(rag_tools)
        self._approval_key=Ed25519PublicKey.from_public_bytes(approval_key)
        self._issuer=approval_issuer
        self._lock=Lock()
        self._used_requests=set()
        self._used_approvals=set()
        self._last_now=now

    def _approval(self,approval,signature,p,request_sha256,now):
        fields={"version","issuer","approval_id","approver_id","policy_sha256","request_sha256","issued_at","expires_at"}
        if type(approval) is not dict or set(approval)!=fields or type(signature) is not bytes or len(signature)!=64:return None
        approval=dict(approval)
        if type(approval["version"]) is not int or approval["version"]!=1 or type(approval["issuer"]) is not str or approval["issuer"]!=self._issuer:return None
        if not _id(approval["approval_id"]) or not _id(approval["approver_id"]) or approval["approver_id"]==p.user_id:return None
        start,end=approval["issued_at"],approval["expires_at"]
        if not _int(start) or not _int(end) or not 0<end-start<=APPROVAL_LIFETIME or not start<=now<end:return None
        if type(approval["policy_sha256"]) is not str or type(approval["request_sha256"]) is not str or approval["policy_sha256"]!=self._policy_hash or approval["request_sha256"]!=request_sha256:return None
        try:self._approval_key.verify(signature,b"VeriOps/agent-approval/v1\x00"+canonical(approval))
        except (InvalidSignature,ValueError,TypeError):return None
        return approval["approval_id"]

    def decide(self,p:Principal,r:Request,*,now:int,approval=None,signature=None)->dict:
        """Return a decision receipt. Does not call any tool or reserve funds.

        The adapter must atomically bind the actual execution to the approved
        argument digest and enforce cumulative quotas and durable replay
        protection independently; limits here are per invocation.
        """
        def result(reason,allowed=False):
            return {"allowed":allowed,"reason":reason,"policy_sha256":self._policy_hash,
                    "policy_generation":self._doc.generation,"production_approved":False}
        if type(p) is not Principal or type(r) is not Request or not _int(now):return result("INVALID_CONTEXT")
        if not all(_id(v) for v in (p.tenant_id,p.user_id,p.role,r.request_id,r.tool,r.tenant_id,r.user_id)) or not _int(r.records) or not _int(r.amount_minor) or type(r.arguments_sha256) is not str or not HASH.fullmatch(r.arguments_sha256) or type(r.kind) is not str or r.kind not in {"tool","rag"}:return result("INVALID_CONTEXT")
        if p.tenant_id!=self._doc.scope.tenant_id or r.tenant_id!=p.tenant_id or r.user_id!=p.user_id:return result("TENANT_OR_SUBJECT_MISMATCH")
        # Observe authenticated adapter time even when a request is expired,
        # denied by a hard limit, or lacks approval. A later rollback must
        # never reopen a policy already observed to be expired.
        with self._lock:
            if now<self._last_now:return result("CLOCK_ROLLBACK")
            self._last_now=now
        if type(r.filters) is not tuple or len(r.filters)>2 or any(type(pair) is not tuple or len(pair)!=2 or not all(type(v) is str and len(v)<=96 for v in pair) for pair in r.filters):return result("INVALID_FILTER")
        if (r.kind=="rag")!=(r.tool in self._rag_tools):return result("TOOL_KIND_MISMATCH")
        if r.kind=="rag":
            if len(r.filters)!=2 or dict(r.filters)!={"tenant_id":p.tenant_id,"user_id":p.user_id} or r.amount_minor!=0:return result("RAG_SCOPE_REQUIRED")
        elif r.filters:return result("UNEXPECTED_FILTER")
        permission=self._permissions.get((p.role,r.tool))
        if permission is None:return result("TOOL_DENIED")
        if not self._doc.issued_at<=now<self._doc.expires_at:return result("POLICY_EXPIRED")
        if r.records>permission.max_records or r.amount_minor>permission.max_amount_minor:return result("HARD_LIMIT")
        needs=r.records>permission.approval_over_records or r.amount_minor>permission.approval_over_amount_minor
        aid=None
        bound_digest=None
        if needs:
            bound_digest=request_digest(p,r)
            aid=self._approval(approval,signature,p,bound_digest,now)
            if aid is None:return result("APPROVAL_REQUIRED")
        elif approval is not None or signature is not None:return result("UNEXPECTED_APPROVAL")
        with self._lock:
            if now<self._last_now:return result("CLOCK_ROLLBACK")
            self._last_now=now
            if r.request_id in self._used_requests or aid is not None and aid in self._used_approvals:return result("REPLAY")
            if len(self._used_requests)>=MAX_LEDGER:return result("REPLAY_LEDGER_FULL")
            self._used_requests.add(r.request_id)
            if aid is not None:self._used_approvals.add(aid)
        return {**result("AUTHORIZED_DECISION",True),"request_sha256":bound_digest if bound_digest is not None else request_digest(p,r),"approval_id":aid}
