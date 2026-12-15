"""Actual bounded in-process HTTP boundary measurements on synthetic requests.

This is not a deployed gateway or a production workload. No external network,
real tool calls, credentials, data stores, or production acceptance claims.
"""
import asyncio
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from functools import partial
import json
import os
from pathlib import Path
import subprocess
from time import perf_counter_ns

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.requests import Request as HTTPRequest
from starlette.responses import JSONResponse
from starlette.routing import Route

from veriops.agentic_shield import AgentFirewall, Principal, Request, request_digest
from veriops.approval_dispatch import ApprovalDispatcher
from veriops.runtime_contracts import (AgentToolPolicy, EvidenceArtifact, PolicyDocument,
    RuntimeFinding, RuntimeScope, SignedPolicy, ToolPermission, TrustedSigner,
    VirtualPatchRule, canonical, signing_bytes)
from veriops.virtual_patch_engine import PatchState, activate, simulate
from veriops.assurance_models import digest

ROOT = Path(__file__).resolve().parents[1]
NOW = 150
PATHS = ("ordinary", "signed_approval", "denied")


def _git(*args):
    return subprocess.check_output(["git", "-C", str(ROOT), *args],
                                   text=True, timeout=10).strip()


def fixture(revision, executor=None, *, split_fast_path=False, cooperative=False, batch=4):
    # Ephemeral keys are intentionally synthetic and never persisted.
    policy_key, approval_key, patch_key = (Ed25519PrivateKey.generate() for _ in range(3))
    pub = lambda key: key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    scope = RuntimeScope(revision=revision, deployment_id="synthetic", service_id="orders", tenant_id="qa")
    principal = Principal("qa", "fixture-user", "qa")
    def signed(key, purpose, policy_id, payload):
        signer = TrustedSigner(key_id=policy_id, public_key_hex=pub(key).hex(), purpose=purpose,
                               deployment_id=scope.deployment_id, service_id=scope.service_id,
                               tenant_id=scope.tenant_id)
        doc = PolicyDocument(key_id=policy_id, policy_id=policy_id, generation=1,
                             issued_at=100, expires_at=1000, scope=scope, payload=payload)
        message = signing_bytes(doc)
        raw = SignedPolicy(document=doc, document_sha256=sha256(message).hexdigest(),
                           signature_hex=key.sign(message).hex()).model_dump_json().encode()
        return raw, signer
    tool = ToolPermission(role="qa", tool="fixture", max_records=10, max_amount_minor=0,
                          approval_over_records=2, approval_over_amount_minor=0)
    raw, signer = signed(policy_key, "agent_tool_policy", "agent", AgentToolPolicy(permissions=(tool,)))
    firewall = AgentFirewall(raw, signer=signer, scope=scope, policy_id="agent", minimum_generation=1,
                             now=NOW, approval_key=pub(approval_key), approval_issuer="fixture-reviewer")
    dispatcher = ApprovalDispatcher(firewall,lambda:NOW,max_pending=32,max_batch=batch) if cooperative else None
    evidence = EvidenceArtifact(kind="HTTPAttackReplay", artifact_sha256="b"*64,
                                probe_id="synthetic", revision=revision)
    draft = RuntimeFinding.model_construct(scope=scope, finding_id="0"*64, rule_id="fixture",
        severity="HIGH", confidence="DETERMINISTIC", evidence=(evidence,))
    finding = RuntimeFinding.model_validate({**draft.model_dump(),
        "finding_id":sha256(canonical(draft.model_dump(mode="json", exclude={"finding_id"}))).hexdigest()})
    rule = VirtualPatchRule(finding_id=finding.finding_id, evidence_sha256=evidence.artifact_sha256,
                            method="POST", route="/blocked")
    patch_raw, patch_signer = signed(patch_key, "virtual_patch", "patch", rule)
    patch = activate(PatchState(scope, "patch"), patch_raw, signer=patch_signer,
                     reviewed_finding=finding, reviewed_replay_sha256=evidence.artifact_sha256,
                     expected_generation=0, now=NOW)
    def wire(index, path):
        req = Request("req-"+str(index), "fixture", "qa", principal.user_id,
                      3 if path=="signed_approval" else 1, 0, "c"*64)
        body = {"request_id":req.request_id, "records":req.records, "tenant_id":req.tenant_id}
        if path == "signed_approval":
            approval = {"version":1,"issuer":"fixture-reviewer","approval_id":"a-"+str(index),
                        "approver_id":"fixture-reviewer-user","policy_sha256":sha256(raw).hexdigest(),
                        "request_sha256":request_digest(principal,req),"issued_at":140,"expires_at":200}
            body.update(approval=approval, signature=approval_key.sign(
                b"VeriOps/agent-approval/v1\x00"+canonical(approval)).hex())
        elif path == "denied" and index%2:
            body["tenant_id"]="other-tenant"
        route = "/blocked" if path=="denied" and index%2==0 else "/fixture"
        expected = "PATCH_DENIED" if route=="/blocked" else "TENANT_OR_SUBJECT_MISMATCH" if path=="denied" else "AUTHORIZED_DECISION"
        return route,body,expected

    async def handle(http: HTTPRequest):
        try:
            body = await http.json()
            if type(body) is not dict or set(body) not in ({"request_id","records","tenant_id"},
                    {"request_id","records","tenant_id","approval","signature"}):
                return JSONResponse({"reason":"INVALID_FIXTURE"},status_code=400)
            # Principal is fixed synthetic server context, not client identity.
            req = Request(body["request_id"],"fixture",body["tenant_id"],principal.user_id,
                          body["records"],0,"c"*64)
            decision = simulate(patch,scope=scope,method=http.method,route=http.url.path,now=NOW)
            if decision != "NO_MATCH":
                return JSONResponse({"reason":"PATCH_DENIED"},status_code=403)
            kwargs = {"approval":body["approval"],"signature":bytes.fromhex(body["signature"])} if "approval" in body else {}
            decision_call = partial(firewall.decide, principal, req, now=NOW, **kwargs)
            if dispatcher is not None:
                result = await dispatcher.decide(principal,req,**kwargs) if kwargs else decision_call()
            elif split_fast_path and not kwargs:
                # Only the bounded local decision, never external tool calls.
                # AgentFirewall still verifies scope, limits, expiry and replay.
                # Requests carrying approvals use the dedicated crypto executor.
                result = decision_call()
            elif executor is None:
                result = await run_in_threadpool(decision_call)
            else:
                result = await asyncio.get_running_loop().run_in_executor(executor, decision_call)
            return JSONResponse({"reason":result["reason"]},status_code=200 if result["allowed"] else 403)
        except (ValueError,TypeError,KeyError):
            return JSONResponse({"reason":"INVALID_FIXTURE"},status_code=400)
    return Starlette(routes=[Route("/fixture",handle,methods=["POST"]),Route("/blocked",handle,methods=["POST"])]),wire


async def benchmark(revision, *, samples_per_path=1000, concurrency=8, executor=None, split_fast_path=False, cooperative=False, paths=PATHS, batch=4):
    if paths not in (PATHS,("signed_approval",)):
        raise ValueError("Unsupported workload")
    if type(samples_per_path) is not int or not 1<=samples_per_path<=2000:
        raise ValueError("Sample budget")
    if type(concurrency) is not int or not 1<=concurrency<=32:
        raise ValueError("Concurrency budget")
    app,wire=fixture(revision,executor,split_fast_path=split_fast_path,cooperative=cooperative,batch=batch)
    cases=[(path,*wire(i*len(paths)+j,path)) for i in range(samples_per_path) for j,path in enumerate(paths)]
    sem=asyncio.Semaphore(concurrency)
    rows={p:[] for p in paths}
    in_flight=peak_in_flight=0
    run_start=perf_counter_ns()
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                 base_url="http://synthetic.invalid",trust_env=False) as client:
        async def sample(case):
            path,route,body,expected=case
            nonlocal in_flight,peak_in_flight
            async with sem:
                in_flight+=1
                peak_in_flight=max(peak_in_flight,in_flight)
                start=perf_counter_ns()
                try:
                    response=await client.post(route,json=body)
                    observed=response.json().get("reason")
                    elapsed=perf_counter_ns()-start
                    ok=observed==expected and response.status_code==(403 if path=="denied" else 200)
                    return path,{"elapsed_ns":elapsed,"expected_outcome_observed":ok,
                                 "observed_reason":observed,"status":response.status_code}
                finally:
                    in_flight-=1
        # Closed-loop workload: exactly the configured number of request
        # producers, without thousands of pending asyncio tasks competing
        # with actual HTTP response processing. Both executors use it.
        pending=iter(cases)
        async def worker():
            for case in pending:
                path,row=await sample(case)
                rows[path].append(row)
        await asyncio.gather(*(worker() for _ in range(concurrency)))
    wall_ns=perf_counter_ns()-run_start
    stats={}
    for path,items in rows.items():
        times=sorted(r["elapsed_ns"] for r in items)
        stats[path]={"samples":len(times),"p99_ns":times[(99*len(times)+99)//100-1],
                     "unexpected_outcomes":sum(not r["expected_outcome_observed"] for r in items),
                     "observed_reasons":dict(Counter(r["observed_reason"] for r in items))}
    result={"revision":revision,"boundary":"in_process_asgi_synthetic_http",
            "concurrency_limit":concurrency,"peak_in_flight":peak_in_flight,
            "approval_batch":batch if cooperative else None,"load_model":"closed_loop_fixed_workers","wall_ns":wall_ns,
            "requests_per_second":len(cases)*1e9/wall_ns,
            "executor":"bounded_cooperative_approval" if cooperative else "split_fast_path" if split_fast_path else "dedicated_thread_pool" if executor is not None else "starlette_thread_pool",
            "samples":rows,"stats":stats,
            "functional_gate":all(v["unexpected_outcomes"]==0 for v in stats.values()),
            "synthetic_p99_under_5ms":peak_in_flight==concurrency and all(v["p99_ns"]<5_000_000 for v in stats.values()),
            "production_approved":False,
            "coverage":"Actual in-process ASGI request serialization, patch decision, agent authorization and signed approval checks; no network, durable ledger, deployed gateway, tool execution, image identity or representative production workload."}
    return {**result,"artifact_sha256":digest(result)}


def main():
    revision=_git("rev-parse","HEAD")
    if os.environ.get("GITHUB_SHA",revision)!=revision:
        raise SystemExit("Revision mismatch")
    if _git("status","--porcelain","--untracked-files=no"):
        raise SystemExit("Tracked changes present")
    baseline=asyncio.run(benchmark(revision))
    with ThreadPoolExecutor(max_workers=8,thread_name_prefix="veriops-fixture") as pool:
        candidate=asyncio.run(benchmark(revision,executor=pool))
    with ThreadPoolExecutor(max_workers=8,thread_name_prefix="veriops-approval") as pool:
        split=asyncio.run(benchmark(revision,executor=pool,split_fast_path=True))
    # Compare a smaller approval executor without skipping signatures, replay,
    # scope checks or changing the closed-loop request workload.
    with ThreadPoolExecutor(max_workers=2,thread_name_prefix="veriops-approval-bounded") as pool:
        bounded=asyncio.run(benchmark(revision,executor=pool,split_fast_path=True))
    cooperative_single=asyncio.run(benchmark(revision,cooperative=True,batch=1))
    cooperative=asyncio.run(benchmark(revision,cooperative=True,batch=4))
    with ThreadPoolExecutor(max_workers=2,thread_name_prefix="veriops-approval-burst") as pool:
        burst_baseline=asyncio.run(benchmark(revision,executor=pool,split_fast_path=True,paths=("signed_approval",)))
    burst_cooperative=asyncio.run(benchmark(revision,cooperative=True,paths=("signed_approval",)))
    result={**split,"signed_only_baseline":burst_baseline,"signed_only_cooperative":burst_cooperative,"cooperative_single":cooperative_single,"cooperative_approval":cooperative,"baseline":baseline,"dedicated_pool":candidate,"bounded_approval_pool":bounded,"comparison_scope":"Same closed-loop workload and concurrency limit; separate synthetic runs, not comparable to the prior queued-task load generator or statistical production proof.",
            "functional_gate":baseline["functional_gate"] and candidate["functional_gate"] and split["functional_gate"] and bounded["functional_gate"] and cooperative_single["functional_gate"] and cooperative["functional_gate"] and burst_baseline["functional_gate"] and burst_cooperative["functional_gate"]}
    # Bind the exact source tree, not an invented image identity.
    result.pop("artifact_sha256")
    result["source_tree"]=_git("rev-parse","HEAD^{tree}")
    result["workload_sha256"]=sha256(Path(__file__).read_bytes()).hexdigest()
    result["artifact_sha256"]=digest(result)
    print(json.dumps(result,sort_keys=True))
    return 0 if result["functional_gate"] else 1


if __name__=="__main__":
    raise SystemExit(main())
