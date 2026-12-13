# VeriOps enterprise SaaS — product requirements and delivery roadmap

**Status:** target design and incremental implementation. This document is not a production certification. Current release gates are the GitHub checks for the relevant commit plus explicit external-environment evidence.

## 1. Product mission and business analysis

VeriOps is a verification-first engineering control plane. Its value proposition is reducing the time between a reproducible defect and a reviewed, regression-tested remediation, while maintaining a complete chain of evidence. It is not a replacement for security review, compliance certification, or human ownership of high-impact changes.

### Personas and outcomes

| Persona | Job to be done | Acceptance outcome |
|---|---|---|
| Developer | Find and reproduce defects before merge | IDE/PR result references a real revision, source location and actionable evidence |
| Security engineer | Prioritize confirmed security defects | Separate static leads, reproduced vulnerabilities and verified remediation; retain policy exceptions |
| QA engineer | Verify behavior across existing and new tests | Exact RED failures; complete GREEN suite; reproducible test commands and evidence |
| Platform administrator | Connect repositories and operate a tenant | Least-privilege identities, isolated tenant data, revocable integration credentials |
| Engineering manager | Improve time-to-remediation without regressions | Auditable acceptance/rejection, cycle time, cost, and regression metrics |
| AI agent | Request a bounded engineering task | Versioned REST/MCP tool contracts, explicit scopes and approval requirements |

In scope: source discovery, threat analysis, reproducible testing, evidence-backed remediation, PR review, approved PR creation, tenant management, API/IDE/agent interfaces. Out of scope for the initial enterprise foundation: autonomous direct production writes, unconditional auto-merge, compliance guarantees, untrusted code execution on shared control-plane hosts, and commercial billing before a safe core exists.

### Prioritized business requirements

| ID | Priority | Requirement and measurable acceptance criteria | Foundation |
|---|---|---|---|
| BR-01 | P0 | Clean install contains zero seeded projects, runs or fabricated findings; all records have actual tenant/repository/revision lineage | Implemented, QA gate |
| BR-02 | P0 | Identity determines tenant server-side; cross-tenant list/read/run requests disclose no objects; viewers cannot submit work | API-key role gate and scoped SQL; OIDC/RLS pending |
| BR-03 | P0 | Ingest authorized GitHub PR events, validate raw-body signature and map installation/repository to exactly one tenant; duplicates produce one run | Implemented ingress; App provisioning/fetch/check publication pending |
| BR-04 | P0 | Restart-independent queue, atomic claim, bounded retries, stale-lease fencing, terminal error, revision-pinned evidence | PostgreSQL queue foundation |
| BR-05 | P0 | Every finding has provenance; do not treat heuristic/static output as exploitability proof | Discovery foundation; versioned rules and cross-language semantic analyzers pending |
| BR-06 | P0 | No verified candidate without deterministic RED, clean worktree, source-only diff, full GREEN and evidence digest | Existing local engine; secure worker integration pending |
| BR-07 | P0 | Untrusted test/build code cannot access control-plane DB, credentials, other tenants or arbitrary networks | Release blocker: dedicated sandbox data plane |
| BR-08 | P0 | Agent does not disclose source without tenant policy/consent, cannot bypass approval, and obeys budget and iteration limits | Local proposals; enterprise orchestration pending |
| BR-09 | P0 | Every externally visible finding, patch and publication is revision-bound and auditable | Scan evidence/trail foundation; signed immutable artifact storage pending |
| BR-10 | P1 | Web, REST, IDE and MCP clients return same authorized run IDs/results | REST/dashboard, MCP stdio and VS Code source connector |
| BR-11 | P1 | PR reviews are diff-aware, deduplicated, publish native check results, stale commits cannot block or heal new revisions | Ingress/CI report client; native check publisher pending |
| BR-12 | P1 | ACP agent supports standard negotiated session lifecycle, progress, cancellation and permission requests | Design only; official conformance tests required |
| BR-13 | P1 | Tenant administrator can manage members, policies, API keys, quotas, provider options, retention, and audit export | CLI key/project provisioning; product UX pending |
| BR-14 | P1 | QA, staging and prod environments are independently provisioned; migration, rollback, recovery and security tests required before promotion | QA manifest and CI gate; hosted environments pending |
| BR-15 | P2 | Meter usage transparently; plan limits, billing, enterprise contracts and data residency policies | Design only |

## 2. Architecture decisions

**ADR-001: modular control plane + independent data-plane workers.** Keep a single versioned domain API and state machine, not one business engine per integration. Deploy API and workers separately. A PostgreSQL-backed queue is appropriate for the foundation; migrate to a dedicated workflow engine or message broker only when measured throughput, workflow complexity, or recovery requirements justify it. Use a transactional outbox for external effects. Avoid distributed transactions.

**ADR-002: tenant identity is a server-side principal.** Never trust tenant IDs from request bodies. Service keys are random, hashed and scoped. Production requires OIDC/SAML federation, short-lived workload credentials, project permissions, centralized authorization, PostgreSQL RLS with non-owner application roles, and least-privilege database users. API-key tenant scoping is not a replacement for RLS.

**ADR-003: control plane does not execute customer code.** Current enterprise worker reads committed Git blobs only. The local trusted recipe engine remains a development utility. A future worker launches one ephemeral sandbox per job with resource ceilings, read-only base image, scratch filesystem, no shared host socket, no control-plane secrets, deny-by-default egress and explicit artifact ingress/egress. Prefer a microVM or hardened container runtime based on the threat model; normal worktrees are not sandboxes.

**ADR-004: immutable revisions and evidence.** Pin Git SHA, policy revision, toolchain image digest, ruleset, provider/model and prompt version, test IDs and artifact digests. Preserve a baseline and an isolated candidate. Never label a proposed diff verified. On new commits, mark prior PR evidence stale rather than recycling it.

**ADR-005: autonomous within policy.** Only trusted domain operations are exposed to AI. Repository text, PR comments, test output and model outputs are untrusted. Use structured schemas, validation, context selection, source-disclosure policy, network boundaries, cost/iteration caps, explicit stop conditions, risk classification and independent verification. A policy can permit a low-risk verified PR to be opened automatically; auto-merge is disabled by default.

**ADR-006: integrations are adapters.** REST/OpenAPI is the canonical contract. MCP exposes bounded tools over an authenticated API (initial stdio bridge; remote Streamable HTTP plus authorization later). Agent Client Protocol (ACP) is the IDE-to-agent session protocol; it is not interchangeable with MCP. Implement ACP session/cancellation/permission semantics against the selected stable protocol and TCK. IDE commands use the same API. GitHub App uses installation credentials scoped to authorized repositories, not a global personal access token.

## 3. Target system context and trust boundaries

~~~mermaid
flowchart TB
  subgraph clients[External clients / untrusted inputs]
    Web[Web dashboard]
    IDE[VS Code / JetBrains]
    Agent[AI client via MCP / ACP]
    GitHub[GitHub App / PR event]
    CI[CI integrations]
  end
  subgraph control[Control plane / tenant authorization]
    Gateway[API gateway + identity]
    Hooks[Signature verification + replay dedupe]
    Domain[Project registry + policy + finding service]
    Orchestrator[Workflow state machine / outbox]
    Approval[Approval and publication policy]
    DB[(PostgreSQL / RLS)]
  end
  subgraph workers[Isolated data plane / per-job boundary]
    Fetch[Immutable source acquisition]
    Scan[SAST / SCA / data-flow analysis]
    AgentRunner[Bounded AI planner / tool policy]
    Sandbox[Ephemeral RED/GREEN test sandbox]
  end
  subgraph evidence[Evidence plane]
    Artifacts[(Encrypted signed artifacts)]
    Telemetry[OpenTelemetry / alerts]
  end
  Web --> Gateway
  IDE --> Gateway
  Agent --> Gateway
  CI --> Gateway
  GitHub --> Hooks --> Domain
  Gateway --> Domain --> Orchestrator --> DB
  Orchestrator --> Fetch --> Scan --> AgentRunner --> Sandbox
  Sandbox --> Artifacts
  Scan --> Artifacts
  Artifacts --> Approval
  Approval --> GitHub
  Domain --> Telemetry
  Sandbox --> Telemetry
~~~

This is the **target** DFD. In the foundation, the REST layer, signed webhook ingress, PostgreSQL persistence and read-only scan worker are implemented; RLS, external artifact store, sandboxed AI execution, approval engine and native GitHub publication are not deployed.

### Target domain model

Tenant → members/roles, service keys, provider connections, policies and projects. Project → repository connection, revision snapshots, configured build adapters. Revision → audit run. Audit run → findings, reproduction attempts, candidate patches, test results, evidence objects, approval decisions, publication records, usage ledger. Every mutable record includes tenant identity, timestamps, version, status and correlation ID. Evidence has a content digest, retention policy and explicit provenance. Use composite tenant/project foreign keys, unique dedupe keys, optimistic versioning, database transactions and migration scripts. No production seed rows.

### Workflow

~~~mermaid
stateDiagram-v2
    [*] --> Queued
    Queued --> Discovering
    Discovering --> Analyzing
    Analyzing --> Reproducing
    Reproducing --> NeedsReview: cannot reproduce / ambiguous
    Reproducing --> Proposing: exact RED confirmed
    Proposing --> Verifying
    Verifying --> Proposing: bounded retry permitted
    Verifying --> Blocked: gate or budget exhausted
    Verifying --> Verified: all required GREEN gates
    Verified --> AwaitingApproval
    AwaitingApproval --> Published: policy / human approval
    AwaitingApproval --> Rejected
    Published --> [*]
    Blocked --> [*]
    NeedsReview --> [*]
    Rejected --> [*]
~~~

Every transition must be atomic, idempotent and auditable. The current enterprise queue states are queued/running/scanned/blocked; do not conflate scanned with verified. Proposed future transitions must be implemented and tested before they appear as successful statuses.

## 4. Security and failure model

| Threat/failure | Required controls | Release evidence |
|---|---|---|
| Cross-tenant object access | Principal-derived scope, composite FKs, RLS, authorization tests on every object path | Two-tenant adversarial suite, role matrix, external security review |
| Duplicate PR / delivery replay | HMAC over raw body, installation mapping, transactional dedupe, request fingerprint | Concurrent duplicate and invalid-signature tests |
| Worker crash or stale completion | Leases, fencing tokens, retry budgets, heartbeat, cancellation, DLQ | Kill/restart, stale-write and recovery tests |
| Malicious repo/test/build | Read-only scanning; ephemeral execution VM, no host credentials, egress allowlist, time/memory/CPU cap | Escape and exfiltration simulations in QA |
| Prompt injection or invalid patch | Untrusted input, schema validation, allowlisted operations, explicit consent, source-only diffs, independent test execution | Prompt injection and test-tampering adversarial suite |
| Secrets in logs or provider context | Metadata-only logs, redaction, secret scanning, opt-in data policy, tenant-specific provider credentials | Canary credentials must never appear in exported logs or unauthorized provider calls |
| Verification false positive | Exact RED, no build errors/skips, nonempty test suite, test identity preservation, GREEN, artifact digest | Replay and mutation tests |
| Stale PR/head | Pin head SHA, base policy check, fetch authorized objects, verify again if head moves | Stale-head test; status check belongs to exact SHA |
| API/queue denial of service | Rate/size caps, admission control, quota and budget, bounded queue, worker resource limits | Load tests and fairness tests |
| Supply-chain compromise | Lockfiles, dependency scan, SBOM, signed images, pinned actions, provenance | CI artifact and dependency policy |
| Data loss / audit tampering | Encrypted backups, restore drill, append-only evidence, signed attestations, retention | Recovery test and integrity verification |

Secrets are provisioned at runtime, not in repository files or fixtures. QA credentials must be isolated and disposable. Production source data must not be used for test fixtures without an authorized data policy.

## 5. Integration contracts and product UX

- REST: versioned endpoints, OpenAPI schema, scoped authorization, idempotency keys, pagination, error contracts, immutable evidence and correlation identifiers. Foundation endpoints /v1/me, /v1/projects, /v1/runs, /v1/runs/{id}, /v1/events, /v1/webhooks/github.
- MCP: expose list_projects, queue_scan, list_runs and get_evidence using the official SDK; no arbitrary shell or repository paths. Future remote transport authenticates each tenant/client, exposes granular scopes and validates tool arguments.
- IDE: connect endpoint/token in secure storage, select registered commit, queue scan, inspect evidence. Later annotate ranges, compare proposed diffs, request repro/verification, respect workspace trust and cancellation. VS Code development extension first, JetBrains after a stable API.
- PR review: signed inbound webhook, authorized checkout at SHA, diff-aware findings, single check-run/update per revision, optional annotations and SARIF, dedupe. GitHub Actions report client is foundation; GitHub App installation tokens and native check publication are future work. Never execute fork PR code with trusted secrets.
- ACP: negotiate protocol and capabilities; authenticate, create/load session as supported, prompt, progress updates, permissions, cancel, session cleanup. Map to backend workflows; use official conformance suite before claiming compatibility.
- AI providers: pluggable provider interface, tenant secret storage, consent and local/cloud policies, token/cost/latency limits, retries, circuit breaker, structured proposals. No fallback to an unapproved provider.

## 6. Delivery roadmap (gated, not percentage-based)

| Phase | Scope | Exit gate |
|---|---|---|
| P0 Baseline cleanup | Remove runtime sample data; preserve tests; verify existing local engine; generalize domain-specific heuristic rules | Clean empty startup, all regression and browser suites pass |
| P1 Enterprise scan foundation | Tenant scoped API, PostgreSQL state, durable queue, signed PR ingestion, web/MCP/IDE/CI adapters and QA profile | Real QA DB, two-tenant isolation, duplicate/lease tests, actual HTTP and MCP client, browser scan. No claim of production readiness |
| P2 Enterprise identity & GitHub lifecycle | OIDC/SSO, RLS, member/project roles, revocation, GitHub App install and token exchange, authorized fetch, diff-aware review, native check runs | Real staging IdP + test GitHub App, fork and stale-SHA adversarial tests |
| P3 Isolated verification data plane | Per-job sandbox, artifact service, worker provisioning, dependency cache, resource controls, cancellation, signed attestations | Real Java/Node/Python regression execution in sandbox; escape/exfiltration tests; kill/retry/recovery |
| P4 Autonomous remediation | Workflow state machine, planner, test author, fix generator, independent verifier, policy engine, human approval, bounded retries and budgets | Real provider evaluation on held-out authorized repos; no patch escapes failed gate; approved PR creation and rollback |
| P5 Integrations & usability | Remote MCP auth/transport, VS Code packaging and extension-host tests, ACP conformance, JetBrains/other adapters, API SDK | MCP interoperability, ACP TCK, VSIX test, PR lifecycle and API consumer compatibility |
| P6 Enterprise SaaS operations | Multi-tenant quotas, metering, billing, encryption, retention, regional policy, OTel dashboards, backups, rate limits, release automation | Load/chaos/restore/security testing, legal/data policies, pilot acceptance |
| P7 Production launch | Controlled pilot, staged rollout, SLO dashboards, support runbooks, incident response, dependency and security review | UAT signed off, penetration test, disaster recovery drill, canary rollback, production readiness review |

P2 and P3 are prerequisites for enabling automated execution of customer code in SaaS. P4 should not be enabled merely because the local engine can generate a patch. P5 adapters can be developed in parallel once their underlying API is stable.

## 7. QA strategy and nonfunctional acceptance targets

Environment separation: local dev (developer-owned trusted repos), ephemeral CI QA (disposable PostgreSQL, generated credentials and real fixture Git commits), dedicated staging (real GitHub App/IdP/model test accounts, isolated sandbox workers), production (separate secrets, accounts, network and storage). Promote a pinned image digest, never copy QA database rows into production.

Test levels: unit, static typing/lint, API/schema contracts, database transaction tests, tenant/RBAC tests, real Git checkout integration, native test adapters, real MCP handshake, browser E2E, external provider contract vs live inference, GitHub lifecycle, sandbox adversarial suite, load/chaos/restore and UAT. Preserve RED evidence for defects and GREEN evidence for changes. Test fixtures are legitimate synthetic inputs confined to test directories, not fabricated production records.

Proposed acceptance SLOs for pilot sizing, to be measured under an agreed representative workload (not established performance): API availability 99.9%; p95 metadata request latency <300 ms excluding cold starts; webhook acknowledgement p95 <2 s; durable acceptance without duplicate effects; tenant boundary violations zero; restore target RPO 15 min/RTO 4 h; all verified patches traceable to exact tests/commit/policy; no secret exposure in QA canary tests. Scanner/runtime duration and AI cost budgets configurable per tenant. Load test at agreed concurrent tenants/jobs and repository size, report actual results, revise targets with product owner.

KPIs: time from finding to reproduced defect and verified PR; accepted/rejected PR ratio; false positives per rule; escaped regression count; blocked job rate; retry/dead-letter rate; p95 queue age; per-tenant cost; audit evidence completeness. No fabricated baseline values. Collect after pilot onboarding.

Definition of done for an epic: requirements linked to tests, negative cases and threat model; no hardcoded runtime project data; migrations tested; CI green; QA evidence from exact SHA; relevant security review; docs/runbooks; rollback path; explicit unresolved limitations. External credentials and real customer repository authorization are required for live integration tests.
