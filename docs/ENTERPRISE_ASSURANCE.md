# Enterprise assurance extensions

## Architecture and trust boundaries

The offline enterprise QA worker reads committed blobs through AnalysisContext. All new QA reports are scoped to the existing tenant, project and revision. No network access, arbitrary code execution, raw telemetry collection or automatic production mutation is added to the tenant API. The local MCP guardrail server uses a detached Git worktree and the existing trusted verification flow. The separate operator TLS utility requires a pinned policy and a numeric loopback allowlist.

```mermaid
flowchart TD
    A[Immutable Git revision] --> B[Shared repository intelligence]
    B --> C[Perimeter and reachability]
    B --> D[Explicit UI API DB event lineage]
    B --> E[Declared compliance inventory]
    B --> F[Reviewed incident frame]
    B --> G[N and N-1 rollout comparison]
    D --> D1[Contract drift privacy standards]
    F --> F1[Generated synthetic regression and sibling leads]
    H[Local MCP IDE] --> I[File invariants and proposed diff]
    I --> J[Protected syntax and policy in isolated worktree]
    J --> K[Existing reviewed RED GREEN and full regression]
    K --> L[Scoped original detector replay]
    C --> M[Revision-bound evidence]
    D1 --> M
    E --> M
    F1 --> M
    G --> M
    L --> M
    M --> N[Unsigned manifest and independently signed release acceptance]
```

```mermaid
sequenceDiagram
    participant IDE as Coding agent
    participant MCP as Local guardrail server
    participant Git as Isolated worktree
    participant QA as Verification engine
    IDE->>MCP: get_file_invariants
    MCP-->>IDE: Revision and protected AST references
    IDE->>MCP: verify_proposed_diff
    MCP->>Git: Validate and stage bounded candidate
    Git->>QA: Compare protected syntax and static policy
    alt Explicit policy violation or incomplete gate
        QA-->>IDE: Blocked with counter-evidence
    else Static gate passed
        QA-->>IDE: Static verdict only; reviewed regression required
    end
```

## Operations

| Enterprise QA operation | Scope |
|---|---|
| security-perimeter | Explicit TLS, HSTS, CSP and cookie configuration review leads |
| reachability-triage | Conservative Python direct call paths; UNKNOWN retained |
| perimeter-recheck | Same static rules across two committed revisions |
| assurance-report | Unsigned canonical manifest for perimeter, reachability, lineage and compliance; optional baseline enables combined replay and rollout comparison |
| fullstack-lineage | Explicit TypeScript, FastAPI, selected SQL and flat event contracts |
| lineage-recheck | Same lineage manifest and same rule set across revisions |
| compliance-verifier | Declared sensitive SQL storage, direct Python purge calls and optional storage region/encryption metadata |
| incident-synthesizer | Reviewed sanitized KeyError frame and generated test text |
| rollout-compatibility | Explicit base/head migration policy plus OpenAPI and declared event comparisons |

Admin, QA and operator can submit existing tenant-scoped durable jobs; viewer can inspect permitted evidence. Select a base commit for the recheck and rollout operations. No new role or privilege is introduced.

## Local MCP

Start the existing local server with `python -m veriops.mcp_server --root /path/to/repository`. Register it as a stdio MCP server in a compatible IDE. Call `get_file_invariants(file_path)` before editing and `verify_proposed_diff(diff_patch)` before submitting a patch. These are additional aliases alongside the existing VeriOps tools. They return static counter-evidence; neither applies a change to the live checkout or executes tests. Explicitly reviewed execution recipes are still required for full verification.

Protected Python AST syntax and newly introduced recognized unsafe directives are checked in the existing staged diff and trusted repair pipeline. Non-Python annotation matches are advisory; full Java/TypeScript AST and control-flow verification is not implemented. Preserving syntax is not proof that a guard executes on every path.

## Full-stack lineage configuration

Commit a root-level `veriops-lineage.json`:

```json
{
  "version": 1,
  "links": [{
    "id": "orders",
    "method": "POST",
    "route": "/orders",
    "ui": {"file": "frontend/order.ts", "request": "OrderRequest", "response": "OrderView"},
    "api": {"file": "backend/order.py", "handler": "create_order", "request": "OrderRequest", "response": "OrderResponse"},
    "db": {"file": "db/V1__orders.sql", "table": "orders", "fields": {"name": "name"}},
    "event": {"producer": "events/producer.json", "consumer": "events/consumer.json"}
  }]
}
```

The manifest explicitly declares intended relationships, not runtime proof. Flat multiline TS scalar interfaces, literal fetch route/method, explicit FastAPI handler and direct BaseModel request/response, flat CREATE TABLE and JSON event schemas are supported. Unsupported syntax or missing paths make coverage incomplete. Findings include cross-layer coordinates and source-text hashes; sensitive response fields, direct logging references, ID-only calls, approximate monetary fields and unbounded collections are review leads. Actual serializer output, UI field use, taint, tenant authorization, effective migration state and generalized automated repair require further verification.

## Compliance configuration

Commit a root-level `veriops-compliance.json` with an organization-reviewed inventory:

```json
{
  "version": 1,
  "orchestrator": {"file": "src/purge.py", "function": "purge", "subject_parameter": "user_id"},
  "stores": [
    {"file": "db/users.sql", "table": "users", "purge_call": "users.delete_by_user"},
    {"file": "db/analytics.sql", "table": "analytics", "purge_call": "analytics.delete_by_user"}
  ]
}
```

The verifier compares sensitive-named columns in selected CREATE TABLE declarations against direct subject-argument calls in the named Python function. It emits a review lead for missing declared coverage, including both service and DB coordinates. Direct calls do not prove deletion, data inventory completeness or lawful retention. An optional storage_configs array (up to 20 entries) can select a flat JSON deployment metadata file and a reviewed region allowlist, e.g. {"file":"infra/storage.json","allowed_regions":["ap-south-1"]}. The selected file must contain region, encrypted (boolean) and algorithm fields on separate lines; the scanner checks the declared region and encryption algorithm, but not actual deployed cloud state. This is an engineering control check, not a certification of GDPR, DPDP, PCI DSS or HIPAA compliance. Cloud and cache proof, live erasure tests and legal/privacy review remain necessary.

## Incident workflow

Use `sanitize_frame` to project trusted structured metadata onto the allowlist; do not commit raw production traces, request payloads, tokens or messages. A reviewed incident manifest at `veriops-incident.json` contains only:

```json
{
  "frame": {
    "revision": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "file": "src/incident_fixture.py",
    "line": 2,
    "exception": "KeyError"
  },
  "reviewed_contract": "missing_optional_key_returns_none"
}
```

Replace the example SHA with the real deployed commit. The frame must map to unchanged committed source, with the deployment revision an ancestor of the manifest revision. The supported recipe is a top-level Python function directly returning a dictionary subscript. Missing-key behavior must be independently reviewed. The generator outputs a synthetic test and sibling review leads, not a RED/GREEN result. Commit the reviewed test to the existing verification recipe, run RED against the unpatched fixture, and then GREEN against the candidate under the approved isolation policy. Do not reuse stale frame evidence for changed source.

## Rollout compatibility

Select the real N-1 release revision as base and the proposed N revision as head. The conservative expand-only policy detects explicit destructive SQL forms such as DROP COLUMN, RENAME COLUMN, DROP TABLE, type changes and required-column additions without a default. Previously committed migration files are treated as immutable. Existing OpenAPI comparisons and declared flat event schemas are also evaluated; both old-writer/new-reader and new-writer/old-reader directions are checked. A blocked policy is not a runtime outage prediction; a non-blocked result is not a zero-downtime guarantee. Test N/N-1 service replicas, data backfill, locks, rollback/forward recovery and actual consumer behavior before release.

## Evidence and verification

The four platform modules implement the common analyzer interface. Common findings bind revision, analyzer version, rule and evidence digest; specialist reports include FileInvariantSpec, ComplianceProof, SynthesizedIncidentTest and RolloutCompatibilityReport. The companion schema and TS declarations document their envelopes. Every heuristic remains HEURISTIC_UNVERIFIED. No new module automatically marks a live finding RESOLVED or approves a release. Original DEF-005 detector replay is required for the existing narrow scoped healer; lineage and perimeter rechecks only show original supported static rule matches cleared.

Focused test command:

```bash
python -m pytest tests/test_assurance_extensions.py tests/test_fullstack_lineage.py tests/test_platform_assurance.py
```

The synthetic regression fixtures cover the protected Python authorization call, secondary SQL erasure inventory, generated KeyError test RED/GREEN and sibling match, destructive migration policy, cross-layer schema/privacy leads and source-level replay. The enterprise integration loop covers new operations and existing role boundaries. Actual CI and independent production acceptance remain mandatory. No generalized automatic cross-service patching, active OWASP scanner, multi-language taint engine, production telemetry ingestion or legal compliance certification is provided by these changes.


## Combined original-probe replay

In QA Lab, choose **Assurance evidence manifest (unsigned)** and enter the optional immutable baseline SHA. The report contains the candidate's static analyzer reports, a rollout compatibility comparison and a combined before/after replay of the existing Python defect rules, perimeter patterns, declared lineage rules and declared erasure observations.

The replay requires bounded, parseable Python inputs, unchanged declared policies and observation identities, retained baseline perimeter inputs and complete supported lineage coverage. An omitted sensitive field, removed policy, unparseable source or exhausted coverage cannot count as a clean replay. A cleared static verdict requires at least one original match cleared and no remaining matches across all four supported scopes. Erasure references after an unconditional return, subject reassignment or uncertain control flow are not counted as unconditional direct calls.

Report identities and the before/after summaries are digest-bound. A static verdict is neither a runtime test result nor production approval. Actual erasure, application behavior, all other regression suites, runtime N/N-1 deployment, active security checks and independent production acceptance remain required.

The combined fixture in `tests/test_fullstack_lineage.py` covers a seven-match synthetic baseline, reviewed source changes, manifest integrity, deleted sensitive-schema evidence, newly introduced weak TLS configuration and Python syntax-error abstention. Do not treat synthetic tests as independent accuracy measurements.


## Optional live HTTPS response-header inspection

The existing operator-only loopback TLS policy accepts the optional boolean `"inspect_http_headers": true`. The policy file must be digest-pinned, the exact numeric loopback address and port must appear in VERIOPS_ALLOWED_TARGETS, and the certificate/hostname must validate. Example policy for a separately approved local fixture (adjust the port to your actual fixture):

```json
{
  "scope": "approved_loopback_fixture",
  "address": "127.0.0.1",
  "port": 8443,
  "hostname": "localhost",
  "timeout_seconds": 5,
  "requests_per_minute": 6,
  "inspect_http_headers": true
}
```

```bash
VERIOPS_ALLOWED_TARGETS=127.0.0.1:8443 python -m veriops.security_perimeter --policy /path/to/approved-policy.json --policy-sha256 TRUSTED_POLICY_SHA256
```

The inspector sends exactly one root HEAD request only after successful TLS verification. It limits the response header block to 16 KiB, enforces a read deadline, rejects ambiguous singleton headers and exports no raw headers, cookies or body. It reports HSTS, nosniff, CSP, frame protection, wildcard CORS declarations and observed cookie attribute counts as review leads, with digest-bound HTTPExchangeTrace evidence. It does not follow redirects, resolve DNS targets, send credentials, enumerate endpoints, verify actual browser semantics or establish GET equivalence. An incomplete header observation returns a nonzero CLI exit; an observed header review lead is not automatically a production security failure or approval.

The synthetic TLS fixture and header parser regression tests cover secure and weak declarations, a real loopback HEAD exchange, hostname rejection, response ambiguity, size limits and cookie-value non-disclosure. CI execution is required before treating these tests as passed.
