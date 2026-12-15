# VeriOps

Verification-first software engineering audit and remediation. Real repositories only: no preloaded projects, findings or audit results. Historical demonstrations are retained exclusively as test fixtures and historical engineering evidence.

## Product guide: functionality, roles and use cases

VeriOps is a verification-first engineering platform for real committed repositories. It produces architecture and review evidence, helps reproduce failures, and verifies reviewed fixes. Static findings are **review leads**, not confirmed vulnerabilities or compliance certification. No sample accounts, projects, findings, default passwords or live integrations are bundled.

### Start here

| Goal | Mode / location |
|---|---|
| First audit, individual developer or QA workstation | [Local Docker quick start](#quick-start--docker-recommended), http://127.0.0.1:8000 |
| Develop locally with Python and Node | [Native start](#native-start-without-docker) |
| Team roles, durable scans, admin project import | [Enterprise QA deployment](#enterprise-qa-deployment-postgresql--separate-from-local-mode), http://127.0.0.1:8080/enterprise |
| Shared or externally accessible production system | [Production deployment and acceptance](#production-deployment-and-acceptance), only after the required gates |
| CI / coding agent / IDE integration | [Integration clients](#integration-clients) |
| Detailed policy and controlled verification recipes | [VeriOps 2.0](#veriops-20--policy-web-qa-and-coding-guardrails) and [offline adapters](docs/OFFLINE_ADAPTERS.md) |

### Local versus enterprise

| Capability | Local workstation | Enterprise |
|---|---|---|
| Runtime | Python loopback server, React/Vite | FastAPI, React/Vite, PostgreSQL-backed workers |
| State | SQLite, managed Git clones, evidence files | PostgreSQL tenants, projects, runs, approvals, events; approved checkout storage |
| Identity | Optional operator/viewer tokens, trusted single-user access if absent | Tenant admin, QA, operator, viewer; optional pinned JWT and SSO |
| Repository import | Local checkout; HTTPS branch/tag/SHA; shallow/full; sync and managed removal | Admin-only approved server checkout; opt-in HTTPS shallow explicit-branch remote import |
| Scanning | Read-only source audit, local history and milestones | Durable exact-revision scan jobs, fenced workers, cancellation |
| QA Lab | Universal local workspace, profiles and bounded authorized active QA | Twenty-nine committed-source operations; durable QA jobs and exportable evidence |
| Candidate verification | Reviewed RED/PATCH/GREEN recipe, native or offline Docker adapters, narrow scoped repair | Opt-in scoped repair on independently approved commit/image |
| AI and Jira | Optional configured providers, explicit source-disclosure consent, offline or configured Jira | Offline requirements review; no live tenant AI/Jira credentials |
| Workspaces | Multi-repository grouping and declared contracts | Tenant application groups; each QA job remains single-project |
| Reports | JSON, Markdown, XLSX, SARIF, verified patch and run evidence | JSON inventory, run evidence, QA report, audit trail |
| Deployment | Trusted workstation only | Isolated QA; production requires reviewed infrastructure and external acceptance |

### Architecture and request flow

```mermaid
flowchart LR
  UI["React dashboards"] --> L["Local API /api"]
  UI --> E["Enterprise API /v1"]
  Clients["CLI / MCP / IDE / CI"] --> E
  Clients --> L
  L --> SQLite["SQLite + evidence"]
  E --> Auth["Tenant RBAC / JWT"]
  Auth --> PG["PostgreSQL queue / audit"]
  PG --> W["Fenced worker"]
  L --> Git["Approved Git checkout"]
  E --> Git
  W --> Git
  Git --> C["Revision-bound AnalysisContext"]
  C --> A["Inventory / policies / semantic / QA"]
  A --> R["Reports and review evidence"]
  W --> S["Separately approved candidate sandbox"]
  S --> R
```

Local and enterprise modes have different databases, routes and account systems. They share bounded committed-blob analysis, AST and semantic analysis, policy evaluation and evidence conventions. The enterprise API authenticates and resolves projects within the tenant. Workers claim durable jobs with leases, retries and limits. Static analysis never grants code-execution permission. Cancellation fences a result; it does not guarantee immediate termination of a running worker. QA Lab submissions use durable leased jobs with run history and evidence export. Legacy synchronous QA remains available only outside production mode.

### DeepSystemAnalyzer (experimental foundation)

The read-only `veriops deep-system` command builds bounded, revision-addressed graph snapshots from committed Git, local directories and ZIP/tar archives; it links literal Python HTTP calls to explicitly selected OpenAPI contracts across private local registry snapshots. See [scope, commands and acceptance plan](docs/DEEP_SYSTEM_ANALYZER.md). It does not establish all integration correctness, authorize execution or generate verified patches.

### Feature catalog and application use cases

| Feature | Functionality | Example use case / limit |
|---|---|---|
| Git onboarding | Validate HTTPS origin, authenticate read-only, select commit/history | Connect a Java service or React application without executing it |
| Git lifecycle | Local sync, ref switching, history upgrade, removal | Re-audit a release; new revision revokes local execution trust |
| System map | Routes, services, persistence models, consumers, file coverage | Map an unfamiliar service; skipped files are explicit |
| Repository progress | Actual recorded milestones and readiness | Track scan and verification stages without invented ETA |
| Compliance | YAML policies: PHI, tenant isolation, guardrails, AI, privacy, crypto | Identify engineering review leads; not regulatory certification |
| Static defects | Bounded AST/pattern checks | Review supported bug patterns and source locations |
| Semantic index | Bounded Python import/call graph; optional Java/TS compiler syntax | Understand dependencies; not whole-program type or dataflow proof |
| Impact analysis | Old/new graph comparison and suggested tests | Plan regression for a PR; cannot skip full suite |
| Contracts | OpenAPI comparison; explicit service declarations | Review endpoint changes, producer/consumer mismatches |
| Integration gaps | Literal relative HTTP and event references | Inspect frontend/backend or event integration issues |
| Topology | Heuristic architecture classification, local workspace grouping | Understand multi-service architecture; not live runtime discovery |
| Supply chain | Manifest/identity review, duplicates, optional public registry lookup locally | Review dependencies; not a complete CVE scan |
| AIBOM | Observable model, library, vector store, MCP references | Inventory AI components; not a complete runtime SBOM |
| Migration audit | Static migration patterns | Review destructive or incompatible DB changes before staging |
| Requirements | Offline AC traceability; optional local live Jira | Map a story to source and tests; matching IDs are partial evidence |
| Incident guard | Source candidates and reproduction guidance | Turn a redacted incident into a regression plan |
| Runtime shield | Restrictive NetworkPolicy/seccomp scaffolds, checklist | Start review, never deploy unreviewed deny-all templates |
| Performance profiling | Observed cold/warm timings, cache behavior, synthetic scale | Compare analyzer cost; no production SLA claim |
| Accuracy | Labeled benchmark, detector and ranking holdout acceptance | Evaluate precision, recall, abstention, ranking and safe rejection |
| Diff guardrails | Bounded proposed diff and policy checks | Review a patch before running tests |
| Verified remediation | Committed RED test, scoped patch, full GREEN, integrity and policy gates | Verify a reviewed bug fix in a temporary worktree |
| Adapters | Native pytest, Node, Maven, Gradle, Playwright | Trusted reviewed test commands only |
| Offline adapters | Approved local Docker images and offline dependencies | Isolated supported verification with no automatic native fallback |
| Scoped repair | Narrow supported Python mutable-list default defect and fixed harness | Verify eligible candidates; not arbitrary autonomous repair |
| Active QA (local) | Bounded HTTP posture, load, simulated chaos | Authorized disposable test endpoint only; not production testing |
| AI planning (local) | Optional configured provider, source consent, reviewed reproduction/patch proposals | Generate a candidate test or plan; no model needed for static scan |
| Evidence and export | Structural leads, integrity/provenance manifests, reports, patch hash | Attach audit evidence to a review; protect sensitive exports |
| Integration clients | MCP, VS Code, PR review CLI, signed GitHub webhook, guarded publication CLI | Developer and CI workflow integration; no automatic App checkout/publish |
| Operational controls | Queue limits, metrics, tracing, recovery drills, acceptance verifier | Validate controlled environments; external review still required |

### User experience

The local and enterprise dashboards share a responsive dark design system, grouped task navigation, keyboard-visible focus, search/status filters for loaded run history, and explicitly labeled repository, revision and operation fields. On phones use Navigation to expand the menu; selecting a destination closes it and moves focus to the page heading. The enterprise sign-in form is prioritized on mobile and offers explicit token visibility control. Local Ctrl/Command+K opens the command palette. QA Lab analysis choices are grouped by task; local workspace and AI settings are optional expandable sections. Browser tests exercise desktop/mobile navigation, focus restoration, role restrictions, filters and QA entry fields. A responsive design is not an independent accessibility audit; see [UX design and acceptance](docs/UX_DESIGN.md).

### User roles and access

Local mode: operator can run allowed operations, viewer can read only. If no local role tokens are configured, the trusted loopback server grants operator access. Configure distinct ASCII tokens of at least 32 characters for shared workstation usage. Local roles are not tenant accounts.

| Enterprise capability | Admin | QA | Operator | Viewer |
|---|---|---|---|---|
| Sign in, view own tenant projects/runs/evidence/events, export | Yes | Yes | Yes | Yes |
| Import approved local checkout / opt-in remote branch | Yes | No | No | No |
| Queue repository scan | Yes | Yes | Yes | No |
| Execute static QA Lab | Yes | Yes | Yes | No |
| Request separately approved candidate verification | Yes | Yes | Yes | No |
| Cancel tenant runs | Yes | Yes | Yes | No |
| List, issue and revoke QA/operator/viewer keys | Yes | No | No | No |
| Create or revoke admin through UI | No | No | No | No |
| Authorize candidate image/revision through UI | No | No | No | No |
| Cross-tenant access | No | No | No | No |

Admin is tenant-scoped, not an infrastructure administrator. QA and operator have the same current API permissions; QA concentrates on regression and evidence, operator on repository and run operations. A trusted host administrator bootstraps admin keys, provisions checkout directories, and grants/revokes candidate approval via CLI. OIDC identities map to preexisting tenants and roles on the server, never from self-asserted browser claims.

**Administrator workflow:** provision tenant directory and admin token; sign in at /enterprise; open Projects; import a standalone checkout or configured remote branch; issue QA/operator/viewer tokens in Access management; share credentials securely; revoke non-admin keys when access ends. Tokens are shown once, expire after 90 days by default (configurable 1–365), and are auditable by credential ID. Admin-key management remains a host operation.

**QA workflow:** sign in with QA token; choose project and exact revision; queue scan; inspect Audit runs and Evidence; open QA Lab; select an analysis, provide base SHA or text when required; export evidence; request candidate verification only if approved. QA cannot import repositories or manage access.

**Operator workflow:** scan and monitor approved projects, inspect results, cancel eligible runs, request approved verification. **Viewer workflow:** sign in, read/export tenant evidence, no mutation or execution. **Sign-out:** enterprise bearer tokens live in browser memory and are cleared on sign-out or refresh; this is not remote IdP logout. Local access tokens use browser-tab session storage when configured.

### Enterprise QA Lab: all twenty-nine operations

Open QA Lab, select repository and full 40-character commit SHA, select operation, supply additional inputs below, queue the job, and inspect or export the completed result in Audit runs > Evidence. All require admin/QA/operator. The built-in benchmark uses authored fixtures, not customer data.

| Operation API value | Required additional input | Result |
|---|---|---|
| defects | — | Static defect leads |
| scan-comparison | Base commit SHA | Compare bounded observation sets; absence is not verified remediation |
| deep-system | — | Bounded graph, contract and runtime-risk review with explicit coverage |
| extended-scan | — | Core and specialized static assurance with explicit coverage |
| exact-rule-replay | Base commit SHA and JSON spec with finding_id and patch_sha256 (64-character lowercase hex digests) | Exact static detector replay; not behavioral verification |
| compliance | — | Default committed-source inventory and policy leads |
| semantic-index | — | Symbols, direct-call and dependency candidates |
| impact-analysis | Base commit SHA | Changed/affected paths, suggested tests |
| contract-diff | Base commit SHA | API compatibility leads |
| supply-chain | Optional base via API | Offline dependency/duplicate leads |
| aibom | — | Observable AI component inventory |
| migrations | — | Static migration risks |
| topology | — | Heuristic architecture |
| benchmark | — | Authored benchmark metrics |
| integration-gaps | — | Single-project integration leads |
| declared-contracts | — | Declared contracts in selected repository |
| performance-profile | — | Bounded static scan timing, not live SLA |
| runtime-shield | — | Review-only security templates |
| jira-verify | Offline acceptance criteria text | Requirement traceability, not live Jira |
| incident-guard | Redacted incident text | Regression planning |
| security-perimeter | Revision | Static perimeter and transport configuration review |
| reachability-triage | Revision | Conservative call-path evidence |
| perimeter-recheck | Base commit | Same-rule configuration replay |
| assurance-report | Optional base commit SHA | Unsigned evidence manifest; optional closed-loop comparison |
| fullstack-lineage | Committed lineage manifest | UI/API/DB/event contract and privacy review |
| lineage-recheck | Base commit | Same-rule lineage replay |
| compliance-verifier | Committed compliance manifest | Declared erasure and storage policy review |
| incident-synthesizer | Reviewed sanitized incident manifest | Generated regression test and sibling review leads |
| rollout-compatibility | N-1 base commit | Expand-only migration policy and contract skew review |

See [Enterprise assurance extensions](docs/ENTERPRISE_ASSURANCE.md) for architecture, MCP registration, manifest formats, closed-loop workflow, validation and limitations.

Example: compare a Spring Boot service's API before and after a release using contract-diff, then review affected consumers; analyze database migrations; create a deterministic failing test and verify a reviewed fix locally. A React/TypeScript project can use static inventory, semantic syntax and Playwright verification; prepare the exact dependencies in an approved image. An AI service can use AIBOM and AI policies without configuring a model provider.

### Enterprise API and operational contract

All protected requests use Authorization: Bearer TOKEN. API docs are available at /docs in the enterprise server. Use full immutable SHA for scans and QA operations, with a unique Idempotency-Key on submission. Never pass secrets in query strings or commit them.

| Method and route | Access / purpose |
|---|---|
| GET /v1/health | DB health; no credentials |
| GET /v1/sso/config | Public SSO configuration; no private keys |
| GET /v1/me | Authenticated role and feature flags |
| GET /v1/projects | Tenant project listing |
| GET /v1/workspaces | Tenant application groups |
| POST /v1/workspaces, PUT/DELETE /v1/workspaces/{id} | Admin-only versioned group management; preserves repositories and evidence |
| POST /v1/projects/import | Admin; name, checkout relative to tenant root |
| POST /v1/projects/import-remote | Admin; name, url, branch, optional access_token |
| GET /v1/projects/{id}/approval?revision=SHA | Authenticated exact-revision approval status |
| POST /v1/runs | Admin/QA/operator; project_id, revision; idempotency key |
| GET /v1/runs and /v1/runs/{id} | Tenant run listing/detail |
| POST /v1/runs/{id}/cancel | Admin/QA/operator |
| POST /v1/candidate-runs | Admin/QA/operator; same body and key; independent approval |
| POST /v1/qa-runs | Admin/QA/operator; project_id, revision, operation, optional base/spec, Idempotency-Key; durable job |
| POST /v1/qa-lab | Legacy synchronous analysis; disabled in production mode |
| PATCH /v1/projects/{id} | Admin; rename, archive/restore, refresh approved checkout revision |
| GET /v1/runs/page, /v1/events/page | Tenant-scoped cursor pagination; run search/status filters |
| GET /v1/runs/{id}/findings/{index}/review | Read exact scan finding review |
| PUT /v1/runs/{id}/findings/{index}/review | Admin/QA/operator; disposition, note, expected_version; admin-only risk/false-positive dispositions |
| GET /v1/admin/keys | Admin; public credential IDs, roles, timestamps |
| POST /v1/admin/keys | Admin; role qa/operator/viewer; token returned once |
| DELETE /v1/admin/keys/{id} | Admin; same-tenant non-admin credentials |
| GET /v1/events | Tenant audit history |
| GET /v1/telemetry and /v1/queue-telemetry | Authenticated metrics; restrict scraper access |
| POST /v1/webhooks/github | Signed GitHub event; configured secret/registration required |

Handle 401 by reauthenticating; 403 is a role denial; 404 can mean an inaccessible or absent tenant resource; 409 is a conflict or disabled operation; 422 is invalid request input; 202 means queued, not completed. Inspect run status and evidence before declaring success. A retry with the same idempotency key and payload returns the existing scan rather than creating another job.

### Enterprise setup, first administrator and remote import

For the supplied QA Compose profile, create a dedicated approved repository directory with a tenant subdirectory such as qa-tenant/service (a real standalone Git checkout). Give UID/GID 10001 appropriate read/traverse permission. Follow the [QA Compose startup](#enterprise-qa-deployment-postgresql--separate-from-local-mode), then provision an admin:

~~~bash
docker compose -f compose.qa.yml exec api python -m veriops.enterprise key-create qa-tenant --role admin
# Optionally register an existing checkout directly, instead of using Projects > Import:
docker compose -f compose.qa.yml exec api python -m veriops.enterprise project-add qa-tenant service /repositories/qa-tenant/service
~~~

Open /enterprise on the configured loopback host, sign in, and use Access management to issue other roles. The generated key is printed once; transfer it securely. For CLI-only provisioning replace admin with qa, operator or viewer. Never use a shared token across roles.

**Remote import is disabled by default.** The supplied Compose mount is read-only and does not pass VERIOPS_ENTERPRISE_REMOTE_IMPORT. Do not expect it to clone remote repositories. Use a dedicated native QA repository root or a separately reviewed deployment with API-write and worker-read access to tenant-specific storage. Require disk quotas, restricted ownership, monitored egress and safe credentials. No arbitrary shared path or private-network clone through enterprise.

~~~bash
# Native isolated QA, after installing enterprise extras and configuring a dedicated QA DSN.
# Create the tenant directory under an operator-owned approved repository root.
export VERIOPS_REPOSITORY_ROOT=/absolute/path/to/approved-repositories
mkdir -p "$VERIOPS_REPOSITORY_ROOT/qa-tenant"
export VERIOPS_ENTERPRISE_REMOTE_IMPORT=1
python -m veriops.enterprise init
python -m veriops.enterprise key-create qa-tenant --role admin
python -m veriops.enterprise serve --host 127.0.0.1 --port 8080
# Separate terminal with the same approved repository root and database:
# python -m veriops.enterprise worker
~~~

In Projects > Import remote Git repository, enter name, canonical HTTPS URL on github.com, gitlab.com or bitbucket.org, explicit branch, and optional short-lived read-only credential. No SSH, custom enterprise host, arbitrary IP, tag/SHA import or auto-sync is supported by this enterprise flow. The local Git connector offers a broader separately configured workflow. Private provider authentication and network access must be tested against authorized disposable accounts.

### Optional enterprise SSO

Opaque keys work without SSO. For browser SSO, configure an approved HTTPS IdP public client supporting authorization code with S256 PKCE and browser token-endpoint CORS. No client secret belongs in the browser. Set VERIOPS_OIDC_CONFIG_FILE to an absolute protected JSON file with issuer, audience, allowed client IDs, public RSA JWKs and static subject-to-tenant/role mappings (see [OIDC details](docs/OIDC_AUTH.md)). Issue compatible short-lived RS256 JWT API access tokens; ID tokens are rejected. Configure the optional browser settings, substituting approved real values:

~~~json
{
  "authorization_endpoint": "https://id.example.invalid/authorize",
  "token_endpoint": "https://id.example.invalid/token",
  "client_id": "approved-browser-client",
  "redirect_uri": "https://veriops.example.invalid/enterprise",
  "scope": "openid veriops"
}
~~~

Set VERIOPS_ENTERPRISE_SSO_CONFIG to this JSON string in the API environment. Endpoints must be same HTTPS origin as the configured issuer, client allowed by the verifier, callback must exactly match deployed /enterprise. The browser stores only short-lived state and PKCE verifier during redirect, validates state, exchanges code and validates access through /v1/me. Tokens remain in memory. No automatic discovery, dynamic JWKS refresh, refresh-token persistence, IdP provisioning, remote logout or live provider certification. Rotate keys and mappings through reviewed config/restart.

### Configuration reference

| Variable | Scope and purpose |
|---|---|
| VERIOPS_OPERATOR_TOKEN / VERIOPS_VIEWER_TOKEN | Local role authentication |
| VERIOPS_LOCAL_PORT | Local browser port |
| VERIOPS_ALLOWED_GIT_HOSTS / VERIOPS_PRIVATE_GIT_CIDRS | Local exact additional Git hosts/private CIDRs |
| VERIOPS_DATABASE_URL | Enterprise privileged service DSN; secret |
| VERIOPS_TENANT_DATABASE_URL | Restricted tenant-facing DB DSN for RLS |
| VERIOPS_AUTH_DATABASE_URL | Required dedicated read-only authentication lookup DSN in production; initialize existing role with `init-auth-role --role` |
| VERIOPS_MONITORING_TOKEN | Distinct production service credential for process-wide HTTP metrics |
| VERIOPS_PRODUCTION_MODE | Set 1 to require RLS and an approved repository root; legacy undated keys and synchronous QA are rejected |
| VERIOPS_REPOSITORY_ROOT | Approved repository directory |
| VERIOPS_ENTERPRISE_REMOTE_IMPORT | 1 explicitly enables remote branch import; default disabled |
| VERIOPS_OIDC_CONFIG_FILE / VERIOPS_ENTERPRISE_SSO_CONFIG | Optional issuer-pinned JWT and PKCE login |
| VERIOPS_TENANT_PENDING_SCANS / VERIOPS_TENANT_ACTIVE_SCANS | Defaults 200 pending / 2 active |
| VERIOPS_CLUSTER_ACTIVE_SCANS / VERIOPS_CLUSTER_ACTIVE_CANDIDATES | Defaults 32 scans / 2 candidates; consistent across workers |
| VERIOPS_ENABLE_DISTRIBUTED_CANDIDATES / VERIOPS_HEAL_SANDBOX_IMAGE | Opt-in narrow candidate execution; immutable local image ID |
| VERIOPS_EXECUTION_MODE / VERIOPS_TEST_SANDBOX_IMAGE / VERIOPS_JVM_SANDBOX_IMAGE | Trusted host offline verification adapter configuration |
| VERIOPS_GITHUB_WEBHOOK_SECRET | Verify signed webhook events |
| VERIOPS_AI_PROVIDER / VERIOPS_AI_BASE_URL / VERIOPS_AI_MODEL / VERIOPS_AI_API_KEY | Optional local model integration |
| JIRA_BASE_URL / JIRA_EMAIL / JIRA_API_TOKEN | Optional local Jira integration |
| VERIOPS_ALLOWED_TARGET_HOSTS | Authorized local/private QA targets, never public production |
| VERIOPS_OTLP_HTTP_ENDPOINT | Optional approved collector; install observability extra |
| VERIOPS_PROVENANCE_HMAC_KEY | Optional local authenticated manifest, not public-key release signature |

### Production deployment and acceptance

The repository ships a local image and an enterprise **QA** Compose profile, not a ready-made public production stack. Do not expose the local server, publish the QA database, mount a Docker socket in an API/dashboard, or deploy a known failing release. Use an isolated staging environment first.

| Layer | Required production design |
|---|---|
| Ingress | Reviewed TLS reverse proxy, approved domain/SSO callback, request/body/concurrency limits, access log redaction |
| API | Reviewed immutable enterprise image, non-root/read-only root FS, private network, health/readiness, secret injection |
| Database | Private managed PostgreSQL, TLS and at-rest encryption, access control, monitored backups, tested restoration |
| Tenants | Separate restricted non-owner, non-superuser, non-BYPASSRLS DB login; initialize RLS and validate actual denied access |
| Repositories | Tenant storage quotas, encrypted storage, operator provisioning, read-only worker mount, explicitly enabled restricted importer |
| Workers | Dedicated scan workers, consistent caps, lease/retry and cancellation tests; separately isolated candidate execution hosts |
| Credentials | Secret manager, short-lived read-only tokens, verified IdP, reviewed key rotation and offboarding |
| Observability | Restricted authenticated metrics, Prometheus/Grafana/Alertmanager, optional OTLP, alert delivery tests |
| Release | Exact candidate CI, clean dependency/image scans, reviewed pinned dependencies, signed provenance, protected main, independent reviews |

**Staging installation sequence:** select and review the exact candidate commit; build and scan immutable images; provision private DB and approved repo root; run schema initialization in a dedicated migration job; provision a restricted DB role through the DBA, run `python -m veriops.enterprise init-rls --role ROLE`; configure VERIOPS_TENANT_DATABASE_URL; start API and worker with the same schema, limits and root; bootstrap tenant admin; configure TLS/SSO; verify all four roles, import, scan, export, recovery and alerts. The service currently uses the privileged DSN for auth/provisioning/worker operations; RLS is defense in depth, not separation of a compromised API. See [production foundation](docs/PRODUCTION_FOUNDATION.md) and [production acceptance](docs/PRODUCTION_ACCEPTANCE.md).

Build commands (on a trusted build host; **not** a release approval):

~~~bash
docker build -t veriops:local .
docker build --target enterprise -t veriops:enterprise .
docker build -f docker/sandbox-jvm.Dockerfile -t veriops:jvm-fixture .
# Inspect immutable image IDs and run the security and QA gates before publishing.
docker image inspect --format '{{.Id}}' veriops:enterprise
~~~

The JVM image is a synthetic QA fixture, not a universal customer dependency image. Review the actual application-specific dependency cache. On a separately approved candidate worker host, opt in to VERIOPS_ENABLE_DISTRIBUTED_CANDIDATES=1 and configure VERIOPS_HEAL_SANDBOX_IMAGE to the reviewed local image ID. The trusted host administrator grants `python -m veriops.enterprise candidate-approve TENANT PROJECT_ID FULL_SHA` or revokes with candidate-revoke; this is not a browser admin action. Configure the same exact image identity on participating services. No broad autonomous execution or deployment.

**Acceptance:** run unit tests, real native adapters, frontend build/browser tests, isolated PostgreSQL API/worker QA, Docker smoke, restore drill, dependency advisory and image security gates. Verify exact SHA, required branch checks, independent reviews, operational SLOs, recovery objectives, frozen independent detector/candidate holdouts and signed evidence. The v4 production verifier checks external trusted reports rather than performing all those tests:

~~~bash
python -m veriops.production_acceptance --help
~~~

Refer to [production acceptance v4](docs/PRODUCTION_ACCEPTANCE.md) for the required bundle, policy digest, revision, image SHA-256 and environment. No self-signed synthetic fixture substitutes for independent acceptance. A mergeable PR is not production clearance. If any critical gate fails, stop promotion; restore the previous reviewed image and compatible backup only after rehearsed rollback. Back up before migrations; do not reverse destructive schema changes blindly.

### Operations, troubleshooting and support

| Symptom | What to check |
|---|---|
| Blank local dashboard | Local health/logs, registered repository, configured role token |
| Enterprise login denied | Correct token or compatible mapped JWT, tenant exists, API logs without secrets |
| Import button disabled | Admin role, approved root, tenant directory, remote flag and write quota |
| Scan remains queued | Worker running, same DSN/root, commit exists, lease/capacity limits |
| Candidate verification disabled | Exact commit/image approval, candidate flag, dedicated trusted worker |
| Contract diff requires base | Full base SHA present in checkout; shallow import may lack history |
| QA results unavailable | Correct selected project/revision, required inputs, API error, admission limits |
| Browser tests blocked | Reviewed target recipe, actual browser and offline dependencies |
| SSO callback fails | Exact HTTPS origin/callback/client, CORS, state expiry, pinned JWT configuration |
| Security gate fails | Inspect exact image scan artifact; remediate findings, don't suppress them |
| PostgreSQL migration/recovery | Stop promotion, protect backup, verify restore in disposable QA first |

Run `veriops doctor --json`, `veriops --help`, `python -m veriops.enterprise --help`, `python -m veriops.projects --help` and consult the [QA runbook](docs/QA_RUNBOOK.md), [offline adapters](docs/OFFLINE_ADAPTERS.md), [recovery](docs/STATE_RECOVERY.md), [tracing](docs/TRACING.md), [index operations](docs/INDEX_OPERATIONS.md) and [holdout acceptance](docs/HOLDOUT_ACCEPTANCE.md).

Outstanding scope: cross-project semantic analysis, asynchronous remote import with credential broker, enterprise active target QA, live tenant AI/Jira configuration, remote sync/removal, user/team directory, independent accessibility and accuracy validation, and live external identity/provider validation. These are not claimed as complete. Production readiness depends on actual security clearance, governance and independently verified operational evidence.

---

## Quick start — Docker (recommended)

**Only Docker is required to run the local application.** On macOS or Windows, install and start Docker Desktop; on Linux, use Docker Engine. Git is convenient to obtain the source (or download the repository ZIP). No local Python, Node.js, PostgreSQL, AI key, Git token, or manual frontend build is required to launch the dashboard.

~~~bash
git clone https://github.com/ashvins1912/VeriOps.git
cd VeriOps
docker build -t veriops:local .
docker run -d --name veriops --init \
  --cap-drop ALL --security-opt no-new-privileges \
  -p 127.0.0.1:8000:8080 \
  --mount source=veriops-data,target=/app/.veriops \
  veriops:local
~~~

Open **http://127.0.0.1:8000**. The first build downloads dependencies and Chromium. The image builds the React dashboard and installs Python, PyYAML, pytest, MCP, Git, Node/npm and the bundled Playwright Chromium. The initial workspace is empty; click **Connect Codebase** to connect a real repository and scan it. Private repos need a read-only Git credential at connection time, not at startup. AI and test execution are optional, explicit workflows.

The published container port is 8080, mapped to host loopback port 8000. Inside the container a bounded relay forwards unchanged HTTP traffic to the existing 127.0.0.1:8000 backend, preserving Host/Origin and RBAC validation. Do not use a public host bind, host networking, privileged mode, Docker socket mounts or shared networks with untrusted containers. Docker packaging is not an untrusted-code sandbox. Optional role tokens are recommended on shared machines.

| Everyday operation | Command |
|---|---|
| Check startup/health | docker ps |
| Read logs | docker logs -f veriops |
| Stop | docker stop veriops |
| Start existing container | docker start veriops |
| Restart | docker restart veriops |
| Run doctor | docker exec veriops veriops doctor |
| Remove container (keep data) | docker rm -f veriops |
| Permanently delete data (destructive) | docker volume rm veriops-data |

**Installer remediation candidate (Linux x86_64 local image):** the pinned uv installer replaces the in-venv pip command. For trusted development dependency preparation, use `uv --no-config pip install --python /path/to/venv/bin/python ...` with a reviewed wheelhouse and `--offline --no-index --require-hashes` as appropriate. `python -m pip` is not supported in this candidate image; existing arbitrary prepare commands that require it must be reviewed and migrated explicitly, not silently redirected. Native installations and the non-x86_64 development profile are unchanged. This candidate additionally migrates the exact hash-pinned npm 11.21.3 call sites to tar 8.0.2. It is a locally patched distribution, not an upstream npm release. Full compatibility, fresh vulnerability scanning and independent review remain required; do not deploy this candidate as an approved release.

The named volume retains the SQLite registry, cloned repositories and audit evidence after container removal. Do not mount the same volume into multiple running VeriOps containers. Do not mount a native installation's .veriops directory into Docker: registered paths and database namespaces differ.

If port 8000 is in use, use the same alternate browser port in both the environment and port mapping (for example, -e VERIOPS_LOCAL_PORT=8001 -p 127.0.0.1:8001:8080). Remove the old container first. Port 8080 is reserved for the relay inside the local image. To rebuild a smaller image without Chromium, use docker build --build-arg INSTALL_BROWSER=0 -t veriops:local .; browser QA will then require browser installation.

For Maven/Gradle verification use the native setup below or extend the image with a reviewed compatible JDK/build toolchain. Target project dependencies and Playwright browser versions may differ from the bundled toolchain; install only reviewed dependencies. The image does not automatically install or execute repository tests at connection time.

### Upgrade and back up Docker

Stop the container before backing up. This copies the complete persistent state, including Git history and SQLite; protect the archive because it may contain private source/evidence.

~~~bash
docker stop veriops
docker run --rm --entrypoint tar \
  --mount source=veriops-data,target=/data,readonly \
  veriops:local -czf - -C /data . > veriops-backup.tar.gz
git pull --ff-only origin main
docker build -t veriops:local .
docker rm veriops
docker run -d --name veriops --init \
  --cap-drop ALL --security-opt no-new-privileges \
  -p 127.0.0.1:8000:8080 \
  --mount source=veriops-data,target=/app/.veriops \
  veriops:local
~~~

Keep the prior image and backup for rollback. To restore, extract the backup using the same image and a new empty named volume (with the application stopped), then run the container using the restored volume instead of veriops-data. Do not overwrite live SQLite files. A previously interrupted Docker audit is marked blocked on startup, not silently resumed.

### Optional configuration

Use a local, ignored .env.veriops file (chmod 600 on Unix) and add --env-file .env.veriops to the docker run command when creating the container. No file is required for the default run. Never commit secrets or bake them into images. Docker environment values can be inspected by authorized Docker administrators; use an appropriate host security model.

| Variable | When needed |
|---|---|
| VERIOPS_OPERATOR_TOKEN | Optional local operator API access token (at least 32 ASCII characters) |
| VERIOPS_VIEWER_TOKEN | Optional distinct read-only token |
| VERIOPS_ALLOWED_GIT_HOSTS | Exact additional approved Git HTTPS hostnames |
| VERIOPS_AI_BASE_URL | Optional approved OpenAI-compatible endpoint (HTTPS or in-container HTTP loopback) |
| VERIOPS_AI_MODEL | Actual configured model identifier |
| VERIOPS_AI_API_KEY | Provider credential if required |
| VERIOPS_LOCAL_PORT | Alternate browser port matching the published host port |

After configuring local role tokens, enter the appropriate token in the dashboard's **Local access** section. Supply Git credentials through the connector only, not in the environment file. For a host Ollama instance, prefer native startup on the same host; Docker's loopback is the container itself, and the current AI client does not accept arbitrary non-loopback HTTP hosts. Use an approved HTTPS endpoint accessible from the container for Docker AI integration.

To register an existing local checkout in Docker, optionally add a read-only bind mount when creating the container, then register its container path (not the host path):

~~~bash
# Add this option to docker run:
# --mount type=bind,source=/absolute/path/to/repo,target=/repositories/my-repo,readonly
docker exec veriops git config --global --add safe.directory /repositories/my-repo
docker exec veriops python -m veriops.projects add my-repo /repositories/my-repo
~~~

The exact safe.directory exception is only for your approved checkout; never use a wildcard. A read-only mount supports static scans, not Git worktree-based remediation. For trusted verification, connect a full managed clone or use a dedicated writable checkout and reviewed recipe; never mount your entire home directory.

## Native start (without Docker)

Requires Python 3.11+, Git and Node.js 22.12+ (npm). From the repository root:

~~~bash
python3 scripts/start.py
~~~

The launcher creates .venv, installs the Python package (including PyYAML and MCP), installs frontend dependencies, builds Vite and starts the loopback backend at http://127.0.0.1:8000. On Windows use py -3 scripts/start.py. On subsequent runs use the same launcher, or activate .venv and use python scripts/start.py --reuse to skip reinstalling/building.

If starting manually, install Python dependencies before running the server:

~~~bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[test,mcp]'
npm --prefix frontend ci
npm --prefix frontend run build
python -m veriops.server
~~~

PowerShell activation: .venv\Scripts\Activate.ps1 (or use the virtual environment's Python executable directly). PYTHONPATH=src does not install dependencies; ModuleNotFoundError: No module named 'yaml' means the backend package was not installed in the active interpreter. Use python -c "import yaml; print(yaml.__version__)" to verify.

## First-use workflow

1. Launch the local dashboard using Docker or the native launcher.
2. Connect an authorized real Git repository, defaulting to read-only discovery.
3. Review architecture, findings, PHI and tenant isolation policies. Static leads require review.
4. If remediation is needed, enable trusted execution for a full-history repository and register a reviewed recipe with exact RED test IDs and a candidate patch; configure AI only if generating proposals.
5. Run verification, inspect RED and GREEN evidence, and export the SHA-256-bound patch. Review and apply it yourself; no automatic live-tree change or deployment occurs.

See [architecture audit](docs/ARCHITECTURE_AND_GAP_AUDIT.md), [enterprise roadmap](docs/ENTERPRISE_ROADMAP.md) and [QA deployment runbook](docs/QA_RUNBOOK.md) for system boundaries and staging gates.

## Architecture and readiness

- [Enterprise architecture, BA requirements, threat model and delivery roadmap](docs/ENTERPRISE_ROADMAP.md)
- [QA and deployment runbook](docs/QA_RUNBOOK.md)
- Local trusted verification supports pytest, Node native test, Maven and Gradle.
- Enterprise foundation supports tenant-scoped read-only committed-source scanning, durable PostgreSQL jobs, signed GitHub PR ingestion and REST/MCP/IDE/CI clients.
- Enterprise has opt-in narrow scoped candidate execution and public-client browser SSO with explicit configuration. General autonomous remediation, independently validated production isolation, live IdP/provider integration and automatic GitHub App publication remain release boundaries.

## Register a native checkout and reviewed recipe

Requires Python 3.11+, Git and Node.js 22.12+.

~~~bash
git clone https://github.com/ashvins1912/VeriOps.git
cd VeriOps
python3 scripts/start.py --prepare-only
source .venv/bin/activate
python -m veriops.projects add my-project /absolute/path/to/your/repository
python scripts/start.py --reuse
~~~

Open http://127.0.0.1:8000. The registry is empty on first install. Register only repositories you are authorized to inspect. On Windows use the virtual environment activation command for PowerShell. A full Git history is needed for historical verification recipes, not for a clean install.

To enable a reviewed candidate recipe and trusted test execution, register with --recipe /path/to/recipe.json --trust-execution. The recipe specifies baseline_ref (full commit SHA), adapter (pytest/node/maven/gradle), patch (relative filename) and expected_failures (exact failing test IDs). Commit the deterministic reproduction before requesting a fix. The local engine uses worktrees, not a security sandbox. Do not run untrusted code or expose the local server to the internet.

Configure VERIOPS_AI_BASE_URL, VERIOPS_AI_MODEL and VERIOPS_AI_API_KEY if needed for AI proposal generation. Source disclosure is explicit; no real provider is configured by default. Local GitHub publication uses python -m veriops.github_publish --help and requires reviewed evidence and authorized gh credentials.

## Enterprise QA deployment (PostgreSQL — separate from local mode)

For a configured multi-tenant QA environment, use the same Dockerfile's explicit enterprise target and the Compose manifest (database, migration, API and worker). This is not required for local mode.

~~~bash
export VERIOPS_QA_DB_PASSWORD="$(openssl rand -hex 24)"
export VERIOPS_QA_DATABASE_URL="postgresql://veriops:$VERIOPS_QA_DB_PASSWORD@db:5432/veriops"
export VERIOPS_QA_REPOSITORIES="/absolute/path/to/approved-repositories"
docker compose -f compose.qa.yml up -d --build
docker compose -f compose.qa.yml ps
docker compose -f compose.qa.yml exec api python -m veriops.enterprise key-create qa-tenant --role admin
docker compose -f compose.qa.yml exec api python -m veriops.enterprise project-add qa-tenant my-project /repositories/your-repo
~~~

Open http://127.0.0.1:8080/enterprise and enter the generated tenant key. Stop via docker compose -f compose.qa.yml down (retains the database volume). The native equivalent follows. For direct image builds use docker build --target enterprise -t veriops:enterprise .; the default Docker target is local, not enterprise.

Public production deployment is deliberately not enabled. Before promoting beyond isolated QA, require reviewed TLS ingress, OIDC/SSO, tenant RLS, managed secrets, quotas, verified untrusted-code isolation, observability, backups and recovery testing, and a security review. See the QA runbook.

Install the enterprise optional dependencies, configure a dedicated PostgreSQL DSN, initialize the schema, generate a tenant key and register an actual Git checkout:

~~~bash
python -m pip install -e '.[enterprise,mcp,test]'
export VERIOPS_DATABASE_URL='YOUR_POSTGRES_DSN'
export VERIOPS_REPOSITORY_ROOT='/absolute/path/to/approved/repositories'
python -m veriops.enterprise init
python -m veriops.enterprise key-create my-tenant --role admin
python -m veriops.enterprise project-add my-tenant my-project /absolute/path/to/approved/repositories/my-repo
npm --prefix frontend ci
npm --prefix frontend run build
python -m veriops.enterprise serve --port 8080
~~~

In another terminal with the same database and repository-root configuration:

~~~bash
python -m veriops.enterprise worker
~~~

Open http://127.0.0.1:8080/enterprise, enter the generated key, select a registered revision and queue a scan. API documentation: /docs. The API uses no default account or token; keep issued tokens confidential. Do not expose this QA foundation publicly.

## Integration clients

- MCP stdio: configure VERIOPS_API_URL and VERIOPS_API_TOKEN in the MCP client's environment, run python -m veriops.mcp_server. The client connects through the authorized REST API; tools list projects, queue scans and read evidence.
- VS Code: see [integrations/vscode](integrations/vscode/README.md) for extension development host commands.
- PR review CI client: python -m veriops.pr_review --project PROJECT_ID --revision FULL_SHA --output VERIOPS_PR_REVIEW.md. Uses the same environment variables. The registered checkout must contain the revision. Review leads are not automatically vulnerabilities. Set an explicit --fail-on-review-leads only if policy allows.
- GitHub webhook: configure VERIOPS_GITHUB_WEBHOOK_SECRET and register the repository with --github-repo OWNER/REPO --installation-id ID. Signed pull_request events queue scans of exact head SHA. Automatic checkout sync, App OAuth and native check publishing are not yet implemented.

## Verification

Run python -m pytest -q; run the full native adapters, frontend/Chromium and enterprise PostgreSQL checks in GitHub Actions. See the QA runbook. Test fixtures are not installed into the application. System maps, reports and findings are generated per actual run; historical sample reports are archived under docs/history.

## VeriOps 2.0 — policy, web QA and coding guardrails

The local console remains loopback-only. Register real repositories; no sample data is loaded.
Use Python 3.11+, Git, Node 22 and the target project's reviewed build dependencies.

~~~bash
python -m pip install -e '.[test,mcp]'
veriops discover --root /path/to/repo --policy-pack hipaa_phi,tenant_isolation --output /tmp/system-map.json
~~~

Policy packs are shipped in policies/ and packaged in the Python distribution. The YAML
schema defines rule ID, severity, kind, identifier tokens, sinks, safeguards and
remediation principle. Explicitly selected custom YAML directories may be used with
discover --policy-directory. The mandatory three built-in packs remain active for
patch verification. Static findings are review leads, not HIPAA certification or
proof of exploitability. Python uses AST and bounded local alias propagation;
JavaScript/TypeScript/Java/SQL use conservative token and pattern checks. Dynamic
dispatch, cross-service data flow, encryption-at-rest configuration and database RLS
require additional verification. The scanner reports skipped files; verification
fails closed on incomplete tracked-source coverage or parse errors. Evidence snippets
are structural summaries rather than raw sensitive values.

### Web QA recipe

Commit a failing Playwright reproduction before creating a fix. Store a reviewed recipe
and candidate.patch outside the target repo. Example schema (replace the baseline,
expected test ID, port and commands with your actual project values):

~~~json
{
  "baseline_ref": "FULL_40_CHARACTER_RED_COMMIT",
  "adapter": "playwright",
  "patch": "candidate.patch",
  "expected_failures": ["title.spec.js::title matches"],
  "base_url": "http://127.0.0.1:8123",
  "prepare_cmd": ["npm", "ci", "--ignore-scripts"],
  "app_start_cmd": ["npm", "run", "dev", "--", "--host", "127.0.0.1", "--port", "8123"],
  "playwright_cmd": ["npx", "--no-install", "playwright", "test"],
  "health_timeout": 30,
  "test_timeout": 120
}
~~~

Install browsers beforehand using the project's reviewed Playwright version.
Commands are argv arrays, not shell strings, and must be supplied by a trusted local
operator. The adapter runs on POSIX (Linux/macOS) and polls the loopback URL when
app_start_cmd is provided. Without it, the reviewed Playwright configuration must
manage its own local webServer. Never use production endpoints or credentials.
Process groups are terminated in finally blocks. Worktrees are not security sandboxes;
do not execute untrusted code. Use a disposable OS-level environment when necessary.

Use the actual failing JUnit IDs from red.json, rather than assuming the example ID.
The complete suite must pass on GREEN, with no new HIGH/BLOCKER policy violation.
The adapter retains counts, not raw browser logs, screenshots or network payloads.

For actual console/page/network event counts, extend your committed Playwright fixture:

~~~js
const { test: base, expect } = require('@playwright/test');
const test = process.env.VERIOPS_PLAYWRIGHT_DIAGNOSTICS
  ? require(process.env.VERIOPS_PLAYWRIGHT_DIAGNOSTICS).withVeriOpsDiagnostics(base)
  : base;
module.exports = { test, expect };
~~~

Tests import the extended fixture. Without it, evidence explicitly reports only
JUnit failure categories. Diagnostic event counts alone do not fail a test: write
assertions for the browser behavior you need to enforce.

~~~bash
veriops heal --root /path/to/repo --recipe /path/to/recipe.json --output /tmp/verified-run
python -m veriops.proposals qa-plan --root /path/to/repo --file src/service.py \
  --finding "Describe the committed reproduction" --adapter pytest \
  --expected-failure 'tests.veriops_audit.test_service::test_service' \
  --output /tmp/qa-plan --send-source --trust-execution
~~~

For Playwright plans pass --adapter playwright --qa-config /path/to/reviewed-recipe.json.
Configure VERIOPS_AI_BASE_URL, VERIOPS_AI_MODEL, and optional VERIOPS_AI_API_KEY
before requesting an AI plan. Review selected code for secrets. A real RED run
precedes the provider request; only scope-checked, policy-clean, complete GREEN
verification produces VERIFIED and a SHA-256-bound patch. No automatic application.

### Local MCP server for coding agents

~~~bash
python -m veriops.mcp_server --root /path/to/repo --policy-pack hipaa_phi,tenant_isolation
veriops init-guardrails --root /path/to/repo
~~~

The default MCP mode is static and read-only. Add --trust-execution only for a
trusted checkout. For actual verified fix recommendations also specify a locally
reviewed --recipe and --send-source; configure the AI provider first. Without
these prerequisites the tool returns grounded steps, not a fabricated verified patch.
A regression-only pass never exports a verified fix. Full test execution cannot be
narrowed by a test selector. The original enterprise MCP bridge is preserved when
--root is omitted.

Codex CLI (using the Python interpreter from the installed VeriOps environment):

~~~bash
codex mcp add veriops -- /absolute/path/to/.venv/bin/python -m veriops.mcp_server --root /absolute/path/to/repo
~~~

Cursor configuration (mcpServers) or VS Code MCP configuration (servers):

~~~json
{
  "mcpServers": {
    "veriops": {
      "command": "/absolute/path/to/.venv/bin/python",
      "args": ["-m", "veriops.mcp_server", "--root", "/absolute/path/to/repo"]
    }
  }
}
~~~

For VS Code use the top-level key "servers" and set the entry's "type" to "stdio".
These are configuration examples, not claims of tested installation in those clients.
Use init-guardrails --write to explicitly create missing AGENTS.md and .cursorrules;
existing instructions are never overwritten. The default prints the snippet.

The local dashboard adds Compliance, Diff Guardrail Sandbox and structured QA plan
viewing. GET /api/policies and POST /api/guardrail/audit-diff use the existing
Host/Origin checks and optional role tokens. The diff endpoint accepts a registered
project ID and a bounded unified diff; it cannot execute arbitrary commands.

## Connect a Codebase via Web UI

Open the local VeriOps dashboard at http://127.0.0.1:8000 and select **Connect Codebase**.
Paste the repository's canonical HTTPS clone URL (not a browser tree/blob URL).
Choose Quick Audit (shallow) for read-only scans or Full Remediation (complete history).
A full clone does not grant execution trust; explicitly acknowledge trusted test execution.
A reviewed local recipe is still needed for the existing heal command. No Git token is
needed for public repositories; use the private-repository authentication fields otherwise.

| Provider | Minimum credential |
|---|---|
| GitHub / allowlisted GitHub Enterprise | Fine-grained PAT restricted to selected repositories, Contents: Read |
| GitLab / self-managed | Project access token with read_repository; oauth2 or the applicable Git username |
| Bitbucket Cloud | Repository access token with repository read; x-token-auth (default). For Atlassian API tokens use the documented appropriate username, such as x-bitbucket-api-token-auth. |
| Custom HTTPS Git | Read-only Git credential and provider-appropriate username |

Bitbucket legacy app passwords are not assumed to remain available; consult the provider's
current authentication documentation. Tokens are injected in memory into Git subprocess
configuration, never embedded in remote URLs or saved in the registry or Git config.
Private sync requires re-entry of the token. The dashboard does not store repository
credentials in localStorage or sessionStorage. This is not a guarantee of memory
zeroization, protection from OS-level debugging, swap, or a compromised local machine.

Default hosts are github.com, gitlab.com, bitbucket.org. To extend them, configure exact
DNS names before starting the server:

~~~bash
export VERIOPS_ALLOWED_GIT_HOSTS="gitlab.example.com,git.example.com"
python3 scripts/start.py
~~~

No wildcard allowlist, embedded credentials, query strings, local paths, SSH, git://,
IP literals or redirects. By default every DNS answer must be globally routable. A per-operation
loopback proxy connects only to the validated numeric addresses for that origin, and
Git retains normal TLS certificate/hostname checks. Inherited Git config, proxies,
credential helpers, tracing, hooks and submodule recursion are disabled for connector
operations. VERIOPS_ALLOW_INSECURE_HTTP_GIT=1 enables public HTTP origins for development
only; it does not allow private/loopback addresses or tokens over HTTP. Custom private
network hosts need a separate approved connectivity architecture, not an SSRF bypass.

Sync / Pull Latest fetches the registered branch and fast-forwards only a clean managed
checkout. A shallow clone can be upgraded to full history without enabling execution.
The branch field accepts branch names (including slash-separated names); detached tags
or arbitrary commit SHAs are not supported by this onboarding flow. Remove Project
unregisters the project and optionally deletes only the managed checkout. If you keep
the checkout, the directory is retained and can be registered through the CLI; reconnect
with the same ID requires resolving that existing directory. IDs with retained audit history cannot be reused through web onboarding. CLI-registered paths
cannot be deleted by the web API. Existing audit evidence is retained.

The API endpoints are GET /api/git/providers, POST /api/projects/connect,
POST /api/projects/{id}/sync and DELETE /api/projects/{id} (JSON body:
{"delete_checkout":false}). Connect defaults to shallow, untrusted, auto_scan=true.
The loopback-only Host/Origin checks and configured viewer/operator roles apply.
Configure VERIOPS_OPERATOR_TOKEN and optionally VERIOPS_VIEWER_TOKEN for access control.
Do not expose this server publicly. Managed clones contain the remote source on local
disk; restrict OS access and use an encrypted volume when appropriate. No repository
test/build commands run during onboarding. A Git worktree is not a malicious-code sandbox.

QA uses a disposable bare repository served by a real authenticated HTTPS Git backend,
with a test-only DNS/CA override; production has no private-IP bypass. Provider-specific
live account authentication is not covered by those tests.

Managed sync refuses unexpected local Git configuration, alternate object stores and non-fast-forward history. Git subprocess timeout cleanup terminates the process group on POSIX; Windows process-tree behavior has not been independently tested.

## Architecture 360: local state, reporting and productivity

The local registry and audit-run indexes now use SQLite in .veriops/veriops.db (WAL,
5-second busy timeout). Legacy projects.json and runs/*/run.json are imported once;
the legacy files remain as migration backups, not authoritative records. Exact
verified patches and evidence artifacts remain in the existing run directories.
Back up the state directory before upgrading. Stop the old server before migration.
Metadata hashes and a chained local event ledger detect ordinary corruption or
inconsistent modification. An attacker with database write access can recompute
the chain; external signed anchoring is still required for adversarial tamper evidence. SQLite is local-only; the enterprise service still uses PostgreSQL.

~~~bash
python -m veriops.doctor
veriops doctor --json
veriops doctor --probe-provider
veriops export --format sarif --root . --output veriops.sarif
veriops ci-check --root . --base origin/main --fail-on BLOCKER,HIGH --sarif-out veriops.sarif
~~~

Doctor reports installed command versions and optional prerequisites. The explicit
provider probe checks TCP/TLS transport only; it does not send secrets or prove
model inference. MCP SDK availability is not proof of client registration; browser
binaries and sandbox isolation must be verified separately.

The CI gate scans committed HEAD and filters results to added/modified/renamed files
relative to the merge base. It fails on selected severities or incomplete scan
coverage. It does not scan uncommitted changes or distinguish pre-existing findings
within changed files. With no explicit base it uses GitLab merge-request base,
GitHub target ref, or the first parent of HEAD. Fetch adequate history before CI.
The SARIF report contains static review leads; source-located taint chains are
included only when the analyzer supplies them, not invented. The Python PHI logging analyzer additionally traces bounded, statically resolved
same-module direct calls (up to four call transitions); dynamic dispatch, imports,
cross-language and cross-service propagation remain outside that coverage.

### GitHub Actions example

Install VeriOps from a reviewed pinned release/commit in your CI environment.

~~~yaml
name: VeriOps policy gate
on: [pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: actions/setup-python@v5
        with:
          python-version: '3.13'
      - run: python -m pip install 'git+https://github.com/ashvins1912/VeriOps.git@REPLACE_WITH_REVIEWED_SHA'
      - run: veriops ci-check --root . --fail-on BLOCKER,HIGH --sarif-out veriops.sarif
      - uses: github/codeql-action/upload-sarif@v4
        if: always()
        with:
          sarif_file: veriops.sarif
~~~

Code scanning upload requires an eligible repository and permissions; forks may
not have write permission. Use a separate full export for complete repository
coverage rather than interpreting changed-file SARIF as a full scan.

### GitLab CI example

~~~yaml
veriops-gate:
  image: python:3.13
  variables:
    GIT_DEPTH: "0"
  script:
    - python -m pip install 'git+https://github.com/ashvins1912/VeriOps.git@REPLACE_WITH_REVIEWED_SHA'
    - veriops ci-check --root . --fail-on BLOCKER,HIGH --sarif-out veriops.sarif
  artifacts:
    when: always
    paths: [veriops.sarif]
~~~

For native GitLab SARIF ingestion, use a separate successful reporting job with
artifacts:reports:sarif on an eligible GitLab Ultimate instance (generally
available in GitLab 19.2). Do not pass SARIF as a legacy SAST JSON report. See
https://docs.gitlab.com/user/application_security/detect/sarif/ for supported
versions and failed-job ingestion behavior. Live external uploads are not verified.

### Dashboard shortcuts and scorecard

Ctrl+K / Cmd+K opens the command palette; search and Enter selects the first
enabled command, Escape closes the dialog. The onboarding checklist guides real
repo connection, scan and reproduction. Triage shows structural evidence and a source location, optionally requests an
operator-only current-commit preview with literals/comments masked, displays actual
bounded taint chains, pre-fills a fix plan, and copies a scoped MCP prompt. RED
evidence and execution/source disclosure consent are still required. The scorecard
uses latest complete scanned snapshots and historical verified patch outcomes;
no scan or missing denominator is shown as not measured. It is not HIPAA
certification, ROI savings, or a measure of actual production incidents.
See docs/ARCHITECTURE_AND_GAP_AUDIT.md for prioritized findings and outstanding
enterprise, accessibility and sandbox gates.

Legacy backup JSON files are retained for rollback and may contain historical material; inspect and securely archive them. Stop old servers before migration. POSIX dead-process recovery uses PID checks; on Windows or PID reuse, stale reservations may need explicit offline recovery. The SQLite reservations coordinate local API instances using the same state namespace, not arbitrary external Git clients or untrusted test processes.

### Docker acceptance verification

The GitHub Actions docker-local job builds the default image, runs scripts/smoke_docker.py against the real container, and builds the separate enterprise target. The smoke test checks clean startup, non-root execution, installed dependencies, Chromium launch, a real committed-source scan, Host/Origin rejection and persistence with RBAC after container recreation. It creates and removes a disposable repository and volume. Run locally with `docker build -t veriops:local . && python3 scripts/smoke_docker.py veriops:local` (Python is needed only on the host for this test driver, not for application startup).

## Connector boundary upgrades

Start with `python3 scripts/start.py` (installs the Python package and PyYAML in .venv, builds the frontend). For manual setup: `python3 -m venv .venv`, activate it, then `python -m pip install -e '.[test,mcp]'` before starting the server. PYTHONPATH alone does not install dependencies.

Use Test Connection to inspect remote branches/tags, then re-enter a private credential to clone. POST /api/git/test-connection uses the same pinned proxy; credentials must never be sent via GET or URL parameters. A failed Git operation cannot always distinguish invalid auth from transport failure. A successful operation without a credential challenge is reported public (not proof of valid token).

Private network access requires BOTH explicit hostnames in VERIOPS_ALLOWED_GIT_HOSTS and RFC1918 CIDRs in VERIOPS_PRIVATE_GIT_CIDRS. Mixed public/private DNS answers, link-local, metadata, IPv4-mapped and other special-use addresses remain blocked. VERIOPS_ALLOW_LOOPBACK_GIT=1 additionally permits explicitly listed DNS names resolving only to loopback for local testing. Do not enable this on a shared server. HTTPS certificate verification remains mandatory; HTTP cannot carry credentials.

Branches track fast-forward updates. Tags and commit SHAs pin the resolved commit; sync does not follow moved tags. Explicit ref switches stage a fresh checkout and revoke trust. Full SHA fetch falls back to advertised history; abbreviated SHA resolution fetches full advertised histories and rejects ambiguous matches. A full clone provides complete ancestry of the selected commit, not necessarily every branch. Unadvertised unreachable objects may be refused by the remote.

All web clones start read-only. Authorize the exact current full-history revision with a non-sensitive operator note, then scaffold a starter recipe outside the repository. Fill the actual expected RED identifiers and candidate patch path; register the reviewed recipe using the existing CLI with --trust-execution. An empty starter cannot heal. Branch advancement revokes trust. Authorization receipts are append-only application records and included in the local audit hash chain, not externally signed.

Askpass uses a one-time-per-field, short-lived local broker and a random capability. Helpers contain no credentials. Python/browser string copies, OS swap, same-user process inspection, and storage media erasure cannot be guaranteed. Use a dedicated OS account, encrypted storage and restricted processes. Windows process trees use Job Objects; use native executables (node.exe plus the Playwright JS entrypoint) rather than .cmd wrappers for browser recipe commands.

Opt-in live verification: set VERIOPS_RUN_LIVE_GIT=1 and VERIOPS_TEST_GITHUB_URL/TOKEN, VERIOPS_TEST_GITLAB_URL/TOKEN, or VERIOPS_TEST_BITBUCKET_URL/TOKEN (optional matching _USERNAME), then run `python -m pytest -q -m live_git`. Use private disposable test repositories with a branch and tag, least-privilege credentials, and no production PHI. Normal CI skips these tests; never put tokens in a command argument, committed config, or shell history.

### Repository status and live milestones

Open Repository status from the sidebar or command palette to see every connected repository, its readiness, latest/active audit, last completed scan, and next action. Audit stages are persisted in SQLite by the worker when actual milestones start and finish. A read-only scan has discovery and report stages only; RED/PATCH/GREEN are not applicable. A blocked run marks its current stage blocked and later stages not run. The milestone bar counts completed stages, not elapsed-time percentage or ETA. Historical runs predating this feature do not have fabricated timelines. Live status refreshes approximately every two seconds. Git clone/sync byte-level progress and external enterprise workers are not tracked by this local audit timeline.

## Universal VeriOps 4.0

See [Universal workspace, AI security, AIBOM, migration, requirements and QA Lab guide](docs/UNIVERSAL_4.md) for supported commands, setup and limitations.

## VeriOps 5.0 release candidate — defect review, scoped repair and reports

The release branch extends the existing workspace, provider, compliance, QA Lab,
repository milestones and Docker workflows. Use the Docker quick start above;
no API key or database is required for local scans. The enterprise QA Compose
profile remains separate. Local startup is not a public SaaS deployment.

### Defects, cryptography and reports

~~~bash
veriops defect-audit --root /path/to/repo
veriops discover --root /path/to/repo --policy-pack hipaa_phi,tenant_isolation,change_guardrails,ai_security,pqc_and_zero_trust
veriops export --root /path/to/repo --format md --output report.md
veriops export --root /path/to/repo --format json --output report.json
veriops export --root /path/to/repo --format xlsx --output report.xlsx
veriops verify-provenance --root /path/to/repo --manifest report.json
veriops generate-shield --root /path/to/repo --output reviewed-shield
~~~

Choose the optional PQC/zero-trust pack in Workspace & QA Lab and save the
repository profile to apply it to verification. It flags recognizable legacy
crypto, weak key configuration and disabled TLS verification; it does not
certify cryptographic or post-quantum readiness. Defect analysis is bounded
AST/pattern matching, not universal control-flow analysis.

Reports combine current committed static findings, policy findings, migration
risks and AIBOM references. Excel has four styled/filterable sheets. No raw
source, provider credentials, test fixtures or candidate diff bytes are included
in these reports; use the existing separately verified patch download. Source
paths and model names may still be sensitive; treat exports as confidential.
Pattern redaction cannot guarantee detection of arbitrary PII/PHI. Coverage
limits and unavailable historical measures are explicit.

Provenance includes SHA-256 hashes of bounded tracked Git blobs, an ordered
Merkle tree, selected policy digests and an optional exact patch digest.
Omitted blobs are counted and completeness is false when any are omitted.
Set a separate high-entropy VERIOPS_PROVENANCE_HMAC_KEY (at least 32 characters)
in the trusted local environment for authenticated manifests; verify with the
same key. Without it the manifest is an integrity checksum, not a signature;
HMAC is not a public-key signature, external attestation or immutable ledger.
Verification reconstructs the recorded commit and current policy definitions,
not the mutable working tree. Keep the original manifest and exact patch bytes.

Runtime Shield generates deliberately restrictive deny-all NetworkPolicy and
seccomp scaffolds plus a checklist, **not deployable workload-specific profiles**.
No network-flow/syscall evidence has been measured. Review and test the actual
workload's required connections and syscall allowlist before applying anything.

### Scoped zero-test repair (host CLI with Docker)

The initial autonomous repair capability recognizes only a narrow, simple
Python function with an empty mutable list default, one literal append and
return of the same list. It creates a fixed synthetic characterization and
reproduction harness and attempts up to three discovered candidates. It requires
explicit trusted execution, an immutable local Docker image ID, no existing
recognized test suite and complete bounded Python inventory. It does not invent
tests for arbitrary Java/JS/SQL or use AI-generated executable code.

~~~bash
docker build -t veriops:local .
export VERIOPS_HEAL_SANDBOX_IMAGE="$(docker image inspect --format '{{.Id}}' veriops:local)"
veriops auto-heal --root /path/to/repo --confirm-trusted-code --output scoped-result.json
~~~

Run this CLI from the host with the native Python package installed. The
sandbox uses --network none, read-only filesystem and input mount, no
capabilities, non-root UID, PID/memory/CPU/time bounds and no implicit image
pull. The local dashboard container intentionally has no Docker socket; do
not mount it to enable repair. A host-native dashboard can invoke the configured
sandbox with explicit repository authorization. Docker access itself is a
privileged host operation: use a reviewed local runtime and image, not a
remote/untrusted daemon.

A result of verified_scoped means the fixed harness failed RED and passed GREEN,
preserved caller-provided list identity and data, and passed static candidate
policy gates. It is not a full application regression or a general verified
remediation. No changes are applied to the live checkout. Existing test suites
must use the reviewed full RED/GREEN verification workflow instead. Unsupported
cases fail closed. The Docker job runs a real isolated scoped reproduction test;
ordinary pytest runs skip it unless an approved image is configured.

See [release assessment](docs/RELEASE_5_ASSESSMENT.md) for explicit acceptance
gates and outstanding enterprise engineering boundaries.

## Intelligence and accuracy foundation (P0)

Run `veriops benchmark --output accuracy.json` or select **Synthetic accuracy benchmark** in Workspace & QA Lab. The report records labeled positive/negative cases, TP/FP/FN/TN, precision, recall, F1 and dataset/policy digests. It is a small authored smoke corpus, not a held-out real-world accuracy evaluation. CI uploads the report alongside existing evidence.

Repository scans use bounded Git blob batches (up to 64 blobs / 4 MiB per invocation) and a bounded in-memory file-local policy result cache. Cache keys include project identity, source hash, rule contents and evaluator version. A changed file is re-evaluated; unchanged file-local results may be reused. The whole repository still gets source inventory and discovery processing. No source cache is persisted. The system map's analysis_work reports reuse/evaluation and whole-snapshot cache hits, not estimated speedup.

Scoped auto-heal compares two alternatives for one supported Python defect at a time. A unique sentinel preserves explicit None failure behavior, and the same sandbox harness checks positional and keyword arguments, repeated calls, identity, and state isolation. Missing or failed RED, GREEN, characterization, policy, coverage or integrity evidence excludes a candidate. Equal-evidence candidates are ordered by new duplicate leads, changed lines and stable patch digest. A winning scoped candidate is not a full application regression proof. The QA Lab shows ranking reasons and rejected gates. Full weighted ranking awaits independent compatibility, mutation-test and performance measurements.

See [intelligence roadmap](docs/INTELLIGENCE_ROADMAP.md) for implemented scope and acceptance criteria for subsequent phases.

## P1/P2 intelligence increment

From the native installation, use Workspace & QA Lab or these commands:

```bash
veriops semantic-index --root /path/to/repo --output semantic.json
veriops impact-analysis --root /path/to/repo --base "$(git -C /path/to/repo rev-parse HEAD^)"
veriops contract-diff --root /path/to/repo --base "$(git -C /path/to/repo rev-parse HEAD^)"
veriops declared-contracts --workspace commerce
veriops performance-profile --root /path/to/repo --iterations 3
```

The semantic index resolves bounded Python top-level import/direct-call candidates. Java/JS/TS names are lexical only. Dependency impact follows old and new import graphs and suggests tests; it does not skip full regression. Direct OpenAPI comparisons report changed routes, authentication, fields and response types. References and advanced constraints are not automatically resolved.

For declared workspace contracts, commit a root veriops-contracts.json containing a list of objects with protocol, name, role (producer or consumer), fields (flat name/type map) and required (field-name list). Supported protocol labels are kafka, rabbitmq, grpc, graphql and http. These declarations are not native protocol schema verification.

Provider overrides require separately approved server configuration when the driver differs from the default. Use VERIOPS_AI_<DRIVER>_BASE_URL and the corresponding VERIOPS_AI_<DRIVER>_API_KEY, or explicit Bedrock enablement and approved AWS credential chain. No global key fallback for a different driver. The recommendation function ranks comparable approved evaluation summaries; no automatic model dispatch.

Set VERIOPS_VERIFY_WORKERS=2 for two local candidate workers on the host; default is one. Each candidate retains its existing independently bounded Docker sandbox. The fixed negative controls must fail as expected before a scoped candidate is eligible. No general mutation testing claim. Profiling records observed cold/warm wall time and process CPU time; cache bytes are not total memory. See docs/INTELLIGENCE_ROADMAP.md for remaining scope.

## Reliability and shared report analysis

Managed repository verification requires a reviewed recipe registered against the
authorized revision. The registration binds both recipe and patch digests.
If either changes, review and register the recipe again before verifying.
Older managed registrations without these digests also require re-registration.
CLI-trusted development recipes remain supported; native execution is not an
untrusted-code sandbox.

Reports reuse committed Git blobs within a single request and record actual read
and reuse counts in JSON. Interrupted local runs are marked blocked only when
the previous process owner is conclusively absent or replaced; uncertain owners
are not reclaimed. No automatic interrupted mutation retry is performed. Inspect
evidence and any remaining test processes before retrying.

See docs/ARCHITECTURE_RELIABILITY_REVIEW.md for remaining architecture work.

## Optional production foundation controls

Offline reviewed test execution on a trusted host:

```bash
docker build -t veriops:local .
export VERIOPS_EXECUTION_MODE=docker
export VERIOPS_TEST_SANDBOX_IMAGE="$(docker image inspect --format '{{.Id}}' veriops:local)"
veriops heal --recipe /path/to/reviewed/recipe.json --output evidence
```

Pytest, Node, Maven, Gradle and Playwright have offline support subject to reviewed image and dependency preparation; unsupported configurations fail closed. See [offline adapters](docs/OFFLINE_ADAPTERS.md). Native execution remains trusted-development-only. No Docker socket should be mounted in the dashboard container.

Enterprise RLS is opt-in: initialize the schema with the administrative DSN, create a dedicated restricted database login through your database administrator, run `python -m veriops.enterprise init-rls --role <restricted_role>`, and configure `VERIOPS_TENANT_DATABASE_URL` for the tenant API. Keep administrative and tenant credentials separate and out of source control. The existing read-only scan queue renews fenced leases; queued jobs can be cancelled via POST /v1/runs/{id}/cancel. Running cancellation marks the job for fenced result discard; it is not immediate process termination. Configure the same VERIOPS_TENANT_ACTIVE_SCANS (default 2) on every worker.

Authenticated /api/telemetry (local) and /v1/telemetry (enterprise) expose aggregate Prometheus request metrics. Existing startup requires no collector. Audit history supports pages of 100; the UI loads older pages on demand.

```bash
veriops benchmark --dataset cases.json --output accuracy.json
veriops scale-profile --files 1000 --output scale.json
```

See [production foundation acceptance](docs/PRODUCTION_FOUNDATION.md) for setup constraints, measurement methodology and remaining production boundaries.

### Enterprise scoped findings

Admin, QA and operator can run all committed-source QA Lab operations and select eligible DeepSystemAnalyzer findings for exact candidate verification. Open completed QA evidence, choose a finding, verify its project and immutable revision, wait for the existing reviewed revision/image approval, explicitly consent to isolated verification and queue the job. The worker verifies the selected target and expected patch digest, not an unrelated first defect. Viewer can inspect/export only. Distributed candidate workers must be configured by the deployment administrator; independent revision/image approval remains a CLI-controlled security boundary. No target code runs on the host and no patch is automatically applied. Unsupported findings and repositories with existing test suites require a reviewed full recipe.

### DeepSystemAnalyzer parser readiness

The local and enterprise Linux x86_64/aarch64 image definitions now install the same binary-only hash-locked native parser and Z3 dependencies before serving requests. Native development installs can use `python -m pip install --only-binary=:all: '.[deep-native]'` in a reviewed environment. ARM64 native parser wheels are hash-pinned but full ARM64 application builds are not CI-certified. Run `veriops deep-doctor` (nonzero if any bundled adapter fails) and rebuild the actual API/worker image, not just the frontend. The report shows worker-local parser readiness and distinguishes unavailable core, missing grammar, incompatible grammar and source syntax errors. SQL, Protobuf, GraphQL, SCSS and Prisma Tree-sitter grammars are not bundled; specialized declaration checks may still operate. Syntax parsing does not establish complete framework dataflow or runtime integration. Do not auto-install dependencies while scanning customer repositories.

### Reviewed offline runtime integration evidence

For trusted operator-owned Git repositories, use `veriops deep-runtime --root REPO --plan PLAN.json --plan-sha256 REVIEWED_SHA256 --confirm-isolated --output evidence.json`. Plan JSON fields: `revision`, `source_report_sha256` (from the same environment's committed DeepSystemAnalyzer report), `adapter` (pytest/node/maven/gradle), `image` (reviewed local sha256 image configured in the appropriate sandbox environment variable), `expected_test_ids`, `test_paths` (pytest only), `finding_ids`. Review the plan and source before running; exact test identities, no skips or extra tests, exit zero and the approved image are required. No external network, no host target execution, no patch application or production approval. A reviewed suite can test loopback services and disposable DBs inside the container; service dependencies must already be in the reviewed image or fixture.

### Reviewed runtime UI actions

Open **Reviewed runtime** in the local navigation or the runtime panel on Enterprise Projects. Select a host-reviewed digest plan, confirm isolation, queue and inspect Audit history / Evidence. See `docs/DEEP_SYSTEM_ANALYZER.md` for the read-only approval directory convention and worker requirements. No CLI command strings or arbitrary host paths are accepted from the browser.

### Command center

The Command center maps the complete main CLI and enterprise CLI command inventory to registered-project UI workflows or clearly identified host-only controls. UI navigation opens typed forms, not a terminal. Some CLI-only variants (archive input, arbitrary output paths, independent holdout datasets, host backup/recovery and deployment bootstrap) are deliberately not exposed. A regression compares the catalog with parser declarations to catch unmapped new commands.

### Reviewed command coverage

Open **Command center → Open operation**, or **Reviewed commands**, select the registered project and approved plan, confirm and queue. The host provisions `VERIOPS_COMMAND_PLAN_DIR` read-only on API and worker. See `docs/DEEP_SYSTEM_ANALYZER.md` for the plan schema, input slots and safety boundaries. Reviewed archive analysis never extracts or executes members. Independent benchmarks require separately reviewed data; the UI does not create independent labels.

### SQL defect analysis

Defect audit, unified committed-source scan and DeepSystemAnalyzer share seven bounded SQL statement rules: unfiltered mutations, literal tautological mutations, NULL comparison, NOT IN with literal NULL, literal zero division, simple INSERT arity and repeated unquoted CREATE TABLE columns. Comments and quoted text are separated from executable tokens; procedural/complex dialect constructs and token-budget limits are explicitly unresolved. SQL is never executed by static analysis. Compliance and migration review remain complementary, not a substitute for defect rules. No automatic SQL repair or dialect-wide accuracy claim.
