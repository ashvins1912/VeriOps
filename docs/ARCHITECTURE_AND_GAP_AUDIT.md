# 360° architecture and gap audit

Baseline: fc6c83f5966acf4c41cc302112632be98e1fdaa2. Scope: recursive repository inventory; reviewed runtime modules, policy packs, API/CLI/MCP/enterprise boundaries, UI, launcher and CI definitions, plus representative tests and previous CI evidence. This is a source review, not a penetration test, compliance certification or complete line-by-line review of every fixture. Existing enterprise roadmap remains applicable. Severity is engineering priority, not CVSS.

## Current and target architecture

```mermaid
flowchart TD
  UI[React local dashboard] --> HTTP[Loopback HTTP / optional role tokens]
  CLI[CLI] --> Core[Discovery and verification]
  MCP[MCP stdio] --> Core
  HTTP --> Registry[JSON registry and in-memory active run]
  HTTP --> Core
  HTTP --> Git[Origin-pinned HTTPS connector]
  Git --> Repo[Managed checkout]
  Registry --> Files[JSON run indexes and evidence files]
  Core --> Repo
  Core --> Worktree[Trusted detached worktree]
  Core --> AI[Opt-in AI provider]
  SaaS[Separate enterprise REST API] --> PG[(PostgreSQL queue and tenant metadata)]
  PG --> Worker[Read-only scanner]
```

```mermaid
flowchart TD
  UI[Accessible local workspace] --> API[Bounded HTTP adapter]
  CLI[CLI and CI gate] --> Services[Shared application services]
  MCP[MCP tools] --> Services
  API --> Services
  Services --> DB[(SQLite WAL local metadata)]
  Services --> Core[Policy and verification engine]
  Services --> Reports[SARIF and measured scorecards]
  Core --> Artifacts[Revision-bound evidence files]
  Core --> Git[Validated Git operations]
  Core --> AI[Consent and redacted provider context]
  Core -. future .-> Sandbox[Separate isolated execution data plane]
  SaaS[Enterprise API] --> PG[(PostgreSQL tenant store)]
```

Local SQLite is not a replacement for enterprise PostgreSQL. Keep exact patch bytes and digest verification separate from redacted diagnostic metadata. Do not rewrite verified patches to redact secrets; reject sensitive candidate material before export. Do not expose raw PHI source in triage by default.

## Findings and remediation

| Persona | Severity | Module | Impact | Concrete remediation |
|---|---|---|---|---|
| Architect | HIGH | projects.py: registry read/modify/write | Per-instance RLock cannot prevent lost updates across CLI and server | SQLite BEGIN IMMEDIATE transactions; migrate legacy records once |
| Architect | HIGH | server.py: AuditStore | Per-process active job and JSON indexes cannot coordinate multiple processes; restart can misclassify live jobs | Transactional metadata and atomic active-run reservation; document single-server lifecycle until fencing is implemented |
| Architect | MEDIUM | server.py | Git network operation holds global lock, synchronous inventory and polling can block | Bounded operations, cache revision, future worker queue and explicit cancellation |
| Architect | MEDIUM | pipeline.py, adapters.py, proposals.py | Duplicate worktree lifecycle and adapter logic | Share containment/secret safeguards now; consolidate execution lifecycle separately |
| Architect | HIGH | enterprise.py | Separate PostgreSQL model has no production RLS/SSO and read-only worker | Preserve enterprise store; RLS/OIDC and isolated execution remain separate gates |
| Security | HIGH | server.py | Unbounded request rate; older POST path lacks read timeout and transfer-encoding rejection | Local rate limiter, bounded JSON framing, timeout |
| Security | HIGH | server.py: detail, pipeline.py, policy_engine.py | Evidence and recipe paths can traverse symlinks in writable local state | Central containment checks; reject symlink evidence and relative escapes |
| Security | HIGH | proposals.py | Consent does not remove recognizable secrets in source or provider output | Redact prompt; reject secret-bearing code responses rather than mutate patches |
| Security | HIGH | adapters.py, pipeline.py, guardrails.py, MCP | Trusted repository code can access OS files/network; Git worktrees are not sandboxes | Continue explicit trust; separate OS-level sandbox remains mandatory for untrusted SaaS |
| Security | MEDIUM | discovery.py, policy_engine.py | Static aliases/regex cannot prove cross-service taint or encryption/RLS | Report coverage and uncertainty; no fabricated taint chains |
| Security | MEDIUM | git_connector.py | Origin pinning already present; size/disk budgets and adversarial live-provider tests incomplete | Future quotas/transport review; retain TLS, allowlist, no token persistence |
| Security | MEDIUM | access.py, frontend/api.js | Optional local auth; API token stored in sessionStorage, XSS risk | No new token persistence; future memory-only session/SSO; retain contract |
| Security | MEDIUM | pipeline.py, run evidence | Patch SHA-256 protects bytes but JSON metadata can be altered by local writer | Hash metadata records; external signed append-only audit log future |
| Security | MEDIUM | pyproject.toml, frontend/package.json, CI, Dockerfile | Version ranges, unpinned actions and base images | Lock dependencies, SBOM and image signing in supply-chain release epic |
| Integration | HIGH | cli.py, pr_review.py | No SARIF or changed-file gate | SARIF 2.1.0 and merge-base-aware ci-check |
| Integration | MEDIUM | github_publish.py, enterprise.py | GitHub CLI publish and signed ingress exist; no complete App lifecycle or GitLab webhook | Native CI examples now; provider-specific live integration and publication separate |
| Integration | MEDIUM | mcp_server.py, integrations/vscode | MCP stdio implemented; ACP and IDE registration not verified | Doctor reports SDK/config evidence only; ACP conformance future |
| Integration | MEDIUM | scripts/start.py, proposals.py | Missing diagnostics for toolchains and model reachability | Bounded doctor, explicit provider probe (no source/credentials) |
| BA | HIGH | App.jsx | Empty state and separate scan/proposal tabs hide prerequisites | Three-step guided flow, actionable triage, show trust and RED requirements |
| BA | MEDIUM | server.py, App.jsx | No workspace measured scorecard | Latest scanned snapshot counts, measured run duration and blocked candidate counts; unknown if no evidence |
| BA | MEDIUM | Git connector, proposals | Private sync requires credential again; reviewed RED recipe is manual | Explain security rationale and next step; never persist Git tokens or fake repro |
| QA | MEDIUM | frontend/playwright.config.js | Fixed port 8000, registry shared across browser cases | Dedicated ephemeral test server/registry; preserve existing smoke tests |
| QA | MEDIUM | tests, integration, CI | Linux-only CI, controlled provider response, HTTPS fixture and browser evidence not real external accounts | Maintain fixture tests, add feature negatives; cross-platform/live account verification remains open |
| UX | MEDIUM | App.jsx | No global command search; finding content fragmented | Keyboard palette, triage dialog with prefilled proposal and MCP prompt |
| UX | MEDIUM | styles.css, App.jsx | Focus, live status and dialog labeling inconsistent; no measured WCAG conformance | Visible focus, semantic controls, accessible dialogs, contrast check and keyboard E2E; formal accessibility review remains |
| UX | LOW | App.jsx | Jargon and no quick diagnostic affordance | Glossary and environment doctor panel |

## User journeys

| Persona | Connect | Scan and triage | Generate and verify | Export |
|---|---|---|---|---|
| Solo developer | Web connector is available; empty state still CLI-oriented | Polling and tab switches obscure next step | Full history, explicit trust and exact RED are necessary but unclear | Existing verified patch download; add palette and SARIF |
| Security engineer | Allowlist requires local administrator restart | Static vs confirmed findings distinction exists but no triage drawer | Must reproduce before fix; source disclosure explicit | Add CI gate and standardized SARIF; no auto-merge |
| Healthcare lead | Read-only default appropriate | PHI pack shows heuristic leads; no readiness view | Avoid displaying raw PHI or sending unreviewed source | Scorecard is risk indicator, not HIPAA attestation |
| QA lead | Toolchain setup discovered only on error | Browser evidence opt-in; no readiness checklist | Reviewed Playwright recipe and loopback app required | RED/GREEN evidence present; report measured duration and blocked attempts |

## Implementation priorities and release gates

P0: SQLite transactional metadata and legacy migration, containment/redaction/rate limits, tests for lossless migration and concurrency. P1: SARIF/CI/doctor/metrics, evidence semantics and CLI integration. P2: keyboard and triage UX with guided onboarding, browser coverage. P3: isolated execution, OIDC/RLS, actual provider accounts, ACP, formal WCAG audit, signed external audit ledger and supply chain hardening. Do not describe P3 as complete merely because local QA passes. No runtime demo data; use real registered repos or isolated test fixtures. Scores are heuristic, MTTVF is elapsed verification run time (not total remediation lead time), and blocked candidates are not proven prevented production incidents. Missing denominator returns null.
