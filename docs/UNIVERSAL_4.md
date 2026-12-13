# Universal VeriOps 4.0 — capability boundaries

Local-first extension of the verification pipeline. New audits use committed source, not arbitrary uncommitted files. Workspace results are revision-pinned per member, not an atomic distributed snapshot.

## Workspace and regulatory review
Register repositories with the existing project CLI or dashboard. Then:

~~~bash
veriops workspace add --id commerce --projects web api --topology fullstack_pair
veriops discover --workspace commerce --output workspace.json
veriops integration-audit --workspace commerce --output integration.json
veriops discover --root . --policy-pack hipaa_phi,ai_security,dpdp_india,gdpr_privacy,pci_dss,fintech_integrity,owasp_llm_2026
~~~

The Workspace & QA Lab can select regulatory packs and run individual audits. Workspace packs are stored. Save repository profile persists extra packs; default policy gates remain mandatory for remediation. An explicitly selected workspace augments a proposal's policy gates. An ad hoc compliance audit may use a narrower selection, which does not weaken the verification gate. Pack names describe engineering review categories, not legal certification. The OWASP-named pack is a local technical mapping, not an authoritative OWASP 2026 standard implementation. Contract analysis matches relative literal HTTP calls and event names; dynamic routing, schema/auth compatibility, broker ownership, gRPC and GraphQL require further evidence.

## AI providers
Set VERIOPS_AI_PROVIDER to openai_compatible (default), anthropic, gemini, azure_openai, bedrock, or auto; set VERIOPS_AI_BASE_URL to the approved API prefix and VERIOPS_AI_MODEL to an available model. Set VERIOPS_AI_API_KEY only in the local environment if needed. For example, Ollama's OpenAI-compatible loopback /v1 endpoint or Anthropic's HTTPS /v1 endpoint. Azure uses a deployment-specific API prefix and VERIOPS_AZURE_API_VERSION. Bedrock requires the optional bedrock dependency and AWS SDK credentials/region. No tool execution is allowed. Source disclosure remains explicit. Provider catalog/health reports configuration, not successful live inference. The repository AI profile overrides the chosen workspace profile, then server defaults. Select an optional workspace profile in AI proposals. Endpoint and credentials always remain server-owned. A driver override must match the locally configured endpoint protocol.

## AIBOM, dependency and migration analysis

~~~bash
veriops aibom --root . --output aibom.json
veriops supply-chain --root . --output dependencies.json
veriops migration-audit --root . --output migrations.json
veriops ci-check --root . --base origin/main --sarif-out veriops.sarif
~~~

AIBOM inventories observable model/library/vector store/MCP references in CycloneDX-shaped output. It is not a complete SBOM or runtime inventory. Optional allowlist is available through the audit API. Dependency review reports unverified registry identities and exact normalized duplicate Python function bodies, including new duplicate leads from static diff review; Optional --verify-registries checks up to ten public npm/PyPI package names, identity and observed age; it sends those names to the registries, never source or credentials. Similar known-package spellings and recent/missing packages are review leads. Downloads and package safety are not established. Migration rules flag static patterns without executing a migration; dialect-specific and actual backward compatibility require staging verification. CI includes migration leads for changed files.

## Requirements and incident traceability

~~~bash
veriops verify-jira --project api --spec-file acceptance.md
veriops verify-jira --project api --issue PROJ-123
veriops incident-guard --project api --incident-file redacted-incident.md
~~~

For Jira configure JIRA_BASE_URL (approved HTTPS prefix), JIRA_EMAIL for Cloud Basic auth and JIRA_API_TOKEN in the local environment. Offline criteria should have AC-1, AC-2 markers; code and tests explicitly reference them. Matching references are PARTIAL until behavior is executed and reviewed. Incident analysis returns source candidates and reproduction steps, not fabricated tests or patches. Use the existing trusted QA plan workflow to verify a committed reproduction.

## Authorized QA
Use disposable loopback services you own. For private staging, an administrator must explicitly set VERIOPS_ALLOWED_TARGET_HOSTS to exact hostnames; all addresses must be RFC1918, with DNS pinned per operation. Public destinations and metadata/link-local addresses remain blocked. Every active run requires explicit confirmation. No credentials, arbitrary query parameters, redirects, or state-changing requests. Read-only requests can still change state on an incorrectly implemented service.

~~~bash
veriops pentest --target http://127.0.0.1:3000/health --confirm-authorized
veriops load-test --target http://127.0.0.1:3000/health --confirm-authorized --vus 2 --duration-sec 5
veriops chaos-test --target http://127.0.0.1:3000/health --confirm-authorized --latency-ms 500 --error-rate 20
~~~

HTTP posture samples headers, cookies, CORS and an optional declared protected endpoint. No exploit fuzzing, cross-role replay, port enumeration or mutating CSRF probes. Load is capped at 30 seconds, 2000 requests and configured VUs (20 default, 100 hard cap). Chaos simulates delay/errors/malformed JSON through a fixed-route ephemeral proxy; it measures upstream response and probe outcomes, not proof of UI retry/fallback behavior. Never use it against production.

## Release gates
Live AI/Jira/provider account tests require credentials. Full regulatory certification, cross-language semantics, package registry reputation, external signed audit anchoring and untrusted execution sandboxing remain separate gates. No release claim is valid until exact-head CI is green.
