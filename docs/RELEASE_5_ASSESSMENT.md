# VeriOps 5.0 release assessment

Baseline: b5ebf601894310a91aa7da37814c5c3ceabee0f3. PRs 9, 10, 11 and 12
already merged before this release branch was created. Main run 49107127883
reported nine successful jobs. No redundant merge of obsolete branches is
needed. The release candidate builds on that exact main revision.

## Scope and release gates

| Area | Candidate scope | Remaining acceptance boundary |
|---|---|---|
| Local and enterprise profiles | Existing Docker/Compose, local SQLite, enterprise PostgreSQL retained | New head must pass full CI; external production deployment is not implied |
| Workspace & QA | Existing profile selector, topology, compliance, Jira/incident traceability, read-only posture, bounded load/chaos | Comprehensive schema/auth contract proof, live provider/Jira credentials, cross-service analysis and full active security testing are not established |
| Defect analyzer | Python structural leads, limited JS/TS/Java lexical leads | Whole-program CFG, async race and resource lifetime analysis, SQL defects incomplete |
| Auto-heal | Narrow deterministic Python list-default repair with isolated synthetic harness, up to three candidate attempts | Not a generic AI-generated repair or whole-suite proof; unsupported stacks and existing test suites blocked |
| Cryptography | Optional static weak-crypto/TLS configuration pack | Not a PQC inventory/transition certification; service identity checks incomplete |
| Runtime Shield | Review-only restrictive templates | Workload-derived traffic and syscall allowlists need actual tracing and staging validation |
| Provenance | Bounded raw-blob Merkle SHA-256, policies, patch hash, optional HMAC | No public-key signing or external trust anchor; omitted data is explicitly marked |
| Exports | MD/JSON/XLSX static findings, migration and AIBOM | Historical business KPIs and raw patch bytes excluded; separately verified evidence remains authoritative |
| Secret hygiene | Structural evidence, existing recognizable-secret redaction, no raw response/source in new reports | Cannot guarantee removal of arbitrary PII/PHI; protected storage and independent DLP review remain required |
| SaaS readiness | Existing local operator RBAC and enterprise QA | OIDC, production tenant RLS, hardened execution data plane, formal accessibility and penetration testing remain open |

## Release procedure

1. Verify the candidate head and every required CI job, including actual Docker
   isolated scoped repair and browser export acceptance. Do not merge a red,
   cancelled, stale or untested head.
2. Confirm current main has not diverged and PR is mergeable. Review changes,
   especially existing contracts and trust boundaries.
3. Merge only the checked head; verify post-merge CI and retain backup.
4. Keep optional live Git provider tests separate from normal CI; do not claim
   live verification when credentials were not supplied.
5. Do not advertise 100% production readiness without independent security,
   isolation, compliance, availability, and live deployment acceptance.
