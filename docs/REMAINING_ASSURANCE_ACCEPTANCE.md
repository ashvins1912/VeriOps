# Remaining assurance acceptance matrix

This is an evidence-based implementation backlog, not a certification or a percentage score. Each row stays open until its stated evidence exists. Review checkpoint: 2026-12-14; source baseline df0373d02e83fded246385c565260d25d32c26ec. Subsequent accuracy changes through 6ef0c9ea050c1fc0757e4f36b2d9f2167bb84dcd require new CI.

## Verified baseline

- Push engineering run [49311677898](https://github.com/ashvins1912/VeriOps/actions/runs/49311677898): all 11 jobs passed; Python 3.12 log: 289 passed, 12 skipped. PR run 49311692568 had cancelled macOS and Docker jobs; aggregate acceptance failed. Skips are not passes.
- Supply-chain run [49311677889](https://github.com/ashvins1912/VeriOps/actions/runs/49311677889): wheel hash jobs passed, image gate failed. Downloaded artifact 16764871391: archive SHA-256 d1ce00922290c19f6217b9b53fa15b3ce208db3220f566ae065aa614a348d80a; all 13 internal checksums and source revision verified. Local image: 23 HIGH (22 tar 7.5.22, 1 setuptools 70.3.0); enterprise and JVM: zero reported HIGH/CRITICAL. This does not prove vulnerability absence.
- Accuracy changes: external benchmark abstains on unsupported combinations, empty source and invalid Python; rejects duplicate JSON keys. Holdout validates outcome types and actual language coverage, exposes confusion counts, abstentions and false-positive uncertainty. Regression tests committed, not yet executed at this checkpoint.

## Open engineering work

| Priority | Scope | Required completion evidence |
| --- | --- | --- |
| P0 | Local runtime tooling security | Compatible hash-pinned npm/tar and Python tooling replacement, unchanged installation/browser/adapter smoke tests, strict three-image scan with zero HIGH/CRITICAL. Do not suppress scanner metadata or promote a failed replacement. |
| P0 | Exact release candidate | All required push and PR jobs green, matching candidate tree and reviewed required branch protection; complete signed acceptance. |
| P0 | Enterprise dependency reproducibility | Reviewed platform-specific fully resolved wheel hashes, isolated offline install, dependency integrity and enterprise image smoke. |
| P1 | Transport/perimeter | Supported static and loopback TLS/HEAD checks are limited. Verify actual approved sandbox redirect, protocol and endpoint behavior, bounded probe budgets and complete evidence. |
| P1 | Adversarial QA | Existing synthetic authorization observations are not a full OWASP suite. Require reviewed disposable fixtures, positive/negative controls, side-effect checks and exact replay; no arbitrary network execution from tenant API. |
| P1 | Semantic and privacy lineage | Explicit flat TS/FastAPI/SQL/event contracts and bounded Python flows are not full Java/TS/Python dependency-aware taint. Extend compiler-backed binding, source/sink/sanitizer analysis, unresolved paths, real serializer/ORM/messaging linkage and per-language holdouts. |
| P1 | Remediation and MCP | Existing scoped repair and protected syntax are not general control-flow or contract proof. Require approved minimal recipes, preserved tests and security invariants, original detector and runtime RED/GREEN, compatibility and full regression for each new repair type. |
| P1 | Runtime rollout | Static SQL/OpenAPI/event skew and temporary PostgreSQL fixture are not actual concurrent deployment. Require representative N/N-1 replicas, migration locks/backfill, consumer skew, recovery and rollback tests. |
| P2 | Performance and capacity | Static sample comparator is not production SLA or memory/throughput evidence. Require pinned workload/environment, resource measurements, sustained load and tenant fairness tests. |
| P2 | Incident handling | Reviewed Python KeyError recipe is not a live telemetry ingestion service. Require privacy-minimized approved adapters, provenance, exact deployed artifact mapping, additional reviewed reproductions and isolated RED/GREEN. |
| P2 | Runtime compliance | Declared inventory and storage metadata do not prove deletion, residency, encryption, retention, or legal compliance. Require independent inventory reconciliation and deployed control tests. |
| P2 | Accuracy | Synthetic smoke and operator-selected holdouts are not independent representative accuracy. Freeze independent labels and policy before execution; report precision, recall, false-positive rate, coverage, uncertainty and candidate-ranking metrics. Expand coverage by supported rule/language. Never count unsupported or missing inputs as correct negatives. |

## Independent acceptance dependencies

Use docs/PRODUCTION_ACCEPTANCE.md and the existing signed verifier for branch protection, sandbox security, data protection, identity integration, semantic analysis, detector and candidate holdouts, capacity, availability, disaster recovery, observability and exact CI. Organization-approved external reviewers, environments, trusted keys, labeled corpora and operational evidence must be supplied independently. No fabricated evidence, self-certification, waivers or unapproved production changes.

100% observed accuracy on a finite test set is not 100% correctness in all applications. Record the actual numerator, denominator, covered scope, abstentions and confidence bounds; do not promote a heuristic to verified evidence. All changes remain reviewable in PR #33.
