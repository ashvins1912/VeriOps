# Consolidated product, security and software architecture remediation

Review baseline main 370add9f4850441965b9cd49cd0b4311937a7d77. This single PR collects source changes and test gates; implementation is not production certification. All acceptance decisions must bind the final candidate SHA and actual evidence. No live tenant, IdP, repository administration, release publication or deployment is authorized by this document.

| Review area | Changes in this PR | Required remaining acceptance / implementation |
|---|---|---|
| Release stabilization | Synthetic PKCE redirect fixture repair; fixed QA tracing span; existing strict checks unchanged | Fresh final push + PR engineering and security results |
| Security supply chain | Remove unused installers in final enterprise image, preserve local adapter dependencies; strict image scan unchanged | Exact scan delta; resolve all remaining npm/OS findings; approved runtime/enterprise hashes |
| Release governance | Existing version 4 signed acceptance gate retained | Repository administrator must enforce protected main, independent review and required engineering/security jobs; independently signed image provenance |
| Authentication / identity | Expiring opaque keys, attributable credential ID and issuer/subject hash; expiry UI | Individual human user directory, teams, invitation/rotation, real IdP and revocation lifecycle |
| Data isolation | Production mode requires restricted tenant DSN and RLS startup probe, additional table RLS | Separate privileged migration/auth/worker roles, tenant-specific storage, independent compromise/isolation and retention assessment |
| Ingress | Per-process global/per-credential buckets, bounded identity cardinality, 1 MiB body cap, body deadline and in-flight cap | Distributed ingress quotas, TLS, WAF, per-tenant limits, sustained abuse/HA tests |
| Orchestration | Durable QA jobs, existing leases/caps/fencing, idempotent retries and cancellation | Private remote import secret broker and isolated importer, report jobs, job-specific timeouts and fairness, dead-letter tooling |
| Projects | Rename, archive/restore, refresh existing approved checkout; preserve historical runs | Remote synchronization/branch management, workspace groups, storage quota and deletion/retention policies |
| Findings | Exact scan evidence review digest, versioned state, notes, actor, admin risk dispositions | Cross-revision matching, user assignment/comments/notifications, independent verification and closure policy |
| UX / scale | History cursor API, load older runs, no continuous terminal evidence download, existing responsive UI | Server-side UI search and event paging, large real-user load, component decomposition, WCAG independent audit |
| Intelligence | Existing shared context and conservative ranker retained | Cross-language binding/taint/dataflow, independent frozen holdouts, broader verified candidate families |
| Reliability | Existing worker recovery and alert tests retained | DB pooling and service roles, migrations/rollback rehearsal, production failover/SLOs and actual alert channels |
| Integrations | Current token/PKCE and Git connector preserved | Live configured SSO/Git/Jira/CI acceptance, tenant secret management |
| Final production assurance | Existing twelve signed gates retained | Independent trusted production evidence for all gates; no self-certification |

## Staging acceptance

Run the full engineering CI and supply-chain workflows for the exact head and PR merge candidate. Verify the actual PostgreSQL role test, QA job lifecycle, archive denial, cursor isolation, review optimistic concurrency, credential expiry and ingress tests. Verify Docker enterprise imports after package installer removal and inspect actual strict image security artifacts. Deploy schema migration and all API/worker processes together only in isolated staging after review; mixed versions are unsupported. Set VERIOPS_PRODUCTION_MODE=1 only with the dedicated restricted DSN and approved repository root, migrate existing legacy keys through secure reissue, and never expose the privileged DSN. The production-mode flag is opt-in, not production certification.

Do not merge or deploy until all required checks and external approval gates pass. Configure GitHub branch protection outside this PR with administrator permission. A review disposition, scope restriction, or score is never a vulnerability waiver.

## Additional 9.5+ hardening checkpoint

Tenant application workspaces now have bounded, versioned membership lists (100 groups per tenant, 50 unique projects per group), server-side same-tenant composite foreign keys and RLS, and admin-only create/update/delete. Group deletion preserves projects and evidence. This is grouping and navigation, not a multi-repository semantic graph or cross-project execution approval. Production checkout resolution requires a standalone checkout within its own tenant's directory and rejects linked metadata and alternate Git object stores at each use. Trusted filesystem ownership is still required; this is not a substitute for per-tenant mount isolation. Production process-wide HTTP metrics require a separate VERIOPS_MONITORING_TOKEN (32–256 ASCII characters); tenant queue metrics remain tenant scoped. Configure the monitoring secret securely, distinct from user credentials. QA keeps previous metrics compatibility. The strict image scan of a5ed0bd reported 184 rows (1 critical, 183 high); 23 fixed-version-listed rows and 161 without a listed fix; no vulnerability waiver.
