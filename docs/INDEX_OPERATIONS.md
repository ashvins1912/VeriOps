# Advisory semantic cache and operational queue monitoring

Run `veriops semantic-index --root /path/to/repo --index-cache /private/cache`
or `veriops impact-analysis --root /path/to/repo --base FULL_SHA --index-cache /private/cache`.
The cache directory must be owned by the operator, private (0700 on POSIX),
and outside the audited repository. The cache persists up to eight redacted
graph results (2 MiB each, logical payload limit, not physical SQLite size).
It keys by resolved repository root, committed revision, Python version and
semantic analyzer source identity. Changed commits are fully re-indexed;
impact analysis combines old/new dependency graphs, and full regression is
always required. This is revision-level reuse, not a persistent per-file AST
cache or an adversarial evidence store. Graphs can contain sensitive paths and
symbol names; do not share the directory between users. No raw source or AST
is stored. Configured external compiler modes bypass this cache. Delete the
private directory when no longer needed.

The enterprise API exposes authenticated GET /v1/queue-telemetry, with queue
depth, active/expired leases and oldest queued age for the bearer token's
tenant. Run the existing additive schema initialization before deployment
to create the active queue index. No identifiers or payloads are exported.
Existing /v1/telemetry provides process-wide HTTP metrics. Scrape with an
operator-managed Prometheus instance and per-tenant viewer credentials from
a protected secret file; do not expose the endpoints publicly or share the
resulting data across tenants. Import grafana-dashboard.json with a selected
Prometheus datasource; load prometheus-alerts.yml into your own Prometheus.
The example alert thresholds are starting points, not validated production
SLOs. Nothing is installed or deployed automatically.
