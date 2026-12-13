# Optional OpenTelemetry tracing

Install the observability extra alongside the local or enterprise runtime.
Set VERIOPS_OTLP_HTTP_ENDPOINT to an approved HTTPS collector /v1/traces
endpoint (loopback HTTP also supported). No exporter is created by default.
The exporter has a bounded batch queue and timeout. Configure transport,
access and retention on the collector; do not expose it publicly.

Spans have only fixed http.request and scan.execute names, response status
and server-generated request correlation ID. No paths, headers, bodies,
exception messages, tokens, source or tenant labels are attached. External
trace headers are not adopted. The enterprise queue persists only a
server-generated W3C traceparent, hides it from public run responses and
uses it to link the read-only worker span across processes. Apply the additive
enterprise schema initialization before coordinated worker/API deployment.
Tracing is best-effort; dropped spans are not authorization or release
evidence. The included tests use in-memory exporters and an isolated QA
database, not a live collector. Collector/Grafana deployment and production
trace-volume tests remain operator validation.
