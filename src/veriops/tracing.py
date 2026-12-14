"""Opt-in OpenTelemetry spans with fixed names and no request content."""
from contextlib import contextmanager
import os
import re
from urllib.parse import urlsplit

TRACE_PARENT=re.compile(r"00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}")
NAMES={"http.request","scan.execute","candidate.execute","qa.execute"}

class TraceService:
    def __init__(self,provider=None):
        self.provider=provider
        self.tracer=provider.get_tracer("veriops") if provider is not None else None
        self.closed=False

    @contextmanager
    def span(self,name,parent=None):
        if name not in NAMES:raise ValueError("Unapproved span name.")
        if self.tracer is None or self.closed:
            yield None
            return
        from opentelemetry.context import Context
        from opentelemetry.trace.propagation.tracecontext import TraceContextTextMapPropagator
        ctx=Context()
        if isinstance(parent,str) and TRACE_PARENT.fullmatch(parent):
            ctx=TraceContextTextMapPropagator().extract({"traceparent":parent},context=ctx)
        with self.tracer.start_as_current_span(name,context=ctx,record_exception=False,set_status_on_exception=False) as span:
            yield span

    def capture(self):
        if self.tracer is None or self.closed:return None
        from opentelemetry.trace.propagation.tracecontext import TraceContextTextMapPropagator
        carrier={}
        TraceContextTextMapPropagator().inject(carrier)
        value=carrier.get("traceparent")
        return value if isinstance(value,str) and TRACE_PARENT.fullmatch(value) else None

    def shutdown(self):
        if not self.closed:
            self.closed=True
            if self.provider is not None:self.provider.shutdown()

def mark_http(span,status,request_id):
    if span is not None:
        if type(status) is int and 100<=status<600:
            span.set_attribute("http.response.status_code",status)
        if isinstance(request_id,str) and re.fullmatch(r"[0-9a-f]{32}",request_id):
            span.set_attribute("veriops.request_id",request_id)

def configured_trace(service):
    endpoint=os.environ.get("VERIOPS_OTLP_HTTP_ENDPOINT")
    if not endpoint:return TraceService()
    url=urlsplit(endpoint)
    if not url.hostname or url.username or url.password or url.query or url.fragment or not url.path.endswith("/v1/traces") or (url.scheme!="https" and not (url.scheme=="http" and url.hostname in {"127.0.0.1","localhost","::1"})):
        raise ValueError("Configure an explicit HTTPS OTLP traces endpoint or loopback HTTP collector.")
    from opentelemetry.sdk.resources import Resource
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import BatchSpanProcessor
    from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
    provider=TracerProvider(resource=Resource({"service.name":service}))
    exporter=OTLPSpanExporter(endpoint=endpoint,headers={"Content-Type":"application/x-protobuf"},timeout=5)
    provider.add_span_processor(BatchSpanProcessor(exporter,max_queue_size=512,max_export_batch_size=128,export_timeout_millis=5000))
    return TraceService(provider)
